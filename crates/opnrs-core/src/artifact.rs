//! Declarative outputs produced by plugins and the apply engine.
//!
//! A plugin never touches the filesystem directly. It returns [`Artifact`]s
//! (files with explicit paths, modes and content), validator commands,
//! reload commands and warnings inside a [`RenderOutput`]. The apply engine
//! validates and installs them transactionally.
//!
//! Validating a [`RenderOutput`] logs a debug count summary on success and a
//! warning with the failing path or conflict on error. Artifact content is
//! never logged.

use crate::error::{Error, Result};
use crate::exec::CommandSpec;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

fn default_mode() -> u32 {
    0o644
}

/// Marker lines delimiting a region in a shared file that OPNrs owns.
///
/// When an [`Artifact`] carries a managed block, the apply engine replaces the
/// region between the begin and end marker lines in an existing target file
/// instead of overwriting the whole file, preserving unrelated content
/// byte-for-byte.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedBlock {
    pub begin_marker: String,
    pub end_marker: String,
}

/// Maximum length of a managed-block marker line in bytes.
pub const MAX_MANAGED_MARKER_LEN: usize = 128;

fn validate_marker(marker: &str, field: &str) -> Result<()> {
    if marker.is_empty() {
        return Err(Error::InvalidInput(format!(
            "managed block {field} must not be empty"
        )));
    }
    if marker.len() > MAX_MANAGED_MARKER_LEN {
        return Err(Error::InvalidInput(format!(
            "managed block {field} exceeds {MAX_MANAGED_MARKER_LEN} bytes"
        )));
    }
    if marker.contains('\n') || marker.contains('\r') {
        return Err(Error::InvalidInput(format!(
            "managed block {field} must not contain a newline"
        )));
    }
    if marker.chars().any(|c| c.is_control()) {
        return Err(Error::InvalidInput(format!(
            "managed block {field} must not contain control characters"
        )));
    }
    Ok(())
}

/// A file to install below the deployment root. `path` is relative (e.g.
/// `etc/pf.conf`) and never absolute or containing `..`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Artifact {
    pub path: String,
    pub content: Vec<u8>,
    #[serde(default = "default_mode")]
    pub mode: u32,
    /// Optional mode for the artifact's parent directory. Used by files that
    /// must be readable by an unprivileged daemon (for example NSD zone
    /// files read by `_nsd`) so the directory stays traversable even when
    /// the daemon runs with a restrictive umask.
    #[serde(default)]
    pub dir_mode: Option<u32>,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub sensitive: bool,
    /// Optional managed block markers. When present, apply merges `content`
    /// into an existing target file between these marker lines instead of
    /// replacing the entire file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed_block: Option<ManagedBlock>,
}

impl Artifact {
    pub fn new(
        path: impl Into<String>,
        content: impl Into<Vec<u8>>,
        mode: u32,
        description: impl Into<String>,
        sensitive: bool,
    ) -> Self {
        Artifact {
            path: path.into(),
            content: content.into(),
            mode,
            dir_mode: None,
            description: description.into(),
            sensitive,
            managed_block: None,
        }
    }

    /// Request an explicit mode for the artifact's parent directory.
    pub fn with_dir_mode(mut self, mode: u32) -> Self {
        self.dir_mode = Some(mode);
        self
    }

    /// Merge this artifact's content into an existing target file inside a
    /// region delimited by `begin` and `end` marker lines.
    pub fn with_managed_block(mut self, begin: impl Into<String>, end: impl Into<String>) -> Self {
        self.managed_block = Some(ManagedBlock {
            begin_marker: begin.into(),
            end_marker: end.into(),
        });
        self
    }

    pub fn text(
        path: impl Into<String>,
        content: impl Into<String>,
        mode: u32,
        description: impl Into<String>,
    ) -> Self {
        Artifact::new(path, content.into().into_bytes(), mode, description, false)
    }

    /// A 0600 file marked sensitive (keys, password hashes, …).
    pub fn private(
        path: impl Into<String>,
        content: impl Into<String>,
        description: impl Into<String>,
    ) -> Self {
        Artifact::new(path, content.into().into_bytes(), 0o600, description, true)
    }

    /// A 0755 executable helper script.
    pub fn script(
        path: impl Into<String>,
        content: impl Into<String>,
        description: impl Into<String>,
    ) -> Self {
        Artifact::new(path, content.into().into_bytes(), 0o755, description, false)
    }

    pub fn text_content(&self) -> Result<&str> {
        std::str::from_utf8(&self.content)
            .map_err(|e| Error::InvalidInput(format!("artifact {} is not UTF-8: {e}", self.path)))
    }

    pub fn validate(&self) -> Result<()> {
        validate_relative_path(&self.path)?;
        if self.mode > 0o777 {
            return Err(Error::InvalidInput(format!(
                "artifact {} has out-of-range mode {:o}",
                self.path, self.mode
            )));
        }
        if self.mode & 0o002 != 0 {
            return Err(Error::InvalidInput(format!(
                "artifact {} must not be world-writable (mode {:o})",
                self.path, self.mode
            )));
        }
        if self.mode & 0o400 == 0 {
            return Err(Error::InvalidInput(format!(
                "artifact {} must be owner-readable (mode {:o})",
                self.path, self.mode
            )));
        }
        if self.sensitive && self.mode & 0o077 != 0 {
            return Err(Error::InvalidInput(format!(
                "sensitive artifact {} must not be accessible by group or others (mode {:o})",
                self.path, self.mode
            )));
        }
        if let Some(dir_mode) = self.dir_mode {
            if dir_mode > 0o777 || dir_mode & 0o002 != 0 {
                return Err(Error::InvalidInput(format!(
                    "artifact {} has invalid parent directory mode {:o}",
                    self.path, dir_mode
                )));
            }
            if dir_mode & 0o100 == 0 {
                return Err(Error::InvalidInput(format!(
                    "artifact {} parent directory mode {:o} is not owner-traversable",
                    self.path, dir_mode
                )));
            }
        }
        if self.content.contains(&0) {
            return Err(Error::InvalidInput(format!(
                "artifact {} contains a NUL byte; generated files must be text",
                self.path
            )));
        }
        if self.description.chars().any(|c| c.is_control()) {
            return Err(Error::InvalidInput(format!(
                "artifact {} has control characters in its description",
                self.path
            )));
        }
        if let Some(block) = &self.managed_block {
            validate_marker(
                &block.begin_marker,
                &format!("begin_marker for artifact {}", self.path),
            )?;
            validate_marker(
                &block.end_marker,
                &format!("end_marker for artifact {}", self.path),
            )?;
            if block.begin_marker == block.end_marker {
                return Err(Error::InvalidInput(format!(
                    "artifact {} managed block begin and end markers must differ",
                    self.path
                )));
            }
        }
        Ok(())
    }
}

fn validate_relative_path(path: &str) -> Result<()> {
    if path.is_empty() {
        return Err(Error::InvalidInput("artifact path is empty".into()));
    }
    if path.starts_with('/') {
        return Err(Error::InvalidInput(format!(
            "artifact path must be relative: {path}"
        )));
    }
    if path.ends_with('/') {
        return Err(Error::InvalidInput(format!(
            "artifact path must name a file: {path}"
        )));
    }
    for part in path.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Err(Error::InvalidInput(format!(
                "artifact path contains an unsafe component: {path}"
            )));
        }
        if !part
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+' | '@'))
        {
            return Err(Error::InvalidInput(format!(
                "artifact path contains unsupported characters: {path}"
            )));
        }
    }
    Ok(())
}

/// Everything a plugin or subsystem wants applied.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RenderOutput {
    pub artifacts: Vec<Artifact>,
    /// Commands that check rendered files before services are reloaded
    /// (e.g. `pfctl -nf`, `dhcpd -n -f`). Paths use `@ROOT@`.
    pub validators: Vec<CommandSpec>,
    /// Commands executed after files are installed to activate configuration.
    pub reloads: Vec<CommandSpec>,
    pub warnings: Vec<String>,
}

impl RenderOutput {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn extend(&mut self, other: RenderOutput) {
        self.artifacts.extend(other.artifacts);
        self.validators.extend(other.validators);
        self.reloads.extend(other.reloads);
        self.warnings.extend(other.warnings);
    }

    /// Validate every artifact and command in this output.
    ///
    /// The result is logged at debug level with artifact, validator, reload
    /// and warning counts, or at warn level with the error on failure.
    pub fn validate(&self) -> Result<()> {
        let result = (|| -> Result<()> {
            let mut seen = HashSet::new();
            for artifact in &self.artifacts {
                artifact.validate()?;
                if !seen.insert(artifact.path.as_str()) {
                    return Err(Error::Conflict(format!(
                        "two artifacts target the same path: {}",
                        artifact.path
                    )));
                }
            }
            for cmd in self.validators.iter().chain(self.reloads.iter()) {
                cmd.validate()?;
            }
            Ok(())
        })();
        match &result {
            Ok(()) => tracing::debug!(
                event = "artifact.render_output_validated",
                artifacts = self.artifacts.len(),
                validators = self.validators.len(),
                reloads = self.reloads.len(),
                warnings = self.warnings.len(),
                "render output validated"
            ),
            Err(error) => tracing::warn!(
                event = "artifact.render_output_invalid",
                error = %error,
                "render output failed validation"
            ),
        }
        result
    }
}

/// Navigation entry contributed by a plugin or core subsystem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MenuEntry {
    pub section: String,
    pub label: String,
    pub path: String,
    pub icon: String,
    pub order: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_artifact_paths_are_rejected() {
        let mut out = RenderOutput::default();
        out.artifacts
            .push(Artifact::text("etc/a.conf", "a", 0o644, "a"));
        out.artifacts
            .push(Artifact::text("etc/a.conf", "b", 0o644, "b"));
        let err = out.validate().unwrap_err().to_string();
        assert!(err.contains("etc/a.conf"));
    }

    #[test]
    fn artifact_json_uses_byte_array() {
        let a = Artifact::text("etc/x", "abc", 0o644, "x");
        let json = serde_json::to_value(&a).unwrap();
        let back: Artifact = serde_json::from_value(json).unwrap();
        assert_eq!(a, back);
    }

    #[test]
    fn modes_accept_common_values() {
        for mode in [0o400, 0o600, 0o640, 0o644, 0o700, 0o750, 0o755] {
            Artifact::text("etc/x", "x", mode, "x").validate().unwrap();
        }
    }

    #[test]
    fn dir_mode_is_validated_and_roundtrips() {
        let a = Artifact::text("var/nsd/opnrs/zones/x.zone", "x", 0o644, "x").with_dir_mode(0o755);
        a.validate().unwrap();
        let json = serde_json::to_value(&a).unwrap();
        assert_eq!(json["dir_mode"], 0o755);
        let back: Artifact = serde_json::from_value(json).unwrap();
        assert_eq!(back, a);
        assert!(Artifact::text("var/x", "x", 0o644, "x")
            .with_dir_mode(0o600)
            .validate()
            .is_err());
        assert!(Artifact::text("var/x", "x", 0o644, "x")
            .with_dir_mode(0o777)
            .validate()
            .is_err());
    }

    #[test]
    fn managed_block_roundtrips_and_validates_markers() {
        let block = "# BEGIN OPNRS TEST";
        let end = "# END OPNRS TEST";
        let a = Artifact::text("etc/hosts", "127.0.0.1 localhost\n", 0o644, "hosts")
            .with_managed_block(block, end);
        assert_eq!(
            a.managed_block,
            Some(ManagedBlock {
                begin_marker: block.into(),
                end_marker: end.into(),
            })
        );
        a.validate().unwrap();
        let json = serde_json::to_value(&a).unwrap();
        let back: Artifact = serde_json::from_value(json).unwrap();
        assert_eq!(a, back);

        let plain = Artifact::text("etc/hosts", "x", 0o644, "hosts");
        let value = serde_json::to_value(&plain).unwrap();
        assert!(value.get("managed_block").is_none());
        assert_eq!(plain.managed_block, None);
    }

    #[test]
    fn managed_block_rejects_bad_markers() {
        let file = || Artifact::text("etc/hosts", "x\n", 0o644, "hosts");
        assert!(file().with_managed_block("", "# END").validate().is_err());
        assert!(file().with_managed_block("# BEGIN", "").validate().is_err());
        assert!(file()
            .with_managed_block("# BEGIN\nX", "# END")
            .validate()
            .is_err());
        assert!(file()
            .with_managed_block("# BEGIN", "# END\r")
            .validate()
            .is_err());
        assert!(file()
            .with_managed_block("# BEGIN\tX", "# END")
            .validate()
            .is_err());
        assert!(file()
            .with_managed_block("# SAME", "# SAME")
            .validate()
            .is_err());
        assert!(file()
            .with_managed_block("a".repeat(MAX_MANAGED_MARKER_LEN + 1), "# END")
            .validate()
            .is_err());
        assert!(file()
            .with_managed_block(
                "a".repeat(MAX_MANAGED_MARKER_LEN),
                "b".repeat(MAX_MANAGED_MARKER_LEN)
            )
            .validate()
            .is_ok());
    }
}
