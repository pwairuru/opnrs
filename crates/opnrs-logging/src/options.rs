//! Configuration values and error types for the logging crate.

use std::fmt;
use std::io;
use std::path::PathBuf;
use std::str::FromStr;

use crate::DEFAULT_FILTER;

/// Output format for log records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogFormat {
    /// Plain text lines with timestamp, level, target, and fields.
    #[default]
    Text,
    /// One JSON object per line with timestamp, level, target, and fields.
    Json,
}

impl FromStr for LogFormat {
    type Err = String;

    /// Parse a format name without regard to letter case.
    ///
    /// `text` and `plain` select [`LogFormat::Text`], and `json` selects
    /// [`LogFormat::Json`].
    fn from_str(input: &str) -> Result<Self, Self::Err> {
        match input.trim().to_ascii_lowercase().as_str() {
            "text" | "plain" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            _ => Err(format!(
                "unsupported log format '{input}' (expected text, plain, or json)"
            )),
        }
    }
}

impl fmt::Display for LogFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Text => "text",
            Self::Json => "json",
        })
    }
}

/// When to emit ANSI color escapes on the console.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogColor {
    /// Use color only when stderr is a terminal and `NO_COLOR` is unset or empty.
    #[default]
    Auto,
    /// Always use color on console text output.
    Always,
    /// Never use color.
    Never,
}

impl FromStr for LogColor {
    type Err = String;

    /// Parse a color mode without regard to letter case.
    ///
    /// Accepted values are `auto`, `always`, and `never`.
    fn from_str(input: &str) -> Result<Self, Self::Err> {
        match input.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "always" => Ok(Self::Always),
            "never" => Ok(Self::Never),
            _ => Err(format!(
                "unsupported log color mode '{input}' (expected auto, always, or never)"
            )),
        }
    }
}

impl fmt::Display for LogColor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Auto => "auto",
            Self::Always => "always",
            Self::Never => "never",
        })
    }
}

/// Settings used to build the global logging subscriber.
///
/// The default enables console logging to stderr with the filter from
/// [`DEFAULT_FILTER`], text format, and automatic color. Use the builder
/// methods to adjust individual fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoggingOptions {
    /// Filter directives parsed by `tracing_subscriber::EnvFilter`.
    ///
    /// An empty or whitespace-only value is treated as [`DEFAULT_FILTER`].
    pub filter: String,
    /// Record format used for output.
    pub format: LogFormat,
    /// Color policy for console text output. JSON output never uses color.
    pub color: LogColor,
    /// Whether records are written to stderr.
    pub console: bool,
    /// Optional log file path. The file is opened in append mode.
    pub file: Option<PathBuf>,
}

impl Default for LoggingOptions {
    fn default() -> Self {
        Self {
            filter: DEFAULT_FILTER.to_string(),
            format: LogFormat::default(),
            color: LogColor::default(),
            console: true,
            file: None,
        }
    }
}

impl LoggingOptions {
    /// Replace the filter directives.
    pub fn with_filter(mut self, filter: impl Into<String>) -> Self {
        self.filter = filter.into();
        self
    }

    /// Replace the output format.
    pub fn with_format(mut self, format: LogFormat) -> Self {
        self.format = format;
        self
    }

    /// Replace the console color policy.
    pub fn with_color(mut self, color: LogColor) -> Self {
        self.color = color;
        self
    }

    /// Enable or disable console logging to stderr.
    pub fn with_console(mut self, console: bool) -> Self {
        self.console = console;
        self
    }

    /// Set the log file path, replacing any previous path.
    pub fn with_file(mut self, file: impl Into<PathBuf>) -> Self {
        self.file = Some(file.into());
        self
    }

    /// Remove the log file path.
    pub fn without_file(mut self) -> Self {
        self.file = None;
        self
    }
}

/// Errors returned while validating options and installing logging.
#[derive(Debug, thiserror::Error)]
pub enum LoggingError {
    /// The filter directives could not be parsed by `EnvFilter`.
    #[error("invalid log filter: {0}")]
    InvalidFilter(String),
    /// Console logging is disabled and no log file path was given.
    #[error("no log sink is enabled: console logging is off and no log file is configured")]
    NoSink,
    /// A parent directory for the log file could not be created.
    #[error("failed to create log directory '{}': {source}", path.display())]
    CreateLogDir {
        /// Directory that could not be created.
        path: PathBuf,
        /// Underlying filesystem error.
        #[source]
        source: io::Error,
    },
    /// The log file could not be opened, or its permissions could not be set.
    #[error("failed to open log file '{}': {source}", path.display())]
    OpenLogFile {
        /// File that could not be opened.
        path: PathBuf,
        /// Underlying filesystem error.
        #[source]
        source: io::Error,
    },
    /// A global tracing subscriber was already installed.
    #[error("failed to install global log subscriber: {0}")]
    InstallSubscriber(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_parsing_accepts_known_names_in_any_case() {
        assert_eq!("text".parse::<LogFormat>(), Ok(LogFormat::Text));
        assert_eq!("TEXT".parse::<LogFormat>(), Ok(LogFormat::Text));
        assert_eq!("Plain".parse::<LogFormat>(), Ok(LogFormat::Text));
        assert_eq!("json".parse::<LogFormat>(), Ok(LogFormat::Json));
        assert_eq!("JSON".parse::<LogFormat>(), Ok(LogFormat::Json));
        assert!("yaml".parse::<LogFormat>().is_err());
        assert!("".parse::<LogFormat>().is_err());
    }

    #[test]
    fn format_display_and_default() {
        assert_eq!(LogFormat::default(), LogFormat::Text);
        assert_eq!(LogFormat::Text.to_string(), "text");
        assert_eq!(LogFormat::Json.to_string(), "json");
    }

    #[test]
    fn color_parsing_accepts_known_names_in_any_case() {
        assert_eq!("auto".parse::<LogColor>(), Ok(LogColor::Auto));
        assert_eq!("AUTO".parse::<LogColor>(), Ok(LogColor::Auto));
        assert_eq!("Always".parse::<LogColor>(), Ok(LogColor::Always));
        assert_eq!("never".parse::<LogColor>(), Ok(LogColor::Never));
        assert!("sometimes".parse::<LogColor>().is_err());
        assert!("".parse::<LogColor>().is_err());
    }

    #[test]
    fn color_display_and_default() {
        assert_eq!(LogColor::default(), LogColor::Auto);
        assert_eq!(LogColor::Auto.to_string(), "auto");
        assert_eq!(LogColor::Always.to_string(), "always");
        assert_eq!(LogColor::Never.to_string(), "never");
    }

    #[test]
    fn options_default_and_builders() {
        let defaults = LoggingOptions::default();
        assert_eq!(defaults.filter, DEFAULT_FILTER);
        assert_eq!(defaults.format, LogFormat::Text);
        assert_eq!(defaults.color, LogColor::Auto);
        assert!(defaults.console);
        assert_eq!(defaults.file, None);

        let custom = LoggingOptions::default()
            .with_filter("debug")
            .with_format(LogFormat::Json)
            .with_color(LogColor::Never)
            .with_console(false)
            .with_file("/tmp/opnrs-test.log");
        assert_eq!(custom.filter, "debug");
        assert_eq!(custom.format, LogFormat::Json);
        assert_eq!(custom.color, LogColor::Never);
        assert!(!custom.console);
        assert_eq!(custom.file, Some(PathBuf::from("/tmp/opnrs-test.log")));

        let cleared = custom.without_file();
        assert_eq!(cleared.file, None);
        assert_eq!(cleared.filter, "debug");
    }

    #[test]
    fn error_messages_describe_the_failure() {
        let invalid = LoggingError::InvalidFilter("bad filter".to_string());
        assert!(invalid.to_string().contains("invalid log filter"));
        assert!(LoggingError::NoSink.to_string().contains("no log sink"));
        let install = LoggingError::InstallSubscriber("already set".to_string());
        assert!(install.to_string().contains("already set"));
    }
}
