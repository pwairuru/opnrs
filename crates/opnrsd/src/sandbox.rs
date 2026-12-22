//! Optional OpenBSD privilege restriction (unveil + pledge).
//!
//! On OpenBSD the daemon restricts filesystem visibility and system calls
//! after startup. The specification is built as pure data so it is unit-tested
//! on every platform; on other platforms [`apply`] is a no-op.

use opnrs_web::AppPaths;

/// Filesystem visibility rules passed to `unveil(2)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxSpec {
    pub unveil: Vec<(String, String)>,
    pub promises: String,
}

/// Build the unveil/pledge specification for a deployment root.
pub fn spec(paths: &AppPaths) -> SandboxSpec {
    let root = paths.root.to_string_lossy();
    let base = root.trim_end_matches('/');
    let p = |rel: &str| -> String {
        if base.is_empty() {
            rel.to_string()
        } else {
            format!("{base}{rel}")
        }
    };
    let mut unveil = vec![
        (p("/etc/opnrs"), "rwc".to_string()),
        (p("/etc/pf.conf"), "rwc".to_string()),
        (p("/etc/opnrs/pf"), "rwc".to_string()),
        (p("/etc/opnrs"), "rwc".to_string()),
        (p("/var/db/opnrs"), "rwc".to_string()),
        (p("/var/log/opnrs"), "rwc".to_string()),
        // DNSSEC trust anchor (unbound-anchor) and Unbound runtime state.
        (p("/var/unbound"), "rwc".to_string()),
        // NSD runtime state (zones/db/control socket/pid).
        (p("/var/nsd"), "rwc".to_string()),
        // rc.d pidfiles and daemon control sockets (iked, nsd, relayd, ...).
        (p("/var/run"), "rwc".to_string()),
        // pfctl(8) control device and tcpdump BPF device.
        ("/dev/pf".to_string(), "rw".to_string()),
        ("/dev/bpf".to_string(), "rw".to_string()),
        (p("/usr/local/etc/opnrs"), "rwc".to_string()),
        (p("/tmp"), "rwc".to_string()),
    ];
    // The daemon writes hostname.*, rc.conf.local, sysctl.conf and similar files
    // under /etc of the deployment root, so that directory must be writable.
    unveil.push((p("/etc"), "rwc".to_string()));
    if !base.is_empty() {
        unveil.push((base.to_string(), "rwc".to_string()));
    }
    // Additional runtime paths for ACME, firewall logs, DHCP leases and
    // captive portal sessions.
    for (path, perms) in [
        (p("/var/www/acme"), "rwc".to_string()),
        (p("/etc/acme"), "rwc".to_string()),
        ("/var/log".to_string(), "r".to_string()),
        (p("/var/log/pflog"), "r".to_string()),
        (p("/var/db/dhcpd.leases"), "r".to_string()),
    ] {
        unveil.push((path, perms));
    }
    // Package management from the web UI: read the offline bundle under the
    // deployment root, and let pkg_add/pkg_delete update the package database,
    // /usr/local and package-created /var trees (Squid, Suricata, OpenVPN).
    // The `x` permission lets package-provided daemons execute from
    // /usr/local/sbin and /usr/local/bin; packages also install rc.d scripts
    // under /etc, which is already writable above.
    unveil.push((p("/usr/local"), "rwcx".to_string()));
    unveil.push((p("/var"), "rwc".to_string()));
    // Read-only system data and executables invoked via exec.
    for (dir, perms) in [
        ("/usr/share/zoneinfo", "r"),
        // Local manual pages rendered on demand for the in-app Docs drawer.
        ("/usr/share/man", "r"),
        ("/etc/ssl", "r"),
        ("/etc/ethers", "rwc"),
        // Apply writes resolv.conf and the rarpd-managed hosts block through
        // atomic temp-file + rename; more specific unveil(2) entries override
        // the parent /etc permissions, so these need create/remove as well.
        ("/etc/resolv.conf", "rwc"),
        ("/etc/hosts", "rwc"),
        ("/etc/services", "r"),
        ("/etc/protocols", "r"),
        ("/dev/urandom", "r"),
        ("/dev/null", "rw"),
        ("/usr/sbin", "rx"),
        ("/usr/libexec", "rx"),
        ("/usr/bin", "rx"),
        ("/sbin", "rx"),
        ("/bin", "rx"),
    ] {
        unveil.push((dir.to_string(), perms.to_string()));
    }
    SandboxSpec {
        unveil,
        promises: "stdio rpath wpath cpath fattr flock unix inet dns proc exec id unveil"
            .to_string(),
    }
}

/// Return the unveil entries whose paths currently exist.
///
/// OpenBSD's `unveil(2)` fails with `ENOENT` for paths that do not exist yet
/// (verified on OpenBSD 8.0). Optional directories such as `/etc/opnrs/pf` or
/// `/usr/local/etc/opnrs` can be absent on a fresh deployment; their parent
/// directories (`/etc/opnrs`, `/etc`) are already unveiled, so they become
/// reachable once created.
#[cfg_attr(not(target_os = "openbsd"), allow(dead_code))]
pub fn existing_unveil(spec: &SandboxSpec) -> Vec<(String, String)> {
    spec.unveil
        .iter()
        .filter(|(path, _)| std::path::Path::new(path).exists())
        .cloned()
        .collect()
}

/// Apply unveil(2) then pledge(2) on OpenBSD; no-op elsewhere.
#[cfg(target_os = "openbsd")]
pub fn apply(paths: &AppPaths) -> Result<(), String> {
    use std::ffi::CString;
    let spec = spec(paths);
    for (path, perms) in existing_unveil(&spec) {
        let c_path =
            CString::new(path.as_str()).map_err(|_| "unveil path contains NUL".to_string())?;
        let c_perms =
            CString::new(perms.as_str()).map_err(|_| "unveil perms contain NUL".to_string())?;
        // SAFETY: both pointers are valid NUL-terminated strings for the call.
        let rc = unsafe { libc::unveil(c_path.as_ptr(), c_perms.as_ptr()) };
        if rc != 0 {
            return Err(format!(
                "unveil({path}) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    // SAFETY: NULL, NULL locks the unveil list.
    if unsafe { libc::unveil(std::ptr::null(), std::ptr::null()) } != 0 {
        return Err(format!(
            "unveil lock failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let c_promises =
        CString::new(spec.promises.as_str()).map_err(|_| "promises contain NUL".to_string())?;
    // SAFETY: valid NUL-terminated promise string, no execpromises.
    if unsafe { libc::pledge(c_promises.as_ptr(), std::ptr::null()) } != 0 {
        return Err(format!(
            "pledge failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// No-op on non-OpenBSD platforms.
#[cfg(not(target_os = "openbsd"))]
pub fn apply(_paths: &AppPaths) -> Result<(), String> {
    Ok(())
}

/// Whether pledge/unveil are available on this build.
pub fn is_supported() -> bool {
    cfg!(target_os = "openbsd")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_contains_managed_directories_and_root() {
        let paths = AppPaths::under("/");
        let spec = spec(&paths);
        let has =
            |path: &str, perms: &str| spec.unveil.iter().any(|(p, m)| p == path && m == perms);
        assert!(has("/etc/opnrs", "rwc"));
        assert!(has("/var/db/opnrs", "rwc"));
        assert!(has("/var/log/opnrs", "rwc"));
        assert!(has("/var/unbound", "rwc"));
        assert!(has("/var/nsd", "rwc"));
        assert!(has("/var/run", "rwc"));
        assert!(has("/dev/pf", "rw"));
        assert!(has("/etc", "rwc"));
        assert!(has("/etc/resolv.conf", "rwc"));
        assert!(has("/etc/hosts", "rwc"));
        assert!(has("/usr/local", "rwcx"));
        assert!(has("/usr/share/man", "r"));
        assert!(has("/var", "rwc"));
        assert!(has("/usr/sbin", "rx"));
        assert!(has("/bin", "rx"));
        assert!(spec.promises.contains("stdio"));
        assert!(spec.promises.contains("inet"));
        assert!(spec.promises.contains("exec"));
        assert!(spec.promises.contains("unveil"));
    }

    #[test]
    fn spec_respects_custom_root() {
        let paths = AppPaths::under("/tmp/opnrs-root");
        let spec = spec(&paths);
        assert!(spec
            .unveil
            .iter()
            .any(|(p, m)| p == "/tmp/opnrs-root/etc/opnrs" && m == "rwc"));
        assert!(spec
            .unveil
            .iter()
            .any(|(p, m)| p == "/tmp/opnrs-root" && m == "rwc"));
        assert!(spec
            .unveil
            .iter()
            .any(|(p, _)| p == "/tmp/opnrs-root/var/log/opnrs"));
        // read-only system paths stay absolute
        assert!(spec
            .unveil
            .iter()
            .any(|(p, m)| p == "/usr/bin" && m == "rx"));
    }

    #[test]
    fn existing_unveil_skips_missing_paths() {
        let dir = tempfile::tempdir().unwrap();
        let present = dir.path().join("present");
        std::fs::write(&present, b"x").unwrap();
        let missing = dir.path().join("missing");
        let spec = SandboxSpec {
            unveil: vec![
                (present.to_string_lossy().into_owned(), "rwc".into()),
                (missing.to_string_lossy().into_owned(), "r".into()),
            ],
            promises: "stdio".into(),
        };
        let kept = existing_unveil(&spec);
        assert_eq!(
            kept,
            vec![(present.to_string_lossy().into_owned(), "rwc".to_string())]
        );
    }

    #[test]
    fn apply_is_safe_noop_off_openbsd() {
        assert_eq!(is_supported(), cfg!(target_os = "openbsd"));
        // Calling apply on OpenBSD would lock unveil/pledge for the whole test
        // process, so only exercise it on platforms where it is a no-op.
        #[cfg(not(target_os = "openbsd"))]
        {
            let paths = AppPaths::under("/tmp/opnrs-test-root");
            assert!(apply(&paths).is_ok());
        }
    }
}
