use opnrs_services::geoip::{load_country_networks, GeoIpConfig};
use std::io::Write as _;

fn blocks_config(path: &str) -> GeoIpConfig {
    GeoIpConfig {
        enabled: true,
        blocks_path: path.to_string(),
        ..GeoIpConfig::default()
    }
}

#[test]
fn rejects_non_regular_symlink_and_special_files() {
    let dir = tempfile::tempdir().unwrap();
    let blocks = dir.path().join("blocks.csv");
    std::fs::write(&blocks, "network,country\n203.0.113.0/24,US\n").unwrap();

    // Directory.
    let cfg = blocks_config(dir.path().to_str().unwrap());
    let err = load_country_networks(&cfg).unwrap_err();
    assert!(err.contains("regular file"), "{err}");

    // Symlink.
    #[cfg(unix)]
    {
        let link = dir.path().join("blocks-link.csv");
        std::os::unix::fs::symlink(&blocks, &link).unwrap();
        let cfg = blocks_config(link.to_str().unwrap());
        let err = load_country_networks(&cfg).unwrap_err();
        assert!(err.contains("symbolic link"), "{err}");
    }

    // Character device such as /dev/zero must be rejected before reading.
    if std::path::Path::new("/dev/zero").exists() {
        let cfg = blocks_config("/dev/zero");
        let err = load_country_networks(&cfg).unwrap_err();
        assert!(err.contains("regular file"), "{err}");
    }
}

#[test]
fn rejects_oversized_csv_files() {
    let dir = tempfile::tempdir().unwrap();
    let blocks = dir.path().join("huge.csv");
    let mut file = std::fs::File::create(&blocks).unwrap();
    let oversized = 64 * 1024 * 1024 + 1;
    file.set_len(oversized).unwrap();
    file.flush().unwrap();

    let cfg = blocks_config(blocks.to_str().unwrap());
    let err = load_country_networks(&cfg).unwrap_err();
    assert!(err.contains("exceeds"), "{err}");
}

#[test]
fn parse_errors_do_not_echo_untrusted_csv_fields() {
    let dir = tempfile::tempdir().unwrap();
    let blocks = dir.path().join("bad.csv");
    std::fs::write(&blocks, "network,country\nSECRET_RAW_NETWORK_VALUE,US\n").unwrap();
    let cfg = blocks_config(blocks.to_str().unwrap());
    let err = load_country_networks(&cfg).unwrap_err();
    assert!(err.contains("line 2"), "{err}");
    assert!(err.contains("invalid network entry"), "{err}");
    assert!(!err.contains("SECRET_RAW_NETWORK_VALUE"), "{err}");
}

#[test]
fn valid_regular_csv_still_loads() {
    let dir = tempfile::tempdir().unwrap();
    let blocks = dir.path().join("blocks.csv");
    std::fs::write(&blocks, "network,country\n203.0.113.0/24,US\n").unwrap();
    let cfg = blocks_config(blocks.to_str().unwrap());
    let loaded = load_country_networks(&cfg).unwrap();
    assert_eq!(loaded["US"].len(), 1);
}
