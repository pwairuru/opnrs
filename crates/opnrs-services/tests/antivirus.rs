use opnrs_services::antivirus::{
    render_c_icap_conf, render_clamd_conf, render_squidclamav_conf, AntivirusConfig,
};

#[test]
fn defaults_are_safe_and_validate() {
    let cfg = AntivirusConfig::default();
    assert!(!cfg.enabled);
    assert!(cfg.scan_executables);
    assert!(cfg.scan_documents);
    assert!(cfg.scan_archives);
    assert!(!cfg.block_encrypted_archives);
    assert_eq!(cfg.max_file_size_mb, 20);
    assert_eq!(cfg.max_archive_depth, 2);
    assert_eq!(cfg.scan_timeout_secs, 10);
    assert!(!cfg.fail_open);
    assert_eq!(cfg.signature_update_interval_secs, 3600);
    assert_eq!(cfg.clamd_socket, "/var/run/clamd/clamd.sock");
    assert_eq!(
        cfg.icap_host,
        "127.0.0.1".parse::<std::net::IpAddr>().unwrap()
    );
    assert_eq!(cfg.icap_port, 1344);
    assert_eq!(cfg.icap_service, "squidclamav");
    assert_eq!(cfg.min_memory_mb, 1536);
    let report = cfg.validate();
    assert!(report.is_valid(), "{:?}", report.issues());
    assert_eq!(report.warning_count(), 0);
}

#[test]
fn validation_ranges_and_errors() {
    let enabled = AntivirusConfig {
        enabled: true,
        ..AntivirusConfig::default()
    };
    assert!(enabled.validate().is_valid());

    let mut low_memory = enabled.clone();
    low_memory.min_memory_mb = 511;
    assert!(low_memory
        .validate()
        .errors()
        .any(|i| i.path == "min_memory_mb" && i.code == "memory_too_low"));

    let mut warning_memory = enabled.clone();
    warning_memory.min_memory_mb = 1024;
    let report = warning_memory.validate();
    assert!(report.is_valid());
    assert!(report
        .warnings()
        .any(|i| i.path == "min_memory_mb" && i.code == "memory_below_recommended"));
    assert_eq!(report.warning_count(), 1);

    let mut bad_size = enabled.clone();
    bad_size.max_file_size_mb = 0;
    assert!(bad_size
        .validate()
        .errors()
        .any(|i| i.path == "max_file_size_mb" && i.code == "out_of_range"));
    bad_size.max_file_size_mb = 1025;
    assert!(bad_size
        .validate()
        .errors()
        .any(|i| i.path == "max_file_size_mb" && i.code == "out_of_range"));

    let mut bad_depth = enabled.clone();
    bad_depth.max_archive_depth = 17;
    assert!(bad_depth
        .validate()
        .errors()
        .any(|i| i.path == "max_archive_depth" && i.code == "out_of_range"));

    let mut bad_timeout = enabled.clone();
    bad_timeout.scan_timeout_secs = 0;
    assert!(bad_timeout
        .validate()
        .errors()
        .any(|i| i.path == "scan_timeout_secs" && i.code == "out_of_range"));
    bad_timeout.scan_timeout_secs = 301;
    assert!(bad_timeout
        .validate()
        .errors()
        .any(|i| i.path == "scan_timeout_secs" && i.code == "out_of_range"));

    let mut bad_interval = enabled.clone();
    bad_interval.signature_update_interval_secs = 59;
    assert!(bad_interval
        .validate()
        .errors()
        .any(|i| i.path == "signature_update_interval_secs" && i.code == "out_of_range"));

    let mut bad_socket = enabled.clone();
    bad_socket.clamd_socket = "relative/clamd.sock".to_string();
    assert!(bad_socket
        .validate()
        .errors()
        .any(|i| i.path == "clamd_socket" && i.code == "invalid_path"));

    let mut bad_host = enabled.clone();
    bad_host.icap_host = "0.0.0.0".parse().unwrap();
    assert!(bad_host
        .validate()
        .errors()
        .any(|i| i.path == "icap_host" && i.code == "invalid_ip"));
    bad_host.icap_host = "ff02::1".parse().unwrap();
    assert!(bad_host
        .validate()
        .errors()
        .any(|i| i.path == "icap_host" && i.code == "invalid_ip"));

    let mut bad_port = enabled.clone();
    bad_port.icap_port = 0;
    assert!(bad_port
        .validate()
        .errors()
        .any(|i| i.path == "icap_port" && i.code == "invalid_port"));

    let mut bad_service = enabled.clone();
    bad_service.icap_service = "bad/service".to_string();
    assert!(bad_service
        .validate()
        .errors()
        .any(|i| i.path == "icap_service" && i.code == "invalid_service_name"));
    bad_service.icap_service.clear();
    assert!(bad_service
        .validate()
        .errors()
        .any(|i| i.path == "icap_service" && i.code == "invalid_service_name"));

    let mut bad_description = enabled.clone();
    bad_description.description = "line\nbreak".to_string();
    assert!(bad_description
        .validate()
        .errors()
        .any(|i| i.path == "description" && i.code == "invalid_description"));
}

#[test]
fn clamd_configuration_reflects_scan_flags() {
    let cfg = AntivirusConfig {
        enabled: true,
        max_file_size_mb: 32,
        max_archive_depth: 4,
        block_encrypted_archives: true,
        ..AntivirusConfig::default()
    };
    let conf = render_clamd_conf(&cfg);
    assert!(conf.starts_with("# Managed by opnrs - do not edit\n"));
    assert!(conf.contains("LocalSocket /var/run/clamd/clamd.sock\n"));
    assert!(conf.contains("MaxFileSize 32M\n"));
    assert!(conf.contains("MaxScanSize 128M\n"));
    assert!(conf.contains("StreamMaxLength 32M\n"));
    assert!(conf.contains("MaxRecursion 4\n"));
    assert!(conf.contains("MaxFiles 10000\n"));
    assert!(conf.contains("ScanArchive yes\n"));
    assert!(conf.contains("ScanPE yes\n"));
    assert!(conf.contains("ScanELF yes\n"));
    assert!(conf.contains("ScanOLE2 yes\n"));
    assert!(conf.contains("ScanPDF yes\n"));
    assert!(conf.contains("ScanHTML yes\n"));
    assert!(conf.contains("AlertEncryptedArchive yes\n"));
    assert!(conf.contains("SelfCheck 3600\n"));

    let selective = AntivirusConfig {
        scan_executables: false,
        scan_documents: false,
        scan_archives: false,
        ..AntivirusConfig::default()
    };
    let conf = render_clamd_conf(&selective);
    assert!(conf.contains("ScanArchive no\n"));
    assert!(conf.contains("ScanPE no\n"));
    assert!(conf.contains("ScanELF no\n"));
    assert!(conf.contains("ScanOLE2 no\n"));
    assert!(conf.contains("ScanPDF no\n"));
    assert!(conf.contains("ScanHTML no\n"));
    assert!(conf.contains("AlertEncryptedArchive no\n"));
}

#[test]
fn icap_and_squidclamav_configurations() {
    let cfg = AntivirusConfig {
        enabled: true,
        scan_timeout_secs: 25,
        icap_port: 1345,
        icap_service: "avscan".to_string(),
        max_file_size_mb: 10,
        ..AntivirusConfig::default()
    };
    let conf = render_c_icap_conf(&cfg);
    assert!(conf.starts_with("# Managed by opnrs - do not edit\n"));
    assert!(conf.contains("PidFile /var/run/c-icap/c-icap.pid\n"));
    assert!(conf.contains("CommandsSocket /var/run/c-icap/c-icap.ctl\n"));
    assert!(conf.contains("Timeout 25\n"));
    assert!(conf.contains("StartServers 1\n"));
    assert!(conf.contains("MaxServers 4\n"));
    assert!(conf.contains("MinSpareServers 1\n"));
    assert!(conf.contains("MaxSpareServers 2\n"));
    assert!(conf.contains("MaxRequestsPerChild 0\n"));
    assert!(conf.contains("Listen 127.0.0.1:1345\n"));
    assert!(conf.contains("TmpDir /var/tmp\n"));
    assert!(conf.contains("ServicesDir /usr/local/libexec/c-icap\n"));
    assert!(conf.contains("ModulesDir /usr/local/lib/c_icap\n"));
    assert!(conf.contains("Include /etc/opnrs/antivirus/squidclamav.conf\n"));

    let val = render_squidclamav_conf(&cfg);
    assert!(val.starts_with("# Managed by opnrs - do not edit\n"));
    assert!(val.contains("clamd_local /var/run/clamd/clamd.sock\n"));
    assert!(val.contains("clamd_timeout 25\n"));
    assert!(val.contains("maxsize 10485760\n"));
    assert!(val.contains("log /var/log/squidclamav.log\n"));
    assert!(val.contains("abort yes\n"));

    let fail_open = AntivirusConfig {
        fail_open: true,
        ..cfg
    };
    assert!(render_squidclamav_conf(&fail_open).contains("abort no\n"));
}
