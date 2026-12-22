use std::fs;
use std::path::PathBuf;

use opnrs_logging::{
    init, log_banner, BannerInfo, LogColor, LogFormat, LoggingError, LoggingOptions, DEFAULT_FILTER,
};

fn sample_banner() -> BannerInfo {
    BannerInfo {
        title: "opnrsd".to_string(),
        version: "9.8.7".to_string(),
        platform: "OpenBSD 7.6 amd64".to_string(),
        pid: std::process::id(),
        timestamp: "2026-01-02T03:04:05Z".to_string(),
        invocation: vec![
            "opnrsd".to_string(),
            "--admin-password".to_string(),
            "hunter2".to_string(),
            "--listen".to_string(),
            "443".to_string(),
        ],
        arguments: vec![("listen".to_string(), "443".to_string())],
        environment: vec![("OPNRS_LOG".to_string(), "info".to_string())],
        logging: vec![("format".to_string(), "text".to_string())],
    }
}

#[test]
fn invalid_filter_and_missing_sink_fail_without_installing() {
    let invalid = LoggingOptions::default()
        .with_filter("opnrs=notalevel")
        .with_console(false)
        .with_file(tempfile::tempdir().unwrap().path().join("invalid.log"));
    let err = init(&invalid).unwrap_err();
    assert!(matches!(err, LoggingError::InvalidFilter(_)));
    assert!(err.to_string().contains("invalid log filter"));

    let no_sink = LoggingOptions::default().with_console(false);
    let err = init(&no_sink).unwrap_err();
    assert!(matches!(err, LoggingError::NoSink));
    assert!(err.to_string().contains("no log sink"));
}

#[test]
fn empty_filter_uses_default() {
    // The subscriber is installed exactly once in this test binary, so keep
    // all successful initialization checks in one test.
    let dir = tempfile::tempdir().unwrap();
    let nested = dir.path().join("logs").join("nested");
    let log_path: PathBuf = nested.join("opnrs.log");

    let options = LoggingOptions::default()
        .with_filter("   ")
        .with_format(LogFormat::Text)
        .with_color(LogColor::Never)
        .with_console(false)
        .with_file(&log_path);

    let guard = init(&options).expect("initialization should succeed");
    assert_eq!(guard.filter(), DEFAULT_FILTER);
    assert_eq!(guard.log_file(), Some(log_path.as_path()));
    assert_eq!(guard.format(), LogFormat::Text);
    assert_eq!(guard.color(), LogColor::Never);
    assert!(!guard.console());

    tracing::info!(answer = 42, "logging crate integration message");
    tracing::debug!("debug message should be filtered out");
    let banner = sample_banner();
    log_banner(&banner);

    let contents = fs::read_to_string(&log_path).expect("log file should be readable");
    assert!(contents.contains("logging crate integration message"));
    assert!(contents.contains("answer=42"));
    assert!(contents.contains("INFO"));
    assert!(!contents.contains("debug message should be filtered out"));
    assert!(contents.contains("opnrs::banner"));
    assert!(contents.contains("opnrsd 9.8.7"));
    assert!(contents.contains("Platform: OpenBSD 7.6 amd64"));
    assert!(!contents.contains("hunter2"));
    assert!(contents.contains("Startup arguments:"));
    assert!(contents.contains("listen = 443"));
    assert!(contents.contains("Environment:"));
    assert!(contents.contains("OPNRS_LOG = info"));
    assert!(contents.contains("Logging:"));
    assert!(contents.contains("format = text"));
    assert!(!contents.contains('\u{1b}'));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&log_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // A second installation attempt must report the existing global subscriber.
    let second = init(&options).unwrap_err();
    assert!(matches!(second, LoggingError::InstallSubscriber(_)));
}
