use std::fs;

use opnrs_logging::{init, log_banner, BannerInfo, LogColor, LogFormat, LoggingOptions};

#[test]
fn json_file_output_is_line_delimited() {
    let dir = tempfile::tempdir().unwrap();
    let log_path = dir.path().join("json.log");

    let options = LoggingOptions::default()
        .with_filter("info")
        .with_format(LogFormat::Json)
        .with_color(LogColor::Always)
        .with_console(false)
        .with_file(&log_path);

    let _guard = init(&options).expect("json initialization should succeed");

    tracing::info!(answer = 42, "json integration message");
    log_banner(&BannerInfo {
        title: "opnrsd".to_string(),
        version: "0.1.0".to_string(),
        platform: "OpenBSD".to_string(),
        pid: 7,
        timestamp: "2026-01-02T03:04:05Z".to_string(),
        invocation: vec!["opnrsd".to_string()],
        arguments: Vec::new(),
        environment: Vec::new(),
        logging: Vec::new(),
    });

    let contents = fs::read_to_string(&log_path).unwrap();
    assert!(!contents.contains('\u{1b}'));
    let lines: Vec<&str> = contents.lines().filter(|line| !line.is_empty()).collect();
    assert_eq!(lines.len(), 2);

    let event = lines[0];
    assert!(event.starts_with('{'));
    assert!(event.ends_with('}'));
    assert!(event.contains("\"level\":\"INFO\""));
    assert!(event.contains("\"target\":\"json_logging\""));
    assert!(event.contains("\"message\":\"json integration message\""));
    assert!(event.contains("\"answer\":42"));
    assert!(event.contains("\"timestamp\":"));

    let banner = lines[1];
    assert!(banner.starts_with('{'));
    assert!(banner.ends_with('}'));
    assert!(banner.contains("\"target\":\"opnrs::banner\""));
    assert!(banner.contains("opnrsd 0.1.0"));
    assert!(banner.contains("Startup arguments:"));
}
