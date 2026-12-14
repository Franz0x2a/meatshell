use crate::app::launch::{parse, LaunchUrl};

#[test]
fn no_flags_means_plain_launch() {
    let intent = parse(&["meatshell".to_string()]);
    assert!(!intent.new_window);
    assert!(intent.open_urls.is_empty());
}

#[test]
fn new_window_flag_is_recognised() {
    let intent = parse(&["meatshell".to_string(), "--new-window".to_string()]);
    assert!(intent.new_window);

    let intent = parse(&["meatshell".to_string(), "-newwin".to_string()]);
    assert!(intent.new_window);
}

#[test]
fn unrelated_args_do_not_trigger_new_window() {
    let intent = parse(&["meatshell".to_string(), "--version".to_string()]);
    assert!(!intent.new_window);
    assert!(intent.open_urls.is_empty());
}

#[test]
fn parses_xshell_and_standard_url_flags_and_positional_urls() {
    let intent = parse(&[
        "meatshell".to_string(),
        "-url".to_string(),
        "xshell://root@10.0.0.1:22".to_string(),
        "-i".to_string(),
        "/tmp/key.pem".to_string(),
    ]);
    assert!(!intent.new_window);
    assert_eq!(
        intent.open_urls,
        vec![LaunchUrl {
            url: "xshell://root@10.0.0.1:22".to_string(),
            key_path: Some("/tmp/key.pem".to_string()),
        }]
    );

    let intent = parse(&[
        "meatshell".to_string(),
        "-newtab".to_string(),
        "ssh://ops@10.0.0.2".to_string(),
        "--open-url=sftp://deploy@10.0.0.3/var/log".to_string(),
    ]);
    assert!(!intent.new_window);
    assert_eq!(intent.open_urls.len(), 2);
    assert_eq!(intent.open_urls[0].url, "ssh://ops@10.0.0.2");
    assert_eq!(
        intent.open_urls[1].url,
        "sftp://deploy@10.0.0.3/var/log"
    );
}
