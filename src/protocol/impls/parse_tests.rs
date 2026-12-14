use std::path::Path;

use crate::config::{AuthMethod, Secret, Session, SessionKind};
use crate::protocol::{
    command_is_meatshell, command_matches_exe, looks_like_protocol_url, parse_url, redact_url,
    resolve_request, windows_command_value, ProtocolHandlerBackup, ProtocolScheme, ResolvedTarget,
};

fn saved(name: &str, kind: SessionKind, host: &str, port: u16, user: &str) -> Session {
    Session {
        name: name.into(),
        kind,
        host: host.into(),
        port,
        user: user.into(),
        password: Secret::new("saved-secret"),
        ..Session::new_empty()
    }
}

#[test]
fn parses_xshell_bare_and_wrapped_urls() {
    let r = parse_url("xshell://192.168.1.10").unwrap();
    assert_eq!(r.scheme, ProtocolScheme::Xshell);
    assert_eq!(r.kind, SessionKind::Ssh);
    assert_eq!(r.host, "192.168.1.10");
    assert_eq!(r.port, 22);
    assert!(r.user.is_empty());
    assert!(r.password.is_empty());
    assert!(!r.expand_sftp);

    let r = parse_url("xshell://root:pass@192.168.1.10:2222/").unwrap();
    assert_eq!(r.kind, SessionKind::Ssh);
    assert_eq!(r.user, "root");
    assert_eq!(r.password.as_str(), "pass");
    assert_eq!(r.host, "192.168.1.10");
    assert_eq!(r.port, 2222);

    let r = parse_url("xshell://ssh://ops@bastion.internal:2200").unwrap();
    assert_eq!(r.scheme, ProtocolScheme::Xshell);
    assert_eq!(r.kind, SessionKind::Ssh);
    assert_eq!(r.user, "ops");
    assert_eq!(r.host, "bastion.internal");
    assert_eq!(r.port, 2200);

    let r = parse_url("xshell://telnet://10.0.0.1:2323").unwrap();
    assert_eq!(r.scheme, ProtocolScheme::Xshell);
    assert_eq!(r.kind, SessionKind::Telnet);
    assert_eq!(r.host, "10.0.0.1");
    assert_eq!(r.port, 2323);

    let r = parse_url("xshell://sftp://root@files.lan/var/log").unwrap();
    assert_eq!(r.scheme, ProtocolScheme::Xshell);
    assert_eq!(r.kind, SessionKind::Ssh);
    assert!(r.expand_sftp);
    assert_eq!(r.initial_sftp_path.as_deref(), Some("/var/log"));

    let r = parse_url("xshell://ssh%3A%2F%2Froot%40host.example%3A2222").unwrap();
    assert_eq!(r.user, "root");
    assert_eq!(r.host, "host.example");
    assert_eq!(r.port, 2222);

    let r = parse_url("xshell:ssh://alice@10.0.0.9").unwrap();
    assert_eq!(r.user, "alice");
    assert_eq!(r.host, "10.0.0.9");
    assert_eq!(r.port, 22);
}

#[test]
fn parses_ssh_telnet_and_sftp_urls() {
    let r = parse_url("SSH://ubuntu@10.1.2.3:22022").unwrap();
    assert_eq!(r.scheme, ProtocolScheme::Ssh);
    assert_eq!(r.kind, SessionKind::Ssh);
    assert_eq!(r.user, "ubuntu");
    assert_eq!(r.host, "10.1.2.3");
    assert_eq!(r.port, 22022);

    let r = parse_url("telnet://192.168.50.1").unwrap();
    assert_eq!(r.scheme, ProtocolScheme::Telnet);
    assert_eq!(r.kind, SessionKind::Telnet);
    assert_eq!(r.port, 23);

    let r = parse_url("sftp://deploy@prod.lan:2222/srv/app%20logs/").unwrap();
    assert_eq!(r.scheme, ProtocolScheme::Sftp);
    assert_eq!(r.kind, SessionKind::Ssh);
    assert!(r.expand_sftp);
    assert_eq!(r.initial_sftp_path.as_deref(), Some("/srv/app logs"));

    // Browser-appended trailing slash opens SFTP home directory (None).
    let r = parse_url("sftp://deploy@prod.lan/").unwrap();
    assert!(r.expand_sftp);
    assert_eq!(r.initial_sftp_path, None);
}

#[test]
fn handles_special_passwords_jumpserver_users_ipv6_and_query_params() {
    // Unencoded '@', ':', '#' inside password
    let r = parse_url("ssh://root:p@ss:1#2@10.0.0.1:22").unwrap();
    assert_eq!(r.user, "root");
    assert_eq!(r.password.as_str(), "p@ss:1#2");
    assert_eq!(r.host, "10.0.0.1");
    assert_eq!(r.port, 22);

    // JumpServer multi-'@' username
    let r = parse_url("ssh://alice@10.0.0.5@jump.corp.com:2222").unwrap();
    assert_eq!(r.user, "alice@10.0.0.5");
    assert_eq!(r.host, "jump.corp.com");
    assert_eq!(r.port, 2222);

    // IPv6 literal with and without port
    let r = parse_url("ssh://root@[2001:db8::1]:2222").unwrap();
    assert_eq!(r.host, "2001:db8::1");
    assert_eq!(r.port, 2222);

    let r = parse_url("ssh://[fe80::1]").unwrap();
    assert_eq!(r.host, "fe80::1");
    assert_eq!(r.port, 22);

    // Query parameter fallback
    let r = parse_url("xshell://?host=10.0.0.1&port=2222&user=ops&pass=sec%2Bret").unwrap();
    assert_eq!(r.host, "10.0.0.1");
    assert_eq!(r.port, 2222);
    assert_eq!(r.user, "ops");
    assert_eq!(r.password.as_str(), "sec+ret");
}

#[test]
fn rejects_invalid_or_unsupported_urls() {
    assert!(!looks_like_protocol_url("https://example.com"));
    assert!(looks_like_protocol_url("  \"XSHELL://10.0.0.1\"  "));
    assert!(parse_url("").is_err());
    assert!(parse_url("http://10.0.0.1").is_err());
    assert!(parse_url("ssh://").is_err());
    assert!(parse_url("ssh://host:0").is_err());
    assert!(parse_url("ssh://host:99999").is_err());
    assert!(parse_url("ssh://[::1").is_err());
}

#[test]
fn redacts_passwords_in_urls() {
    assert_eq!(
        redact_url("ssh://root:my$ecret@10.0.0.1:22"),
        "ssh://root:***@10.0.0.1:22"
    );
    assert_eq!(
        redact_url("xshell://ssh://alice:s3cr@t@host.lan:2222"),
        "xshell://ssh://alice:***@host.lan:2222"
    );
    assert_eq!(
        redact_url("xshell://?host=10.0.0.1&user=ops&password=abc"),
        "xshell://?host=10.0.0.1&user=ops&password=***"
    );
    assert_eq!(
        redact_url("ssh://root@10.0.0.1:22"),
        "ssh://root@10.0.0.1:22"
    );
}

#[test]
fn resolves_saved_vs_adhoc_sessions_safely() {
    let s1 = saved("prod-root", SessionKind::Ssh, "10.0.0.5", 22, "root");
    let s2 = saved("prod-ops", SessionKind::Ssh, "10.0.0.5", 22, "ops");
    let unique = saved("staging", SessionKind::Ssh, "10.0.0.6", 2222, "deploy");
    let store = [s1.clone(), s2.clone(), unique.clone()];

    // Exact match without password/key -> reuse saved session.
    let req = parse_url("ssh://ops@10.0.0.5").unwrap();
    match resolve_request(&req, &store) {
        ResolvedTarget::Saved { session, .. } => assert_eq!(session.id, s2.id),
        other => panic!("expected saved session, got {other:?}"),
    }

    // URL carries password -> do NOT reuse saved session.
    let req = parse_url("ssh://ops:override@10.0.0.5").unwrap();
    match resolve_request(&req, &store) {
        ResolvedTarget::Adhoc { session, .. } => {
            assert_eq!(session.password.as_str(), "override");
            assert_ne!(session.id, s2.id);
        }
        other => panic!("expected adhoc session, got {other:?}"),
    }

    // URL carries private key -> do NOT reuse saved session.
    let mut req = parse_url("ssh://ops@10.0.0.5").unwrap();
    req.key_path = "/tmp/id_ed25519".into();
    match resolve_request(&req, &store) {
        ResolvedTarget::Adhoc { session, .. } => {
            assert_eq!(session.auth, AuthMethod::Key);
            assert_eq!(session.private_key_path, "/tmp/id_ed25519");
        }
        other => panic!("expected adhoc session, got {other:?}"),
    }

    // Empty user with multiple candidates on same host:port -> do NOT guess.
    let req = parse_url("ssh://10.0.0.5").unwrap();
    match resolve_request(&req, &store) {
        ResolvedTarget::Adhoc { session, .. } => assert!(session.user.is_empty()),
        other => panic!("expected adhoc session, got {other:?}"),
    }

    // Empty user with single unambiguous match -> reuse saved session.
    let req = parse_url("sftp://10.0.0.6:2222/var/www").unwrap();
    match resolve_request(&req, &store) {
        ResolvedTarget::Saved {
            session,
            expand_sftp,
            initial_sftp_path,
        } => {
            assert_eq!(session.id, unique.id);
            assert!(expand_sftp);
            assert_eq!(initial_sftp_path.as_deref(), Some("/var/www"));
        }
        other => panic!("expected saved session, got {other:?}"),
    }
}

#[test]
fn registration_command_helpers_and_backup_serde() {
    let exe = Path::new(r"\\?\C:\Program Files\meatshell\meatshell.exe");
    let cmd = windows_command_value(exe);
    assert_eq!(cmd, r#""C:\Program Files\meatshell\meatshell.exe" -url "%1""#);
    assert!(command_matches_exe(&cmd, exe));
    assert!(command_is_meatshell(&cmd));
    assert!(!command_is_meatshell(
        r#""C:\Program Files\NetSarang\Xshell 8\Xshell.exe" -url "%1""#
    ));

    let backup = ProtocolHandlerBackup {
        existed: true,
        default_value: Some("URL:Xshell Protocol".into()),
        has_url_protocol: true,
        url_protocol_value: Some(String::new()),
        default_icon: Some(r#""C:\Xshell.exe",0"#.into()),
        command: Some(r#""C:\Xshell.exe" -url "%1""#.into()),
    };
    let json = serde_json::to_string(&backup).unwrap();
    let decoded: ProtocolHandlerBackup = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, backup);
}
