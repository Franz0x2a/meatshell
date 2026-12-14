use crate::config::{AuthMethod, Session, SessionKind};

use super::{ProtocolRequest, ResolvedTarget};

fn default_port_for(kind: SessionKind) -> u16 {
    match kind {
        SessionKind::Telnet => 23,
        _ => 22,
    }
}

fn adhoc_session_name(req: &ProtocolRequest) -> String {
    let mut name = if req.user.is_empty() {
        req.host.clone()
    } else {
        format!("{}@{}", req.user, req.host)
    };
    if req.port != default_port_for(req.kind) {
        name.push_str(&format!(":{}", req.port));
    }
    name
}

/// Resolve a parsed protocol URL against saved sessions.
///
/// Only reuses a saved session when the URL brings neither a password nor a
/// private key path:
/// - If `req.user` is non-empty, picks the first saved session matching
///   `(kind, host, port, user)`.
/// - If `req.user` is empty, reuses only when there is a single unambiguous
///   saved session matching `(kind, host, port)`.
pub(crate) fn resolve_request(req: &ProtocolRequest, saved: &[Session]) -> ResolvedTarget {
    if req.password.is_empty() && req.key_path.is_empty() {
        let candidates: Vec<&Session> = saved
            .iter()
            .filter(|s| {
                s.kind == req.kind
                    && s.host.eq_ignore_ascii_case(&req.host)
                    && s.port == req.port
            })
            .collect();

        let matched = if !req.user.is_empty() {
            candidates.into_iter().find(|s| s.user == req.user)
        } else if candidates.len() == 1 {
            candidates.into_iter().next()
        } else {
            None
        };

        if let Some(session) = matched {
            return ResolvedTarget::Saved {
                session: session.clone(),
                expand_sftp: req.expand_sftp,
                initial_sftp_path: req.initial_sftp_path.clone(),
            };
        }
    }

    let auth = if !req.key_path.is_empty() {
        AuthMethod::Key
    } else {
        AuthMethod::Password
    };

    let session = Session {
        name: adhoc_session_name(req),
        host: req.host.clone(),
        port: req.port,
        user: req.user.clone(),
        auth,
        password: req.password.clone(),
        private_key_path: req.key_path.clone(),
        kind: req.kind,
        ..Session::new_empty()
    };

    ResolvedTarget::Adhoc {
        session,
        expand_sftp: req.expand_sftp,
        initial_sftp_path: req.initial_sftp_path.clone(),
    }
}
