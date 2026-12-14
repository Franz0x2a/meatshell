//! Process-scoped SSH connection pool for automation (MCP).
//!
//! Reuses authenticated SSH sessions (including jump chains) across commands so
//! repeated or concurrent `run_command` calls multiplex exec channels over an
//! existing transport instead of redoing TCP/proxy/jump handshakes every time.
//!
//! Security invariants:
//! - Callers must enforce MCP permission and session-visibility checks before
//!   consulting the pool.
//! - Cache keys hash every connection/auth field of the target and every jump
//!   hop, `ALL_PROXY`, keepalive settings, private key files, and `known_hosts`
//!   bytes, so any credential, route, or host-trust change misses the cache and
//!   re-verifies from scratch.
//! - Connections are isolated by owner scope (e.g. HTTP MCP session id).

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, UNIX_EPOCH};

use anyhow::Result;
use russh::{client::Msg, Channel};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

use crate::config::Session;

use super::connection::{network_stage, with_owned_transports, OwnedTransportGroup};
use super::ssh::{connect_authenticated_route, keepalive_snapshot, AuthenticatedRoute};

const MAX_POOLED_CONNECTIONS: usize = 32;
const IDLE_TTL: Duration = Duration::from_secs(180);
const MAX_KEY_FILE_HASH_BYTES: u64 = 256 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct PoolKey {
    owner: String,
    fingerprint: [u8; 32],
}

/// An authenticated SSH route held alive for channel multiplexing.
///
/// Dropping the last `Arc<PooledConnection>` drops `_transport_guard`, which
/// cancels any lingering underlying transport streams if not already closed.
pub(crate) struct PooledConnection {
    route: AuthenticatedRoute,
    _transport_guard: OwnedTransportGroup,
}

impl PooledConnection {
    pub(crate) fn is_closed(&self) -> bool {
        self.route.is_closed()
    }

    pub(crate) async fn open_session_channel(&self) -> Result<Channel<Msg>> {
        self.route.open_session_channel().await
    }

    pub(crate) async fn disconnect(&self, reason: &str) {
        self.route.disconnect(reason).await;
    }
}

struct PoolEntry {
    conn: Arc<PooledConnection>,
    last_used: Instant,
}

/// Shared pool of authenticated SSH connections for MCP automation.
pub(crate) struct SshPool {
    entries: Mutex<HashMap<PoolKey, PoolEntry>>,
}

impl Default for SshPool {
    fn default() -> Self {
        Self::new()
    }
}

impl SshPool {
    pub(crate) fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Open and start an exec channel for `command`, reusing a live pooled SSH
    /// connection when available.
    ///
    /// If opening or executing on a reused connection fails (for example due to
    /// an idle NAT drop, server restart, or `MaxSessions` channel limit), the
    /// pool transparently establishes a fresh connection once.
    pub(crate) async fn open_exec_channel(
        &self,
        owner: Option<&str>,
        session: &Session,
        jump: &[Session],
        command: &str,
    ) -> Result<(Arc<PooledConnection>, Channel<Msg>, bool)> {
        let key = PoolKey {
            owner: owner.unwrap_or_default().to_string(),
            fingerprint: fingerprint_route(session, jump),
        };

        if let Some(existing) = self.get_live(&key).await {
            match open_and_exec(&existing, command).await {
                Ok(channel) => return Ok((existing, channel, true)),
                Err(first_err) => {
                    tracing::debug!(
                        session_id = %session.id,
                        closed = existing.is_closed(),
                        "pooled SSH channel open/exec failed; retrying on fresh connection: {first_err:#}"
                    );
                    let was_closed = existing.is_closed();
                    if was_closed {
                        self.evict_if_same(&key, &existing).await;
                    }
                    let fresh = connect_fresh(session, jump).await?;
                    let channel = open_and_exec(&fresh, command).await?;
                    // Store the fresh connection if the slot is empty or the
                    // prior connection died; if the prior connection is still
                    // open and busy (e.g. MaxSessions), keep it undisturbed and
                    // let this overflow connection close when the command ends.
                    if was_closed || existing.is_closed() {
                        self.insert_or_replace(key, fresh.clone()).await;
                    }
                    return Ok((fresh, channel, false));
                }
            }
        }

        let fresh = connect_fresh(session, jump).await?;
        let channel = open_and_exec(&fresh, command).await?;
        self.insert_or_replace(key, fresh.clone()).await;
        Ok((fresh, channel, false))
    }

    async fn get_live(&self, key: &PoolKey) -> Option<Arc<PooledConnection>> {
        let mut stale = Vec::new();
        let found = {
            let mut entries = self.entries.lock().await;
            let now = Instant::now();
            entries.retain(|k, entry| {
                let expired = Arc::strong_count(&entry.conn) == 1
                    && now.saturating_duration_since(entry.last_used) > IDLE_TTL;
                if entry.conn.is_closed() || (expired && k != key) {
                    stale.push(entry.conn.clone());
                    false
                } else {
                    true
                }
            });
            if let Some(entry) = entries.get_mut(key) {
                if !entry.conn.is_closed() {
                    entry.last_used = now;
                    Some(entry.conn.clone())
                } else {
                    if let Some(removed) = entries.remove(key) {
                        stale.push(removed.conn);
                    }
                    None
                }
            } else {
                None
            }
        };
        disconnect_all_background(stale, "pool idle/closed eviction");
        found
    }

    async fn evict_if_same(&self, key: &PoolKey, target: &Arc<PooledConnection>) {
        let removed = {
            let mut entries = self.entries.lock().await;
            let matches = entries
                .get(key)
                .is_some_and(|entry| Arc::ptr_eq(&entry.conn, target));
            if matches {
                entries.remove(key).map(|entry| entry.conn)
            } else {
                None
            }
        };
        if let Some(conn) = removed {
            disconnect_all_background(vec![conn], "pool stale connection eviction");
        }
    }

    async fn insert_or_replace(&self, key: PoolKey, conn: Arc<PooledConnection>) {
        let mut evicted = Vec::new();
        {
            let mut entries = self.entries.lock().await;
            let now = Instant::now();
            // Prune closed / expired entries first.
            entries.retain(|_, entry| {
                let expired = Arc::strong_count(&entry.conn) == 1
                    && now.saturating_duration_since(entry.last_used) > IDLE_TTL;
                if entry.conn.is_closed() || expired {
                    evicted.push(entry.conn.clone());
                    false
                } else {
                    true
                }
            });

            if let Some(old) = entries.insert(key.clone(), PoolEntry { conn, last_used: now }) {
                evicted.push(old.conn);
            }

            while entries.len() > MAX_POOLED_CONNECTIONS {
                // Prefer evicting the oldest idle entry; fall back to oldest overall.
                let victim = entries
                    .iter()
                    .filter(|(k, e)| *k != &key && Arc::strong_count(&e.conn) == 1)
                    .min_by_key(|(_, e)| e.last_used)
                    .or_else(|| {
                        entries
                            .iter()
                            .filter(|(k, _)| *k != &key)
                            .min_by_key(|(_, e)| e.last_used)
                    })
                    .map(|(k, _)| k.clone());
                let Some(victim_key) = victim else { break };
                if let Some(entry) = entries.remove(&victim_key) {
                    evicted.push(entry.conn);
                }
            }
        }
        disconnect_all_background(evicted, "pool capacity eviction");
    }

    /// Evict closed or idle connections past `IDLE_TTL`.
    pub(crate) async fn evict_expired(&self) {
        let mut stale = Vec::new();
        {
            let mut entries = self.entries.lock().await;
            let now = Instant::now();
            entries.retain(|_, entry| {
                let expired = Arc::strong_count(&entry.conn) == 1
                    && now.saturating_duration_since(entry.last_used) > IDLE_TTL;
                if entry.conn.is_closed() || expired {
                    stale.push(entry.conn.clone());
                    false
                } else {
                    true
                }
            });
        }
        disconnect_bounded(stale, "pool idle timeout").await;
    }

    /// Remove and close all pooled connections belonging to `owner`.
    pub(crate) async fn close_owner(&self, owner: &str) {
        let mut owned = Vec::new();
        {
            let mut entries = self.entries.lock().await;
            entries.retain(|key, entry| {
                if key.owner == owner {
                    owned.push(entry.conn.clone());
                    false
                } else {
                    true
                }
            });
        }
        disconnect_bounded(owned, "MCP session closed").await;
    }

    /// Drain and close every pooled connection within a bounded shutdown window.
    pub(crate) async fn shutdown(&self) {
        let all: Vec<Arc<PooledConnection>> = {
            let mut entries = self.entries.lock().await;
            entries.drain().map(|(_, entry)| entry.conn).collect()
        };
        disconnect_bounded(all, "MCP server shutdown").await;
    }
}

async fn connect_fresh(session: &Session, jump: &[Session]) -> Result<Arc<PooledConnection>> {
    // Establish the connection inside its own OwnedTransportGroup so:
    // - cancelling this request mid-handshake immediately closes its TCP socket
    // - once authenticated, ownership moves into PooledConnection and survives
    //   after the caller's outer automation cancellation scope exits.
    let (result, transport_guard) =
        with_owned_transports(Box::pin(connect_authenticated_route(session, jump))).await;
    let route = result?;
    Ok(Arc::new(PooledConnection {
        route,
        _transport_guard: transport_guard,
    }))
}

async fn open_and_exec(conn: &PooledConnection, command: &str) -> Result<Channel<Msg>> {
    let channel = conn.open_session_channel().await?;
    network_stage(
        "execute remote command",
        channel.exec(true, command.as_bytes()),
    )
    .await?;
    Ok(channel)
}

fn disconnect_all_background(conns: Vec<Arc<PooledConnection>>, reason: &'static str) {
    if conns.is_empty() {
        return;
    }
    tokio::spawn(async move {
        disconnect_bounded(conns, reason).await;
    });
}

async fn disconnect_bounded(conns: Vec<Arc<PooledConnection>>, reason: &'static str) {
    if conns.is_empty() {
        return;
    }
    let _ = tokio::time::timeout(Duration::from_secs(1), async {
        for conn in conns {
            // Only send SSH disconnect if no active command still holds this connection.
            if Arc::strong_count(&conn) == 1 {
                conn.disconnect(reason).await;
            }
        }
    })
    .await;
}

fn feed_bytes(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

fn feed_str(hasher: &mut Sha256, text: &str) {
    feed_bytes(hasher, text.as_bytes());
}

fn feed_file_fingerprint(hasher: &mut Sha256, path: &Path) {
    match std::fs::metadata(path) {
        Ok(meta) => {
            hasher.update([1u8]);
            hasher.update(meta.len().to_le_bytes());
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            hasher.update(mtime.to_le_bytes());
            if meta.len() <= MAX_KEY_FILE_HASH_BYTES {
                if let Ok(bytes) = std::fs::read(path) {
                    feed_bytes(hasher, &bytes);
                }
            }
        }
        Err(_) => hasher.update([0u8]),
    }
}

fn feed_session(hasher: &mut Sha256, session: &Session) {
    feed_str(hasher, &session.id);
    feed_str(hasher, &session.host);
    hasher.update(session.port.to_le_bytes());
    feed_str(hasher, &session.user);
    feed_str(hasher, session.auth.as_str());
    feed_str(hasher, session.password.as_str());
    feed_str(hasher, &session.private_key_path);
    feed_str(hasher, session.private_key_inline.as_str());
    feed_str(hasher, &session.proxy);
    let key_path = session.private_key_path.trim();
    if !key_path.is_empty() {
        feed_file_fingerprint(hasher, Path::new(key_path));
    }
}

pub(crate) fn fingerprint_route(session: &Session, jump: &[Session]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    feed_bytes(&mut hasher, b"meatshell-ssh-pool-v1");
    hasher.update(keepalive_snapshot().to_le_bytes());
    for var in ["ALL_PROXY", "all_proxy"] {
        match std::env::var(var) {
            Ok(val) => {
                hasher.update([1u8]);
                feed_str(&mut hasher, &val);
            }
            Err(_) => hasher.update([0u8]),
        }
    }
    let known_hosts = crate::config::data_dir().join("known_hosts");
    feed_file_fingerprint(&mut hasher, &known_hosts);
    feed_session(&mut hasher, session);
    hasher.update((jump.len() as u64).to_le_bytes());
    for hop in jump {
        feed_session(&mut hasher, hop);
    }
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Secret;

    fn sample_session(id: &str, host: &str) -> Session {
        let mut s = Session::new_empty();
        s.id = id.into();
        s.host = host.into();
        s.port = 22;
        s.user = "alice".into();
        s.password = Secret::new("pw1");
        s
    }

    #[test]
    fn fingerprint_changes_on_any_route_or_credential_change() {
        let base = sample_session("s1", "host-a.example");
        let f_base = fingerprint_route(&base, &[]);

        let mut diff_host = base.clone();
        diff_host.host = "host-b.example".into();
        assert_ne!(f_base, fingerprint_route(&diff_host, &[]));

        let mut diff_port = base.clone();
        diff_port.port = 2222;
        assert_ne!(f_base, fingerprint_route(&diff_port, &[]));

        let mut diff_pw = base.clone();
        diff_pw.password = Secret::new("pw2");
        assert_ne!(f_base, fingerprint_route(&diff_pw, &[]));

        let mut diff_proxy = base.clone();
        diff_proxy.proxy = "socks5://127.0.0.1:1080".into();
        assert_ne!(f_base, fingerprint_route(&diff_proxy, &[]));

        let hop1 = sample_session("j1", "jump1.example");
        let hop2 = sample_session("j2", "jump2.example");
        assert_ne!(f_base, fingerprint_route(&base, &[hop1.clone()]));
        assert_ne!(
            fingerprint_route(&base, &[hop1.clone(), hop2.clone()]),
            fingerprint_route(&base, &[hop2, hop1])
        );
    }

    #[test]
    fn pool_key_isolates_owners() {
        let s = sample_session("s1", "host.example");
        let fp = fingerprint_route(&s, &[]);
        let k1 = PoolKey {
            owner: "session-a".into(),
            fingerprint: fp,
        };
        let k2 = PoolKey {
            owner: "session-b".into(),
            fingerprint: fp,
        };
        assert_ne!(k1, k2);
    }
}
