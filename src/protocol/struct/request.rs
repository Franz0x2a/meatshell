use serde::{Deserialize, Serialize};

use crate::config::{Secret, Session, SessionKind};

/// Supported URL protocol schemes for browser-to-client handoff.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProtocolScheme {
    Xshell,
    Ssh,
    Telnet,
    Sftp,
}

impl ProtocolScheme {
    pub const ALL: [ProtocolScheme; 4] = [
        Self::Xshell,
        Self::Ssh,
        Self::Telnet,
        Self::Sftp,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Xshell => "xshell",
            Self::Ssh => "ssh",
            Self::Telnet => "telnet",
            Self::Sftp => "sftp",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "xshell" => Some(Self::Xshell),
            "ssh" => Some(Self::Ssh),
            "telnet" => Some(Self::Telnet),
            "sftp" => Some(Self::Sftp),
            _ => None,
        }
    }
}

/// Parsed connection request extracted from a protocol URL.
#[derive(Debug, Clone)]
pub struct ProtocolRequest {
    pub scheme: ProtocolScheme,
    pub kind: SessionKind,
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: Secret,
    pub key_path: String,
    pub initial_sftp_path: Option<String>,
    pub expand_sftp: bool,
}

/// Resolution result against the user's saved session store.
#[derive(Debug, Clone)]
pub enum ResolvedTarget {
    Saved {
        session: Session,
        expand_sftp: bool,
        initial_sftp_path: Option<String>,
    },
    Adhoc {
        session: Session,
        expand_sftp: bool,
        initial_sftp_path: Option<String>,
    },
}

/// Snapshot of a prior OS protocol handler before MeatShell took over, used
/// to restore Xshell or any previous handler on unregister.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ProtocolHandlerBackup {
    pub existed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_value: Option<String>,
    #[serde(default)]
    pub has_url_protocol: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url_protocol_value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_icon: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
}

/// Current OS registration state for a protocol scheme.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistrationStatus {
    RegisteredCurrent,
    RegisteredStale(String),
    NotRegistered,
}
