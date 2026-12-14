use std::sync::Arc;
use tokio_util::sync::CancellationToken;

use crate::ssh::ProgressCallback;

use super::super::jobs::AutomationRuntime;

/// Entry point invoking the shared MeatShell automation capabilities.
///
/// MCP applies persisted permission gates because an external agent initiates
/// calls. CLI commands are explicit local user actions and therefore do not
/// depend on whether the MCP server itself is enabled.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Frontend {
    Mcp { allow_config_import: bool },
    Cli,
}

impl Frontend {
    pub(crate) fn is_mcp(self) -> bool {
        matches!(self, Self::Mcp { .. })
    }

    pub(crate) fn allows_config_import(self) -> bool {
        matches!(
            self,
            Self::Cli
                | Self::Mcp {
                    allow_config_import: true
                }
        )
    }
}

/// Per-call execution context passed by CLI or MCP adapters into automation tools.
pub(crate) struct CallContext {
    pub(crate) frontend: Frontend,
    pub(crate) runtime: Option<Arc<AutomationRuntime>>,
    pub(crate) owner: Option<String>,
    pub(crate) session_cancel: Option<CancellationToken>,
    pub(crate) progress: Option<ProgressCallback>,
}

impl CallContext {
    pub(crate) fn simple(frontend: Frontend) -> Self {
        Self {
            frontend,
            runtime: None,
            owner: None,
            session_cancel: None,
            progress: None,
        }
    }
}
