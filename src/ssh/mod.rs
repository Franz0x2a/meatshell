#[path = "struct/mod.rs"]
mod structs;
#[path = "impls/agent.rs"]
pub(crate) mod agent;
#[path = "impls/connection.rs"]
mod connection;
#[path = "impls/cwd.rs"]
mod cwd;
#[path = "impls/pool.rs"]
mod pool;
pub(crate) use connection::{
    disconnect_ssh, inherit_automation_cancellation, network_stage, with_automation_cancellation,
    HandshakeHandler, HostKeyWait,
};
pub(crate) use pool::SshPool;
#[path = "impls/known_hosts.rs"]
pub(crate) mod known_hosts;
#[path = "impls/ppk.rs"]
pub(crate) mod ppk;
#[path = "impls/proxy.rs"]
pub(crate) mod proxy;
#[path = "impls/ssh.rs"]
mod ssh;
#[path = "impls/ssh_config.rs"]
pub(crate) mod ssh_config;
#[path = "impls/ssh_cli.rs"]
pub(crate) mod ssh_cli;

pub(crate) use ssh::*;
pub(crate) use structs::*;
