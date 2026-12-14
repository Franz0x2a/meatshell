#[path = "struct/request.rs"]
mod request;

#[path = "impls/parse.rs"]
mod parse;

#[path = "impls/resolve.rs"]
mod resolve;

#[path = "impls/register.rs"]
mod register;

#[cfg(test)]
#[path = "impls/parse_tests.rs"]
mod parse_tests;

pub(crate) use parse::{looks_like_protocol_url, parse_url, redact_url};
#[cfg_attr(not(test), allow(unused_imports))]
pub(crate) use register::{
    command_is_meatshell, command_matches_exe, register_scheme, registration_status,
    unregister_scheme, windows_command_value,
};
pub(crate) use request::{
    ProtocolHandlerBackup, ProtocolRequest, ProtocolScheme, RegistrationStatus, ResolvedTarget,
};
pub(crate) use resolve::resolve_request;
