use crate::config::{Secret, SessionKind};

use super::{ProtocolRequest, ProtocolScheme};

/// Trim surrounding whitespace and matching quotes from a CLI URL argument.
fn clean_raw_arg(raw: &str) -> &str {
    let s = raw.trim();
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

fn starts_with_ignore_ascii_case(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix)
}

fn strip_prefix_ignore_ascii_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    starts_with_ignore_ascii_case(s, prefix).then(|| &s[prefix.len()..])
}

/// Fast check for positional command-line arguments that look like a supported
/// protocol URL.
pub(crate) fn looks_like_protocol_url(arg: &str) -> bool {
    let s = clean_raw_arg(arg);
    ["xshell://", "xshell:", "ssh://", "telnet://", "sftp://"]
        .iter()
        .any(|p| starts_with_ignore_ascii_case(s, p))
}

/// Percent-decode a UTF-8 string without treating `+` as space (passwords and
/// paths often contain literal `+`). Invalid `%` sequences stay literal.
fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Redact any embedded password or `pass=`/`password=` query value before
/// logging or showing an error message.
pub(crate) fn redact_url(raw: &str) -> String {
    let cleaned = clean_raw_arg(raw);
    let Some(scheme_pos) = cleaned.find("://") else {
        return redact_query_only(cleaned);
    };
    let scheme = &cleaned[..scheme_pos + 3];
    let rest = &cleaned[scheme_pos + 3..];

    // Handle wrapped `xshell://ssh://...` or `xshell://telnet://...` recursively.
    if scheme.eq_ignore_ascii_case("xshell://")
        && (starts_with_ignore_ascii_case(rest, "ssh://")
            || starts_with_ignore_ascii_case(rest, "telnet://")
            || starts_with_ignore_ascii_case(rest, "sftp://")
            || starts_with_ignore_ascii_case(rest, "ssh%3a")
            || starts_with_ignore_ascii_case(rest, "telnet%3a")
            || starts_with_ignore_ascii_case(rest, "sftp%3a"))
    {
        return format!("{scheme}{}", redact_url(&percent_decode(rest)));
    }

    let (auth_part, tail) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    let masked_auth = if let Some((userinfo, host_and_more)) = auth_part.rsplit_once('@') {
        if let Some((user, _pass)) = userinfo.split_once(':') {
            format!("{user}:***@{}", redact_query_only(host_and_more))
        } else {
            format!("{userinfo}@{}", redact_query_only(host_and_more))
        }
    } else {
        redact_query_only(auth_part)
    };
    format!("{scheme}{masked_auth}{}", redact_query_only(tail))
}

fn redact_query_only(s: &str) -> String {
    let Some(q_idx) = s.find('?') else {
        return s.to_string();
    };
    let prefix = &s[..q_idx + 1];
    let (query, frag) = match s[q_idx + 1..].find('#') {
        Some(f_idx) => (&s[q_idx + 1..q_idx + 1 + f_idx], &s[q_idx + 1 + f_idx..]),
        None => (&s[q_idx + 1..], ""),
    };
    let masked: Vec<String> = query
        .split('&')
        .map(|pair| match pair.split_once('=') {
            Some((k, _))
                if k.eq_ignore_ascii_case("pass") || k.eq_ignore_ascii_case("password") =>
            {
                format!("{k}=***")
            }
            _ => pair.to_string(),
        })
        .collect();
    format!("{prefix}{}{frag}", masked.join("&"))
}

fn parse_port(raw: &str) -> Result<u16, String> {
    let trimmed = raw.trim();
    match trimmed.parse::<u16>() {
        Ok(p) if p > 0 => Ok(p),
        _ => Err(format!("invalid port: {trimmed}")),
    }
}

fn parse_host_port(host_port_raw: &str, default_port: u16) -> Result<(String, Option<u16>), String> {
    let raw = host_port_raw.trim();
    if raw.is_empty() {
        return Ok((String::new(), None));
    }
    if let Some(after_bracket) = raw.strip_prefix('[') {
        let (host, tail) = after_bracket
            .split_once(']')
            .ok_or_else(|| "unclosed IPv6 host literal".to_string())?;
        let port = if let Some(p) = tail.strip_prefix(':') {
            if p.is_empty() {
                None
            } else {
                Some(parse_port(p)?)
            }
        } else if tail.is_empty() {
            None
        } else {
            return Err(format!("unexpected trailing characters after host: {tail}"));
        };
        return Ok((percent_decode(host), port));
    }
    if raw.matches(':').count() == 1 {
        let (h, p) = raw.split_once(':').unwrap();
        let port = if p.trim().is_empty() {
            Some(default_port)
        } else {
            Some(parse_port(p)?)
        };
        return Ok((percent_decode(h), port));
    }
    Ok((percent_decode(raw), None))
}

fn parse_query_params(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter(|part| !part.is_empty())
        .map(|part| match part.split_once('=') {
            Some((k, v)) => (percent_decode(k).to_ascii_lowercase(), percent_decode(v)),
            None => (percent_decode(part).to_ascii_lowercase(), String::new()),
        })
        .collect()
}

fn parse_body(
    scheme: ProtocolScheme,
    kind: SessionKind,
    default_port: u16,
    expand_sftp: bool,
    body: &str,
) -> Result<ProtocolRequest, String> {
    let (authority_part, path_and_query_opt) = match body.find('/') {
        Some(idx) => (&body[..idx], Some(&body[idx + 1..])),
        None => (body, None),
    };

    let (user_raw, pass_raw_opt, host_and_query_raw) =
        if let Some((userinfo, rest)) = authority_part.rsplit_once('@') {
            match userinfo.split_once(':') {
                Some((u, p)) => (u, Some(p), rest),
                None => (userinfo, None, rest),
            }
        } else {
            ("", None, authority_part)
        };

    // Strip fragment from authority-side query if there is no `/path`.
    let host_no_frag = host_and_query_raw
        .split_once('#')
        .map(|(h, _)| h)
        .unwrap_or(host_and_query_raw);
    let (host_port_raw, auth_query_opt) = match host_no_frag.split_once('?') {
        Some((hp, q)) => (hp, Some(q)),
        None => (host_no_frag, None),
    };

    let (path_raw, path_query_opt) = match path_and_query_opt {
        Some(tail) => {
            let tail_no_frag = tail.split_once('#').map(|(t, _)| t).unwrap_or(tail);
            match tail_no_frag.split_once('?') {
                Some((p, q)) => (p, Some(q)),
                None => (tail_no_frag, None),
            }
        }
        None => ("", None),
    };

    let (mut host, mut port_opt) = parse_host_port(host_port_raw, default_port)?;
    let mut user = percent_decode(user_raw);
    let mut password_str = pass_raw_opt.map(percent_decode).unwrap_or_default();
    let mut query_path = String::new();

    for q in [auth_query_opt, path_query_opt].into_iter().flatten() {
        for (k, v) in parse_query_params(q) {
            match k.as_str() {
                "host" if host.is_empty() => host = v,
                "port" if port_opt.is_none() && !v.trim().is_empty() => {
                    port_opt = Some(parse_port(&v)?);
                }
                "user" | "username" if user.is_empty() => user = v,
                "pass" | "password" if password_str.is_empty() => password_str = v,
                "path" if query_path.is_empty() => query_path = v,
                _ => {}
            }
        }
    }

    let host = host.trim().to_string();
    if host.is_empty() || host.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("missing or invalid host in protocol URL".to_string());
    }

    let initial_sftp_path = if expand_sftp {
        let trimmed = path_raw.trim_matches('/');
        if !trimmed.is_empty() {
            let decoded = percent_decode(trimmed);
            let normalized = decoded.trim_matches('/');
            if normalized.is_empty() {
                None
            } else {
                Some(format!("/{normalized}"))
            }
        } else {
            let qp = query_path.trim().trim_matches('/');
            if qp.is_empty() {
                None
            } else {
                Some(format!("/{qp}"))
            }
        }
    } else {
        None
    };

    Ok(ProtocolRequest {
        scheme,
        kind,
        host,
        port: port_opt.unwrap_or(default_port),
        user,
        password: Secret::new(password_str),
        key_path: String::new(),
        initial_sftp_path,
        expand_sftp,
    })
}

/// Parse an `xshell://`, `ssh://`, `telnet://`, or `sftp://` URL into a
/// [`ProtocolRequest`].
pub(crate) fn parse_url(raw: &str) -> Result<ProtocolRequest, String> {
    let cleaned = clean_raw_arg(raw);
    if cleaned.is_empty() {
        return Err("empty protocol URL".to_string());
    }

    if let Some(payload) = strip_prefix_ignore_ascii_case(cleaned, "xshell://")
        .or_else(|| strip_prefix_ignore_ascii_case(cleaned, "xshell:"))
    {
        let decoded_if_wrapped = if starts_with_ignore_ascii_case(payload, "ssh%3a")
            || starts_with_ignore_ascii_case(payload, "telnet%3a")
            || starts_with_ignore_ascii_case(payload, "sftp%3a")
        {
            percent_decode(payload)
        } else {
            payload.to_string()
        };
        let inner = decoded_if_wrapped.trim();
        if let Some(rest) = strip_prefix_ignore_ascii_case(inner, "ssh://")
            .or_else(|| strip_prefix_ignore_ascii_case(inner, "ssh:/"))
        {
            return parse_body(ProtocolScheme::Xshell, SessionKind::Ssh, 22, false, rest.trim_start_matches('/'));
        }
        if let Some(rest) = strip_prefix_ignore_ascii_case(inner, "telnet://")
            .or_else(|| strip_prefix_ignore_ascii_case(inner, "telnet:/"))
        {
            return parse_body(
                ProtocolScheme::Xshell,
                SessionKind::Telnet,
                23,
                false,
                rest.trim_start_matches('/'),
            );
        }
        if let Some(rest) = strip_prefix_ignore_ascii_case(inner, "sftp://")
            .or_else(|| strip_prefix_ignore_ascii_case(inner, "sftp:/"))
        {
            return parse_body(ProtocolScheme::Xshell, SessionKind::Ssh, 22, true, rest.trim_start_matches('/'));
        }
        return parse_body(ProtocolScheme::Xshell, SessionKind::Ssh, 22, false, inner.trim_start_matches('/'));
    }

    if let Some(rest) = strip_prefix_ignore_ascii_case(cleaned, "ssh://") {
        return parse_body(ProtocolScheme::Ssh, SessionKind::Ssh, 22, false, rest);
    }
    if let Some(rest) = strip_prefix_ignore_ascii_case(cleaned, "telnet://") {
        return parse_body(ProtocolScheme::Telnet, SessionKind::Telnet, 23, false, rest);
    }
    if let Some(rest) = strip_prefix_ignore_ascii_case(cleaned, "sftp://") {
        return parse_body(ProtocolScheme::Sftp, SessionKind::Ssh, 22, true, rest);
    }

    Err(format!("unsupported protocol URL: {}", redact_url(cleaned)))
}
