#[cfg(test)]
#[path = "../../tests/app/window_management/launch_intent.rs"]
mod launch_intent_tests;

/// One protocol URL to open, optionally paired with an explicit `-i` identity
/// key path from Xshell-compatible command-line flags.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LaunchUrl {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_path: Option<String>,
}

/// What this process launch is supposed to do, parsed from argv before any
/// window exists. `--new-window` is issued by the OS entry points (Windows
/// jump list, macOS dock menu, Linux desktop action); protocol URLs arrive
/// from browser handlers (`-url`, `--open-url`, or bare `xshell://`/`ssh://`/
/// `telnet://`/`sftp://` args) and are forwarded over the single-instance
/// socket when a primary instance is already running.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LaunchIntent {
    pub new_window: bool,
    pub open_urls: Vec<LaunchUrl>,
}

pub fn parse(args: &[String]) -> LaunchIntent {
    let mut intent = LaunchIntent::default();
    let mut shared_key_path: Option<String> = None;

    let mut it = args.iter().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--new-window" | "-newwin" => intent.new_window = true,
            "-newtab" => {}
            "-url" | "--url" | "--open-url" => {
                if let Some(u) = it.next() {
                    let trimmed = u.trim();
                    if !trimmed.is_empty() {
                        intent.open_urls.push(LaunchUrl {
                            url: trimmed.to_string(),
                            key_path: shared_key_path.clone(),
                        });
                    }
                }
            }
            "-i" => {
                if let Some(path) = it.next() {
                    let trimmed = path.trim();
                    if !trimmed.is_empty() {
                        shared_key_path = Some(trimmed.to_string());
                    }
                }
            }
            _ => {
                if let Some(val) = arg
                    .strip_prefix("--url=")
                    .or_else(|| arg.strip_prefix("--open-url="))
                    .or_else(|| arg.strip_prefix("-url="))
                {
                    let trimmed = val.trim();
                    if !trimmed.is_empty() {
                        intent.open_urls.push(LaunchUrl {
                            url: trimmed.to_string(),
                            key_path: shared_key_path.clone(),
                        });
                    }
                } else if crate::protocol::looks_like_protocol_url(arg) {
                    intent.open_urls.push(LaunchUrl {
                        url: arg.trim().to_string(),
                        key_path: shared_key_path.clone(),
                    });
                }
            }
        }
    }

    if let Some(kp) = shared_key_path {
        for item in &mut intent.open_urls {
            if item.key_path.is_none() {
                item.key_path = Some(kp.clone());
            }
        }
    }

    intent
}
