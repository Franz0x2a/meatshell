use std::collections::HashMap;
use std::path::Path;

use super::{ProtocolHandlerBackup, ProtocolScheme, RegistrationStatus};

/// Format the Windows shell open command stored under
/// `HKCU\Software\Classes\<scheme>\shell\open\command`.
pub(crate) fn windows_command_value(exe: &Path) -> String {
    let exe_owned = exe.to_string_lossy();
    let exe_str = strip_win_verbatim(&exe_owned);
    format!("\"{exe_str}\" -url \"%1\"")
}

fn strip_win_verbatim(s: &str) -> &str {
    s.strip_prefix(r"\\?\").unwrap_or(s)
}

fn extract_exe_token(cmd: &str) -> Option<&str> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        let end = rest.find('"')?;
        Some(&rest[..end])
    } else {
        trimmed.split_whitespace().next()
    }
}

/// True when a registered command string invokes `exe`.
pub(crate) fn command_matches_exe(cmd: &str, exe: &Path) -> bool {
    let Some(token) = extract_exe_token(cmd) else {
        return false;
    };
    let token_clean = strip_win_verbatim(token);
    let exe_owned = exe.to_string_lossy();
    let exe_clean = strip_win_verbatim(&exe_owned);
    if cfg!(windows) {
        token_clean.eq_ignore_ascii_case(exe_clean)
    } else {
        token_clean == exe_clean
    }
}

/// True when a registered command string targets a MeatShell executable.
pub(crate) fn command_is_meatshell(cmd: &str) -> bool {
    let Some(token) = extract_exe_token(cmd) else {
        return false;
    };
    let name = Path::new(strip_win_verbatim(token))
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(token);
    name.eq_ignore_ascii_case("meatshell.exe") || name.eq_ignore_ascii_case("meatshell")
}

#[cfg(windows)]
mod platform {
    use std::collections::HashMap;
    use std::path::PathBuf;

    use windows::core::{HSTRING, PCWSTR};
    use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyW, RegDeleteTreeW, RegGetValueW, RegOpenKeyExW, RegSetValueExW,
        HKEY, HKEY_CURRENT_USER, KEY_READ, REG_SZ, RRF_RT_REG_SZ,
    };
    use windows::Win32::UI::Shell::{SHChangeNotify, SHCNE_ASSOCCHANGED, SHCNF_IDLIST};

    use super::{
        command_is_meatshell, command_matches_exe, windows_command_value, ProtocolHandlerBackup,
        ProtocolScheme, RegistrationStatus,
    };
    use crate::i18n::t;

    const MANAGED_VALUE: &str = "MeatShellManaged";

    fn current_exe() -> Option<PathBuf> {
        crate::config::installed_exe().or_else(|| std::env::current_exe().ok())
    }

    fn base_subkey(scheme: ProtocolScheme) -> String {
        format!("Software\\Classes\\{}", scheme.as_str())
    }

    fn to_wide_z(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn read_reg_sz(root: HKEY, subkey: &str, value_name: Option<&str>) -> Option<String> {
        let sub_h = HSTRING::from(subkey);
        let val_h = value_name.map(HSTRING::from);
        let val_ptr = val_h
            .as_ref()
            .map(|h| PCWSTR(h.as_ptr()))
            .unwrap_or(PCWSTR::null());

        let mut bytes: u32 = 0;
        let status = unsafe {
            RegGetValueW(
                root,
                PCWSTR(sub_h.as_ptr()),
                val_ptr,
                RRF_RT_REG_SZ,
                None,
                None,
                Some(&mut bytes),
            )
        };
        if status != ERROR_SUCCESS {
            return None;
        }
        let len_u16 = (bytes as usize / 2).max(1);
        let mut buf = vec![0u16; len_u16];
        let mut actual_bytes = (buf.len() * 2) as u32;
        let status = unsafe {
            RegGetValueW(
                root,
                PCWSTR(sub_h.as_ptr()),
                val_ptr,
                RRF_RT_REG_SZ,
                None,
                Some(buf.as_mut_ptr().cast()),
                Some(&mut actual_bytes),
            )
        };
        if status != ERROR_SUCCESS {
            return None;
        }
        let end = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
        String::from_utf16(&buf[..end]).ok()
    }

    fn key_exists(root: HKEY, subkey: &str) -> bool {
        let sub_h = HSTRING::from(subkey);
        let mut hkey = HKEY::default();
        let status = unsafe {
            RegOpenKeyExW(
                root,
                PCWSTR(sub_h.as_ptr()),
                0,
                KEY_READ,
                &mut hkey,
            )
        };
        if status == ERROR_SUCCESS {
            unsafe {
                let _ = RegCloseKey(hkey);
            }
            true
        } else {
            false
        }
    }

    fn write_reg_sz(subkey: &str, value_name: Option<&str>, data: &str) -> Result<(), String> {
        let sub_h = HSTRING::from(subkey);
        let mut hkey = HKEY::default();
        let status = unsafe { RegCreateKeyW(HKEY_CURRENT_USER, PCWSTR(sub_h.as_ptr()), &mut hkey) };
        if status != ERROR_SUCCESS {
            return Err(format!("RegCreateKeyW({subkey}) failed: {:?}", status));
        }

        let val_h = value_name.map(HSTRING::from);
        let val_ptr = val_h
            .as_ref()
            .map(|h| PCWSTR(h.as_ptr()))
            .unwrap_or(PCWSTR::null());
        let wide = to_wide_z(data);
        let bytes = unsafe {
            std::slice::from_raw_parts(wide.as_ptr().cast::<u8>(), wide.len() * 2)
        };
        let write_status = unsafe { RegSetValueExW(hkey, val_ptr, 0, REG_SZ, Some(bytes)) };
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        if write_status != ERROR_SUCCESS {
            return Err(format!(
                "RegSetValueExW({subkey}) failed: {:?}",
                write_status
            ));
        }
        Ok(())
    }

    fn delete_reg_tree(subkey: &str) -> Result<(), String> {
        let sub_h = HSTRING::from(subkey);
        let status = unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, PCWSTR(sub_h.as_ptr())) };
        if status != ERROR_SUCCESS && status != ERROR_FILE_NOT_FOUND {
            return Err(format!("RegDeleteTreeW({subkey}) failed: {:?}", status));
        }
        Ok(())
    }

    fn notify_shell() {
        unsafe {
            SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, None, None);
        }
    }

    fn capture_backup(scheme: ProtocolScheme) -> ProtocolHandlerBackup {
        let base = base_subkey(scheme);
        if !key_exists(HKEY_CURRENT_USER, &base) {
            return ProtocolHandlerBackup::default();
        }
        let default_value = read_reg_sz(HKEY_CURRENT_USER, &base, None);
        let url_protocol_value = read_reg_sz(HKEY_CURRENT_USER, &base, Some("URL Protocol"));
        let has_url_protocol = url_protocol_value.is_some();
        let default_icon = read_reg_sz(HKEY_CURRENT_USER, &format!("{base}\\DefaultIcon"), None);
        let command = read_reg_sz(
            HKEY_CURRENT_USER,
            &format!("{base}\\shell\\open\\command"),
            None,
        );
        ProtocolHandlerBackup {
            existed: true,
            default_value,
            has_url_protocol,
            url_protocol_value,
            default_icon,
            command,
        }
    }

    pub(super) fn registration_status(scheme: ProtocolScheme) -> RegistrationStatus {
        let base = base_subkey(scheme);
        let cmd = read_reg_sz(
            HKEY_CURRENT_USER,
            &format!("{base}\\shell\\open\\command"),
            None,
        );
        let Some(cmd) = cmd else {
            return RegistrationStatus::NotRegistered;
        };
        let managed = read_reg_sz(HKEY_CURRENT_USER, &base, Some(MANAGED_VALUE))
            .is_some_and(|v| v == "1");
        if let Some(exe) = current_exe() {
            if command_matches_exe(&cmd, &exe) {
                return RegistrationStatus::RegisteredCurrent;
            }
        }
        if managed || command_is_meatshell(&cmd) {
            RegistrationStatus::RegisteredStale(cmd)
        } else {
            RegistrationStatus::NotRegistered
        }
    }

    pub(super) fn register_scheme(
        scheme: ProtocolScheme,
        backups: &mut HashMap<String, ProtocolHandlerBackup>,
    ) -> Result<String, String> {
        let exe = current_exe().ok_or_else(|| {
            t(
                "无法定位当前 MeatShell 可执行文件路径",
                "Could not locate the current MeatShell executable",
            )
            .to_string()
        })?;
        let base = base_subkey(scheme);
        let key = scheme.as_str().to_string();

        if !backups.contains_key(&key) {
            let managed = read_reg_sz(HKEY_CURRENT_USER, &base, Some(MANAGED_VALUE))
                .is_some_and(|v| v == "1");
            let existing_cmd = read_reg_sz(
                HKEY_CURRENT_USER,
                &format!("{base}\\shell\\open\\command"),
                None,
            );
            let is_meatshell_owned =
                managed || existing_cmd.as_deref().is_some_and(command_is_meatshell);
            if !is_meatshell_owned {
                backups.insert(key, capture_backup(scheme));
            }
        }

        let label = format!("URL:MeatShell {} Protocol", scheme.as_str().to_ascii_uppercase());
        let icon = format!("\"{}\",0", super::strip_win_verbatim(&exe.to_string_lossy()));
        let command = windows_command_value(&exe);

        write_reg_sz(&base, None, &label)?;
        write_reg_sz(&base, Some("URL Protocol"), "")?;
        write_reg_sz(&base, Some(MANAGED_VALUE), "1")?;
        write_reg_sz(&format!("{base}\\DefaultIcon"), None, &icon)?;
        write_reg_sz(&format!("{base}\\shell\\open\\command"), None, &command)?;
        notify_shell();

        Ok(format!(
            "{} {}://",
            t("已注册", "Registered"),
            scheme.as_str()
        ))
    }

    pub(super) fn unregister_scheme(
        scheme: ProtocolScheme,
        backups: &mut HashMap<String, ProtocolHandlerBackup>,
    ) -> Result<String, String> {
        let base = base_subkey(scheme);
        let backup = backups.remove(scheme.as_str());

        delete_reg_tree(&base)?;
        if let Some(b) = backup {
            if b.existed {
                if let Some(ref val) = b.default_value {
                    write_reg_sz(&base, None, val)?;
                }
                if b.has_url_protocol {
                    write_reg_sz(
                        &base,
                        Some("URL Protocol"),
                        b.url_protocol_value.as_deref().unwrap_or(""),
                    )?;
                }
                if let Some(ref icon) = b.default_icon {
                    write_reg_sz(&format!("{base}\\DefaultIcon"), None, icon)?;
                }
                if let Some(ref cmd) = b.command {
                    write_reg_sz(&format!("{base}\\shell\\open\\command"), None, cmd)?;
                }
            }
        }
        notify_shell();

        Ok(format!(
            "{} {}://",
            t("已恢复/取消注册", "Restored / unregistered"),
            scheme.as_str()
        ))
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::process::Command;

    use super::{ProtocolHandlerBackup, ProtocolScheme, RegistrationStatus};
    use crate::i18n::t;

    const SYSTEM_DESKTOP_ID: &str = "meatshell.desktop";
    const FLATPAK_DESKTOP_ID: &str = "io.github.yituorou.meatshell.desktop";

    fn is_meatshell_desktop(id: &str) -> bool {
        let trimmed = id.trim();
        trimmed == SYSTEM_DESKTOP_ID || trimmed == FLATPAK_DESKTOP_ID
    }

    fn xdg_query(scheme: ProtocolScheme) -> Option<String> {
        let mime = format!("x-scheme-handler/{}", scheme.as_str());
        let out = Command::new("xdg-mime")
            .args(["query", "default", &mime])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        (!s.is_empty()).then_some(s)
    }

    fn user_applications_dir() -> Option<PathBuf> {
        if let Some(dir) = std::env::var_os("XDG_DATA_HOME").map(PathBuf::from) {
            if !dir.as_os_str().is_empty() {
                return Some(dir.join("applications"));
            }
        }
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .map(|h| h.join(".local/share/applications"))
    }

    fn user_mimeapps_path() -> Option<PathBuf> {
        if let Some(dir) = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from) {
            if !dir.as_os_str().is_empty() {
                return Some(dir.join("mimeapps.list"));
            }
        }
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .map(|h| h.join(".config/mimeapps.list"))
    }

    fn desktop_id_to_use() -> Result<String, String> {
        if std::env::var_os("FLATPAK_ID").is_some() {
            return Ok(FLATPAK_DESKTOP_ID.to_string());
        }
        for dir in [
            "/usr/share/applications",
            "/usr/local/share/applications",
        ] {
            let p = PathBuf::from(dir).join(SYSTEM_DESKTOP_ID);
            if p.is_file() {
                if let Ok(text) = std::fs::read_to_string(&p) {
                    if text.contains("x-scheme-handler/xshell") {
                        return Ok(SYSTEM_DESKTOP_ID.to_string());
                    }
                }
            }
        }

        let apps_dir = user_applications_dir()
            .ok_or_else(|| "cannot locate ~/.local/share/applications".to_string())?;
        std::fs::create_dir_all(&apps_dir)
            .map_err(|e| format!("failed to create {}: {e}", apps_dir.display()))?;
        let exe = crate::config::installed_exe()
            .or_else(|| std::env::current_exe().ok())
            .ok_or_else(|| "cannot locate meatshell executable".to_string())?;
        let desktop_path = apps_dir.join(SYSTEM_DESKTOP_ID);
        let content = format!(
            "[Desktop Entry]\n\
             Type=Application\n\
             Name=meatshell\n\
             GenericName=SSH Client\n\
             Comment=Lightweight Rust + Slint SSH/SFTP client\n\
             Exec=\"{}\" %u\n\
             Icon=meatshell\n\
             Terminal=false\n\
             Categories=Network;TerminalEmulator;\n\
             Keywords=ssh;sftp;terminal;shell;\n\
             MimeType=x-scheme-handler/xshell;x-scheme-handler/ssh;x-scheme-handler/telnet;x-scheme-handler/sftp;\n\
             StartupNotify=true\n\
             StartupWMClass=meatshell\n",
            exe.display()
        );
        std::fs::write(&desktop_path, content)
            .map_err(|e| format!("failed to write {}: {e}", desktop_path.display()))?;
        let _ = Command::new("update-desktop-database")
            .arg(&apps_dir)
            .status();
        Ok(SYSTEM_DESKTOP_ID.to_string())
    }

    pub(super) fn registration_status(scheme: ProtocolScheme) -> RegistrationStatus {
        match xdg_query(scheme) {
            Some(handler) if is_meatshell_desktop(&handler) => {
                RegistrationStatus::RegisteredCurrent
            }
            _ => RegistrationStatus::NotRegistered,
        }
    }

    pub(super) fn register_scheme(
        scheme: ProtocolScheme,
        backups: &mut HashMap<String, ProtocolHandlerBackup>,
    ) -> Result<String, String> {
        let key = scheme.as_str().to_string();
        if !backups.contains_key(&key) {
            let prev = xdg_query(scheme).filter(|h| !is_meatshell_desktop(h));
            backups.insert(
                key,
                ProtocolHandlerBackup {
                    existed: prev.is_some(),
                    command: prev,
                    ..ProtocolHandlerBackup::default()
                },
            );
        }
        let desktop_id = desktop_id_to_use()?;
        let mime = format!("x-scheme-handler/{}", scheme.as_str());
        let status = Command::new("xdg-mime")
            .args(["default", &desktop_id, &mime])
            .status()
            .map_err(|e| format!("failed to run xdg-mime: {e}"))?;
        if !status.success() {
            return Err(format!("xdg-mime default failed with {status}"));
        }
        Ok(format!(
            "{} {}://",
            t("已注册", "Registered"),
            scheme.as_str()
        ))
    }

    pub(super) fn unregister_scheme(
        scheme: ProtocolScheme,
        backups: &mut HashMap<String, ProtocolHandlerBackup>,
    ) -> Result<String, String> {
        let mime = format!("x-scheme-handler/{}", scheme.as_str());
        let backup = backups.remove(scheme.as_str());
        if let Some(prev) = backup.and_then(|b| b.command).filter(|c| !c.is_empty()) {
            let status = Command::new("xdg-mime")
                .args(["default", &prev, &mime])
                .status()
                .map_err(|e| format!("failed to run xdg-mime: {e}"))?;
            if !status.success() {
                return Err(format!("xdg-mime restore failed with {status}"));
            }
        } else if let Some(path) = user_mimeapps_path() {
            if let Ok(content) = std::fs::read_to_string(&path) {
                let prefix = format!("{mime}=");
                let filtered: Vec<&str> = content
                    .lines()
                    .filter(|line| {
                        let t = line.trim();
                        !(t.starts_with(&prefix)
                            && (t.ends_with(SYSTEM_DESKTOP_ID)
                                || t.ends_with(FLATPAK_DESKTOP_ID)))
                    })
                    .collect();
                let mut out = filtered.join("\n");
                if !out.is_empty() {
                    out.push('\n');
                }
                let _ = std::fs::write(&path, out);
            }
        }
        Ok(format!(
            "{} {}://",
            t("已恢复/取消注册", "Restored / unregistered"),
            scheme.as_str()
        ))
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use std::collections::HashMap;

    use super::{ProtocolHandlerBackup, ProtocolScheme, RegistrationStatus};
    use crate::i18n::t;

    pub(super) fn registration_status(_scheme: ProtocolScheme) -> RegistrationStatus {
        RegistrationStatus::RegisteredCurrent
    }

    pub(super) fn register_scheme(
        scheme: ProtocolScheme,
        _backups: &mut HashMap<String, ProtocolHandlerBackup>,
    ) -> Result<String, String> {
        Ok(format!(
            "{} ({}://)",
            t(
                "macOS 通过应用包 Info.plist 自动注册协议",
                "macOS registers URL schemes automatically via the app bundle Info.plist"
            ),
            scheme.as_str()
        ))
    }

    pub(super) fn unregister_scheme(
        scheme: ProtocolScheme,
        _backups: &mut HashMap<String, ProtocolHandlerBackup>,
    ) -> Result<String, String> {
        Ok(format!(
            "{} ({}://)",
            t(
                "macOS 请在系统或外部工具中调整默认 URL 处理程序",
                "Change default URL handlers via macOS LaunchServices settings"
            ),
            scheme.as_str()
        ))
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
mod platform {
    use std::collections::HashMap;

    use super::{ProtocolHandlerBackup, ProtocolScheme, RegistrationStatus};

    pub(super) fn registration_status(_scheme: ProtocolScheme) -> RegistrationStatus {
        RegistrationStatus::NotRegistered
    }

    pub(super) fn register_scheme(
        _scheme: ProtocolScheme,
        _backups: &mut HashMap<String, ProtocolHandlerBackup>,
    ) -> Result<String, String> {
        Err("protocol registration is not supported on this platform".to_string())
    }

    pub(super) fn unregister_scheme(
        _scheme: ProtocolScheme,
        _backups: &mut HashMap<String, ProtocolHandlerBackup>,
    ) -> Result<String, String> {
        Err("protocol registration is not supported on this platform".to_string())
    }
}

pub(crate) fn registration_status(scheme: ProtocolScheme) -> RegistrationStatus {
    platform::registration_status(scheme)
}

pub(crate) fn register_scheme(
    scheme: ProtocolScheme,
    backups: &mut HashMap<String, ProtocolHandlerBackup>,
) -> Result<String, String> {
    platform::register_scheme(scheme, backups)
}

pub(crate) fn unregister_scheme(
    scheme: ProtocolScheme,
    backups: &mut HashMap<String, ProtocolHandlerBackup>,
) -> Result<String, String> {
    platform::unregister_scheme(scheme, backups)
}
