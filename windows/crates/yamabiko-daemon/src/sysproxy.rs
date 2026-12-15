/// Automatic Windows per-user system proxy management (HKCU Internet Settings + WinINet broadcast).
/// Zero UAC needed; automatically restores clean direct mode on disconnect, TUN switch, or crash recovery.

#[cfg(windows)]
mod imp {
    use std::path::PathBuf;
    use windows::core::PCWSTR;
    use windows::Win32::Networking::WinInet::{
        InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
    };
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE,
        REG_DWORD, REG_SZ,
    };

    const SUBKEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
    const BYPASS_LIST: &str = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>";

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn marker_path() -> Option<PathBuf> {
        let base = std::env::var_os("LOCALAPPDATA")?;
        Some(PathBuf::from(base).join("Yamabiko").join("sysproxy.active"))
    }

    fn broadcast_refresh() {
        unsafe {
            let _ = InternetSetOptionW(None, INTERNET_OPTION_SETTINGS_CHANGED, None, 0);
            let _ = InternetSetOptionW(None, INTERNET_OPTION_REFRESH, None, 0);
        }
    }

    fn set_reg_dword(hkey: HKEY, name: &str, value: u32) -> Result<(), String> {
        let wname = wide(name);
        let bytes = value.to_le_bytes();
        let rc = unsafe { RegSetValueExW(hkey, PCWSTR(wname.as_ptr()), Some(0), REG_DWORD, Some(&bytes)) };
        if rc.is_err() {
            return Err(format!("RegSetValueExW({name}) failed: {rc:?}"));
        }
        Ok(())
    }

    fn set_reg_sz(hkey: HKEY, name: &str, value: &str) -> Result<(), String> {
        let wname = wide(name);
        let wval = wide(value);
        let bytes: &[u8] =
            unsafe { std::slice::from_raw_parts(wval.as_ptr() as *const u8, wval.len() * 2) };
        let rc = unsafe { RegSetValueExW(hkey, PCWSTR(wname.as_ptr()), Some(0), REG_SZ, Some(bytes)) };
        if rc.is_err() {
            return Err(format!("RegSetValueExW({name}) failed: {rc:?}"));
        }
        Ok(())
    }

    pub fn enable(http_port: u16) -> Result<(), String> {
        let wsub = wide(SUBKEY);
        let mut hkey = HKEY::default();
        let rc = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(wsub.as_ptr()),
                Some(0),
                KEY_SET_VALUE,
                &mut hkey,
            )
        };
        if rc.is_err() {
            return Err(format!("打开系统代理注册表失败: {rc:?}"));
        }
        let res: Result<(), String> = (|| {
            set_reg_sz(hkey, "ProxyServer", &format!("127.0.0.1:{http_port}"))?;
            set_reg_sz(hkey, "ProxyOverride", BYPASS_LIST)?;
            set_reg_dword(hkey, "ProxyEnable", 1)?;
            Ok(())
        })();
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        res?;
        if let Some(p) = marker_path() {
            if let Some(parent) = p.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = std::fs::write(&p, format!("127.0.0.1:{http_port}"));
        }
        broadcast_refresh();
        Ok(())
    }

    pub fn disable() -> Result<(), String> {
        let wsub = wide(SUBKEY);
        let mut hkey = HKEY::default();
        let rc = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(wsub.as_ptr()),
                Some(0),
                KEY_SET_VALUE,
                &mut hkey,
            )
        };
        if rc.is_err() {
            return Err(format!("打开系统代理注册表失败: {rc:?}"));
        }
        let res = set_reg_dword(hkey, "ProxyEnable", 0);
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        res?;
        if let Some(p) = marker_path() {
            let _ = std::fs::remove_file(&p);
        }
        broadcast_refresh();
        Ok(())
    }

    pub fn recover_if_dirty() {
        if let Some(p) = marker_path() {
            if p.exists() {
                let _ = disable();
            }
        }
    }
}

#[cfg(not(windows))]
mod imp {
    #[allow(dead_code)]
    pub fn enable(_http_port: u16) -> Result<(), String> {
        Ok(())
    }
    pub fn disable() -> Result<(), String> {
        Ok(())
    }
    pub fn recover_if_dirty() {}
}

#[allow(unused_imports)]
pub use imp::{disable, enable, recover_if_dirty};
