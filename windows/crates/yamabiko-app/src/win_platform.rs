/// Windows-native OS integration:
/// - Per-user HKCU System Proxy management + crash recovery (zero UAC)
/// - One-time UAC Windows Service installer for TUN mode (`YamabikoService`)
/// - Silent child spawn of user-mode `yamabiko-daemon.exe` (`CREATE_NO_WINDOW`)
/// - Native Win32 System Tray (`tray-icon`) running cleanly on its own Win32 message loop

use std::path::PathBuf;
use std::process::{Child, Command};

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayCommand {
    OpenWindow,
    ToggleConnection,
    Quit,
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::os::windows::process::CommandExt;
    use tokio::sync::mpsc::UnboundedSender;
    use tray_icon::menu::{Menu, MenuEvent, MenuItem};
    use tray_icon::{Icon, MouseButton, TrayIconBuilder, TrayIconEvent};
    use windows::core::PCWSTR;
    use windows::Win32::Networking::WinInet::{
        InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
    };
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE,
        REG_DWORD, REG_SZ,
    };
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::{
        DispatchMessageW, GetMessageW, TranslateMessage, MSG, SW_HIDE,
    };

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const SUBKEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
    const BYPASS_LIST: &str = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>";

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn app_data_dir() -> PathBuf {
        let base = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        let dir = base.join("Yamabiko");
        let _ = std::fs::create_dir_all(&dir);
        dir
    }

    pub fn control_token_path(is_service: bool) -> PathBuf {
        if is_service {
            let base = std::env::var_os("ProgramData")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
            base.join("Yamabiko").join("control.token")
        } else {
            app_data_dir().join("control.token")
        }
    }

    fn marker_path() -> PathBuf {
        app_data_dir().join("sysproxy.active")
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

    pub fn set_system_proxy(enabled: bool, http_port: u16) -> Result<(), String> {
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
        let res = if enabled {
            set_reg_sz(hkey, "ProxyServer", &format!("127.0.0.1:{http_port}"))
                .and_then(|_| set_reg_sz(hkey, "ProxyOverride", BYPASS_LIST))
                .and_then(|_| set_reg_dword(hkey, "ProxyEnable", 1))
        } else {
            set_reg_dword(hkey, "ProxyEnable", 0)
        };
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        res?;
        let mp = marker_path();
        if enabled {
            let _ = std::fs::write(&mp, format!("127.0.0.1:{http_port}"));
        } else {
            let _ = std::fs::remove_file(&mp);
        }
        broadcast_refresh();
        Ok(())
    }

    pub fn recover_system_proxy_if_dirty() {
        if marker_path().exists() {
            let _ = set_system_proxy(false, 1081);
        }
    }

    pub fn daemon_binary_path() -> Option<PathBuf> {
        let exe = std::env::current_exe().ok()?;
        let dir = exe.parent()?;
        let p = dir.join("yamabiko-daemon.exe");
        if p.exists() { Some(p) } else { None }
    }

    pub fn spawn_user_daemon(port: u16) -> Result<Child, String> {
        let bin = daemon_binary_path()
            .ok_or_else(|| "未找到同目录下的 yamabiko-daemon.exe".to_string())?;
        Command::new(bin)
            .args(["--port", &port.to_string()])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| format!("启动后台代理引擎失败: {e}"))
    }

    /// Triggers one-time Windows UAC prompt to install & start `YamabikoService` (for TUN mode)
    /// by directly invoking `yamabiko-daemon.exe --install-service` (zero `cmd.exe` shell
    /// interpolation; the elevated daemon stages binaries into Admin-only `%ProgramFiles%\Yamabiko\Service\`
    /// and registers the service via Win32 SCM APIs).
    pub fn install_windows_service_uac() -> Result<(), String> {
        let daemon = daemon_binary_path()
            .ok_or_else(|| "未找到 yamabiko-daemon.exe，无法安装 TUN 系统服务".to_string())?;
        let bin_str = daemon.to_string_lossy();
        let verb = wide("runas");
        let file = wide(&bin_str);
        let params = wide("--install-service");
        let hinst = unsafe {
            ShellExecuteW(
                None,
                PCWSTR(verb.as_ptr()),
                PCWSTR(file.as_ptr()),
                PCWSTR(params.as_ptr()),
                PCWSTR::null(),
                SW_HIDE,
            )
        };
        if (hinst.0 as isize) <= 32 {
            return Err("管理员授权被取消或启动服务安装失败".into());
        }
        Ok(())
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut core::ffi::c_void;
        fn SetProcessWorkingSetSizeEx(
            h_process: *mut core::ffi::c_void,
            dw_minimum_working_set_size: usize,
            dw_maximum_working_set_size: usize,
            flags: u32,
        ) -> i32;
    }

    /// Trims the GUI process working set (`SetProcessWorkingSetSizeEx(-1, -1, 0)`),
    /// called when hiding to the system tray and 15s after connect settle.
    pub fn trim_working_set() {
        unsafe {
            let _ = SetProcessWorkingSetSizeEx(GetCurrentProcess(), usize::MAX, usize::MAX, 0);
        }
    }

    pub fn acquire_single_instance() -> Option<single_instance::SingleInstance> {
        let inst = single_instance::SingleInstance::new("yamabiko-windows-single-instance").ok()?;
        if inst.is_single() { Some(inst) } else { None }
    }

    pub fn start_tray_thread(tx: UnboundedSender<TrayCommand>) {
        std::thread::Builder::new()
            .name("yamabiko-tray".into())
            .spawn(move || {
                let menu = Menu::new();
                let item_open = MenuItem::new("打开 Yamabiko", true, None);
                let item_toggle = MenuItem::new("连接 / 断开", true, None);
                let item_quit = MenuItem::new("退出 Yamabiko", true, None);
                let _ = menu.append(&item_open);
                let _ = menu.append(&item_toggle);
                let _ = menu.append(&item_quit);

                let id_open = item_open.id().clone();
                let id_toggle = item_toggle.id().clone();
                let id_quit = item_quit.id().clone();

                let icon = build_shinkansen_tray_icon();
                let _tray = match TrayIconBuilder::new()
                    .with_menu(Box::new(menu))
                    .with_tooltip("Yamabiko")
                    .with_icon(icon)
                    .build()
                {
                    Ok(t) => t,
                    Err(_) => return,
                };

                let tx_menu = parking_lot::Mutex::new(tx.clone());
                let menu_handler: std::sync::Arc<dyn Fn(MenuEvent) + Send + Sync> =
                    std::sync::Arc::new(move |ev: MenuEvent| {
                        let cmd = if ev.id == id_open {
                            Some(TrayCommand::OpenWindow)
                        } else if ev.id == id_toggle {
                            Some(TrayCommand::ToggleConnection)
                        } else if ev.id == id_quit {
                            Some(TrayCommand::Quit)
                        } else {
                            None
                        };
                        if let Some(c) = cmd {
                            let _ = tx_menu.lock().send(c);
                        }
                    });
                MenuEvent::set_event_handler(Some(menu_handler));

                let tx_icon = parking_lot::Mutex::new(tx);
                TrayIconEvent::set_event_handler(Some(move |ev: TrayIconEvent| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        ..
                    } = ev
                    {
                        let _ = tx_icon.lock().send(TrayCommand::OpenWindow);
                    }
                }));

                unsafe {
                    let mut msg = MSG::default();
                    while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                        let _ = TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    }
                }
            })
            .ok();
    }

    /// Generates a crisp 32x32 Yamabiko Shinkansen-green circular badge RGBA icon in memory.
    fn build_shinkansen_tray_icon() -> Icon {
        let sz = 32usize;
        let mut rgba = vec![0u8; sz * sz * 4];
        let c = 15.5f32;
        for y in 0..sz {
            for x in 0..sz {
                let dx = x as f32 - c;
                let dy = y as f32 - c;
                let dist = (dx * dx + dy * dy).sqrt();
                let idx = (y * sz + x) * 4;
                if dist <= 13.5 {
                    // Yamabiko emerald green (#008803 -> #28B446 gradient)
                    rgba[idx] = 0x16;
                    rgba[idx + 1] = 0xA3;
                    rgba[idx + 2] = 0x4A;
                    rgba[idx + 3] = 255;
                    // White stylized "Y" chevron in center
                    let ax = dx.abs();
                    let in_arm = dy >= -5.5 && dy <= 0.5 && (ax - (1.0 - dy) * 0.95).abs() <= 1.7;
                    let in_stem = dy >= 0.0 && dy <= 7.0 && ax <= 1.7;
                    if in_arm || in_stem {
                        rgba[idx] = 255;
                        rgba[idx + 1] = 255;
                        rgba[idx + 2] = 255;
                    }
                }
            }
        }
        Icon::from_rgba(rgba, sz as u32, sz as u32).expect("valid tray RGBA icon")
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    use tokio::sync::mpsc::UnboundedSender;

    pub fn trim_working_set() {}

    pub fn app_data_dir() -> PathBuf {
        let base = std::env::var_os("HOME")
            .map(|h| PathBuf::from(h).join(".yamabiko-preview"))
            .unwrap_or_else(|| PathBuf::from("/tmp/yamabiko-preview"));
        let _ = std::fs::create_dir_all(&base);
        base
    }

    pub fn control_token_path(is_service: bool) -> PathBuf {
        let name = if is_service {
            "service-control.token"
        } else {
            "control.token"
        };
        app_data_dir().join(name)
    }

    pub fn set_system_proxy(_enabled: bool, _http_port: u16) -> Result<(), String> {
        Ok(())
    }

    pub fn recover_system_proxy_if_dirty() {}

    pub fn daemon_binary_path() -> Option<PathBuf> {
        let exe = std::env::current_exe().ok()?;
        let dir = exe.parent()?;
        let p = dir.join("yamabiko-daemon");
        if p.exists() { Some(p) } else { None }
    }

    pub fn spawn_user_daemon(port: u16) -> Result<Child, String> {
        let bin = daemon_binary_path()
            .ok_or_else(|| "未找到同目录下的 yamabiko-daemon".to_string())?;
        Command::new(bin)
            .args(["--port", &port.to_string()])
            .spawn()
            .map_err(|e| format!("启动后台引擎失败: {e}"))
    }

    pub fn install_windows_service_uac() -> Result<(), String> {
        Err("Windows TUN 系统服务仅在 Windows 平台可用".into())
    }

    pub fn acquire_single_instance() -> Option<()> {
        Some(())
    }

    pub fn start_tray_thread(_tx: UnboundedSender<TrayCommand>) {}
}

pub use imp::{
    acquire_single_instance, app_data_dir, control_token_path, install_windows_service_uac,
    recover_system_proxy_if_dirty, set_system_proxy, spawn_user_daemon, start_tray_thread,
    trim_working_set,
};
