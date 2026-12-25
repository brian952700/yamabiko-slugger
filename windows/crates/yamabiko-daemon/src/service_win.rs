/// Windows Service host (`YamabikoService`) enabling UAC-free TUN mode after one-time installation.
///
/// Security invariants:
/// - `--install-service` stages `yamabiko-daemon.exe` and SHA-256-verified `wintun.dll` into
///   Admin-only `%ProgramFiles%\Yamabiko\Service\` (never a user-writable directory) and registers
///   `YamabikoService` via Win32 SCM APIs (`windows-service`) with zero shell interpolation.
/// - `--uninstall-service` stops and deletes `YamabikoService` via Win32 SCM and cleans up the
///   staged service files and `%ProgramData%\Yamabiko\control.token`.

use std::path::{Path, PathBuf};

#[allow(dead_code)]
pub const SERVICE_NAME: &str = "YamabikoService";
#[allow(dead_code)]
pub const SERVICE_PORT: u16 = 19301;
#[allow(dead_code)]
pub const SERVICE_DISPLAY_NAME: &str = "Yamabiko Tunnel Service";
#[allow(dead_code)]
pub const SERVICE_DESCRIPTION: &str = "Yamabiko secure tunnel service (WinTun / Smart-DNS)";

/// Checks whether optional user-supplied `WinDivert.dll` + `WinDivert64.sys` exist alongside the
/// installer/exe and rejects symlinks/reparse points before staging into `%ProgramFiles%\Yamabiko\Service\`.
#[allow(dead_code)]
pub fn optional_windivert_pair(src_dir: &Path) -> Result<Option<(PathBuf, PathBuf)>, String> {
    let dll = src_dir.join(crate::faketcp_win::WINDIVERT_DLL_NAME);
    let sys = src_dir.join(crate::faketcp_win::WINDIVERT_SYS_NAME);
    let dll_exists = std::fs::symlink_metadata(&dll).is_ok();
    let sys_exists = std::fs::symlink_metadata(&sys).is_ok();
    if !dll_exists && !sys_exists {
        return Ok(None);
    }
    if !dll_exists || !sys_exists {
        return Err(
            "检测到不完整的 WinDivert 文件：WinDivert.dll 与 WinDivert64.sys 必须成对存在".into(),
        );
    }
    let pair = crate::faketcp_win::verify_windivert_files(src_dir, None)?;
    Ok(Some(pair))
}

/// Validates `%ProgramFiles%` and computes `%ProgramFiles%\Yamabiko\Service`.
/// Rejects empty, relative, or traversal-containing paths so SYSTEM binaries are never
/// placed in an arbitrary or user-writable directory.
#[allow(dead_code)]
pub fn resolve_service_dir_from(program_files: Option<&str>) -> Result<PathBuf, String> {
    let raw = program_files
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "环境变量 ProgramFiles 未设置，拒绝安装系统服务".to_string())?;
    let bytes = raw.as_bytes();
    let valid_drive = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/');
    if !valid_drive
        || raw.contains("..")
        || raw.contains('\0')
        || raw.contains('\r')
        || raw.contains('\n')
    {
        return Err(format!("ProgramFiles 路径无效，拒绝安装系统服务: {raw}"));
    }
    let trimmed = raw.trim_end_matches(|c| c == '\\' || c == '/');
    let mut dir = PathBuf::from(trimmed);
    dir.push("Yamabiko");
    dir.push("Service");
    Ok(dir)
}

#[cfg(windows)]
mod win_proc {
    use std::ffi::c_void;

    const NORMAL_PRIORITY_CLASS: u32 = 0x0000_0020;
    const ABOVE_NORMAL_PRIORITY_CLASS: u32 = 0x0000_8000;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn GetPriorityClass(h_process: *mut c_void) -> u32;
        fn SetPriorityClass(h_process: *mut c_void, dw_priority_class: u32) -> i32;
        fn SetProcessWorkingSetSizeEx(
            h_process: *mut c_void,
            dw_minimum_working_set_size: usize,
            dw_maximum_working_set_size: usize,
            flags: u32,
        ) -> i32;
    }

    /// Raises the daemon process to `ABOVE_NORMAL_PRIORITY_CLASS` if it is currently at
    /// `NORMAL_PRIORITY_CLASS`, preserving any user-customized priority (matching upstream
    /// `relay/first_windows.go`).
    pub fn boost_process_priority() {
        unsafe {
            let p = GetCurrentProcess();
            if GetPriorityClass(p) == NORMAL_PRIORITY_CLASS {
                let _ = SetPriorityClass(p, ABOVE_NORMAL_PRIORITY_CLASS);
            }
        }
    }

    /// Hints Windows to trim cold pages from the process working set (`memory_windows.go`).
    pub fn trim_working_set() {
        unsafe {
            let p = GetCurrentProcess();
            let _ = SetProcessWorkingSetSizeEx(p, usize::MAX, usize::MAX, 0);
        }
    }
}

#[cfg(not(windows))]
mod win_proc {
    pub fn boost_process_priority() {}
    pub fn trim_working_set() {}
}

#[allow(dead_code)]
pub use win_proc::{boost_process_priority, trim_working_set};

#[cfg(windows)]
mod imp {
    use super::*;
    use crate::control::{control_token_path, run_control_server};
    use crate::tun_win::verify_wintun_sha256;
    use std::ffi::OsString;
    use std::os::windows::fs::MetadataExt;
    use std::path::Path;
    use std::time::Duration;
    use tokio::sync::Notify;
    use windows_service::service::{
        ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
        ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    use windows_service::{define_windows_service, service_dispatcher};

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    const ERROR_SERVICE_DOES_NOT_EXIST_CODE: i32 = 1060;
    const ERROR_SERVICE_MARKED_FOR_DELETE_CODE: i32 = 1072;

    define_windows_service!(ffi_service_main, service_main);

    pub fn run_as_service() -> Result<(), String> {
        service_dispatcher::start(SERVICE_NAME, ffi_service_main)
            .map_err(|e| format!("Windows 服务调度启动失败: {e}"))
    }

    fn reject_symlink_or_reparse(path: &Path) -> Result<(), String> {
        match std::fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink()
                    || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                {
                    return Err(format!(
                        "安全检查失败：拒绝符号链接或目录联接点 {}",
                        path.display()
                    ));
                }
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("检查路径失败 ({}): {e}", path.display())),
        }
    }

    fn ensure_safe_service_dir() -> Result<PathBuf, String> {
        let pf_raw = std::env::var("ProgramFiles")
            .map_err(|_| "环境变量 ProgramFiles 未设置，拒绝安装系统服务".to_string())?;
        let service_dir = resolve_service_dir_from(Some(&pf_raw))?;
        let pf_base = PathBuf::from(pf_raw.trim().trim_end_matches(|c| c == '\\' || c == '/'));
        let pf_canon = std::fs::canonicalize(&pf_base)
            .map_err(|e| format!("无法规范化 ProgramFiles 路径: {e}"))?;

        let yamabiko_dir = pf_base.join("Yamabiko");
        reject_symlink_or_reparse(&yamabiko_dir)?;
        reject_symlink_or_reparse(&service_dir)?;

        std::fs::create_dir_all(&service_dir)
            .map_err(|e| format!("创建服务目录 {} 失败: {e}", service_dir.display()))?;

        reject_symlink_or_reparse(&yamabiko_dir)?;
        reject_symlink_or_reparse(&service_dir)?;

        let svc_canon = std::fs::canonicalize(&service_dir)
            .map_err(|e| format!("无法规范化服务目录: {e}"))?;
        let pf_lower = pf_canon
            .to_string_lossy()
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        let svc_lower = svc_canon.to_string_lossy().to_ascii_lowercase();
        if !svc_lower.starts_with(&format!("{pf_lower}\\")) {
            return Err(format!(
                "安全检查失败：服务目录 {} 不在 ProgramFiles ({}) 下",
                svc_canon.display(),
                pf_canon.display()
            ));
        }
        Ok(service_dir)
    }

    fn is_winapi_code(err: &windows_service::Error, code: i32) -> bool {
        matches!(err, windows_service::Error::Winapi(ioe) if ioe.raw_os_error() == Some(code))
    }

    fn stop_and_delete_existing_service(manager: &ServiceManager) -> Result<(), String> {
        let svc = match manager.open_service(
            SERVICE_NAME,
            ServiceAccess::STOP | ServiceAccess::DELETE | ServiceAccess::QUERY_STATUS,
        ) {
            Ok(s) => s,
            Err(e) if is_winapi_code(&e, ERROR_SERVICE_DOES_NOT_EXIST_CODE) => return Ok(()),
            Err(e) => return Err(format!("打开现有 YamabikoService 失败: {e}")),
        };

        let _ = svc.stop();
        for _ in 0..30 {
            match svc.query_status() {
                Ok(st) if st.current_state == ServiceState::Stopped => break,
                _ => std::thread::sleep(Duration::from_millis(200)),
            }
        }

        if let Err(e) = svc.delete() {
            if !is_winapi_code(&e, ERROR_SERVICE_MARKED_FOR_DELETE_CODE) {
                return Err(format!("删除现有 YamabikoService 失败: {e}"));
            }
        }
        // Drop handle so SCM can finish removing the deleted service entry.
        drop(svc);

        for _ in 0..25 {
            match manager.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS) {
                Err(e) if is_winapi_code(&e, ERROR_SERVICE_DOES_NOT_EXIST_CODE) => break,
                _ => std::thread::sleep(Duration::from_millis(200)),
            }
        }
        Ok(())
    }

    fn copy_if_distinct(src: &Path, dst: &Path) -> Result<(), String> {
        reject_symlink_or_reparse(dst)?;
        let src_canon = std::fs::canonicalize(src)
            .map_err(|e| format!("无法访问源文件 {}: {e}", src.display()))?;
        if let Ok(dst_canon) = std::fs::canonicalize(dst) {
            if src_canon == dst_canon {
                return Ok(());
            }
        }
        std::fs::copy(src, dst)
            .map_err(|e| format!("复制 {} -> {} 失败: {e}", src.display(), dst.display()))?;
        Ok(())
    }

    pub fn install_service() -> Result<(), String> {
        let cur_exe = std::env::current_exe()
            .map_err(|e| format!("无法获取当前程序路径: {e}"))?;
        let src_dir = cur_exe
            .parent()
            .ok_or_else(|| "无法解析当前程序目录".to_string())?;
        let src_wintun = src_dir.join("wintun.dll");

        // Verify wintun.dll integrity BEFORE stopping existing service or copying.
        verify_wintun_sha256(&src_wintun)?;
        // Optionally validate user-installed WinDivert.dll + WinDivert64.sys (rejecting symlinks/reparse points).
        let optional_windivert = optional_windivert_pair(src_dir)?;

        let svc_dir = ensure_safe_service_dir()?;
        let dst_exe = svc_dir.join("yamabiko-daemon.exe");
        let dst_wintun = svc_dir.join("wintun.dll");

        let manager = ServiceManager::local_computer(
            None::<&str>,
            ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
        )
        .map_err(|e| format!("连接 Windows 服务管理器失败（请使用管理员权限）: {e}"))?;

        stop_and_delete_existing_service(&manager)?;

        copy_if_distinct(&cur_exe, &dst_exe)?;
        copy_if_distinct(&src_wintun, &dst_wintun)?;
        // Re-verify staged wintun.dll inside Program Files to defeat TOCTOU swaps.
        verify_wintun_sha256(&dst_wintun)?;

        if let Some((src_wd_dll, src_wd_sys)) = optional_windivert {
            let dst_wd_dll = svc_dir.join(crate::faketcp_win::WINDIVERT_DLL_NAME);
            let dst_wd_sys = svc_dir.join(crate::faketcp_win::WINDIVERT_SYS_NAME);
            copy_if_distinct(&src_wd_dll, &dst_wd_dll)?;
            copy_if_distinct(&src_wd_sys, &dst_wd_sys)?;
            crate::faketcp_win::verify_windivert_files(&svc_dir, None)?;
        }

        let info = ServiceInfo {
            name: OsString::from(SERVICE_NAME),
            display_name: OsString::from(SERVICE_DISPLAY_NAME),
            service_type: ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::AutoStart,
            error_control: ServiceErrorControl::Normal,
            executable_path: dst_exe,
            launch_arguments: vec![OsString::from("--service")],
            dependencies: vec![],
            account_name: None, // LocalSystem
            account_password: None,
        };

        let svc = manager
            .create_service(
                &info,
                ServiceAccess::START | ServiceAccess::CHANGE_CONFIG | ServiceAccess::QUERY_STATUS,
            )
            .map_err(|e| format!("注册 YamabikoService 失败: {e}"))?;
        let _ = svc.set_description(SERVICE_DESCRIPTION);
        svc.start(&[] as &[&str])
            .map_err(|e| format!("启动 YamabikoService 失败: {e}"))?;
        Ok(())
    }

    pub fn uninstall_service() -> Result<(), String> {
        let manager =
            ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
                .map_err(|e| format!("连接 Windows 服务管理器失败（请使用管理员权限）: {e}"))?;
        stop_and_delete_existing_service(&manager)?;

        let _ = std::fs::remove_file(control_token_path(true));

        if let Ok(svc_dir) = resolve_service_dir_from(std::env::var("ProgramFiles").ok().as_deref()) {
            let cur_canon = std::env::current_exe()
                .ok()
                .and_then(|p| std::fs::canonicalize(p).ok());
            let dir_canon = std::fs::canonicalize(&svc_dir).ok();
            let running_from_svc_dir = match (cur_canon, dir_canon) {
                (Some(c), Some(d)) => c.starts_with(&d),
                _ => false,
            };
            if !running_from_svc_dir {
                let _ = std::fs::remove_file(svc_dir.join("yamabiko-daemon.exe"));
                let _ = std::fs::remove_file(svc_dir.join("wintun.dll"));
                let _ = std::fs::remove_file(svc_dir.join(crate::faketcp_win::WINDIVERT_DLL_NAME));
                let _ = std::fs::remove_file(svc_dir.join(crate::faketcp_win::WINDIVERT_SYS_NAME));
                let _ = std::fs::remove_dir(&svc_dir);
            }
        }
        Ok(())
    }

    fn service_main(_args: Vec<OsString>) {
        boost_process_priority();

        let stop_notify = std::sync::Arc::new(Notify::new());
        let stop_cb = std::sync::Arc::clone(&stop_notify);

        let status_handle = match service_control_handler::register(SERVICE_NAME, move |ev| match ev {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                stop_cb.notify_waiters();
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }) {
            Ok(h) => h,
            Err(_) => return,
        };

        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Running,
            controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        rt.block_on(async move {
            let _ = run_control_server(SERVICE_PORT, true, stop_notify).await;
        });

        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Stopped,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });
    }
}

#[cfg(not(windows))]
mod imp {
    pub fn run_as_service() -> Result<(), String> {
        Err("Windows Service 仅在 Windows 上支持".into())
    }

    pub fn install_service() -> Result<(), String> {
        Err("Windows Service 安装仅在 Windows 上支持".into())
    }

    pub fn uninstall_service() -> Result<(), String> {
        Err("Windows Service 卸载仅在 Windows 上支持".into())
    }
}

pub use imp::{install_service, run_as_service, uninstall_service};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_dir_requires_valid_program_files_path() {
        let ok = resolve_service_dir_from(Some(r"C:\Program Files")).expect("valid PF");
        assert!(ok.to_string_lossy().contains("Yamabiko"));
        assert!(ok.to_string_lossy().ends_with("Service"));

        assert!(resolve_service_dir_from(None).is_err());
        assert!(resolve_service_dir_from(Some("")).is_err());
        assert!(resolve_service_dir_from(Some(r"C:\Program Files\..\Users\evil")).is_err());
        assert!(resolve_service_dir_from(Some(r"\\attacker\share")).is_err());
        assert!(resolve_service_dir_from(Some("relative/path")).is_err());
        assert!(resolve_service_dir_from(Some("C:\\Program Files\n& calc")).is_err());
    }
}
