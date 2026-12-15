/// Windows Service host (`YamabikoService`) enabling UAC-free TUN mode after one-time installation.

#[cfg(windows)]
mod imp {
    use crate::control::run_control_server;
    use std::ffi::OsString;
    use std::time::Duration;
    use tokio::sync::Notify;
    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::{define_windows_service, service_dispatcher};

    pub const SERVICE_NAME: &str = "YamabikoService";
    pub const SERVICE_PORT: u16 = 19301;

    define_windows_service!(ffi_service_main, service_main);

    pub fn run_as_service() -> Result<(), String> {
        service_dispatcher::start(SERVICE_NAME, ffi_service_main)
            .map_err(|e| format!("Windows 服务调度启动失败: {e}"))
    }

    fn service_main(_args: Vec<OsString>) {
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
}

pub use imp::run_as_service;
