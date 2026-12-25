#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod control;
mod faketcp_win;
mod netstack;
mod proxy;
mod service_win;
mod sysproxy;
mod tun_win;

use std::sync::Arc;
use tokio::sync::Notify;

fn main() {
    service_win::boost_process_priority();

    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--install-service") {
        if let Err(e) = service_win::install_service() {
            eprintln!("{e}");
            std::process::exit(1);
        }
        return;
    }
    if args.iter().any(|a| a == "--uninstall-service") {
        if let Err(e) = service_win::uninstall_service() {
            eprintln!("{e}");
            std::process::exit(1);
        }
        return;
    }
    let is_service = args.iter().any(|a| a == "--service");
    if is_service {
        if let Err(e) = service_win::run_as_service() {
            eprintln!("{e}");
            std::process::exit(1);
        }
        return;
    }

    let mut port: u16 = 19302;
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--port" && i + 1 < args.len() {
            if let Ok(p) = args[i + 1].parse::<u16>() {
                port = p;
            }
            i += 2;
        } else {
            i += 1;
        }
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    let stop_notify = Arc::new(Notify::new());
    let stop_ctrlc = Arc::clone(&stop_notify);
    rt.spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        stop_ctrlc.notify_waiters();
    });

    rt.block_on(async move {
        if let Err(e) = control::run_control_server(port, false, stop_notify).await {
            eprintln!("yamabiko-daemon error: {e}");
            std::process::exit(1);
        }
    });
}
