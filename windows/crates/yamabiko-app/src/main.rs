#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod backend;
mod text_input;
mod ui;
mod win_platform;

use backend::Backend;
use gpui::{
    prelude::*, px, size, App, AsyncApp, Bounds, QuitMode, TitlebarOptions, WindowBounds,
    WindowHandle, WindowOptions,
};
use std::sync::{mpsc, Arc};
use std::time::Duration;
use ui::YamabikoRoot;
use win_platform::TrayCommand;

async fn open_main_window(
    backend: Arc<Backend>,
    cx: &mut AsyncApp,
) -> Option<WindowHandle<YamabikoRoot>> {
    let opts = cx.update(|cx| {
        let bounds = Bounds::centered(None, size(px(1020.0), px(720.0)), cx);
        WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            window_min_size: Some(size(px(820.0), px(580.0))),
            titlebar: Some(TitlebarOptions {
                title: Some("Yamabiko".into()),
                appears_transparent: false,
                traffic_light_position: None,
            }),
            focus: true,
            show: true,
            ..Default::default()
        }
    });
    let task = cx.update(|cx| {
        cx.open_window(opts, move |_, cx| {
            cx.new(|cx| YamabikoRoot::new(Arc::clone(&backend), cx))
        })
    });
    let handle = task.await.ok()?;
    let _ = cx.update(|cx| cx.activate(true));
    Some(handle)
}

fn main() {
    let _single = match win_platform::acquire_single_instance() {
        Some(guard) => guard,
        None => return,
    };

    let backend = Backend::new();
    let (tray_tx, tray_rx) = mpsc::channel::<TrayCommand>();
    win_platform::start_tray_thread(tray_tx);

    let backend_quit = Arc::clone(&backend);

    let app = gpui_platform::application().with_quit_mode(if cfg!(windows) {
        QuitMode::Explicit
    } else {
        QuitMode::LastWindowClosed
    });

    app.run(move |cx: &mut App| {
        text_input::bind_text_input_keys(cx);

        let b_q = Arc::clone(&backend_quit);
        cx.on_app_quit(move |_| {
            let b = Arc::clone(&b_q);
            async move {
                b.shutdown_cleanly();
            }
        })
        .detach();

        let backend_poll = Arc::clone(&backend);

        cx.spawn(async move |cx: &mut AsyncApp| {
            let mut active_window = open_main_window(Arc::clone(&backend_poll), cx).await;

            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(400))
                    .await;

                // Process system tray commands
                while let Ok(cmd) = tray_rx.try_recv() {
                    match cmd {
                        TrayCommand::OpenWindow => {
                            let alive = active_window.as_ref().is_some_and(|h| {
                                cx.update(|cx| {
                                    h.update(cx, |_, win, _| win.activate_window()).is_ok()
                                })
                            });
                            if alive {
                                let _ = cx.update(|cx| cx.activate(true));
                            } else {
                                active_window =
                                    open_main_window(Arc::clone(&backend_poll), cx).await;
                            }
                        }
                        TrayCommand::ToggleConnection => {
                            backend_poll.trigger_toggle_connection();
                        }
                        TrayCommand::Quit => {
                            backend_poll.shutdown_cleanly();
                            let _ = cx.update(|cx| cx.quit());
                            return;
                        }
                    }
                }

                // Refresh UI snapshot if main window is open
                if let Some(ref handle) = active_window {
                    let ok = cx.update(|cx| {
                        handle
                            .update(cx, |view, _, cx| view.refresh_snapshot(cx))
                            .is_ok()
                    });
                    if !ok {
                        active_window = None;
                    }
                }
            }
        })
        .detach();
    });
}
