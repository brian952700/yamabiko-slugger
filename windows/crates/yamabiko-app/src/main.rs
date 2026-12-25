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
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;
use tokio::sync::mpsc::{self, UnboundedReceiver};
use ui::YamabikoRoot;
use win_platform::TrayCommand;

enum WaitEvent {
    Tray(Option<TrayCommand>),
    Tick,
}

async fn wait_tray_or_timer(
    rx: &mut UnboundedReceiver<TrayCommand>,
    timer: impl Future<Output = ()>,
) -> WaitEvent {
    let mut timer = Box::pin(timer);
    std::future::poll_fn(|cx| {
        if let Poll::Ready(cmd) = rx.poll_recv(cx) {
            return Poll::Ready(WaitEvent::Tray(cmd));
        }
        if let Poll::Ready(()) = Pin::as_mut(&mut timer).poll(cx) {
            return Poll::Ready(WaitEvent::Tick);
        }
        Poll::Pending
    })
    .await
}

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
    let (tray_tx, mut tray_rx) = mpsc::unbounded_channel::<TrayCommand>();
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
            backend_poll.set_window_visible(active_window.is_some());

            loop {
                // Zero hidden-window wakeups: when minimized/closed to tray, sleep strictly on
                // the async tray channel with ZERO timers; only poll UI snapshot at 400ms while
                // the window is actually visible.
                let first_cmd = if active_window.is_some() {
                    let timer = cx.background_executor().timer(Duration::from_millis(400));
                    match wait_tray_or_timer(&mut tray_rx, timer).await {
                        WaitEvent::Tray(Some(cmd)) => Some(cmd),
                        WaitEvent::Tray(None) => return,
                        WaitEvent::Tick => None,
                    }
                } else {
                    match tray_rx.recv().await {
                        Some(cmd) => Some(cmd),
                        None => return,
                    }
                };

                // Process initial + any queued system tray commands
                let mut pending = first_cmd;
                while let Some(cmd) = pending {
                    match cmd {
                        TrayCommand::OpenWindow => {
                            let alive = active_window.as_ref().is_some_and(|h| {
                                cx.update(|cx| {
                                    h.update(cx, |_, win, _| win.activate_window()).is_ok()
                                })
                            });
                            if alive {
                                let _ = cx.update(|cx| cx.activate(true));
                                backend_poll.set_window_visible(true);
                            } else {
                                active_window =
                                    open_main_window(Arc::clone(&backend_poll), cx).await;
                                backend_poll.set_window_visible(active_window.is_some());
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
                    pending = tray_rx.try_recv().ok();
                }

                // Refresh UI snapshot if main window is open; on close/hide, pause polling & trim working set.
                if let Some(ref handle) = active_window {
                    let ok = cx.update(|cx| {
                        handle
                            .update(cx, |view, _, cx| view.refresh_snapshot(cx))
                            .is_ok()
                    });
                    if !ok {
                        active_window = None;
                        backend_poll.set_window_visible(false);
                    }
                }
            }
        })
        .detach();
    });
}
