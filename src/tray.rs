//! Native Windows system tray icon and Win32 message loop for Backdit desktop daemon.
//!
//! Strictly Windows-only; Linux/macOS/Docker builds remain 100% headless with zero GUI dependencies.

use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use tokio_util::sync::CancellationToken;
use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DispatchMessageW, GetMessageW, MSG, PostThreadMessageW, TranslateMessage, WM_APP, WM_QUIT,
};
use zeroize::Zeroizing;

use crate::api::LaunchCodeStore;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const WM_APP_WAKE: u32 = WM_APP + 1;
const TRAY_TOOLTIP: &str = concat!("Backdit v", env!("CARGO_PKG_VERSION"));

/// Shared mutable state observed by the Windows tray thread.
#[derive(Clone)]
struct TraySharedState {
    api_port: u16,
    logs_dir: PathBuf,
    status_label: String,
    launch_codes: Option<LaunchCodeStore>,
    cancel: CancellationToken,
    shutting_down: bool,
}

/// Handle owning the Windows system tray thread. Dropping it stops the message loop
/// cleanly and removes the notification icon.
pub struct TrayHandle {
    state: Arc<Mutex<TraySharedState>>,
    thread_id: u32,
    stop_requested: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl TrayHandle {
    /// Spawn the Windows system tray icon on a dedicated OS thread with a Win32 message loop.
    pub fn spawn(
        api_port: u16,
        logs_dir: PathBuf,
        status_label: impl Into<String>,
        launch_codes: Option<LaunchCodeStore>,
        cancel: CancellationToken,
    ) -> Option<Self> {
        let state = Arc::new(Mutex::new(TraySharedState {
            api_port,
            logs_dir,
            status_label: status_label.into(),
            launch_codes,
            cancel,
            shutting_down: false,
        }));
        let stop_requested = Arc::new(AtomicBool::new(false));

        let (tid_tx, tid_rx) = std::sync::mpsc::sync_channel::<Result<u32, String>>(1);
        let thread_state = Arc::clone(&state);
        let thread_stop = Arc::clone(&stop_requested);

        let builder = std::thread::Builder::new().name("backdit-tray".to_string());
        let join = match builder.spawn(move || {
            run_tray_thread(thread_state, thread_stop, tid_tx);
        }) {
            Ok(h) => h,
            Err(err) => {
                tracing::warn!(error = %err, "Failed to spawn Windows system tray thread");
                return None;
            }
        };

        match tid_rx.recv() {
            Ok(Ok(thread_id)) => Some(Self {
                state,
                thread_id,
                stop_requested,
                join: Some(join),
            }),
            Ok(Err(err)) => {
                tracing::warn!(error = %err, "Windows system tray initialization skipped");
                let _ = join.join();
                None
            }
            Err(_) => {
                let _ = join.join();
                None
            }
        }
    }

    /// Update the active API port, launch-code store, status line, and cancellation token
    /// (for example when transitioning from first-time Setup to Running).
    pub fn update_state(
        &self,
        api_port: u16,
        status_label: impl Into<String>,
        launch_codes: Option<LaunchCodeStore>,
        cancel: CancellationToken,
    ) {
        if let Ok(mut guard) = self.state.lock() {
            guard.api_port = api_port;
            guard.status_label = status_label.into();
            guard.launch_codes = launch_codes;
            guard.cancel = cancel;
            guard.shutting_down = false;
        }
        unsafe {
            let _ = PostThreadMessageW(self.thread_id, WM_APP_WAKE, 0, 0);
        }
    }

    /// Gracefully stop the Win32 message loop and remove the tray icon.
    pub fn shutdown(&mut self) {
        if self.stop_requested.swap(true, Ordering::AcqRel) {
            return;
        }
        unsafe {
            let _ = PostThreadMessageW(self.thread_id, WM_QUIT, 0, 0);
        }
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for TrayHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn run_tray_thread(
    state: Arc<Mutex<TraySharedState>>,
    stop_requested: Arc<AtomicBool>,
    tid_tx: std::sync::mpsc::SyncSender<Result<u32, String>>,
) {
    let rgba = render_shard_shield_rgba_32x32();
    let icon = match Icon::from_rgba(rgba, 32, 32) {
        Ok(icon) => icon,
        Err(err) => {
            let _ = tid_tx.send(Err(format!("tray icon RGBA error: {err}")));
            return;
        }
    };

    let initial_status = state
        .lock()
        .map(|g| g.status_label.clone())
        .unwrap_or_else(|_| "Starting...".to_string());

    let menu = Menu::new();
    let status_item = MenuItem::new(&initial_status, false, None);
    let open_item = MenuItem::new("Open Backdit Web UI", true, None);
    let logs_item = MenuItem::new("Open Logs Folder", true, None);
    let quit_item = MenuItem::new("Quit Backdit", true, None);

    let open_id: MenuId = open_item.id().clone();
    let logs_id: MenuId = logs_item.id().clone();
    let quit_id: MenuId = quit_item.id().clone();

    if let Err(err) = menu.append_items(&[
        &status_item,
        &PredefinedMenuItem::separator(),
        &open_item,
        &logs_item,
        &PredefinedMenuItem::separator(),
        &quit_item,
    ]) {
        let _ = tid_tx.send(Err(format!("tray menu error: {err}")));
        return;
    }

    let tray_icon = match TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_menu_on_left_click(false)
        .with_tooltip(TRAY_TOOLTIP)
        .with_icon(icon)
        .build()
    {
        Ok(tray) => tray,
        Err(err) => {
            let _ = tid_tx.send(Err(format!("tray icon build error: {err}")));
            return;
        }
    };

    let thread_id = unsafe { windows_sys::Win32::System::Threading::GetCurrentThreadId() };
    let _ = tid_tx.send(Ok(thread_id));

    let mut last_open_click: Option<Instant> = None;
    let mut last_status_text = initial_status;
    let mut msg: MSG = unsafe { std::mem::zeroed() };

    loop {
        if stop_requested.load(Ordering::Acquire) {
            break;
        }
        // SAFETY: `msg` is a valid mutable Win32 MSG struct on this thread.
        let ret = unsafe { GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) };
        if ret <= 0 {
            break;
        }

        if msg.message == WM_APP_WAKE {
            if let Ok(guard) = state.lock()
                && guard.status_label != last_status_text
            {
                last_status_text = guard.status_label.clone();
                status_item.set_text(&last_status_text);
            }
        } else {
            unsafe {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }

        while let Ok(event) = TrayIconEvent::receiver().try_recv() {
            let is_left_activate = matches!(
                event,
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } | TrayIconEvent::DoubleClick {
                    button: MouseButton::Left,
                    ..
                }
            );
            if is_left_activate {
                let debounced =
                    last_open_click.is_some_and(|prev| prev.elapsed() < Duration::from_millis(450));
                if !debounced {
                    last_open_click = Some(Instant::now());
                    open_web_ui_from_tray(&state);
                }
            }
        }

        while let Ok(event) = MenuEvent::receiver().try_recv() {
            if event.id == open_id {
                open_web_ui_from_tray(&state);
            } else if event.id == logs_id {
                open_logs_from_tray(&state);
            } else if event.id == quit_id
                && let Ok(mut guard) = state.lock()
                && !guard.shutting_down
            {
                guard.shutting_down = true;
                guard.status_label = "Shutting down...".to_string();
                last_status_text = guard.status_label.clone();
                status_item.set_text(&last_status_text);
                quit_item.set_enabled(false);
                guard.cancel.cancel();
            }
        }

        if let Ok(guard) = state.lock()
            && guard.status_label != last_status_text
        {
            last_status_text = guard.status_label.clone();
            status_item.set_text(&last_status_text);
        }
    }

    drop(tray_icon);
}

fn open_web_ui_from_tray(state: &Arc<Mutex<TraySharedState>>) {
    let snapshot = match state.lock() {
        Ok(guard) => (guard.api_port, guard.launch_codes.clone()),
        Err(_) => return,
    };
    let (port, launch_codes) = snapshot;
    let url = if let Some(store) = launch_codes {
        let code = store.issue();
        Zeroizing::new(format!("http://127.0.0.1:{port}/#code={}", code.as_str()))
    } else {
        Zeroizing::new(format!("http://127.0.0.1:{port}"))
    };
    // Invoke rundll32 directly rather than `cmd /C start` so shell metacharacters
    // can never be interpreted.
    let mut cmd = Command::new("rundll32.exe");
    cmd.args(["url.dll,FileProtocolHandler", url.as_str()])
        .creation_flags(CREATE_NO_WINDOW);
    if let Err(err) = cmd.spawn() {
        tracing::warn!(error = %err, "Failed to open Backdit Web UI from system tray");
    }
}

fn open_logs_from_tray(state: &Arc<Mutex<TraySharedState>>) {
    let logs_dir = match state.lock() {
        Ok(guard) => guard.logs_dir.clone(),
        Err(_) => return,
    };
    let _ = std::fs::create_dir_all(&logs_dir);
    if let Err(err) = Command::new("explorer").arg(&logs_dir).spawn() {
        tracing::warn!(error = %err, path = %logs_dir.display(), "Failed to open logs folder from system tray");
    }
}

/// Evaluate whether `(x, y)` in `[0, 64) x [0, 64)` lies inside the Backdit heraldic shield:
/// `M32 4 L56 12 V30 C56 46 46 56 32 60 C18 56 8 46 8 30 V12 Z`.
fn point_in_shield(x: f32, y: f32) -> bool {
    let dx = (x - 32.0).abs();
    if dx > 24.0 || !(4.0..=60.0).contains(&y) {
        return false;
    }
    let top_y = 4.0 + dx / 3.0;
    if y < top_y {
        return false;
    }
    if y <= 30.0 {
        return true;
    }

    // Solve cubic Bezier y(t) = y on [0, 1] for P0=(56,30), P1=(56,46), P2=(46,56), P3=(32,60)
    // via 10 binary search iterations (y(t) is strictly monotonic from 30 to 60).
    let mut lo = 0.0f32;
    let mut hi = 1.0f32;
    for _ in 0..10 {
        let mid = 0.5 * (lo + hi);
        let u = 1.0 - mid;
        let ym = u * u * u * 30.0
            + 3.0 * u * u * mid * 46.0
            + 3.0 * u * mid * mid * 56.0
            + mid * mid * mid * 60.0;
        if ym < y {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    let t = 0.5 * (lo + hi);
    let u = 1.0 - t;
    let x_right =
        u * u * u * 56.0 + 3.0 * u * u * t * 56.0 + 3.0 * u * t * t * 46.0 + t * t * t * 32.0;
    dx <= (x_right - 32.0)
}

/// Render an optically simplified, tray-optimized Backdit Shard-Shield icon into 32x32
/// straight-alpha RGBA bytes.
///
/// Uses a vibrant blue shield silhouette with a crisp 2x2 inner shard mosaic (two bright
/// white signature shards and two sky-blue companion shards) and zero dark `#111317` lines
/// so the icon remains razor-sharp at 16x16 on both light and dark Windows taskbars.
pub fn render_shard_shield_rgba_32x32() -> Vec<u8> {
    const SIZE: usize = 32;
    const SUB: usize = 4;
    const WHITE_SHARD: [u8; 3] = [0xF8, 0xFA, 0xFC];
    const SKY_SHARD: [u8; 3] = [0x89, 0xBA, 0xFF];
    const SHARDS: &[(f32, f32, f32, f32, [u8; 3])] = &[
        // Upper-left & lower-right signature diagonal shards (bright white for 16px contrast)
        (18.0, 17.0, 12.0, 12.0, WHITE_SHARD),
        (34.0, 33.0, 12.0, 12.0, WHITE_SHARD),
        // Opposite diagonal companion shards (soft sky-blue)
        (34.0, 17.0, 12.0, 12.0, SKY_SHARD),
        (18.0, 33.0, 12.0, 12.0, SKY_SHARD),
    ];

    let mut out = vec![0u8; SIZE * SIZE * 4];
    for py in 0..SIZE {
        for px in 0..SIZE {
            let mut r_acc = 0.0f32;
            let mut g_acc = 0.0f32;
            let mut b_acc = 0.0f32;
            let mut a_acc = 0.0f32;

            for sy in 0..SUB {
                for sx in 0..SUB {
                    let x = (px as f32 + (sx as f32 + 0.5) / SUB as f32) * 2.0;
                    let y = (py as f32 + (sy as f32 + 0.5) / SUB as f32) * 2.0;
                    if !point_in_shield(x, y) {
                        continue;
                    }
                    // Smooth vertical steel-blue shield gradient (#5596FA -> #2F6BE0)
                    let t = ((y - 4.0) / 56.0).clamp(0.0, 1.0);
                    let mut rgb = [
                        (85.0 + (47.0 - 85.0) * t).round() as u8,
                        (150.0 + (107.0 - 150.0) * t).round() as u8,
                        (250.0 + (224.0 - 250.0) * t).round() as u8,
                    ];
                    for &(tx, ty, tw, th, color) in SHARDS {
                        if x >= tx && x < tx + tw && y >= ty && y < ty + th {
                            rgb = color;
                            break;
                        }
                    }
                    r_acc += rgb[0] as f32;
                    g_acc += rgb[1] as f32;
                    b_acc += rgb[2] as f32;
                    a_acc += 1.0;
                }
            }

            let idx = (py * SIZE + px) * 4;
            if a_acc > 0.0 {
                let total_samples = (SUB * SUB) as f32;
                out[idx] = (r_acc / a_acc).round().clamp(0.0, 255.0) as u8;
                out[idx + 1] = (g_acc / a_acc).round().clamp(0.0, 255.0) as u8;
                out[idx + 2] = (b_acc / a_acc).round().clamp(0.0, 255.0) as u8;
                out[idx + 3] = ((a_acc / total_samples) * 255.0).round().clamp(0.0, 255.0) as u8;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shard_shield_rgba_has_expected_size_transparent_corners_and_cutouts() {
        let rgba = render_shard_shield_rgba_32x32();
        assert_eq!(rgba.len(), 32 * 32 * 4);
        // Top-left corner (0, 0) must be transparent outside the shield.
        assert_eq!(rgba[3], 0);
        // Center divider (row 15, col 16 -> svg 32, 31) is solid blue shield body (no black gap).
        let center = (15 * 32 + 16) * 4;
        assert_eq!(rgba[center + 3], 255);
        assert!(rgba[center + 2] > 200, "shield body must be vibrant blue");
        // Upper-left white signature shard center -> svg (24, 23) -> pixel (12, 11).
        let white_shard = (11 * 32 + 12) * 4;
        assert_eq!(rgba[white_shard + 3], 255);
        assert_eq!(&rgba[white_shard..white_shard + 3], &[0xF8, 0xFA, 0xFC]);
        // Upper-right sky-blue companion shard center -> svg (40, 23) -> pixel (20, 11).
        let sky_shard = (11 * 32 + 20) * 4;
        assert_eq!(rgba[sky_shard + 3], 255);
        assert_eq!(&rgba[sky_shard..sky_shard + 3], &[0x89, 0xBA, 0xFF]);
    }
}
