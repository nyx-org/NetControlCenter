//! NetControlCenter UI: unprivileged egui/wgpu dashboard.
#![deny(clippy::todo, clippy::unimplemented)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod mock_sim;
mod model;
mod state;
mod theme;
mod transport;
mod util;
mod views;
mod widgets;
mod wg_conf;

use eframe::egui;
use windows_sys::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS};
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONINFORMATION, MB_OK};

const MUTEX_NAME: &str = "Local\\NetControlCenter_UI_Singleton";

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

enum Singleton {
    /// We own the mutex; the handle is leaked so it lives for the whole process.
    Owner,
    AlreadyRunning,
    /// Mutex could not be created (fail-open: do not block the user).
    Unavailable,
}

fn acquire_singleton() -> Singleton {
    let name = wide(MUTEX_NAME);
    // SAFETY: `name` is a valid NUL-terminated UTF-16 string that outlives the call; the
    // returned handle is intentionally leaked so the mutex lives until process exit.
    unsafe {
        let h = CreateMutexW(std::ptr::null(), 0, name.as_ptr());
        if h.is_null() {
            return Singleton::Unavailable;
        }
        if GetLastError() == ERROR_ALREADY_EXISTS {
            Singleton::AlreadyRunning
        } else {
            Singleton::Owner
        }
    }
}

fn message_box(text: &str, caption: &str) {
    let (t, c) = (wide(text), wide(caption));
    // SAFETY: both buffers are valid NUL-terminated UTF-16 strings for the call duration.
    unsafe {
        MessageBoxW(std::ptr::null_mut(), t.as_ptr(), c.as_ptr(), MB_OK | MB_ICONINFORMATION);
    }
}

fn main() -> eframe::Result {
    let mock = std::env::args().skip(1).any(|a| a == "--mock");
    match acquire_singleton() {
        Singleton::AlreadyRunning => {
            message_box("NetControlCenter UI is already running.", "NetControlCenter");
            return Ok(());
        }
        Singleton::Owner | Singleton::Unavailable => {}
    }
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(if mock { "NetControlCenter [MOCK]" } else { "NetControlCenter" })
            .with_inner_size([1200.0, 760.0])
            .with_min_inner_size([1024.0, 680.0]),
        renderer: eframe::Renderer::Wgpu,
        ..Default::default()
    };
    eframe::run_native(
        "NetControlCenter",
        options,
        Box::new(move |cc| {
            let app = app::App::new(cc, mock)?;
            Ok(Box::new(app))
        }),
    )
}
