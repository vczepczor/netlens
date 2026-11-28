//! System tray icon: keeps NetScope reachable while scheduled scans run in
//! the background with the window hidden.
//!
//! Menu: open the window, run all enabled schedules now, quit. The tooltip
//! shows the next scheduled scan. Texts follow the UI language.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use chrono::{Local, TimeZone};
use netscope_core::scheduler::Scheduler;
use netscope_core::store::Store;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, Runtime};

use crate::{notify, settings};

const TRAY_ID: &str = "main";
const MENU_OPEN: &str = "open";
const MENU_RUN_ALL: &str = "run-all";
const MENU_QUIT: &str = "quit";

/// Command-line flag used by autostart: start hidden in the tray.
pub const MINIMIZED_ARG: &str = "--minimized";

/// Tray state the window-close handler needs synchronously.
#[derive(Default)]
pub struct TrayState {
    /// At least one schedule is enabled (closing the window then hides it).
    has_active_schedules: AtomicBool,
    /// The "still running in the tray" hint was shown in this session.
    hint_shown: AtomicBool,
}

struct Texts {
    open: &'static str,
    run_all: &'static str,
    quit: &'static str,
    next: &'static str,
    none: &'static str,
    hint: (&'static str, &'static str),
}

fn texts(language: &str) -> Texts {
    if language == "cs" {
        Texts {
            open: "Otevřít NetScope",
            run_all: "Spustit plánované skeny teď",
            quit: "Ukončit NetScope",
            next: "další plánovaný sken",
            none: "žádný zapnutý plánovaný sken",
            hint: (
                "NetScope běží dál v liště",
                "Plánované skeny poběží i se zavřeným oknem. Ukončit můžeš přes ikonu v liště.",
            ),
        }
    } else {
        Texts {
            open: "Open NetScope",
            run_all: "Run scheduled scans now",
            quit: "Quit NetScope",
            next: "next scheduled scan",
            none: "no enabled scheduled scan",
            hint: (
                "NetScope keeps running in the tray",
                "Scheduled scans run with the window closed. Quit from the tray icon.",
            ),
        }
    }
}

fn build_menu<R: Runtime>(app: &AppHandle<R>, t: &Texts) -> tauri::Result<Menu<R>> {
    let open = MenuItem::with_id(app, MENU_OPEN, t.open, true, None::<&str>)?;
    let run_all = MenuItem::with_id(app, MENU_RUN_ALL, t.run_all, true, None::<&str>)?;
    let separator = PredefinedMenuItem::separator(app)?;
    let quit = MenuItem::with_id(app, MENU_QUIT, t.quit, true, None::<&str>)?;
    Menu::with_items(app, &[&open, &run_all, &separator, &quit])
}

/// Show, unminimize and focus the main window.
pub fn show_main_window<R: Runtime>(app: &AppHandle<R>) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

/// Run every enabled schedule now, one after another.
fn run_all_schedules<R: Runtime>(app: &AppHandle<R>) {
    let store = app.state::<Store>().inner().clone();
    let scheduler = app.state::<Arc<Scheduler>>().inner().clone();
    tauri::async_runtime::spawn(async move {
        let Ok(schedules) = store.list_schedules().await else {
            return;
        };
        for schedule in schedules.iter().filter(|s| s.settings.enabled) {
            if let Err(err) = scheduler.run_schedule(schedule.id, true).await {
                eprintln!("schedule {} failed: {err}", schedule.id);
            }
        }
    });
}

/// Create the tray icon (once, at startup).
pub fn create<R: Runtime>(app: &AppHandle<R>) -> tauri::Result<()> {
    let t = texts(&settings::language(app));
    let mut builder = TrayIconBuilder::with_id(TRAY_ID)
        .tooltip("NetScope")
        .menu(&build_menu(app, &t)?)
        // Left click opens the window; the menu is on the right button.
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            MENU_OPEN => show_main_window(app),
            MENU_RUN_ALL => run_all_schedules(app),
            MENU_QUIT => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder.build(app)?;
    refresh(app);
    Ok(())
}

fn format_next(ms: f64, language: &str) -> Option<String> {
    let time = Local.timestamp_millis_opt(ms as i64).single()?;
    let pattern = if language == "cs" {
        "%-d. %-m. %H:%M"
    } else {
        "%Y-%m-%d %H:%M"
    };
    Some(time.format(pattern).to_string())
}

/// Update menu texts (language), tooltip (next run) and whether closing the
/// window should keep the app in the tray. Call after schedules or the
/// language change.
pub fn refresh<R: Runtime>(app: &AppHandle<R>) {
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let language = settings::language(&app);
        let t = texts(&language);
        let schedules = app
            .state::<Store>()
            .list_schedules()
            .await
            .unwrap_or_default();
        let next = schedules
            .iter()
            .filter(|s| s.settings.enabled)
            .filter_map(|s| s.next_run_ms)
            .min_by(f64::total_cmp);
        let active = schedules.iter().any(|s| s.settings.enabled);
        app.state::<TrayState>()
            .has_active_schedules
            .store(active, Ordering::Relaxed);

        let tooltip = match next.and_then(|ms| format_next(ms, &language)) {
            Some(when) => format!("NetScope – {}: {when}", t.next),
            None => format!("NetScope – {}", t.none),
        };
        if let Some(tray) = app.tray_by_id(TRAY_ID) {
            let _ = tray.set_tooltip(Some(tooltip));
            if let Ok(menu) = build_menu(&app, &t) {
                let _ = tray.set_menu(Some(menu));
            }
        }
    });
}

/// Closing the main window: keep running in the tray when schedules are
/// enabled and the user wants that; returns `true` if the window was hidden.
pub fn hide_on_close<R: Runtime>(app: &AppHandle<R>) -> bool {
    let state = app.state::<TrayState>();
    if !state.has_active_schedules.load(Ordering::Relaxed) || !settings::hide_on_close(app) {
        return false;
    }
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.hide();
    }
    if !state.hint_shown.swap(true, Ordering::Relaxed) {
        let (title, body) = texts(&settings::language(app)).hint;
        if let Err(err) = notify::show(app, title, body) {
            eprintln!("failed to show notification: {}", err.message);
        }
    }
    true
}
