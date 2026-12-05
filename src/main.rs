#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod ui;

use gpui::{
    App, Application, Bounds, TitlebarOptions, WindowBounds, WindowOptions, prelude::*, px, size,
};
use ui::state::{ActiveModal, BottomTab, LaunchOptions, SidebarTab, ViewMode};
use ui::workspace::VoidWorkspace;

fn parse_cli_args() -> LaunchOptions {
    let mut opts = LaunchOptions::default();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--view" => {
                if let Some(v) = args.next() {
                    opts.view = match v.to_ascii_lowercase().as_str() {
                        "overview" => Some(ViewMode::Overview),
                        "split" => Some(ViewMode::Split),
                        "disasm" => Some(ViewMode::Disasm),
                        "decompile" => Some(ViewMode::Decompile),
                        "graph" => Some(ViewMode::Graph),
                        "hex" => Some(ViewMode::Hex),
                        _ => None,
                    };
                }
            }
            "--tab" => {
                if let Some(t) = args.next() {
                    opts.tab = match t.to_ascii_lowercase().as_str() {
                        "funcs" | "functions" => Some(SidebarTab::Functions),
                        "exp" | "exports" => Some(SidebarTab::Exports),
                        "imp" | "imports" => Some(SidebarTab::Imports),
                        "str" | "strings" => Some(SidebarTab::Strings),
                        "sec" | "sections" => Some(SidebarTab::Sections),
                        _ => None,
                    };
                }
            }
            "--drawer" => {
                if let Some(d) = args.next() {
                    opts.drawer = match d.to_ascii_lowercase().as_str() {
                        "aob" | "search" => Some(BottomTab::AobSearch),
                        "bookmarks" => Some(BottomTab::Bookmarks),
                        "patches" => Some(BottomTab::Patches),
                        "log" => Some(BottomTab::Log),
                        _ => None,
                    };
                }
            }
            "--aob" => {
                opts.aob = args.next();
            }
            "--modal" => {
                if let Some(m) = args.next() {
                    opts.modal = match m.to_ascii_lowercase().as_str() {
                        "palette" | "command" => Some(ActiveModal::CommandPalette),
                        "goto" => Some(ActiveModal::GoTo),
                        "aob" => Some(ActiveModal::AobScan),
                        _ => None,
                    };
                }
            }
            "--func" => {
                opts.func = args.next();
            }
            other if !other.starts_with("--") && opts.binary_path.is_none() => {
                opts.binary_path = Some(arg);
            }
            _ => {}
        }
    }
    opts
}

fn main() {
    let launch = parse_cli_args();

    Application::new().run(move |cx: &mut App| {
        cx.on_window_closed(|cx| {
            if cx.windows().is_empty() {
                cx.quit();
            }
        })
        .detach();

        let initial_size = if let Some(display) = cx.primary_display() {
            let db = display.bounds().size;
            let w = (f32::from(db.width) * 0.88).clamp(960.0, 1440.0);
            let h = (f32::from(db.height) * 0.84).clamp(600.0, 820.0);
            size(px(w), px(h))
        } else {
            size(px(1280.0), px(760.0))
        };
        let bounds = Bounds::centered(None, initial_size, cx);
        let init = launch.clone();

        if let Ok(handle) = cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                window_min_size: Some(size(px(960.0), px(600.0))),
                is_movable: true,
                is_resizable: true,
                is_minimizable: true,
                titlebar: Some(TitlebarOptions {
                    title: Some("Void-Reverse — Binary Analysis & Decompiler".into()),
                    appears_transparent: true,
                    traffic_light_position: None,
                }),
                ..Default::default()
            },
            move |window, cx| {
                let view = cx.new(|cx| VoidWorkspace::new(init.clone(), cx));
                let focus = view.read(cx).state.root_focus.clone();
                focus.focus(window);
                view
            },
        ) {
            let _ = handle;
            cx.activate(true);
        }
    });
}
