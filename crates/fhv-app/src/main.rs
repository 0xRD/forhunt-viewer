//! forhunt-viewer: a fast timeline / CSV viewer for forensic analysts.

// No console window on Windows release builds.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
//!
//! ```text
//! forhunt-viewer [FILE...]
//! ```

mod app;
mod appearance;
mod around;
mod autosize;
mod browser;
mod colorder;
mod convert;
mod copyfmt;
mod datefmt;
mod dupes;
mod fonts;
mod grid;
mod groups;
mod iocs;
mod iocs_app;
mod jsonlog;
mod lookup;
#[cfg(target_os = "macos")]
mod macos;
mod net;
mod netlog;
mod querybar;
mod rules;
mod secrets;
mod selection;
mod session;
mod settings;
mod sigma;
mod sigma_ui;
mod tab;
#[cfg(test)]
mod tests_logs_audit;
mod theme;
mod tz;
#[cfg(test)]
mod ui_tests;
#[cfg(test)]
mod ui_tests_appearance;
#[cfg(test)]
mod ui_tests_around;
#[cfg(test)]
mod ui_tests_audit;
#[cfg(test)]
mod ui_tests_columns;
#[cfg(test)]
mod ui_tests_groups;
#[cfg(test)]
mod ui_tests_iocs;
#[cfg(test)]
mod ui_tests_issues;
#[cfg(test)]
mod ui_tests_jsonlog;
#[cfg(test)]
mod ui_tests_menus;
#[cfg(test)]
mod ui_tests_netlog;
#[cfg(test)]
mod ui_tests_rules;
#[cfg(test)]
mod ui_tests_selection;
#[cfg(test)]
mod ui_tests_sigma;
mod update;
mod widgets;

use std::path::PathBuf;

use eframe::egui;

fn main() -> eframe::Result {
    #[cfg(target_os = "macos")]
    macos::install_open_handler();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("forhunt-viewer {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!(
            "forhunt-viewer {}: fast timeline / CSV viewer\n\nusage: forhunt-viewer [PATH...]\n\nPATH: a CSV/TSV, a firewall, VPN, web server or proxy log, a log in JSON (Microsoft 365, Entra ID, CloudTrail, any other), or Windows event logs (.evtx), $MFT, $J, prefetch (.pf), registry hives, Outlook mailboxes (.ost, .pst) or a folder of them\n(parsed by forhunt into one timeline). Files are opened read-only; indexes and\nparsed timelines are cached in the OS cache directory.",
            env!("CARGO_PKG_VERSION")
        );
        return Ok(());
    }
    // Files: every argument that is not an option or an option's value;
    // everything after `--`. macOS may add `-psn_...` (process serial).
    let mut files: Vec<PathBuf> = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--" => {
                files.extend(it.by_ref().map(PathBuf::from));
                break;
            }
            a if a.starts_with("-psn_") || a.starts_with("--") => {}
            a => files.push(PathBuf::from(a)),
        }
    }
    let mut opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("forhunt-viewer")
            .with_inner_size([1500.0, 900.0])
            .with_drag_and_drop(true)
            .with_icon(egui::IconData {
                rgba: include_bytes!("../../../packaging/icons/icon-128.rgba").to_vec(),
                width: 128,
                height: 128,
            }),
        ..Default::default()
    };
    // Hidden scroll benchmark (docs/PERF.md) measures frames without vsync.
    opts.glow_options.vsync = std::env::var_os("FHV_BENCH_SCROLL").is_none();
    let ended = eframe::run_native(
        "forhunt-viewer",
        opts,
        Box::new(move |cc| {
            #[cfg(target_os = "macos")]
            macos::set_context(&cc.egui_ctx);
            Ok(Box::new(app::App::new(cc, files)))
        }),
    );
    if let Err(e) = &ended {
        // A Windows release build has no console: without this, the window
        // closes and nothing says why.
        eprintln!("forhunt-viewer: {e}");
        rfd::MessageDialog::new()
            .set_level(rfd::MessageLevel::Error)
            .set_title("forhunt-viewer cannot start")
            .set_description(why_not_started(e))
            .show();
    }
    ended
}

/// What to tell the user when the window cannot be shown.
fn why_not_started(e: &eframe::Error) -> String {
    use eframe::Error::{Glutin, NoGlutinConfigs, OpenGL};
    let graphics = matches!(e, OpenGL(_) | Glutin(_) | NoGlutinConfigs(..));
    let mut s = if graphics {
        "The graphics driver of this computer does not offer OpenGL 2.0, which forhunt-viewer \
         needs to draw its window.\n\n\
         - Update the graphics driver.\n\
         - In a virtual machine: turn 3D acceleration on and install the guest tools.\n\
         - Over a remote session: try at the computer itself."
            .to_string()
    } else {
        "The window could not be opened.".to_string()
    };
    if graphics && cfg!(windows) {
        s += "\n- Install the \"OpenCL, OpenGL and Vulkan Compatibility Pack\" from the \
              Microsoft Store.";
    }
    if graphics && cfg!(all(windows, target_arch = "aarch64")) {
        s += "\n- Use the x86_64 version of forhunt-viewer: some drivers for ARM offer OpenGL \
              to it only.";
    }
    s + &format!("\n\nDetails: {e}")
}

#[cfg(test)]
mod start_tests {
    use super::*;

    #[test]
    fn a_failed_start_says_what_to_do() {
        let e = eframe::egui_glow::PainterError::from("requires opengl 2.0+".to_string());
        let s = why_not_started(&eframe::Error::OpenGL(e));
        assert!(s.contains("graphics driver") && s.contains("requires opengl 2.0+"));
        let s = why_not_started(&eframe::Error::AppCreation("no space left".into()));
        assert!(!s.contains("driver") && s.contains("no space left"));
    }
}
