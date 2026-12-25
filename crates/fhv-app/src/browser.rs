//! Opens web pages in the default browser, with the system's own means:
//! eframe is built without its `links` feature, whose crate brings some
//! twenty others (D-090, D-140).

use std::io::{Error, Result};

use eframe::egui;

/// Pages asked for in this frame (links, `Context::open_url`).
pub fn asked(ctx: &egui::Context) -> Vec<String> {
    ctx.output_mut(|o| {
        let mut urls = Vec::new();
        o.commands.retain(|c| match c {
            egui::OutputCommand::OpenUrl(u) => {
                urls.push(u.url.clone());
                false
            }
            _ => true,
        });
        urls
    })
}

/// Only web pages: the system would also open a file or start a program,
/// and links of Sigma rules come from the rule files.
fn is_web(url: &str) -> bool {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"));
    rest.is_some_and(|r| !r.is_empty() && !r.starts_with('/'))
        && url.len() <= 2048
        && url
            .chars()
            .all(|c| crate::net::printable(c) && !c.is_whitespace() && !"\"<>\\`".contains(c))
}

pub fn open(url: &str) -> Result<()> {
    if !is_web(url) {
        return Err(Error::other("not the address of a web page"));
    }
    if cfg!(test) {
        return Ok(());
    }
    system_open(url)
}

#[cfg(windows)]
fn system_open(url: &str) -> Result<()> {
    use std::ffi::c_void;
    use std::ptr::null;
    #[link(name = "shell32")]
    unsafe extern "system" {
        fn ShellExecuteW(
            window: *const c_void,
            verb: *const u16,
            file: *const u16,
            parameters: *const u16,
            directory: *const u16,
            show: i32,
        ) -> isize;
    }
    const SHOW_NORMAL: i32 = 1;
    let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let (verb, file) = (wide("open"), wide(url));
    // SAFETY: both strings end with a NUL and outlive the call; the other
    // pointers may be null.
    let r = unsafe {
        ShellExecuteW(
            null(),
            verb.as_ptr(),
            file.as_ptr(),
            null(),
            null(),
            SHOW_NORMAL,
        )
    };
    // Documented: above 32 is a success.
    if r > 32 {
        Ok(())
    } else {
        Err(Error::other(format!("Windows error {r}")))
    }
}

#[cfg(not(windows))]
fn system_open(url: &str) -> Result<()> {
    let program = if cfg!(target_os = "macos") {
        "/usr/bin/open"
    } else {
        "xdg-open"
    };
    let mut child = std::process::Command::new(program).arg(url).spawn()?;
    // Waited for, or it stays a zombie.
    std::thread::spawn(move || child.wait());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_web_pages_are_opened() {
        for ok in [
            "https://github.com/0xRD/forhunt-viewer/issues/new",
            "http://example.com/a,b?c=d&e=%20f#g",
        ] {
            assert!(open(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "https://",
            "file:///C:/Windows/System32/calc.exe",
            "C:\\Windows\\System32\\calc.exe",
            "\\\\198.51.100.7\\share\\a.exe",
            "ms-settings:",
            "HTTPS//example.com",
            "https:///etc/passwd",
            "https://example.com/a b",
            "https://example.com/\" --flag",
            "https://example.com/\u{202e}gpj.exe",
            "--help",
        ] {
            assert!(open(bad).is_err(), "{bad}");
        }
    }
}
