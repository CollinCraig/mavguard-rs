//! Minimal leveled logging to stderr.
//!
//! Under systemd, stderr is captured by the journal. Each line is prefixed
//! with the sd-daemon priority marker (`<3>`, `<4>`, `<6>`, `<7>`) when the
//! process runs under the journal so that `journalctl -p` filtering works.

use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

/// Log verbosity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// Failures that need attention.
    Error = 0,
    /// Unexpected but handled conditions.
    Warn = 1,
    /// Lifecycle and state changes.
    Info = 2,
    /// Verbose diagnostics.
    Debug = 3,
}

static LEVEL: AtomicU8 = AtomicU8::new(Level::Info as u8);
static JOURNAL: AtomicBool = AtomicBool::new(false);

/// Parse a level name.
pub fn parse_level(s: &str) -> Option<Level> {
    match s.trim().to_ascii_lowercase().as_str() {
        "error" => Some(Level::Error),
        "warn" | "warning" => Some(Level::Warn),
        "info" => Some(Level::Info),
        "debug" => Some(Level::Debug),
        _ => None,
    }
}

/// Set the verbosity and detect whether stderr is the systemd journal.
pub fn init(level: Level) {
    LEVEL.store(level as u8, Ordering::Relaxed);
    JOURNAL.store(
        std::env::var_os("JOURNAL_STREAM").is_some(),
        Ordering::Relaxed,
    );
}

fn emit(level: Level, msg: &str) {
    if level as u8 > LEVEL.load(Ordering::Relaxed) {
        return;
    }
    if JOURNAL.load(Ordering::Relaxed) {
        let prio = match level {
            Level::Error => 3,
            Level::Warn => 4,
            Level::Info => 6,
            Level::Debug => 7,
        };
        eprintln!("<{prio}>{msg}");
    } else {
        let tag = match level {
            Level::Error => "ERROR",
            Level::Warn => "WARN ",
            Level::Info => "INFO ",
            Level::Debug => "DEBUG",
        };
        eprintln!("{tag} {msg}");
    }
}

/// Log at error level.
pub fn error(msg: &str) {
    emit(Level::Error, msg);
}

/// Log at warn level.
pub fn warn(msg: &str) {
    emit(Level::Warn, msg);
}

/// Log at info level.
pub fn info(msg: &str) {
    emit(Level::Info, msg);
}

/// Log at debug level.
pub fn debug(msg: &str) {
    emit(Level::Debug, msg);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn level_names_parse() {
        assert_eq!(parse_level("error"), Some(Level::Error));
        assert_eq!(parse_level("WARN"), Some(Level::Warn));
        assert_eq!(parse_level("warning"), Some(Level::Warn));
        assert_eq!(parse_level(" info "), Some(Level::Info));
        assert_eq!(parse_level("debug"), Some(Level::Debug));
        assert_eq!(parse_level("loud"), None);
        assert!(Level::Error < Level::Debug);
    }
}
