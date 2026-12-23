//! Minimal leveled logging to stderr.
//!
//! Under systemd, stderr is captured by the journal. Each line is prefixed
//! with the sd-daemon priority marker (`<3>`, `<4>`, `<6>`, `<7>`) when the
//! process runs under the journal so that `journalctl -p` filtering works.
//!
//! After [`init`] a dedicated thread does the writing, behind a bounded queue.
//! A stderr that nobody drains, or that has been closed, costs log lines and
//! never blocks or ends the task that forwards frames.

use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::mpsc::{sync_channel, SyncSender};
use std::sync::OnceLock;
use std::time::Duration;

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
static WRITER: OnceLock<SyncSender<Msg>> = OnceLock::new();
static DROPPED: AtomicU64 = AtomicU64::new(0);

/// Log lines that may wait for a slow stderr.
const QUEUE: usize = 1024;

enum Msg {
    Line(String),
    Flush(SyncSender<()>),
}

/// Write one line. Unlike `eprintln!` this does not panic when it fails.
fn write_line(line: &str) {
    let _ = writeln!(std::io::stderr(), "{line}");
}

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
    if WRITER.get().is_some() {
        return;
    }
    let (tx, rx) = sync_channel::<Msg>(QUEUE);
    let spawned = std::thread::Builder::new()
        .name("mavguard-log".into())
        .spawn(move || {
            for msg in rx {
                match msg {
                    Msg::Line(line) => {
                        write_line(&line);
                        let lost = DROPPED.swap(0, Ordering::Relaxed);
                        if lost > 0 {
                            write_line(&format!("{lost} log lines dropped, stderr is too slow"));
                        }
                    }
                    Msg::Flush(done) => {
                        let _ = done.send(());
                    }
                }
            }
        });
    if spawned.is_ok() {
        let _ = WRITER.set(tx);
    }
}

/// Wait, at most half a second, until everything logged so far is written.
/// Call before the process exits.
pub fn flush() {
    if let Some(tx) = WRITER.get() {
        let (done, wait) = sync_channel(1);
        if tx.try_send(Msg::Flush(done)).is_ok() {
            let _ = wait.recv_timeout(Duration::from_millis(500));
        }
    }
}

fn emit(level: Level, msg: &str) {
    if level as u8 > LEVEL.load(Ordering::Relaxed) {
        return;
    }
    let line = if JOURNAL.load(Ordering::Relaxed) {
        let prio = match level {
            Level::Error => 3,
            Level::Warn => 4,
            Level::Info => 6,
            Level::Debug => 7,
        };
        format!("<{prio}>{msg}")
    } else {
        let tag = match level {
            Level::Error => "ERROR",
            Level::Warn => "WARN ",
            Level::Info => "INFO ",
            Level::Debug => "DEBUG",
        };
        format!("{tag} {msg}")
    };
    match WRITER.get() {
        Some(tx) => {
            if tx.try_send(Msg::Line(line)).is_err() {
                DROPPED.fetch_add(1, Ordering::Relaxed);
            }
        }
        None => write_line(&line),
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
