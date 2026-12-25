//! Crash-safe black-box audit log.
//!
//! Events are written as one JSON object per line (JSONL) into a bounded ring
//! of files. The active file is `mavguard-audit.jsonl`. When the next line
//! would push it past `max_file_bytes` it is renamed to
//! `mavguard-audit.1.jsonl`, older files shift up by one and the oldest is
//! deleted, so the directory never holds more than `max_files` files of at
//! most `max_file_bytes` each.
//!
//! Durability rules:
//!
//! * Every line is written with a single `write` call on a file opened in
//!   append mode, so a crash can at worst leave one torn line at the end.
//! * On open, a torn trailing line is truncated away and the sequence counter
//!   resumes after the last complete record, including across rotations.
//! * Safety-relevant events (everything except `ALLOWED` and `CLAMPED`) are
//!   followed by `fdatasync` immediately. High-rate events are synced at most
//!   once per `sync_interval_ms` to limit flash wear.
//! * File I/O runs on a dedicated thread behind a bounded queue. If storage
//!   stalls the queue fills and events are counted as dropped. The MAVLink
//!   path never blocks on the disk.

use serde::Serialize;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Name of the active audit file.
pub const ACTIVE_FILE: &str = "mavguard-audit.jsonl";
/// Hard cap on a single serialized record.
pub const MAX_LINE_BYTES: usize = 2048;
/// Smallest accepted `max_file_bytes`.
pub const MIN_FILE_BYTES: u64 = 4096;

/// Audit event category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// A companion request was forwarded unchanged.
    Allowed,
    /// A companion request was forwarded after limiting.
    Clamped,
    /// A companion request was refused.
    Denied,
    /// The companion heartbeat watchdog fired.
    WatchdogTrip,
    /// The vehicle left guided mode and the supervisor yielded.
    PilotOverride,
    /// Supervisor lifecycle and state information.
    System,
}

impl Kind {
    /// Name written to the `event` field.
    pub fn as_str(&self) -> &'static str {
        match self {
            Kind::Allowed => "ALLOWED",
            Kind::Clamped => "CLAMPED",
            Kind::Denied => "DENIED",
            Kind::WatchdogTrip => "WATCHDOG_TRIP",
            Kind::PilotOverride => "PILOT_OVERRIDE",
            Kind::System => "SYSTEM",
        }
    }

    /// True for events that are synced to storage immediately.
    pub fn is_critical(&self) -> bool {
        !matches!(self, Kind::Allowed | Kind::Clamped)
    }
}

/// One audit event before it is assigned a sequence number.
#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    /// Category.
    pub kind: Kind,
    /// Wall clock time of the event.
    pub wall: SystemTime,
    /// Supervisor monotonic time, milliseconds since start.
    pub mono_ms: u64,
    /// Reason code.
    pub reason: String,
    /// MAVLink message id the event refers to.
    pub msgid: Option<u32>,
    /// MAVLink message name.
    pub msg: Option<&'static str>,
    /// Source system id of the message.
    pub src_sys: Option<u8>,
    /// Source component id of the message.
    pub src_comp: Option<u8>,
    /// MAV_CMD id for command messages.
    pub command: Option<u16>,
    /// MAV_CMD name when known.
    pub command_name: Option<&'static str>,
    /// Supervisor state when the event was recorded.
    pub state: Option<&'static str>,
    /// Number of identical events suppressed since the previous record.
    pub suppressed: Option<u32>,
    /// Free-form structured detail.
    pub detail: Map<String, Value>,
}

impl Event {
    /// Create an event stamped with the current wall clock time.
    pub fn new(kind: Kind, mono_ms: u64, reason: impl Into<String>) -> Self {
        Event {
            kind,
            wall: SystemTime::now(),
            mono_ms,
            reason: reason.into(),
            msgid: None,
            msg: None,
            src_sys: None,
            src_comp: None,
            command: None,
            command_name: None,
            state: None,
            suppressed: None,
            detail: Map::new(),
        }
    }

    /// Attach message metadata.
    pub fn with_msg(mut self, msgid: u32, name: &'static str, sysid: u8, compid: u8) -> Self {
        self.msgid = Some(msgid);
        self.msg = Some(name);
        self.src_sys = Some(sysid);
        self.src_comp = Some(compid);
        self
    }

    /// Attach command metadata.
    pub fn with_command(mut self, command: u16, name: Option<&'static str>) -> Self {
        self.command = Some(command);
        self.command_name = name;
        self
    }

    /// Attach the supervisor state.
    pub fn with_state(mut self, state: &'static str) -> Self {
        self.state = Some(state);
        self
    }

    /// Attach a suppressed-duplicates count (omitted when zero).
    pub fn with_suppressed(mut self, n: u32) -> Self {
        self.suppressed = (n > 0).then_some(n);
        self
    }

    /// Add one key to the structured detail object.
    pub fn with(mut self, key: &str, value: impl Into<Value>) -> Self {
        self.detail.insert(key.to_string(), value.into());
        self
    }
}

#[derive(Serialize)]
struct Line<'a> {
    seq: u64,
    ts: String,
    mono_ms: u64,
    event: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    state: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    msg: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    msgid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    src_sys: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    src_comp: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    command: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    command_name: Option<&'static str>,
    reason: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    suppressed: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<&'a Map<String, Value>>,
}

/// Serialize an event as one JSONL line (including the trailing newline).
pub fn render_line(seq: u64, ev: &Event) -> Vec<u8> {
    let mut line = Line {
        seq,
        ts: rfc3339_utc(ev.wall),
        mono_ms: ev.mono_ms,
        event: ev.kind.as_str(),
        state: ev.state,
        msg: ev.msg,
        msgid: ev.msgid,
        src_sys: ev.src_sys,
        src_comp: ev.src_comp,
        command: ev.command,
        command_name: ev.command_name,
        reason: &ev.reason,
        suppressed: ev.suppressed,
        detail: (!ev.detail.is_empty()).then_some(&ev.detail),
    };
    let mut out = serde_json::to_vec(&line).unwrap_or_default();
    if out.len() + 1 > MAX_LINE_BYTES {
        // Oversized detail or reason: keep the record, drop the bulk.
        line.detail = None;
        let short: String = ev.reason.chars().take(200).collect();
        line.reason = &short;
        out = serde_json::to_vec(&line).unwrap_or_default();
    }
    out.push(b'\n');
    out
}

/// Format a wall clock time as RFC 3339 UTC with millisecond precision.
pub fn rfc3339_utc(t: SystemTime) -> String {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs() as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, day) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        y,
        m,
        day,
        rem / 3600,
        rem % 3600 / 60,
        rem % 60,
        d.subsec_millis()
    )
}

/// Convert days since 1970-01-01 to a proleptic Gregorian (year, month, day).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// Ring buffer settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RingConfig {
    /// Directory holding the audit files.
    pub dir: PathBuf,
    /// Maximum size of one file in bytes.
    pub max_file_bytes: u64,
    /// Maximum number of files including the active one.
    pub max_files: u32,
    /// Longest time non-critical records may sit unsynced, milliseconds.
    pub sync_interval_ms: u64,
}

/// Synchronous ring-buffer writer. Owns the active file.
#[derive(Debug)]
pub struct RingWriter {
    cfg: RingConfig,
    file: File,
    /// `file` is not the active file: a rotation moved or removed that and
    /// could not open a new one yet. Nothing may be written until
    /// [`RingWriter::reopen`] succeeds, or a record short enough to fit
    /// would land in the newest rotated file.
    detached: bool,
    size: u64,
    next_seq: u64,
    /// The last write failed and may have left part of a line behind.
    torn: bool,
    dirty: bool,
    last_sync: Instant,
}

impl RingWriter {
    /// Path of the active file.
    pub fn active_path(dir: &Path) -> PathBuf {
        dir.join(ACTIVE_FILE)
    }

    /// Path of the `n`th rotated file (1 is the most recent).
    pub fn rotated_path(dir: &Path, n: u32) -> PathBuf {
        dir.join(format!("mavguard-audit.{n}.jsonl"))
    }

    /// Open the ring, creating the directory if needed, repairing a torn
    /// trailing line and resuming the sequence counter.
    pub fn open(cfg: RingConfig) -> io::Result<Self> {
        if cfg.max_file_bytes < MIN_FILE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("max_file_bytes must be at least {MIN_FILE_BYTES}"),
            ));
        }
        if cfg.max_files == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "max_files must be at least 1",
            ));
        }
        fs::create_dir_all(&cfg.dir)?;
        let active = Self::active_path(&cfg.dir);
        let (mut last_seq, torn) = if active.exists() {
            repair_and_last_seq(&active)?
        } else {
            (None, false)
        };
        if last_seq.is_none() {
            let prev = Self::rotated_path(&cfg.dir, 1);
            if prev.exists() {
                last_seq = tail_last_seq(&prev)?.1;
            }
        }
        let file = OpenOptions::new().create(true).append(true).open(&active)?;
        let size = file.metadata()?.len();
        Ok(RingWriter {
            cfg,
            file,
            detached: false,
            size,
            next_seq: last_seq.map_or(1, |s| s + 1),
            torn,
            dirty: false,
            last_sync: Instant::now(),
        })
    }

    /// Next sequence number, or 2^53 if the sequence space is exhausted.
    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Append one event. Returns the sequence number it was written with. A
    /// record that cannot be written uses its number up, so the loss shows as
    /// a gap.
    pub fn append(&mut self, ev: &Event) -> io::Result<u64> {
        let seq = self.next_seq;
        // Never emit a number that recovery would discard on restart.
        if seq >= SEQ_LIMIT {
            return Err(io::Error::other("audit sequence exhausted"));
        }
        self.next_seq += 1;
        if self.detached {
            self.reopen()?;
        }
        let mut line = render_line(seq, ev);
        let needed = line.len() as u64 + u64::from(self.torn);
        if self.size + needed > self.cfg.max_file_bytes && self.size > 0 {
            self.rotate()?;
        }
        if self.torn {
            // Keep a half-written record from swallowing this one.
            line.insert(0, b'\n');
        }
        self.torn = true;
        self.file.write_all(&line)?;
        self.torn = false;
        self.size += line.len() as u64;
        self.dirty = true;
        if ev.kind.is_critical() {
            self.sync()?;
        }
        Ok(seq)
    }

    /// Flush file data to storage.
    pub fn sync(&mut self) -> io::Result<()> {
        if self.dirty {
            self.file.sync_data()?;
            self.dirty = false;
        }
        self.last_sync = Instant::now();
        Ok(())
    }

    /// Sync when unsynced data is older than the configured interval.
    pub fn sync_if_due(&mut self) -> io::Result<()> {
        if self.dirty
            && self.last_sync.elapsed() >= Duration::from_millis(self.cfg.sync_interval_ms)
        {
            self.sync()?;
        }
        Ok(())
    }

    fn rotate(&mut self) -> io::Result<()> {
        self.retire_active()?;
        self.reopen()
    }

    /// First half of a rotation: move the active file into the ring, or
    /// empty it when the ring has only one file. From then on the writer is
    /// detached.
    fn retire_active(&mut self) -> io::Result<()> {
        self.file.sync_all()?;
        self.dirty = false;
        let dir = &self.cfg.dir;
        let active = Self::active_path(dir);
        if self.cfg.max_files == 1 {
            OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&active)?;
        } else if active.exists() {
            // Every step can fail and be tried again with the next record, so
            // the older files are shifted only when slot 1 is taken. A retry
            // must not delete more history.
            let newest = Self::rotated_path(dir, 1);
            if newest.exists() {
                let oldest = Self::rotated_path(dir, self.cfg.max_files - 1);
                if oldest.exists() {
                    fs::remove_file(&oldest)?;
                }
                for n in (1..self.cfg.max_files - 1).rev() {
                    let from = Self::rotated_path(dir, n);
                    if from.exists() {
                        fs::rename(&from, Self::rotated_path(dir, n + 1))?;
                    }
                }
            }
            fs::rename(&active, &newest)?;
        }
        // Otherwise someone removed the active file. There is nothing to
        // rename, and shifting the older files anyway would delete one of
        // them on every record until the whole history is gone.
        self.detached = true;
        Ok(())
    }

    /// Second half of a rotation: open the active file, creating it if needed.
    fn reopen(&mut self) -> io::Result<()> {
        let active = Self::active_path(&self.cfg.dir);
        // Append mode, so every write lands at the end.
        let file = OpenOptions::new().create(true).append(true).open(&active)?;
        self.size = file.metadata()?.len();
        // A file someone else left here may end in the middle of a line.
        self.torn = self.size > 0;
        self.file = file;
        self.detached = false;
        sync_dir(&self.cfg.dir);
        Ok(())
    }
}

/// Make directory entry changes durable. Not supported on every platform, so
/// failures are ignored.
fn sync_dir(dir: &Path) {
    #[cfg(unix)]
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}

const TAIL_WINDOW: u64 = 64 * 1024;

/// A sequence number from here on is damage: at a million records per second it
/// would take 285 years to get there.
const SEQ_LIMIT: u64 = 1 << 53;

/// Read the tail of a file. Returns the offset of the tail window and its
/// bytes.
fn read_tail(path: &Path) -> io::Result<(u64, Vec<u8>)> {
    let mut f = File::open(path)?;
    let len = f.metadata()?.len();
    let start = len.saturating_sub(TAIL_WINDOW);
    f.seek(SeekFrom::Start(start))?;
    let mut buf = Vec::with_capacity((len - start) as usize);
    f.read_to_end(&mut buf)?;
    Ok((start, buf))
}

/// Return the safe truncation point and the last recoverable sequence.
/// Without a newline in a partial window we cannot safely truncate.
fn tail_last_seq(path: &Path) -> io::Result<(Option<u64>, Option<u64>)> {
    let (start, buf) = read_tail(path)?;
    let Some(end) = buf.iter().rposition(|b| *b == b'\n') else {
        return Ok(((start == 0).then_some(0), None));
    };
    let complete = end + 1;
    let seq = buf[..complete]
        .split(|b| *b == b'\n')
        .rev()
        .filter(|l| !l.is_empty())
        .find_map(|l| {
            serde_json::from_slice::<Value>(l)
                .ok()
                .and_then(|v| v.get("seq").and_then(Value::as_u64))
                .filter(|seq| *seq < SEQ_LIMIT)
        });
    Ok((Some(start + complete as u64), seq))
}

/// Repair the tail and report whether the next append needs a separator.
fn repair_and_last_seq(path: &Path) -> io::Result<(Option<u64>, bool)> {
    let len = fs::metadata(path)?.len();
    let (Some(complete_len), seq) = tail_last_seq(path)? else {
        return Ok((None, true));
    };
    if complete_len < len {
        let f = OpenOptions::new().write(true).open(path)?;
        f.set_len(complete_len)?;
        f.sync_all()?;
    }
    Ok((seq, false))
}

/// Destination for audit events.
pub trait AuditSink: Send {
    /// Record one event. Must not block.
    fn record(&mut self, ev: Event);
}

/// Sink that keeps events in memory. Used by tests.
#[derive(Debug, Clone, Default)]
pub struct MemorySink {
    events: Arc<Mutex<Vec<Event>>>,
}

impl MemorySink {
    /// Create an empty sink.
    pub fn new() -> Self {
        MemorySink::default()
    }

    /// Snapshot of everything recorded so far.
    pub fn events(&self) -> Vec<Event> {
        self.events.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl AuditSink for MemorySink {
    fn record(&mut self, ev: Event) {
        if let Ok(mut g) = self.events.lock() {
            g.push(ev);
        }
    }
}

/// Sink that discards everything.
#[derive(Debug, Clone, Copy, Default)]
pub struct NullSink;

impl AuditSink for NullSink {
    fn record(&mut self, _ev: Event) {}
}

enum Msg {
    Event(Box<Event>),
    Flush(SyncSender<()>),
    Stop,
}

/// Handle to the audit writer thread.
pub struct AuditHandle {
    tx: SyncSender<Msg>,
    dropped: Arc<AtomicU64>,
    join: Option<JoinHandle<()>>,
}

impl AuditHandle {
    /// Start the writer thread. `queue` bounds the number of pending events.
    pub fn spawn(writer: RingWriter, queue: usize) -> io::Result<Self> {
        let (tx, rx) = mpsc::sync_channel::<Msg>(queue.max(1));
        let dropped = Arc::new(AtomicU64::new(0));
        let dropped_in_thread = dropped.clone();
        let interval = Duration::from_millis(writer.cfg.sync_interval_ms.max(10));
        let join = std::thread::Builder::new()
            .name("mavguard-audit".into())
            .spawn(move || writer_loop(writer, rx, dropped_in_thread, interval))?;
        Ok(AuditHandle {
            tx,
            dropped,
            join: Some(join),
        })
    }

    /// Queue an event without blocking. If the queue is full the event is
    /// counted as dropped and a `SYSTEM audit_events_dropped` record is
    /// written once the writer catches up.
    pub fn log(&self, ev: Event) {
        match self.tx.try_send(Msg::Event(Box::new(ev))) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Block until everything queued so far is written and synced.
    pub fn flush(&self) {
        let (tx, rx) = mpsc::sync_channel(1);
        if self.tx.send(Msg::Flush(tx)).is_ok() {
            let _ = rx.recv_timeout(Duration::from_secs(5));
        }
    }

    /// Flush and stop the writer thread.
    pub fn shutdown(mut self) {
        self.stop();
    }

    fn stop(&mut self) {
        if let Some(join) = self.join.take() {
            let _ = self.tx.send(Msg::Stop);
            let _ = join.join();
        }
    }
}

impl Drop for AuditHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

impl AuditSink for AuditHandle {
    fn record(&mut self, ev: Event) {
        self.log(ev);
    }
}

fn writer_loop(
    mut writer: RingWriter,
    rx: mpsc::Receiver<Msg>,
    dropped: Arc<AtomicU64>,
    interval: Duration,
) {
    let mut last_error_report: Option<Instant> = None;
    let mut report = |e: io::Error| {
        let due = last_error_report.is_none_or(|t| t.elapsed() >= Duration::from_secs(10));
        if due {
            crate::log::error(&format!("audit write failed: {e}"));
            last_error_report = Some(Instant::now());
        }
    };
    loop {
        match rx.recv_timeout(interval) {
            Ok(Msg::Event(ev)) => {
                let lost = dropped.swap(0, Ordering::Relaxed);
                if lost > 0 {
                    let note = Event::new(Kind::System, ev.mono_ms, "audit_events_dropped")
                        .with("count", lost);
                    if let Err(e) = writer.append(&note) {
                        report(e);
                    }
                }
                if let Err(e) = writer.append(&ev) {
                    report(e);
                }
                if let Err(e) = writer.sync_if_due() {
                    report(e);
                }
            }
            Ok(Msg::Flush(done)) => {
                if let Err(e) = writer.sync() {
                    report(e);
                }
                let _ = done.send(());
            }
            Ok(Msg::Stop) | Err(RecvTimeoutError::Disconnected) => {
                if let Err(e) = writer.sync() {
                    report(e);
                }
                return;
            }
            Err(RecvTimeoutError::Timeout) => {
                if let Err(e) = writer.sync_if_due() {
                    report(e);
                }
            }
        }
    }
}

/// What produced a coalesced event, kept so that a trailing summary record
/// can still name the message it stands for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Origin {
    /// MAVLink message id.
    pub msgid: u32,
    /// Message name. Empty when the event is not tied to a message.
    pub msg: &'static str,
    /// Sender system id.
    pub src_sys: u8,
    /// Sender component id.
    pub src_comp: u8,
    /// MAV_CMD for command messages.
    pub command: Option<u16>,
}

/// Suppressed events that no later record reported, returned by
/// [`Coalescer::take_idle`] and [`Coalescer::take_all`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tail {
    /// Event class.
    pub kind: Kind,
    /// Reason code shared by the suppressed events.
    pub reason: &'static str,
    /// How many events were suppressed.
    pub count: u32,
    /// The most recent suppressed event's origin.
    pub origin: Origin,
}

#[derive(Debug, Clone, Copy)]
struct Slot {
    admitted_ms: u64,
    seen_ms: u64,
    suppressed: u32,
    origin: Origin,
}

/// Rate limiter for high-rate events of the same kind, class and reason.
///
/// The first event in a window is recorded. Later ones are counted, and the
/// count is attached to the next recorded event. When a burst ends, the
/// count that is still pending is handed back by [`Coalescer::take_idle`] so
/// that it is written as a summary record: no decision goes unaccounted.
#[derive(Debug)]
pub struct Coalescer {
    window_ms: u64,
    slots: HashMap<(Kind, u32, &'static str), Slot>,
}

impl Coalescer {
    /// Create a coalescer. A window of zero disables coalescing.
    pub fn new(window_ms: u64) -> Self {
        Coalescer {
            window_ms,
            slots: HashMap::new(),
        }
    }

    /// Decide whether to record an event now. Returns the number of events
    /// suppressed since the last admitted one, or `None` to suppress this one.
    pub fn admit(
        &mut self,
        kind: Kind,
        class: u32,
        reason: &'static str,
        now_ms: u64,
    ) -> Option<u32> {
        self.admit_from(kind, class, reason, now_ms, Origin::default())
    }

    /// Like [`Coalescer::admit`], remembering where the event came from.
    pub fn admit_from(
        &mut self,
        kind: Kind,
        class: u32,
        reason: &'static str,
        now_ms: u64,
        origin: Origin,
    ) -> Option<u32> {
        if self.window_ms == 0 {
            return Some(0);
        }
        match self.slots.get_mut(&(kind, class, reason)) {
            Some(slot) => {
                slot.seen_ms = now_ms;
                slot.origin = origin;
                if now_ms.saturating_sub(slot.admitted_ms) >= self.window_ms {
                    let n = slot.suppressed;
                    slot.admitted_ms = now_ms;
                    slot.suppressed = 0;
                    Some(n)
                } else {
                    slot.suppressed = slot.suppressed.saturating_add(1);
                    None
                }
            }
            None => {
                self.slots.insert(
                    (kind, class, reason),
                    Slot {
                        admitted_ms: now_ms,
                        seen_ms: now_ms,
                        suppressed: 0,
                        origin,
                    },
                );
                Some(0)
            }
        }
    }

    /// Forget every key that has been quiet for a full window and return the
    /// suppressed counts that were still pending on them. Call periodically.
    pub fn take_idle(&mut self, now_ms: u64) -> Vec<Tail> {
        let window = self.window_ms;
        let mut tails = Vec::new();
        self.slots.retain(|(kind, class, reason), slot| {
            if now_ms.saturating_sub(slot.seen_ms) < window {
                return true;
            }
            if slot.suppressed > 0 {
                let tail = Tail {
                    kind: *kind,
                    reason,
                    count: slot.suppressed,
                    origin: slot.origin,
                };
                tails.push((*class, tail));
            }
            false
        });
        Self::ordered(tails)
    }

    /// Return every pending suppressed count and forget all keys. Call
    /// before shutdown.
    pub fn take_all(&mut self) -> Vec<Tail> {
        let tails = self
            .slots
            .drain()
            .filter(|(_, slot)| slot.suppressed > 0)
            .map(|((kind, class, reason), slot)| {
                let tail = Tail {
                    kind,
                    reason,
                    count: slot.suppressed,
                    origin: slot.origin,
                };
                (class, tail)
            })
            .collect();
        Self::ordered(tails)
    }

    /// Stable order, so the log does not depend on hash iteration. The class
    /// comes last: denied writes of different parameters differ only in it.
    fn ordered(mut tails: Vec<(u32, Tail)>) -> Vec<Tail> {
        tails.sort_by_key(|(class, t)| {
            let origin = t.origin;
            (
                t.kind.as_str(),
                t.reason,
                origin.msgid,
                origin.command,
                *class,
            )
        });
        tails.into_iter().map(|(_, tail)| tail).collect()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::atomic::AtomicU32;

    static COUNTER: AtomicU32 = AtomicU32::new(0);

    /// Unique scratch directory under the system temp dir.
    pub(crate) fn scratch_dir(tag: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .subsec_nanos();
        let dir = std::env::temp_dir().join(format!(
            "mavguard-test-{tag}-{}-{n}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn cfg(dir: &Path, max_file_bytes: u64, max_files: u32) -> RingConfig {
        RingConfig {
            dir: dir.to_path_buf(),
            max_file_bytes,
            max_files,
            sync_interval_ms: 50,
        }
    }

    fn read_lines(path: &Path) -> Vec<Value> {
        fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).expect("valid JSON line"))
            .collect()
    }

    fn all_files(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    fn ev(kind: Kind, reason: &str) -> Event {
        Event::new(kind, 42, reason).with("pad", "x".repeat(100))
    }

    #[test]
    fn timestamps_are_rfc3339_utc() {
        let at = |s: u64, ms: u32| UNIX_EPOCH + Duration::new(s, ms * 1_000_000);
        assert_eq!(rfc3339_utc(at(0, 0)), "1970-01-01T00:00:00.000Z");
        assert_eq!(rfc3339_utc(at(951_782_400, 7)), "2000-02-29T00:00:00.007Z");
        assert_eq!(
            rfc3339_utc(at(1_700_000_000, 999)),
            "2023-11-14T22:13:20.999Z"
        );
        assert_eq!(
            rfc3339_utc(at(4_102_444_799, 0)),
            "2099-12-31T23:59:59.000Z"
        );
        assert_eq!(
            rfc3339_utc(at(1_709_251_200, 0)),
            "2024-03-01T00:00:00.000Z"
        );
    }

    #[test]
    fn record_has_all_structured_fields() {
        let dir = scratch_dir("fields");
        let mut w = RingWriter::open(cfg(&dir, 1 << 20, 3)).unwrap();
        let e = Event::new(Kind::Denied, 1234, "dangerous_command_blocked")
            .with_msg(76, "COMMAND_LONG", 255, 190)
            .with_command(183, Some("DO_SET_SERVO"))
            .with_state("ACTIVE")
            .with_suppressed(3)
            .with("detail", "MAV_CMD 183 is never forwarded");
        assert_eq!(w.append(&e).unwrap(), 1);
        let lines = read_lines(&RingWriter::active_path(&dir));
        let l = &lines[0];
        assert_eq!(l["seq"], 1);
        assert_eq!(l["event"], "DENIED");
        assert_eq!(l["mono_ms"], 1234);
        assert_eq!(l["msg"], "COMMAND_LONG");
        assert_eq!(l["msgid"], 76);
        assert_eq!(
            (l["src_sys"].as_u64(), l["src_comp"].as_u64()),
            (Some(255), Some(190))
        );
        assert_eq!(l["command"], 183);
        assert_eq!(l["command_name"], "DO_SET_SERVO");
        assert_eq!(l["reason"], "dangerous_command_blocked");
        assert_eq!(l["state"], "ACTIVE");
        assert_eq!(l["suppressed"], 3);
        assert_eq!(l["detail"]["detail"], "MAV_CMD 183 is never forwarded");
        let ts = l["ts"].as_str().unwrap();
        assert!(
            ts.len() == 24 && ts.ends_with('Z') && ts.as_bytes()[10] == b'T',
            "{ts}"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn every_kind_is_written_with_its_name() {
        let dir = scratch_dir("kinds");
        let mut w = RingWriter::open(cfg(&dir, 1 << 20, 2)).unwrap();
        let kinds = [
            (Kind::Allowed, "ALLOWED"),
            (Kind::Clamped, "CLAMPED"),
            (Kind::Denied, "DENIED"),
            (Kind::WatchdogTrip, "WATCHDOG_TRIP"),
            (Kind::PilotOverride, "PILOT_OVERRIDE"),
            (Kind::System, "SYSTEM"),
        ];
        for (k, _) in kinds {
            w.append(&Event::new(k, 0, "r")).unwrap();
        }
        let lines = read_lines(&RingWriter::active_path(&dir));
        for (i, (_, name)) in kinds.iter().enumerate() {
            assert_eq!(lines[i]["event"], *name);
            assert_eq!(lines[i]["seq"], i as u64 + 1);
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn ring_is_bounded_in_file_size_and_file_count() {
        let dir = scratch_dir("ring");
        let max_bytes = 4096u64;
        let max_files = 3u32;
        let mut w = RingWriter::open(cfg(&dir, max_bytes, max_files)).unwrap();
        let total = 400u64;
        for _ in 0..total {
            w.append(&ev(Kind::Allowed, "ok")).unwrap();
        }
        w.sync().unwrap();
        assert_eq!(
            all_files(&dir),
            vec![
                "mavguard-audit.1.jsonl".to_string(),
                "mavguard-audit.2.jsonl".to_string(),
                "mavguard-audit.jsonl".to_string()
            ]
        );
        let mut disk = 0;
        for name in all_files(&dir) {
            let len = fs::metadata(dir.join(&name)).unwrap().len();
            assert!(len <= max_bytes, "{name} is {len} bytes");
            disk += len;
        }
        assert!(disk <= max_bytes * max_files as u64);

        // Sequence numbers are contiguous from oldest to newest and end at
        // the last record written.
        let mut seqs = Vec::new();
        for path in [
            RingWriter::rotated_path(&dir, 2),
            RingWriter::rotated_path(&dir, 1),
            RingWriter::active_path(&dir),
        ] {
            for l in read_lines(&path) {
                seqs.push(l["seq"].as_u64().unwrap());
            }
        }
        assert!(seqs.windows(2).all(|w| w[1] == w[0] + 1), "gap in {seqs:?}");
        assert_eq!(*seqs.last().unwrap(), total);
        assert!(seqs[0] > 1, "oldest records must have been discarded");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The active file going away (an operator's cleanup, log rotation, or a
    /// rotation that failed halfway) used to end the log for good: every
    /// later record failed, and each attempt deleted one more old file.
    #[test]
    fn missing_active_file_costs_no_history_and_the_log_goes_on() {
        let dir = scratch_dir("missing-active");
        let mut w = RingWriter::open(cfg(&dir, 4096, 4)).unwrap();
        while !RingWriter::rotated_path(&dir, 3).exists() {
            w.append(&ev(Kind::System, "old")).unwrap();
        }
        let history: Vec<_> = (1..4)
            .map(|n| fs::read(RingWriter::rotated_path(&dir, n)).unwrap())
            .collect();
        let active = RingWriter::active_path(&dir);
        fs::rename(&active, dir.join("taken-away")).unwrap();
        while !active.exists() {
            w.append(&ev(Kind::System, "new")).unwrap();
        }
        let last = w.append(&ev(Kind::WatchdogTrip, "trip")).unwrap();
        let lines = read_lines(&active);
        assert_eq!(lines.last().unwrap()["seq"], last);
        for (n, before) in (1..4).zip(&history) {
            let now = fs::read(RingWriter::rotated_path(&dir, n)).unwrap();
            assert_eq!(&now, before, "rotated file {n}");
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The rotation renames the active file and then cannot create a new one.
    /// The writer still held the renamed file and its size, so a record too
    /// long for the file failed but a shorter one was appended to `.1`.
    #[test]
    fn failed_rotation_never_writes_into_the_rotated_file() {
        let dir = scratch_dir("failed-rotation");
        let mut w = RingWriter::open(cfg(&dir, 4096, 3)).unwrap();
        while w.size < 3600 {
            w.append(&ev(Kind::System, "old")).unwrap();
        }
        let last = w.next_seq() - 1;
        let active = RingWriter::active_path(&dir);
        let rotated = RingWriter::rotated_path(&dir, 1);
        // The rename succeeds, then something keeps the name from being
        // opened again.
        w.retire_active().unwrap();
        fs::create_dir(&active).unwrap();
        let before = fs::read(&rotated).unwrap();
        let short = ev(Kind::WatchdogTrip, "trip");
        assert!(w.size + (render_line(last + 1, &short).len() as u64) < 4096);
        for _ in 0..3 {
            assert!(w.append(&short).is_err());
        }
        assert_eq!(fs::read(&rotated).unwrap(), before);
        // The name can be used again: the log goes on, and the gap in the
        // numbers shows the three lost records.
        fs::remove_dir(&active).unwrap();
        assert_eq!(w.append(&short).unwrap(), last + 4);
        let lines = read_lines(&active);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["seq"], last + 4);
        assert_eq!(w.size, fs::metadata(&active).unwrap().len());
        assert_eq!(fs::read(&rotated).unwrap(), before);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn single_file_ring_truncates_in_place() {
        let dir = scratch_dir("single");
        let mut w = RingWriter::open(cfg(&dir, 4096, 1)).unwrap();
        for _ in 0..200 {
            w.append(&ev(Kind::System, "s")).unwrap();
        }
        assert_eq!(all_files(&dir), vec!["mavguard-audit.jsonl".to_string()]);
        assert!(fs::metadata(RingWriter::active_path(&dir)).unwrap().len() <= 4096);
        let lines = read_lines(&RingWriter::active_path(&dir));
        assert_eq!(lines.last().unwrap()["seq"], 200);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn sequence_resumes_after_restart() {
        let dir = scratch_dir("resume");
        {
            let mut w = RingWriter::open(cfg(&dir, 1 << 20, 3)).unwrap();
            for _ in 0..5 {
                w.append(&ev(Kind::System, "a")).unwrap();
            }
        }
        let mut w = RingWriter::open(cfg(&dir, 1 << 20, 3)).unwrap();
        assert_eq!(w.next_seq(), 6);
        assert_eq!(w.append(&ev(Kind::System, "b")).unwrap(), 6);
        let lines = read_lines(&RingWriter::active_path(&dir));
        let seqs: Vec<u64> = lines.iter().map(|l| l["seq"].as_u64().unwrap()).collect();
        assert_eq!(seqs, vec![1, 2, 3, 4, 5, 6]);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn sequence_resumes_from_rotated_file_when_active_is_empty() {
        let dir = scratch_dir("resume-rot");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            RingWriter::rotated_path(&dir, 1),
            b"{\"seq\":40,\"event\":\"SYSTEM\"}\n{\"seq\":41,\"event\":\"SYSTEM\"}\n",
        )
        .unwrap();
        fs::write(RingWriter::active_path(&dir), b"").unwrap();
        let w = RingWriter::open(cfg(&dir, 1 << 20, 3)).unwrap();
        assert_eq!(w.next_seq(), 42);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn torn_trailing_line_is_repaired_on_open() {
        let dir = scratch_dir("torn");
        {
            let mut w = RingWriter::open(cfg(&dir, 1 << 20, 3)).unwrap();
            for _ in 0..3 {
                w.append(&ev(Kind::Denied, "x")).unwrap();
            }
        }
        let active = RingWriter::active_path(&dir);
        let good_len = fs::metadata(&active).unwrap().len();
        // Simulate power loss in the middle of a write.
        let mut f = OpenOptions::new().append(true).open(&active).unwrap();
        f.write_all(b"{\"seq\":4,\"ts\":\"2026-01-01T00:00:0")
            .unwrap();
        drop(f);

        let mut w = RingWriter::open(cfg(&dir, 1 << 20, 3)).unwrap();
        assert_eq!(fs::metadata(&active).unwrap().len(), good_len);
        assert_eq!(w.next_seq(), 4);
        w.append(&ev(Kind::System, "after_crash")).unwrap();
        let lines = read_lines(&active);
        assert_eq!(lines.len(), 4);
        assert_eq!(lines[3]["seq"], 4);
        assert_eq!(lines[3]["reason"], "after_crash");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn file_with_only_a_torn_line_is_reset() {
        let dir = scratch_dir("torn-only");
        fs::create_dir_all(&dir).unwrap();
        fs::write(RingWriter::active_path(&dir), b"{\"seq\":1,\"ts").unwrap();
        let w = RingWriter::open(cfg(&dir, 1 << 20, 3)).unwrap();
        assert_eq!(w.next_seq(), 1);
        assert_eq!(
            fs::metadata(RingWriter::active_path(&dir)).unwrap().len(),
            0
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Zeros after the last record, as a power cut leaves them, too many to
    /// find a line end in the part that is read back.
    #[test]
    fn first_record_after_a_long_torn_line_is_a_line_of_its_own() {
        let dir = scratch_dir("torn-long");
        fs::create_dir_all(&dir).unwrap();
        let active = RingWriter::active_path(&dir);
        fs::write(&active, vec![0; TAIL_WINDOW as usize + 1]).unwrap();
        let mut w = RingWriter::open(cfg(&dir, 1 << 20, 3)).unwrap();
        w.append(&ev(Kind::System, "startup")).unwrap();
        let bytes = fs::read(&active).unwrap();
        let last = bytes.trim_ascii_end().rsplit(|b| *b == b'\n').next();
        let v: Value = serde_json::from_slice(last.unwrap()).expect("valid JSON line");
        assert_eq!(v["reason"], "startup");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn sequence_exhaustion_survives_restart() {
        let dir = scratch_dir("seq-exhausted");
        fs::create_dir_all(&dir).unwrap();
        let active = RingWriter::active_path(&dir);
        fs::write(&active, format!("{{\"seq\":{}}}\n", SEQ_LIMIT - 2)).unwrap();
        let event = ev(Kind::System, "boundary");
        let mut w = RingWriter::open(cfg(&dir, 1 << 20, 3)).unwrap();
        assert_eq!(w.append(&event).unwrap(), SEQ_LIMIT - 1);
        let before = fs::read(&active).unwrap();
        let first = w.append(&event);
        drop(w);

        let mut reopened = RingWriter::open(cfg(&dir, 1 << 20, 3)).unwrap();
        let second = reopened.append(&event);
        assert!(first.is_err() && second.is_err(), "{first:?}, {second:?}");
        assert_eq!(reopened.next_seq(), SEQ_LIMIT);
        assert_eq!(fs::read(&active).unwrap(), before);
        drop(reopened);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Counting on from a damaged number near `u64::MAX` would overflow.
    #[test]
    fn sequence_number_no_guard_can_reach_is_skipped_as_damage() {
        for damaged in [u64::MAX, u64::MAX - 1] {
            let dir = scratch_dir("seq-max");
            {
                let mut w = RingWriter::open(cfg(&dir, 1 << 20, 3)).unwrap();
                w.append(&ev(Kind::System, "a")).unwrap();
            }
            let active = RingWriter::active_path(&dir);
            let mut f = OpenOptions::new().append(true).open(&active).unwrap();
            writeln!(f, "{{\"seq\":{damaged}}}").unwrap();
            drop(f);
            let mut w = RingWriter::open(cfg(&dir, 1 << 20, 3)).unwrap();
            for expected in 2..5 {
                assert_eq!(w.append(&ev(Kind::System, "b")).unwrap(), expected);
            }
            fs::remove_dir_all(&dir).unwrap();
        }
    }

    #[test]
    fn oversized_record_is_shortened_not_dropped() {
        let e = Event::new(Kind::Denied, 1, "r").with("blob", "y".repeat(10_000));
        let line = render_line(9, &e);
        assert!(line.len() <= MAX_LINE_BYTES);
        let v: Value = serde_json::from_slice(&line).unwrap();
        assert_eq!(v["seq"], 9);
        assert_eq!(v["event"], "DENIED");
        assert!(v.get("detail").is_none());
    }

    #[test]
    fn invalid_ring_settings_are_rejected() {
        let dir = scratch_dir("invalid");
        assert!(RingWriter::open(cfg(&dir, 100, 3)).is_err());
        assert!(RingWriter::open(cfg(&dir, 1 << 20, 0)).is_err());
    }

    #[test]
    fn handle_writes_through_thread_and_flushes() {
        let dir = scratch_dir("handle");
        let w = RingWriter::open(cfg(&dir, 1 << 20, 3)).unwrap();
        let h = AuditHandle::spawn(w, 64).unwrap();
        for i in 0..20 {
            h.log(Event::new(Kind::Allowed, i, "ok"));
        }
        h.log(Event::new(
            Kind::WatchdogTrip,
            99,
            "companion_heartbeat_timeout",
        ));
        h.flush();
        let lines = read_lines(&RingWriter::active_path(&dir));
        assert_eq!(lines.len(), 21);
        assert_eq!(lines[20]["event"], "WATCHDOG_TRIP");
        h.shutdown();
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn full_queue_drops_are_counted_and_reported() {
        let dir = scratch_dir("drops");
        let w = RingWriter::open(cfg(&dir, 1 << 20, 3)).unwrap();
        let h = AuditHandle::spawn(w, 1).unwrap();
        // Simulate a burst that overflowed the queue.
        h.dropped.fetch_add(7, Ordering::Relaxed);
        h.flush();
        h.log(Event::new(Kind::System, 5, "next"));
        h.flush();
        let lines = read_lines(&RingWriter::active_path(&dir));
        assert_eq!(lines[0]["reason"], "audit_events_dropped");
        assert_eq!(lines[0]["detail"]["count"], 7);
        assert_eq!(lines[1]["reason"], "next");
        h.shutdown();
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn memory_sink_collects_events() {
        let mut sink = MemorySink::new();
        let view = sink.clone();
        sink.record(Event::new(Kind::System, 0, "a"));
        sink.record(Event::new(Kind::Denied, 1, "b"));
        let got = view.events();
        assert_eq!(got.len(), 2);
        assert_eq!(got[1].kind, Kind::Denied);
    }

    #[test]
    fn coalescer_hands_back_the_tail_of_a_burst_that_ended() {
        let origin = Origin {
            msgid: 84,
            msg: "SET_POSITION_TARGET_LOCAL_NED",
            src_sys: 1,
            src_comp: 191,
            command: None,
        };
        let mut c = Coalescer::new(1000);
        // A 10 Hz burst from t=0 to t=1400: records at 0 and 1000.
        let mut recorded = 0;
        let mut reported = 0;
        for t in (0..=1400).step_by(100) {
            if let Some(n) = c.admit_from(Kind::Denied, 84, "yielded_to_pilot", t, origin) {
                recorded += 1;
                reported += n;
            }
        }
        assert_eq!((recorded, reported), (2, 9));
        // While the burst is recent nothing is handed back.
        assert!(c.take_idle(2000).is_empty());
        // One full quiet window later the four trailing events come back.
        let tails = c.take_idle(2400);
        assert_eq!(
            tails,
            vec![Tail {
                kind: Kind::Denied,
                reason: "yielded_to_pilot",
                count: 4,
                origin
            }]
        );
        // 2 recorded + 9 folded + 4 in the tail: all 15 events accounted for.
        assert_eq!(recorded + reported + tails[0].count, 15);
        // The key is forgotten: nothing more to hand back, next event is fresh.
        assert!(c.take_idle(10_000).is_empty());
        assert_eq!(
            c.admit(Kind::Denied, 84, "yielded_to_pilot", 10_000),
            Some(0)
        );

        // take_all returns pending counts immediately, in a stable order.
        assert_eq!(c.admit(Kind::Denied, 84, "yielded_to_pilot", 10_001), None);
        assert_eq!(c.admit(Kind::Clamped, 84, "max_alt_m", 10_001), Some(0));
        assert_eq!(c.admit(Kind::Clamped, 84, "max_alt_m", 10_002), None);
        assert_eq!(c.admit(Kind::Allowed, 84, "within_policy", 10_002), Some(0));
        let all = c.take_all();
        let summary: Vec<(Kind, &str, u32)> =
            all.iter().map(|t| (t.kind, t.reason, t.count)).collect();
        assert_eq!(
            summary,
            vec![
                (Kind::Clamped, "max_alt_m", 1),
                (Kind::Denied, "yielded_to_pilot", 1)
            ]
        );
        assert!(c.take_all().is_empty());
    }

    #[test]
    fn tails_that_differ_only_in_class_keep_a_stable_order() {
        // Denied parameter writes: one class per name, all from one message.
        let origin = Origin {
            msgid: 23,
            ..Origin::default()
        };
        let pending = || {
            let mut c = Coalescer::new(1000);
            for class in 1..=16 {
                // The count tells the classes apart.
                for _ in 0..=class {
                    c.admit_from(Kind::Denied, class, "param_set", 0, origin);
                }
            }
            c
        };
        let counts = |tails: Vec<Tail>| tails.iter().map(|t| t.count).collect::<Vec<_>>();
        let expected: Vec<u32> = (1..=16).collect();
        assert_eq!(counts(pending().take_idle(1000)), expected);
        assert_eq!(counts(pending().take_all()), expected);
    }

    #[test]
    fn coalescer_folds_repeats_into_a_count() {
        let mut c = Coalescer::new(1000);
        assert_eq!(c.admit(Kind::Allowed, 84, "ok", 0), Some(0));
        for t in 1..1000 {
            assert_eq!(c.admit(Kind::Allowed, 84, "ok", t), None);
        }
        assert_eq!(c.admit(Kind::Allowed, 84, "ok", 1000), Some(999));
        assert_eq!(c.admit(Kind::Allowed, 84, "ok", 1001), None);
        // Different keys do not interfere.
        assert_eq!(c.admit(Kind::Denied, 84, "ok", 1001), Some(0));
        assert_eq!(c.admit(Kind::Allowed, 86, "ok", 1001), Some(0));
        assert_eq!(c.admit(Kind::Allowed, 84, "other", 1001), Some(0));
        // Disabled coalescer admits everything.
        let mut c = Coalescer::new(0);
        assert_eq!(c.admit(Kind::Allowed, 84, "ok", 0), Some(0));
        assert_eq!(c.admit(Kind::Allowed, 84, "ok", 0), Some(0));
    }
}
