//! Async daemon: wires transports to the routing core.
//!
//! One task owns the [`Guard`] and all parser state, so there are no locks on
//! the safety path. Transports run in their own tasks and exchange bytes with
//! this task over bounded channels.
//!
//! Flight controller events have their own queue, which is drained before
//! companion events, so companion traffic can never delay vehicle telemetry.
//! Companion bytes are parsed within a per-peer and per-link budget. Bytes
//! over budget are dropped unparsed, which bounds what any unauthenticated
//! peer can make the guard spend and keeps a flood from one peer from
//! starving the heartbeats of another.

use crate::audit::AuditSink;
use crate::config::Config;
use crate::guard::{Guard, Output, Stats};
use crate::mavlink_v2::Parser;
use crate::transport::{
    spawn_fc_link, spawn_link, LinkEvent, LinkHandle, LinkId, Outbound, PeerId,
};
use serde_json::json;
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio::time::MissedTickBehavior;

/// Watchdog evaluation period.
pub const TICK_MS: u64 = 10;

const FC_LINK: LinkId = 0;
const FC_EVENT_QUEUE: usize = 1024;
const EVENT_QUEUE: usize = 2048;
const FC_OUT_QUEUE: usize = 1024;
const COMPANION_OUT_QUEUE: usize = 2048;
const EVENT_BATCH: usize = 64;

/// Length of one companion parse-budget window.
pub const BUDGET_WINDOW_MS: u64 = 100;
/// Bytes one companion peer may have parsed per window (320 KiB/s), several
/// times what a 921600 baud flight controller link can carry. Bytes over the
/// budget are dropped unparsed.
pub const PEER_BUDGET_BYTES: usize = 32 * 1024;
/// Bytes all peers of one companion endpoint together may have parsed per
/// window (1.25 MiB/s). Bounds the cost of many connections or of a UDP
/// sender that rotates its source port to look like new peers.
pub const LINK_BUDGET_BYTES: usize = 128 * 1024;
/// Bytes per window that a peer connected for at least one full window is
/// still allowed when its endpoint's budget is used up (40 KiB/s, more than
/// ten times a 50 Hz setpoint stream with heartbeats). Peers flooding the
/// same endpoint therefore cannot crowd out a quiet, established companion.
pub const PEER_RESERVE_BYTES: usize = 4 * 1024;
/// Shortest interval between two rate-limit audit records for one peer.
const RATE_LIMIT_REPORT_MS: u64 = 1000;

/// Bytes counted in the current budget window.
#[derive(Debug, Clone, Copy, Default)]
struct Window {
    index: u64,
    used: usize,
}

impl Window {
    fn roll(&mut self, now_ms: u64) {
        let index = now_ms / BUDGET_WINDOW_MS;
        if index != self.index {
            self.index = index;
            self.used = 0;
        }
    }
}

/// Parse budget of one companion peer.
#[derive(Debug, Clone, Copy)]
struct PeerBudget {
    since_ms: u64,
    window: Window,
    dropped: u64,
    reported_ms: Option<u64>,
}

impl PeerBudget {
    fn new(now_ms: u64) -> Self {
        PeerBudget {
            since_ms: now_ms,
            window: Window::default(),
            dropped: 0,
            reported_ms: None,
        }
    }
}

/// How many of `len` bytes that just arrived from a peer may be parsed. The
/// rest are counted as dropped and must be thrown away unparsed.
fn admit(link: &mut Window, peer: &mut PeerBudget, now_ms: u64, len: usize) -> usize {
    link.roll(now_ms);
    peer.window.roll(now_ms);
    let peer_room = PEER_BUDGET_BYTES.saturating_sub(peer.window.used);
    let link_room = LINK_BUDGET_BYTES.saturating_sub(link.used);
    let established = now_ms.saturating_sub(peer.since_ms) >= BUDGET_WINDOW_MS;
    let reserve_room = if established {
        PEER_RESERVE_BYTES.saturating_sub(peer.window.used)
    } else {
        0
    };
    let take = len.min(peer_room).min(link_room.max(reserve_room));
    peer.window.used += take;
    link.used += take;
    peer.dropped += (len - take) as u64;
    take
}

/// A bound, not yet running daemon.
pub struct Daemon {
    guard: Guard,
    fc: LinkHandle,
    companions: Vec<LinkHandle>,
    fc_events: mpsc::Receiver<(LinkId, LinkEvent)>,
    events: mpsc::Receiver<(LinkId, LinkEvent)>,
    start: Instant,
    fc_parser: Parser,
    fc_peer: Option<PeerId>,
    fc_foreign_dropped: u64,
    fc_refused: u64,
    parsers: HashMap<PeerId, Parser>,
    peer_link: HashMap<PeerId, LinkId>,
    budgets: HashMap<PeerId, PeerBudget>,
    link_windows: Vec<Window>,
    companion_rate_limited: u64,
    fc_tx_dropped: u64,
    fc_urgent_dropped: u64,
    companion_tx_dropped: u64,
    last_tick_ms: u64,
}

impl Daemon {
    /// Open every endpoint and prepare the routing core. Listening sockets
    /// are bound before this returns, so a caller can read their addresses
    /// with [`Daemon::companion_addrs`].
    pub async fn bind(cfg: &Config, audit: Box<dyn AuditSink>) -> io::Result<Daemon> {
        let (fc_etx, fc_erx) = mpsc::channel(FC_EVENT_QUEUE);
        let (etx, erx) = mpsc::channel(EVENT_QUEUE);
        let fc = spawn_fc_link(&cfg.fc, cfg.fc_peer, FC_LINK, fc_etx, FC_OUT_QUEUE).await?;
        let mut companions = Vec::new();
        for (i, ep) in cfg.companions.iter().enumerate() {
            companions.push(spawn_link(ep, i + 1, etx.clone(), COMPANION_OUT_QUEUE).await?);
        }
        let start = Instant::now();
        let mut guard = Guard::new(cfg.guard.clone(), audit, 0);
        let lim = &cfg.guard.policy.limits;
        guard.system_event(
            0,
            "startup",
            json!({
                "version": env!("CARGO_PKG_VERSION"),
                "fc": cfg.fc.to_string(),
                "fc_peer": cfg.fc_peer.map(|a| a.to_string()),
                "companion": cfg.companions.iter().map(|e| e.to_string()).collect::<Vec<_>>(),
                "min_alt_m": lim.min_alt_m,
                "max_alt_m": lim.max_alt_m,
                "max_radius_m": lim.max_radius_m,
                "max_horiz_speed_mps": lim.max_horiz_speed_mps,
                "max_climb_rate_mps": lim.max_climb_rate_mps,
                "max_descent_rate_mps": lim.max_descent_rate_mps,
                "max_yaw_rate_rad_s": lim.max_yaw_rate_rad_s,
                "companion_heartbeat_timeout_ms": cfg.guard.supervisor.companion_heartbeat_timeout_ms,
                "watchdog_fallback_mode": cfg.guard.supervisor.fallback_mode,
            }),
        );
        let link_windows = vec![Window::default(); companions.len()];
        Ok(Daemon {
            guard,
            fc,
            companions,
            fc_events: fc_erx,
            events: erx,
            start,
            fc_parser: Parser::new(),
            fc_peer: None,
            fc_foreign_dropped: 0,
            fc_refused: 0,
            parsers: HashMap::new(),
            peer_link: HashMap::new(),
            budgets: HashMap::new(),
            link_windows,
            companion_rate_limited: 0,
            fc_tx_dropped: 0,
            fc_urgent_dropped: 0,
            companion_tx_dropped: 0,
            last_tick_ms: 0,
        })
    }

    /// Local addresses of the companion endpoints, in configuration order.
    /// `None` for endpoints that do not bind a socket.
    pub fn companion_addrs(&self) -> Vec<Option<SocketAddr>> {
        self.companions.iter().map(|l| l.local_addr).collect()
    }

    /// Local address of the flight controller endpoint, for endpoints that
    /// bind a socket (`udp://`, `udpout://`).
    pub fn fc_addr(&self) -> Option<SocketAddr> {
        self.fc.local_addr
    }

    fn now_ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    /// Run until `shutdown` resolves. Returns the final counters.
    pub async fn run(mut self, shutdown: impl Future<Output = ()>) -> Stats {
        let mut tick = tokio::time::interval(Duration::from_millis(TICK_MS));
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        tokio::pin!(shutdown);
        let mut out = Vec::new();
        loop {
            tokio::select! {
                biased;
                _ = &mut shutdown => break,
                ev = self.fc_events.recv() => {
                    let Some((link, ev)) = ev else { break };
                    self.on_link_event(link, ev, &mut out);
                }
                ev = self.events.recv() => {
                    let Some((link, ev)) = ev else { break };
                    self.on_link_event(link, ev, &mut out);
                }
                _ = tick.tick() => {}
            }
            // Drain bounded batches, flight controller first, so that vehicle
            // telemetry is never queued behind companion traffic and a busy
            // link cannot starve the timer.
            for _ in 0..EVENT_BATCH {
                match self.fc_events.try_recv() {
                    Ok((link, ev)) => self.on_link_event(link, ev, &mut out),
                    Err(_) => break,
                }
            }
            // Queued telemetry refuses companion control, so what arrives
            // meanwhile is processed first, up to one more batch in total.
            let mut fc_room = EVENT_BATCH;
            for _ in 0..EVENT_BATCH {
                let Ok((link, ev)) = self.events.try_recv() else {
                    break;
                };
                while fc_room > 0 {
                    let Ok((fc_link, fc_ev)) = self.fc_events.try_recv() else {
                        break;
                    };
                    fc_room -= 1;
                    self.on_link_event(fc_link, fc_ev, &mut out);
                }
                self.on_link_event(link, ev, &mut out);
            }
            // The watchdog is evaluated on wall time, not on which branch
            // happened to win the select.
            let now = self.now_ms();
            if now.saturating_sub(self.last_tick_ms) >= TICK_MS {
                self.last_tick_ms = now;
                // The batch above is bounded, so newer telemetry may wait.
                self.note_fc_backlog(now);
                self.guard.on_tick(now, &mut out);
            }
            self.dispatch(&mut out);
        }
        let now = self.now_ms();
        self.guard.flush_audit(now);
        crate::log::flush();
        let stats = self.guard.stats();
        let fc = self.fc_parser.stats();
        self.guard.system_event(
            now,
            "shutdown",
            json!({
                "fc_frames": stats.fc_frames,
                "companion_frames": stats.companion_frames,
                "allowed": stats.allowed,
                "clamped": stats.clamped,
                "denied": stats.denied,
                "watchdog_trips": stats.watchdog_trips,
                "pilot_overrides": stats.pilot_overrides,
                "fc_crc_errors": fc.crc_errors,
                "fc_unverified_frames": fc.unverified,
                "fc_junk_bytes": fc.junk_bytes,
                "fc_refused_datagrams": self.fc_refused,
                "fc_foreign_peer_events": self.fc_foreign_dropped,
                "companion_rate_limited_bytes": self.companion_rate_limited,
                "fc_tx_dropped": self.fc_tx_dropped,
                "fc_urgent_dropped": self.fc_urgent_dropped,
                "companion_tx_dropped": self.companion_tx_dropped,
                "log_lines_lost": crate::log::unwritten(),
            }),
        );
        stats
    }

    /// Tell the supervisor whether vehicle telemetry is still queued: the mode
    /// it would act on, or allow control in, may then be out of date.
    fn note_fc_backlog(&mut self, now: u64) {
        let pending = !self.fc_events.is_empty();
        self.guard.set_fc_backlog(pending, now);
    }

    fn on_link_event(&mut self, link: LinkId, ev: LinkEvent, out: &mut Vec<Output>) {
        let now = self.now_ms();
        if link == FC_LINK {
            match ev {
                LinkEvent::Up { peer, desc } => {
                    self.fc_parser = Parser::new();
                    self.fc_peer = Some(peer);
                    crate::log::info(&format!("flight controller link up: {desc}"));
                    self.guard
                        .system_event(now, "fc_link_up", json!({"endpoint": desc}));
                }
                LinkEvent::Data { peer, bytes } => {
                    // The flight controller link has exactly one peer. Bytes
                    // from any other are never fed to the vehicle parser.
                    if self.fc_peer != Some(peer) {
                        self.fc_foreign_dropped += 1;
                        return;
                    }
                    self.fc_parser.push(&bytes);
                    // After a stall the backlog arrives at once. Only its
                    // newest heartbeat may release a watchdog command.
                    let mut next = self.fc_parser.next_frame();
                    while let Some(frame) = next {
                        next = self.fc_parser.next_frame();
                        let superseded = next.is_some() || !self.fc_events.is_empty();
                        self.guard.on_fc_frame_queued(frame, now, superseded, out);
                    }
                }
                LinkEvent::Refused { from, total } => {
                    self.fc_refused = total;
                    crate::log::warn(&format!(
                        "flight controller link: refused datagram from {from} ({total} so far), it is not the configured fc_peer"
                    ));
                    self.guard.system_event(
                        now,
                        "fc_datagram_refused",
                        json!({"from": from, "total": total}),
                    );
                }
                LinkEvent::Down { peer, reason } => {
                    if self.fc_peer == Some(peer) {
                        self.fc_peer = None;
                    }
                    crate::log::warn(&format!("flight controller link down: {reason}"));
                    let s = self.fc_parser.stats();
                    self.guard.system_event(
                        now,
                        "fc_link_down",
                        json!({
                            "cause": reason,
                            "frames": s.frames,
                            "unverified": s.unverified,
                            "crc_errors": s.crc_errors,
                            "junk_bytes": s.junk_bytes,
                        }),
                    );
                }
            }
            return;
        }
        match ev {
            LinkEvent::Up { peer, desc } => {
                self.parsers.insert(peer, Parser::new());
                self.peer_link.insert(peer, link);
                self.budgets.insert(peer, PeerBudget::new(now));
                crate::log::info(&format!("companion connected: {desc} (peer {peer})"));
                self.guard.companion_link_event(
                    now,
                    "companion_connected",
                    json!({"peer": peer, "endpoint": desc}),
                );
            }
            LinkEvent::Data { peer, bytes } => {
                self.peer_link.entry(peer).or_insert(link);
                let budget = self
                    .budgets
                    .entry(peer)
                    .or_insert_with(|| PeerBudget::new(now));
                let take = match self.link_windows.get_mut(link - 1) {
                    Some(window) => admit(window, budget, now, bytes.len()),
                    None => 0,
                };
                if take < bytes.len() {
                    self.companion_rate_limited += (bytes.len() - take) as u64;
                    let due = budget
                        .reported_ms
                        .is_none_or(|t| now.saturating_sub(t) >= RATE_LIMIT_REPORT_MS);
                    if due {
                        budget.reported_ms = Some(now);
                        let dropped = budget.dropped;
                        crate::log::warn(&format!(
                            "companion peer {peer} is over its byte budget, {dropped} bytes dropped unparsed so far"
                        ));
                        self.guard.companion_link_event(
                            now,
                            "companion_rate_limited",
                            json!({
                                "peer": peer,
                                "dropped_bytes": dropped,
                                "peer_budget_bytes_per_s": PEER_BUDGET_BYTES as u64 * 1000 / BUDGET_WINDOW_MS,
                                "link_budget_bytes_per_s": LINK_BUDGET_BYTES as u64 * 1000 / BUDGET_WINDOW_MS,
                            }),
                        );
                    }
                }
                if take == 0 {
                    return;
                }
                // Companion control and heartbeats depend on the vehicle mode.
                self.note_fc_backlog(now);
                let parser = self.parsers.entry(peer).or_default();
                parser.push(&bytes[..take]);
                while let Some(frame) = parser.next_frame() {
                    self.guard.on_companion_frame(peer, frame, now, out);
                }
            }
            LinkEvent::Refused { from, total } => {
                self.guard.companion_link_event(
                    now,
                    "companion_datagram_refused",
                    json!({"link": link, "from": from, "total": total}),
                );
            }
            LinkEvent::Down { peer, reason } => {
                let stats = self.parsers.remove(&peer).map(|p| p.stats());
                let rate_limited = self.budgets.remove(&peer).map(|b| b.dropped);
                self.peer_link.remove(&peer);
                crate::log::info(&format!("companion disconnected: peer {peer}: {reason}"));
                self.guard.companion_link_event(
                    now,
                    "companion_disconnected",
                    json!({
                        "peer": peer,
                        "cause": reason,
                        "frames": stats.map(|s| s.frames),
                        "crc_errors": stats.map(|s| s.crc_errors),
                        "junk_bytes": stats.map(|s| s.junk_bytes),
                        "rate_limited_bytes": rate_limited,
                    }),
                );
            }
        }
    }

    fn dispatch(&mut self, out: &mut Vec<Output>) {
        for o in out.drain(..) {
            match o {
                Output::CancelToFc => self.fc.cancel_queued(),
                Output::ToFcUrgent(bytes) => {
                    let msg = Outbound {
                        peer: None,
                        bytes: Arc::from(bytes),
                    };
                    // The urgent lane only ever carries the guard's own
                    // safety actions, a handful of frames per second at most.
                    // It can fill only when the link itself has stopped
                    // accepting data, and the supervisor repeats the fallback
                    // until the autopilot confirms it.
                    if self.fc.urgent.try_send(msg).is_err() {
                        self.fc_urgent_dropped += 1;
                        crate::log::error(&format!(
                            "flight controller urgent queue full, {} safety frames dropped so far",
                            self.fc_urgent_dropped
                        ));
                    }
                }
                Output::ToFc(bytes) => {
                    let msg = Outbound {
                        peer: None,
                        bytes: Arc::from(bytes),
                    };
                    if self.fc.out.try_send(msg).is_err() {
                        self.fc_tx_dropped += 1;
                        if self.fc_tx_dropped.is_power_of_two() {
                            crate::log::warn(&format!(
                                "flight controller transmit queue full, {} frames dropped so far",
                                self.fc_tx_dropped
                            ));
                        }
                    }
                }
                Output::ToCompanion { peer, bytes } => {
                    let bytes: Arc<[u8]> = Arc::from(bytes);
                    match peer {
                        Some(p) => {
                            let Some(link) = self.peer_link.get(&p) else {
                                continue;
                            };
                            let msg = Outbound {
                                peer: Some(p),
                                bytes,
                            };
                            if self.companions[*link - 1].out.try_send(msg).is_err() {
                                self.companion_tx_dropped += 1;
                            }
                        }
                        None => {
                            for l in &self.companions {
                                let msg = Outbound {
                                    peer: None,
                                    bytes: bytes.clone(),
                                };
                                if l.out.try_send(msg).is_err() {
                                    self.companion_tx_dropped += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{Kind, MemorySink};
    use crate::mavlink_v2::{encode, Header};
    use crate::messages::{id, Heartbeat};

    /// One received chunk that holds one heartbeat.
    fn heartbeat(sysid: u8, compid: u8, mode: u32, autopilot: u8) -> LinkEvent {
        let hb = Heartbeat {
            custom_mode: mode,
            mav_type: if autopilot == 3 { 2 } else { 18 },
            autopilot,
            base_mode: 0xd1,
            system_status: 4,
            mavlink_version: 3,
        };
        LinkEvent::Data {
            peer: 1,
            bytes: encode(Header::v2(0, sysid, compid), id::HEARTBEAT, &hb.encode()).unwrap(),
        }
    }

    /// A daemon whose flight controller queue the test fills by hand.
    async fn daemon(
        retry_interval_ms: u64,
    ) -> (Daemon, mpsc::Sender<(LinkId, LinkEvent)>, MemorySink) {
        let text = include_str!("../config/x500_v2.toml")
            .replace("serial:///dev/ttyAMA0:921600", "udpout://127.0.0.1:9")
            .replace("127.0.0.1:5770", "127.0.0.1:0")
            .replace("127.0.0.1:14550", "127.0.0.1:0");
        let mut cfg = Config::from_toml(&text).unwrap();
        cfg.guard.supervisor.retry_interval_ms = retry_interval_ms;
        let sink = MemorySink::new();
        let mut d = Daemon::bind(&cfg, Box::new(sink.clone())).await.unwrap();
        let (tx, rx) = mpsc::channel(FC_EVENT_QUEUE);
        d.fc_events = rx;
        d.fc_peer = Some(1);
        (d, tx, sink)
    }

    fn trips(sink: &MemorySink) -> usize {
        let events = sink.events();
        events
            .iter()
            .filter(|e| e.kind == Kind::WatchdogTrip)
            .count()
    }

    /// The backlog of a stall is longer than one batch, and the tick is due
    /// after the first batch. The pilot's switch is in the part still queued.
    #[tokio::test]
    async fn tick_between_batches_does_not_act_on_an_outdated_mode() {
        for (last_mode, expected) in [(4, 1), (0, 0)] {
            let (d, tx, sink) = daemon(1000).await;
            // No companion was ever heard, so it is stale once this passes.
            tokio::time::sleep(Duration::from_millis(600)).await;
            for _ in 0..EVENT_BATCH * 2 {
                tx.try_send((FC_LINK, heartbeat(1, 1, 4, 3))).unwrap();
            }
            tx.try_send((FC_LINK, heartbeat(1, 1, last_mode, 3)))
                .unwrap();
            d.run(tokio::time::sleep(Duration::from_millis(100))).await;
            assert_eq!(trips(&sink), expected, "last mode {last_mode}");
        }
    }

    /// The same through a companion heartbeat, which evaluates the watchdog.
    #[tokio::test]
    async fn companion_heartbeat_does_not_act_on_an_outdated_mode() {
        for (queued, expected) in [(false, 2), (true, 1)] {
            let (mut d, tx, sink) = daemon(20).await;
            let mut out = Vec::new();
            tokio::time::sleep(Duration::from_millis(600)).await;
            d.on_link_event(FC_LINK, heartbeat(1, 1, 4, 3), &mut out);
            assert_eq!(trips(&sink), 1, "control: tripped");
            // A retry is due. In the second case a newer mode is waiting.
            tokio::time::sleep(Duration::from_millis(60)).await;
            if queued {
                tx.try_send((FC_LINK, heartbeat(1, 1, 0, 3))).unwrap();
            }
            d.on_link_event(1, heartbeat(1, 191, 0, 8), &mut out);
            assert_eq!(trips(&sink), expected, "queued {queued}");
        }
    }

    /// The pilot has control and an old GUIDED heartbeat is followed by the
    /// pilot's mode in the part still queued: control never comes back.
    #[tokio::test]
    async fn control_is_not_restored_between_batches() {
        for (last_mode, expected) in [(4, 1), (0, 0)] {
            let (mut d, tx, sink) = daemon(1000).await;
            let mut out = Vec::new();
            d.on_link_event(1, heartbeat(1, 191, 0, 8), &mut out);
            d.on_link_event(FC_LINK, heartbeat(1, 1, 0, 3), &mut out);
            for _ in 0..EVENT_BATCH * 2 {
                tx.try_send((FC_LINK, heartbeat(1, 1, 4, 3))).unwrap();
            }
            tx.try_send((FC_LINK, heartbeat(1, 1, last_mode, 3)))
                .unwrap();
            d.run(tokio::time::sleep(Duration::from_millis(100))).await;
            let restored = sink
                .events()
                .iter()
                .filter(|e| e.reason == "companion_control_restored")
                .count();
            assert_eq!(restored, expected, "last mode {last_mode}");
        }
    }

    /// A cancel from the guard reaches frames the daemon already handed to
    /// the link, and nothing that follows it.
    #[tokio::test]
    async fn cancel_output_recalls_frames_already_handed_to_the_link() {
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let text = include_str!("../config/x500_v2.toml");
        let mut cfg = Config::from_toml(text).unwrap();
        cfg.fc = format!("tcp://127.0.0.1:{port}").parse().unwrap();
        cfg.companions = vec!["tcp-listen://127.0.0.1:0".parse().unwrap()];
        let audit = Box::new(crate::audit::MemorySink::new());
        let mut d = Daemon::bind(&cfg, audit).await.unwrap();
        let (mut fc, _) = listener.accept().await.unwrap();
        // What is queued before the link is up is discarded, so wait for it.
        let mut byte = [0u8; 1];
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                d.dispatch(&mut vec![Output::ToFc(b"-".to_vec())]);
                let read = fc.read_exact(&mut byte);
                if tokio::time::timeout(Duration::from_millis(50), read)
                    .await
                    .is_ok()
                {
                    break;
                }
            }
        })
        .await
        .expect("link comes up");
        // No await in between: the writer cannot run before the cancel.
        d.dispatch(&mut vec![
            Output::ToFc(b"setpoint".to_vec()),
            Output::ToFcUrgent(b"LOITER".to_vec()),
        ]);
        d.dispatch(&mut vec![
            Output::CancelToFc,
            Output::ToFc(b"after".to_vec()),
        ]);
        let mut got = [0u8; 5];
        tokio::time::timeout(Duration::from_secs(5), fc.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&got, b"after");
    }

    #[test]
    fn budget_windows_cap_a_flooding_peer() {
        let mut link = Window::default();
        let mut peer = PeerBudget::new(0);
        // A full window of 4 KiB chunks: everything up to the peer budget is
        // admitted, the rest is dropped unparsed.
        let mut taken = 0;
        for _ in 0..64 {
            taken += admit(&mut link, &mut peer, 50, 4096);
        }
        assert_eq!(taken, PEER_BUDGET_BYTES);
        assert_eq!(peer.dropped, (64 * 4096 - PEER_BUDGET_BYTES) as u64);
        // The next window refills.
        assert_eq!(admit(&mut link, &mut peer, 150, 4096), 4096);
    }

    #[test]
    fn established_quiet_peer_keeps_a_reserve_when_the_link_is_saturated() {
        let mut link = Window::default();
        let mut quiet = PeerBudget::new(0);
        // Four flooders that connected in this window use up the link.
        let mut flooders: Vec<PeerBudget> = (0..5).map(|_| PeerBudget::new(1000)).collect();
        for f in flooders.iter_mut() {
            while admit(&mut link, f, 1000, 4096) > 0 {}
        }
        assert!(link.used >= LINK_BUDGET_BYTES);
        // A flooder that is new gets nothing more.
        let mut late = PeerBudget::new(1000);
        assert_eq!(admit(&mut link, &mut late, 1000, 512), 0);
        // The established companion's heartbeat still gets through.
        assert_eq!(admit(&mut link, &mut quiet, 1000, 21), 21);
        // But only up to its reserve while the link stays saturated.
        let mut more = 0;
        for _ in 0..16 {
            more += admit(&mut link, &mut quiet, 1000, 1024);
        }
        assert_eq!(more + 21, PEER_RESERVE_BYTES);
    }

    #[test]
    fn worst_case_parse_volume_per_link_is_bounded() {
        // Port rotation: every chunk arrives from a brand new peer.
        let mut link = Window::default();
        let mut parsed = 0;
        for i in 0..10_000u64 {
            // A UDP peer is created by the datagram that introduces it.
            let now = 10_000 + (i % 7);
            let mut p = PeerBudget::new(now);
            parsed += admit(&mut link, &mut p, now, 4096);
        }
        assert!(parsed <= LINK_BUDGET_BYTES, "{parsed}");
    }
}
