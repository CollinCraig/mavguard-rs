//! Async daemon: wires transports to the routing core.
//!
//! One task owns the [`Guard`] and all parser state, so there are no locks on
//! the safety path. Transports run in their own tasks and exchange bytes with
//! this task over bounded channels.

use crate::audit::AuditSink;
use crate::config::Config;
use crate::guard::{Guard, Output, Stats};
use crate::mavlink_v2::Parser;
use crate::transport::{spawn_link, LinkEvent, LinkHandle, LinkId, Outbound, PeerId};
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
const EVENT_QUEUE: usize = 2048;
const FC_OUT_QUEUE: usize = 1024;
const COMPANION_OUT_QUEUE: usize = 2048;
const EVENT_BATCH: usize = 64;

/// A bound, not yet running daemon.
pub struct Daemon {
    guard: Guard,
    fc: LinkHandle,
    companions: Vec<LinkHandle>,
    events: mpsc::Receiver<(LinkId, LinkEvent)>,
    start: Instant,
    fc_parser: Parser,
    parsers: HashMap<PeerId, Parser>,
    peer_link: HashMap<PeerId, LinkId>,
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
        let (etx, erx) = mpsc::channel(EVENT_QUEUE);
        let fc = spawn_link(&cfg.fc, FC_LINK, etx.clone(), FC_OUT_QUEUE).await?;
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
        Ok(Daemon {
            guard,
            fc,
            companions,
            events: erx,
            start,
            fc_parser: Parser::new(),
            parsers: HashMap::new(),
            peer_link: HashMap::new(),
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
                _ = &mut shutdown => break,
                ev = self.events.recv() => {
                    let Some((link, ev)) = ev else { break };
                    self.on_link_event(link, ev, &mut out);
                    // Drain a bounded batch so a busy link cannot starve the
                    // timer branch.
                    for _ in 0..EVENT_BATCH {
                        match self.events.try_recv() {
                            Ok((link, ev)) => self.on_link_event(link, ev, &mut out),
                            Err(_) => break,
                        }
                    }
                }
                _ = tick.tick() => {}
            }
            // The watchdog is evaluated on wall time, not on which branch
            // happened to win the select.
            let now = self.now_ms();
            if now.saturating_sub(self.last_tick_ms) >= TICK_MS {
                self.last_tick_ms = now;
                self.guard.on_tick(now, &mut out);
            }
            self.dispatch(&mut out);
        }
        let now = self.now_ms();
        self.guard.flush_audit(now);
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
                "fc_tx_dropped": self.fc_tx_dropped,
                "fc_urgent_dropped": self.fc_urgent_dropped,
                "companion_tx_dropped": self.companion_tx_dropped,
            }),
        );
        stats
    }

    fn on_link_event(&mut self, link: LinkId, ev: LinkEvent, out: &mut Vec<Output>) {
        let now = self.now_ms();
        if link == FC_LINK {
            match ev {
                LinkEvent::Up { desc, .. } => {
                    self.fc_parser = Parser::new();
                    crate::log::info(&format!("flight controller link up: {desc}"));
                    self.guard
                        .system_event(now, "fc_link_up", json!({"endpoint": desc}));
                }
                LinkEvent::Data { bytes, .. } => {
                    self.fc_parser.push(&bytes);
                    while let Some(frame) = self.fc_parser.next_frame() {
                        self.guard.on_fc_frame(frame, now, out);
                    }
                }
                LinkEvent::Down { reason, .. } => {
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
                crate::log::info(&format!("companion connected: {desc} (peer {peer})"));
                self.guard.system_event(
                    now,
                    "companion_connected",
                    json!({"peer": peer, "endpoint": desc}),
                );
            }
            LinkEvent::Data { peer, bytes } => {
                self.peer_link.entry(peer).or_insert(link);
                let parser = self.parsers.entry(peer).or_default();
                parser.push(&bytes);
                while let Some(frame) = parser.next_frame() {
                    self.guard.on_companion_frame(peer, frame, now, out);
                }
            }
            LinkEvent::Down { peer, reason } => {
                let stats = self.parsers.remove(&peer).map(|p| p.stats());
                self.peer_link.remove(&peer);
                crate::log::info(&format!("companion disconnected: peer {peer}: {reason}"));
                self.guard.system_event(
                    now,
                    "companion_disconnected",
                    json!({
                        "peer": peer,
                        "cause": reason,
                        "frames": stats.map(|s| s.frames),
                        "crc_errors": stats.map(|s| s.crc_errors),
                        "junk_bytes": stats.map(|s| s.junk_bytes),
                    }),
                );
            }
        }
    }

    fn dispatch(&mut self, out: &mut Vec<Output>) {
        for o in out.drain(..) {
            match o {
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
