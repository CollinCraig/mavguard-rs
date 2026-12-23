//! Frame routing core.
//!
//! [`Guard`] owns the policy engine, the supervisor state machine and the
//! audit sink, and decides the fate of every MAVLink frame. It is synchronous
//! and clock-free: the async daemon feeds it parsed frames plus a monotonic
//! timestamp and transmits whatever [`Output`] values it returns. That keeps
//! the complete safety path testable without sockets or timers.
//!
//! Direction rules:
//!
//! * Flight controller to companion: every frame is forwarded byte for byte.
//!   The single exception is a `COMMAND_ACK` addressed to the guard's own
//!   identity, which answers a command the guard itself sent.
//! * Companion to flight controller: default deny. A frame is forwarded only
//!   if it is a heartbeat, an inspected message that passed policy, or a
//!   message id on the passthrough list.

use crate::audit::{AuditSink, Coalescer, Event, Kind, Origin, Tail};
use crate::mavlink_v2::{encode, hides_frame, msg_name, Frame, Header, Version, WireTail};
use crate::messages::{
    id, mav_result, severity, type_mask, CommandAck, CommandInt, CommandLong, GlobalPositionInt,
    Heartbeat, HomePosition, LocalPositionNed, ParamSet, SetPositionTargetGlobalInt,
    SetPositionTargetLocalNed, StatusText, MAV_AUTOPILOT_INVALID,
    MAV_MODE_FLAG_CUSTOM_MODE_ENABLED, MAV_STATE_ACTIVE, MAV_TYPE_GCS, MAV_TYPE_ONBOARD_CONTROLLER,
};
use crate::policy::{
    cmd, command_name, Clamp, CommandClass, CommandRequest, CommandVerdict, Deny, Home, HomeSource,
    PolicyConfig, PolicyEngine, Verdict, PROTECTED_STREAMS,
};
use crate::supervisor::{Action, Event as SupEvent, State, Supervisor, SupervisorConfig};
use crate::transport::PeerId;
use serde_json::{json, Value};

/// ArduCopter LAND mode number.
const COPTER_MODE_LAND: u32 = 9;
/// ArduCopter RTL mode number.
const COPTER_MODE_RTL: u32 = 6;

/// Name of an ArduCopter flight mode number.
pub fn copter_mode_name(mode: u32) -> &'static str {
    match mode {
        0 => "STABILIZE",
        1 => "ACRO",
        2 => "ALT_HOLD",
        3 => "AUTO",
        4 => "GUIDED",
        5 => "LOITER",
        6 => "RTL",
        7 => "CIRCLE",
        9 => "LAND",
        11 => "DRIFT",
        13 => "SPORT",
        14 => "FLIP",
        15 => "AUTOTUNE",
        16 => "POSHOLD",
        17 => "BRAKE",
        18 => "THROW",
        19 => "AVOID_ADSB",
        20 => "GUIDED_NOGPS",
        21 => "SMART_RTL",
        22 => "FLOWHOLD",
        23 => "FOLLOW",
        24 => "ZIGZAG",
        25 => "SYSTEMID",
        26 => "AUTOROTATE",
        27 => "AUTO_RTL",
        28 => "TURTLE",
        _ => "UNKNOWN",
    }
}

/// Settings of the routing core.
#[derive(Debug, Clone, PartialEq)]
pub struct GuardConfig {
    /// Safety policy.
    pub policy: PolicyConfig,
    /// Watchdog and override settings.
    pub supervisor: SupervisorConfig,
    /// System id the guard uses for frames it originates.
    pub guard_sysid: u8,
    /// Component id the guard uses for frames it originates.
    pub guard_compid: u8,
    /// Emit a 1 Hz HEARTBEAT carrying the supervisor state.
    pub emit_heartbeat: bool,
    /// System id of the ground station whose heartbeat the autopilot watches
    /// for its GCS failsafe (ArduPilot `SYSID_MYGCS`, default 255). Companion
    /// heartbeats from this system id are never forwarded to the autopilot.
    pub gcs_sysid: u8,
    /// Accept setpoints, commands and PARAM_SET addressed to component 0
    /// (every component) of the vehicle system. The target system must be
    /// the vehicle in every case.
    pub allow_broadcast_component: bool,
    /// Ask the autopilot for the telemetry the guard depends on.
    pub request_streams: bool,
    /// Requested rate of GLOBAL_POSITION_INT and LOCAL_POSITION_NED, Hz.
    pub position_rate_hz: f32,
    /// Requested rate of the autopilot HEARTBEAT, Hz.
    pub heartbeat_rate_hz: f32,
    /// Record ALLOWED events.
    pub log_allowed: bool,
    /// Window for folding repeated high-rate audit events, milliseconds.
    pub coalesce_window_ms: u64,
    /// Interval of the periodic statistics record, 0 disables it.
    pub stats_interval_ms: u64,
}

/// A frame to transmit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
    /// Send to the flight controller.
    ToFc(Vec<u8>),
    /// Send to the flight controller ahead of everything queued as
    /// [`Output::ToFc`]. Used only for the guard's own safety actions (the
    /// watchdog's zero-velocity setpoint and fallback mode command), so that
    /// a flood of forwarded companion traffic cannot delay or drop them.
    ToFcUrgent(Vec<u8>),
    /// Throw away every [`Output::ToFc`] and [`Output::ToFcUrgent`] frame
    /// returned before this one that has not been sent yet. Returned when the
    /// vehicle leaves guided mode or disarms: a fallback command still in the
    /// queue would override the mode the pilot just chose. The guard has
    /// already removed such frames from the vector it was given, so this is
    /// about frames handed to the link earlier.
    CancelToFc,
    /// Send to one companion peer, or to all when `peer` is `None`.
    ToCompanion {
        /// Destination peer.
        peer: Option<PeerId>,
        /// Frame bytes.
        bytes: Vec<u8>,
    },
}

/// Running counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    /// Frames received from the flight controller.
    pub fc_frames: u64,
    /// Frames received from companions.
    pub companion_frames: u64,
    /// Companion frames forwarded unchanged.
    pub allowed: u64,
    /// Companion frames forwarded after clamping.
    pub clamped: u64,
    /// Companion frames refused.
    pub denied: u64,
    /// Watchdog trip actions: the trip, a held mode command sent later, and
    /// each retry.
    pub watchdog_trips: u64,
    /// Guided-mode exits while the companion held control.
    pub pilot_overrides: u64,
}

/// The routing core.
pub struct Guard {
    cfg: GuardConfig,
    policy: PolicyEngine,
    supervisor: Supervisor,
    audit: Box<dyn AuditSink>,
    coalescer: Coalescer,
    link_coalescer: Coalescer,
    seq_fc: u8,
    seq_companion: u8,
    command_records: usize,
    command_records_since_ms: u64,
    stats: Stats,
    next_stream_request_ms: u64,
    next_home_request_ms: u64,
    next_heartbeat_ms: u64,
    next_stats_ms: u64,
    next_tail_flush_ms: u64,
    telemetry_was_fresh: bool,
    param_keys: Vec<u32>,
    param_keys_since_ms: u64,
    withheld_heartbeats: Vec<(u8, u8)>,
    /// Last bytes forwarded from companions, for [`hides_frame`].
    fc_tail: WireTail,
    /// When a companion last changed each of [`PROTECTED_STREAMS`].
    protected_interval_ms: [Option<u64>; PROTECTED_STREAMS.len()],
    link_events: usize,
    link_events_since_ms: u64,
}

const STREAM_REFRESH_MS: u64 = 10_000;
const STREAM_RETRY_MS: u64 = 1_000;
const HOME_REFRESH_MS: u64 = 30_000;
const HOME_RETRY_MS: u64 = 2_000;
const GUARD_HEARTBEAT_MS: u64 = 1_000;
const TAIL_FLUSH_MS: u64 = 100;
/// Coalescer class for telemetry-class commands (offset keeps them distinct
/// from message ids).
const CLASS_COMMAND_BASE: u32 = 0x0100_0000;
/// Coalescer class shared by all messages outside the message table.
const CLASS_UNKNOWN_MSG: u32 = u32::MAX;
/// Coalescer class shared by all commands the policy has no name for, so
/// that a sweep over the 16-bit command space cannot create one audit record
/// per id.
const CLASS_UNKNOWN_COMMAND: u32 = u32::MAX - 1;
/// Coalescer classes for denied PARAM_SET, one per parameter name (the low
/// 24 bits are a hash of the name).
const CLASS_PARAM_BASE: u32 = 0x0200_0000;
/// Coalescer class for denied PARAM_SET once [`PARAM_KEYS_PER_WINDOW`]
/// different names have been seen in the current window.
const CLASS_PARAM_OVERFLOW: u32 = u32::MAX - 2;
/// Different parameter names that get their own audit record and STATUSTEXT
/// within one coalescing window. Far more than a tool that was refused a few
/// writes needs, and a hard bound on what a sweep over names can cost.
const PARAM_KEYS_PER_WINDOW: usize = 16;
/// Forwarded control commands that get their own audit record within one
/// coalescing window. More are folded per command, so that a flood of allowed
/// commands cannot push watchdog and override records out of the ring.
const COMMAND_RECORDS_PER_WINDOW: usize = 16;
/// Companion identities whose withheld heartbeat gets its own audit record.
/// Bounds what a sweep over identities can cost.
const WITHHELD_HEARTBEAT_IDENTITIES: usize = 16;
/// Shortest time between two companion requests that change the interval of the
/// same protected stream. ArduPilot restarts the interval on every request, so
/// a request repeated faster than the stream itself stops it for good.
const PROTECTED_INTERVAL_SPACING_MS: u64 = 5_000;
/// Companion link events that get their own audit record within one
/// window. Later ones are folded per reason and counted. This bounds what a
/// client that connects and disconnects in a loop can cost.
const LINK_EVENTS_PER_WINDOW: usize = 8;
/// Shortest window for companion link events. The bound has to hold with
/// `coalesce_window_ms = 0` too, which turns the folding of decisions off.
const LINK_EVENT_WINDOW_MIN_MS: u64 = 1_000;
/// Coalescer class for companion link events over that budget.
const CLASS_LINK_EVENT: u32 = u32::MAX - 3;

impl Guard {
    /// Create the core. `now_ms` is the monotonic start time.
    pub fn new(cfg: GuardConfig, audit: Box<dyn AuditSink>, now_ms: u64) -> Self {
        let policy = PolicyEngine::new(cfg.policy.clone())
            .with_heartbeat_freshness_ms(cfg.supervisor.vehicle_state_timeout_ms);
        let supervisor = Supervisor::new(cfg.supervisor.clone(), now_ms);
        let coalescer = Coalescer::new(cfg.coalesce_window_ms);
        let link_coalescer = Coalescer::new(cfg.coalesce_window_ms.max(LINK_EVENT_WINDOW_MIN_MS));
        let next_stats_ms = now_ms + cfg.stats_interval_ms;
        Guard {
            cfg,
            policy,
            supervisor,
            audit,
            coalescer,
            link_coalescer,
            seq_fc: 0,
            seq_companion: 0,
            command_records: 0,
            command_records_since_ms: now_ms,
            stats: Stats::default(),
            next_stream_request_ms: now_ms,
            next_home_request_ms: now_ms,
            next_heartbeat_ms: now_ms,
            next_stats_ms,
            next_tail_flush_ms: now_ms,
            telemetry_was_fresh: false,
            param_keys: Vec::new(),
            param_keys_since_ms: now_ms,
            withheld_heartbeats: Vec::new(),
            fc_tail: WireTail::default(),
            protected_interval_ms: [None; PROTECTED_STREAMS.len()],
            link_events: 0,
            link_events_since_ms: now_ms,
        }
    }

    /// Supervisor state.
    pub fn state(&self) -> State {
        self.supervisor.state()
    }

    /// Counters.
    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// Read access to the policy engine (telemetry and home).
    pub fn policy(&self) -> &PolicyEngine {
        &self.policy
    }

    /// Record a SYSTEM event from outside the core (link changes, startup).
    pub fn system_event(&mut self, now_ms: u64, reason: &str, detail: Value) {
        let mut ev = Event::new(Kind::System, now_ms, reason).with_state(self.state().as_str());
        if let Value::Object(map) = detail {
            ev.detail = map;
        }
        self.audit.record(ev);
    }

    /// Record a SYSTEM event that a companion can cause at will by opening,
    /// closing or flooding connections. Up to [`LINK_EVENTS_PER_WINDOW`] per
    /// window are recorded in full, the rest are folded per reason. System
    /// records are synced one by one, so an unbounded stream of them would
    /// push watchdog and override records out of the audit queue and ring.
    pub fn companion_link_event(&mut self, now_ms: u64, reason: &'static str, detail: Value) {
        let window = self.cfg.coalesce_window_ms.max(LINK_EVENT_WINDOW_MIN_MS);
        if now_ms.saturating_sub(self.link_events_since_ms) >= window {
            self.link_events = 0;
            self.link_events_since_ms = now_ms;
        }
        if self.link_events < LINK_EVENTS_PER_WINDOW {
            self.link_events += 1;
            self.system_event(now_ms, reason, detail);
            return;
        }
        if let Some(n) = self.link_coalescer.admit_from(
            Kind::System,
            CLASS_LINK_EVENT,
            reason,
            now_ms,
            Origin::default(),
        ) {
            let mut ev = Event::new(Kind::System, now_ms, reason)
                .with_state(self.state().as_str())
                .with_suppressed(n);
            if let Value::Object(map) = detail {
                ev.detail = map;
            }
            self.audit.record(ev);
        }
    }

    // ---- frame builders ---------------------------------------------------

    fn frame_to_fc(&mut self, msgid: u32, payload: &[u8]) -> Option<Vec<u8>> {
        let seq = self.seq_fc;
        self.seq_fc = self.seq_fc.wrapping_add(1);
        encode(
            Header::v2(seq, self.cfg.guard_sysid, self.cfg.guard_compid),
            msgid,
            payload,
        )
        .ok()
    }

    fn frame_to_companion(
        &mut self,
        version: Version,
        sysid: u8,
        compid: u8,
        msgid: u32,
        payload: &[u8],
    ) -> Option<Vec<u8>> {
        let seq = self.seq_companion;
        self.seq_companion = self.seq_companion.wrapping_add(1);
        encode(
            Header {
                version,
                seq,
                sysid,
                compid,
                compat_flags: 0,
            },
            msgid,
            payload,
        )
        .ok()
    }

    fn command_frame(&mut self, command: u16, params: [f32; 7]) -> Option<Vec<u8>> {
        let msg = CommandLong {
            params,
            command,
            target_system: self.cfg.supervisor.vehicle_sysid,
            target_component: self.cfg.supervisor.vehicle_compid,
            confirmation: 0,
        };
        self.frame_to_fc(id::COMMAND_LONG, &msg.encode())
    }

    fn command_to_fc(&mut self, command: u16, params: [f32; 7], out: &mut Vec<Output>) {
        if let Some(bytes) = self.command_frame(command, params) {
            out.push(Output::ToFc(bytes));
        }
    }

    fn statustext(&mut self, peer: Option<PeerId>, sev: u8, text: &str, out: &mut Vec<Output>) {
        let msg = StatusText {
            severity: sev,
            text: text.to_string(),
        };
        let (sys, comp) = (self.cfg.guard_sysid, self.cfg.guard_compid);
        if let Some(bytes) =
            self.frame_to_companion(Version::V2, sys, comp, id::STATUSTEXT, &msg.encode())
        {
            out.push(Output::ToCompanion { peer, bytes });
        }
    }

    // ---- audit helpers ----------------------------------------------------

    fn origin(frame: &Frame, command: Option<u16>) -> Origin {
        Origin {
            msgid: frame.msgid,
            msg: msg_name(frame.msgid),
            src_sys: frame.sysid,
            src_comp: frame.compid,
            command,
        }
    }

    /// Write one summary record per burst of coalesced events whose count
    /// was not carried by a later record. The record stands for `count`
    /// events: itself plus `suppressed`.
    fn record_tails(&mut self, tails: Vec<Tail>, now_ms: u64) {
        for tail in tails {
            // No supervisor state on purpose: the events happened earlier,
            // possibly in a different state than the one at flush time.
            let mut ev = Event::new(tail.kind, now_ms, tail.reason)
                .with_suppressed(tail.count - 1)
                .with("coalesced_tail", true);
            if !tail.origin.msg.is_empty() {
                ev = ev.with_msg(
                    tail.origin.msgid,
                    tail.origin.msg,
                    tail.origin.src_sys,
                    tail.origin.src_comp,
                );
            }
            if let Some(c) = tail.origin.command {
                ev = ev.with_command(c, command_name(c));
            }
            self.audit.record(ev);
        }
    }

    /// Write every pending coalesced count. Call before shutdown so the log
    /// accounts for every decision.
    pub fn flush_audit(&mut self, now_ms: u64) {
        let mut tails = self.coalescer.take_all();
        tails.extend(self.link_coalescer.take_all());
        self.record_tails(tails, now_ms);
    }

    fn msg_event(&self, kind: Kind, now_ms: u64, reason: &str, frame: &Frame) -> Event {
        Event::new(kind, now_ms, reason)
            .with_msg(
                frame.msgid,
                msg_name(frame.msgid),
                frame.sysid,
                frame.compid,
            )
            .with_state(self.state().as_str())
    }

    fn audit_allowed(
        &mut self,
        frame: &Frame,
        class: Option<u32>,
        command: Option<u16>,
        now_ms: u64,
    ) {
        self.stats.allowed += 1;
        if !self.cfg.log_allowed {
            return;
        }
        let suppressed = match class {
            Some(c) => match self.coalescer.admit_from(
                Kind::Allowed,
                c,
                "within_policy",
                now_ms,
                Self::origin(frame, command),
            ) {
                Some(n) => n,
                None => return,
            },
            None => 0,
        };
        let mut ev = self
            .msg_event(Kind::Allowed, now_ms, "within_policy", frame)
            .with_suppressed(suppressed);
        if let Some(c) = command {
            ev = ev.with_command(c, command_name(c));
        }
        self.audit.record(ev);
    }

    fn clamps_json(clamps: &[Clamp]) -> Value {
        Value::Array(
            clamps
                .iter()
                .map(|c| {
                    json!({
                        "limit": c.limit,
                        "field": c.field,
                        "requested": round3(c.requested),
                        "applied": round3(c.applied),
                    })
                })
                .collect(),
        )
    }

    fn audit_clamped(
        &mut self,
        frame: &Frame,
        clamps: &[Clamp],
        coalesce: bool,
        command: Option<u16>,
        now_ms: u64,
    ) {
        self.stats.clamped += 1;
        let limit = clamps.first().map_or("clamped", |c| c.limit);
        let class = if coalesce {
            Some(frame.msgid)
        } else {
            command.and_then(|c| self.control_record_class(c, now_ms))
        };
        let suppressed = if let Some(class) = class {
            match self.coalescer.admit_from(
                Kind::Clamped,
                class,
                limit,
                now_ms,
                Self::origin(frame, command),
            ) {
                Some(n) => n,
                None => return,
            }
        } else {
            0
        };
        let mut ev = self
            .msg_event(Kind::Clamped, now_ms, limit, frame)
            .with_suppressed(suppressed)
            .with("clamps", Self::clamps_json(clamps));
        if let Some(c) = command {
            ev = ev.with_command(c, command_name(c));
        }
        self.audit.record(ev);
    }

    /// Record a denied message that has no acknowledgement protocol.
    fn deny_silent(&mut self, frame: &Frame, code: &'static str, detail: &str, now_ms: u64) {
        self.stats.denied += 1;
        let class = if frame.verified {
            frame.msgid
        } else {
            CLASS_UNKNOWN_MSG
        };
        let Some(suppressed) =
            self.coalescer
                .admit_from(Kind::Denied, class, code, now_ms, Self::origin(frame, None))
        else {
            return;
        };
        let ev = self
            .msg_event(Kind::Denied, now_ms, code, frame)
            .with_suppressed(suppressed)
            .with("detail", detail);
        self.audit.record(ev);
    }

    /// Coalescer class for a forwarded control command, or `None` while it may
    /// have a record of its own.
    fn control_record_class(&mut self, command: u16, now_ms: u64) -> Option<u32> {
        if now_ms.saturating_sub(self.command_records_since_ms) >= self.cfg.coalesce_window_ms {
            self.command_records = 0;
            self.command_records_since_ms = now_ms;
        }
        self.command_records += 1;
        (self.command_records > COMMAND_RECORDS_PER_WINDOW)
            .then_some(CLASS_COMMAND_BASE + command as u32)
    }

    /// Coalescer class for a denied PARAM_SET of `name`.
    fn param_class(&mut self, name: &str, now_ms: u64) -> u32 {
        if now_ms.saturating_sub(self.param_keys_since_ms) >= self.cfg.coalesce_window_ms {
            self.param_keys.clear();
            self.param_keys_since_ms = now_ms;
        }
        // FNV-1a, folded to 24 bits.
        let mut h: u32 = 0x811C_9DC5;
        for b in name.bytes() {
            h = (h ^ b as u32).wrapping_mul(0x0100_0193);
        }
        let class = CLASS_PARAM_BASE | ((h ^ (h >> 24)) & 0x00FF_FFFF);
        if self.param_keys.contains(&class) {
            class
        } else if self.param_keys.len() < PARAM_KEYS_PER_WINDOW {
            self.param_keys.push(class);
            class
        } else {
            CLASS_PARAM_OVERFLOW
        }
    }

    /// Record a denied command and answer it with COMMAND_ACK(DENIED).
    #[allow(clippy::too_many_arguments)]
    fn deny_command(
        &mut self,
        peer: PeerId,
        frame: &Frame,
        command: u16,
        target: (u8, u8),
        code: &'static str,
        detail: &str,
        now_ms: u64,
        out: &mut Vec<Output>,
    ) {
        self.stats.denied += 1;
        // Every denial is answered, but a burst of the same denial is folded
        // into one record per window. Denied records are synced to storage
        // one by one, so an unbounded stream of them would starve the audit
        // writer and push watchdog and override records out of the ring.
        let class = if command_name(command).is_some() {
            CLASS_COMMAND_BASE + command as u32
        } else {
            CLASS_UNKNOWN_COMMAND
        };
        if let Some(suppressed) = self.coalescer.admit_from(
            Kind::Denied,
            class,
            code,
            now_ms,
            Self::origin(frame, Some(command)),
        ) {
            let ev = self
                .msg_event(Kind::Denied, now_ms, code, frame)
                .with_command(command, command_name(command))
                .with_suppressed(suppressed)
                .with("detail", detail)
                .with("ack", "MAV_RESULT_DENIED");
            self.audit.record(ev);
        }

        // The acknowledgement is sent on behalf of the component the command
        // was addressed to, which is what command-protocol clients match on.
        let src_sys = if target.0 != 0 {
            target.0
        } else {
            self.cfg.supervisor.vehicle_sysid
        };
        let src_comp = if target.1 != 0 {
            target.1
        } else {
            self.cfg.supervisor.vehicle_compid
        };
        let ack = CommandAck {
            command,
            result: mav_result::DENIED,
            progress: 0,
            result_param2: 0,
            target_system: frame.sysid,
            target_component: frame.compid,
        };
        let payload = ack.encode();
        // MAVLink 1 has no extension fields.
        let payload: &[u8] = match frame.version {
            Version::V2 => &payload,
            Version::V1 => &payload[..3],
        };
        if let Some(bytes) =
            self.frame_to_companion(frame.version, src_sys, src_comp, id::COMMAND_ACK, payload)
        {
            out.push(Output::ToCompanion {
                peer: Some(peer),
                bytes,
            });
        }
    }

    /// True when a companion request is addressed to the vehicle: the
    /// vehicle's system id, and its component id (or component 0 when
    /// `allow_broadcast_component` is set). The policy reasons about this one
    /// vehicle's state, so a frame for any other system or component, or a
    /// system-wide broadcast, must not be judged by it and forwarded.
    fn addressed_to_vehicle(&self, target: (u8, u8)) -> bool {
        let sup = &self.cfg.supervisor;
        target.0 == sup.vehicle_sysid
            && (target.1 == sup.vehicle_compid
                || (target.1 == 0 && self.cfg.allow_broadcast_component))
    }

    fn wrong_target_detail(&self, target: (u8, u8)) -> String {
        format!(
            "addressed to system {} component {}, the vehicle is system {} component {}",
            target.0,
            target.1,
            self.cfg.supervisor.vehicle_sysid,
            self.cfg.supervisor.vehicle_compid
        )
    }

    /// Why a companion HEARTBEAT must not reach the autopilot, if it must not.
    /// The autopilot suppresses its GCS failsafe for heartbeats from its
    /// ground station's system id, so a companion must never be able to
    /// present itself as that ground station.
    fn heartbeat_withheld(&self, frame: &Frame) -> Option<&'static str> {
        let sup = &self.cfg.supervisor;
        if sup.companion_sysid.is_some_and(|s| s != frame.sysid)
            || sup.companion_compid.is_some_and(|c| c != frame.compid)
        {
            return Some("companion_identity_mismatch");
        }
        if frame.sysid == self.cfg.gcs_sysid {
            return Some("gcs_system_id");
        }
        if Heartbeat::decode(&frame.payload_padded()).mav_type == MAV_TYPE_GCS {
            return Some("gcs_mav_type");
        }
        None
    }

    /// Audit a withheld companion heartbeat once per identity.
    fn audit_withheld_heartbeat(&mut self, frame: &Frame, cause: &'static str, now_ms: u64) {
        let identity = (frame.sysid, frame.compid);
        if self.withheld_heartbeats.contains(&identity)
            || self.withheld_heartbeats.len() >= WITHHELD_HEARTBEAT_IDENTITIES
        {
            return;
        }
        self.withheld_heartbeats.push(identity);
        crate::log::warn(&format!(
            "companion heartbeat from {}/{} is not forwarded to the autopilot ({cause})",
            frame.sysid, frame.compid
        ));
        self.system_event(
            now_ms,
            "companion_heartbeat_withheld",
            json!({
                "src_sys": frame.sysid,
                "src_comp": frame.compid,
                "cause": cause,
                "gcs_sysid": self.cfg.gcs_sysid,
            }),
        );
    }

    // ---- flight controller side -------------------------------------------

    /// Handle one frame received from the flight controller.
    pub fn on_fc_frame(&mut self, frame: Frame, now_ms: u64, out: &mut Vec<Output>) {
        self.on_fc_frame_queued(frame, now_ms, false, out);
    }

    /// Like [`Guard::on_fc_frame`]. `superseded` is true when newer flight
    /// controller data has already been received, see
    /// [`Supervisor::on_vehicle_heartbeat_queued`].
    pub fn on_fc_frame_queued(
        &mut self,
        frame: Frame,
        now_ms: u64,
        superseded: bool,
        out: &mut Vec<Output>,
    ) {
        self.stats.fc_frames += 1;
        let mut forward = true;
        let mut actions = Vec::new();
        if frame.verified && self.supervisor.is_vehicle(frame.sysid, frame.compid) {
            let p = frame.payload_padded();
            match frame.msgid {
                id::HEARTBEAT => {
                    let hb = Heartbeat::decode(&p);
                    actions = self.supervisor.on_vehicle_heartbeat_queued(
                        frame.sysid,
                        frame.compid,
                        &hb,
                        now_ms,
                        superseded,
                    );
                }
                id::GLOBAL_POSITION_INT => {
                    let g = GlobalPositionInt::decode(&p);
                    if let Some(home) = self.policy.on_global_position(&g, now_ms) {
                        self.audit_home(home, now_ms);
                    }
                }
                id::LOCAL_POSITION_NED => {
                    self.policy
                        .on_local_position(&LocalPositionNed::decode(&p), now_ms);
                }
                id::HOME_POSITION => {
                    if let Some(home) = self.policy.on_home_position(&HomePosition::decode(&p)) {
                        self.audit_home(home, now_ms);
                    }
                }
                id::COMMAND_ACK => {
                    let ack = CommandAck::decode(&p);
                    if ack.target_system == self.cfg.guard_sysid
                        && ack.target_component == self.cfg.guard_compid
                    {
                        forward = false;
                        self.on_guard_ack(&ack, now_ms);
                    }
                }
                _ => {}
            }
        }
        if forward {
            out.push(Output::ToCompanion {
                peer: None,
                bytes: frame.raw,
            });
        }
        self.apply_actions(actions, now_ms, out);
    }

    fn audit_home(&mut self, home: Home, now_ms: u64) {
        let reason = match home.source {
            HomeSource::HomePosition => "home_position_set",
            HomeSource::StartupFix | HomeSource::ArmingFix => "home_fallback_latched",
        };
        self.system_event(
            now_ms,
            reason,
            json!({
                "source": home.source.as_str(),
                "lat_deg": home.lat_deg,
                "lon_deg": home.lon_deg,
                "alt_amsl_m": round3(home.alt_amsl_m),
            }),
        );
    }

    fn on_guard_ack(&mut self, ack: &CommandAck, now_ms: u64) {
        let interesting = ack.command == cmd::DO_SET_MODE || ack.result != mav_result::ACCEPTED;
        if !interesting {
            return;
        }
        let class = CLASS_COMMAND_BASE + ack.command as u32;
        let origin = Origin {
            command: Some(ack.command),
            ..Origin::default()
        };
        if let Some(n) =
            self.coalescer
                .admit_from(Kind::System, class, "guard_command_ack", now_ms, origin)
        {
            let ev = Event::new(Kind::System, now_ms, "guard_command_ack")
                .with_state(self.state().as_str())
                .with_command(ack.command, command_name(ack.command))
                .with_suppressed(n)
                .with("result", ack.result);
            self.audit.record(ev);
        }
    }

    // ---- companion side ---------------------------------------------------

    /// Handle one frame received from a companion peer.
    pub fn on_companion_frame(
        &mut self,
        peer: PeerId,
        frame: Frame,
        now_ms: u64,
        out: &mut Vec<Output>,
    ) {
        let first = out.len();
        self.route_companion_frame(peer, frame, now_ms, out);
        for o in &out[first..] {
            if let Output::ToFc(bytes) = o {
                self.fc_tail.push(bytes);
            }
        }
    }

    /// Rebuild a clamped frame. `None` when that is impossible or when the
    /// changed bytes would complete a hidden frame.
    fn rebuild(
        &self,
        frame: &Frame,
        known_len: usize,
        write: impl FnOnce(&mut [u8]),
    ) -> Option<Vec<u8>> {
        reencode(frame, known_len, write).filter(|b| !hides_frame(self.fc_tail.bytes(), b))
    }

    fn route_companion_frame(
        &mut self,
        peer: PeerId,
        frame: Frame,
        now_ms: u64,
        out: &mut Vec<Output>,
    ) {
        self.stats.companion_frames += 1;
        if !frame.verified {
            self.deny_silent(
                &frame,
                "unknown_message_id",
                "message id is not in the dialect table, checksum cannot be verified",
                now_ms,
            );
            return;
        }
        if self.supervisor.is_vehicle(frame.sysid, frame.compid) {
            self.deny_silent(
                &frame,
                "spoofed_vehicle_identity",
                "companion frame uses the autopilot system and component id",
                now_ms,
            );
            return;
        }
        if frame.sysid == self.cfg.guard_sysid && frame.compid == self.cfg.guard_compid {
            self.deny_silent(
                &frame,
                "spoofed_guard_identity",
                "companion frame uses the guard system and component id",
                now_ms,
            );
            return;
        }
        if hides_frame(self.fc_tail.bytes(), &frame.raw) {
            self.deny_silent(
                &frame,
                "embedded_frame",
                "payload contains a complete MAVLink frame that a receiver could decode after losing bytes",
                now_ms,
            );
            return;
        }
        match frame.msgid {
            id::HEARTBEAT => {
                // Liveness for the watchdog and forwarding to the autopilot
                // are separate decisions: a withheld heartbeat still proves
                // the companion is alive.
                let actions =
                    self.supervisor
                        .on_companion_heartbeat(frame.sysid, frame.compid, now_ms);
                match self.heartbeat_withheld(&frame) {
                    None => out.push(Output::ToFc(frame.raw)),
                    Some(cause) => self.audit_withheld_heartbeat(&frame, cause, now_ms),
                }
                self.apply_actions(actions, now_ms, out);
            }
            id::SET_POSITION_TARGET_LOCAL_NED => self.on_local_setpoint(frame, now_ms, out),
            id::SET_POSITION_TARGET_GLOBAL_INT => self.on_global_setpoint(frame, now_ms, out),
            id::COMMAND_LONG | id::COMMAND_INT => self.on_command(peer, frame, now_ms, out),
            id::PARAM_SET => self.on_param_set(peer, frame, now_ms, out),
            other if self.policy.message_passthrough(other) => {
                self.audit_allowed(&frame, Some(other), None, now_ms);
                out.push(Output::ToFc(frame.raw));
            }
            _ => {
                self.deny_silent(
                    &frame,
                    "message_not_allowed",
                    "message id is not inspected and not on the passthrough list",
                    now_ms,
                );
            }
        }
    }

    fn on_local_setpoint(&mut self, frame: Frame, now_ms: u64, out: &mut Vec<Output>) {
        let sp = SetPositionTargetLocalNed::decode(&frame.payload_padded());
        let target = (sp.target_system, sp.target_component);
        if !self.addressed_to_vehicle(target) {
            let detail = self.wrong_target_detail(target);
            self.deny_silent(&frame, "wrong_target", &detail, now_ms);
            return;
        }
        if let Err(code) = self.supervisor.gate_control(now_ms) {
            self.deny_silent(
                &frame,
                code,
                "setpoint dropped, companion has no control authority",
                now_ms,
            );
            return;
        }
        match self.policy.evaluate_local_setpoint(&sp, now_ms) {
            Verdict::Allow => {
                self.audit_allowed(&frame, Some(frame.msgid), None, now_ms);
                out.push(Output::ToFc(frame.raw));
            }
            Verdict::Clamped(msg, clamps) => {
                match self.rebuild(&frame, SetPositionTargetLocalNed::LEN, |p| msg.write(p)) {
                    Some(bytes) => {
                        self.audit_clamped(&frame, &clamps, true, None, now_ms);
                        out.push(Output::ToFc(bytes));
                    }
                    None => self.deny_silent(&frame, "reencode_failed", "", now_ms),
                }
            }
            Verdict::Deny(d) => self.deny_silent(&frame, d.code, &d.detail, now_ms),
        }
    }

    fn on_global_setpoint(&mut self, frame: Frame, now_ms: u64, out: &mut Vec<Output>) {
        let sp = SetPositionTargetGlobalInt::decode(&frame.payload_padded());
        let target = (sp.target_system, sp.target_component);
        if !self.addressed_to_vehicle(target) {
            let detail = self.wrong_target_detail(target);
            self.deny_silent(&frame, "wrong_target", &detail, now_ms);
            return;
        }
        if let Err(code) = self.supervisor.gate_control(now_ms) {
            self.deny_silent(
                &frame,
                code,
                "setpoint dropped, companion has no control authority",
                now_ms,
            );
            return;
        }
        match self.policy.evaluate_global_setpoint(&sp, now_ms) {
            Verdict::Allow => {
                self.audit_allowed(&frame, Some(frame.msgid), None, now_ms);
                out.push(Output::ToFc(frame.raw));
            }
            Verdict::Clamped(msg, clamps) => {
                match self.rebuild(&frame, SetPositionTargetGlobalInt::LEN, |p| msg.write(p)) {
                    Some(bytes) => {
                        self.audit_clamped(&frame, &clamps, true, None, now_ms);
                        out.push(Output::ToFc(bytes));
                    }
                    None => self.deny_silent(&frame, "reencode_failed", "", now_ms),
                }
            }
            Verdict::Deny(d) => self.deny_silent(&frame, d.code, &d.detail, now_ms),
        }
    }

    fn on_command(&mut self, peer: PeerId, frame: Frame, now_ms: u64, out: &mut Vec<Output>) {
        let p = frame.payload_padded();
        let long = frame.msgid == id::COMMAND_LONG;
        let (req, target) = if long {
            let c = CommandLong::decode(&p);
            (
                CommandRequest {
                    command: c.command,
                    params: c.params,
                    frame: None,
                },
                (c.target_system, c.target_component),
            )
        } else {
            let c = CommandInt::decode(&p);
            (
                CommandRequest {
                    command: c.command,
                    params: [
                        c.params[0],
                        c.params[1],
                        c.params[2],
                        c.params[3],
                        c.x as f32,
                        c.y as f32,
                        c.z,
                    ],
                    frame: Some(c.frame),
                },
                (c.target_system, c.target_component),
            )
        };
        let command = req.command;

        let class = match self.policy.classify_command(command) {
            Ok(c) => c,
            Err(Deny { code, detail }) => {
                self.deny_command(peer, &frame, command, target, code, &detail, now_ms, out);
                return;
            }
        };
        if !self.addressed_to_vehicle(target) {
            let detail = self.wrong_target_detail(target);
            self.deny_command(
                peer,
                &frame,
                command,
                target,
                "wrong_target",
                &detail,
                now_ms,
                out,
            );
            return;
        }
        if class == CommandClass::Control {
            if let Err(code) = self.supervisor.gate_control(now_ms) {
                self.deny_command(
                    peer,
                    &frame,
                    command,
                    target,
                    code,
                    "companion has no control authority",
                    now_ms,
                    out,
                );
                return;
            }
        }
        if command == cmd::SET_MESSAGE_INTERVAL {
            let stream = PROTECTED_STREAMS
                .iter()
                .position(|id| *id as f32 == req.params[0]);
            // Requests the policy refuses never reach the autopilot, so they
            // do not count.
            if let (Some(i), CommandVerdict::Allow) =
                (stream, self.policy.evaluate_command(&req, now_ms))
            {
                let last = self.protected_interval_ms[i];
                if last.is_some_and(|t| now_ms.saturating_sub(t) < PROTECTED_INTERVAL_SPACING_MS) {
                    self.deny_command(
                        peer,
                        &frame,
                        command,
                        target,
                        "protected_stream_repeat",
                        "repeating this request would keep the stream from being sent",
                        now_ms,
                        out,
                    );
                    return;
                }
                self.protected_interval_ms[i] = Some(now_ms);
            }
        }
        match self.policy.evaluate_command(&req, now_ms) {
            CommandVerdict::Allow => {
                let coalesce_class = if class == CommandClass::Telemetry {
                    Some(CLASS_COMMAND_BASE + command as u32)
                } else {
                    self.control_record_class(command, now_ms)
                };
                self.audit_allowed(&frame, coalesce_class, Some(command), now_ms);
                out.push(Output::ToFc(frame.raw));
            }
            CommandVerdict::Clamped(params, clamps) => {
                let bytes = if long {
                    self.rebuild(&frame, CommandLong::LEN, |buf| {
                        let mut c = CommandLong::decode(&p);
                        c.params = params;
                        c.write(buf);
                    })
                } else {
                    self.rebuild(&frame, CommandInt::LEN, |buf| {
                        // x and y are integers on the wire and are never
                        // modified by policy: only the float fields change.
                        let mut c = CommandInt::decode(&p);
                        c.params.copy_from_slice(&params[..4]);
                        c.z = params[6];
                        c.write(buf);
                    })
                };
                match bytes {
                    Some(bytes) => {
                        self.audit_clamped(&frame, &clamps, false, Some(command), now_ms);
                        out.push(Output::ToFc(bytes));
                    }
                    None => {
                        self.deny_command(
                            peer,
                            &frame,
                            command,
                            target,
                            "reencode_failed",
                            "",
                            now_ms,
                            out,
                        );
                        return;
                    }
                }
            }
            CommandVerdict::Deny(Deny { code, detail }) => {
                self.deny_command(peer, &frame, command, target, code, &detail, now_ms, out);
                return;
            }
        }
        // Remember mode changes the companion itself asked for, so that the
        // resulting guided-mode exit is attributed to it in the audit log.
        match command {
            cmd::DO_SET_MODE => self
                .supervisor
                .note_companion_mode_request(req.params[1] as u32, now_ms),
            cmd::NAV_LAND => self
                .supervisor
                .note_companion_mode_request(COPTER_MODE_LAND, now_ms),
            cmd::NAV_RETURN_TO_LAUNCH => self
                .supervisor
                .note_companion_mode_request(COPTER_MODE_RTL, now_ms),
            _ => {}
        }
    }

    fn on_param_set(&mut self, peer: PeerId, frame: Frame, now_ms: u64, out: &mut Vec<Output>) {
        let ps = ParamSet::decode(&frame.payload_padded());
        let name = ps.name();
        let target = (ps.target_system, ps.target_component);
        let verdict = self
            .policy
            .evaluate_param_set(&name)
            .and_then(|()| {
                if self.addressed_to_vehicle(target) {
                    Ok(())
                } else {
                    Err(Deny {
                        code: "wrong_target",
                        detail: self.wrong_target_detail(target),
                    })
                }
            })
            .and_then(|()| {
                self.supervisor.gate_control(now_ms).map_err(|code| Deny {
                    code,
                    detail: "companion has no control authority".into(),
                })
            });
        match verdict {
            Ok(()) => {
                self.stats.allowed += 1;
                if self.cfg.log_allowed {
                    let ev = self
                        .msg_event(Kind::Allowed, now_ms, "param_allowlisted", &frame)
                        .with("param", name)
                        .with("value", ps.param_value as f64);
                    self.audit.record(ev);
                }
                out.push(Output::ToFc(frame.raw));
            }
            Err(d) => {
                self.stats.denied += 1;
                // One record and one STATUSTEXT per window, parameter and
                // reason: a PARAM_SET flood must not turn into a storage-sync
                // flood. A sweep over many names is folded into one shared
                // key once the per-window budget of names is used up.
                let class = self.param_class(&name, now_ms);
                let Some(suppressed) = self.coalescer.admit_from(
                    Kind::Denied,
                    class,
                    d.code,
                    now_ms,
                    Self::origin(&frame, None),
                ) else {
                    return;
                };
                let ev = self
                    .msg_event(Kind::Denied, now_ms, d.code, &frame)
                    .with_suppressed(suppressed)
                    .with("param", name.clone())
                    .with("value", ps.param_value as f64)
                    .with("detail", d.detail);
                self.audit.record(ev);
                let text = format!("mavguard: PARAM_SET {name} denied");
                self.statustext(Some(peer), severity::WARNING, &text, out);
            }
        }
    }

    // ---- supervisor actions and timers ------------------------------------

    fn apply_actions(&mut self, actions: Vec<Action>, now_ms: u64, out: &mut Vec<Output>) {
        for action in actions {
            match action {
                Action::CancelPending => {
                    let mut stops = 0u32;
                    out.retain(|o| match o {
                        Output::ToFcUrgent(_) => {
                            stops += 1;
                            false
                        }
                        Output::ToFc(_) => false,
                        Output::CancelToFc | Output::ToCompanion { .. } => true,
                    });
                    out.push(Output::CancelToFc);
                    if stops > 0 {
                        // Their WATCHDOG_TRIP record is already written and
                        // says they were sent.
                        self.system_event(
                            now_ms,
                            "queued_fallback_cancelled",
                            json!({"frames": stops}),
                        );
                    }
                }
                Action::SendZeroVelocity => {
                    let sp = SetPositionTargetLocalNed {
                        time_boot_ms: now_ms as u32,
                        x: 0.0,
                        y: 0.0,
                        z: 0.0,
                        vx: 0.0,
                        vy: 0.0,
                        vz: 0.0,
                        afx: 0.0,
                        afy: 0.0,
                        afz: 0.0,
                        yaw: 0.0,
                        yaw_rate: 0.0,
                        // Velocity and yaw rate are active, everything else
                        // is ignored: hold position, hold heading.
                        type_mask: type_mask::POS_IGNORE
                            | type_mask::ACC_IGNORE
                            | type_mask::YAW_IGNORE,
                        target_system: self.cfg.supervisor.vehicle_sysid,
                        target_component: self.cfg.supervisor.vehicle_compid,
                        coordinate_frame: crate::messages::frame::LOCAL_NED,
                    };
                    if let Some(bytes) =
                        self.frame_to_fc(id::SET_POSITION_TARGET_LOCAL_NED, &sp.encode())
                    {
                        out.push(Output::ToFcUrgent(bytes));
                    }
                }
                Action::SendFallbackMode(mode) => {
                    let mut params = [0f32; 7];
                    params[0] = MAV_MODE_FLAG_CUSTOM_MODE_ENABLED as f32;
                    params[1] = mode as f32;
                    if let Some(bytes) = self.command_frame(cmd::DO_SET_MODE, params) {
                        out.push(Output::ToFcUrgent(bytes));
                    }
                }
                Action::Report(ev) => self.on_supervisor_event(ev, now_ms, out),
            }
        }
    }

    fn on_supervisor_event(&mut self, ev: SupEvent, now_ms: u64, out: &mut Vec<Output>) {
        match ev {
            SupEvent::VehicleSeen { mode, armed } => {
                self.next_stream_request_ms = now_ms;
                self.next_home_request_ms = now_ms;
                self.system_event(
                    now_ms,
                    "vehicle_seen",
                    json!({"mode": mode, "mode_name": copter_mode_name(mode), "armed": armed}),
                );
            }
            SupEvent::VehicleLost { silent_ms } => {
                self.system_event(
                    now_ms,
                    "vehicle_heartbeat_lost",
                    json!({"silent_ms": silent_ms}),
                );
            }
            SupEvent::Armed => {
                if let Some(home) = self.policy.on_armed(now_ms) {
                    self.audit_home(home, now_ms);
                }
                // ArduPilot moves home to the arming location.
                self.next_home_request_ms = now_ms;
                self.system_event(
                    now_ms,
                    "vehicle_armed",
                    json!({"transition_observed": true}),
                );
            }
            SupEvent::ArmedUnobserved => {
                self.policy.require_new_pair();
                // The arming itself was not seen (first heartbeat, or the
                // first after a heartbeat gap), so the vehicle may already be
                // flying. Latching the fallback home here would move the
                // fence center to wherever the vehicle happens to be. Keep
                // the current home and ask the autopilot for its own.
                self.next_home_request_ms = now_ms;
                self.system_event(
                    now_ms,
                    "vehicle_armed",
                    json!({"transition_observed": false}),
                );
            }
            SupEvent::Disarmed => self.system_event(now_ms, "vehicle_disarmed", Value::Null),
            SupEvent::PilotOverride {
                from_mode,
                to_mode,
                companion_requested,
            } => {
                self.stats.pilot_overrides += 1;
                let ev = Event::new(Kind::PilotOverride, now_ms, "vehicle_left_guided")
                    .with_state(self.state().as_str())
                    .with("from_mode", from_mode)
                    .with("from_mode_name", copter_mode_name(from_mode))
                    .with("to_mode", to_mode)
                    .with("to_mode_name", copter_mode_name(to_mode))
                    .with(
                        "cause",
                        if companion_requested {
                            "companion_request"
                        } else {
                            "pilot_or_failsafe"
                        },
                    );
                self.audit.record(ev);
                let text = format!("mavguard: yielded to pilot ({})", copter_mode_name(to_mode));
                self.statustext(None, severity::WARNING, &text, out);
            }
            SupEvent::WatchdogTrip {
                stale_ms,
                attempt,
                fallback_mode,
                escalated,
                mode_sent,
            } => {
                self.stats.watchdog_trips += 1;
                let ev = Event::new(Kind::WatchdogTrip, now_ms, "companion_heartbeat_timeout")
                    .with_state(self.state().as_str())
                    .with("stale_ms", stale_ms)
                    .with("attempt", attempt)
                    .with("fallback_mode", fallback_mode)
                    .with("fallback_mode_name", copter_mode_name(fallback_mode))
                    .with("escalated", escalated)
                    .with("mode_sent", mode_sent)
                    .with(
                        "actions",
                        if mode_sent {
                            json!(["zero_velocity_setpoint", "do_set_mode"])
                        } else {
                            json!(["zero_velocity_setpoint"])
                        },
                    );
                self.audit.record(ev);
                let text = if mode_sent {
                    format!(
                        "mavguard: WATCHDOG {} -> {}",
                        if escalated { "ESCALATE" } else { "TRIP" },
                        copter_mode_name(fallback_mode)
                    )
                } else {
                    "mavguard: WATCHDOG TRIP -> stop, mode held".to_string()
                };
                self.statustext(None, severity::CRITICAL, &text, out);
            }
            SupEvent::FallbackConfirmed { mode, latency_ms } => {
                self.system_event(
                    now_ms,
                    "watchdog_fallback_confirmed",
                    json!({"mode": mode, "mode_name": copter_mode_name(mode), "latency_ms": latency_ms}),
                );
            }
            SupEvent::ControlRestored { reason } => {
                self.system_event(
                    now_ms,
                    "companion_control_restored",
                    json!({"cause": reason}),
                );
                self.statustext(
                    None,
                    severity::NOTICE,
                    "mavguard: companion control restored",
                    out,
                );
            }
        }
    }

    /// Say whether flight controller data is still waiting to be processed,
    /// see [`Supervisor::set_vehicle_backlog`]. Call it before
    /// [`Guard::on_tick`] and [`Guard::on_companion_frame`].
    pub fn set_fc_backlog(&mut self, pending: bool, now_ms: u64) {
        self.supervisor.set_vehicle_backlog(pending, now_ms);
    }

    /// Advance time: run the watchdog and the guard's own periodic traffic.
    pub fn on_tick(&mut self, now_ms: u64, out: &mut Vec<Output>) {
        let actions = self.supervisor.tick(now_ms);
        self.apply_actions(actions, now_ms, out);

        if now_ms >= self.next_tail_flush_ms {
            self.next_tail_flush_ms = now_ms + TAIL_FLUSH_MS;
            let mut tails = self.coalescer.take_idle(now_ms);
            tails.extend(self.link_coalescer.take_idle(now_ms));
            self.record_tails(tails, now_ms);
        }

        let vehicle_present = self.state() != State::AwaitingVehicle;
        // The moment position telemetry goes stale, ask for the streams
        // again instead of waiting for the periodic refresh: whatever
        // stopped them (an autopilot reboot, another link reconfiguring the
        // streams) should cost at most one retry interval of refused motion.
        let fresh = self.policy.telemetry_fresh(now_ms);
        if self.telemetry_was_fresh && !fresh {
            self.next_stream_request_ms = self.next_stream_request_ms.min(now_ms);
            self.system_event(
                now_ms,
                "telemetry_stale",
                json!({"timeout_ms": self.cfg.policy.limits.telemetry_timeout_ms}),
            );
        }
        self.telemetry_was_fresh = fresh;
        if self.cfg.request_streams && vehicle_present {
            if now_ms >= self.next_stream_request_ms {
                let pos_us = 1_000_000.0 / self.cfg.position_rate_hz;
                let hb_us = 1_000_000.0 / self.cfg.heartbeat_rate_hz;
                for (msg, interval) in [
                    (id::GLOBAL_POSITION_INT, pos_us),
                    (id::LOCAL_POSITION_NED, pos_us),
                    (id::HEARTBEAT, hb_us),
                ] {
                    let mut params = [0f32; 7];
                    params[0] = msg as f32;
                    params[1] = interval;
                    self.command_to_fc(cmd::SET_MESSAGE_INTERVAL, params, out);
                }
                self.next_stream_request_ms = now_ms
                    + if self.policy.telemetry_fresh(now_ms) {
                        STREAM_REFRESH_MS
                    } else {
                        STREAM_RETRY_MS
                    };
            }
            if now_ms >= self.next_home_request_ms {
                let mut params = [0f32; 7];
                params[0] = id::HOME_POSITION as f32;
                self.command_to_fc(cmd::REQUEST_MESSAGE, params, out);
                let authoritative = matches!(
                    self.policy.home(),
                    Some(h) if h.source == HomeSource::HomePosition
                );
                self.next_home_request_ms = now_ms
                    + if authoritative {
                        HOME_REFRESH_MS
                    } else {
                        HOME_RETRY_MS
                    };
            }
        }

        if self.cfg.emit_heartbeat && now_ms >= self.next_heartbeat_ms {
            self.next_heartbeat_ms = now_ms + GUARD_HEARTBEAT_MS;
            let hb = Heartbeat {
                custom_mode: self.state().code(),
                mav_type: MAV_TYPE_ONBOARD_CONTROLLER,
                autopilot: MAV_AUTOPILOT_INVALID,
                base_mode: 0,
                system_status: MAV_STATE_ACTIVE,
                mavlink_version: 3,
            };
            let payload = hb.encode();
            if let Some(bytes) = self.frame_to_fc(id::HEARTBEAT, &payload) {
                out.push(Output::ToFc(bytes));
            }
            let (sys, comp) = (self.cfg.guard_sysid, self.cfg.guard_compid);
            if let Some(bytes) =
                self.frame_to_companion(Version::V2, sys, comp, id::HEARTBEAT, &payload)
            {
                out.push(Output::ToCompanion { peer: None, bytes });
            }
        }

        if self.cfg.stats_interval_ms > 0 && now_ms >= self.next_stats_ms {
            self.next_stats_ms = now_ms + self.cfg.stats_interval_ms;
            let s = self.stats;
            self.system_event(
                now_ms,
                "stats",
                json!({
                    "fc_frames": s.fc_frames,
                    "companion_frames": s.companion_frames,
                    "allowed": s.allowed,
                    "clamped": s.clamped,
                    "denied": s.denied,
                    "watchdog_trips": s.watchdog_trips,
                    "pilot_overrides": s.pilot_overrides,
                    "telemetry_fresh": self.policy.telemetry_fresh(now_ms),
                    "distance_from_home_m": self.policy.distance_from_home_m(now_ms).map(round3),
                }),
            );
        }
    }
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

/// Rebuild a frame after policy modified its payload. Header fields are kept
/// so the frame still appears to come from the companion that sent it. Bytes
/// beyond the known payload length (future extension fields) are preserved.
/// A signature, if present, is dropped: the guard holds no signing key and a
/// modified payload would invalidate it anyway.
fn reencode(frame: &Frame, known_len: usize, write: impl FnOnce(&mut [u8])) -> Option<Vec<u8>> {
    let mut payload = frame.payload.clone();
    if payload.len() < known_len {
        payload.resize(known_len, 0);
    }
    write(&mut payload);
    encode(
        Header {
            version: frame.version,
            seq: frame.seq,
            sysid: frame.sysid,
            compid: frame.compid,
            compat_flags: frame.compat_flags,
        },
        frame.msgid,
        &payload,
    )
    .ok()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::audit::MemorySink;
    use crate::mavlink_v2::Parser;
    use crate::policy::tests::{gpi_at, test_config as policy_config, HOME_LAT, HOME_LON};
    use crate::supervisor::tests::{hb, test_config as supervisor_config};

    pub(crate) fn guard_config() -> GuardConfig {
        GuardConfig {
            policy: policy_config(),
            supervisor: supervisor_config(),
            guard_sysid: 1,
            guard_compid: 194,
            emit_heartbeat: false,
            gcs_sysid: 255,
            allow_broadcast_component: false,
            request_streams: false,
            position_rate_hz: 10.0,
            heartbeat_rate_hz: 5.0,
            log_allowed: true,
            coalesce_window_ms: 0,
            stats_interval_ms: 0,
        }
    }

    pub(crate) fn parse(bytes: &[u8]) -> Frame {
        let mut p = Parser::new();
        p.push(bytes);
        p.next_frame().expect("frame")
    }

    pub(crate) fn frame(sys: u8, comp: u8, seq: u8, msgid: u32, payload: &[u8]) -> Frame {
        parse(&encode(Header::v2(seq, sys, comp), msgid, payload).unwrap())
    }

    const PEER: PeerId = 7;
    const COMP: (u8, u8) = (255, 190);

    struct Rig {
        guard: Guard,
        sink: MemorySink,
        now: u64,
        /// Payload of the newest autopilot HEARTBEAT, replayed by `refresh`.
        vehicle_hb: Option<Vec<u8>>,
        /// Identity `companion` and `refresh` send as.
        comp: (u8, u8),
    }

    impl Rig {
        fn new(cfg: GuardConfig) -> Self {
            let sink = MemorySink::new();
            Rig {
                guard: Guard::new(cfg, Box::new(sink.clone()), 0),
                sink,
                now: 0,
                vehicle_hb: None,
                comp: COMP,
            }
        }

        /// Rig for the shipped configuration, whose watchdog only counts
        /// heartbeats from the identity it pins.
        fn shipped() -> Self {
            let cfg = crate::config::Config::from_toml(include_str!("../config/x500_v2.toml"))
                .expect("shipped configuration")
                .guard;
            let comp = (
                cfg.supervisor
                    .companion_sysid
                    .expect("shipped companion_sysid"),
                cfg.supervisor
                    .companion_compid
                    .expect("shipped companion_compid"),
            );
            Rig {
                comp,
                ..Rig::new(cfg)
            }
        }

        /// Vehicle armed in GUIDED at 10 m over home with a live companion.
        fn flying() -> Self {
            let mut r = Rig::new(guard_config());
            r.fc(
                id::HOME_POSITION,
                &HomePosition {
                    latitude: HOME_LAT,
                    longitude: HOME_LON,
                    altitude: 584_000,
                }
                .encode(),
            );
            r.fc(id::GLOBAL_POSITION_INT, &gpi_at(0.0, 0.0, 10.0, 0).encode());
            r.companion(id::HEARTBEAT, &hb(0, false).encode());
            r.fc(id::HEARTBEAT, &hb(4, true).encode());
            assert_eq!(r.guard.state(), State::Active);
            r
        }

        fn fc(&mut self, msgid: u32, payload: &[u8]) -> Vec<Output> {
            if msgid == id::HEARTBEAT {
                self.vehicle_hb = Some(payload.to_vec());
            }
            let mut out = Vec::new();
            self.guard
                .on_fc_frame(frame(1, 1, 0, msgid, payload), self.now, &mut out);
            out
        }

        fn companion(&mut self, msgid: u32, payload: &[u8]) -> Vec<Output> {
            self.companion_from(self.comp, msgid, payload)
        }

        fn companion_from(&mut self, from: (u8, u8), msgid: u32, payload: &[u8]) -> Vec<Output> {
            let mut out = Vec::new();
            self.guard.on_companion_frame(
                PEER,
                frame(from.0, from.1, 42, msgid, payload),
                self.now,
                &mut out,
            );
            out
        }

        fn tick(&mut self) -> Vec<Output> {
            let mut out = Vec::new();
            self.guard.on_tick(self.now, &mut out);
            out
        }

        /// Keep telemetry and both heartbeats fresh at the current time. The
        /// autopilot heartbeat repeats the newest one, so the reported mode
        /// and arming state do not change.
        fn refresh(&mut self) {
            self.fc(id::GLOBAL_POSITION_INT, &gpi_at(0.0, 0.0, 10.0, 0).encode());
            self.companion(id::HEARTBEAT, &hb(0, false).encode());
            if let Some(payload) = self.vehicle_hb.clone() {
                self.fc(id::HEARTBEAT, &payload);
            }
        }

        fn events(&self, kind: Kind) -> Vec<Event> {
            self.sink
                .events()
                .into_iter()
                .filter(|e| e.kind == kind)
                .collect()
        }

        fn last_event(&self) -> Event {
            self.sink.events().last().cloned().expect("an event")
        }
    }

    fn to_fc(out: &[Output]) -> Vec<Frame> {
        out.iter()
            .filter_map(|o| match o {
                Output::ToFc(b) | Output::ToFcUrgent(b) => Some(parse(b)),
                _ => None,
            })
            .collect()
    }

    fn urgent(out: &[Output]) -> Vec<Frame> {
        out.iter()
            .filter_map(|o| match o {
                Output::ToFcUrgent(b) => Some(parse(b)),
                _ => None,
            })
            .collect()
    }

    fn to_companion(out: &[Output]) -> Vec<(Option<PeerId>, Frame)> {
        out.iter()
            .filter_map(|o| match o {
                Output::ToCompanion { peer, bytes } => Some((*peer, parse(bytes))),
                _ => None,
            })
            .collect()
    }

    fn command_long(command: u16, params: [f32; 7]) -> [u8; CommandLong::LEN] {
        CommandLong {
            params,
            command,
            target_system: 1,
            target_component: 1,
            confirmation: 0,
        }
        .encode()
    }

    fn velocity_setpoint(vx: f32, vy: f32, vz: f32) -> [u8; SetPositionTargetLocalNed::LEN] {
        SetPositionTargetLocalNed {
            time_boot_ms: 1,
            x: 0.0,
            y: 0.0,
            z: 0.0,
            vx,
            vy,
            vz,
            afx: 0.0,
            afy: 0.0,
            afz: 0.0,
            yaw: 0.0,
            yaw_rate: 0.0,
            type_mask: 0x0DC7,
            target_system: 1,
            target_component: 1,
            coordinate_frame: 1,
        }
        .encode()
    }

    fn expect_denied_ack(out: &[Output], command: u16) {
        expect_denied_ack_to(out, command, COMP);
    }

    fn expect_denied_ack_to(out: &[Output], command: u16, requester: (u8, u8)) {
        assert!(
            to_fc(out).is_empty(),
            "denied command must not reach the autopilot"
        );
        let acks = to_companion(out);
        assert_eq!(acks.len(), 1);
        let (peer, f) = &acks[0];
        assert_eq!(*peer, Some(PEER), "ack goes only to the requesting peer");
        assert_eq!(f.msgid, id::COMMAND_ACK);
        assert_eq!(
            (f.sysid, f.compid),
            (1, 1),
            "ack speaks for the command target"
        );
        let ack = CommandAck::decode(&f.payload_padded());
        assert_eq!(ack.command, command);
        assert_eq!(ack.result, mav_result::DENIED);
        assert_eq!((ack.target_system, ack.target_component), requester);
    }

    // ---- flight controller to companion ----------------------------------

    #[test]
    fn fc_telemetry_is_forwarded_byte_exact() {
        let mut r = Rig::new(guard_config());
        let mut samples: Vec<Vec<u8>> = vec![
            encode(Header::v2(1, 1, 1), id::HEARTBEAT, &hb(0, false).encode()).unwrap(),
            encode(
                Header::v2(2, 1, 1),
                id::GLOBAL_POSITION_INT,
                &gpi_at(1.0, 2.0, 3.0, 4).encode(),
            )
            .unwrap(),
            // Another component and another system on the same link.
            encode(Header::v2(3, 1, 154), id::HEARTBEAT, &hb(0, false).encode()).unwrap(),
            encode(
                Header::v2(4, 255, 190),
                id::STATUSTEXT,
                &StatusText {
                    severity: 6,
                    text: "gcs".into(),
                }
                .encode(),
            )
            .unwrap(),
            // MAVLink 1.
            encode(
                Header {
                    version: Version::V1,
                    seq: 5,
                    sysid: 1,
                    compid: 1,
                    compat_flags: 0,
                },
                id::HEARTBEAT,
                &hb(0, false).encode(),
            )
            .unwrap(),
        ];
        // Unknown message id: cannot be verified, still forwarded untouched.
        samples.push(vec![
            0xFD, 3, 0, 0, 9, 1, 1, 0xCD, 0xAB, 0x00, 9, 8, 7, 0x11, 0x22,
        ]);
        // Signed frame keeps its signature.
        let mut signed =
            encode(Header::v2(6, 1, 1), id::HEARTBEAT, &hb(0, false).encode()).unwrap();
        signed[2] = 0x01;
        let crc = crate::mavlink_v2::frame_checksum(&signed[1..19], 50);
        signed[19..21].copy_from_slice(&crc.to_le_bytes());
        signed.extend_from_slice(&[0xA5; 13]);
        samples.push(signed);

        for bytes in &samples {
            let mut out = Vec::new();
            r.guard.on_fc_frame(parse(bytes), 0, &mut out);
            let fwd: Vec<&Output> = out
                .iter()
                .filter(|o| matches!(o, Output::ToCompanion { peer: None, bytes: b } if b == bytes))
                .collect();
            assert_eq!(fwd.len(), 1, "frame not forwarded verbatim: {bytes:02x?}");
        }
        assert_eq!(r.guard.stats().fc_frames, samples.len() as u64);
    }

    #[test]
    fn ack_for_guard_command_is_consumed_other_acks_pass() {
        let mut r = Rig::flying();
        let own = CommandAck {
            command: 176,
            result: 0,
            progress: 0,
            result_param2: 0,
            target_system: 1,
            target_component: 194,
        };
        assert!(r.fc(id::COMMAND_ACK, &own.encode()).is_empty());
        assert_eq!(r.last_event().reason, "guard_command_ack");
        let theirs = CommandAck {
            target_system: 255,
            target_component: 190,
            ..own
        };
        assert_eq!(
            to_companion(&r.fc(id::COMMAND_ACK, &theirs.encode())).len(),
            1
        );
        // An accepted stream request is consumed without an audit record.
        let before = r.sink.events().len();
        let quiet = CommandAck {
            command: 511,
            ..own
        };
        assert!(r.fc(id::COMMAND_ACK, &quiet.encode()).is_empty());
        assert_eq!(r.sink.events().len(), before);
    }

    // ---- commands ---------------------------------------------------------

    #[test]
    fn dangerous_commands_get_denied_ack_and_never_reach_fc() {
        let mut r = Rig::flying();
        for command in [207u16, 183, 181, 246, 185, 209] {
            let out = r.companion(id::COMMAND_LONG, &command_long(command, [1.0; 7]));
            expect_denied_ack(&out, command);
            let ev = r.last_event();
            assert_eq!(ev.kind, Kind::Denied);
            assert_eq!(ev.reason, "dangerous_command_blocked");
            assert_eq!(ev.command, Some(command));
            assert_eq!(ev.msg, Some("COMMAND_LONG"));
            assert_eq!((ev.src_sys, ev.src_comp), (Some(255), Some(190)));
        }
        assert_eq!(r.guard.stats().denied, 6);
    }

    #[test]
    fn dangerous_command_int_is_denied_too() {
        let mut r = Rig::flying();
        let c = CommandInt {
            params: [1.0; 4],
            x: 0,
            y: 0,
            z: 0.0,
            command: 207,
            target_system: 1,
            target_component: 1,
            frame: 0,
            current: 0,
            autocontinue: 0,
        };
        let out = r.companion(id::COMMAND_INT, &c.encode());
        expect_denied_ack(&out, 207);
        assert_eq!(r.last_event().msg, Some("COMMAND_INT"));
    }

    #[test]
    fn non_allowlisted_command_is_denied_with_ack() {
        let mut r = Rig::flying();
        let out = r.companion(id::COMMAND_LONG, &command_long(192, [0.0; 7]));
        expect_denied_ack(&out, 192);
        assert_eq!(r.last_event().reason, "command_not_allowlisted");
    }

    #[test]
    fn denied_ack_for_broadcast_target_uses_vehicle_identity() {
        let mut r = Rig::flying();
        let c = CommandLong {
            params: [0.0; 7],
            command: 183,
            target_system: 0,
            target_component: 0,
            confirmation: 0,
        };
        let out = r.companion(id::COMMAND_LONG, &c.encode());
        expect_denied_ack(&out, 183);
    }

    #[test]
    fn mavlink1_command_is_answered_in_mavlink1() {
        let mut r = Rig::flying();
        let bytes = encode(
            Header {
                version: Version::V1,
                seq: 1,
                sysid: 255,
                compid: 190,
                compat_flags: 0,
            },
            id::COMMAND_LONG,
            &command_long(246, [1.0; 7]),
        )
        .unwrap();
        let mut out = Vec::new();
        r.guard.on_companion_frame(PEER, parse(&bytes), 0, &mut out);
        let acks = to_companion(&out);
        assert_eq!(acks[0].1.version, Version::V1);
        assert_eq!(acks[0].1.payload.len(), 3);
        assert_eq!(
            CommandAck::decode(&acks[0].1.payload_padded()).result,
            mav_result::DENIED
        );
    }

    #[test]
    fn allowed_command_is_forwarded_unchanged() {
        let mut r = Rig::flying();
        let payload = command_long(22, [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 10.0]);
        let original = frame(COMP.0, COMP.1, 42, id::COMMAND_LONG, &payload);
        let out = r.companion(id::COMMAND_LONG, &payload);
        assert_eq!(out, vec![Output::ToFc(original.raw)]);
        let ev = r.last_event();
        assert_eq!((ev.kind, ev.command), (Kind::Allowed, Some(22)));
        assert_eq!(ev.command_name, Some("NAV_TAKEOFF"));
    }

    #[test]
    fn takeoff_altitude_is_clamped_in_the_forwarded_frame() {
        let mut r = Rig::flying();
        let out = r.companion(
            id::COMMAND_LONG,
            &command_long(22, [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 400.0]),
        );
        let fwd = to_fc(&out);
        assert_eq!(fwd.len(), 1);
        // Same origin and sequence: the autopilot sees the companion's frame.
        assert_eq!((fwd[0].sysid, fwd[0].compid, fwd[0].seq), (255, 190, 42));
        let c = CommandLong::decode(&fwd[0].payload_padded());
        assert_eq!(c.command, 22);
        assert_eq!(c.params[6], 30.0);
        assert!(to_companion(&out).is_empty());
        let ev = r.last_event();
        assert_eq!(ev.kind, Kind::Clamped);
        assert_eq!(ev.reason, "max_alt_m");
        assert_eq!(ev.detail["clamps"][0]["requested"], 400.0);
        assert_eq!(ev.detail["clamps"][0]["applied"], 30.0);
    }

    #[test]
    fn command_int_takeoff_clamp_leaves_integer_fields_alone() {
        let mut r = Rig::flying();
        let c = CommandInt {
            params: [0.0; 4],
            x: HOME_LAT,
            y: HOME_LON,
            z: 99.0,
            command: 22,
            target_system: 1,
            target_component: 1,
            frame: 6,
            current: 0,
            autocontinue: 0,
        };
        let fwd = to_fc(&r.companion(id::COMMAND_INT, &c.encode()));
        let got = CommandInt::decode(&fwd[0].payload_padded());
        assert_eq!(got, CommandInt { z: 30.0, ..c });
    }

    /// MG-A3: ArduPilot restarts a stream's interval on every request, so
    /// even a permitted interval must not be repeated faster than the stream.
    #[test]
    fn mg_a3_protected_interval_requests_cannot_be_repeated_quickly() {
        let mut r = Rig::flying();
        let req = |msg: f32, us: f32| command_long(511, [msg, us, 0.0, 0.0, 0.0, 0.0, 0.0]);
        assert!(to_fc(&r.companion(id::COMMAND_LONG, &req(0.0, 0.5))).is_empty());
        assert_eq!(
            to_fc(&r.companion(id::COMMAND_LONG, &req(0.0, 2e5))).len(),
            1
        );
        let out = r.companion(id::COMMAND_LONG, &req(0.0, 2e5));
        expect_denied_ack(&out, 511);
        // Other streams are counted separately or not at all.
        assert_eq!(
            to_fc(&r.companion(id::COMMAND_LONG, &req(33.0, 1e5))).len(),
            1
        );
        for _ in 0..3 {
            assert_eq!(
                to_fc(&r.companion(id::COMMAND_LONG, &req(30.0, 1e5))).len(),
                1
            );
        }
        r.now += PROTECTED_INTERVAL_SPACING_MS;
        assert_eq!(
            to_fc(&r.companion(id::COMMAND_LONG, &req(0.0, 2e5))).len(),
            1
        );
    }

    #[test]
    fn set_mode_to_disallowed_mode_is_denied() {
        let mut r = Rig::flying();
        let out = r.companion(
            id::COMMAND_LONG,
            &command_long(176, [1.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0]),
        );
        expect_denied_ack(&out, 176);
        assert_eq!(r.last_event().reason, "mode_not_allowed");
    }

    // ---- setpoints --------------------------------------------------------

    #[test]
    fn safe_setpoint_is_forwarded_byte_exact() {
        let mut r = Rig::flying();
        let payload = velocity_setpoint(1.0, 2.0, -0.5);
        let original = frame(
            COMP.0,
            COMP.1,
            42,
            id::SET_POSITION_TARGET_LOCAL_NED,
            &payload,
        );
        assert_eq!(
            r.companion(id::SET_POSITION_TARGET_LOCAL_NED, &payload),
            vec![Output::ToFc(original.raw)]
        );
        assert_eq!(r.last_event().kind, Kind::Allowed);
    }

    #[test]
    fn unsafe_speed_is_clamped_before_reaching_fc() {
        let mut r = Rig::flying();
        let out = r.companion(
            id::SET_POSITION_TARGET_LOCAL_NED,
            &velocity_setpoint(30.0, 40.0, -9.0),
        );
        let fwd = to_fc(&out);
        assert_eq!(fwd.len(), 1);
        let sp = SetPositionTargetLocalNed::decode(&fwd[0].payload_padded());
        assert!((sp.vx - 3.0).abs() < 1e-4 && (sp.vy - 4.0).abs() < 1e-4);
        assert_eq!(sp.vz, -2.0);
        assert_eq!(sp.type_mask, 0x0DC7);
        assert_eq!((fwd[0].sysid, fwd[0].compid, fwd[0].seq), (255, 190, 42));
        let ev = r.last_event();
        assert_eq!(ev.kind, Kind::Clamped);
        assert_eq!(ev.detail["clamps"].as_array().unwrap().len(), 2);
        assert_eq!(r.guard.stats().clamped, 1);
    }

    #[test]
    fn unsafe_altitude_target_is_clamped_before_reaching_fc() {
        let mut r = Rig::flying();
        let g = gpi_at(10.0, 0.0, 0.0, 0);
        let sp = SetPositionTargetGlobalInt {
            time_boot_ms: 0,
            lat_int: g.lat,
            lon_int: g.lon,
            alt: 500.0,
            vx: 0.0,
            vy: 0.0,
            vz: 0.0,
            afx: 0.0,
            afy: 0.0,
            afz: 0.0,
            yaw: 0.0,
            yaw_rate: 0.0,
            type_mask: 0x0DF8,
            target_system: 1,
            target_component: 1,
            coordinate_frame: 6,
        };
        let fwd = to_fc(&r.companion(id::SET_POSITION_TARGET_GLOBAL_INT, &sp.encode()));
        let got = SetPositionTargetGlobalInt::decode(&fwd[0].payload_padded());
        assert_eq!(got, SetPositionTargetGlobalInt { alt: 30.0, ..sp });
        assert_eq!(r.last_event().reason, "max_alt_m");
    }

    #[test]
    fn target_outside_geofence_is_dropped_with_audit() {
        let mut r = Rig::flying();
        let g = gpi_at(500.0, 0.0, 0.0, 0);
        let sp = SetPositionTargetGlobalInt {
            time_boot_ms: 0,
            lat_int: g.lat,
            lon_int: g.lon,
            alt: 10.0,
            vx: 0.0,
            vy: 0.0,
            vz: 0.0,
            afx: 0.0,
            afy: 0.0,
            afz: 0.0,
            yaw: 0.0,
            yaw_rate: 0.0,
            type_mask: 0x0DF8,
            target_system: 1,
            target_component: 1,
            coordinate_frame: 6,
        };
        assert!(r
            .companion(id::SET_POSITION_TARGET_GLOBAL_INT, &sp.encode())
            .is_empty());
        let ev = r.last_event();
        assert_eq!(
            (ev.kind, ev.reason.as_str()),
            (Kind::Denied, "geofence_radius")
        );
    }

    #[test]
    fn setpoint_is_dropped_when_telemetry_is_stale() {
        let mut r = Rig::flying();
        for now in [400, 800, 1200, 1400] {
            r.now = now;
            r.companion(id::HEARTBEAT, &hb(0, false).encode());
        }
        r.fc(id::HEARTBEAT, &hb(4, true).encode());
        r.now = 1600;
        assert!(r
            .companion(
                id::SET_POSITION_TARGET_LOCAL_NED,
                &velocity_setpoint(1.0, 0.0, 0.0)
            )
            .is_empty());
        assert_eq!(r.last_event().reason, "telemetry_stale");
    }

    #[test]
    fn signed_setpoint_that_needs_clamping_is_resent_unsigned() {
        let mut r = Rig::flying();
        let mut bytes = encode(
            Header::v2(9, 255, 190),
            id::SET_POSITION_TARGET_LOCAL_NED,
            &velocity_setpoint(50.0, 0.0, 0.0),
        )
        .unwrap();
        bytes[2] = 0x01;
        let end = bytes.len() - 2;
        let crc = crate::mavlink_v2::frame_checksum(&bytes[1..end], 143);
        bytes[end..].copy_from_slice(&crc.to_le_bytes());
        bytes.extend_from_slice(&[0x5A; 13]);
        let mut out = Vec::new();
        r.guard.on_companion_frame(PEER, parse(&bytes), 0, &mut out);
        let fwd = to_fc(&out);
        assert!(!fwd[0].is_signed());
        assert_eq!(
            SetPositionTargetLocalNed::decode(&fwd[0].payload_padded()).vx,
            5.0
        );
    }

    // ---- PARAM_SET and other messages -------------------------------------

    fn param_set(name: &str, value: f32) -> [u8; ParamSet::LEN] {
        ParamSet {
            param_value: value,
            target_system: 1,
            target_component: 1,
            param_id: ParamSet::id_from_str(name),
            param_type: 9,
        }
        .encode()
    }

    #[test]
    fn param_set_is_denied_with_statustext_and_audit() {
        let mut r = Rig::flying();
        let out = r.companion(id::PARAM_SET, &param_set("FENCE_ENABLE", 0.0));
        assert!(to_fc(&out).is_empty());
        let msgs = to_companion(&out);
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].0, Some(PEER));
        assert_eq!(msgs[0].1.msgid, id::STATUSTEXT);
        assert_eq!((msgs[0].1.sysid, msgs[0].1.compid), (1, 194));
        let st = StatusText::decode(&msgs[0].1.payload_padded());
        assert_eq!(st.severity, severity::WARNING);
        assert_eq!(st.text, "mavguard: PARAM_SET FENCE_ENABLE denied");
        let ev = r.last_event();
        assert_eq!(
            (ev.kind, ev.reason.as_str()),
            (Kind::Denied, "param_set_disabled")
        );
        assert_eq!(ev.detail["param"], "FENCE_ENABLE");
    }

    #[test]
    fn allowlisted_param_set_is_forwarded() {
        let mut cfg = guard_config();
        cfg.policy.commands.allow_param_set = true;
        cfg.policy.commands.param_allowlist = vec!["WPNAV_SPEED".into()];
        let mut r = Rig::new(cfg);
        r.fc(id::GLOBAL_POSITION_INT, &gpi_at(0.0, 0.0, 10.0, 0).encode());
        r.companion(id::HEARTBEAT, &hb(0, false).encode());
        r.fc(id::HEARTBEAT, &hb(4, true).encode());
        assert_eq!(
            to_fc(&r.companion(id::PARAM_SET, &param_set("WPNAV_SPEED", 500.0))).len(),
            1
        );
        let out = r.companion(id::PARAM_SET, &param_set("FENCE_ENABLE", 0.0));
        assert!(to_fc(&out).is_empty());
        assert_eq!(r.last_event().reason, "param_not_allowlisted");
    }

    #[test]
    fn uninspected_control_messages_are_dropped() {
        let mut r = Rig::flying();
        // SET_MODE, MISSION_ITEM_INT, MANUAL_CONTROL, RC_CHANNELS_OVERRIDE,
        // SET_ATTITUDE_TARGET, FILE_TRANSFER_PROTOCOL.
        for msgid in [11u32, 73, 69, 70, 82, 110] {
            let len = crate::mavlink_v2::msg_info(msgid).unwrap().max_len as usize;
            let out = r.companion(msgid, &vec![1u8; len]);
            assert!(out.is_empty(), "msg {msgid} leaked");
            let ev = r.last_event();
            assert_eq!(
                (ev.kind, ev.reason.as_str()),
                (Kind::Denied, "message_not_allowed")
            );
            assert_eq!(ev.msgid, Some(msgid));
        }
    }

    #[test]
    fn passthrough_messages_and_heartbeats_are_forwarded() {
        let mut r = Rig::flying();
        // PARAM_REQUEST_LIST.
        let out = r.companion(21, &[1, 1]);
        assert_eq!(to_fc(&out).len(), 1);
        // A heartbeat from a companion identity that is not the ground
        // station's. (The rig's own companion uses system id 255, which is
        // the ground station's and is withheld; see the MG-4 tests.)
        let out = r.companion_from((42, 190), id::HEARTBEAT, &hb(0, false).encode());
        assert_eq!(to_fc(&out).len(), 1);
    }

    #[test]
    fn unknown_message_from_companion_is_dropped() {
        let mut r = Rig::flying();
        let bytes = vec![
            0xFD, 3, 0, 0, 9, 255, 190, 0xCD, 0xAB, 0x00, 9, 8, 7, 0x11, 0x22,
        ];
        let mut out = Vec::new();
        r.guard.on_companion_frame(PEER, parse(&bytes), 0, &mut out);
        assert!(out.is_empty());
        assert_eq!(r.last_event().reason, "unknown_message_id");
    }

    #[test]
    fn companion_cannot_impersonate_the_autopilot_or_the_guard() {
        let mut r = Rig::flying();
        let mut out = Vec::new();
        // A heartbeat claiming to be the autopilot in LOITER.
        r.guard.on_companion_frame(
            PEER,
            frame(1, 1, 0, id::HEARTBEAT, &hb(5, true).encode()),
            0,
            &mut out,
        );
        assert!(out.is_empty());
        assert_eq!(r.guard.state(), State::Active);
        assert_eq!(r.last_event().reason, "spoofed_vehicle_identity");
        r.guard.on_companion_frame(
            PEER,
            frame(1, 194, 0, id::HEARTBEAT, &hb(0, false).encode()),
            0,
            &mut out,
        );
        assert!(out.is_empty());
        assert_eq!(r.last_event().reason, "spoofed_guard_identity");
    }

    #[test]
    fn foreign_heartbeat_on_fc_link_does_not_change_state() {
        let mut r = Rig::flying();
        let mut out = Vec::new();
        // A ground station heartbeat routed through the autopilot.
        r.guard.on_fc_frame(
            frame(255, 190, 0, id::HEARTBEAT, &hb(5, true).encode()),
            0,
            &mut out,
        );
        // A peripheral with the vehicle system id.
        r.guard.on_fc_frame(
            frame(1, 154, 0, id::HEARTBEAT, &hb(0, false).encode()),
            0,
            &mut out,
        );
        assert_eq!(r.guard.state(), State::Active);
        assert_eq!(out.len(), 2, "both are still forwarded to companions");
    }

    // ---- watchdog ---------------------------------------------------------

    #[test]
    fn watchdog_trip_stops_vehicle_and_commands_fallback_mode() {
        let mut r = Rig::flying();
        // A fresh autopilot heartbeat that shows GUIDED.
        r.now = 300;
        r.fc(id::HEARTBEAT, &hb(4, true).encode());
        r.now = 500;
        assert!(r.tick().is_empty());
        r.now = 501;
        let out = r.tick();
        let fwd = to_fc(&out);
        assert_eq!(fwd.len(), 2);

        // (a) zero-velocity setpoint from the guard identity.
        assert_eq!(fwd[0].msgid, id::SET_POSITION_TARGET_LOCAL_NED);
        assert_eq!((fwd[0].sysid, fwd[0].compid), (1, 194));
        let sp = SetPositionTargetLocalNed::decode(&fwd[0].payload_padded());
        assert_eq!((sp.vx, sp.vy, sp.vz, sp.yaw_rate), (0.0, 0.0, 0.0, 0.0));
        assert_eq!(sp.type_mask & type_mask::VEL_IGNORE, 0);
        assert_eq!(sp.type_mask & type_mask::YAW_RATE_IGNORE, 0);
        assert_eq!(sp.type_mask & type_mask::POS_IGNORE, type_mask::POS_IGNORE);
        assert_eq!((sp.target_system, sp.target_component), (1, 1));

        // (b) DO_SET_MODE with custom mode LOITER.
        assert_eq!(fwd[1].msgid, id::COMMAND_LONG);
        let c = CommandLong::decode(&fwd[1].payload_padded());
        assert_eq!(c.command, cmd::DO_SET_MODE);
        assert_eq!((c.params[0], c.params[1]), (1.0, 5.0));
        assert_eq!((c.target_system, c.target_component), (1, 1));

        // (c) audit record and companion notification.
        let trips = r.events(Kind::WatchdogTrip);
        assert_eq!(trips.len(), 1);
        assert_eq!(trips[0].reason, "companion_heartbeat_timeout");
        assert_eq!(trips[0].detail["stale_ms"], 501);
        assert_eq!(trips[0].detail["fallback_mode"], 5);
        let notes = to_companion(&out);
        assert_eq!(
            StatusText::decode(&notes[0].1.payload_padded()).text,
            "mavguard: WATCHDOG TRIP -> LOITER"
        );
        assert_eq!(r.guard.state(), State::WatchdogTripped);
    }

    /// Review fix: on a stale view of the vehicle the trip sends only the
    /// zero-velocity setpoint (ArduCopter ignores it outside guided modes),
    /// and DO_SET_MODE waits for a fresh heartbeat that still shows GUIDED.
    #[test]
    fn stale_view_trip_holds_the_mode_command_until_a_fresh_heartbeat() {
        let mut r = Rig::flying();
        // The newest autopilot heartbeat is from t=0, 501 ms old at the trip.
        r.now = 501;
        let out = r.tick();
        let fwd = to_fc(&out);
        assert_eq!(fwd.len(), 1);
        assert_eq!(fwd[0].msgid, id::SET_POSITION_TARGET_LOCAL_NED);
        let trips = r.events(Kind::WatchdogTrip);
        assert_eq!(trips.len(), 1);
        assert_eq!(trips[0].detail["mode_sent"], false);
        assert_eq!(trips[0].detail["attempt"], 0);
        assert_eq!(
            StatusText::decode(&to_companion(&out)[0].1.payload_padded()).text,
            "mavguard: WATCHDOG TRIP -> stop, mode held"
        );
        assert_eq!(r.guard.state(), State::WatchdogTripped);
        r.now = 800;
        assert!(to_fc(&r.tick()).is_empty());

        // The next autopilot heartbeat still shows GUIDED: LOITER goes out.
        r.now = 900;
        let out = r.fc(id::HEARTBEAT, &hb(4, true).encode());
        let cmds: Vec<_> = urgent(&out)
            .into_iter()
            .filter(|f| f.msgid == id::COMMAND_LONG)
            .map(|f| CommandLong::decode(&f.payload_padded()))
            .collect();
        assert_eq!(cmds.len(), 1);
        assert_eq!(cmds[0].command, cmd::DO_SET_MODE);
        assert_eq!(cmds[0].params[1], 5.0);
        let trips = r.events(Kind::WatchdogTrip);
        assert_eq!(trips.len(), 2);
        assert_eq!(trips[1].detail["mode_sent"], true);
        assert_eq!(trips[1].detail["attempt"], 1);

        // Had it shown a pilot mode instead, nothing would have been sent.
        let mut r = Rig::flying();
        r.now = 501;
        r.tick();
        r.now = 900;
        let out = r.fc(id::HEARTBEAT, &hb(2, true).encode());
        assert!(urgent(&out).is_empty());
        for t in [1500u64, 2500, 3500] {
            r.now = t;
            r.fc(id::HEARTBEAT, &hb(2, true).encode());
            assert!(urgent(&r.tick()).is_empty(), "t={t}");
        }
    }

    /// L3: when the autopilot keeps reporting GUIDED after two LOITER
    /// commands, the third command is LAND, audited and announced as an
    /// escalation.
    #[test]
    fn l3_refused_loiter_escalates_to_land_on_the_wire() {
        let mut r = Rig::flying();
        let mut commanded = Vec::new();
        let mut texts = Vec::new();
        for t in (100..=2600u64).step_by(100) {
            r.now = t;
            // The autopilot refuses every mode change and stays in GUIDED.
            let mut out = Vec::new();
            if t % 200 == 0 {
                out.extend(r.fc(id::HEARTBEAT, &hb(4, true).encode()));
            }
            out.extend(r.fc(id::GLOBAL_POSITION_INT, &gpi_at(0.0, 0.0, 10.0, 0).encode()));
            out.extend(r.tick());
            for f in urgent(&out) {
                if f.msgid == id::COMMAND_LONG {
                    let c = CommandLong::decode(&f.payload_padded());
                    assert_eq!(c.command, cmd::DO_SET_MODE);
                    commanded.push((t, c.params[1]));
                }
            }
            for (_, f) in to_companion(&out) {
                if f.msgid == id::STATUSTEXT {
                    texts.push(StatusText::decode(&f.payload_padded()).text);
                }
            }
        }
        assert_eq!(commanded, [(600, 5.0), (1600, 5.0), (2600, 9.0)]);
        assert_eq!(
            texts,
            [
                "mavguard: WATCHDOG TRIP -> LOITER",
                "mavguard: WATCHDOG TRIP -> LOITER",
                "mavguard: WATCHDOG ESCALATE -> LAND"
            ]
        );
        let trips = r.events(Kind::WatchdogTrip);
        assert_eq!(trips.len(), 3);
        assert_eq!(trips[1].detail["escalated"], false);
        assert_eq!(trips[2].detail["escalated"], true);
        assert_eq!(trips[2].detail["fallback_mode"], 9);
        assert_eq!(trips[2].detail["fallback_mode_name"], "LAND");
    }

    #[test]
    fn companion_is_blocked_after_trip_until_recovery_and_guided() {
        let mut r = Rig::flying();
        r.now = 501;
        r.tick();
        // The companion comes back immediately: still blocked.
        r.now = 600;
        r.refresh();
        assert!(r
            .companion(
                id::SET_POSITION_TARGET_LOCAL_NED,
                &velocity_setpoint(1.0, 0.0, 0.0)
            )
            .is_empty());
        assert_eq!(r.last_event().reason, "watchdog_tripped");
        let out = r.companion(
            id::COMMAND_LONG,
            &command_long(22, [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 10.0]),
        );
        expect_denied_ack(&out, 22);

        // Autopilot confirms LOITER.
        r.now = 700;
        r.fc(id::HEARTBEAT, &hb(5, true).encode());
        assert_eq!(r.last_event().reason, "watchdog_fallback_confirmed");
        assert_eq!(r.last_event().detail["latency_ms"], 199);
        assert_eq!(r.guard.state(), State::WatchdogTripped);

        // Pilot hands control back.
        r.now = 800;
        r.refresh();
        r.fc(id::HEARTBEAT, &hb(4, true).encode());
        assert_eq!(r.guard.state(), State::Active);
        assert_eq!(
            to_fc(&r.companion(
                id::SET_POSITION_TARGET_LOCAL_NED,
                &velocity_setpoint(1.0, 0.0, 0.0)
            ))
            .len(),
            1
        );
    }

    // ---- pilot override ---------------------------------------------------

    #[test]
    fn leaving_guided_yields_and_blocks_every_control_path() {
        let mut r = Rig::flying();
        r.now = 100;
        let out = r.fc(id::HEARTBEAT, &hb(2, true).encode());
        assert_eq!(r.guard.state(), State::YieldedToPilot);
        let overrides = r.events(Kind::PilotOverride);
        assert_eq!(overrides.len(), 1);
        assert_eq!(overrides[0].detail["to_mode_name"], "ALT_HOLD");
        assert_eq!(overrides[0].detail["cause"], "pilot_or_failsafe");
        let texts: Vec<String> = to_companion(&out)
            .iter()
            .filter(|(_, f)| f.msgid == id::STATUSTEXT)
            .map(|(_, f)| StatusText::decode(&f.payload_padded()).text)
            .collect();
        assert_eq!(texts, vec!["mavguard: yielded to pilot (ALT_HOLD)"]);

        r.refresh();
        // Setpoints are dropped with an audit record.
        assert!(r
            .companion(
                id::SET_POSITION_TARGET_LOCAL_NED,
                &velocity_setpoint(1.0, 0.0, 0.0)
            )
            .is_empty());
        assert_eq!(r.last_event().reason, "yielded_to_pilot");
        // Commands are answered with DENIED, including an attempt to take
        // guided mode back.
        for (command, params) in [
            (22u16, [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 10.0]),
            (176, [1.0, 4.0, 0.0, 0.0, 0.0, 0.0, 0.0]),
            (21, [0.0; 7]),
            (115, [90.0, 10.0, 0.0, 0.0, 0.0, 0.0, 0.0]),
        ] {
            let out = r.companion(id::COMMAND_LONG, &command_long(command, params));
            expect_denied_ack(&out, command);
            assert_eq!(r.last_event().reason, "yielded_to_pilot");
        }
        // Read-only requests still work.
        let out = r.companion(
            id::COMMAND_LONG,
            &command_long(512, [242.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]),
        );
        assert_eq!(to_fc(&out).len(), 1);

        // Only the autopilot reporting GUIDED restores control.
        r.now = 400;
        r.refresh();
        r.fc(id::HEARTBEAT, &hb(4, true).encode());
        assert_eq!(r.guard.state(), State::Active);
        assert_eq!(
            to_fc(&r.companion(
                id::SET_POSITION_TARGET_LOCAL_NED,
                &velocity_setpoint(1.0, 0.0, 0.0)
            ))
            .len(),
            1
        );
    }

    #[test]
    fn companion_requested_land_is_attributed_in_the_override_record() {
        let mut r = Rig::flying();
        assert_eq!(
            to_fc(&r.companion(id::COMMAND_LONG, &command_long(21, [0.0; 7]))).len(),
            1
        );
        r.now = 200;
        r.fc(id::HEARTBEAT, &hb(9, true).encode());
        let o = &r.events(Kind::PilotOverride)[0];
        assert_eq!(o.detail["cause"], "companion_request");
        assert_eq!(r.guard.state(), State::YieldedToPilot);
    }

    #[test]
    fn control_is_blocked_before_any_vehicle_heartbeat() {
        let mut r = Rig::new(guard_config());
        r.companion(id::HEARTBEAT, &hb(0, false).encode());
        let out = r.companion(
            id::COMMAND_LONG,
            &command_long(22, [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 10.0]),
        );
        expect_denied_ack(&out, 22);
        assert_eq!(r.last_event().reason, "vehicle_state_unknown");
    }

    /// M1: setpoints and commands are refused while the newest autopilot
    /// heartbeat is older than the vehicle state bound, even though the
    /// vehicle is not yet declared lost.
    #[test]
    fn m1_control_is_refused_on_a_stale_vehicle_heartbeat() {
        let mut r = Rig::flying();
        r.now = 300;
        r.companion(id::HEARTBEAT, &hb(0, false).encode());
        r.now = 600;
        r.fc(id::GLOBAL_POSITION_INT, &gpi_at(0.0, 0.0, 10.0, 0).encode());
        r.companion(id::HEARTBEAT, &hb(0, false).encode());
        let out = r.companion(
            id::SET_POSITION_TARGET_LOCAL_NED,
            &velocity_setpoint(1.0, 0.0, 0.0),
        );
        assert!(to_fc(&out).is_empty());
        assert_eq!(r.last_event().reason, "vehicle_state_stale");
        let out = r.companion(
            id::COMMAND_LONG,
            &command_long(22, [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 10.0]),
        );
        expect_denied_ack(&out, 22);
        assert_eq!(r.last_event().reason, "vehicle_state_stale");
        assert_eq!(r.guard.state(), State::Active);
        // The next autopilot heartbeat restores control.
        r.fc(id::HEARTBEAT, &hb(4, true).encode());
        let out = r.companion(
            id::SET_POSITION_TARGET_LOCAL_NED,
            &velocity_setpoint(1.0, 0.0, 0.0),
        );
        assert_eq!(to_fc(&out).len(), 1);
    }

    // ---- home, timers, audit volume ---------------------------------------

    #[test]
    fn fallback_home_moves_to_the_arming_location() {
        let mut r = Rig::new(guard_config());
        r.fc(id::GLOBAL_POSITION_INT, &gpi_at(0.0, 0.0, 0.0, 0).encode());
        r.companion(id::HEARTBEAT, &hb(0, false).encode());
        r.fc(id::HEARTBEAT, &hb(4, false).encode());
        r.fc(id::GLOBAL_POSITION_INT, &gpi_at(40.0, 0.0, 0.0, 0).encode());
        assert!((r.guard.policy().distance_from_home_m(0).unwrap() - 40.0).abs() < 0.1);
        r.fc(id::HEARTBEAT, &hb(4, true).encode());
        assert!(r.guard.policy().distance_from_home_m(0).unwrap() < 0.1);
        let reasons: Vec<String> = r
            .events(Kind::System)
            .into_iter()
            .map(|e| e.reason)
            .collect();
        assert_eq!(
            reasons
                .iter()
                .filter(|x| *x == "home_fallback_latched")
                .count(),
            2
        );
        assert!(reasons.contains(&"vehicle_armed".to_string()));
    }

    #[test]
    fn guard_requests_the_telemetry_it_depends_on() {
        let mut cfg = guard_config();
        cfg.request_streams = true;
        let mut r = Rig::new(cfg);
        assert!(
            r.tick().is_empty(),
            "nothing is sent before the autopilot is seen"
        );
        r.fc(id::HEARTBEAT, &hb(0, false).encode());
        let cmds: Vec<CommandLong> = to_fc(&r.tick())
            .iter()
            .map(|f| CommandLong::decode(&f.payload_padded()))
            .collect();
        let intervals: Vec<(f32, f32)> = cmds
            .iter()
            .filter(|c| c.command == cmd::SET_MESSAGE_INTERVAL)
            .map(|c| (c.params[0], c.params[1]))
            .collect();
        assert_eq!(
            intervals,
            vec![(33.0, 100_000.0), (32.0, 100_000.0), (0.0, 200_000.0)]
        );
        assert!(cmds
            .iter()
            .any(|c| c.command == cmd::REQUEST_MESSAGE && c.params[0] == 242.0));
        // Not repeated on the next tick, retried after a second while stale.
        r.now = 10;
        assert!(r.tick().is_empty());
        r.now = 1000;
        r.fc(id::HEARTBEAT, &hb(0, false).encode());
        assert_eq!(to_fc(&r.tick()).len(), 3);
    }

    #[test]
    fn guard_heartbeat_reports_supervisor_state() {
        let mut cfg = guard_config();
        cfg.emit_heartbeat = true;
        let mut r = Rig::new(cfg);
        let out = r.tick();
        let fc = to_fc(&out);
        let comp = to_companion(&out);
        assert_eq!((fc.len(), comp.len()), (1, 1));
        for f in [&fc[0], &comp[0].1] {
            assert_eq!((f.msgid, f.sysid, f.compid), (id::HEARTBEAT, 1, 194));
            let h = Heartbeat::decode(&f.payload_padded());
            assert_eq!(h.custom_mode, State::AwaitingVehicle.code());
            assert_eq!(h.autopilot, MAV_AUTOPILOT_INVALID);
        }
        // The guard's own heartbeat must never be mistaken for the vehicle's.
        let mut out2 = Vec::new();
        r.guard.on_fc_frame(fc[0].clone(), 0, &mut out2);
        assert_eq!(r.guard.state(), State::AwaitingVehicle);
        r.now = 999;
        assert!(r.tick().is_empty());
        r.now = 1000;
        assert_eq!(r.tick().len(), 2);
    }

    #[test]
    fn high_rate_audit_events_are_coalesced() {
        let mut cfg = guard_config();
        cfg.coalesce_window_ms = 1000;
        let mut r = Rig::new(cfg);
        r.fc(id::GLOBAL_POSITION_INT, &gpi_at(0.0, 0.0, 10.0, 0).encode());
        r.fc(id::HEARTBEAT, &hb(4, true).encode());
        for t in 0..100u64 {
            r.now = t * 20;
            r.refresh();
            let out = r.companion(
                id::SET_POSITION_TARGET_LOCAL_NED,
                &velocity_setpoint(1.0, 0.0, 0.0),
            );
            assert_eq!(
                to_fc(&out).len(),
                1,
                "coalescing must not affect forwarding"
            );
        }
        let allowed: Vec<Event> = r
            .events(Kind::Allowed)
            .into_iter()
            .filter(|e| e.msgid == Some(id::SET_POSITION_TARGET_LOCAL_NED))
            .collect();
        assert_eq!(allowed.len(), 2);
        assert_eq!(allowed[1].suppressed, Some(49));
        assert_eq!(r.guard.stats().allowed, 100);

        // The burst ended at t=1980 with 49 setpoints not yet on record.
        // One quiet window later they are written as a summary record, so
        // the log accounts for all 100 decisions.
        r.now = 2500;
        r.tick();
        assert_eq!(r.events(Kind::Allowed).len(), 2, "burst still recent");
        r.now = 3000;
        r.tick();
        let allowed: Vec<Event> = r
            .events(Kind::Allowed)
            .into_iter()
            .filter(|e| e.msgid == Some(id::SET_POSITION_TARGET_LOCAL_NED))
            .collect();
        assert_eq!(allowed.len(), 3);
        assert_eq!(allowed[2].suppressed, Some(48));
        assert_eq!(allowed[2].detail["coalesced_tail"], true);
        let accounted: u32 = allowed.iter().map(|e| 1 + e.suppressed.unwrap_or(0)).sum();
        assert_eq!(accounted, 100);
    }

    #[test]
    fn flush_audit_writes_pending_counts_immediately() {
        let mut cfg = guard_config();
        cfg.coalesce_window_ms = 1000;
        let mut r = Rig::new(cfg);
        r.fc(id::GLOBAL_POSITION_INT, &gpi_at(0.0, 0.0, 10.0, 0).encode());
        r.fc(id::HEARTBEAT, &hb(2, true).encode());
        // Vehicle is in ALT_HOLD: ten setpoints are dropped, one is recorded.
        for _ in 0..10 {
            r.companion(
                id::SET_POSITION_TARGET_LOCAL_NED,
                &velocity_setpoint(1.0, 0.0, 0.0),
            );
        }
        assert_eq!(r.events(Kind::Denied).len(), 1);
        r.guard.flush_audit(r.now);
        let denied = r.events(Kind::Denied);
        assert_eq!(denied.len(), 2);
        assert_eq!(denied[1].reason, "yielded_to_pilot");
        assert_eq!(denied[1].suppressed, Some(8));
        assert_eq!(denied[1].msg, Some("SET_POSITION_TARGET_LOCAL_NED"));
        assert_eq!(denied[1].state, None, "a summary record carries no state");
        assert_eq!(r.guard.stats().denied, 10);
        // Nothing left to flush.
        r.guard.flush_audit(r.now);
        assert_eq!(r.events(Kind::Denied).len(), 2);
    }

    #[test]
    fn log_allowed_false_suppresses_only_allowed_records() {
        let mut cfg = guard_config();
        cfg.log_allowed = false;
        let mut r = Rig::new(cfg);
        r.fc(id::GLOBAL_POSITION_INT, &gpi_at(0.0, 0.0, 10.0, 0).encode());
        r.companion(id::HEARTBEAT, &hb(0, false).encode());
        r.fc(id::HEARTBEAT, &hb(4, true).encode());
        r.companion(
            id::SET_POSITION_TARGET_LOCAL_NED,
            &velocity_setpoint(1.0, 0.0, 0.0),
        );
        r.companion(
            id::SET_POSITION_TARGET_LOCAL_NED,
            &velocity_setpoint(50.0, 0.0, 0.0),
        );
        r.companion(id::COMMAND_LONG, &command_long(183, [0.0; 7]));
        assert!(r.events(Kind::Allowed).is_empty());
        assert_eq!(r.events(Kind::Clamped).len(), 1);
        assert_eq!(r.events(Kind::Denied).len(), 1);
    }

    #[test]
    fn stats_record_is_emitted_periodically() {
        let mut cfg = guard_config();
        cfg.stats_interval_ms = 5000;
        let mut r = Rig::new(cfg);
        r.now = 4999;
        r.tick();
        assert!(r.events(Kind::System).iter().all(|e| e.reason != "stats"));
        r.now = 5000;
        r.tick();
        let stats: Vec<Event> = r
            .events(Kind::System)
            .into_iter()
            .filter(|e| e.reason == "stats")
            .collect();
        assert_eq!(stats.len(), 1);
        assert_eq!(stats[0].detail["denied"], 0);
    }

    // ---- regression: authority cannot be taken back ------------------------

    fn set_mode(mode: u32) -> [u8; CommandLong::LEN] {
        let mut p = [0f32; 7];
        p[0] = 1.0;
        p[1] = mode as f32;
        command_long(cmd::DO_SET_MODE, p)
    }

    /// The shipped configuration, driven against a model autopilot that obeys
    /// every mode command it receives, as ArduCopter does.
    ///
    /// The companion repeats DO_SET_MODE(GUIDED) and a velocity setpoint
    /// every 20 ms, the way an "ensure guided" loop in a planner does. Midway
    /// the vehicle leaves GUIDED without the companion asking: a pilot mode
    /// switch, or a failsafe that sets the mode once. Autopilot heartbeats
    /// arrive at 5 Hz, so the guard learns of the change up to 200 ms late.
    /// In that window nothing the companion sends may put the vehicle back.
    fn guided_spam_cannot_undo(mode_after: u32) {
        let mut r = Rig::shipped();
        let guided = r.guard.cfg.supervisor.guided_mode;
        r.fc(
            id::HOME_POSITION,
            &HomePosition {
                latitude: HOME_LAT,
                longitude: HOME_LON,
                altitude: 584_000,
            }
            .encode(),
        );
        r.refresh();
        r.fc(id::HEARTBEAT, &hb(guided, true).encode());
        assert_eq!(r.guard.state(), State::Active);

        const SWITCH_MS: u64 = 1020;
        const SEEN_MS: u64 = 1200;
        let mut vehicle_mode = guided;
        let mut companion_mode_frames = 0;
        let mut setpoints_before = 0;
        let mut setpoints_after = 0;
        for t in (20..=4000u64).step_by(20) {
            r.now = t;
            if t == SWITCH_MS {
                vehicle_mode = mode_after;
            }
            if t % 100 == 0 {
                r.refresh();
            }
            if t % 200 == 0 {
                r.fc(id::HEARTBEAT, &hb(vehicle_mode, true).encode());
            }
            let mut out = r.companion(id::COMMAND_LONG, &set_mode(guided));
            out.extend(r.companion(
                id::SET_POSITION_TARGET_LOCAL_NED,
                &velocity_setpoint(1.0, 0.0, 0.0),
            ));
            out.extend(r.tick());
            for f in to_fc(&out) {
                let from_companion = (f.sysid, f.compid) == r.comp;
                match f.msgid {
                    id::COMMAND_LONG => {
                        let c = CommandLong::decode(&f.payload_padded());
                        if c.command == cmd::DO_SET_MODE {
                            assert!(!from_companion, "t={t}: companion mode command forwarded");
                            companion_mode_frames += usize::from(from_companion);
                            // The model autopilot obeys.
                            vehicle_mode = c.params[1] as u32;
                        }
                    }
                    id::SET_POSITION_TARGET_LOCAL_NED if from_companion => {
                        if t < SEEN_MS {
                            setpoints_before += 1;
                        } else {
                            setpoints_after += 1;
                        }
                    }
                    _ => {}
                }
            }
            if t >= SWITCH_MS {
                assert_eq!(
                    vehicle_mode,
                    mode_after,
                    "t={t}: the vehicle was pulled out of {}",
                    copter_mode_name(mode_after)
                );
            }
        }

        assert_eq!(companion_mode_frames, 0);
        assert!(setpoints_before > 0, "the companion was flying before");
        assert_eq!(
            setpoints_after, 0,
            "no setpoint is forwarded once the heartbeat shows the new mode"
        );
        assert_eq!(r.guard.state(), State::YieldedToPilot);
        let overrides = r.events(Kind::PilotOverride);
        assert_eq!(overrides.len(), 1);
        assert_eq!(overrides[0].mono_ms, SEEN_MS);
        assert_eq!(overrides[0].detail["to_mode"], mode_after);
        assert_eq!(overrides[0].detail["cause"], "pilot_or_failsafe");
        // Every refused mode request is on record, folded into bursts.
        let refused: u32 = r
            .events(Kind::Denied)
            .iter()
            .filter(|e| e.command == Some(cmd::DO_SET_MODE))
            .map(|e| 1 + e.suppressed.unwrap_or(0))
            .sum();
        r.guard.flush_audit(r.now);
        let refused_total: u32 = r
            .events(Kind::Denied)
            .iter()
            .filter(|e| e.command == Some(cmd::DO_SET_MODE))
            .map(|e| 1 + e.suppressed.unwrap_or(0))
            .sum();
        assert!(refused > 0);
        assert_eq!(refused_total, 200, "one refusal per mode request sent");
    }

    #[test]
    fn guided_mode_spam_cannot_undo_a_pilot_mode_switch() {
        // LOITER, ALT_HOLD, STABILIZE, POSHOLD.
        for mode in [5, 2, 0, 16] {
            guided_spam_cannot_undo(mode);
        }
    }

    #[test]
    fn guided_mode_spam_cannot_undo_a_failsafe() {
        // RTL (radio, battery, fence), LAND (EKF, battery), SMART_RTL, BRAKE.
        for mode in [6, 9, 21, 17] {
            guided_spam_cannot_undo(mode);
        }
    }

    #[test]
    fn guided_mode_request_is_denied_in_every_state() {
        // Active.
        let mut r = Rig::flying();
        let out = r.companion(id::COMMAND_LONG, &set_mode(4));
        expect_denied_ack(&out, cmd::DO_SET_MODE);
        assert_eq!(r.last_event().reason, "mode_not_allowed");
        // Yielded.
        r.now = 200;
        r.fc(id::HEARTBEAT, &hb(5, true).encode());
        assert_eq!(r.guard.state(), State::YieldedToPilot);
        let out = r.companion(id::COMMAND_LONG, &set_mode(4));
        expect_denied_ack(&out, cmd::DO_SET_MODE);
        // Tripped.
        let mut r = Rig::flying();
        r.now = 501;
        r.tick();
        assert_eq!(r.guard.state(), State::WatchdogTripped);
        let out = r.companion(id::COMMAND_LONG, &set_mode(4));
        expect_denied_ack(&out, cmd::DO_SET_MODE);
        // COMMAND_INT is the same command on another message.
        let mut r = Rig::flying();
        let int = CommandInt {
            params: [1.0, 4.0, 0.0, 0.0],
            x: 0,
            y: 0,
            z: 0.0,
            command: cmd::DO_SET_MODE,
            target_system: 1,
            target_component: 1,
            frame: 0,
            current: 0,
            autocontinue: 0,
        };
        let out = r.companion(id::COMMAND_INT, &int.encode());
        expect_denied_ack(&out, cmd::DO_SET_MODE);
    }

    // ---- regression: telemetry streams cannot be muted ----------------------

    /// REQUEST_DATA_STREAM payload: rate, target system, target component,
    /// stream id, start/stop.
    fn request_data_stream(stream: u8, rate: u16, start: bool) -> [u8; 6] {
        let r = rate.to_le_bytes();
        [r[0], r[1], 1, 1, stream, u8::from(start)]
    }

    #[test]
    fn request_data_stream_is_denied_and_audited() {
        const REQUEST_DATA_STREAM: u32 = 66;
        // MAV_DATA_STREAM_ALL, _POSITION, _EXTRA1: stop, slow down, start.
        for (stream, rate, start) in [
            (0u8, 0u16, false),
            (6, 0, false),
            (6, 1, true),
            (10, 4, true),
        ] {
            let mut r = Rig::flying();
            let out = r.companion(
                REQUEST_DATA_STREAM,
                &request_data_stream(stream, rate, start),
            );
            assert!(out.is_empty(), "stream {stream}: nothing may be forwarded");
            let ev = r.last_event();
            assert_eq!(
                (ev.kind, ev.reason.as_str()),
                (Kind::Denied, "message_not_allowed")
            );
            assert_eq!(ev.msgid, Some(REQUEST_DATA_STREAM));
            assert_eq!(ev.msg, Some("REQUEST_DATA_STREAM"));
            assert_eq!((ev.src_sys, ev.src_comp), (Some(COMP.0), Some(COMP.1)));
            assert_eq!(r.guard.stats().denied, 1);
        }
        // It is refused with the shipped configuration too, and an operator
        // cannot put it back on the passthrough list.
        let shipped = crate::config::Config::from_toml(include_str!("../config/x500_v2.toml"))
            .unwrap()
            .guard;
        assert!(!shipped.policy.commands.passthrough_msg_ids.contains(&66));
        let mut r = Rig::shipped();
        r.fc(id::HEARTBEAT, &hb(4, true).encode());
        let out = r.companion(REQUEST_DATA_STREAM, &request_data_stream(6, 0, false));
        assert!(to_fc(&out).is_empty());
        assert_eq!(r.events(Kind::Denied).len(), 1);
    }

    #[test]
    fn stale_telemetry_triggers_an_immediate_stream_request() {
        let mut cfg = guard_config();
        cfg.request_streams = true;
        let mut r = Rig::new(cfg);
        let stream_requests = |out: &[Output]| -> Vec<f32> {
            to_fc(out)
                .iter()
                .map(|f| CommandLong::decode(&f.payload_padded()))
                .filter(|c| c.command == cmd::SET_MESSAGE_INTERVAL)
                .map(|c| c.params[0])
                .collect()
        };
        r.fc(id::GLOBAL_POSITION_INT, &gpi_at(0.0, 0.0, 10.0, 0).encode());
        r.fc(id::HEARTBEAT, &hb(4, false).encode());
        assert_eq!(stream_requests(&r.tick()).len(), 3, "initial request");
        // Position keeps arriving: nothing more is asked for 10 s.
        for t in (100..=2000u64).step_by(100) {
            r.now = t;
            r.fc(id::GLOBAL_POSITION_INT, &gpi_at(0.0, 0.0, 10.0, 0).encode());
            r.fc(id::HEARTBEAT, &hb(4, false).encode());
            assert!(stream_requests(&r.tick()).is_empty(), "t={t}");
        }
        // The position stream stops at t=2000. Heartbeats continue.
        for t in (2100..=3500u64).step_by(100) {
            r.now = t;
            r.fc(id::HEARTBEAT, &hb(4, false).encode());
            assert!(stream_requests(&r.tick()).is_empty(), "t={t}: still fresh");
        }
        // 1500 ms timeout: stale from t=3501. The next tick asks again,
        // 6.5 s before the periodic refresh would have.
        r.now = 3510;
        assert_eq!(stream_requests(&r.tick()), vec![33.0, 32.0, 0.0]);
        let ev = r.last_event();
        assert_eq!(
            (ev.kind, ev.reason.as_str()),
            (Kind::System, "telemetry_stale")
        );
        // Retried every second while it stays stale, not on every tick.
        r.now = 3520;
        assert!(stream_requests(&r.tick()).is_empty());
        r.now = 4510;
        r.fc(id::HEARTBEAT, &hb(4, false).encode());
        assert_eq!(stream_requests(&r.tick()).len(), 3);
        assert_eq!(
            r.events(Kind::System)
                .iter()
                .filter(|e| e.reason == "telemetry_stale")
                .count(),
            1,
            "one record per loss, not per retry"
        );
    }

    // ---- regression: envelope look-ahead covers the autopilot timeout -------

    #[test]
    fn shipped_horizon_stops_a_stale_setpoint_inside_the_fence() {
        // ArduCopter keeps flying the last velocity target for GUID_TIMEOUT
        // (3 s by default) after the companion stops sending setpoints.
        const GUID_TIMEOUT_S: f64 = 3.0;
        let cfg = crate::config::Config::from_toml(include_str!("../config/x500_v2.toml"))
            .unwrap()
            .guard;
        let lim = cfg.policy.limits.clone();
        assert!(lim.velocity_horizon_s >= GUID_TIMEOUT_S);

        let forwarded = |north_m: f64, alt_m: f64, v: (f32, f32, f32)| {
            let mut r = Rig::shipped();
            r.fc(
                id::HOME_POSITION,
                &HomePosition {
                    latitude: HOME_LAT,
                    longitude: HOME_LON,
                    altitude: 584_000,
                }
                .encode(),
            );
            r.fc(
                id::GLOBAL_POSITION_INT,
                &gpi_at(north_m, 0.0, alt_m, 0).encode(),
            );
            r.companion(id::HEARTBEAT, &hb(0, false).encode());
            r.fc(id::HEARTBEAT, &hb(4, true).encode());
            let out = r.companion(
                id::SET_POSITION_TARGET_LOCAL_NED,
                &velocity_setpoint(v.0, v.1, v.2),
            );
            let fwd = to_fc(&out);
            assert_eq!(fwd.len(), 1);
            SetPositionTargetLocalNed::decode(&fwd[0].payload_padded())
        };

        // 5 m/s outward from 94.9 m, then silence: with a 1 s look-ahead the
        // frame passed unchanged and the vehicle ended about 10 m outside.
        let sp = forwarded(lim.max_radius_m - 5.1, 10.0, (5.0, 0.0, 0.0));
        let end = lim.max_radius_m - 5.1 + sp.vx as f64 * GUID_TIMEOUT_S;
        assert!(sp.vx > 0.0 && sp.vx < 5.0, "vx {}", sp.vx);
        assert!(end <= lim.max_radius_m + 0.05, "ends at {end} m");

        // Climbing 2 m/s from 4 m under the ceiling.
        let sp = forwarded(0.0, lim.max_alt_m - 4.0, (0.0, 0.0, -2.0));
        let end = lim.max_alt_m - 4.0 - sp.vz as f64 * GUID_TIMEOUT_S;
        assert!(end <= lim.max_alt_m + 0.01, "ends at {end} m");

        // Descending 1.5 m/s from 3 m above the floor.
        let sp = forwarded(0.0, lim.min_alt_m + 3.0, (0.0, 0.0, 1.5));
        let end = lim.min_alt_m + 3.0 - sp.vz as f64 * GUID_TIMEOUT_S;
        assert!(end >= lim.min_alt_m - 0.01, "ends at {end} m");

        // Well inside the envelope nothing is touched.
        let sp = forwarded(0.0, 10.0, (5.0, 0.0, -1.0));
        assert_eq!((sp.vx, sp.vz), (5.0, -1.0));
    }

    // ---- regression: the guard's own actions take the urgent lane -----------

    #[test]
    fn watchdog_actions_use_the_urgent_lane_and_forwarded_traffic_does_not() {
        let mut r = Rig::flying();
        // Forwarded companion traffic and the guard's housekeeping are
        // ordinary frames.
        let mut out = r.companion(
            id::SET_POSITION_TARGET_LOCAL_NED,
            &velocity_setpoint(1.0, 0.0, 0.0),
        );
        out.extend(r.companion_from((42, 190), id::HEARTBEAT, &hb(0, false).encode()));
        out.extend(r.companion(21, &[1, 1]));
        out.extend(r.companion(id::COMMAND_LONG, &command_long(21, [0.0; 7])));
        assert_eq!(to_fc(&out).len(), 4);
        assert!(urgent(&out).is_empty());

        // The trip, and every retry, goes out on the urgent lane only. The
        // autopilot keeps reporting GUIDED, so retries go out (they need a
        // fresh heartbeat) and the third one escalates to LAND.
        for (now, attempt, mode) in [(600u64, 1u64, 5.0), (1600, 2, 5.0), (2600, 3, 9.0)] {
            r.now = now - 100;
            assert!(urgent(&r.fc(id::HEARTBEAT, &hb(4, true).encode())).is_empty());
            r.now = now;
            let out = r.tick();
            let u = urgent(&out);
            assert_eq!(u.len(), 2, "attempt {attempt}");
            assert_eq!(
                to_fc(&out).len(),
                2,
                "nothing else is sent to the autopilot"
            );
            assert_eq!(u[0].msgid, id::SET_POSITION_TARGET_LOCAL_NED);
            let c = CommandLong::decode(&u[1].payload_padded());
            assert_eq!((c.command, c.params[1]), (cmd::DO_SET_MODE, mode));
            assert!(u.iter().all(|f| (f.sysid, f.compid) == (1, 194)));
            assert_eq!(
                r.events(Kind::WatchdogTrip).last().unwrap().detail["attempt"],
                attempt
            );
        }
    }

    // ---- regression: denial storms cannot flood the audit ring --------------

    #[test]
    fn denied_command_storm_is_coalesced_but_every_command_is_answered() {
        let mut cfg = guard_config();
        cfg.coalesce_window_ms = 1000;
        let mut r = Rig::new(cfg);
        r.fc(id::GLOBAL_POSITION_INT, &gpi_at(0.0, 0.0, 10.0, 0).encode());
        r.companion(id::HEARTBEAT, &hb(0, false).encode());
        r.fc(id::HEARTBEAT, &hb(4, true).encode());
        let before = r.sink.events().len();

        // 3000 blocked commands in 1.5 s: PREFLIGHT_REBOOT_SHUTDOWN and
        // DO_SET_SERVO alternating, plus a sweep over ids nobody knows.
        let mut acks = 0;
        for i in 0..3000u64 {
            r.now = i / 2;
            let command = match i % 3 {
                0 => 246,
                1 => 183,
                _ => 50_000 + i as u16,
            };
            let out = r.companion(id::COMMAND_LONG, &command_long(command, [1.0; 7]));
            assert!(to_fc(&out).is_empty());
            let replies = to_companion(&out);
            assert_eq!(replies.len(), 1);
            let ack = CommandAck::decode(&replies[0].1.payload_padded());
            assert_eq!((ack.command, ack.result), (command, mav_result::DENIED));
            acks += 1;
        }
        assert_eq!(acks, 3000);
        assert_eq!(r.guard.stats().denied, 3000);
        let denied = r.events(Kind::Denied);
        assert!(
            denied.len() <= 6,
            "3 keys over 2 windows, got {} records",
            denied.len()
        );

        // A watchdog trip in the middle of the storm is still recorded at
        // once, and the storm's tail is accounted for afterwards.
        r.now = 2100;
        r.tick();
        assert_eq!(r.events(Kind::WatchdogTrip).len(), 1);
        r.now = 4000;
        r.tick();
        r.guard.flush_audit(r.now);
        let denied = r.events(Kind::Denied);
        let accounted: u32 = denied.iter().map(|e| 1 + e.suppressed.unwrap_or(0)).sum();
        assert_eq!(accounted, 3000, "every denial is counted in some record");
        assert!(denied.len() <= 9, "got {} records", denied.len());
        assert!(r.sink.events().len() - before < 20);
        // Named commands keep their own records.
        for command in [246u16, 183] {
            let n: u32 = denied
                .iter()
                .filter(|e| e.command == Some(command))
                .map(|e| 1 + e.suppressed.unwrap_or(0))
                .sum();
            assert_eq!(n, 1000, "command {command}");
        }
    }

    /// The bound may not depend on the folding of decisions being on.
    #[test]
    fn companion_connection_churn_is_bounded_without_a_coalescing_window() {
        let mut r = Rig::flying();
        assert_eq!(r.guard.cfg.coalesce_window_ms, 0);
        let before = r.sink.events().len();
        for i in 0..5_000u64 {
            r.guard
                .companion_link_event(1_000 + i, "companion_connected", json!({"peer": i}));
        }
        r.guard.flush_audit(6_000);
        let events = r.sink.events().split_off(before);
        assert!(
            events.len() <= 6 * (LINK_EVENTS_PER_WINDOW + 1),
            "{}",
            events.len()
        );
        let total: u32 = events.iter().map(|e| 1 + e.suppressed.unwrap_or(0)).sum();
        assert_eq!(total, 5_000, "every event is accounted for");
    }

    /// A client that reconnects in a loop used to add two records per
    /// connection, each with its own storage sync.
    #[test]
    fn companion_connection_churn_is_coalesced() {
        let mut r = Rig::shipped();
        let before = r.sink.events().len();
        for i in 0..10_000u64 {
            let now = i / 10;
            for reason in ["companion_connected", "companion_disconnected"] {
                r.guard
                    .companion_link_event(now, reason, json!({"peer": i}));
            }
        }
        r.guard.flush_audit(1_000);
        let events = r.sink.events().split_off(before);
        assert!(
            events.len() <= LINK_EVENTS_PER_WINDOW + 4,
            "{}",
            events.len()
        );
        let total: u32 = events.iter().map(|e| 1 + e.suppressed.unwrap_or(0)).sum();
        assert_eq!(total, 20_000, "every event is accounted for");
        // Normal connects keep their details.
        assert_eq!(events[0].reason, "companion_connected");
        assert_eq!(events[0].detail["peer"], 0);
    }

    #[test]
    fn denied_param_set_storm_is_coalesced() {
        let mut cfg = guard_config();
        cfg.coalesce_window_ms = 1000;
        let mut r = Rig::new(cfg);
        // Different parameters refused back to back are each reported: a
        // client must learn about every write that did not happen.
        for (name, reported) in [
            ("FS_THR_ENABLE", true),
            ("FENCE_ENABLE", true),
            ("FS_THR_ENABLE", false),
        ] {
            let out = r.companion(id::PARAM_SET, &param_set(name, 0.0));
            assert!(to_fc(&out).is_empty());
            let texts: Vec<String> = to_companion(&out)
                .iter()
                .map(|(_, f)| StatusText::decode(&f.payload_padded()).text)
                .collect();
            if reported {
                assert_eq!(texts, vec![format!("mavguard: PARAM_SET {name} denied")]);
            } else {
                assert!(texts.is_empty(), "the repeat is folded into a count");
            }
        }
        assert_eq!(r.events(Kind::Denied).len(), 2);

        // A sweep: 1000 writes over 50 names inside one window.
        let mut r = Rig::new({
            let mut cfg = guard_config();
            cfg.coalesce_window_ms = 1000;
            cfg
        });
        let mut texts = 0;
        for i in 0..1000u64 {
            r.now = i;
            let name = format!("FENCE_P{}", i % 50);
            let out = r.companion(id::PARAM_SET, &param_set(&name, 0.0));
            assert!(to_fc(&out).is_empty());
            texts += to_companion(&out).len();
        }
        let denied = r.events(Kind::Denied);
        assert_eq!(
            denied.len(),
            PARAM_KEYS_PER_WINDOW + 1,
            "one record per name up to the budget, one for all the rest"
        );
        assert_eq!(denied[0].detail["param"], "FENCE_P0");
        assert_eq!(texts, denied.len(), "one STATUSTEXT per recorded denial");
        assert_eq!(r.guard.stats().denied, 1000);
        r.guard.flush_audit(r.now);
        let denied = r.events(Kind::Denied);
        let accounted: u32 = denied.iter().map(|e| 1 + e.suppressed.unwrap_or(0)).sum();
        assert_eq!(accounted, 1000);
        // With coalescing off every denial is recorded and answered.
        let mut r = Rig::new(guard_config());
        for _ in 0..5 {
            let out = r.companion(id::PARAM_SET, &param_set("FENCE_ENABLE", 0.0));
            assert_eq!(to_companion(&out).len(), 1);
        }
        assert_eq!(r.events(Kind::Denied).len(), 5);
    }

    #[test]
    fn mode_names_cover_pilot_modes() {
        assert_eq!(copter_mode_name(4), "GUIDED");
        assert_eq!(copter_mode_name(5), "LOITER");
        assert_eq!(copter_mode_name(2), "ALT_HOLD");
        assert_eq!(copter_mode_name(17), "BRAKE");
        assert_eq!(copter_mode_name(99), "UNKNOWN");
    }

    // ---- MG-2: target system and component -----------------------------------

    fn local_setpoint_to(target: (u8, u8)) -> [u8; SetPositionTargetLocalNed::LEN] {
        let mut sp = SetPositionTargetLocalNed::decode(&{
            let mut b = [0u8; 255];
            b[..SetPositionTargetLocalNed::LEN].copy_from_slice(&velocity_setpoint(1.0, 0.0, 0.0));
            b
        });
        sp.target_system = target.0;
        sp.target_component = target.1;
        sp.encode()
    }

    #[test]
    fn mg2_setpoints_for_another_system_or_component_are_dropped() {
        let mut r = Rig::flying();
        for target in [(9, 1), (1, 154), (0, 0), (1, 0), (0, 1)] {
            let out = r.companion(
                id::SET_POSITION_TARGET_LOCAL_NED,
                &local_setpoint_to(target),
            );
            assert!(to_fc(&out).is_empty(), "{target:?} forwarded");
            assert_eq!(r.last_event().reason, "wrong_target", "{target:?}");
        }
        let g = SetPositionTargetGlobalInt {
            time_boot_ms: 0,
            lat_int: HOME_LAT,
            lon_int: HOME_LON,
            alt: 10.0,
            vx: 0.0,
            vy: 0.0,
            vz: 0.0,
            afx: 0.0,
            afy: 0.0,
            afz: 0.0,
            yaw: 0.0,
            yaw_rate: 0.0,
            type_mask: 0x0DF8,
            target_system: 9,
            target_component: 1,
            coordinate_frame: crate::messages::frame::GLOBAL_RELATIVE_ALT_INT,
        };
        let out = r.companion(id::SET_POSITION_TARGET_GLOBAL_INT, &g.encode());
        assert!(to_fc(&out).is_empty());
        assert_eq!(r.last_event().reason, "wrong_target");
        // Addressed to the vehicle: forwarded as before.
        let out = r.companion(
            id::SET_POSITION_TARGET_LOCAL_NED,
            &local_setpoint_to((1, 1)),
        );
        assert_eq!(to_fc(&out).len(), 1);
    }

    /// A COMMAND_ACK(DENIED) for `command` went back to the companion. The
    /// acknowledgement speaks for whichever component the command addressed.
    fn expect_denied(out: &[Output], command: u16) {
        let acks: Vec<CommandAck> = to_companion(out)
            .into_iter()
            .filter(|(_, f)| f.msgid == id::COMMAND_ACK)
            .map(|(_, f)| CommandAck::decode(&f.payload_padded()))
            .collect();
        assert_eq!(acks.len(), 1, "{acks:?}");
        assert_eq!(
            (acks[0].command, acks[0].result),
            (command, mav_result::DENIED)
        );
    }

    #[test]
    fn mg2_commands_for_another_system_are_denied_with_ack() {
        let mut r = Rig::flying();
        for target in [(7, 1), (0, 0), (1, 0), (1, 154)] {
            let c = CommandLong {
                params: [0.0; 7],
                command: cmd::NAV_LAND,
                target_system: target.0,
                target_component: target.1,
                confirmation: 0,
            };
            let out = r.companion(id::COMMAND_LONG, &c.encode());
            assert!(to_fc(&out).is_empty(), "{target:?} forwarded");
            expect_denied(&out, cmd::NAV_LAND);
            assert_eq!(r.last_event().reason, "wrong_target", "{target:?}");
        }
        let c = CommandInt {
            params: [0.0; 4],
            x: 0,
            y: 0,
            z: 10.0,
            command: cmd::NAV_TAKEOFF,
            target_system: 7,
            target_component: 1,
            frame: crate::messages::frame::GLOBAL_RELATIVE_ALT_INT,
            current: 0,
            autocontinue: 0,
        };
        let out = r.companion(id::COMMAND_INT, &c.encode());
        assert!(to_fc(&out).is_empty());
        expect_denied(&out, cmd::NAV_TAKEOFF);
        // A blocked command keeps its more specific reason.
        let c = CommandLong {
            params: [0.0; 7],
            command: cmd::DO_SET_SERVO,
            target_system: 7,
            target_component: 1,
            confirmation: 0,
        };
        r.companion(id::COMMAND_LONG, &c.encode());
        assert_eq!(r.last_event().reason, "dangerous_command_blocked");
    }

    #[test]
    fn mg2_component_broadcast_only_when_configured() {
        let mut cfg = guard_config();
        cfg.allow_broadcast_component = true;
        let mut r = Rig::new(cfg);
        r.fc(id::GLOBAL_POSITION_INT, &gpi_at(0.0, 0.0, 10.0, 0).encode());
        r.companion(id::HEARTBEAT, &hb(0, false).encode());
        r.fc(id::HEARTBEAT, &hb(4, true).encode());
        let out = r.companion(
            id::SET_POSITION_TARGET_LOCAL_NED,
            &local_setpoint_to((1, 0)),
        );
        assert_eq!(to_fc(&out).len(), 1);
        // System-wide broadcast stays refused.
        let out = r.companion(
            id::SET_POSITION_TARGET_LOCAL_NED,
            &local_setpoint_to((0, 0)),
        );
        assert!(to_fc(&out).is_empty());
        assert_eq!(r.last_event().reason, "wrong_target");
    }

    #[test]
    fn mg2_param_set_for_another_component_is_denied() {
        let mut cfg = guard_config();
        cfg.policy.commands.allow_param_set = true;
        let mut r = Rig::new(cfg);
        r.fc(id::GLOBAL_POSITION_INT, &gpi_at(0.0, 0.0, 10.0, 0).encode());
        r.companion(id::HEARTBEAT, &hb(0, false).encode());
        r.fc(id::HEARTBEAT, &hb(4, true).encode());
        let mut p = ParamSet::decode(&{
            let mut b = [0u8; 255];
            b[..ParamSet::LEN].copy_from_slice(&param_set("WPNAV_SPEED", 300.0));
            b
        });
        p.target_component = 154;
        let out = r.companion(id::PARAM_SET, &p.encode());
        assert!(to_fc(&out).is_empty());
        assert_eq!(r.last_event().reason, "wrong_target");
        let out = r.companion(id::PARAM_SET, &param_set("WPNAV_SPEED", 300.0));
        assert_eq!(to_fc(&out).len(), 1);
    }

    // ---- MG-4: companion heartbeat identity ------------------------------------

    fn heartbeat_of(mav_type: u8) -> [u8; Heartbeat::LEN] {
        Heartbeat {
            custom_mode: 0,
            mav_type,
            autopilot: MAV_AUTOPILOT_INVALID,
            base_mode: 0,
            system_status: MAV_STATE_ACTIVE,
            mavlink_version: 3,
        }
        .encode()
    }

    #[test]
    fn mg4_gcs_identity_heartbeats_are_withheld_but_keep_the_watchdog_fed() {
        let mut r = Rig::flying();
        // System id 255 is the ground station's (SYSID_MYGCS): withheld, so
        // the companion cannot hold off the autopilot's GCS failsafe.
        let out = r.companion_from(
            (255, 190),
            id::HEARTBEAT,
            &heartbeat_of(MAV_TYPE_ONBOARD_CONTROLLER),
        );
        assert!(to_fc(&out).is_empty());
        // MAV_TYPE_GCS from any system id: withheld.
        let out = r.companion_from((42, 190), id::HEARTBEAT, &heartbeat_of(MAV_TYPE_GCS));
        assert!(to_fc(&out).is_empty());
        // An onboard controller with its own identity: forwarded unchanged.
        let ok = heartbeat_of(MAV_TYPE_ONBOARD_CONTROLLER);
        let out = r.companion_from((42, 191), id::HEARTBEAT, &ok);
        let fwd = to_fc(&out);
        assert_eq!(fwd.len(), 1);
        assert_eq!((fwd[0].sysid, fwd[0].compid), (42, 191));
        // One audit record per withheld identity, not one per heartbeat.
        for _ in 0..5 {
            r.companion_from((255, 190), id::HEARTBEAT, &heartbeat_of(MAV_TYPE_GCS));
        }
        let withheld: Vec<Event> = r
            .events(Kind::System)
            .into_iter()
            .filter(|e| e.reason == "companion_heartbeat_withheld")
            .collect();
        assert_eq!(withheld.len(), 2, "{withheld:?}");
        assert_eq!(withheld[0].detail["cause"], "gcs_system_id");
        assert_eq!(withheld[1].detail["cause"], "gcs_mav_type");
        // Withheld heartbeats still prove the companion is alive.
        for t in (100..=2000).step_by(100) {
            r.now = t;
            r.fc(id::HEARTBEAT, &hb(4, true).encode());
            r.fc(id::GLOBAL_POSITION_INT, &gpi_at(0.0, 0.0, 10.0, 0).encode());
            r.companion_from((255, 190), id::HEARTBEAT, &heartbeat_of(MAV_TYPE_GCS));
            r.tick();
        }
        assert_eq!(r.guard.state(), State::Active);
        assert!(r.events(Kind::WatchdogTrip).is_empty());
    }

    #[test]
    fn mg4_configured_companion_identity_is_the_only_one_forwarded() {
        let mut cfg = guard_config();
        cfg.supervisor.companion_sysid = Some(42);
        cfg.supervisor.companion_compid = Some(191);
        let mut r = Rig::new(cfg);
        let ok = heartbeat_of(MAV_TYPE_ONBOARD_CONTROLLER);
        assert!(to_fc(&r.companion_from((42, 190), id::HEARTBEAT, &ok)).is_empty());
        assert!(to_fc(&r.companion_from((43, 191), id::HEARTBEAT, &ok)).is_empty());
        assert_eq!(
            to_fc(&r.companion_from((42, 191), id::HEARTBEAT, &ok)).len(),
            1
        );
        let causes: Vec<String> = r
            .events(Kind::System)
            .into_iter()
            .filter(|e| e.reason == "companion_heartbeat_withheld")
            .map(|e| e.detail["cause"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            causes,
            ["companion_identity_mismatch", "companion_identity_mismatch"]
        );
    }

    /// M2: with the shipped configuration only the pinned companion identity
    /// feeds the watchdog. A second loopback client heartbeating as any other
    /// identity, at any rate, cannot keep it quiet once the real companion
    /// stops.
    #[test]
    fn m2_stranger_heartbeats_do_not_feed_the_shipped_watchdog() {
        let mut r = Rig::shipped();
        assert_eq!(r.comp, (1, 191));
        r.refresh();
        r.fc(id::HEARTBEAT, &hb(4, true).encode());
        assert_eq!(r.guard.state(), State::Active);
        let strangers = [(255, 190), (1, 190), (245, 191), (2, 191), (1, 0)];
        let mut tripped_at = None;
        for t in (20..=1000u64).step_by(20) {
            r.now = t;
            // Autopilot and position stay fresh, the real companion is silent.
            r.fc(id::GLOBAL_POSITION_INT, &gpi_at(0.0, 0.0, 10.0, 0).encode());
            r.fc(id::HEARTBEAT, &hb(4, true).encode());
            for who in strangers {
                let out = r.companion_from(
                    who,
                    id::HEARTBEAT,
                    &heartbeat_of(MAV_TYPE_ONBOARD_CONTROLLER),
                );
                assert!(to_fc(&out).is_empty(), "{who:?} forwarded");
            }
            r.tick();
            if tripped_at.is_none() && r.guard.state() == State::WatchdogTripped {
                tripped_at = Some(t);
            }
        }
        // Silent since t=0 with a 500 ms timeout: the first tick past it.
        assert_eq!(tripped_at, Some(520));
        assert_eq!(r.events(Kind::WatchdogTrip).len(), 1);
    }

    /// L1: with the shipped configuration a companion arm request is refused
    /// with a COMMAND_ACK, while a normal disarm is forwarded unchanged.
    #[test]
    fn l1_shipped_config_refuses_companion_arm_but_forwards_disarm() {
        let mut r = Rig::shipped();
        r.refresh();
        r.fc(id::HEARTBEAT, &hb(4, false).encode());
        assert_eq!(r.guard.state(), State::Active);
        let out = r.companion(
            id::COMMAND_LONG,
            &command_long(
                cmd::COMPONENT_ARM_DISARM,
                [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
            ),
        );
        expect_denied_ack_to(&out, cmd::COMPONENT_ARM_DISARM, r.comp);
        assert_eq!(r.last_event().reason, "arm_not_allowed");
        let out = r.companion(
            id::COMMAND_LONG,
            &command_long(
                cmd::COMPONENT_ARM_DISARM,
                [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
            ),
        );
        let fwd = to_fc(&out);
        assert_eq!(fwd.len(), 1);
        let c = CommandLong::decode(&fwd[0].payload_padded());
        assert_eq!((c.command, c.params[0]), (cmd::COMPONENT_ARM_DISARM, 0.0));
    }

    // ---- MG-9: fallback home after a heartbeat gap -----------------------------

    #[test]
    fn mg9_fallback_home_is_not_relatched_after_a_heartbeat_gap() {
        let mut r = Rig::new(guard_config());
        // No HOME_POSITION from this autopilot: the fallback is all there is.
        r.fc(id::GLOBAL_POSITION_INT, &gpi_at(0.0, 0.0, 0.0, 0).encode());
        r.companion(id::HEARTBEAT, &hb(0, false).encode());
        r.fc(id::HEARTBEAT, &hb(4, false).encode());
        r.now = 100;
        r.fc(id::HEARTBEAT, &hb(4, true).encode());
        // Fly 40 m out.
        r.now = 1000;
        r.fc(
            id::GLOBAL_POSITION_INT,
            &gpi_at(40.0, 0.0, 10.0, 0).encode(),
        );
        r.companion(id::HEARTBEAT, &hb(0, false).encode());
        assert!((r.guard.policy().distance_from_home_m(1000).unwrap() - 40.0).abs() < 0.1);
        // The autopilot heartbeat goes silent past the 3 s timeout.
        r.now = 4200;
        r.tick();
        assert_eq!(r.guard.state(), State::AwaitingVehicle);
        // The link recovers with the vehicle still armed and 40 m out.
        r.now = 4300;
        r.fc(
            id::GLOBAL_POSITION_INT,
            &gpi_at(40.0, 0.0, 10.0, 0).encode(),
        );
        r.companion(id::HEARTBEAT, &hb(0, false).encode());
        r.fc(id::HEARTBEAT, &hb(4, true).encode());
        let d = r.guard.policy().distance_from_home_m(4300).unwrap();
        assert!((d - 40.0).abs() < 0.1, "home moved: {d} m from home");
        let reasons: Vec<String> = r
            .events(Kind::System)
            .into_iter()
            .map(|e| e.reason)
            .collect();
        assert_eq!(
            reasons
                .iter()
                .filter(|x| *x == "home_fallback_latched")
                .count(),
            2,
            "startup fix and the observed arming only: {reasons:?}"
        );
        // Armed before the gap and after it: no new arming is reported.
        let armed: Vec<Event> = r
            .events(Kind::System)
            .into_iter()
            .filter(|e| e.reason == "vehicle_armed")
            .collect();
        assert_eq!(armed.len(), 1);
        assert_eq!(armed[0].detail["transition_observed"], true);
    }

    #[test]
    fn mg9_arming_during_a_gap_keeps_the_pre_gap_home_and_asks_for_home() {
        let mut cfg = guard_config();
        cfg.request_streams = true;
        let mut r = Rig::new(cfg);
        r.fc(id::GLOBAL_POSITION_INT, &gpi_at(0.0, 0.0, 0.0, 0).encode());
        r.companion(id::HEARTBEAT, &hb(0, false).encode());
        r.fc(id::HEARTBEAT, &hb(4, false).encode());
        r.tick();
        r.now = 3200;
        r.tick();
        assert_eq!(r.guard.state(), State::AwaitingVehicle);
        // Armed and airborne by the time the link is back.
        r.now = 3300;
        r.fc(id::GLOBAL_POSITION_INT, &gpi_at(25.0, 0.0, 8.0, 0).encode());
        r.companion(id::HEARTBEAT, &hb(0, false).encode());
        r.fc(id::HEARTBEAT, &hb(4, true).encode());
        assert_eq!(r.guard.state(), State::Active);
        let d = r.guard.policy().distance_from_home_m(3300).unwrap();
        assert!((d - 25.0).abs() < 0.1, "home moved: {d} m from home");
        let armed: Vec<Event> = r
            .events(Kind::System)
            .into_iter()
            .filter(|e| e.reason == "vehicle_armed")
            .collect();
        assert_eq!(armed.len(), 1);
        assert_eq!(armed[0].detail["transition_observed"], false);
        let home_requests = to_fc(&r.tick())
            .into_iter()
            .filter(|f| f.msgid == id::COMMAND_LONG)
            .map(|f| CommandLong::decode(&f.payload_padded()))
            .filter(|c| {
                c.command == cmd::REQUEST_MESSAGE && c.params[0] == id::HOME_POSITION as f32
            })
            .count();
        assert_eq!(home_requests, 1, "HOME_POSITION is requested on recovery");
    }
}
