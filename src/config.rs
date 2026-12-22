//! TOML configuration loading and validation.
//!
//! The motion envelope has no defaults: every limit in `[limits]` must be
//! written down by the operator. Unknown keys are rejected so that a typo in
//! a safety setting is a startup error instead of a silently ignored line.

use crate::audit::{RingConfig, MIN_FILE_BYTES};
use crate::guard::GuardConfig;
use crate::log::{parse_level, Level};
use crate::mavlink_v2::msg_info;
use crate::policy::{
    cmd, is_blocked_command, parse_command, supported_command, CommandRules, Limits, PolicyConfig,
    DEFAULT_PASSTHROUGH, MIN_YAW_RATE_DEG_S, NEVER_PASSTHROUGH,
};
use crate::supervisor::SupervisorConfig;
use crate::transport::Endpoint;
use serde::Deserialize;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

/// Commands allowed when `[commands] allow` is not given.
pub const DEFAULT_ALLOW: &[u16] = &[
    cmd::NAV_TAKEOFF,
    cmd::NAV_LAND,
    cmd::NAV_RETURN_TO_LAUNCH,
    cmd::DO_SET_MODE,
    cmd::CONDITION_YAW,
    cmd::REQUEST_MESSAGE,
    cmd::SET_MESSAGE_INTERVAL,
];

/// ArduCopter modes a companion may request by default: LOITER, RTL, LAND,
/// BRAKE.
///
/// The guided mode is deliberately absent and is rejected if configured. A
/// companion that could request it would be able to pull the vehicle back out
/// of a pilot mode switch or a failsafe mode change between two autopilot
/// heartbeats, before the supervisor has seen the change and yielded.
pub const DEFAULT_ALLOWED_MODES: &[u32] = &[5, 6, 9, 17];

/// The only ArduCopter modes `allowed_modes` and `watchdog_fallback_mode` may
/// name: LOITER, RTL, LAND, BRAKE and SMART_RTL. Each one holds, stops or
/// brings the vehicle home or down under autopilot control. Anything else
/// (STABILIZE, ACRO, ALT_HOLD, AUTO, FLIP, THROW, GUIDED_NOGPS and the rest)
/// either hands the vehicle to the sticks without a pilot asking for it, or
/// gives a companion a second way to fly it.
pub const COPTER_SAFE_MODES: &[(u32, &str)] = &[
    (5, "LOITER"),
    (6, "RTL"),
    (9, "LAND"),
    (17, "BRAKE"),
    (21, "SMART_RTL"),
];

fn is_safe_mode(mode: u32) -> bool {
    COPTER_SAFE_MODES.iter().any(|(m, _)| *m == mode)
}

fn safe_mode_list() -> String {
    COPTER_SAFE_MODES
        .iter()
        .map(|(m, n)| format!("{m} {n}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Smallest `vehicle_state_timeout_ms` accepted when the guard does not set
/// the autopilot's heartbeat rate itself: two intervals of ArduPilot's fixed
/// 1 Hz HEARTBEAT.
pub const ARDUPILOT_HEARTBEAT_FLOOR_MS: u64 = 2000;

/// Longest timeout or retry interval accepted anywhere in the file. Every
/// one of them bounds how long something may go wrong unnoticed, so an extra
/// digit would switch the check off without a word.
pub const MAX_TIMEOUT_MS: u64 = 10_000;

/// Most files the audit ring may keep. A rotation touches each one.
pub const MAX_AUDIT_FILES: u32 = 1000;

/// Configuration error with a message suitable for the operator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for ConfigError {}

fn err<T>(msg: impl Into<String>) -> Result<T, ConfigError> {
    Err(ConfigError(msg.into()))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    link: RawLink,
    #[serde(default)]
    identity: RawIdentity,
    limits: RawLimits,
    #[serde(default)]
    commands: RawCommands,
    #[serde(default)]
    watchdog: RawWatchdog,
    #[serde(default)]
    telemetry: RawTelemetry,
    audit: RawAudit,
    #[serde(default)]
    log: RawLog,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLink {
    fc: String,
    #[serde(default)]
    fc_peer: Option<String>,
    companion: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct RawIdentity {
    vehicle_sysid: u8,
    vehicle_compid: u8,
    guard_sysid: u8,
    guard_compid: u8,
    emit_heartbeat: bool,
    gcs_sysid: u8,
    allow_broadcast_component: bool,
}

impl Default for RawIdentity {
    fn default() -> Self {
        RawIdentity {
            vehicle_sysid: 1,
            vehicle_compid: 1,
            guard_sysid: 1,
            guard_compid: 194,
            emit_heartbeat: true,
            gcs_sysid: 255,
            allow_broadcast_component: false,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLimits {
    min_alt_m: f64,
    max_alt_m: f64,
    max_radius_m: f64,
    max_horiz_speed_mps: f64,
    max_climb_rate_mps: f64,
    max_descent_rate_mps: f64,
    max_yaw_rate_rad_s: f64,
    #[serde(default = "yes")]
    require_valid_telemetry: bool,
    #[serde(default = "default_telemetry_timeout")]
    telemetry_timeout_ms: u64,
    #[serde(default)]
    allow_absolute_alt_frames: bool,
    #[serde(default = "yes")]
    allow_position_targets: bool,
    #[serde(default = "default_horizon")]
    velocity_horizon_s: f64,
}

fn yes() -> bool {
    true
}
fn default_telemetry_timeout() -> u64 {
    1500
}
fn default_horizon() -> f64 {
    // ArduCopter keeps flying the last velocity target for GUID_TIMEOUT
    // (3 s by default) after the companion stops sending setpoints.
    3.0
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum CommandRef {
    Id(u16),
    Name(String),
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct RawCommands {
    allow: Option<Vec<CommandRef>>,
    allowed_modes: Option<Vec<u32>>,
    allow_arm: bool,
    allow_param_set: bool,
    param_allowlist: Vec<String>,
    passthrough_msg_ids: Option<Vec<u32>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct RawWatchdog {
    companion_heartbeat_timeout_ms: u64,
    watchdog_fallback_mode: u32,
    retry_interval_ms: u64,
    escalation_mode: u32,
    escalate_after_refusals: u32,
    vehicle_heartbeat_timeout_ms: u64,
    vehicle_state_timeout_ms: u64,
    guided_mode: u32,
    companion_sysid: Option<u8>,
    companion_compid: Option<u8>,
}

impl Default for RawWatchdog {
    fn default() -> Self {
        RawWatchdog {
            companion_heartbeat_timeout_ms: 500,
            watchdog_fallback_mode: 5,
            retry_interval_ms: 1000,
            escalation_mode: 9,
            escalate_after_refusals: 2,
            vehicle_heartbeat_timeout_ms: 3000,
            vehicle_state_timeout_ms: 500,
            guided_mode: 4,
            companion_sysid: None,
            companion_compid: None,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct RawTelemetry {
    request_streams: bool,
    position_rate_hz: f32,
    heartbeat_rate_hz: f32,
}

impl Default for RawTelemetry {
    fn default() -> Self {
        RawTelemetry {
            request_streams: true,
            position_rate_hz: 10.0,
            heartbeat_rate_hz: 5.0,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAudit {
    dir: PathBuf,
    #[serde(default = "default_file_bytes")]
    max_file_bytes: u64,
    #[serde(default = "default_files")]
    max_files: u32,
    #[serde(default = "default_sync")]
    sync_interval_ms: u64,
    #[serde(default = "default_coalesce")]
    coalesce_window_ms: u64,
    #[serde(default = "yes")]
    log_allowed: bool,
    #[serde(default = "default_stats")]
    stats_interval_s: u64,
}

fn default_file_bytes() -> u64 {
    8 * 1024 * 1024
}
fn default_files() -> u32 {
    4
}
fn default_sync() -> u64 {
    1000
}
fn default_coalesce() -> u64 {
    1000
}
fn default_stats() -> u64 {
    60
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct RawLog {
    level: Option<String>,
}

/// Validated daemon configuration.
#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    /// Flight controller endpoint.
    pub fc: Endpoint,
    /// The only source a `udp://` flight controller endpoint accepts
    /// datagrams from. Port 0 accepts any source port on that address and
    /// pins the first sender. Always set for `udp://`, never for other kinds.
    pub fc_peer: Option<SocketAddr>,
    /// Companion endpoints.
    pub companions: Vec<Endpoint>,
    /// Routing core settings.
    pub guard: GuardConfig,
    /// Audit ring settings.
    pub audit: RingConfig,
    /// Log verbosity.
    pub log_level: Level,
}

/// Check a limit that must be positive. Clamped values are sent as 32-bit
/// floats, so the limit must also survive the conversion: a tiny one would
/// become 0, which some commands read as "use the default", and a huge one
/// would become infinity.
fn positive(name: &str, v: f64) -> Result<(), ConfigError> {
    if !(v.is_finite() && v > 0.0) {
        return err(format!(
            "[limits] {name} must be a positive number, got {v}"
        ));
    }
    if !(v as f32).is_normal() {
        return err(format!(
            "[limits] {name} must fit a 32-bit float, got {v:e}"
        ));
    }
    Ok(())
}

impl Config {
    /// Read and validate a configuration file.
    pub fn load(path: &Path) -> Result<Config, ConfigError> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| ConfigError(format!("cannot read {}: {e}", path.display())))?;
        Config::from_toml(&text)
    }

    /// Parse and validate configuration text.
    pub fn from_toml(text: &str) -> Result<Config, ConfigError> {
        let raw: RawConfig =
            toml::from_str(text).map_err(|e| ConfigError(format!("invalid configuration: {e}")))?;

        // ---- links --------------------------------------------------------
        let fc: Endpoint = raw
            .link
            .fc
            .parse()
            .map_err(|e| ConfigError(format!("[link] fc: {e}")))?;
        if matches!(fc, Endpoint::TcpListen { .. }) {
            return err("[link] fc cannot be a tcp-listen endpoint");
        }
        // A udp:// endpoint learns its peers from incoming datagrams. For the
        // flight controller that would let any process that can reach the
        // port speak as the autopilot, so the one accepted source must be
        // written down.
        let fc_peer = match (&fc, raw.link.fc_peer.as_deref()) {
            (Endpoint::UdpBind { .. }, None) => {
                return err(
                    "[link] fc_peer is required with a udp:// fc endpoint: set it to the autopilot's IP:PORT (port 0 accepts any source port from that IP)",
                )
            }
            (Endpoint::UdpBind { .. }, Some(s)) => {
                let addr: SocketAddr = s.parse().map_err(|_| {
                    ConfigError(format!(
                        "[link] fc_peer '{s}' is not an IP:PORT address (a literal IP, no host names)"
                    ))
                })?;
                if addr.ip().is_unspecified() || addr.ip().is_multicast() {
                    return err(format!(
                        "[link] fc_peer '{s}' must be the autopilot's own unicast address"
                    ));
                }
                Some(addr)
            }
            (_, Some(_)) => {
                return err("[link] fc_peer applies only to a udp:// fc endpoint");
            }
            (_, None) => None,
        };
        if raw.link.companion.is_empty() {
            return err("[link] companion needs at least one endpoint");
        }
        let mut companions = Vec::new();
        for s in &raw.link.companion {
            let ep: Endpoint = s
                .parse()
                .map_err(|e| ConfigError(format!("[link] companion: {e}")))?;
            if ep == fc {
                return err(format!("[link] companion endpoint {s} is the same as fc"));
            }
            companions.push(ep);
        }

        // ---- identity -----------------------------------------------------
        let idn = &raw.identity;
        if idn.vehicle_sysid == 0 || idn.vehicle_compid == 0 {
            return err("[identity] vehicle_sysid and vehicle_compid must be non-zero");
        }
        if idn.guard_sysid == 0 || idn.guard_compid == 0 {
            return err("[identity] guard_sysid and guard_compid must be non-zero");
        }
        if idn.guard_sysid == idn.vehicle_sysid && idn.guard_compid == idn.vehicle_compid {
            return err(
                "[identity] the guard must not use the autopilot's system and component id",
            );
        }
        if idn.gcs_sysid == 0 || idn.gcs_sysid == idn.vehicle_sysid {
            return err(
                "[identity] gcs_sysid must be non-zero and differ from vehicle_sysid (set it to the autopilot's SYSID_MYGCS)",
            );
        }

        // ---- limits -------------------------------------------------------
        let l = &raw.limits;
        if !(l.min_alt_m.is_finite() && l.min_alt_m >= 0.0) {
            return err(format!(
                "[limits] min_alt_m must be >= 0, got {}",
                l.min_alt_m
            ));
        }
        if !(l.max_alt_m.is_finite() && l.max_alt_m > l.min_alt_m) {
            return err(format!(
                "[limits] max_alt_m ({}) must be greater than min_alt_m ({})",
                l.max_alt_m, l.min_alt_m
            ));
        }
        let (min_wire, max_wire) = (l.min_alt_m as f32, l.max_alt_m as f32);
        if l.min_alt_m > 0.0 && !min_wire.is_normal() {
            return err(format!(
                "[limits] min_alt_m ({:e}) must be 0 or a normal 32-bit float",
                l.min_alt_m
            ));
        }
        if !max_wire.is_normal() {
            return err(format!(
                "[limits] max_alt_m ({:e}) must be a normal 32-bit float",
                l.max_alt_m
            ));
        }
        if max_wire <= min_wire {
            return err(format!(
                "[limits] max_alt_m ({:e}) must stay greater than min_alt_m ({:e}) as a 32-bit float",
                l.max_alt_m, l.min_alt_m
            ));
        }
        positive("max_radius_m", l.max_radius_m)?;
        positive("max_horiz_speed_mps", l.max_horiz_speed_mps)?;
        positive("max_climb_rate_mps", l.max_climb_rate_mps)?;
        positive("max_descent_rate_mps", l.max_descent_rate_mps)?;
        positive("max_yaw_rate_rad_s", l.max_yaw_rate_rad_s)?;
        // CONDITION_YAW carries the limit in deg/s.
        let max_deg_s = l.max_yaw_rate_rad_s.to_degrees() as f32;
        if !(max_deg_s.is_finite() && max_deg_s >= MIN_YAW_RATE_DEG_S) {
            return err(format!(
                "[limits] max_yaw_rate_rad_s must be at least {MIN_YAW_RATE_DEG_S:e} deg/s and fit a 32-bit float in deg/s, got {:e} rad/s: ArduCopter takes a slower rate for 0 and turns at its default rate",
                l.max_yaw_rate_rad_s
            ));
        }
        if !(l.velocity_horizon_s.is_finite() && (0.1..=10.0).contains(&l.velocity_horizon_s)) {
            return err(format!(
                "[limits] velocity_horizon_s must be between 0.1 and 10, got {}",
                l.velocity_horizon_s
            ));
        }
        if l.telemetry_timeout_ms < 100 {
            return err("[limits] telemetry_timeout_ms must be at least 100");
        }

        // ---- commands -----------------------------------------------------
        let c = &raw.commands;
        let mut allow = Vec::new();
        match &c.allow {
            None => allow.extend_from_slice(DEFAULT_ALLOW),
            Some(list) => {
                for item in list {
                    let id = match item {
                        CommandRef::Id(n) => *n,
                        CommandRef::Name(s) => parse_command(s).ok_or_else(|| {
                            ConfigError(format!("[commands] allow: unknown command '{s}'"))
                        })?,
                    };
                    if is_blocked_command(id) {
                        return err(format!(
                            "[commands] allow: MAV_CMD {id} is on the dangerous-command block list and cannot be allowlisted"
                        ));
                    }
                    if supported_command(id).is_none() {
                        return err(format!(
                            "[commands] allow: MAV_CMD {id} has no validator in this build and cannot be allowlisted"
                        ));
                    }
                    if !allow.contains(&id) {
                        allow.push(id);
                    }
                }
            }
        }
        let passthrough = match &c.passthrough_msg_ids {
            None => DEFAULT_PASSTHROUGH.to_vec(),
            Some(ids) => {
                for id in ids {
                    if let Some((_, name)) = NEVER_PASSTHROUGH.iter().find(|(n, _)| n == id) {
                        return err(format!(
                            "[commands] passthrough_msg_ids: {name} ({id}) is a control path and cannot be passed through"
                        ));
                    }
                    if msg_info(*id).is_none() {
                        return err(format!(
                            "[commands] passthrough_msg_ids: message id {id} is not in the dialect table"
                        ));
                    }
                }
                ids.clone()
            }
        };
        for name in &c.param_allowlist {
            if name.is_empty() || name.len() > 16 {
                return err(format!(
                    "[commands] param_allowlist: '{name}' is not a valid parameter name"
                ));
            }
        }
        if !c.allow_param_set && !c.param_allowlist.is_empty() {
            return err("[commands] param_allowlist is set but allow_param_set is false");
        }
        if c.allow_arm && !allow.contains(&cmd::COMPONENT_ARM_DISARM) {
            return err("[commands] allow_arm is true but COMPONENT_ARM_DISARM is not in allow");
        }

        // ---- watchdog -----------------------------------------------------
        let w = &raw.watchdog;
        // A companion identity that can never feed the watchdog: frames with
        // the autopilot's or the guard's own identity are refused as spoofed
        // before the watchdog sees them, so the watchdog would always trip.
        if let (Some(sys), Some(comp)) = (w.companion_sysid, w.companion_compid) {
            if (sys, comp) == (idn.vehicle_sysid, idn.vehicle_compid)
                || (sys, comp) == (idn.guard_sysid, idn.guard_compid)
            {
                return err(format!(
                    "[watchdog] companion_sysid/companion_compid {sys}/{comp} is the autopilot's or the guard's own identity"
                ));
            }
        }
        if w.companion_heartbeat_timeout_ms < 50 {
            return err("[watchdog] companion_heartbeat_timeout_ms must be at least 50");
        }
        if w.retry_interval_ms < 100 {
            return err("[watchdog] retry_interval_ms must be at least 100");
        }
        if w.watchdog_fallback_mode == w.guided_mode {
            return err("[watchdog] watchdog_fallback_mode must differ from guided_mode");
        }
        if c.allowed_modes
            .as_deref()
            .unwrap_or(DEFAULT_ALLOWED_MODES)
            .contains(&w.guided_mode)
        {
            return err(format!(
                "[commands] allowed_modes must not contain guided_mode ({}): a companion that can request it could reverse a pilot mode switch or a failsafe",
                w.guided_mode
            ));
        }
        if let Some(bad) = c
            .allowed_modes
            .as_deref()
            .unwrap_or(DEFAULT_ALLOWED_MODES)
            .iter()
            .find(|m| !is_safe_mode(**m))
        {
            return err(format!(
                "[commands] allowed_modes: mode {bad} is not one of the ArduCopter modes a companion may request ({})",
                safe_mode_list()
            ));
        }
        if !is_safe_mode(w.watchdog_fallback_mode) {
            return err(format!(
                "[watchdog] watchdog_fallback_mode {} is not one of {}",
                w.watchdog_fallback_mode,
                safe_mode_list()
            ));
        }
        if w.escalation_mode == w.guided_mode || !is_safe_mode(w.escalation_mode) {
            return err(format!(
                "[watchdog] escalation_mode {} must differ from guided_mode and be one of {}",
                w.escalation_mode,
                safe_mode_list()
            ));
        }
        for (key, ms) in [
            ("[limits] telemetry_timeout_ms", l.telemetry_timeout_ms),
            (
                "[watchdog] companion_heartbeat_timeout_ms",
                w.companion_heartbeat_timeout_ms,
            ),
            ("[watchdog] retry_interval_ms", w.retry_interval_ms),
            (
                "[watchdog] vehicle_heartbeat_timeout_ms",
                w.vehicle_heartbeat_timeout_ms,
            ),
            (
                "[watchdog] vehicle_state_timeout_ms",
                w.vehicle_state_timeout_ms,
            ),
        ] {
            if ms > MAX_TIMEOUT_MS {
                return err(format!("{key} must be at most {MAX_TIMEOUT_MS}, got {ms}"));
            }
        }
        if !(1..=10).contains(&w.escalate_after_refusals) {
            return err("[watchdog] escalate_after_refusals must be between 1 and 10");
        }

        // ---- telemetry ----------------------------------------------------
        let t = &raw.telemetry;
        for (name, hz) in [
            ("position_rate_hz", t.position_rate_hz),
            ("heartbeat_rate_hz", t.heartbeat_rate_hz),
        ] {
            if !(hz.is_finite() && (1.0..=50.0).contains(&hz)) {
                return err(format!(
                    "[telemetry] {name} must be between 1 and 50, got {hz}"
                ));
            }
        }
        if t.request_streams {
            if 2000.0 / t.position_rate_hz as f64 > l.telemetry_timeout_ms as f64 {
                return err(
                    "[limits] telemetry_timeout_ms must cover at least two position intervals at [telemetry] position_rate_hz",
                );
            }
            if 2000.0 / t.heartbeat_rate_hz as f64 > w.vehicle_heartbeat_timeout_ms as f64 {
                return err(
                    "[watchdog] vehicle_heartbeat_timeout_ms must cover at least two heartbeat intervals at [telemetry] heartbeat_rate_hz",
                );
            }
        }
        if w.vehicle_heartbeat_timeout_ms < 1000 {
            return err("[watchdog] vehicle_heartbeat_timeout_ms must be at least 1000");
        }
        if w.vehicle_state_timeout_ms < 100 {
            return err("[watchdog] vehicle_state_timeout_ms must be at least 100");
        }
        if w.vehicle_state_timeout_ms > w.vehicle_heartbeat_timeout_ms {
            return err(
                "[watchdog] vehicle_state_timeout_ms must not be longer than vehicle_heartbeat_timeout_ms",
            );
        }
        // Shorter than two heartbeat intervals, every lost or late heartbeat
        // would refuse control. With request_streams the guard sets the rate.
        // Without it the autopilot keeps its own rate, 1 Hz on ArduPilot.
        if t.request_streams {
            if 2000.0 / t.heartbeat_rate_hz as f64 > w.vehicle_state_timeout_ms as f64 {
                return err(
                    "[watchdog] vehicle_state_timeout_ms must cover at least two heartbeat intervals at [telemetry] heartbeat_rate_hz",
                );
            }
        } else if w.vehicle_state_timeout_ms < ARDUPILOT_HEARTBEAT_FLOOR_MS {
            return err(format!(
                "[watchdog] vehicle_state_timeout_ms must be at least {ARDUPILOT_HEARTBEAT_FLOOR_MS} with request_streams = false: the autopilot then sends HEARTBEAT at its own rate, 1 Hz on ArduPilot"
            ));
        }

        // ---- audit --------------------------------------------------------
        let a = &raw.audit;
        if a.max_file_bytes < MIN_FILE_BYTES {
            return err(format!(
                "[audit] max_file_bytes must be at least {MIN_FILE_BYTES}"
            ));
        }
        if !(1..=MAX_AUDIT_FILES).contains(&a.max_files) {
            return err(format!(
                "[audit] max_files must be between 1 and {MAX_AUDIT_FILES}"
            ));
        }
        if a.dir.as_os_str().is_empty() {
            return err("[audit] dir must not be empty");
        }

        let log_level = match &raw.log.level {
            None => Level::Info,
            Some(s) => parse_level(s).ok_or_else(|| {
                ConfigError(format!(
                    "[log] level '{s}' is not error, warn, info or debug"
                ))
            })?,
        };

        Ok(Config {
            fc,
            fc_peer,
            companions,
            guard: GuardConfig {
                policy: PolicyConfig {
                    limits: Limits {
                        min_alt_m: l.min_alt_m,
                        max_alt_m: l.max_alt_m,
                        max_radius_m: l.max_radius_m,
                        max_horiz_speed_mps: l.max_horiz_speed_mps,
                        max_climb_rate_mps: l.max_climb_rate_mps,
                        max_descent_rate_mps: l.max_descent_rate_mps,
                        max_yaw_rate_rad_s: l.max_yaw_rate_rad_s,
                        require_valid_telemetry: l.require_valid_telemetry,
                        telemetry_timeout_ms: l.telemetry_timeout_ms,
                        allow_absolute_alt_frames: l.allow_absolute_alt_frames,
                        allow_position_targets: l.allow_position_targets,
                        velocity_horizon_s: l.velocity_horizon_s,
                    },
                    commands: CommandRules {
                        allow,
                        allowed_modes: c
                            .allowed_modes
                            .clone()
                            .unwrap_or_else(|| DEFAULT_ALLOWED_MODES.to_vec()),
                        allow_arm: c.allow_arm,
                        allow_param_set: c.allow_param_set,
                        param_allowlist: c.param_allowlist.clone(),
                        passthrough_msg_ids: passthrough,
                    },
                },
                supervisor: SupervisorConfig {
                    companion_heartbeat_timeout_ms: w.companion_heartbeat_timeout_ms,
                    vehicle_heartbeat_timeout_ms: w.vehicle_heartbeat_timeout_ms,
                    vehicle_state_timeout_ms: w.vehicle_state_timeout_ms,
                    guided_mode: w.guided_mode,
                    fallback_mode: w.watchdog_fallback_mode,
                    retry_interval_ms: w.retry_interval_ms,
                    escalation_mode: w.escalation_mode,
                    escalate_after_refusals: w.escalate_after_refusals,
                    vehicle_sysid: idn.vehicle_sysid,
                    vehicle_compid: idn.vehicle_compid,
                    companion_sysid: w.companion_sysid,
                    companion_compid: w.companion_compid,
                },
                guard_sysid: idn.guard_sysid,
                guard_compid: idn.guard_compid,
                emit_heartbeat: idn.emit_heartbeat,
                gcs_sysid: idn.gcs_sysid,
                allow_broadcast_component: idn.allow_broadcast_component,
                request_streams: t.request_streams,
                position_rate_hz: t.position_rate_hz,
                heartbeat_rate_hz: t.heartbeat_rate_hz,
                log_allowed: a.log_allowed,
                coalesce_window_ms: a.coalesce_window_ms,
                stats_interval_ms: a.stats_interval_s.saturating_mul(1000),
            },
            audit: RingConfig {
                dir: a.dir.clone(),
                max_file_bytes: a.max_file_bytes,
                max_files: a.max_files,
                sync_interval_ms: a.sync_interval_ms,
            },
            log_level,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = r#"
[link]
fc = "tcp://127.0.0.1:5760"
companion = ["tcp-listen://127.0.0.1:5770"]

[limits]
min_alt_m = 2.0
max_alt_m = 30.0
max_radius_m = 100.0
max_horiz_speed_mps = 5.0
max_climb_rate_mps = 2.0
max_descent_rate_mps = 1.5
max_yaw_rate_rad_s = 1.0

[audit]
dir = "audit"
"#;

    fn with(extra: &str) -> Result<Config, ConfigError> {
        Config::from_toml(&format!("{MINIMAL}\n{extra}"))
    }

    fn replaced(from: &str, to: &str) -> Result<Config, ConfigError> {
        assert!(MINIMAL.contains(from), "fixture does not contain {from}");
        Config::from_toml(&MINIMAL.replace(from, to))
    }

    fn error_of(r: Result<Config, ConfigError>) -> String {
        r.expect_err("config should be rejected").0
    }

    #[test]
    fn minimal_config_gets_documented_defaults() {
        let c = Config::from_toml(MINIMAL).unwrap();
        assert_eq!(
            c.fc,
            Endpoint::Tcp {
                addr: "127.0.0.1:5760".into()
            }
        );
        assert_eq!(c.companions.len(), 1);
        let g = &c.guard;
        assert_eq!(g.supervisor.companion_heartbeat_timeout_ms, 500);
        assert_eq!(g.supervisor.fallback_mode, 5);
        assert_eq!(g.supervisor.guided_mode, 4);
        assert_eq!(
            (g.supervisor.vehicle_sysid, g.supervisor.vehicle_compid),
            (1, 1)
        );
        assert_eq!((g.guard_sysid, g.guard_compid), (1, 194));
        assert_eq!(g.gcs_sysid, 255);
        assert!(!g.allow_broadcast_component);
        assert!(!g.policy.commands.allow_param_set);
        assert!(!g.policy.commands.allow_arm);
        assert!(g.policy.limits.require_valid_telemetry);
        assert!(!g.policy.limits.allow_absolute_alt_frames);
        assert!(g.policy.limits.allow_position_targets);
        assert_eq!(g.policy.commands.allow, DEFAULT_ALLOW);
        assert_eq!(g.policy.commands.allowed_modes, DEFAULT_ALLOWED_MODES);
        assert!(!DEFAULT_ALLOWED_MODES.contains(&g.supervisor.guided_mode));
        assert!(!g.policy.commands.passthrough_msg_ids.contains(&66));
        assert_eq!(g.policy.limits.velocity_horizon_s, 3.0);
        assert_eq!(g.policy.commands.passthrough_msg_ids, DEFAULT_PASSTHROUGH);
        assert_eq!(c.audit.max_files, 4);
        assert_eq!(c.audit.max_file_bytes, 8 * 1024 * 1024);
        assert_eq!(c.log_level, Level::Info);
    }

    #[test]
    fn shipped_x500_config_is_valid() {
        let text = include_str!("../config/x500_v2.toml");
        let c = Config::from_toml(text).unwrap();
        assert!(matches!(c.fc, Endpoint::Serial { baud: 921_600, .. }));
        let lim = &c.guard.policy.limits;
        assert!(lim.min_alt_m < lim.max_alt_m);
        assert!(lim.require_valid_telemetry);
        assert!(!c.guard.policy.commands.allow_param_set);
        assert!(!c
            .guard
            .policy
            .commands
            .allowed_modes
            .contains(&c.guard.supervisor.guided_mode));
        assert!(!c.guard.policy.commands.passthrough_msg_ids.contains(&66));
        // At least ArduCopter's default GUID_TIMEOUT.
        assert!(lim.velocity_horizon_s >= 3.0);
        assert_eq!(c.guard.supervisor.companion_heartbeat_timeout_ms, 500);
        assert_eq!(c.guard.supervisor.fallback_mode, 5);
        // LAND once LOITER has been refused twice.
        assert_eq!(c.guard.supervisor.escalation_mode, 9);
        assert_eq!(c.guard.supervisor.escalate_after_refusals, 2);
        // Control is refused once the newest autopilot heartbeat is older than
        // 2.5 intervals at the requested 5 Hz.
        assert_eq!(c.guard.supervisor.vehicle_state_timeout_ms, 500);
        assert!(c.guard.request_streams);
        assert_eq!(c.guard.heartbeat_rate_hz, 5.0);
        // A companion may disarm on the ground, but arming is left to the
        // pilot's RC switch.
        assert!(c
            .guard
            .policy
            .commands
            .allow
            .contains(&cmd::COMPONENT_ARM_DISARM));
        assert!(!c.guard.policy.commands.allow_arm);
        // Only the autonomy stack feeds the watchdog: system 1, component
        // 191, the WDG_SYSID and WDG_COMPID of companion_watchdog.lua.
        assert_eq!(c.guard.supervisor.companion_sysid, Some(1));
        assert_eq!(c.guard.supervisor.companion_compid, Some(191));
        // Companion endpoints must stay on loopback in the shipped config.
        for ep in &c.companions {
            assert!(ep.to_string().contains("127.0.0.1"), "{ep}");
        }
    }

    /// M3: the outdoor cylinder sits inside the autopilot fence of the
    /// bring-up parameters (FENCE_RADIUS 60 m outdoors, 50 m in the base
    /// file) and the ceiling below FENCE_ALT_MAX 35 m.
    #[test]
    fn m3_shipped_outdoor_envelope_is_inside_the_autopilot_fence() {
        let c = Config::from_toml(include_str!("../config/x500_v2.toml")).unwrap();
        let lim = &c.guard.policy.limits;
        assert!(lim.max_radius_m <= 50.0, "{}", lim.max_radius_m);
        assert!(lim.max_alt_m < 35.0, "{}", lim.max_alt_m);
    }

    /// M3: the indoor cage profile loads and keeps the cage envelope.
    #[test]
    fn m3_indoor_cage_config_is_valid() {
        let c = Config::from_toml(include_str!("../config/x500_v2_indoor_cage.toml")).unwrap();
        let lim = &c.guard.policy.limits;
        assert_eq!((lim.min_alt_m, lim.max_alt_m), (0.5, 2.0));
        assert_eq!(lim.max_radius_m, 3.0);
        assert_eq!(lim.max_horiz_speed_mps, 0.5);
        assert_eq!(lim.max_climb_rate_mps, 0.5);
        assert_eq!(lim.max_descent_rate_mps, 0.5);
        assert!(lim.max_yaw_rate_rad_s <= 0.5);
        assert!(lim.require_valid_telemetry);
        assert!(lim.velocity_horizon_s >= 3.0);
        let cmds = &c.guard.policy.commands;
        // No GPS indoors: nothing the companion sends may ask for RTL.
        assert!(!cmds.allowed_modes.contains(&6));
        assert!(!cmds.allowed_modes.contains(&21));
        assert!(!cmds.allow.contains(&cmd::NAV_RETURN_TO_LAUNCH));
        assert!(!cmds.allowed_modes.contains(&c.guard.supervisor.guided_mode));
        assert!(!cmds.allow_param_set);
        assert_eq!(c.guard.supervisor.fallback_mode, 5);
        assert_eq!(c.guard.supervisor.companion_sysid, Some(1));
        assert_eq!(c.guard.supervisor.companion_compid, Some(191));
        for ep in &c.companions {
            assert!(ep.to_string().contains("127.0.0.1"), "{ep}");
        }
    }

    /// Every configuration under config/ loads, including ones added later.
    #[test]
    fn every_shipped_config_loads() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("config");
        let mut loaded = Vec::new();
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|e| e == "toml") {
                if let Err(e) = Config::load(&path) {
                    panic!("{}: {e}", path.display());
                }
                loaded.push(path.file_name().unwrap().to_string_lossy().into_owned());
            }
        }
        for name in ["x500_v2.toml", "x500_v2_indoor_cage.toml"] {
            assert!(loaded.iter().any(|l| l == name), "{name} not found");
        }
    }

    #[test]
    fn limits_have_no_defaults() {
        for key in [
            "min_alt_m",
            "max_alt_m",
            "max_radius_m",
            "max_horiz_speed_mps",
            "max_climb_rate_mps",
            "max_descent_rate_mps",
            "max_yaw_rate_rad_s",
        ] {
            let text: String = MINIMAL
                .lines()
                .filter(|l| !l.starts_with(key))
                .collect::<Vec<_>>()
                .join("\n");
            let e = error_of(Config::from_toml(&text));
            assert!(e.contains(key), "{key}: {e}");
        }
    }

    #[test]
    fn unknown_keys_are_rejected() {
        assert!(error_of(with("[limits2]\nx = 1")).contains("limits2"));
        assert!(error_of(replaced(
            "max_alt_m = 30.0",
            "max_alt_m = 30.0\nmax_altitude = 9"
        ))
        .contains("max_altitude"));
        assert!(error_of(with("[watchdog]\ntimeout = 5")).contains("timeout"));
    }

    #[test]
    fn nonsensical_limits_are_rejected() {
        assert!(error_of(replaced("max_alt_m = 30.0", "max_alt_m = 1.0")).contains("max_alt_m"));
        assert!(error_of(replaced("min_alt_m = 2.0", "min_alt_m = -1.0")).contains("min_alt_m"));
        assert!(
            error_of(replaced("max_radius_m = 100.0", "max_radius_m = 0.0"))
                .contains("max_radius_m")
        );
        assert!(error_of(replaced(
            "max_horiz_speed_mps = 5.0",
            "max_horiz_speed_mps = -5.0"
        ))
        .contains("max_horiz_speed_mps"));
        assert!(error_of(replaced(
            "max_yaw_rate_rad_s = 1.0",
            "max_yaw_rate_rad_s = nan"
        ))
        .contains("max_yaw_rate_rad_s"));
        assert!(error_of(replaced(
            "max_yaw_rate_rad_s = 1.0",
            "max_yaw_rate_rad_s = 1.0\nvelocity_horizon_s = 0.0"
        ))
        .contains("velocity_horizon_s"));
    }

    /// Limits are checked as 64-bit floats and sent as 32-bit ones. A yaw
    /// rate limit of 1e-50 used to be accepted and clamp to 0, which
    /// ArduCopter reads as "default slew rate", and 1e40 clamped to infinity.
    #[test]
    fn limits_that_do_not_survive_as_32_bit_floats_are_rejected() {
        for (key, line) in [
            ("max_radius_m", "max_radius_m = 100.0"),
            ("max_horiz_speed_mps", "max_horiz_speed_mps = 5.0"),
            ("max_climb_rate_mps", "max_climb_rate_mps = 2.0"),
            ("max_descent_rate_mps", "max_descent_rate_mps = 1.5"),
            ("max_yaw_rate_rad_s", "max_yaw_rate_rad_s = 1.0"),
        ] {
            // 1e-40 is a subnormal 32-bit float, which autopilots may flush
            // to 0.
            for bad in ["1e-50", "1e-40", "1e40"] {
                let e = error_of(replaced(line, &format!("{key} = {bad}")));
                assert!(e.contains(key) && e.contains("32-bit"), "{bad}: {e}");
            }
        }
        for bad in ["1e40", "2.00000000001"] {
            let e = error_of(replaced("max_alt_m = 30.0", &format!("max_alt_m = {bad}")));
            assert!(e.contains("max_alt_m") && e.contains("32-bit"), "{e}");
        }
        // The yaw rate must also work in deg/s, on both sides.
        for bad in ["1e-7", "1.7e-5", "3e38"] {
            let e = error_of(replaced(
                "max_yaw_rate_rad_s = 1.0",
                &format!("max_yaw_rate_rad_s = {bad}"),
            ));
            assert!(e.contains("deg/s"), "{bad}: {e}");
        }
    }

    /// Whatever yaw rate limit is accepted, a clamped CONDITION_YAW carries a
    /// rate the autopilot takes for a real one.
    #[test]
    fn every_accepted_yaw_limit_clamps_to_a_usable_rate() {
        use crate::policy::{CommandRequest, CommandVerdict, PolicyEngine};
        for limit in ["1.8e-5", "0.01", "1.0", "5e36"] {
            let c = replaced(
                "max_yaw_rate_rad_s = 1.0",
                &format!("max_yaw_rate_rad_s = {limit}"),
            )
            .unwrap();
            let engine = PolicyEngine::new(c.guard.policy);
            let yaw = CommandRequest {
                command: 115,
                params: [90.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
                frame: None,
            };
            match engine.evaluate_command(&yaw, 0) {
                CommandVerdict::Clamped(p, _) => assert!(
                    p[1].is_finite() && p[1] >= MIN_YAW_RATE_DEG_S,
                    "limit {limit} clamps to {}",
                    p[1]
                ),
                v => panic!("limit {limit}: {v:?}"),
            }
        }
    }

    #[test]
    fn command_allowlist_accepts_names_and_numbers() {
        let c = with(
            "[commands]\nallow = [\"NAV_TAKEOFF\", \"MAV_CMD_NAV_LAND\", 400, \"request_message\"]",
        )
        .unwrap();
        assert_eq!(c.guard.policy.commands.allow, vec![22, 21, 400, 512]);
    }

    #[test]
    fn dangerous_or_unvalidated_commands_cannot_be_allowlisted() {
        for bad in [
            "\"DO_FENCE_ENABLE\"",
            "183",
            "\"DO_SET_RELAY\"",
            "246",
            "\"FLASH_BOOTLOADER\"",
        ] {
            let e = error_of(with(&format!("[commands]\nallow = [{bad}]")));
            assert!(e.contains("block list"), "{bad}: {e}");
        }
        // DO_REPOSITION and NAV_WAYPOINT carry position targets that no
        // validator checks.
        for bad in ["192", "16"] {
            let e = error_of(with(&format!("[commands]\nallow = [{bad}]")));
            assert!(e.contains("no validator"), "{bad}: {e}");
        }
        assert!(
            error_of(with("[commands]\nallow = [\"FLY_TO_THE_MOON\"]")).contains("unknown command")
        );
    }

    #[test]
    fn control_messages_cannot_be_passed_through() {
        for id in [11, 23, 66, 69, 70, 73, 76, 82, 84, 86, 110] {
            let e = error_of(with(&format!("[commands]\npassthrough_msg_ids = [{id}]")));
            assert!(e.contains("control path"), "{id}: {e}");
        }
        assert!(
            error_of(with("[commands]\npassthrough_msg_ids = [16777000]"))
                .contains("dialect table")
        );
        let c = with("[commands]\npassthrough_msg_ids = [21, 20]").unwrap();
        assert_eq!(c.guard.policy.commands.passthrough_msg_ids, vec![21, 20]);
    }

    /// MG-6: every message id the audit found accepted on the passthrough
    /// list is refused at load time, while the documented read-only ids
    /// still load.
    #[test]
    fn mg6_control_capable_ids_are_refused_at_load() {
        for id in crate::policy::tests::MG6_AUDIT_IDS {
            let e = error_of(with(&format!("[commands]\npassthrough_msg_ids = [{id}]")));
            assert!(e.contains("control path"), "{id}: {e}");
        }
        let c = with("[commands]\npassthrough_msg_ids = [4, 20, 21, 40, 43, 47, 51, 111]").unwrap();
        assert_eq!(
            c.guard.policy.commands.passthrough_msg_ids,
            DEFAULT_PASSTHROUGH
        );
    }

    /// L1: arming from the companion is off unless asked for, and asking for
    /// it without the command on the allowlist is a mistake.
    #[test]
    fn l1_allow_arm_defaults_off_and_needs_the_command() {
        let c = with("[commands]\nallow = [\"COMPONENT_ARM_DISARM\"]").unwrap();
        assert!(!c.guard.policy.commands.allow_arm);
        let c = with("[commands]\nallow = [\"COMPONENT_ARM_DISARM\"]\nallow_arm = true").unwrap();
        assert!(c.guard.policy.commands.allow_arm);
        assert!(error_of(with("[commands]\nallow_arm = true")).contains("allow_arm"));
    }

    #[test]
    fn param_allowlist_requires_allow_param_set() {
        assert!(
            error_of(with("[commands]\nparam_allowlist = [\"WPNAV_SPEED\"]"))
                .contains("allow_param_set")
        );
        let c = with("[commands]\nallow_param_set = true\nparam_allowlist = [\"WPNAV_SPEED\"]")
            .unwrap();
        assert!(c.guard.policy.commands.allow_param_set);
        assert!(error_of(with(
            "[commands]\nallow_param_set = true\nparam_allowlist = [\"THIS_NAME_IS_TOO_LONG\"]"
        ))
        .contains("valid parameter"));
    }

    #[test]
    fn identity_and_watchdog_are_validated() {
        assert!(
            error_of(with("[identity]\nguard_sysid = 1\nguard_compid = 1")).contains("autopilot")
        );
        assert!(error_of(with("[identity]\nguard_compid = 0")).contains("non-zero"));
        assert!(error_of(with("[identity]\ngcs_sysid = 0")).contains("gcs_sysid"));
        assert!(error_of(with("[identity]\ngcs_sysid = 1")).contains("gcs_sysid"));
        let c = with("[identity]\ngcs_sysid = 250\nallow_broadcast_component = true").unwrap();
        assert_eq!(c.guard.gcs_sysid, 250);
        assert!(c.guard.allow_broadcast_component);
        assert!(error_of(with("[watchdog]\nwatchdog_fallback_mode = 4")).contains("differ"));
        // The guided mode can never be requested by a companion, whatever
        // number the operator assigns to it.
        assert!(error_of(with("[commands]\nallowed_modes = [4, 5, 6]")).contains("guided_mode"));
        assert!(error_of(with(
            "[watchdog]\nguided_mode = 6\nwatchdog_fallback_mode = 5"
        ))
        .contains("guided_mode"));
        assert!(with("[commands]\nallowed_modes = [5, 6, 9, 17]").is_ok());
        assert!(with(
            "[commands]\nallowed_modes = [5, 6]\n[watchdog]\nguided_mode = 20\nwatchdog_fallback_mode = 5"
        )
        .is_ok());
        assert!(
            error_of(with("[watchdog]\ncompanion_heartbeat_timeout_ms = 5"))
                .contains("at least 50")
        );
        assert!(
            error_of(with("[watchdog]\nvehicle_heartbeat_timeout_ms = 300")).contains("heartbeat")
        );
        let c = with("[watchdog]\ncompanion_sysid = 245\ncompanion_compid = 191\nwatchdog_fallback_mode = 17").unwrap();
        assert_eq!(c.guard.supervisor.companion_sysid, Some(245));
        assert_eq!(c.guard.supervisor.companion_compid, Some(191));
        assert_eq!(c.guard.supervisor.fallback_mode, 17);
    }

    /// The lower bounds were checked, but one digit too many silently turned
    /// a watchdog or a staleness check off.
    #[test]
    fn timeouts_have_an_upper_bound() {
        for key in [
            "companion_heartbeat_timeout_ms",
            "retry_interval_ms",
            "vehicle_heartbeat_timeout_ms",
        ] {
            assert!(with(&format!("[watchdog]\n{key} = 10000")).is_ok(), "{key}");
            let e = error_of(with(&format!("[watchdog]\n{key} = 10001")));
            assert!(e.contains(key) && e.contains("at most 10000"), "{e}");
        }
        let e = error_of(with(
            "[watchdog]\nvehicle_heartbeat_timeout_ms = 10000\nvehicle_state_timeout_ms = 10001",
        ));
        assert!(e.contains("vehicle_state_timeout_ms"), "{e}");
        let e = error_of(replaced(
            "max_yaw_rate_rad_s = 1.0",
            "max_yaw_rate_rad_s = 1.0\ntelemetry_timeout_ms = 1500000",
        ));
        assert!(e.contains("telemetry_timeout_ms"), "{e}");
    }

    /// M2: a companion identity the guard refuses as spoofed could never
    /// feed the watchdog, so it is a load error.
    #[test]
    fn m2_companion_identity_cannot_be_the_vehicle_or_the_guard() {
        for (sys, comp) in [(1, 1), (1, 194)] {
            let e = error_of(with(&format!(
                "[watchdog]\ncompanion_sysid = {sys}\ncompanion_compid = {comp}"
            )));
            assert!(e.contains("own identity"), "{sys}/{comp}: {e}");
        }
        let c = with("[watchdog]\ncompanion_sysid = 1\ncompanion_compid = 191").unwrap();
        assert_eq!(
            (
                c.guard.supervisor.companion_sysid,
                c.guard.supervisor.companion_compid
            ),
            (Some(1), Some(191))
        );
    }

    /// L2: allowed_modes and the watchdog fallback are limited to LOITER,
    /// RTL, LAND, BRAKE and SMART_RTL. GUIDED keeps its own, earlier error.
    #[test]
    fn l2_modes_are_limited_to_the_safe_copter_set() {
        // STABILIZE, ACRO, ALT_HOLD, AUTO, CIRCLE, DRIFT, SPORT, FLIP,
        // AUTOTUNE, POSHOLD, THROW, GUIDED_NOGPS, AUTO_RTL, and junk.
        for bad in [0u32, 1, 2, 3, 7, 11, 13, 14, 15, 16, 18, 20, 27, 99] {
            let e = error_of(with(&format!("[commands]\nallowed_modes = [5, {bad}]")));
            assert!(
                e.contains("allowed_modes") && e.contains(&format!("mode {bad} ")),
                "{bad}: {e}"
            );
            let e = error_of(with(&format!("[watchdog]\nwatchdog_fallback_mode = {bad}")));
            assert!(e.contains("watchdog_fallback_mode"), "{bad}: {e}");
        }
        assert!(error_of(with("[commands]\nallowed_modes = [4, 5]")).contains("guided_mode"));
        let c = with("[commands]\nallowed_modes = [5, 6, 9, 17, 21]\n[watchdog]\nwatchdog_fallback_mode = 21")
            .unwrap();
        assert_eq!(c.guard.policy.commands.allowed_modes, vec![5, 6, 9, 17, 21]);
        assert_eq!(c.guard.supervisor.fallback_mode, 21);
        for (mode, _) in COPTER_SAFE_MODES {
            assert!(with(&format!("[watchdog]\nwatchdog_fallback_mode = {mode}")).is_ok());
        }
        // An empty list is the tightest choice and stays valid.
        assert!(with("[commands]\nallowed_modes = []").is_ok());
        assert!(DEFAULT_ALLOWED_MODES.iter().all(|m| is_safe_mode(*m)));
    }

    /// L3: the escalation after refused fallbacks defaults to LAND after two
    /// refusals and is held to the same safe mode set.
    #[test]
    fn l3_escalation_settings_are_validated() {
        let c = Config::from_toml(MINIMAL).unwrap();
        assert_eq!(c.guard.supervisor.escalation_mode, 9);
        assert_eq!(c.guard.supervisor.escalate_after_refusals, 2);
        let c = with("[watchdog]\nescalation_mode = 17\nescalate_after_refusals = 3").unwrap();
        assert_eq!(c.guard.supervisor.escalation_mode, 17);
        assert_eq!(c.guard.supervisor.escalate_after_refusals, 3);
        for bad in [0u32, 2, 3, 4, 20] {
            let e = error_of(with(&format!("[watchdog]\nescalation_mode = {bad}")));
            assert!(e.contains("escalation_mode"), "{bad}: {e}");
        }
        for bad in [0u32, 11] {
            let e = error_of(with(&format!(
                "[watchdog]\nescalate_after_refusals = {bad}"
            )));
            assert!(e.contains("escalate_after_refusals"), "{bad}: {e}");
        }
    }

    #[test]
    fn telemetry_rates_must_keep_timeouts_meaningful() {
        assert!(
            error_of(with("[telemetry]\nposition_rate_hz = 1")).contains("telemetry_timeout_ms")
        );
        assert!(error_of(with("[telemetry]\nposition_rate_hz = 0")).contains("position_rate_hz"));
        assert!(
            error_of(with("[telemetry]\nheartbeat_rate_hz = 500")).contains("heartbeat_rate_hz")
        );
        assert!(with(
            "[telemetry]\nrequest_streams = false\nposition_rate_hz = 1\n[watchdog]\nvehicle_state_timeout_ms = 2000"
        )
        .is_ok());
    }

    /// M1: companion control rests on the newest autopilot heartbeat, so its
    /// age bound has a default well under the 3 s heartbeat timeout and is
    /// checked against the heartbeat rate the autopilot actually sends.
    #[test]
    fn m1_vehicle_state_timeout_is_validated() {
        let c = Config::from_toml(MINIMAL).unwrap();
        assert_eq!(c.guard.supervisor.vehicle_state_timeout_ms, 500);
        assert_eq!(c.guard.supervisor.vehicle_heartbeat_timeout_ms, 3000);
        let c = with("[watchdog]\nvehicle_state_timeout_ms = 800").unwrap();
        assert_eq!(c.guard.supervisor.vehicle_state_timeout_ms, 800);
        assert!(
            error_of(with("[watchdog]\nvehicle_state_timeout_ms = 50")).contains("at least 100")
        );
        assert!(error_of(with(
            "[watchdog]\nvehicle_state_timeout_ms = 3500\nvehicle_heartbeat_timeout_ms = 3000"
        ))
        .contains("not be longer"));
        // Two intervals at the requested rate: 400 ms at 5 Hz, 1000 ms at 2 Hz.
        assert!(with("[watchdog]\nvehicle_state_timeout_ms = 400").is_ok());
        assert!(error_of(with("[watchdog]\nvehicle_state_timeout_ms = 399"))
            .contains("two heartbeat intervals"));
        assert!(error_of(with("[telemetry]\nheartbeat_rate_hz = 2"))
            .contains("vehicle_state_timeout_ms"));
        assert!(with(
            "[telemetry]\nheartbeat_rate_hz = 2\n[watchdog]\nvehicle_state_timeout_ms = 1000"
        )
        .is_ok());
        // Without stream requests the autopilot keeps its own 1 Hz rate.
        assert!(error_of(with("[telemetry]\nrequest_streams = false"))
            .contains("request_streams = false"));
        assert!(with(
            "[telemetry]\nrequest_streams = false\n[watchdog]\nvehicle_state_timeout_ms = 2000"
        )
        .is_ok());
    }

    #[test]
    fn links_are_validated() {
        assert!(error_of(replaced(
            "tcp://127.0.0.1:5760",
            "tcp-listen://127.0.0.1:5760"
        ))
        .contains("tcp-listen"));
        assert!(
            error_of(replaced("tcp://127.0.0.1:5760", "carrier-pigeon://x")).contains("scheme")
        );
        assert!(
            error_of(replaced("[\"tcp-listen://127.0.0.1:5770\"]", "[]")).contains("at least one")
        );
        assert!(error_of(replaced(
            "[\"tcp-listen://127.0.0.1:5770\"]",
            "[\"tcp://127.0.0.1:5760\"]"
        ))
        .contains("same as fc"));
        let c = replaced(
            "[\"tcp-listen://127.0.0.1:5770\"]",
            "[\"tcp-listen://127.0.0.1:5770\", \"udp://127.0.0.1:14550\"]",
        )
        .unwrap();
        assert_eq!(c.companions.len(), 2);
        assert_eq!(c.fc_peer, None);
    }

    /// MG-1: a udp:// flight controller endpoint must name the one source it
    /// accepts, as a literal unicast IP:PORT. Other endpoint kinds have a
    /// single peer by construction and must not set it.
    #[test]
    fn udp_fc_requires_an_explicit_peer() {
        let udp = |peer: &str| {
            replaced(
                "fc = \"tcp://127.0.0.1:5760\"",
                &format!("fc = \"udp://127.0.0.1:14560\"\n{peer}"),
            )
        };
        assert!(error_of(udp("")).contains("fc_peer is required"));
        for bad in [
            "fc_peer = \"sitl.local:5760\"",
            "fc_peer = \"127.0.0.1\"",
            "fc_peer = \"127.0.0.1:99999\"",
        ] {
            assert!(error_of(udp(bad)).contains("not an IP:PORT"), "{bad}");
        }
        for bad in ["fc_peer = \"0.0.0.0:5760\"", "fc_peer = \"224.0.0.1:5760\""] {
            assert!(error_of(udp(bad)).contains("unicast"), "{bad}");
        }
        let c = udp("fc_peer = \"127.0.0.1:5760\"").unwrap();
        assert_eq!(c.fc_peer, Some("127.0.0.1:5760".parse().unwrap()));
        let c = udp("fc_peer = \"127.0.0.1:0\"").unwrap();
        assert_eq!(c.fc_peer.unwrap().port(), 0);
        let c = udp("fc_peer = \"[::1]:5760\"").unwrap();
        assert!(c.fc_peer.unwrap().is_ipv6());
        // Not meaningful for a single-peer endpoint.
        assert!(error_of(replaced(
            "fc = \"tcp://127.0.0.1:5760\"",
            "fc = \"tcp://127.0.0.1:5760\"\nfc_peer = \"127.0.0.1:5760\""
        ))
        .contains("applies only to a udp://"));
    }

    #[test]
    fn audit_settings_are_validated() {
        assert!(error_of(replaced(
            "dir = \"audit\"",
            "dir = \"audit\"\nmax_file_bytes = 10"
        ))
        .contains("max_file_bytes"));
        assert!(error_of(replaced(
            "dir = \"audit\"",
            "dir = \"audit\"\nmax_files = 0"
        ))
        .contains("max_files"));
        assert!(error_of(replaced(
            "dir = \"audit\"",
            "dir = \"audit\"\nmax_files = 4000000000"
        ))
        .contains("max_files"));
        assert!(error_of(replaced("dir = \"audit\"", "dir = \"\"")).contains("dir"));
        assert!(error_of(with("[log]\nlevel = \"shout\"")).contains("level"));
        let c = with("[log]\nlevel = \"debug\"").unwrap();
        assert_eq!(c.log_level, Level::Debug);
    }

    #[test]
    fn missing_file_is_a_clear_error() {
        let e = Config::load(Path::new("/nonexistent/mavguard.toml")).unwrap_err();
        assert!(e.0.contains("cannot read"));
    }
}
