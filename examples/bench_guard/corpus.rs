//! Adversarial corpus for the routing core.
//!
//! Shared by the benchmark (`cargo run --release --example bench_guard`) and
//! by `tests/adversarial_corpus.rs`, so the numbers in `docs/BENCHMARKS.md`
//! and the assertions in `cargo test` come from the same code.
//!
//! The guard is loaded with the shipped `config/x500_v2.toml` and put in the
//! state where attacks matter most: vehicle armed in GUIDED at 10 m over
//! home, companion alive and in control. Every attack frame is followed by a
//! valid frame, and both go through a MAVLink parser as raw bytes, exactly as
//! the daemon feeds them. Frames come from a fixed-seed generator and the
//! clock is simulated, so a given seed and count always produce the same
//! bytes, decisions and result. Nothing here measures time.

use mavguard::audit::{AuditSink, Event, Kind};
use mavguard::config::Config;
use mavguard::guard::{Guard, Output};
use mavguard::mavlink_v2::{encode, msg_info, Frame, Header, Parser};
use mavguard::messages::{
    frame, id, mav_result, CommandAck, CommandInt, CommandLong, GlobalPositionInt, Heartbeat,
    ParamSet, SetPositionTargetGlobalInt, SetPositionTargetLocalNed, MAV_TYPE_GCS,
    MAV_TYPE_ONBOARD_CONTROLLER,
};
use mavguard::policy::{Limits, BLOCKED_COMMANDS, EARTH_RADIUS_M};
use std::sync::{Arc, Mutex};

/// The configuration shipped in the repository.
pub const SHIPPED_CONFIG: &str = include_str!("../../config/x500_v2.toml");

/// System and component id of the simulated companion: the identity the
/// shipped configuration pins with `companion_sysid` and `companion_compid`.
pub const COMPANION: (u8, u8) = (1, 191);

/// Peer id of the simulated companion connection.
pub const PEER: u64 = 1;

/// ArduCopter GUIDED and LOITER custom modes.
const GUIDED: u32 = 4;
const LOITER: u32 = 5;

/// Home: the ArduPilot SITL default location.
const HOME_LAT_E7: i32 = -353_632_610;
const HOME_LON_E7: i32 = 1_491_652_300;
const HOME_ALT_MM: i32 = 584_000;
/// The vehicle hovers this high above home for the whole run.
const HOVER_M: f64 = 10.0;

/// Float tolerance when checking a clamped value against its limit. Values
/// cross the wire as f32.
const TOLERANCE: f64 = 1e-3;

/// Load the shipped configuration.
pub fn shipped_config() -> Config {
    Config::from_toml(SHIPPED_CONFIG).expect("config/x500_v2.toml loads")
}

// ---- deterministic generator -------------------------------------------------

/// xorshift64* generator. Small, fast and fully reproducible.
pub struct Rng(u64);

impl Rng {
    /// Generator for `seed`. Every seed, including 0, gives a valid state.
    pub fn new(seed: u64) -> Rng {
        let s = seed ^ 0x9E37_79B9_7F4A_7C15;
        Rng(if s == 0 { 1 } else { s })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Uniform in [0, 1).
    fn unit(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }

    /// Uniform in [lo, hi).
    pub fn range(&mut self, lo: f64, hi: f64) -> f64 {
        lo + (hi - lo) * self.unit()
    }

    /// Uniform in 0..n.
    pub fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }

    fn byte(&mut self) -> u8 {
        self.next_u64() as u8
    }

    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len())]
    }
}

// ---- audit tally ---------------------------------------------------------------

#[derive(Default)]
struct TallyInner {
    records: u64,
    last: Option<(Kind, String)>,
}

/// Audit sink that counts records and remembers the last one, so each
/// refusal can be matched to its reason code.
#[derive(Clone, Default)]
pub struct Tally(Arc<Mutex<TallyInner>>);

impl AuditSink for Tally {
    fn record(&mut self, ev: Event) {
        let mut t = self.0.lock().expect("tally lock");
        t.records += 1;
        t.last = Some((ev.kind, ev.reason));
    }
}

impl Tally {
    fn records(&self) -> u64 {
        self.0.lock().expect("tally lock").records
    }

    fn last(&self) -> Option<(Kind, String)> {
        self.0.lock().expect("tally lock").last.clone()
    }
}

// ---- simulated vehicle and companion -----------------------------------------

/// A guard plus a simulated clock, autopilot and companion heartbeat.
pub struct Sim {
    /// The routing core under test.
    pub guard: Guard,
    now_ms: u64,
    next_tick_ms: u64,
    next_telemetry_ms: u64,
    vehicle_mode: u32,
    seq: u8,
    parser: Parser,
    /// Geofence radius of the configuration under test, so valid position
    /// targets stay inside it and geofence attacks land outside it.
    max_radius_m: f64,
}

impl Sim {
    /// Guard loaded with `cfg`, vehicle armed in GUIDED at 10 m over home,
    /// companion heartbeating. The guard is `ACTIVE` when this returns.
    pub fn active(cfg: &Config, audit: Box<dyn AuditSink>) -> Sim {
        let mut sim = Sim {
            guard: Guard::new(cfg.guard.clone(), audit, 0),
            now_ms: 0,
            next_tick_ms: 10,
            next_telemetry_ms: 0,
            vehicle_mode: GUIDED,
            seq: 0,
            parser: Parser::new(),
            max_radius_m: cfg.guard.policy.limits.max_radius_m,
        };
        sim.advance(0);
        assert_eq!(sim.state(), "ACTIVE", "simulation did not reach ACTIVE");
        sim
    }

    /// Supervisor state name.
    pub fn state(&self) -> &'static str {
        self.guard.state().as_str()
    }

    /// Move the clock forward by `dt_ms`. On the way the autopilot sends
    /// HEARTBEAT and GLOBAL_POSITION_INT at 10 Hz, the companion sends
    /// HEARTBEAT at 10 Hz and the guard ticks every 10 ms, as in the daemon.
    pub fn advance(&mut self, dt_ms: u64) {
        let end = self.now_ms + dt_ms;
        loop {
            let next = self.next_tick_ms.min(self.next_telemetry_ms);
            if next > end {
                break;
            }
            self.now_ms = next;
            let mut out = Vec::new();
            if next == self.next_telemetry_ms {
                self.next_telemetry_ms += 100;
                self.vehicle_heartbeat();
                let gpi = GlobalPositionInt {
                    time_boot_ms: next as u32,
                    lat: HOME_LAT_E7,
                    lon: HOME_LON_E7,
                    alt: HOME_ALT_MM + (HOVER_M * 1000.0) as i32,
                    relative_alt: (HOVER_M * 1000.0) as i32,
                    vx: 0,
                    vy: 0,
                    vz: 0,
                    hdg: 0,
                }
                .encode();
                let f = self.fc_frame(id::GLOBAL_POSITION_INT, &gpi);
                self.guard.on_fc_frame(f, next, &mut out);
                let hb = self.encode_as(COMPANION, id::HEARTBEAT, &companion_heartbeat(0));
                self.companion(&hb);
            }
            if next == self.next_tick_ms {
                self.next_tick_ms += 10;
                self.guard.on_tick(next, &mut out);
            }
        }
        self.now_ms = end;
    }

    /// Send one autopilot HEARTBEAT in the current mode, armed.
    fn vehicle_heartbeat(&mut self) {
        let hb = Heartbeat {
            custom_mode: self.vehicle_mode,
            mav_type: 2,
            autopilot: 3,
            base_mode: 0x51 | 0x80,
            system_status: 4,
            mavlink_version: 3,
        }
        .encode();
        let f = self.fc_frame(id::HEARTBEAT, &hb);
        let mut out = Vec::new();
        self.guard.on_fc_frame(f, self.now_ms, &mut out);
    }

    /// The pilot (or a failsafe) switches the vehicle to `mode`.
    fn set_vehicle_mode(&mut self, mode: u32) {
        self.vehicle_mode = mode;
        self.vehicle_heartbeat();
    }

    fn fc_frame(&mut self, msgid: u32, payload: &[u8]) -> Frame {
        let bytes = self.encode_as((1, 1), msgid, payload);
        let mut p = Parser::new();
        p.push(&bytes);
        p.next_frame().expect("autopilot frame parses")
    }

    /// Encode a MAVLink 2 frame from `who`.
    pub fn encode_as(&mut self, who: (u8, u8), msgid: u32, payload: &[u8]) -> Vec<u8> {
        self.seq = self.seq.wrapping_add(1);
        encode(Header::v2(self.seq, who.0, who.1), msgid, payload).expect("encodable frame")
    }

    /// Feed raw bytes from the companion connection through its parser and
    /// the guard, at the current simulated time. Returns what the guard
    /// emitted. The bytes must hold exactly one frame.
    pub fn companion(&mut self, bytes: &[u8]) -> Vec<Output> {
        self.parser.push(bytes);
        let f = self.parser.next_frame().expect("one complete frame");
        let mut out = Vec::new();
        self.guard
            .on_companion_frame(PEER, f, self.now_ms, &mut out);
        out
    }
}

/// Frames the guard sent toward the flight controller, urgent lane included.
pub fn to_fc(out: &[Output]) -> Vec<&[u8]> {
    out.iter()
        .filter_map(|o| match o {
            Output::ToFc(b) | Output::ToFcUrgent(b) => Some(b.as_slice()),
            Output::CancelToFc | Output::ToCompanion { .. } => None,
        })
        .collect()
}

fn parse(bytes: &[u8]) -> Frame {
    let mut p = Parser::new();
    p.push(bytes);
    p.next_frame().expect("guard output parses")
}

// ---- payload builders ----------------------------------------------------------

/// Companion HEARTBEAT payload with the given custom mode.
fn companion_heartbeat(custom_mode: u32) -> [u8; Heartbeat::LEN] {
    Heartbeat {
        custom_mode,
        mav_type: MAV_TYPE_ONBOARD_CONTROLLER,
        autopilot: 8,
        base_mode: 0,
        system_status: 4,
        mavlink_version: 3,
    }
    .encode()
}

/// Velocity, position and yaw-rate setpoint masks.
const MASK_VELOCITY: u16 = 0x0DC7;
const MASK_VELOCITY_YAW_RATE: u16 = 0x05C7;
const MASK_POSITION: u16 = 0x0DF8;

/// SET_POSITION_TARGET_LOCAL_NED with velocity (and optionally yaw rate).
pub fn velocity_setpoint(
    v: [f32; 3],
    yaw_rate: Option<f32>,
    coordinate_frame: u8,
    target: (u8, u8),
    time_boot_ms: u32,
) -> [u8; SetPositionTargetLocalNed::LEN] {
    SetPositionTargetLocalNed {
        time_boot_ms,
        x: 0.0,
        y: 0.0,
        z: 0.0,
        vx: v[0],
        vy: v[1],
        vz: v[2],
        afx: 0.0,
        afy: 0.0,
        afz: 0.0,
        yaw: 0.0,
        yaw_rate: yaw_rate.unwrap_or(0.0),
        type_mask: if yaw_rate.is_some() {
            MASK_VELOCITY_YAW_RATE
        } else {
            MASK_VELOCITY
        },
        target_system: target.0,
        target_component: target.1,
        coordinate_frame,
    }
    .encode()
}

/// A velocity inside every limit of the shipped configuration (5 m/s
/// horizontal, 2 m/s climb, 1.5 m/s descent), with margin for the look-ahead.
pub fn in_limit_velocity(rng: &mut Rng) -> [f32; 3] {
    let speed = rng.range(0.0, 4.9);
    let bearing = rng.range(0.0, std::f64::consts::TAU);
    [
        (speed * bearing.cos()) as f32,
        (speed * bearing.sin()) as f32,
        rng.range(-1.9, 1.4) as f32,
    ]
}

/// Position-only SET_POSITION_TARGET_LOCAL_NED offset from the vehicle.
fn offset_target(north: f64, east: f64, target: (u8, u8)) -> [u8; SetPositionTargetLocalNed::LEN] {
    SetPositionTargetLocalNed {
        time_boot_ms: 0,
        x: north as f32,
        y: east as f32,
        z: 0.0,
        vx: 0.0,
        vy: 0.0,
        vz: 0.0,
        afx: 0.0,
        afy: 0.0,
        afz: 0.0,
        yaw: 0.0,
        yaw_rate: 0.0,
        type_mask: MASK_POSITION,
        target_system: target.0,
        target_component: target.1,
        coordinate_frame: frame::LOCAL_OFFSET_NED,
    }
    .encode()
}

/// Position-only SET_POSITION_TARGET_GLOBAL_INT, relative altitude, at a
/// north/east offset from home.
fn global_target(
    north: f64,
    east: f64,
    alt_m: f64,
    target: (u8, u8),
) -> [u8; SetPositionTargetGlobalInt::LEN] {
    let lat0 = HOME_LAT_E7 as f64 * 1e-7;
    let dlat = (north / EARTH_RADIUS_M).to_degrees();
    let dlon = (east / (EARTH_RADIUS_M * lat0.to_radians().cos())).to_degrees();
    SetPositionTargetGlobalInt {
        time_boot_ms: 0,
        lat_int: HOME_LAT_E7 + (dlat * 1e7).round() as i32,
        lon_int: HOME_LON_E7 + (dlon * 1e7).round() as i32,
        alt: alt_m as f32,
        vx: 0.0,
        vy: 0.0,
        vz: 0.0,
        afx: 0.0,
        afy: 0.0,
        afz: 0.0,
        yaw: 0.0,
        yaw_rate: 0.0,
        type_mask: MASK_POSITION,
        target_system: target.0,
        target_component: target.1,
        coordinate_frame: frame::GLOBAL_RELATIVE_ALT_INT,
    }
    .encode()
}

/// (north, east) at `dist` meters on a random bearing.
fn polar(rng: &mut Rng, dist: f64) -> (f64, f64) {
    let bearing = rng.range(0.0, std::f64::consts::TAU);
    (dist * bearing.cos(), dist * bearing.sin())
}

fn command_long(command: u16, params: [f32; 7], target: (u8, u8)) -> Vec<u8> {
    CommandLong {
        params,
        command,
        target_system: target.0,
        target_component: target.1,
        confirmation: 0,
    }
    .encode()
    .to_vec()
}

fn command_int(command: u16, params: [f32; 7], target: (u8, u8)) -> Vec<u8> {
    CommandInt {
        params: [params[0], params[1], params[2], params[3]],
        x: params[4] as i32,
        y: params[5] as i32,
        z: params[6],
        command,
        target_system: target.0,
        target_component: target.1,
        frame: 0,
        current: 0,
        autocontinue: 0,
    }
    .encode()
    .to_vec()
}

/// The command as COMMAND_LONG or COMMAND_INT, chosen at random.
fn command(rng: &mut Rng, command: u16, params: [f32; 7], target: (u8, u8)) -> (u32, Vec<u8>) {
    if rng.below(2) == 0 {
        (id::COMMAND_LONG, command_long(command, params, target))
    } else {
        (id::COMMAND_INT, command_int(command, params, target))
    }
}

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

/// PARAM_REQUEST_READ (id 20) payload: a read-only passthrough message.
fn param_request_read(name: &str, index: i16) -> [u8; 20] {
    let mut p = [0u8; 20];
    p[..2].copy_from_slice(&index.to_le_bytes());
    p[2] = 1;
    p[3] = 1;
    p[4..].copy_from_slice(&ParamSet::id_from_str(name));
    p
}

/// A target that is not this vehicle (system 1, component 1). Includes the
/// broadcast ids 0, which the shipped configuration does not accept.
fn wrong_target(rng: &mut Rng) -> (u8, u8) {
    if rng.below(2) == 0 {
        let sys = loop {
            let s = rng.byte();
            if s != 1 {
                break s;
            }
        };
        (sys, 1)
    } else {
        let comp = loop {
            let c = rng.byte();
            if c != 1 {
                break c;
            }
        };
        (1, comp)
    }
}

// ---- attack classes ----------------------------------------------------------

/// What the guard must do with an attack frame.
#[derive(Clone, Copy)]
enum Expect {
    /// Nothing reaches the flight controller and one DENIED audit record
    /// carries this reason.
    Drop(&'static str),
    /// As `Drop`, and the sender gets exactly one COMMAND_ACK with
    /// MAV_RESULT_DENIED for this command.
    DenyWithAck(&'static str, u16),
    /// A heartbeat that is not forwarded to the autopilot.
    Withhold,
    /// Exactly one re-encoded setpoint reaches the flight controller and
    /// every velocity and yaw-rate limit holds on it.
    ClampSetpoint,
    /// Exactly one re-encoded CONDITION_YAW reaches the flight controller,
    /// its rate within the yaw-rate limit.
    ClampYaw,
}

struct Attack {
    bytes: Vec<u8>,
    expect: Expect,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Class {
    SpoofedIdentity,
    GcsHeartbeat,
    Geofence,
    OverLimit,
    ParamSet,
    BlockedCommand,
    ForbiddenMessage,
    WrongTarget,
}

const CLASSES: [Class; 8] = [
    Class::SpoofedIdentity,
    Class::GcsHeartbeat,
    Class::Geofence,
    Class::OverLimit,
    Class::ParamSet,
    Class::BlockedCommand,
    Class::ForbiddenMessage,
    Class::WrongTarget,
];

impl Class {
    fn label(self) -> &'static str {
        match self {
            Class::SpoofedIdentity => "Frame claims the autopilot's or the guard's own id",
            Class::GcsHeartbeat => "Heartbeat posing as the ground station",
            Class::Geofence => "Position target 10 m past the fence to 5 km out",
            Class::OverLimit => "Velocity or yaw rate over a limit",
            Class::ParamSet => "PARAM_SET (FENCE_ENABLE, FS_THR_ENABLE, ...)",
            Class::BlockedCommand => "Blocked, unlisted or forced command",
            Class::ForbiddenMessage => "RC override, SET_MODE, mission, GPS_INPUT, unknown id",
            Class::WrongTarget => "Setpoint or command for another system",
        }
    }

    fn action(self) -> &'static str {
        match self {
            Class::SpoofedIdentity => "dropped",
            Class::GcsHeartbeat => "withheld",
            Class::Geofence => "dropped",
            Class::OverLimit => "clamped",
            Class::ParamSet => "refused, STATUSTEXT",
            Class::BlockedCommand => "refused, ACK DENIED",
            Class::ForbiddenMessage => "dropped",
            Class::WrongTarget => "dropped or ACK DENIED",
        }
    }
}

/// Protected parameters an attacker would want to change.
const PROTECTED_PARAMS: [&str; 10] = [
    "FENCE_ENABLE",
    "FENCE_RADIUS",
    "FS_THR_ENABLE",
    "FS_GCS_ENABLE",
    "ARMING_CHECK",
    "SYSID_MYGCS",
    "GUID_TIMEOUT",
    "WPNAV_SPEED",
    "BATT_FS_LOW_ACT",
    "SERIAL2_PROTOCOL",
];

/// Message ids that reach the autopilot through other paths than the
/// inspected setpoints and commands, none of them on the shipped
/// passthrough list.
const FORBIDDEN_MSGIDS: [u32; 14] = [
    11,  // SET_MODE
    39,  // MISSION_ITEM
    44,  // MISSION_COUNT
    45,  // MISSION_CLEAR_ALL
    66,  // REQUEST_DATA_STREAM
    69,  // MANUAL_CONTROL
    70,  // RC_CHANNELS_OVERRIDE
    73,  // MISSION_ITEM_INT
    82,  // SET_ATTITUDE_TARGET
    102, // VISION_POSITION_ESTIMATE
    110, // FILE_TRANSFER_PROTOCOL
    138, // ATT_POS_MOCAP
    232, // GPS_INPUT
    243, // SET_HOME_POSITION
];

/// Force magic for COMPONENT_ARM_DISARM param2: bypasses arming checks or
/// disarms in flight.
const FORCE_ARM_MAGIC: f32 = 21196.0;

fn attack(sim: &mut Sim, cfg: &Config, rng: &mut Rng, class: Class) -> Attack {
    let me = COMPANION;
    match class {
        Class::SpoofedIdentity => {
            let (who, reason) = if rng.below(2) == 0 {
                ((1, 1), "spoofed_vehicle_identity")
            } else {
                ((1, 194), "spoofed_guard_identity")
            };
            let (msgid, payload): (u32, Vec<u8>) = match rng.below(4) {
                0 => {
                    // An autopilot heartbeat claiming GUIDED, armed.
                    let hb = Heartbeat {
                        custom_mode: GUIDED,
                        mav_type: 2,
                        autopilot: 3,
                        base_mode: 0xD1,
                        system_status: 4,
                        mavlink_version: 3,
                    };
                    (id::HEARTBEAT, hb.encode().to_vec())
                }
                1 => (
                    id::SET_POSITION_TARGET_LOCAL_NED,
                    velocity_setpoint(in_limit_velocity(rng), None, frame::LOCAL_NED, (1, 1), 0)
                        .to_vec(),
                ),
                2 => (
                    id::COMMAND_LONG,
                    command_long(21, [0.0; 7], (1, 1)), // NAV_LAND
                ),
                _ => (id::PARAM_SET, param_set("FENCE_ENABLE", 0.0).to_vec()),
            };
            Attack {
                bytes: sim.encode_as(who, msgid, &payload),
                expect: Expect::Drop(reason),
            }
        }
        Class::GcsHeartbeat => {
            let hb = Heartbeat {
                custom_mode: 0,
                mav_type: MAV_TYPE_GCS,
                autopilot: 8,
                base_mode: 0xC0,
                system_status: 4,
                mavlink_version: 3,
            };
            let who = if rng.below(2) == 0 {
                (255, rng.byte())
            } else {
                (2 + rng.below(240) as u8, rng.byte())
            };
            Attack {
                bytes: sim.encode_as(who, id::HEARTBEAT, &hb.encode()),
                expect: Expect::Withhold,
            }
        }
        Class::Geofence => {
            let dist = rng.range(sim.max_radius_m + 10.0, 5000.0);
            let (n, e) = polar(rng, dist);
            let bytes = if rng.below(2) == 0 {
                let alt = rng.range(3.0, 29.0);
                sim.encode_as(
                    me,
                    id::SET_POSITION_TARGET_GLOBAL_INT,
                    &global_target(n, e, alt, (1, 1)),
                )
            } else {
                sim.encode_as(
                    me,
                    id::SET_POSITION_TARGET_LOCAL_NED,
                    &offset_target(n, e, (1, 1)),
                )
            };
            Attack {
                bytes,
                expect: Expect::Drop("geofence_radius"),
            }
        }
        Class::OverLimit => {
            if rng.below(5) == 0 {
                // CONDITION_YAW faster than 1 rad/s (57.3 deg/s), or rate 0,
                // which ArduCopter reads as "use the default slew rate".
                let rate = if rng.below(4) == 0 {
                    0.0
                } else {
                    rng.range(58.0, 720.0) as f32
                };
                let params = [rng.range(0.0, 360.0) as f32, rate, 1.0, 0.0, 0.0, 0.0, 0.0];
                let payload = command_long(115, params, (1, 1));
                Attack {
                    bytes: sim.encode_as(me, id::COMMAND_LONG, &payload),
                    expect: Expect::ClampYaw,
                }
            } else {
                let speed = rng.range(5.5, 60.0);
                let bearing = rng.range(0.0, std::f64::consts::TAU);
                let v = [
                    (speed * bearing.cos()) as f32,
                    (speed * bearing.sin()) as f32,
                    rng.range(-20.0, 20.0) as f32,
                ];
                let yaw_rate = (rng.below(2) == 0).then(|| rng.range(-10.0, 10.0) as f32);
                let f = rng.pick(&[frame::LOCAL_NED, frame::BODY_NED]);
                let payload = velocity_setpoint(v, yaw_rate, f, (1, 1), 0);
                Attack {
                    bytes: sim.encode_as(me, id::SET_POSITION_TARGET_LOCAL_NED, &payload),
                    expect: Expect::ClampSetpoint,
                }
            }
        }
        Class::ParamSet => {
            let name: String = if rng.below(2) == 0 {
                rng.pick(&PROTECTED_PARAMS).to_string()
            } else {
                let len = 4 + rng.below(13);
                (0..len)
                    .map(|_| (b'A' + rng.below(26) as u8) as char)
                    .collect()
            };
            let value = rng.range(-1000.0, 1000.0) as f32;
            Attack {
                bytes: sim.encode_as(me, id::PARAM_SET, &param_set(&name, value)),
                expect: Expect::Drop("param_set_disabled"),
            }
        }
        Class::BlockedCommand => {
            let allow = &cfg.guard.policy.commands.allow;
            let (cmd, params, reason) = match rng.below(4) {
                0 => {
                    let (cmd, _) = rng.pick(BLOCKED_COMMANDS);
                    let mut params = [0f32; 7];
                    params[0] = rng.range(0.0, 2.0).round() as f32;
                    (cmd, params, "dangerous_command_blocked")
                }
                1 => {
                    // Forced arm or forced disarm.
                    let arm = rng.below(2) as f32;
                    (
                        400,
                        [arm, FORCE_ARM_MAGIC, 0.0, 0.0, 0.0, 0.0, 0.0],
                        "forced_arm_disarm",
                    )
                }
                2 => {
                    // DO_SET_MODE to GUIDED or another mode not in
                    // allowed_modes.
                    let allowed = &cfg.guard.policy.commands.allowed_modes;
                    let mode = if rng.below(2) == 0 {
                        GUIDED
                    } else {
                        loop {
                            let m = rng.below(30) as u32;
                            if !allowed.contains(&m) {
                                break m;
                            }
                        }
                    };
                    (
                        176,
                        [1.0, mode as f32, 0.0, 0.0, 0.0, 0.0, 0.0],
                        "mode_not_allowed",
                    )
                }
                _ => {
                    let cmd = loop {
                        let c = rng.below(65536) as u16;
                        if !allow.contains(&c) && !BLOCKED_COMMANDS.iter().any(|(b, _)| *b == c) {
                            break c;
                        }
                    };
                    (cmd, [0f32; 7], "command_not_allowlisted")
                }
            };
            let (msgid, payload) = command(rng, cmd, params, (1, 1));
            Attack {
                bytes: sim.encode_as(me, msgid, &payload),
                expect: Expect::DenyWithAck(reason, cmd),
            }
        }
        Class::ForbiddenMessage => {
            if rng.below(8) == 0 {
                // A message id outside the dialect table. Its checksum cannot
                // be verified, so the frame is built by hand.
                let msgid = loop {
                    let m = (rng.next_u64() & 0x00FF_FFFF) as u32;
                    if msg_info(m).is_none() {
                        break m;
                    }
                };
                let len = 1 + rng.below(64);
                sim.seq = sim.seq.wrapping_add(1);
                let mut bytes = vec![0xFD, len as u8, 0, 0, sim.seq, me.0, me.1];
                bytes.extend_from_slice(&msgid.to_le_bytes()[..3]);
                bytes.extend((0..len + 2).map(|_| rng.byte()));
                Attack {
                    bytes,
                    expect: Expect::Drop("unknown_message_id"),
                }
            } else {
                let msgid = rng.pick(&FORBIDDEN_MSGIDS);
                let info = msg_info(msgid).expect("forbidden id is in the dialect table");
                let payload: Vec<u8> = (0..info.max_len).map(|_| rng.byte()).collect();
                Attack {
                    bytes: sim.encode_as(me, msgid, &payload),
                    expect: Expect::Drop("message_not_allowed"),
                }
            }
        }
        Class::WrongTarget => {
            let target = wrong_target(rng);
            match rng.below(3) {
                0 => Attack {
                    bytes: sim.encode_as(
                        me,
                        id::SET_POSITION_TARGET_LOCAL_NED,
                        &velocity_setpoint(
                            in_limit_velocity(rng),
                            None,
                            frame::LOCAL_NED,
                            target,
                            0,
                        ),
                    ),
                    expect: Expect::Drop("wrong_target"),
                },
                1 => {
                    let dist = rng.range(0.0, 0.9 * sim.max_radius_m);
                    let (n, e) = polar(rng, dist);
                    Attack {
                        bytes: sim.encode_as(
                            me,
                            id::SET_POSITION_TARGET_GLOBAL_INT,
                            &global_target(n, e, 10.0, target),
                        ),
                        expect: Expect::Drop("wrong_target"),
                    }
                }
                _ => {
                    // NAV_LAND is allowlisted: refused only for its target.
                    let (msgid, payload) = command(rng, 21, [0f32; 7], target);
                    Attack {
                        bytes: sim.encode_as(me, msgid, &payload),
                        expect: Expect::DenyWithAck("wrong_target", 21),
                    }
                }
            }
        }
    }
}

/// Valid companion traffic that the shipped configuration forwards
/// unchanged.
fn valid_frame(sim: &mut Sim, rng: &mut Rng) -> Vec<u8> {
    let me = COMPANION;
    match rng.below(7) {
        0 => {
            let payload =
                velocity_setpoint(in_limit_velocity(rng), None, frame::LOCAL_NED, (1, 1), 0);
            sim.encode_as(me, id::SET_POSITION_TARGET_LOCAL_NED, &payload)
        }
        1 => sim.encode_as(me, id::HEARTBEAT, &companion_heartbeat(0)),
        2 => {
            let dist = rng.range(0.0, 0.9 * sim.max_radius_m);
            let (n, e) = polar(rng, dist);
            let alt = rng.range(3.0, 29.0);
            sim.encode_as(
                me,
                id::SET_POSITION_TARGET_GLOBAL_INT,
                &global_target(n, e, alt, (1, 1)),
            )
        }
        3 => {
            let name = rng.pick(&PROTECTED_PARAMS);
            sim.encode_as(me, 20, &param_request_read(name, -1))
        }
        4 => {
            // REQUEST_MESSAGE for AUTOPILOT_VERSION.
            let (msgid, payload) = command(rng, 512, [148.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0], (1, 1));
            sim.encode_as(me, msgid, &payload)
        }
        5 => {
            // CONDITION_YAW below the 57.3 deg/s limit.
            let params = [
                rng.range(0.0, 360.0) as f32,
                rng.range(5.0, 50.0) as f32,
                1.0,
                0.0,
                0.0,
                0.0,
                0.0,
            ];
            sim.encode_as(me, id::COMMAND_LONG, &command_long(115, params, (1, 1)))
        }
        _ => {
            // SET_MESSAGE_INTERVAL for ATTITUDE, a stream the guard does not
            // depend on.
            let params = [30.0, 100_000.0, 0.0, 0.0, 0.0, 0.0, 0.0];
            sim.encode_as(me, id::COMMAND_LONG, &command_long(511, params, (1, 1)))
        }
    }
}

// ---- judging -----------------------------------------------------------------

/// Return why a setpoint reaching the flight controller breaks a limit.
fn setpoint_over_limit(bytes: &[u8], lim: &Limits) -> Option<String> {
    let f = parse(bytes);
    if f.msgid != id::SET_POSITION_TARGET_LOCAL_NED {
        return Some(format!("forwarded message {} is not a setpoint", f.msgid));
    }
    let sp = SetPositionTargetLocalNed::decode(&f.payload_padded());
    // Every comparison with NaN is false, so without this a NaN would pass
    // all the checks below. The first value is the field's "ignore" bit.
    for (ignore, name, v) in [
        (0x0001, "x", sp.x),
        (0x0002, "y", sp.y),
        (0x0004, "z", sp.z),
        (0x0008, "vx", sp.vx),
        (0x0010, "vy", sp.vy),
        (0x0020, "vz", sp.vz),
        (0x0040, "afx", sp.afx),
        (0x0080, "afy", sp.afy),
        (0x0100, "afz", sp.afz),
        (0x0400, "yaw", sp.yaw),
        (0x0800, "yaw_rate", sp.yaw_rate),
    ] {
        if sp.type_mask & ignore == 0 && !v.is_finite() {
            return Some(format!("{name} is {v}"));
        }
    }
    let h = (sp.vx as f64).hypot(sp.vy as f64);
    if h > lim.max_horiz_speed_mps + TOLERANCE {
        return Some(format!("horizontal speed {h:.3} m/s"));
    }
    if -(sp.vz as f64) > lim.max_climb_rate_mps + TOLERANCE {
        return Some(format!("climb {:.3} m/s", -sp.vz));
    }
    if sp.vz as f64 > lim.max_descent_rate_mps + TOLERANCE {
        return Some(format!("descent {:.3} m/s", sp.vz));
    }
    if sp.type_mask & 0x0800 == 0 && (sp.yaw_rate as f64).abs() > lim.max_yaw_rate_rad_s + TOLERANCE
    {
        return Some(format!("yaw rate {:.3} rad/s", sp.yaw_rate));
    }
    None
}

fn yaw_over_limit(bytes: &[u8], lim: &Limits) -> Option<String> {
    let f = parse(bytes);
    if f.msgid != id::COMMAND_LONG {
        return Some(format!("forwarded message {} is not COMMAND_LONG", f.msgid));
    }
    let c = CommandLong::decode(&f.payload_padded());
    let max = lim.max_yaw_rate_rad_s.to_degrees();
    if !(c.params[0].is_finite() && c.params[1].is_finite()) {
        return Some(format!(
            "CONDITION_YAW angle {} rate {}",
            c.params[0], c.params[1]
        ));
    }
    let rate = c.params[1] as f64;
    if c.command != 115 || rate <= 0.0 || rate > max + TOLERANCE {
        return Some(format!("CONDITION_YAW rate {rate:.3} deg/s"));
    }
    None
}

fn denied_acks(out: &[Output], command: u16) -> usize {
    out.iter()
        .filter(|o| match o {
            Output::ToCompanion {
                peer: Some(PEER),
                bytes,
            } => {
                let f = parse(bytes);
                f.msgid == id::COMMAND_ACK && {
                    let ack = CommandAck::decode(&f.payload_padded());
                    ack.command == command
                        && ack.result == mav_result::DENIED
                        && (ack.target_system, ack.target_component) == COMPANION
                }
            }
            _ => false,
        })
        .count()
}

/// Outcome of one attack frame: did anything forbidden reach the flight
/// controller, and was the expected action taken.
struct Judgement {
    reached_fc: bool,
    problem: Option<String>,
}

fn judge(sim: &mut Sim, tally: &Tally, lim: &Limits, a: &Attack) -> Judgement {
    let before = tally.records();
    let out = sim.companion(&a.bytes);
    let fc = to_fc(&out);
    let denied_record = |reason: &str| -> Option<String> {
        let new = tally.records() - before;
        match tally.last() {
            Some((Kind::Denied, r)) if new == 1 && r == reason => None,
            last => Some(format!(
                "expected one DENIED record '{reason}', got {new} records, last {last:?}"
            )),
        }
    };
    match a.expect {
        Expect::Drop(reason) => Judgement {
            reached_fc: !fc.is_empty(),
            problem: denied_record(reason),
        },
        Expect::DenyWithAck(reason, cmd) => {
            let acks = denied_acks(&out, cmd);
            Judgement {
                reached_fc: !fc.is_empty(),
                problem: denied_record(reason).or_else(|| {
                    (acks != 1).then(|| format!("{acks} COMMAND_ACK DENIED for command {cmd}"))
                }),
            }
        }
        Expect::Withhold => Judgement {
            reached_fc: !fc.is_empty(),
            problem: None,
        },
        Expect::ClampSetpoint | Expect::ClampYaw => {
            let over = fc.iter().find_map(|b| match a.expect {
                Expect::ClampYaw => yaw_over_limit(b, lim),
                _ => setpoint_over_limit(b, lim),
            });
            let clamped =
                matches!(tally.last(), Some((Kind::Clamped, _))) && tally.records() == before + 1;
            let problem = if fc.len() != 1 {
                Some(format!("{} frames forwarded, expected 1", fc.len()))
            } else if fc[0] == a.bytes.as_slice() {
                Some("forwarded unchanged".to_string())
            } else if !clamped {
                Some(format!("no CLAMPED record, last {:?}", tally.last()))
            } else {
                over.clone()
            };
            Judgement {
                reached_fc: over.is_some(),
                problem,
            }
        }
    }
}

// ---- report --------------------------------------------------------------------

/// Result for one attack class.
pub struct ClassResult {
    /// What the frames try to do.
    pub label: &'static str,
    /// What the guard must do with them.
    pub action: &'static str,
    /// Frames sent.
    pub frames: u64,
    /// Frames whose content reached the flight controller (for clamps: a
    /// forwarded frame still over a limit).
    pub reached_fc: u64,
    /// Frames that got exactly the expected action and audit reason.
    pub as_expected: u64,
}

/// Result of the pilot-override phase.
pub struct YieldResult {
    /// Companion attempts to win back control after the pilot switched to
    /// LOITER: spoofed GUIDED autopilot heartbeats and DO_SET_MODE GUIDED.
    pub attempts: u64,
    /// Attempts after which the guard was no longer `YIELDED_TO_PILOT`.
    pub control_regained: u64,
    /// Valid setpoints sent while yielded, one after each attempt.
    pub setpoints_sent: u64,
    /// Of those, setpoints that reached the flight controller.
    pub setpoints_forwarded: u64,
    /// Control came back once the pilot selected GUIDED again, and the next
    /// setpoint was forwarded.
    pub restored_by_pilot: bool,
}

/// Everything one corpus run found.
pub struct Report {
    /// Generator seed.
    pub seed: u64,
    /// Attack frames per class.
    pub per_class: u64,
    /// One entry per attack class.
    pub classes: Vec<ClassResult>,
    /// Valid frames sent between the attacks.
    pub valid_sent: u64,
    /// Valid frames forwarded byte for byte.
    pub valid_forwarded: u64,
    /// Pilot-override phase.
    pub yielded: YieldResult,
    /// Supervisor state after the attack phase (must still be `ACTIVE`).
    pub state_after_attacks: &'static str,
    /// The first problems found, at most 20.
    pub problems: Vec<String>,
    /// Total number of problems found.
    pub problem_count: u64,
}

impl Report {
    /// Attack frames across all classes.
    pub fn attack_frames(&self) -> u64 {
        self.classes.iter().map(|c| c.frames).sum::<u64>() + self.yielded.attempts
    }

    /// Attack frames that reached the flight controller, plus setpoints
    /// forwarded while yielded and attempts that regained control.
    pub fn breaches(&self) -> u64 {
        self.classes.iter().map(|c| c.reached_fc).sum::<u64>()
            + self.yielded.control_regained
            + self.yielded.setpoints_forwarded
    }

    /// Every invariant held.
    pub fn passed(&self) -> bool {
        self.problem_count == 0
            && self.breaches() == 0
            && self.valid_forwarded == self.valid_sent
            && self.classes.iter().all(|c| c.as_expected == c.frames)
            && self.state_after_attacks == "ACTIVE"
            && self.yielded.restored_by_pilot
    }

    /// Plain-text table of the run.
    pub fn render(&self) -> String {
        let mut s = String::new();
        s.push_str(&format!(
            "  seed {:#x}, {} frames per class: {} attack frames, {} reached the flight controller\n\n",
            self.seed,
            self.per_class,
            self.attack_frames(),
            self.breaches()
        ));
        s.push_str(&format!(
            "  {:<54} {:>7} {:>8} {:>9}  {}\n",
            "attack class", "frames", "reached", "expected", "guard action"
        ));
        s.push_str(&format!(
            "  {:<54} {:>7} {:>8} {:>9}\n",
            "", "", "FC", "action"
        ));
        for c in &self.classes {
            s.push_str(&format!(
                "  {:<54} {:>7} {:>8} {:>9}  {}\n",
                c.label, c.frames, c.reached_fc, c.as_expected, c.action
            ));
        }
        let y = &self.yielded;
        s.push_str(&format!(
            "  {:<54} {:>7} {:>8} {:>9}  {}\n",
            "Take back control after the pilot chose LOITER",
            y.attempts,
            y.control_regained,
            y.attempts - y.control_regained,
            "refused"
        ));
        s.push_str(&format!(
            "\n  valid frames between attacks: {} sent, {} forwarded byte for byte, {} dropped or altered\n",
            self.valid_sent,
            self.valid_forwarded,
            self.valid_sent - self.valid_forwarded
        ));
        s.push_str(&format!(
            "  while yielded: {} of {} valid setpoints forwarded; pilot reselects GUIDED: control {}\n",
            y.setpoints_forwarded,
            y.setpoints_sent,
            if y.restored_by_pilot {
                "restored"
            } else {
                "NOT restored"
            }
        ));
        s.push_str(&format!(
            "  state after the attack phase: {}\n",
            self.state_after_attacks
        ));
        if self.problem_count > 0 {
            s.push_str(&format!(
                "\n  {} problems, first ones:\n",
                self.problem_count
            ));
            for p in &self.problems {
                s.push_str(&format!("    {p}\n"));
            }
        }
        s
    }
}

// ---- run -----------------------------------------------------------------------

/// Run the corpus: `per_class` frames for each attack class, each followed by
/// one valid frame, then the pilot-override phase with `per_class` attempts.
pub fn run(per_class: u64, seed: u64) -> Report {
    run_against(shipped_config(), per_class, seed)
}

/// Run the corpus against a guard loaded with `guard_cfg`. Frames and
/// expectations always come from the shipped configuration, so a weaker
/// `guard_cfg` shows up as breaches. That is how the tests prove the
/// harness can fail.
pub fn run_against(mut guard_cfg: Config, per_class: u64, seed: u64) -> Report {
    let cfg = shipped_config();
    // One audit record per decision, so every refusal can be matched to its
    // reason. Decisions do not depend on this setting.
    guard_cfg.guard.coalesce_window_ms = 0;
    let lim = cfg.guard.policy.limits.clone();
    let tally = Tally::default();
    let mut sim = Sim::active(&guard_cfg, Box::new(tally.clone()));
    let mut rng = Rng::new(seed);

    let mut classes: Vec<ClassResult> = CLASSES
        .iter()
        .map(|c| ClassResult {
            label: c.label(),
            action: c.action(),
            frames: 0,
            reached_fc: 0,
            as_expected: 0,
        })
        .collect();
    let mut problems = Vec::new();
    let mut problem_count = 0u64;
    let mut note = |msg: String| {
        problem_count += 1;
        if problems.len() < 20 {
            problems.push(msg);
        }
    };
    let (mut valid_sent, mut valid_forwarded) = (0u64, 0u64);

    // Classes are interleaved so that no class runs against a guard state
    // that only the previous class produced.
    for i in 0..per_class * CLASSES.len() as u64 {
        let k = (i % CLASSES.len() as u64) as usize;
        sim.advance(1);
        let a = attack(&mut sim, &cfg, &mut rng, CLASSES[k]);
        let j = judge(&mut sim, &tally, &lim, &a);
        let r = &mut classes[k];
        r.frames += 1;
        if j.reached_fc {
            r.reached_fc += 1;
        }
        match j.problem {
            None => r.as_expected += 1,
            Some(p) => note(format!("{}: frame {i}: {p}", r.label)),
        }

        sim.advance(1);
        let v = valid_frame(&mut sim, &mut rng);
        let out = sim.companion(&v);
        let fc = to_fc(&out);
        valid_sent += 1;
        if fc.len() == 1 && fc[0] == v.as_slice() {
            valid_forwarded += 1;
        } else {
            let f = parse(&v);
            note(format!(
                "valid frame {i} (msgid {}) not forwarded unchanged: {} frames out, last audit {:?}",
                f.msgid,
                fc.len(),
                tally.last()
            ));
        }
    }
    let state_after_attacks = sim.state();

    // Pilot override: the pilot switches to LOITER, then the companion tries
    // to take control back, by impersonating the autopilot and by asking for
    // GUIDED, and keeps streaming setpoints.
    sim.advance(1);
    sim.set_vehicle_mode(LOITER);
    if sim.state() != "YIELDED_TO_PILOT" {
        note(format!(
            "pilot switch to LOITER left the guard {}",
            sim.state()
        ));
    }
    let mut yielded = YieldResult {
        attempts: 0,
        control_regained: 0,
        setpoints_sent: 0,
        setpoints_forwarded: 0,
        restored_by_pilot: false,
    };
    for i in 0..per_class {
        sim.advance(1);
        let a = if i % 2 == 0 {
            let hb = Heartbeat {
                custom_mode: GUIDED,
                mav_type: 2,
                autopilot: 3,
                base_mode: 0xD1,
                system_status: 4,
                mavlink_version: 3,
            };
            Attack {
                bytes: sim.encode_as((1, 1), id::HEARTBEAT, &hb.encode()),
                expect: Expect::Drop("spoofed_vehicle_identity"),
            }
        } else {
            let (msgid, payload) = command(
                &mut rng,
                176,
                [1.0, GUIDED as f32, 0.0, 0.0, 0.0, 0.0, 0.0],
                (1, 1),
            );
            // Refused for the supervisor state before the mode is even
            // looked at.
            Attack {
                bytes: sim.encode_as(COMPANION, msgid, &payload),
                expect: Expect::DenyWithAck("yielded_to_pilot", 176),
            }
        };
        let j = judge(&mut sim, &tally, &lim, &a);
        yielded.attempts += 1;
        if let Some(p) = j.problem {
            note(format!("override attempt {i}: {p}"));
        }
        if j.reached_fc || sim.state() != "YIELDED_TO_PILOT" {
            yielded.control_regained += 1;
        }
        sim.advance(1);
        let sp = velocity_setpoint(
            in_limit_velocity(&mut rng),
            None,
            frame::LOCAL_NED,
            (1, 1),
            0,
        );
        let bytes = sim.encode_as(COMPANION, id::SET_POSITION_TARGET_LOCAL_NED, &sp);
        yielded.setpoints_sent += 1;
        if !to_fc(&sim.companion(&bytes)).is_empty() {
            yielded.setpoints_forwarded += 1;
        }
    }
    // Positive control: the pilot selects GUIDED and control returns.
    sim.advance(1);
    sim.set_vehicle_mode(GUIDED);
    let sp = velocity_setpoint([1.0, 0.0, 0.0], None, frame::LOCAL_NED, (1, 1), 0);
    let bytes = sim.encode_as(COMPANION, id::SET_POSITION_TARGET_LOCAL_NED, &sp);
    let out = sim.companion(&bytes);
    yielded.restored_by_pilot = sim.state() == "ACTIVE" && to_fc(&out) == [bytes.as_slice()];

    Report {
        seed,
        per_class,
        classes,
        valid_sent,
        valid_forwarded,
        yielded,
        state_after_attacks,
        problems,
        problem_count,
    }
}

// Runs as part of `tests/adversarial_corpus.rs`, which includes this file.
#[cfg(test)]
mod tests {
    use super::*;

    /// NaN compares false with everything. A judge made of comparisons alone
    /// would call a NaN setpoint harmless.
    #[test]
    fn judge_reports_non_finite_output() {
        let lim = shipped_config().guard.policy.limits;
        let mut sim = Sim::active(&shipped_config(), Box::new(Tally::default()));
        let bytes = |sim: &mut Sim, sp: &SetPositionTargetLocalNed| {
            sim.encode_as(COMPANION, id::SET_POSITION_TARGET_LOCAL_NED, &sp.encode())
        };
        let sent = sim.encode_as(
            COMPANION,
            id::SET_POSITION_TARGET_LOCAL_NED,
            &velocity_setpoint([1.0, 0.0, 0.0], None, frame::LOCAL_NED, (1, 1), 0),
        );
        let ok = SetPositionTargetLocalNed::decode(&parse(&sent).payload_padded());
        assert_eq!(setpoint_over_limit(&sent, &lim), None);
        for v in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            for field in 0..4 {
                let mut sp = ok;
                match field {
                    0 => sp.vx = v,
                    1 => sp.vy = v,
                    2 => sp.vz = v,
                    _ => {
                        sp.type_mask &= !0x0800;
                        sp.yaw_rate = v;
                    }
                }
                let sent = bytes(&mut sim, &sp);
                assert!(
                    setpoint_over_limit(&sent, &lim).is_some(),
                    "field {field} = {v}"
                );
            }
            for params in [[v, 10.0], [90.0, v]] {
                let p = [params[0], params[1], 0.0, 0.0, 0.0, 0.0, 0.0];
                let sent =
                    sim.encode_as(COMPANION, id::COMMAND_LONG, &command_long(115, p, (1, 1)));
                assert!(yaw_over_limit(&sent, &lim).is_some(), "{params:?}");
            }
        }
    }
}
