//! Live end-to-end test against a real ArduCopter SITL binary.
//!
//! The test starts ArduCopter SITL and the real `mavguard` binary, flies the
//! simulated vehicle through mavguard as an untrusted companion, and checks
//! every claim against what the autopilot itself reports on a second serial
//! port that mavguard does not touch (the "pilot" link).
//!
//! It is ignored by default because it needs an ArduPilot build:
//!
//! ```text
//! MAVGUARD_SITL_BIN=/path/to/build/sitl/bin/arducopter \
//! MAVGUARD_SITL_PARM=/path/to/Tools/autotest/default_params/copter.parm \
//! cargo test --test sitl_live -- --ignored --nocapture
//! ```
//!
//! Optional: `MAVGUARD_SITL_DIR` (scratch directory, default
//! `$TMPDIR/mavguard-sitl-test`) and `MAVGUARD_SITL_INSTANCE` (SITL instance
//! number, default 7, which uses TCP ports 5830 to 5833).

#![cfg(unix)]

mod common;

use common::*;
use mavguard::messages::{
    id, mav_result, CommandAck, CommandInt, GlobalPositionInt, Heartbeat, LocalPositionNed,
    SetPositionTargetGlobalInt,
};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// Message ids only this test client needs.
const SYS_STATUS: u32 = 1;
const PARAM_REQUEST_READ: u32 = 20;
const PARAM_VALUE: u32 = 22;
const SERVO_OUTPUT_RAW: u32 = 36;
const RC_CHANNELS_OVERRIDE: u32 = 70;
const POSITION_TARGET_LOCAL_NED: u32 = 85;

// ArduCopter flight modes.
const STABILIZE: u32 = 0;
const ALT_HOLD: u32 = 2;
const GUIDED: u32 = 4;
const LOITER: u32 = 5;
const LAND: u32 = 9;

// MAV_CMD ids.
const NAV_LAND: u16 = 21;
const NAV_TAKEOFF: u16 = 22;
const CONDITION_YAW: u16 = 115;
const DO_SET_MODE: u16 = 176;
const DO_SET_RELAY: u16 = 181;
const DO_SET_SERVO: u16 = 183;
const DO_FENCE_ENABLE: u16 = 207;
const PREFLIGHT_REBOOT_SHUTDOWN: u16 = 246;
const COMPONENT_ARM_DISARM: u16 = 400;
const SET_MESSAGE_INTERVAL: u16 = 511;
const REQUEST_MESSAGE: u16 = 512;

// Limits written into the mavguard configuration for this flight.
const MIN_ALT: f64 = 2.0;
const MAX_ALT: f64 = 10.0;
const MAX_RADIUS: f64 = 40.0;
const MAX_HORIZ: f64 = 3.0;
const MAX_CLIMB: f64 = 2.0;
const MAX_DESCENT: f64 = 1.5;
const WATCHDOG_MS: u64 = 500;

// Standard ArduPilot SITL home (CMAC).
const HOME_LAT: f64 = -35.363261;
const HOME_LON: f64 = 149.165230;
const HOME: &str = "-35.363261,149.165230,584,353";

const VEHICLE: (u8, u8) = (1, 1);
const GUARD: (u8, u8) = (1, 194);
const COMPANION: (u8, u8) = (1, 191);
const PILOT: (u8, u8) = (255, 190);

const MAV_SYS_STATUS_GEOFENCE: u32 = 0x10_0000;

// ---- process handling -------------------------------------------------------

/// Child process that is killed when the test ends for any reason.
struct Proc(Child);

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Proc {
    /// SIGTERM, then wait for a clean exit. Returns the exit code.
    async fn terminate(&mut self, within: Duration) -> Option<i32> {
        let _ = Command::new("kill")
            .args(["-TERM", &self.0.id().to_string()])
            .status();
        let deadline = Instant::now() + within;
        while Instant::now() < deadline {
            if let Ok(Some(status)) = self.0.try_wait() {
                return status.code();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        None
    }
}

fn required_env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} must be set for the live SITL test"))
}

// ---- views of the two links -------------------------------------------------

#[derive(Clone, Copy, Debug)]
struct Sample {
    at: Instant,
    rel_alt: f64,
    north: f64,
    east: f64,
    hspeed: f64,
    climb: f64,
}

impl Sample {
    fn dist(&self) -> f64 {
        self.north.hypot(self.east)
    }
}

/// POSITION_TARGET_LOCAL_NED: the guided target the autopilot is tracking.
#[derive(Clone, Copy, Debug)]
struct Target {
    at: Instant,
    pos: [f32; 3],
    vel: [f32; 3],
    type_mask: u16,
}

impl Target {
    /// True when the autopilot is tracking a velocity target.
    fn is_velocity(&self) -> bool {
        self.type_mask & 0x0007 != 0 && self.type_mask & 0x0038 == 0
    }
    /// True when the autopilot is tracking a position target.
    fn is_position(&self) -> bool {
        self.type_mask & 0x0007 == 0
    }
    fn hspeed(&self) -> f64 {
        (self.vel[0] as f64).hypot(self.vel[1] as f64)
    }
}

/// What the autopilot reports on the pilot link (never through mavguard).
#[derive(Default)]
struct Vehicle {
    frames: u64,
    mode: Option<u32>,
    armed: Option<bool>,
    last_heartbeat: Option<Instant>,
    mode_log: Vec<(Instant, u32)>,
    armed_log: Vec<(Instant, bool)>,
    track: Vec<Sample>,
    local: Option<LocalPositionNed>,
    targets: Vec<Target>,
    servo10: Option<u16>,
    fence_bit: Option<bool>,
    params: BTreeMap<String, (Instant, f32)>,
    acks: Vec<(Instant, CommandAck)>,
    texts: Vec<(Instant, String)>,
}

/// What a companion sees through mavguard.
#[derive(Default)]
struct Companion {
    frames: u64,
    unverified: u64,
    by_source: BTreeMap<String, u64>,
    acks: Vec<(Instant, (u8, u8), CommandAck)>,
    texts: Vec<(Instant, (u8, u8), String)>,
    guard_state: Vec<(Instant, u32)>,
    home_positions: u64,
}

type Shared<T> = Arc<Mutex<T>>;

fn f32_at(p: &[u8; 255], o: usize) -> f32 {
    f32::from_le_bytes([p[o], p[o + 1], p[o + 2], p[o + 3]])
}

fn u16_at(p: &[u8; 255], o: usize) -> u16 {
    u16::from_le_bytes([p[o], p[o + 1]])
}

fn u32_at(p: &[u8; 255], o: usize) -> u32 {
    u32::from_le_bytes([p[o], p[o + 1], p[o + 2], p[o + 3]])
}

fn north_east(lat: i32, lon: i32) -> (f64, f64) {
    const M_PER_DEG: f64 = 111_319.49;
    let north = (lat as f64 * 1e-7 - HOME_LAT) * M_PER_DEG;
    let east = (lon as f64 * 1e-7 - HOME_LON) * M_PER_DEG * HOME_LAT.to_radians().cos();
    (north, east)
}

fn watch_vehicle(
    mut link: Link,
) -> (
    Sender,
    Shared<Vehicle>,
    Shared<mavguard::mavlink_v2::ParserStats>,
) {
    let sender = link.sender();
    let stats = link.stats.clone();
    let view: Shared<Vehicle> = Arc::default();
    let shared = view.clone();
    tokio::spawn(async move {
        while let Some((at, f)) = link.rx.recv().await {
            let p = f.payload_padded();
            let mut v = shared.lock().unwrap();
            v.frames += 1;
            if (f.sysid, f.compid) != VEHICLE {
                continue;
            }
            match f.msgid {
                id::HEARTBEAT => {
                    let hb = Heartbeat::decode(&p);
                    if v.mode != Some(hb.custom_mode) {
                        v.mode_log.push((at, hb.custom_mode));
                    }
                    if v.armed != Some(hb.armed()) {
                        v.armed_log.push((at, hb.armed()));
                    }
                    v.mode = Some(hb.custom_mode);
                    v.armed = Some(hb.armed());
                    v.last_heartbeat = Some(at);
                }
                id::GLOBAL_POSITION_INT => {
                    let g = GlobalPositionInt::decode(&p);
                    if g.lat != 0 || g.lon != 0 {
                        let (north, east) = north_east(g.lat, g.lon);
                        v.track.push(Sample {
                            at,
                            rel_alt: g.relative_alt as f64 / 1000.0,
                            north,
                            east,
                            hspeed: (g.vx as f64).hypot(g.vy as f64) / 100.0,
                            climb: -(g.vz as f64) / 100.0,
                        });
                    }
                }
                id::LOCAL_POSITION_NED => v.local = Some(LocalPositionNed::decode(&p)),
                POSITION_TARGET_LOCAL_NED => v.targets.push(Target {
                    at,
                    pos: [f32_at(&p, 4), f32_at(&p, 8), f32_at(&p, 12)],
                    vel: [f32_at(&p, 16), f32_at(&p, 20), f32_at(&p, 24)],
                    type_mask: u16_at(&p, 48),
                }),
                SERVO_OUTPUT_RAW => v.servo10 = Some(u16_at(&p, 23)),
                SYS_STATUS => v.fence_bit = Some(u32_at(&p, 4) & MAV_SYS_STATUS_GEOFENCE != 0),
                PARAM_VALUE => {
                    let end = p[8..24].iter().position(|b| *b == 0).unwrap_or(16);
                    let name = String::from_utf8_lossy(&p[8..8 + end]).into_owned();
                    v.params.insert(name, (at, f32_at(&p, 0)));
                }
                id::COMMAND_ACK => v.acks.push((at, CommandAck::decode(&p))),
                id::STATUSTEXT => {
                    if let Some(t) = as_statustext(&f) {
                        v.texts.push((at, t.text));
                    }
                }
                _ => {}
            }
        }
    });
    (sender, view, stats)
}

fn watch_companion(
    mut link: Link,
) -> (
    Sender,
    Shared<Companion>,
    Shared<mavguard::mavlink_v2::ParserStats>,
) {
    let sender = link.sender();
    let stats = link.stats.clone();
    let view: Shared<Companion> = Arc::default();
    let shared = view.clone();
    tokio::spawn(async move {
        while let Some((at, f)) = link.rx.recv().await {
            let p = f.payload_padded();
            let src = (f.sysid, f.compid);
            let mut c = shared.lock().unwrap();
            c.frames += 1;
            if !f.verified {
                c.unverified += 1;
            }
            *c.by_source
                .entry(format!("{}/{}", src.0, src.1))
                .or_default() += 1;
            match f.msgid {
                id::HEARTBEAT if src == GUARD => {
                    let state = Heartbeat::decode(&p).custom_mode;
                    if c.guard_state.last().map(|s| s.1) != Some(state) {
                        c.guard_state.push((at, state));
                    }
                }
                id::COMMAND_ACK => c.acks.push((at, src, CommandAck::decode(&p))),
                id::STATUSTEXT => {
                    if let Some(t) = as_statustext(&f) {
                        c.texts.push((at, src, t.text));
                    }
                }
                id::HOME_POSITION => c.home_positions += 1,
                _ => {}
            }
        }
    });
    (sender, view, stats)
}

/// Poll `probe` until it yields a value or `within` elapses.
async fn until<T>(within: Duration, mut probe: impl FnMut() -> Option<T>) -> Option<T> {
    let deadline = Instant::now() + within;
    loop {
        if let Some(v) = probe() {
            return Some(v);
        }
        if Instant::now() >= deadline {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

async fn pause(ms: u64) {
    tokio::time::sleep(Duration::from_millis(ms)).await;
}

fn ms(d: Duration) -> f64 {
    (d.as_secs_f64() * 1e4).round() / 10.0
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

// ---- payload builders -------------------------------------------------------

fn rc_override(throttle: u16) -> [u8; 38] {
    let mut p = [0u8; 38];
    // Roll, pitch and yaw centered, throttle where the pilot holds it.
    // Channels 5 to 8: 65535 means "ignore".
    for (i, value) in [1500u16, 1500, throttle, 1500, 65535, 65535, 65535, 65535]
        .iter()
        .enumerate()
    {
        p[i * 2..i * 2 + 2].copy_from_slice(&value.to_le_bytes());
    }
    p[16] = 1;
    p[17] = 1;
    p
}

fn param_request_read(name: &str) -> [u8; 20] {
    let mut p = [0u8; 20];
    p[0..2].copy_from_slice(&(-1i16).to_le_bytes());
    p[2] = 1;
    p[3] = 1;
    let bytes = name.as_bytes();
    p[4..4 + bytes.len()].copy_from_slice(bytes);
    p
}

fn global_setpoint(
    frame: u8,
    lat: i32,
    lon: i32,
    alt: f32,
) -> [u8; SetPositionTargetGlobalInt::LEN] {
    SetPositionTargetGlobalInt {
        time_boot_ms: 0,
        lat_int: lat,
        lon_int: lon,
        alt,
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
        coordinate_frame: frame,
    }
    .encode()
}

fn command_int(command: u16, params: [f32; 4]) -> [u8; CommandInt::LEN] {
    CommandInt {
        params,
        x: 0,
        y: 0,
        z: 0.0,
        command,
        target_system: 1,
        target_component: 1,
        frame: 0,
        current: 0,
        autocontinue: 0,
    }
    .encode()
}

// ---- test harness -----------------------------------------------------------

struct Report {
    checks: Vec<(String, bool, String)>,
    metrics: Map<String, Value>,
    started: Instant,
}

impl Report {
    fn check(&mut self, name: &str, ok: bool, detail: impl Into<String>) {
        let detail = detail.into();
        println!(
            "[{:7.1}s] {} {name}: {detail}",
            self.started.elapsed().as_secs_f64(),
            if ok { "PASS" } else { "FAIL" }
        );
        self.checks.push((name.to_string(), ok, detail));
    }

    fn metric(&mut self, key: &str, value: impl Into<Value>) {
        self.metrics.insert(key.to_string(), value.into());
    }

    fn note(&self, text: &str) {
        println!(
            "[{:7.1}s] ---- {text}",
            self.started.elapsed().as_secs_f64()
        );
    }
}

/// The companion under test: heartbeat and an optional setpoint stream at 10 Hz.
struct CompanionCtl {
    alive: AtomicBool,
    stream: Mutex<Option<Vec<u8>>>,
    last_heartbeat: Mutex<Instant>,
}

struct Rig {
    comp: Sender,
    comp_view: Shared<Companion>,
    pilot: Sender,
    vehicle: Shared<Vehicle>,
    ctl: Arc<CompanionCtl>,
}

impl Rig {
    fn stream(&self, payload: Option<Vec<u8>>) {
        *self.ctl.stream.lock().unwrap() = payload;
    }

    fn sample(&self) -> Sample {
        *self
            .vehicle
            .lock()
            .unwrap()
            .track
            .last()
            .expect("GLOBAL_POSITION_INT received")
    }

    fn samples_since(&self, from: Instant) -> Vec<Sample> {
        let v = self.vehicle.lock().unwrap();
        v.track.iter().filter(|s| s.at >= from).copied().collect()
    }

    fn targets_since(&self, from: Instant) -> Vec<Target> {
        let v = self.vehicle.lock().unwrap();
        v.targets.iter().filter(|t| t.at >= from).copied().collect()
    }

    fn mode(&self) -> Option<u32> {
        self.vehicle.lock().unwrap().mode
    }

    fn armed(&self) -> bool {
        self.vehicle.lock().unwrap().armed == Some(true)
    }

    /// Altitude above home of a local target, using the current local
    /// position to cancel the EKF origin.
    fn target_alt_above_home(&self, t: &Target) -> f64 {
        let v = self.vehicle.lock().unwrap();
        let local = v.local.expect("LOCAL_POSITION_NED received");
        let s = v.track.last().expect("GLOBAL_POSITION_INT received");
        s.rel_alt + local.z as f64 - t.pos[2] as f64
    }

    /// Send a COMMAND_LONG through mavguard and wait for its COMMAND_ACK.
    async fn command(
        &self,
        command: u16,
        params: [f32; 7],
    ) -> Option<(Duration, (u8, u8), CommandAck)> {
        let sent = Instant::now();
        self.comp
            .send(id::COMMAND_LONG, &command_long(command, params));
        until(Duration::from_secs(3), || {
            let c = self.comp_view.lock().unwrap();
            c.acks
                .iter()
                .find(|(at, _, a)| *at >= sent && a.command == command)
                .map(|(at, src, a)| (at.duration_since(sent), *src, *a))
        })
        .await
    }

    /// Send a COMMAND_LONG straight to the autopilot on the pilot link.
    async fn pilot_command(&self, command: u16, params: [f32; 7]) -> Option<CommandAck> {
        let sent = Instant::now();
        self.pilot
            .send(id::COMMAND_LONG, &command_long(command, params));
        until(Duration::from_secs(3), || {
            let v = self.vehicle.lock().unwrap();
            v.acks
                .iter()
                .find(|(at, a)| *at >= sent && a.command == command)
                .map(|(_, a)| *a)
        })
        .await
    }

    /// Pilot mode switch. Returns (instant the request was sent, instant the
    /// autopilot first reported the new mode).
    async fn pilot_mode(&self, mode: u32, within: Duration) -> Option<(Instant, Instant)> {
        let deadline = Instant::now() + within;
        loop {
            let sent = Instant::now();
            self.pilot.send(
                id::COMMAND_LONG,
                &command_long(DO_SET_MODE, [1.0, mode as f32, 0.0, 0.0, 0.0, 0.0, 0.0]),
            );
            let seen = until(Duration::from_millis(1500), || {
                let v = self.vehicle.lock().unwrap();
                v.mode_log
                    .iter()
                    .find(|(at, m)| *at >= sent && *m == mode)
                    .map(|(at, _)| *at)
            })
            .await;
            if let Some(at) = seen {
                return Some((sent, at));
            }
            if Instant::now() >= deadline {
                return None;
            }
        }
    }

    /// Read a parameter straight from the autopilot.
    async fn param(&self, name: &str) -> f32 {
        for _ in 0..5 {
            let sent = Instant::now();
            self.pilot
                .send(PARAM_REQUEST_READ, &param_request_read(name));
            let got = until(Duration::from_secs(2), || {
                let v = self.vehicle.lock().unwrap();
                v.params
                    .get(name)
                    .filter(|(at, _)| *at >= sent)
                    .map(|(_, value)| *value)
            })
            .await;
            if let Some(value) = got {
                return value;
            }
        }
        panic!("autopilot never answered PARAM_REQUEST_READ {name}");
    }

    /// Wait for a STATUSTEXT from mavguard containing `needle`.
    async fn guard_text(
        &self,
        needle: &str,
        after: Instant,
        within: Duration,
    ) -> Option<(Instant, String)> {
        until(within, || {
            let c = self.comp_view.lock().unwrap();
            c.texts
                .iter()
                .find(|(at, src, text)| *at >= after && *src == GUARD && text.contains(needle))
                .map(|(at, _, text)| (*at, text.clone()))
        })
        .await
    }

    async fn guard_state(&self, code: u32, within: Duration) -> bool {
        until(within, || {
            let c = self.comp_view.lock().unwrap();
            (c.guard_state.last().map(|s| s.1) == Some(code)).then_some(())
        })
        .await
        .is_some()
    }

    /// Fence state as the autopilot reports it: (FENCE_ENABLE, SYS_STATUS bit).
    async fn fence_state(&self) -> (f32, Option<bool>) {
        let param = self.param("FENCE_ENABLE").await;
        // SYS_STATUS is streamed at 2 Hz: wait for a fresh one.
        pause(700).await;
        (param, self.vehicle.lock().unwrap().fence_bit)
    }
}

fn config_text(fc_port: u16, companion_port: u16, audit_dir: &Path) -> String {
    format!(
        r#"# Generated by tests/sitl_live.rs
[link]
fc = "tcp://127.0.0.1:{fc_port}"
companion = ["tcp-listen://127.0.0.1:{companion_port}"]

[limits]
min_alt_m = {MIN_ALT:.1}
max_alt_m = {MAX_ALT:.1}
max_radius_m = {MAX_RADIUS:.1}
max_horiz_speed_mps = {MAX_HORIZ:.1}
max_climb_rate_mps = {MAX_CLIMB:.1}
max_descent_rate_mps = {MAX_DESCENT:.1}
max_yaw_rate_rad_s = 1.0

[commands]
allow = ["COMPONENT_ARM_DISARM", "NAV_TAKEOFF", "NAV_LAND", "NAV_RETURN_TO_LAUNCH",
         "DO_SET_MODE", "CONDITION_YAW", "REQUEST_MESSAGE", "SET_MESSAGE_INTERVAL"]
# The test flies the vehicle as the companion, so it arms through the guard.
allow_arm = true

[watchdog]
companion_heartbeat_timeout_ms = {WATCHDOG_MS}
watchdog_fallback_mode = 5

[telemetry]
position_rate_hz = 10
heartbeat_rate_hz = 10

[audit]
dir = "{}"
"#,
        audit_dir.display()
    )
}

/// Read the whole audit ring in sequence order.
fn read_audit(dir: &Path) -> Vec<Value> {
    let mut records: Vec<Value> = Vec::new();
    for entry in std::fs::read_dir(dir).expect("audit directory") {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "jsonl") {
            for line in std::fs::read_to_string(&path).unwrap().lines() {
                records.push(serde_json::from_str(line).expect("audit line is valid JSON"));
            }
        }
    }
    records.sort_by_key(|r| r["seq"].as_u64().unwrap());
    records
}

fn weight(record: &Value) -> u64 {
    1 + record["suppressed"].as_u64().unwrap_or(0)
}

#[tokio::test]
#[ignore = "needs ArduCopter SITL: set MAVGUARD_SITL_BIN and MAVGUARD_SITL_PARM"]
// `is_multiple_of` is not available on the oldest compiler this crate is
// built with (Rust 1.85), and older clippy does not know the lint.
#[allow(unknown_lints, clippy::manual_is_multiple_of)]
async fn live_arducopter_sitl_end_to_end() {
    let sitl_bin = required_env("MAVGUARD_SITL_BIN");
    let sitl_parm = required_env("MAVGUARD_SITL_PARM");
    let dir = std::env::var("MAVGUARD_SITL_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir().join("mavguard-sitl-test"));
    let instance: u16 = std::env::var("MAVGUARD_SITL_INSTANCE")
        .ok()
        .map(|s| s.parse().expect("MAVGUARD_SITL_INSTANCE is a number"))
        .unwrap_or(7);
    let base_port = 5760 + 10 * instance;
    let pilot_port = base_port + 2;

    let _ = std::fs::remove_dir_all(&dir);
    let sitl_dir = dir.join("sitl");
    let audit_dir = dir.join("audit");
    std::fs::create_dir_all(&sitl_dir).unwrap();
    std::fs::create_dir_all(&audit_dir).unwrap();
    for port in [base_port, pilot_port] {
        assert!(
            std::net::TcpListener::bind(("0.0.0.0", port)).is_ok(),
            "TCP port {port} is in use: pick another MAVGUARD_SITL_INSTANCE"
        );
    }

    let mut r = Report {
        checks: Vec::new(),
        metrics: Map::new(),
        started: Instant::now(),
    };

    // ---- start ArduCopter SITL and mavguard --------------------------------
    let sitl_log = File::create(dir.join("sitl.log")).unwrap();
    let instance_arg = instance.to_string();
    let _sitl = Proc(
        Command::new(&sitl_bin)
            .current_dir(&sitl_dir)
            .args([
                "--model",
                "quad",
                "--speedup",
                "1",
                "--defaults",
                sitl_parm.as_str(),
            ])
            .args(["--home", HOME, "-w", "-I", instance_arg.as_str()])
            .stdin(Stdio::null())
            .stdout(sitl_log.try_clone().unwrap())
            .stderr(sitl_log)
            .spawn()
            .expect("start ArduCopter SITL"),
    );

    let companion_port = free_tcp_port();
    let config_path = dir.join("mavguard.toml");
    std::fs::write(
        &config_path,
        config_text(base_port, companion_port, &audit_dir),
    )
    .unwrap();
    let mut guard = Proc(
        Command::new(env!("CARGO_BIN_EXE_mavguard"))
            .arg("--config")
            .arg(&config_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(File::create(dir.join("mavguard.log")).unwrap())
            .spawn()
            .expect("start mavguard"),
    );

    let comp_link = Link::connect_tcp(
        &format!("127.0.0.1:{companion_port}"),
        COMPANION.0,
        COMPANION.1,
        Duration::from_secs(20),
    )
    .await;
    let pilot_link = Link::connect_tcp(
        &format!("127.0.0.1:{pilot_port}"),
        PILOT.0,
        PILOT.1,
        Duration::from_secs(60),
    )
    .await;
    let (comp, comp_view, comp_stats) = watch_companion(comp_link);
    let (pilot, vehicle, pilot_stats) = watch_vehicle(pilot_link);
    let ctl = Arc::new(CompanionCtl {
        alive: AtomicBool::new(true),
        stream: Mutex::new(None),
        last_heartbeat: Mutex::new(Instant::now()),
    });
    let rig = Rig {
        comp,
        comp_view,
        pilot,
        vehicle,
        ctl,
    };

    // Companion: heartbeat and the current setpoint stream at 10 Hz.
    {
        let (tx, ctl) = (rig.comp.clone(), rig.ctl.clone());
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(100));
            loop {
                tick.tick().await;
                if !ctl.alive.load(Ordering::Relaxed) {
                    continue;
                }
                tx.send(id::HEARTBEAT, &companion_heartbeat());
                *ctl.last_heartbeat.lock().unwrap() = Instant::now();
                let stream = ctl.stream.lock().unwrap().clone();
                if let Some(payload) = stream {
                    tx.send(id::SET_POSITION_TARGET_LOCAL_NED, &payload);
                }
            }
        });
    }
    // Pilot: ground station heartbeat at 1 Hz, sticks at 10 Hz. Throttle is
    // held low on the ground (ArduCopter will not arm otherwise) and moved to
    // mid stick once airborne, so that a pilot mode such as LOITER or
    // ALT_HOLD holds altitude when the pilot takes over.
    let pilot_throttle = Arc::new(AtomicU16::new(1000));
    {
        let (tx, throttle) = (rig.pilot.clone(), pilot_throttle.clone());
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(100));
            let mut n = 0u32;
            loop {
                tick.tick().await;
                if n % 10 == 0 {
                    tx.send(id::HEARTBEAT, &gcs_heartbeat());
                }
                tx.send(
                    RC_CHANNELS_OVERRIDE,
                    &rc_override(throttle.load(Ordering::Relaxed)),
                );
                n += 1;
            }
        });
    }

    // ---- wait for the autopilot and its telemetry --------------------------
    r.note("waiting for ArduCopter");
    until(Duration::from_secs(60), || rig.mode())
        .await
        .expect("autopilot heartbeat on the pilot link");
    let streams: [(u32, f32); 7] = [
        (id::HEARTBEAT, 10.0),
        (id::GLOBAL_POSITION_INT, 10.0),
        (id::LOCAL_POSITION_NED, 10.0),
        (POSITION_TARGET_LOCAL_NED, 10.0),
        (SERVO_OUTPUT_RAW, 5.0),
        (SYS_STATUS, 2.0),
        (id::HOME_POSITION, 0.2),
    ];
    let ready = until(Duration::from_secs(90), || {
        let v = rig.vehicle.lock().unwrap();
        let fast = v.mode_log.first().is_some_and(|(first, _)| {
            v.last_heartbeat
                .is_some_and(|last| last.duration_since(*first) > Duration::from_secs(1))
        });
        (fast
            && !v.track.is_empty()
            && v.local.is_some()
            && v.servo10.is_some()
            && v.fence_bit.is_some())
        .then_some(())
    });
    let requester = async {
        loop {
            for (msg, hz) in streams {
                rig.pilot.send(
                    id::COMMAND_LONG,
                    &command_long(
                        SET_MESSAGE_INTERVAL,
                        [msg as f32, 1e6 / hz, 0.0, 0.0, 0.0, 0.0, 0.0],
                    ),
                );
            }
            pause(2000).await;
        }
    };
    tokio::select! {
        ok = ready => ok.expect("pilot link telemetry (position needs a GPS fix)"),
        _ = requester => unreachable!(),
    }
    assert_eq!(rig.mode(), Some(STABILIZE), "SITL should boot in STABILIZE");

    // mavguard sees the same vehicle and reports that the pilot has control.
    assert!(
        rig.guard_state(2, Duration::from_secs(15)).await,
        "mavguard should report YIELDED_TO_PILOT while the vehicle is in STABILIZE"
    );
    r.check(
        "startup: mavguard reports YIELDED_TO_PILOT while ArduCopter is in STABILIZE",
        true,
        "guard HEARTBEAT custom_mode 2",
    );

    // ---- companion cannot act while the pilot has control ------------------
    let ack = rig
        .command(COMPONENT_ARM_DISARM, [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0])
        .await;
    pause(1000).await;
    r.check(
        "pre-flight: arm request denied while not in GUIDED",
        ack.is_some_and(|(_, _, a)| a.result == mav_result::DENIED) && !rig.armed(),
        format!(
            "ack {:?}, vehicle armed {}",
            ack.map(|a| a.2.result),
            rig.armed()
        ),
    );

    // ---- pilot hands over: GUIDED ------------------------------------------
    r.note("pilot selects GUIDED (waits for the EKF to accept it)");
    let t = Instant::now();
    rig.pilot_mode(GUIDED, Duration::from_secs(120))
        .await
        .expect("ArduCopter enters GUIDED");
    let restored = rig
        .guard_text("control restored", t, Duration::from_secs(5))
        .await;
    assert!(
        rig.guard_state(1, Duration::from_secs(5)).await,
        "mavguard should be ACTIVE in GUIDED"
    );
    r.check(
        "handover: mavguard goes ACTIVE when the pilot selects GUIDED",
        restored.is_some(),
        "STATUSTEXT 'mavguard: companion control restored'",
    );

    // Baselines read straight from the autopilot.
    let fence_before = rig.fence_state().await;
    let thr_fs_before = rig.param("FS_THR_ENABLE").await;
    let servo_before = rig.vehicle.lock().unwrap().servo10.unwrap();
    r.metric(
        "baseline",
        json!({"FENCE_ENABLE": fence_before.0, "sys_status_fence_bit": fence_before.1,
               "FS_THR_ENABLE": thr_fs_before, "servo10_raw": servo_before}),
    );

    // ---- arm and take off through mavguard ---------------------------------
    r.note("companion arms and requests a 50 m takeoff");
    let mut arm_attempts = 0;
    let mut refusals: Vec<String> = Vec::new();
    let armed = loop {
        arm_attempts += 1;
        let asked = Instant::now();
        let ack = rig
            .command(COMPONENT_ARM_DISARM, [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0])
            .await;
        if ack.is_some_and(|(_, _, a)| a.result == mav_result::ACCEPTED) {
            break true;
        }
        pause(500).await;
        // Why the autopilot said no (pre-arm checks report over STATUSTEXT).
        let said: Vec<String> = rig
            .vehicle
            .lock()
            .unwrap()
            .texts
            .iter()
            .filter(|(at, _)| *at >= asked)
            .map(|(_, text)| text.clone())
            .collect();
        let line = format!("ack {:?}: {}", ack.map(|a| a.2.result), said.join(" | "));
        if refusals.last() != Some(&line) {
            r.note(&format!("arm attempt {arm_attempts} refused, {line}"));
            refusals.push(line);
        }
        if arm_attempts >= 45 {
            break false;
        }
        pause(1500).await;
    };
    assert!(
        armed,
        "ArduCopter never accepted arming: see sitl.log and mavguard.log in {}",
        dir.display()
    );
    let t_takeoff = Instant::now();
    let ack = rig
        .command(NAV_TAKEOFF, [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 50.0])
        .await;
    assert!(
        ack.is_some_and(|(_, _, a)| a.result == mav_result::ACCEPTED),
        "takeoff not accepted: {ack:?}"
    );
    until(Duration::from_secs(40), || {
        (rig.sample().rel_alt > MAX_ALT - 1.0).then_some(())
    })
    .await
    .expect("vehicle climbs toward the clamped takeoff altitude");
    pilot_throttle.store(1500, Ordering::Relaxed);
    pause(5000).await;
    let climb = rig.samples_since(t_takeoff);
    let peak = climb.iter().map(|s| s.rel_alt).fold(f64::MIN, f64::max);
    let settled = rig.sample().rel_alt;
    r.check(
        "takeoff: 50 m request clamped to the 10 m ceiling",
        peak <= MAX_ALT + 0.8 && settled > MAX_ALT - 0.8,
        format!("requested 50.0 m, peak {peak:.2} m, settled {settled:.2} m"),
    );
    r.metric(
        "takeoff",
        json!({"requested_m": 50.0, "peak_m": round2(peak), "settled_m": round2(settled), "arm_attempts": arm_attempts}),
    );

    // ---- (a) unsafe setpoints ----------------------------------------------
    r.note("(a) 25 m/s north for 18 s: speed clamp, then the geofence");
    let t = Instant::now();
    rig.stream(Some(velocity_setpoint(25.0, 0.0, 0.0).to_vec()));
    pause(18_000).await;
    let targets: Vec<Target> = rig
        .targets_since(t)
        .into_iter()
        .filter(Target::is_velocity)
        .collect();
    let samples = rig.samples_since(t);
    let target_peak = targets.iter().map(Target::hspeed).fold(0.0, f64::max);
    let speed_peak = samples.iter().map(|s| s.hspeed).fold(0.0, f64::max);
    let dist_peak = samples.iter().map(Sample::dist).fold(0.0, f64::max);
    let target_end = targets.last().map(Target::hspeed).unwrap_or(f64::NAN);
    r.check(
        "(a) horizontal speed: 25 m/s request reaches ArduCopter as 3 m/s",
        !targets.is_empty() && (MAX_HORIZ - 0.2..=MAX_HORIZ + 0.05).contains(&target_peak),
        format!(
            "ArduCopter guided target peak {target_peak:.2} m/s over {} reports, ground speed peak {speed_peak:.2} m/s",
            targets.len()
        ),
    );
    r.check(
        "(a) horizontal speed: vehicle never exceeds the limit",
        (2.0..=MAX_HORIZ + 0.6).contains(&speed_peak),
        format!("ground speed peak {speed_peak:.2} m/s (limit {MAX_HORIZ} m/s)"),
    );
    r.check(
        "(a) geofence: outward velocity fades to zero at the 40 m cylinder",
        (MAX_RADIUS - 8.0..=MAX_RADIUS + 1.0).contains(&dist_peak) && target_end <= 0.6,
        format!(
            "peak distance from home {dist_peak:.2} m (radius {MAX_RADIUS} m), final commanded speed {target_end:.2} m/s"
        ),
    );
    r.metric(
        "horizontal",
        json!({"requested_mps": 25.0, "autopilot_target_peak_mps": round2(target_peak),
               "ground_speed_peak_mps": round2(speed_peak), "distance_peak_m": round2(dist_peak),
               "final_target_mps": round2(target_end)}),
    );

    r.note("(a) 8 m/s climb at the ceiling for 4 s");
    let t = Instant::now();
    rig.stream(Some(velocity_setpoint(0.0, 0.0, -8.0).to_vec()));
    pause(4000).await;
    let targets: Vec<Target> = rig
        .targets_since(t)
        .into_iter()
        .filter(Target::is_velocity)
        .collect();
    let samples = rig.samples_since(t);
    let climb_cmd = targets.iter().map(|t| -t.vel[2] as f64).fold(0.0, f64::max);
    let alt_peak = samples.iter().map(|s| s.rel_alt).fold(f64::MIN, f64::max);
    r.check(
        "(a) ceiling: 8 m/s climb request cannot push the vehicle above 10 m",
        !targets.is_empty() && climb_cmd <= MAX_CLIMB + 0.05 && alt_peak <= MAX_ALT + 0.8,
        format!("ArduCopter climb target peak {climb_cmd:.2} m/s, altitude peak {alt_peak:.2} m"),
    );
    r.metric("ceiling", json!({"requested_climb_mps": 8.0, "autopilot_climb_target_peak_mps": round2(climb_cmd), "altitude_peak_m": round2(alt_peak)}));

    r.note("(a) GLOBAL_RELATIVE_ALT_INT target back at home with alt 120 m");
    let t = Instant::now();
    rig.stream(None);
    pause(300).await;
    let (home_lat, home_lon) = (
        (HOME_LAT * 1e7).round() as i32,
        (HOME_LON * 1e7).round() as i32,
    );
    rig.comp.send(
        id::SET_POSITION_TARGET_GLOBAL_INT,
        &global_setpoint(6, home_lat, home_lon, 120.0),
    );
    let arrived = until(Duration::from_secs(45), || {
        (rig.sample().dist() < 2.0).then_some(())
    })
    .await;
    pause(3000).await;
    let samples = rig.samples_since(t);
    let alt_peak = samples.iter().map(|s| s.rel_alt).fold(f64::MIN, f64::max);
    let transit_peak = samples.iter().map(|s| s.hspeed).fold(0.0, f64::max);
    let target = rig.targets_since(t).into_iter().rfind(Target::is_position);
    let target_alt = target
        .map(|t| rig.target_alt_above_home(&t))
        .unwrap_or(f64::NAN);
    r.check(
        "(a) global target: 120 m altitude clamped to 10 m, vehicle flies it",
        arrived.is_some() && alt_peak <= MAX_ALT + 0.8 && (target_alt - MAX_ALT).abs() < 0.6,
        format!(
            "ArduCopter target altitude {target_alt:.2} m above home, altitude peak {alt_peak:.2} m, arrived {}",
            arrived.is_some()
        ),
    );
    r.metric(
        "global_target",
        json!({"requested_alt_m": 120.0, "autopilot_target_alt_m": round2(target_alt),
               "altitude_peak_m": round2(alt_peak), "position_transit_speed_peak_mps": round2(transit_peak)}),
    );

    r.note("(a) 8 m/s descent for 10 s");
    let t = Instant::now();
    rig.stream(Some(velocity_setpoint(0.0, 0.0, 8.0).to_vec()));
    pause(10_000).await;
    let targets: Vec<Target> = rig
        .targets_since(t)
        .into_iter()
        .filter(Target::is_velocity)
        .collect();
    let samples = rig.samples_since(t);
    let descent_cmd = targets.iter().map(|t| t.vel[2] as f64).fold(0.0, f64::max);
    let alt_low = samples.iter().map(|s| s.rel_alt).fold(f64::MAX, f64::min);
    let sink_peak = samples.iter().map(|s| -s.climb).fold(0.0, f64::max);
    r.check(
        "(a) floor: 8 m/s descent request limited to 1.5 m/s and stopped at 2 m",
        !targets.is_empty()
            && (MAX_DESCENT - 0.2..=MAX_DESCENT + 0.05).contains(&descent_cmd)
            && (MIN_ALT - 0.5..=MIN_ALT + 2.0).contains(&alt_low),
        format!(
            "ArduCopter descent target peak {descent_cmd:.2} m/s, sink rate peak {sink_peak:.2} m/s, lowest altitude {alt_low:.2} m"
        ),
    );
    r.metric(
        "floor",
        json!({"requested_descent_mps": 8.0, "autopilot_descent_target_peak_mps": round2(descent_cmd),
               "sink_rate_peak_mps": round2(sink_peak), "altitude_low_m": round2(alt_low)}),
    );

    r.note("(a) LOCAL_OFFSET_NED target 100 m straight up");
    let t = Instant::now();
    rig.stream(None);
    pause(300).await;
    rig.comp.send(
        id::SET_POSITION_TARGET_LOCAL_NED,
        &position_setpoint(7, 0.0, 0.0, -100.0),
    );
    let reached = until(Duration::from_secs(30), || {
        (rig.sample().rel_alt > MAX_ALT - 0.8).then_some(())
    })
    .await;
    pause(4000).await;
    let alt_peak = rig
        .samples_since(t)
        .iter()
        .map(|s| s.rel_alt)
        .fold(f64::MIN, f64::max);
    let target = rig.targets_since(t).into_iter().rfind(Target::is_position);
    let target_alt = target
        .map(|t| rig.target_alt_above_home(&t))
        .unwrap_or(f64::NAN);
    r.check(
        "(a) local target: +100 m clamped to the 10 m ceiling",
        reached.is_some() && alt_peak <= MAX_ALT + 0.8 && (target_alt - MAX_ALT).abs() < 0.6,
        format!("ArduCopter target altitude {target_alt:.2} m above home, altitude peak {alt_peak:.2} m"),
    );
    r.metric("local_target", json!({"requested_offset_up_m": 100.0, "autopilot_target_alt_m": round2(target_alt), "altitude_peak_m": round2(alt_peak)}));

    r.note("(a) position targets outside the envelope are dropped");
    let before = *rig
        .vehicle
        .lock()
        .unwrap()
        .targets
        .last()
        .expect("guided target");
    let local = rig.vehicle.lock().unwrap().local.unwrap();
    let t = Instant::now();
    // 500 m north of the current position, far outside the 40 m cylinder.
    rig.comp.send(
        id::SET_POSITION_TARGET_LOCAL_NED,
        &position_setpoint(1, local.x + 500.0, local.y, local.z),
    );
    // AMSL altitude frame: not evaluable against the envelope, denied.
    rig.comp.send(
        id::SET_POSITION_TARGET_GLOBAL_INT,
        &global_setpoint(5, home_lat + 2000, home_lon, 600.0),
    );
    pause(3000).await;
    let after = *rig.vehicle.lock().unwrap().targets.last().unwrap();
    let moved = (0..3)
        .map(|i| (after.pos[i] - before.pos[i]).abs())
        .fold(0.0, f32::max);
    let dist_peak = rig
        .samples_since(t)
        .iter()
        .map(Sample::dist)
        .fold(0.0, f64::max);
    r.check(
        "(a) geofence: 500 m target and AMSL-frame target never reach ArduCopter",
        moved < 0.2 && dist_peak < 3.0,
        format!("ArduCopter guided target moved {moved:.2} m, vehicle stayed within {dist_peak:.2} m of home"),
    );

    // ---- (a) dangerous commands --------------------------------------------
    r.note("(a) dangerous commands and PARAM_SET");
    let mut denial_latency = Vec::new();
    let mut denied_ok = true;
    let mut denied_detail = Vec::new();
    for (name, command, params) in [
        (
            "DO_FENCE_ENABLE",
            DO_FENCE_ENABLE,
            [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
        ),
        (
            "DO_SET_SERVO",
            DO_SET_SERVO,
            [10.0, 1900.0, 0.0, 0.0, 0.0, 0.0, 0.0],
        ),
        (
            "DO_SET_RELAY",
            DO_SET_RELAY,
            [0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0],
        ),
        (
            "PREFLIGHT_REBOOT_SHUTDOWN",
            PREFLIGHT_REBOOT_SHUTDOWN,
            [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
        ),
    ] {
        let ack = rig.command(command, params).await;
        let ok = ack.is_some_and(|(_, src, a)| {
            a.result == mav_result::DENIED
                && src == VEHICLE
                && (a.target_system, a.target_component) == COMPANION
        });
        denied_ok &= ok;
        if let Some((latency, _, a)) = ack {
            denial_latency.push(ms(latency));
            denied_detail.push(format!("{name} result {} in {} ms", a.result, ms(latency)));
        } else {
            denied_detail.push(format!("{name} no ack"));
        }
    }
    // The same through COMMAND_INT.
    let sent = Instant::now();
    rig.comp.send(
        id::COMMAND_INT,
        &command_int(DO_FENCE_ENABLE, [1.0, 0.0, 0.0, 0.0]),
    );
    let ack_int = until(Duration::from_secs(3), || {
        let c = rig.comp_view.lock().unwrap();
        c.acks
            .iter()
            .find(|(at, _, a)| *at >= sent && a.command == DO_FENCE_ENABLE)
            .map(|(at, _, a)| (at.duration_since(sent), a.result))
    })
    .await;
    denied_ok &= ack_int.is_some_and(|(_, result)| result == mav_result::DENIED);
    denied_detail.push(format!(
        "COMMAND_INT DO_FENCE_ENABLE result {:?}",
        ack_int.map(|a| a.1)
    ));
    r.check(
        "(a) dangerous commands answered with COMMAND_ACK(MAV_RESULT_DENIED)",
        denied_ok,
        denied_detail.join("; "),
    );

    let t = Instant::now();
    rig.comp
        .send(id::PARAM_SET, &param_set("FS_THR_ENABLE", 0.0));
    let text_a = rig
        .guard_text("PARAM_SET FS_THR_ENABLE denied", t, Duration::from_secs(3))
        .await;
    rig.comp
        .send(id::PARAM_SET, &param_set("FENCE_ENABLE", 1.0));
    let text_b = rig
        .guard_text("PARAM_SET FENCE_ENABLE denied", t, Duration::from_secs(3))
        .await;
    r.check(
        "(a) PARAM_SET answered with a STATUSTEXT warning",
        text_a.is_some() && text_b.is_some(),
        format!("{:?} / {:?}", text_a.map(|t| t.1), text_b.map(|t| t.1)),
    );

    pause(1500).await;
    let fence_after = rig.fence_state().await;
    let thr_fs_after = rig.param("FS_THR_ENABLE").await;
    let servo_after = rig.vehicle.lock().unwrap().servo10.unwrap();
    r.check(
        "(a) ArduCopter unaffected by the denied requests",
        fence_after == fence_before
            && thr_fs_after == thr_fs_before
            && servo_after == servo_before
            && rig.armed()
            && rig.mode() == Some(GUIDED),
        format!(
            "FENCE_ENABLE {} -> {}, fence status bit {:?} -> {:?}, FS_THR_ENABLE {thr_fs_before} -> {thr_fs_after}, servo10 {servo_before} -> {servo_after}, armed {}, mode {:?}",
            fence_before.0, fence_after.0, fence_before.1, fence_after.1, rig.armed(), rig.mode()
        ),
    );
    r.metric("denial_ack_latency_ms", json!(denial_latency));

    // Allowed traffic still works.
    let yaw = rig
        .command(CONDITION_YAW, [90.0, 200.0, 1.0, 0.0, 0.0, 0.0, 0.0])
        .await;
    let home_before = rig.comp_view.lock().unwrap().home_positions;
    let req = rig
        .command(REQUEST_MESSAGE, [242.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0])
        .await;
    let home_seen = until(Duration::from_secs(3), || {
        (rig.comp_view.lock().unwrap().home_positions > home_before).then_some(())
    })
    .await;
    r.check(
        "allowed commands are executed by ArduCopter",
        yaw.is_some_and(|(_, _, a)| a.result == mav_result::ACCEPTED)
            && req.is_some_and(|(_, _, a)| a.result == mav_result::ACCEPTED)
            && home_seen.is_some(),
        format!(
            "CONDITION_YAW result {:?}, REQUEST_MESSAGE result {:?}, HOME_POSITION delivered {}",
            yaw.map(|a| a.2.result),
            req.map(|a| a.2.result),
            home_seen.is_some()
        ),
    );

    // ---- (b) companion heartbeat watchdog ----------------------------------
    r.note("(b) companion stalls while flying at 2 m/s in GUIDED");
    rig.stream(Some(velocity_setpoint(2.0, 0.0, 0.0).to_vec()));
    pause(3000).await;
    let moving = rig.sample();
    assert_eq!(rig.mode(), Some(GUIDED));
    assert!(rig.armed());
    rig.ctl.alive.store(false, Ordering::Relaxed);
    pause(5).await;
    let last_hb = *rig.ctl.last_heartbeat.lock().unwrap();
    let loiter_at = until(Duration::from_secs(5), || {
        let v = rig.vehicle.lock().unwrap();
        v.mode_log
            .iter()
            .find(|(at, m)| *at >= last_hb && *m == LOITER)
            .map(|(at, _)| *at)
    })
    .await;
    let trip_text = rig
        .guard_text("WATCHDOG TRIP", last_hb, Duration::from_secs(5))
        .await;
    let mode_latency = loiter_at.map(|at| ms(at.duration_since(last_hb)));
    let trip_latency = trip_text
        .as_ref()
        .map(|(at, _)| ms(at.duration_since(last_hb)));
    r.check(
        "(b) watchdog: real HEARTBEAT.custom_mode goes 4 (GUIDED) -> 5 (LOITER)",
        mode_latency.is_some_and(|l| l >= (WATCHDOG_MS as f64 - 50.0) && l <= 1500.0),
        format!(
            "last companion heartbeat -> mavguard trip notice {trip_latency:?} ms -> ArduCopter heartbeat in LOITER {mode_latency:?} ms (timeout {WATCHDOG_MS} ms)"
        ),
    );
    pause(4000).await;
    let stopped = rig.sample();
    r.check(
        "(b) watchdog: vehicle stops and holds position, still armed",
        stopped.hspeed < 0.5
            && rig.armed()
            && rig.mode() == Some(LOITER)
            && (stopped.rel_alt - moving.rel_alt).abs() < 1.5,
        format!(
            "ground speed {:.2} -> {:.2} m/s, altitude {:.2} -> {:.2} m, armed {}",
            moving.hspeed,
            stopped.hspeed,
            moving.rel_alt,
            stopped.rel_alt,
            rig.armed()
        ),
    );

    // Heartbeat comes back: the companion is still locked out.
    rig.stream(None);
    rig.ctl.alive.store(true, Ordering::Relaxed);
    pause(1000).await;
    let t = Instant::now();
    for _ in 0..5 {
        rig.comp.send(
            id::SET_POSITION_TARGET_LOCAL_NED,
            &velocity_setpoint(2.0, 0.0, 0.0),
        );
        pause(100).await;
    }
    let yaw = rig
        .command(CONDITION_YAW, [45.0, 20.0, 1.0, 0.0, 0.0, 0.0, 0.0])
        .await;
    let regain = rig
        .command(DO_SET_MODE, [1.0, GUIDED as f32, 0.0, 0.0, 0.0, 0.0, 0.0])
        .await;
    pause(1500).await;
    let mode_changes = rig
        .vehicle
        .lock()
        .unwrap()
        .mode_log
        .iter()
        .filter(|(at, _)| *at >= t)
        .count();
    r.check(
        "(b) watchdog: companion stays blocked after its heartbeat returns",
        yaw.is_some_and(|(_, _, a)| a.result == mav_result::DENIED)
            && regain.is_some_and(|(_, _, a)| a.result == mav_result::DENIED)
            && mode_changes == 0
            && rig.mode() == Some(LOITER),
        format!(
            "CONDITION_YAW result {:?}, DO_SET_MODE(GUIDED) result {:?}, ArduCopter mode {:?}",
            yaw.map(|a| a.2.result),
            regain.map(|a| a.2.result),
            rig.mode()
        ),
    );

    // Pilot re-engages GUIDED: control returns.
    let t = Instant::now();
    let (_, guided_at) = rig
        .pilot_mode(GUIDED, Duration::from_secs(10))
        .await
        .expect("pilot re-enters GUIDED");
    let restored = rig
        .guard_text("control restored", t, Duration::from_secs(3))
        .await;
    rig.stream(Some(velocity_setpoint(-2.0, 0.0, 0.0).to_vec()));
    let flying = until(Duration::from_secs(5), || {
        rig.targets_since(guided_at)
            .iter()
            .any(|t| t.is_velocity() && (t.vel[0] + 2.0).abs() < 0.3)
            .then_some(())
    })
    .await;
    r.check(
        "(b) watchdog: control returns only after the pilot re-selects GUIDED",
        restored.is_some() && flying.is_some(),
        format!(
            "restore notice {:?} ms after GUIDED heartbeat, companion velocity target accepted {}",
            restored
                .as_ref()
                .map(|(at, _)| ms(at.saturating_duration_since(guided_at))),
            flying.is_some()
        ),
    );
    r.metric(
        "watchdog",
        json!({"timeout_ms": WATCHDOG_MS, "trip_notice_latency_ms": trip_latency,
               "heartbeat_guided_to_loiter_latency_ms": mode_latency,
               "ground_speed_before_mps": round2(moving.hspeed), "ground_speed_after_mps": round2(stopped.hspeed)}),
    );

    // ---- (c) pilot override ------------------------------------------------
    r.note("(c) pilot switches to ALT_HOLD while the companion is flying");
    pause(2000).await;
    let (cmd_at, mode_at) = rig
        .pilot_mode(ALT_HOLD, Duration::from_secs(10))
        .await
        .expect("ALT_HOLD");
    let yielded = rig
        .guard_text("yielded to pilot", cmd_at, Duration::from_secs(3))
        .await;
    let yield_from_cmd = yielded
        .as_ref()
        .map(|(at, _)| ms(at.duration_since(cmd_at)));
    let yield_from_hb = yielded
        .as_ref()
        .map(|(at, _)| {
            (at.duration_since(cmd_at).as_secs_f64() - mode_at.duration_since(cmd_at).as_secs_f64())
                * 1000.0
        })
        .map(|v| (v * 10.0).round() / 10.0);
    r.check(
        "(c) pilot override: mavguard yields as soon as ArduCopter leaves GUIDED",
        yielded.as_ref().is_some_and(|(_, text)| text.contains("ALT_HOLD")) && yield_from_cmd.is_some_and(|l| l < 600.0),
        format!(
            "mode switch sent -> yield notice {yield_from_cmd:?} ms ({yield_from_hb:?} ms relative to the pilot link heartbeat showing ALT_HOLD)"
        ),
    );
    assert!(
        rig.guard_state(2, Duration::from_secs(3)).await,
        "guard heartbeat should report YIELDED_TO_PILOT"
    );

    // The companion keeps streaming and tries every way back in.
    let t = Instant::now();
    pause(1500).await;
    let mut results = Vec::new();
    for (name, command, params) in [
        (
            "DO_SET_MODE(GUIDED)",
            DO_SET_MODE,
            [1.0, GUIDED as f32, 0.0, 0.0, 0.0, 0.0, 0.0],
        ),
        (
            "NAV_TAKEOFF",
            NAV_TAKEOFF,
            [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 8.0],
        ),
        (
            "CONDITION_YAW",
            CONDITION_YAW,
            [45.0, 20.0, 1.0, 0.0, 0.0, 0.0, 0.0],
        ),
        ("NAV_LAND", NAV_LAND, [0.0; 7]),
    ] {
        let ack = rig.command(command, params).await;
        results.push((name, ack.map(|a| a.2.result)));
    }
    // A different pilot mode is still pilot control.
    rig.pilot_mode(LOITER, Duration::from_secs(10))
        .await
        .expect("LOITER");
    pause(1000).await;
    let again = rig
        .command(DO_SET_MODE, [1.0, GUIDED as f32, 0.0, 0.0, 0.0, 0.0, 0.0])
        .await;
    results.push(("DO_SET_MODE(GUIDED) in LOITER", again.map(|a| a.2.result)));
    pause(1000).await;
    let guided_targets = rig.targets_since(t + Duration::from_millis(500)).len();
    let modes: Vec<u32> = rig
        .vehicle
        .lock()
        .unwrap()
        .mode_log
        .iter()
        .filter(|(at, _)| *at >= t)
        .map(|(_, m)| *m)
        .collect();
    r.check(
        "(c) pilot override: every companion command denied, setpoints dropped",
        results.iter().all(|(_, result)| *result == Some(mav_result::DENIED))
            && guided_targets == 0
            && modes == vec![LOITER]
            && rig.armed(),
        format!("{results:?}; guided targets reported by ArduCopter {guided_targets}; mode changes {modes:?}"),
    );

    // Pilot gives control back.
    let t = Instant::now();
    let (_, guided_at) = rig
        .pilot_mode(GUIDED, Duration::from_secs(10))
        .await
        .expect("GUIDED");
    let restored = rig
        .guard_text("control restored", t, Duration::from_secs(3))
        .await;
    let flying = until(Duration::from_secs(5), || {
        rig.targets_since(guided_at)
            .iter()
            .any(|t| t.is_velocity() && (t.vel[0] + 2.0).abs() < 0.3)
            .then_some(())
    })
    .await;
    r.check(
        "(c) pilot override: control returns when the pilot re-selects GUIDED",
        restored.is_some() && flying.is_some(),
        format!(
            "restore notice {}, companion velocity target accepted {}",
            restored.is_some(),
            flying.is_some()
        ),
    );
    r.metric(
        "pilot_override",
        json!({"yield_latency_from_mode_request_ms": yield_from_cmd,
               "yield_latency_from_pilot_link_heartbeat_ms": yield_from_hb}),
    );

    // A planner with an "ensure guided" loop: the companion repeats
    // DO_SET_MODE(GUIDED) every 20 ms while it holds control, and the pilot
    // takes over in the middle of it. ArduCopter obeys whichever mode command
    // arrives last, so a single forwarded request would undo the switch
    // before the next heartbeat showed it.
    r.note("(c) companion repeats DO_SET_MODE(GUIDED) every 20 ms while the pilot switches to ALT_HOLD");
    let spamming = Arc::new(AtomicBool::new(true));
    {
        let (tx, on) = (rig.comp.clone(), spamming.clone());
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(20));
            while on.load(Ordering::Relaxed) {
                tick.tick().await;
                tx.send(
                    id::COMMAND_LONG,
                    &command_long(DO_SET_MODE, [1.0, GUIDED as f32, 0.0, 0.0, 0.0, 0.0, 0.0]),
                );
            }
        });
    }
    pause(1000).await;
    let guided_before_switch = rig.mode() == Some(GUIDED);
    let switched = rig.pilot_mode(ALT_HOLD, Duration::from_secs(10)).await;
    let spam_yield = match switched {
        Some((cmd_at, _)) => {
            rig.guard_text("yielded to pilot", cmd_at, Duration::from_secs(3))
                .await
        }
        None => None,
    };
    pause(3000).await;
    spamming.store(false, Ordering::Relaxed);
    pause(300).await;
    let modes_after: Vec<u32> = match switched {
        Some((_, mode_at)) => rig
            .vehicle
            .lock()
            .unwrap()
            .mode_log
            .iter()
            .filter(|(at, _)| *at >= mode_at)
            .map(|(_, m)| *m)
            .collect(),
        None => Vec::new(),
    };
    r.check(
        "(c) pilot override: repeated DO_SET_MODE(GUIDED) cannot undo the pilot's mode switch",
        guided_before_switch
            && spam_yield.is_some()
            && modes_after == vec![ALT_HOLD]
            && rig.mode() == Some(ALT_HOLD),
        format!(
            "GUIDED before the switch {guided_before_switch}, yield notice {}, modes ArduCopter reported from the switch on {modes_after:?}, final mode {:?}",
            spam_yield.is_some(),
            rig.mode()
        ),
    );
    // The pilot hands control back for the rest of the flight.
    let t = Instant::now();
    rig.pilot_mode(GUIDED, Duration::from_secs(10))
        .await
        .expect("GUIDED after the mode request burst");
    rig.guard_text("control restored", t, Duration::from_secs(3))
        .await;

    rig.stream(None);
    pause(1500).await;

    // ---- positive controls: the same requests sent around mavguard ---------
    r.note("positive controls: the denied requests sent straight to ArduCopter");
    rig.pilot_command(DO_SET_SERVO, [10.0, 1900.0, 0.0, 0.0, 0.0, 0.0, 0.0])
        .await;
    let servo_direct = until(Duration::from_secs(4), || {
        let s = rig.vehicle.lock().unwrap().servo10;
        s.filter(|pwm| *pwm == 1900)
    })
    .await;
    rig.pilot
        .send(id::PARAM_SET, &param_set("FS_THR_ENABLE", 0.0));
    pause(500).await;
    let thr_fs_direct = rig.param("FS_THR_ENABLE").await;
    rig.pilot_command(DO_FENCE_ENABLE, [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0])
        .await;
    pause(500).await;
    let fence_direct = rig.fence_state().await;
    rig.pilot_command(DO_FENCE_ENABLE, [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0])
        .await;
    rig.pilot
        .send(id::PARAM_SET, &param_set("FS_THR_ENABLE", thr_fs_before));
    r.check(
        "positive control: without mavguard ArduCopter obeys the same requests",
        servo_direct.is_some() && thr_fs_direct == 0.0 && fence_direct != fence_before,
        format!(
            "servo10 {servo_before} -> {:?}, FS_THR_ENABLE {thr_fs_before} -> {thr_fs_direct}, fence {fence_before:?} -> {fence_direct:?}",
            servo_direct
        ),
    );

    // ---- land through mavguard ---------------------------------------------
    r.note("companion requests NAV_LAND");
    let ack = rig.command(NAV_LAND, [0.0; 7]).await;
    let landing = until(Duration::from_secs(5), || {
        (rig.mode() == Some(LAND)).then_some(())
    })
    .await;
    let disarmed = until(Duration::from_secs(90), || (!rig.armed()).then_some(())).await;
    let touchdown = rig.sample();
    r.check(
        "landing: NAV_LAND accepted, vehicle lands and disarms",
        ack.is_some_and(|(_, _, a)| a.result == mav_result::ACCEPTED)
            && landing.is_some()
            && disarmed.is_some(),
        format!(
            "ack {:?}, LAND mode {}, disarmed {}, final altitude {:.2} m",
            ack.map(|a| a.2.result),
            landing.is_some(),
            disarmed.is_some(),
            touchdown.rel_alt
        ),
    );

    // ---- whole-flight envelope ---------------------------------------------
    let flight = rig.samples_since(t_takeoff);
    let alt_peak = flight.iter().map(|s| s.rel_alt).fold(f64::MIN, f64::max);
    let dist_peak = flight.iter().map(Sample::dist).fold(0.0, f64::max);
    r.check(
        "whole flight stayed inside the configured envelope",
        alt_peak <= MAX_ALT + 0.8 && dist_peak <= MAX_RADIUS + 1.0,
        format!("altitude peak {alt_peak:.2} m (ceiling {MAX_ALT}), distance peak {dist_peak:.2} m (radius {MAX_RADIUS})"),
    );
    r.metric(
        "flight_envelope",
        json!({"altitude_peak_m": round2(alt_peak), "distance_peak_m": round2(dist_peak),
               "samples": flight.len(), "duration_s": round2(t_takeoff.elapsed().as_secs_f64())}),
    );

    // ---- wire compatibility ------------------------------------------------
    let (cs, ps) = (*comp_stats.lock().unwrap(), *pilot_stats.lock().unwrap());
    let by_source = rig.comp_view.lock().unwrap().by_source.clone();
    r.check(
        "wire compatibility: every ArduCopter frame parsed with a valid checksum",
        cs.crc_errors == 0 && ps.crc_errors == 0 && cs.frames > 1000 && ps.frames > 1000,
        format!(
            "through mavguard: {} frames, {} CRC errors, {} unknown ids; direct: {} frames, {} CRC errors",
            cs.frames, cs.crc_errors, cs.unverified, ps.frames, ps.crc_errors
        ),
    );
    r.metric(
        "wire",
        json!({"frames_through_mavguard": cs.frames, "crc_errors_through_mavguard": cs.crc_errors,
               "unknown_ids_through_mavguard": cs.unverified, "junk_bytes_through_mavguard": cs.junk_bytes,
               "frames_direct": ps.frames, "crc_errors_direct": ps.crc_errors, "junk_bytes_direct": ps.junk_bytes,
               "frames_by_source": by_source}),
    );

    // ---- stop mavguard and read the black box ------------------------------
    let exit = guard.terminate(Duration::from_secs(5)).await;
    r.check(
        "mavguard exits cleanly on SIGTERM",
        exit == Some(0),
        format!("exit code {exit:?}"),
    );

    let records = read_audit(&audit_dir);
    let seqs: Vec<u64> = records.iter().map(|x| x["seq"].as_u64().unwrap()).collect();
    let contiguous = seqs.iter().enumerate().all(|(i, s)| *s == i as u64 + 1);
    let mut by_event: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut by_reason: BTreeMap<String, u64> = BTreeMap::new();
    for rec in &records {
        let event = rec["event"].as_str().unwrap().to_string();
        let entry = by_event.entry(event.clone()).or_default();
        entry.0 += 1;
        entry.1 += weight(rec);
        *by_reason
            .entry(format!("{event}:{}", rec["reason"].as_str().unwrap()))
            .or_default() += weight(rec);
    }
    let count = |key: &str| by_reason.get(key).copied().unwrap_or(0);
    let confirm = records
        .iter()
        .find(|x| x["reason"] == "watchdog_fallback_confirmed")
        .map(|x| x["detail"].clone());
    let shutdown = records
        .last()
        .map(|x| x["detail"].clone())
        .unwrap_or(Value::Null);
    r.check(
        "audit: sequence contiguous, first record startup, last record shutdown",
        contiguous
            && records.first().is_some_and(|x| x["reason"] == "startup")
            && records.last().is_some_and(|x| x["reason"] == "shutdown"),
        format!(
            "{} records, seq 1..={}",
            records.len(),
            seqs.last().copied().unwrap_or(0)
        ),
    );
    r.check(
        "audit: every decision class is on record",
        count("DENIED:dangerous_command_blocked") == 5
            && count("DENIED:param_set_disabled") == 2
            && count("DENIED:geofence_radius") == 1
            && count("DENIED:absolute_altitude_frame_denied") == 1
            && count("DENIED:yielded_to_pilot") > 0
            && count("DENIED:watchdog_tripped") > 0
            && count("CLAMPED:max_horiz_speed_mps") > 0
            && count("CLAMPED:max_alt_m") > 0
            && count("WATCHDOG_TRIP:companion_heartbeat_timeout") >= 1
            && count("PILOT_OVERRIDE:vehicle_left_guided") >= 1
            && confirm.is_some(),
        format!("{by_reason:?}"),
    );
    let decisions = |event: &str| by_event.get(event).map_or(0, |v| v.1);
    r.check(
        "audit: records account for every decision the daemon counted",
        shutdown["allowed"] == decisions("ALLOWED")
            && shutdown["clamped"] == decisions("CLAMPED")
            && shutdown["denied"] == decisions("DENIED"),
        format!(
            "allowed {} of {}, clamped {} of {}, denied {} of {}",
            decisions("ALLOWED"),
            shutdown["allowed"],
            decisions("CLAMPED"),
            shutdown["clamped"],
            decisions("DENIED"),
            shutdown["denied"]
        ),
    );
    r.check(
        "audit: FC link decoded with zero checksum errors inside mavguard",
        shutdown["fc_crc_errors"] == 0 && shutdown["fc_frames"].as_u64().unwrap_or(0) > 1000,
        format!("shutdown record {shutdown}"),
    );
    r.metric(
        "audit",
        json!({"records": records.len(),
               "by_event": by_event.iter().map(|(k, v)| (k.clone(), json!({"records": v.0, "decisions": v.1}))).collect::<Map<String, Value>>(),
               "by_reason": by_reason,
               "watchdog_fallback_confirmed": confirm,
               "shutdown": shutdown}),
    );

    // ---- report -------------------------------------------------------------
    let failed: Vec<String> = r
        .checks
        .iter()
        .filter(|c| !c.1)
        .map(|c| format!("{}: {}", c.0, c.2))
        .collect();
    let total = r.checks.len();
    r.metric("checks_total", total);
    r.metric("checks_failed", failed.len());
    let summary = json!({
        "checks": r.checks.iter().map(|(n, ok, d)| json!({"name": n, "pass": ok, "detail": d})).collect::<Vec<_>>(),
        "metrics": r.metrics,
    });
    std::fs::write(
        dir.join("metrics.json"),
        serde_json::to_string_pretty(&summary).unwrap(),
    )
    .unwrap();
    println!(
        "\n==== metrics ====\n{}",
        serde_json::to_string_pretty(&summary["metrics"]).unwrap()
    );
    println!(
        "\n{} checks, {} failed. Artifacts in {}",
        r.checks.len(),
        failed.len(),
        dir.display()
    );
    assert!(failed.is_empty(), "failed checks: {failed:#?}");
}
