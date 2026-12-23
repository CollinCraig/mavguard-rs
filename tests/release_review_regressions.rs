//! Regression tests for the seven blocking findings of the 2026-12-22 release
//! review, RR-1 to RR-7. Each one drives the public API with the review's
//! failure scenario and asserts the fixed behavior, so it fails on the code
//! that was reviewed. The clock is simulated and the tests are deterministic.
//!
//! The writer half of RR-1, frames already handed to the link, is covered by
//! the unit tests in `src/transport.rs` and `src/daemon.rs`.

mod common;

use common::*;
use mavguard::audit::{Kind, MemorySink};
use mavguard::config::Config;
use mavguard::guard::{Guard, Output};
use mavguard::mavlink_v2::{encode, Frame, Header, Parser};
use mavguard::messages::*;

const COMPANION: (u8, u8) = (42, 190);
const PEER: u64 = 7;
const GUIDED: u32 = 4;
const ALT_HOLD: u32 = 2;
const LOITER: f32 = 5.0;
const LAND: f32 = 9.0;

fn load(yaw_limit: &str, extra: &str) -> Result<Config, String> {
    Config::from_toml(&format!(
        r#"
[link]
fc = "tcp://127.0.0.1:5760"
companion = ["tcp-listen://127.0.0.1:0"]

[limits]
min_alt_m = 2.0
max_alt_m = 30.0
max_radius_m = 100.0
max_horiz_speed_mps = 5.0
max_climb_rate_mps = 2.0
max_descent_rate_mps = 1.5
max_yaw_rate_rad_s = {yaw_limit}

[commands]
allow = ["NAV_LAND", "DO_SET_MODE", "CONDITION_YAW", "SET_MESSAGE_INTERVAL"]

[audit]
dir = "unused"
coalesce_window_ms = 0
stats_interval_s = 0

{extra}
"#
    ))
    .map_err(|e| e.to_string())
}

fn frame(who: (u8, u8), msgid: u32, payload: &[u8]) -> Frame {
    let bytes = encode(Header::v2(0, who.0, who.1), msgid, payload).unwrap();
    let mut p = Parser::new();
    p.push(&bytes);
    p.next_frame().unwrap()
}

fn position(boot_ms: u32, rel_alt_m: f64) -> [u8; GlobalPositionInt::LEN] {
    let mut p = global_position(rel_alt_m);
    p[..4].copy_from_slice(&boot_ms.to_le_bytes());
    p
}

/// A guard whose output nobody takes away: `out` is the queue to the flight
/// controller on a link that has stopped accepting data.
struct Rig {
    guard: Guard,
    sink: MemorySink,
    out: Vec<Output>,
}

impl Rig {
    /// Vehicle armed in GUIDED at 10 m over home, companion in control, all
    /// at time 0.
    fn flying(extra: &str) -> Rig {
        let sink = MemorySink::new();
        let cfg = load("1.0", extra).unwrap();
        let mut r = Rig {
            guard: Guard::new(cfg.guard, Box::new(sink.clone()), 0),
            sink,
            out: Vec::new(),
        };
        r.vehicle(GUIDED, true, 0);
        r.fc(id::GLOBAL_POSITION_INT, &position(0, 10.0), 0);
        r.alive(0);
        assert_eq!(r.state(), "ACTIVE");
        r.out.clear();
        r
    }

    fn state(&self) -> &'static str {
        self.guard.state().as_str()
    }

    fn fc(&mut self, msgid: u32, payload: &[u8], now: u64) {
        self.guard
            .on_fc_frame(frame((1, 1), msgid, payload), now, &mut self.out);
    }

    fn vehicle(&mut self, mode: u32, armed: bool, now: u64) {
        self.fc(id::HEARTBEAT, &vehicle_heartbeat(mode, armed), now);
    }

    fn companion(&mut self, msgid: u32, payload: &[u8], now: u64) {
        self.guard
            .on_companion_frame(PEER, frame(COMPANION, msgid, payload), now, &mut self.out);
    }

    fn alive(&mut self, now: u64) {
        self.companion(id::HEARTBEAT, &companion_heartbeat(), now);
    }

    fn tick(&mut self, now: u64) {
        self.guard.on_tick(now, &mut self.out);
    }

    /// Everything waiting for the flight controller.
    fn to_fc(&self) -> Vec<Frame> {
        self.out
            .iter()
            .filter_map(|o| match o {
                Output::ToFc(b) | Output::ToFcUrgent(b) => {
                    let mut p = Parser::new();
                    p.push(b);
                    Some(p.next_frame().unwrap())
                }
                _ => None,
            })
            .collect()
    }

    /// Modes the queued DO_SET_MODE commands ask for.
    fn modes(&self) -> Vec<f32> {
        self.to_fc()
            .iter()
            .filter_map(as_command)
            .filter(|c| c.command == 176)
            .map(|c| c.params[1])
            .collect()
    }

    /// Setpoints and commands, without the guard's own heartbeats and
    /// requests.
    fn control(&self) -> usize {
        self.to_fc()
            .iter()
            .filter(|f| {
                as_local_setpoint(f).is_some()
                    || as_command(f).is_some_and(|c| [21, 115, 176].contains(&c.command))
            })
            .count()
    }

    fn denials(&self) -> Vec<String> {
        self.sink
            .events()
            .into_iter()
            .filter(|e| e.kind == Kind::Denied)
            .map(|e| e.reason)
            .collect()
    }
}

/// RR-1: a fallback command still in the queue when the pilot takes over must
/// not switch the vehicle out of the pilot's mode afterwards.
#[test]
fn rr1_pilot_takeover_cancels_a_queued_fallback() {
    for (mode, armed) in [(ALT_HOLD, true), (GUIDED, false)] {
        let mut r = Rig::flying("");
        r.vehicle(GUIDED, true, 400);
        r.tick(510);
        assert_eq!(r.modes(), [LOITER], "the watchdog tripped");
        assert_eq!(r.control(), 2, "zero velocity and LOITER");
        r.vehicle(mode, armed, 520);
        assert_eq!(r.control(), 0, "mode {mode}, armed {armed}");
        // The same goes for what the companion asked for before the takeover.
        let mut r = Rig::flying("");
        let land = command_long(21, [0.0; 7]);
        r.companion(id::COMMAND_LONG, &land, 100);
        r.companion(
            id::SET_POSITION_TARGET_LOCAL_NED,
            &velocity_setpoint(1.0, 0.0, 0.0),
            100,
        );
        assert_eq!(r.control(), 2);
        r.vehicle(mode, armed, 110);
        assert_eq!(r.control(), 0, "mode {mode}, armed {armed}");
    }
    // A heartbeat that confirms GUIDED cancels nothing.
    let mut r = Rig::flying("");
    r.vehicle(GUIDED, true, 400);
    r.tick(510);
    r.vehicle(GUIDED, true, 520);
    assert_eq!(r.modes(), [LOITER]);

    // A disarmed GUIDED vehicle can still accept a companion mode command;
    // leaving GUIDED must cancel that queued command too.
    let cfg = load("1.0", "").unwrap();
    let mut r = Rig {
        guard: Guard::new(cfg.guard, Box::new(MemorySink::new()), 0),
        sink: MemorySink::new(),
        out: Vec::new(),
    };
    r.vehicle(GUIDED, false, 0);
    r.fc(id::GLOBAL_POSITION_INT, &position(0, 0.0), 0);
    r.alive(0);
    r.out.clear();
    let set_loiter = command_long(176, [1.0, LOITER, 0.0, 0.0, 0.0, 0.0, 0.0]);
    r.companion(id::COMMAND_LONG, &set_loiter, 50);
    assert_eq!(r.modes(), [LOITER]);
    r.vehicle(ALT_HOLD, false, 60);
    assert_eq!(r.control(), 0);
}

/// The same when the heartbeat that shows the disarm states no mode. Its
/// arming bit is valid all the same.
#[test]
fn rr1_disarm_without_a_mode_cancels_a_queued_fallback() {
    let mut r = Rig::flying("");
    r.vehicle(GUIDED, true, 1000);
    assert_eq!(r.modes(), [LOITER], "control: the fallback is queued");
    let hb = Heartbeat {
        base_mode: 0,
        ..Heartbeat::decode(
            &frame((1, 1), id::HEARTBEAT, &vehicle_heartbeat(GUIDED, false)).payload_padded(),
        )
    };
    r.fc(id::HEARTBEAT, &hb.encode(), 1010);
    assert!(r.modes().is_empty(), "{:?}", r.modes());
    assert!(r.out.iter().any(|o| matches!(o, Output::CancelToFc)));
}

/// RR-2: with retries faster than the autopilot's heartbeat, each retry made
/// the attempt before it impossible to judge, and LAND never came.
#[test]
fn rr2_retries_do_not_postpone_the_escalation() {
    let mut r = Rig::flying("[watchdog]\nretry_interval_ms = 200\nvehicle_state_timeout_ms = 1000");
    for now in (10..=4000).step_by(10) {
        // The autopilot stays in GUIDED: it refuses LOITER every time.
        if now % 330 == 0 {
            r.vehicle(GUIDED, true, now);
        }
        r.tick(now);
    }
    let modes = r.modes();
    let refused = modes.iter().take_while(|m| **m == LOITER).count();
    assert!(modes.contains(&LAND), "never escalated: {modes:?}");
    // Trip at 510, two refusals at 660 or 990 and 1320 at the latest.
    assert!(refused <= 5, "escalated after {refused} attempts");
}

/// RR-3: the vehicle descended from 11 m to 10 m between the two position
/// messages. Mixed, they moved the EKF origin and let a 31 m target through a
/// 30 m ceiling.
#[test]
fn rr3_target_above_the_ceiling_is_not_hidden_by_older_telemetry() {
    let mut r = Rig::flying("");
    let local = LocalPositionNed {
        time_boot_ms: 200,
        x: 0.0,
        y: 0.0,
        z: -11.0,
        vx: 0.0,
        vy: 0.0,
        vz: 1.0,
    };
    r.fc(id::LOCAL_POSITION_NED, &local.encode(), 200);
    r.fc(id::GLOBAL_POSITION_INT, &position(400, 10.0), 400);
    r.vehicle(GUIDED, true, 400);
    r.alive(400);
    r.out.clear();
    // Frame 1 is LOCAL_NED: z counts from the EKF origin, which is at home.
    let target = position_setpoint(1, 0.0, 0.0, -31.0);
    r.companion(id::SET_POSITION_TARGET_LOCAL_NED, &target, 410);
    for f in r.to_fc() {
        let z = as_local_setpoint(&f).unwrap().z;
        assert!(z >= -30.0, "target {} m above home was forwarded", -z);
    }
}

/// RR-4: a heartbeat that arrives after the deadline but before the next tick
/// used to make the overrun disappear.
#[test]
fn rr4_late_heartbeat_does_not_erase_the_missed_deadline() {
    let mut r = Rig::flying("");
    r.vehicle(GUIDED, true, 400);
    r.tick(500);
    assert_eq!(r.state(), "ACTIVE");
    r.alive(505);
    r.tick(510);
    assert_eq!(r.modes(), [LOITER]);
    assert_eq!(r.state(), "WATCHDOG_TRIPPED");
}

fn mavlink1(msgid: u8, crc_extra: u8, payload: &[u8]) -> Vec<u8> {
    let mut f = vec![0xFE, payload.len() as u8, 0, 1, 1, msgid];
    f.extend_from_slice(payload);
    let mut crc = 0xFFFFu16;
    for b in f[1..].iter().chain([&crc_extra]) {
        let mut t = b ^ crc as u8;
        t ^= t << 4;
        let t = t as u16;
        crc = (crc >> 8) ^ (t << 8) ^ (t << 3) ^ (t >> 4);
    }
    f.extend_from_slice(&crc.to_le_bytes());
    f
}

/// RR-5: MAVLink 1 has no payload truncation, so a HEARTBEAT that is not 9
/// bytes long is malformed.
#[test]
fn rr5_mavlink1_heartbeat_of_the_wrong_length_is_rejected() {
    let hb = vehicle_heartbeat(GUIDED, true);
    let parsed = |payload: &[u8]| {
        let mut p = Parser::new();
        p.push(&mavlink1(0, 50, payload));
        p.next_frame()
    };
    assert!(parsed(&hb).is_some(), "a valid MAVLink 1 heartbeat passes");
    assert!(parsed(&hb[..8]).is_none());
    assert!(parsed(&hb[..7]).is_none());
    let mut long = hb.to_vec();
    long.push(0);
    assert!(parsed(&long).is_none());
}

/// RR-5: `custom_mode` means something only when the autopilot says so in
/// `base_mode`.
#[test]
fn rr5_heartbeat_without_the_custom_mode_flag_grants_no_control() {
    let hb = vehicle_heartbeat(GUIDED, true);
    // Armed, custom_mode 4, but without MAV_MODE_FLAG_CUSTOM_MODE_ENABLED.
    let mut unflagged = hb;
    unflagged[6] &= !1;
    let cfg = load("1.0", "").unwrap();
    let mut r = Rig {
        guard: Guard::new(cfg.guard, Box::new(MemorySink::new()), 0),
        sink: MemorySink::new(),
        out: Vec::new(),
    };
    r.fc(id::HEARTBEAT, &unflagged, 0);
    r.fc(id::GLOBAL_POSITION_INT, &position(0, 10.0), 0);
    r.alive(0);
    let sp = velocity_setpoint(1.0, 0.0, 0.0);
    r.companion(id::SET_POSITION_TARGET_LOCAL_NED, &sp, 10);
    assert_eq!(r.control(), 0);
    r.fc(id::HEARTBEAT, &hb, 20);
    r.companion(id::SET_POSITION_TARGET_LOCAL_NED, &sp, 30);
    assert_eq!(r.control(), 1);
}

/// RR-6: a yaw rate or altitude limit that underflows, becomes subnormal or
/// overflows as a 32-bit float must be refused at load.
#[test]
fn rr6_limits_that_cannot_be_sent_are_refused_at_load() {
    for limit in ["1e-50", "1e-9", "1e38", "1e40"] {
        match load(limit, "") {
            Err(e) => assert!(e.contains("max_yaw_rate_rad_s"), "{limit}: {e}"),
            Ok(_) => panic!("max_yaw_rate_rad_s = {limit} was accepted"),
        }
    }
    assert!(load("0.01", "").is_ok());

    let load_alt = |min_alt: &str, max_alt: &str| {
        Config::from_toml(&format!(
            r#"
[link]
fc = "tcp://127.0.0.1:5760"
companion = ["tcp-listen://127.0.0.1:0"]

[limits]
min_alt_m = {min_alt}
max_alt_m = {max_alt}
max_radius_m = 100.0
max_horiz_speed_mps = 5.0
max_climb_rate_mps = 2.0
max_descent_rate_mps = 1.5
max_yaw_rate_rad_s = 1.0

[audit]
dir = "unused"
"#
        ))
        .map_err(|e| e.to_string())
    };
    for (min_alt, max_alt, field) in [
        ("1e-50", "30.0", "min_alt_m"),
        ("1e-40", "30.0", "min_alt_m"),
        ("0.0", "1e-40", "max_alt_m"),
        ("0.0", "1e40", "max_alt_m"),
    ] {
        match load_alt(min_alt, max_alt) {
            Err(e) => assert!(e.contains(field), "{min_alt}..{max_alt}: {e}"),
            Ok(_) => panic!("altitude {min_alt}..{max_alt} was accepted"),
        }
    }
    assert!(load_alt("0.0", "30.0").is_ok());
}

/// RR-7: the companion could ask for a 500 ms heartbeat interval although the
/// guard trusts a heartbeat for only 400 ms.
#[test]
fn rr7_heartbeat_interval_must_fit_the_state_timeout() {
    let ask = |interval_us: f32| {
        let mut r = Rig::flying("[watchdog]\nvehicle_state_timeout_ms = 400");
        let p = [0.0, interval_us, 0.0, 0.0, 0.0, 0.0, 0.0];
        r.companion(id::COMMAND_LONG, &command_long(511, p), 10);
        (r.to_fc().len(), r.denials())
    };
    let refused = (0, vec!["protected_stream_interval".to_string()]);
    assert_eq!(ask(500_000.0), refused);
    assert_eq!(ask(200_001.0), refused);
    assert_eq!(ask(200_000.0), (1, vec![]));
}
