//! Regression tests for the defensive security audit of 2026-12-15, findings
//! MG-1 to MG-9. Each test feeds the audit's reproduction input and asserts
//! the fixed behavior, so it fails on the code the audit ran against.
//!
//! MG-1 and MG-8 run the whole daemon over real loopback sockets. The others
//! drive the guard and policy engine directly and are fully deterministic.

mod common;

use common::*;
use mavguard::audit::{AuditSink, Kind, MemorySink};
use mavguard::config::Config;
use mavguard::daemon::Daemon;
use mavguard::guard::{Guard, Output};
use mavguard::mavlink_v2::{encode, Frame, Header, Parser};
use mavguard::messages::*;
use mavguard::policy::{fence_velocity, HomeSource, PolicyEngine, Verdict};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

const LAT: i32 = -353_632_610;
const LON: i32 = 1_491_652_300;
const COMPANION: (u8, u8) = (42, 190);

fn config(link: &str, limits: &str, commands: &str) -> Config {
    let text = format!(
        r#"
[link]
{link}
companion = ["tcp-listen://127.0.0.1:0"]

[limits]
min_alt_m = 2.0
max_alt_m = 30.0
max_climb_rate_mps = 2.0
max_descent_rate_mps = 1.5
{limits}

[commands]
{commands}

[audit]
dir = "unused"
coalesce_window_ms = 0
stats_interval_s = 0
"#
    );
    Config::from_toml(&text).expect("valid configuration")
}

const STD_LIMITS: &str =
    "max_radius_m = 100.0\nmax_horiz_speed_mps = 5.0\nmax_yaw_rate_rad_s = 0.2";
const STD_COMMANDS: &str = r#"allow = ["COMPONENT_ARM_DISARM", "NAV_TAKEOFF", "NAV_LAND", "DO_SET_MODE", "CONDITION_YAW"]"#;
const TCP_FC: &str = r#"fc = "tcp://127.0.0.1:5760""#;

fn std_config() -> Config {
    config(TCP_FC, STD_LIMITS, STD_COMMANDS)
}

fn frame(sys: u8, comp: u8, msgid: u32, payload: &[u8]) -> Frame {
    let bytes = encode(Header::v2(0, sys, comp), msgid, payload).unwrap();
    let mut p = Parser::new();
    p.push(&bytes);
    p.next_frame().unwrap()
}

fn gpi_north(north_m: f64, t_ms: u32) -> [u8; GlobalPositionInt::LEN] {
    let dlat = (north_m / 6_378_100.0).to_degrees();
    GlobalPositionInt {
        time_boot_ms: t_ms,
        lat: LAT + (dlat * 1e7).round() as i32,
        lon: LON,
        alt: 594_000,
        relative_alt: 10_000,
        vx: 0,
        vy: 0,
        vz: 0,
        hdg: 0,
    }
    .encode()
}

fn decoded<T>(payload: &[u8], decode: impl Fn(&Padded) -> T) -> T {
    let mut b = [0u8; 255];
    b[..payload.len()].copy_from_slice(payload);
    decode(&b)
}

/// Guard with the vehicle armed in GUIDED at 10 m over home and a live
/// companion that does not use the ground station's identity.
fn active_guard(cfg: &Config) -> (Guard, MemorySink) {
    let sink = MemorySink::new();
    let audit: Box<dyn AuditSink> = Box::new(sink.clone());
    let mut g = Guard::new(cfg.guard.clone(), audit, 0);
    let mut out = Vec::new();
    g.on_fc_frame(
        frame(1, 1, id::HEARTBEAT, &vehicle_heartbeat(4, true)),
        10,
        &mut out,
    );
    g.on_fc_frame(
        frame(1, 1, id::GLOBAL_POSITION_INT, &gpi_north(0.0, 0)),
        10,
        &mut out,
    );
    g.on_companion_frame(
        7,
        frame(
            COMPANION.0,
            COMPANION.1,
            id::HEARTBEAT,
            &companion_heartbeat(),
        ),
        20,
        &mut out,
    );
    assert_eq!(g.state().as_str(), "ACTIVE");
    (g, sink)
}

fn to_fc(out: &[Output]) -> Vec<Vec<u8>> {
    out.iter()
        .filter_map(|o| match o {
            Output::ToFc(b) | Output::ToFcUrgent(b) => Some(b.clone()),
            _ => None,
        })
        .collect()
}

fn last_reason(sink: &MemorySink) -> String {
    sink.events()
        .last()
        .expect("an audit record")
        .reason
        .clone()
}

// ---- MG-1 --------------------------------------------------------------------

/// With `fc = udp://...` any socket that could reach the port used to be
/// accepted as the autopilot: spoofed GUIDED heartbeats restored companion
/// control while the real vehicle was in LOITER, and the spoofer received the
/// stream meant for the flight controller.
#[tokio::test]
async fn mg1_udp_fc_link_ignores_a_spoofed_autopilot() {
    // The real autopilot's socket exists first, so its address can be
    // configured as the only accepted peer.
    let real = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let real_addr = real.local_addr().unwrap();
    let cfg = config(
        &format!("fc = \"udp://127.0.0.1:0\"\nfc_peer = \"{real_addr}\""),
        "max_radius_m = 100.0\nmax_horiz_speed_mps = 5.0\nmax_yaw_rate_rad_s = 1.0",
        "",
    );
    let sink = MemorySink::new();
    let audit: Box<dyn AuditSink> = Box::new(sink.clone());
    let daemon = Daemon::bind(&cfg, audit).await.unwrap();
    let fc_addr = daemon.fc_addr().unwrap();
    let comp_addr = daemon.companion_addrs()[0].unwrap();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let join = tokio::spawn(daemon.run(async move {
        let _ = stop_rx.await;
    }));

    // The attacker speaks first, claiming to be system 1 component 1 in
    // GUIDED, before the real autopilot has said anything.
    let attacker = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for i in 0..5u8 {
        let spoof = encode(
            Header::v2(i, 1, 1),
            id::HEARTBEAT,
            &vehicle_heartbeat(4, true),
        )
        .unwrap();
        attacker.send_to(&spoof, fc_addr).await.unwrap();
    }

    // The real autopilot: the pilot holds LOITER (mode 5), armed, 5 Hz.
    let setpoints = Arc::new(AtomicU64::new(0));
    {
        let (real, got) = (real.clone(), setpoints.clone());
        tokio::spawn(async move {
            let mut p = Parser::new();
            let mut buf = vec![0u8; 65536];
            while let Ok((n, _)) = real.recv_from(&mut buf).await {
                p.push(&buf[..n]);
                while let Some(f) = p.next_frame() {
                    if f.msgid == id::SET_POSITION_TARGET_LOCAL_NED && f.sysid == COMPANION.0 {
                        got.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        });
    }
    {
        let real = real.clone();
        tokio::spawn(async move {
            let mut seq = 0u8;
            loop {
                for (m, p) in [
                    (id::HEARTBEAT, vehicle_heartbeat(5, true).to_vec()),
                    (id::GLOBAL_POSITION_INT, gpi_north(0.0, 0).to_vec()),
                ] {
                    seq = seq.wrapping_add(1);
                    let bytes = encode(Header::v2(seq, 1, 1), m, &p).unwrap();
                    let _ = real.send_to(&bytes, fc_addr).await;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        });
    }
    let comp = Link::connect_tcp(
        &comp_addr.to_string(),
        COMPANION.0,
        COMPANION.1,
        Duration::from_secs(5),
    )
    .await;
    let hb = comp.sender();
    tokio::spawn(async move {
        loop {
            hb.send(id::HEARTBEAT, &companion_heartbeat());
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    tokio::time::sleep(Duration::from_millis(700)).await;

    // Interleave spoofed GUIDED heartbeats with companion setpoints.
    for i in 0..20u8 {
        let spoof = encode(
            Header::v2(i, 1, 1),
            id::HEARTBEAT,
            &vehicle_heartbeat(4, true),
        )
        .unwrap();
        attacker.send_to(&spoof, fc_addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(3)).await;
        comp.send(
            id::SET_POSITION_TARGET_LOCAL_NED,
            &velocity_setpoint(1.0, 0.0, 0.0),
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Nothing the daemon sends goes to the attacker.
    let mut buf = vec![0u8; 65536];
    let mut copies = 0;
    while let Ok(Ok(_)) =
        tokio::time::timeout(Duration::from_millis(100), attacker.recv_from(&mut buf)).await
    {
        copies += 1;
    }
    let _ = stop_tx.send(());
    let _ = join.await;

    let events = sink.events();
    let restored = events
        .iter()
        .filter(|e| e.reason == "companion_control_restored")
        .count();
    let refused: Vec<_> = events
        .iter()
        .filter(|e| e.reason == "fc_datagram_refused")
        .collect();
    assert_eq!(
        setpoints.load(Ordering::Relaxed),
        0,
        "setpoints reached the real FC in LOITER"
    );
    assert_eq!(restored, 0, "spoofed heartbeats restored companion control");
    assert_eq!(copies, 0, "the attacker received FC traffic");
    assert!(!refused.is_empty(), "refusals are audited");
    assert_eq!(
        refused[0].detail["from"],
        attacker.local_addr().unwrap().to_string()
    );
    // The real vehicle was seen, and only in LOITER.
    let seen: Vec<_> = events
        .iter()
        .filter(|e| e.reason == "vehicle_seen")
        .collect();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].detail["mode"], 5);
}

// ---- MG-2 --------------------------------------------------------------------

/// Commands and setpoints addressed to another system were judged against
/// this vehicle's state and forwarded byte for byte.
#[test]
fn mg2_target_system_and_component_are_checked() {
    let c = std_config();
    let (mut g, sink) = active_guard(&c);
    let arm = CommandLong {
        params: [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
        command: 400,
        target_system: 7,
        target_component: 1,
        confirmation: 0,
    }
    .encode();
    let mut out = Vec::new();
    g.on_companion_frame(
        7,
        frame(COMPANION.0, COMPANION.1, id::COMMAND_LONG, &arm),
        30,
        &mut out,
    );
    assert!(to_fc(&out).is_empty(), "ARM for system 7 forwarded");
    assert_eq!(last_reason(&sink), "wrong_target");

    let mut sp = decoded(
        &velocity_setpoint(1.0, 0.0, 0.0),
        SetPositionTargetLocalNed::decode,
    );
    sp.target_system = 9;
    let mut out = Vec::new();
    g.on_companion_frame(
        7,
        frame(
            COMPANION.0,
            COMPANION.1,
            id::SET_POSITION_TARGET_LOCAL_NED,
            &sp.encode(),
        ),
        31,
        &mut out,
    );
    assert!(to_fc(&out).is_empty(), "setpoint for system 9 forwarded");
    assert_eq!(last_reason(&sink), "wrong_target");

    // The same frames addressed to the vehicle still go through.
    sp.target_system = 1;
    let mut out = Vec::new();
    g.on_companion_frame(
        7,
        frame(
            COMPANION.0,
            COMPANION.1,
            id::SET_POSITION_TARGET_LOCAL_NED,
            &sp.encode(),
        ),
        32,
        &mut out,
    );
    assert_eq!(to_fc(&out).len(), 1);
}

// ---- MG-3 --------------------------------------------------------------------

/// On or outside the fence the inbound velocity was not capped, so one
/// accepted setpoint could carry the vehicle through the fence and out the
/// far side.
#[test]
fn mg3_inbound_setpoint_cannot_fly_through_the_fence() {
    let r = fence_velocity((10.0, 0.0), (-10.0, 0.0), 10.0, 3.0).unwrap();
    let end = 10.0 + r.0 * 3.0;
    assert!(
        end >= -10.0 - 1e-9,
        "ends {end} m from home, past the far edge"
    );

    // Through the engine with a configuration the validator accepts.
    let c = config(
        TCP_FC,
        "max_radius_m = 10.0\nmax_horiz_speed_mps = 10.0\nmax_yaw_rate_rad_s = 1.0",
        STD_COMMANDS,
    );
    let mut e = PolicyEngine::new(c.guard.policy.clone());
    e.on_global_position(&decoded(&gpi_north(0.0, 0), GlobalPositionInt::decode), 0);
    e.on_global_position(
        &decoded(&gpi_north(10.5, 0), GlobalPositionInt::decode),
        100,
    );
    let mut sp = decoded(
        &velocity_setpoint(-10.0, 0.0, 0.0),
        SetPositionTargetLocalNed::decode,
    );
    sp.vx = -10.0;
    match e.evaluate_local_setpoint(&sp, 100) {
        Verdict::Clamped(m, clamps) => {
            let end = 10.5 + m.vx as f64 * 3.0;
            assert!(end >= -10.0 - 0.05, "ends {end} m, past the far edge");
            let fence = clamps.iter().find(|c| c.limit == "max_radius_m").unwrap();
            assert!(fence.applied < fence.requested);
        }
        other => panic!("not clamped: {other:?}"),
    }
}

// ---- MG-4 --------------------------------------------------------------------

/// A companion heartbeat as the ground station (system 255, MAV_TYPE_GCS)
/// was forwarded to the autopilot, which can keep its GCS failsafe quiet.
#[test]
fn mg4_gcs_heartbeat_impersonation_is_not_forwarded() {
    let c = std_config();
    let (mut g, sink) = active_guard(&c);
    let mut out = Vec::new();
    g.on_companion_frame(
        7,
        frame(255, 190, id::HEARTBEAT, &gcs_heartbeat()),
        30,
        &mut out,
    );
    assert!(to_fc(&out).is_empty(), "GCS identity heartbeat forwarded");
    let mut out = Vec::new();
    g.on_companion_frame(
        7,
        frame(COMPANION.0, 191, id::HEARTBEAT, &gcs_heartbeat()),
        31,
        &mut out,
    );
    assert!(to_fc(&out).is_empty(), "MAV_TYPE_GCS heartbeat forwarded");
    let withheld = sink
        .events()
        .iter()
        .filter(|e| e.kind == Kind::System && e.reason == "companion_heartbeat_withheld")
        .count();
    assert_eq!(withheld, 2);
    // The companion's own onboard-controller heartbeat is forwarded.
    let mut out = Vec::new();
    g.on_companion_frame(
        7,
        frame(
            COMPANION.0,
            COMPANION.1,
            id::HEARTBEAT,
            &companion_heartbeat(),
        ),
        32,
        &mut out,
    );
    assert_eq!(to_fc(&out).len(), 1);
}

// ---- MG-5 --------------------------------------------------------------------

/// CONDITION_YAW with rate 0 ("use the autopilot's default slew") passed the
/// yaw-rate limit untouched.
#[test]
fn mg5_condition_yaw_rate_zero_is_clamped_to_the_limit() {
    let c = std_config(); // max_yaw_rate_rad_s = 0.2
    let (mut g, sink) = active_guard(&c);
    let yaw = CommandLong {
        params: [180.0, 0.0, 1.0, 1.0, 0.0, 0.0, 0.0],
        command: 115,
        target_system: 1,
        target_component: 1,
        confirmation: 0,
    }
    .encode();
    let f = frame(COMPANION.0, COMPANION.1, id::COMMAND_LONG, &yaw);
    let raw = f.raw.clone();
    let mut out = Vec::new();
    g.on_companion_frame(7, f, 30, &mut out);
    let fwd = to_fc(&out);
    assert_eq!(fwd.len(), 1);
    assert_ne!(fwd[0], raw, "forwarded unchanged");
    let mut p = Parser::new();
    p.push(&fwd[0]);
    let sent = CommandLong::decode(&p.next_frame().unwrap().payload_padded());
    assert!((sent.params[1] as f64 - 0.2f64.to_degrees()).abs() < 1e-3);
    assert_eq!(sent.params[0], 180.0);
    assert_eq!(last_reason(&sink), "max_yaw_rate_rad_s");
}

// ---- MG-6 --------------------------------------------------------------------

/// Config validation accepted control-capable message ids on the passthrough
/// list. SET_MODE was already refused and still is.
#[test]
fn mg6_passthrough_refuses_other_control_paths() {
    let ids = [
        41u32, 44, 45, 38, 101, 102, 103, 104, 138, 331, 232, 123, 233, 113, 132, 330, 100, 139,
        121, 160, 175, 386, 387, 11004, 11000, 246, 144, 50, 54, 11,
    ];
    for id in ids {
        let text = format!(
            r#"
[link]
fc = "tcp://127.0.0.1:5760"
companion = ["tcp-listen://127.0.0.1:0"]
[limits]
min_alt_m = 2.0
max_alt_m = 30.0
max_radius_m = 100.0
max_horiz_speed_mps = 5.0
max_yaw_rate_rad_s = 1.0
max_climb_rate_mps = 2.0
max_descent_rate_mps = 1.5
[commands]
allow = ["NAV_LAND"]
passthrough_msg_ids = [{id}]
[audit]
dir = "unused"
"#
        );
        let e = Config::from_toml(&text).expect_err(&format!("passthrough {id} accepted"));
        assert!(e.0.contains("control path"), "{id}: {}", e.0);
    }
}

// ---- MG-7 --------------------------------------------------------------------

/// lat_int == i32::MIN overflowed abs(): a panic with overflow checks on (the
/// release profile aborts on panic), a skipped range check without.
#[test]
fn mg7_lat_int_min_does_not_overflow() {
    let c = std_config();
    let mut e = PolicyEngine::new(c.guard.policy.clone());
    e.on_global_position(&decoded(&gpi_north(0.0, 0), GlobalPositionInt::decode), 0);
    let sp = SetPositionTargetGlobalInt {
        time_boot_ms: 0,
        lat_int: i32::MIN,
        lon_int: LON,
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
    // Integration tests build with overflow checks on: a panic here fails.
    match e.evaluate_global_setpoint(&sp, 0) {
        Verdict::Deny(d) => assert_eq!(d.code, "invalid_coordinates"),
        other => panic!("not denied: {other:?}"),
    }
}

// ---- MG-8 --------------------------------------------------------------------

/// Every 0xFE byte opened a 254 byte MAVLink 1 candidate that needed a CRC
/// before rejection: 4 MiB took 1.9 s in release in the audit.
#[test]
fn mg8_stx_flood_costs_no_checksums() {
    let chunk = vec![0xFEu8; 4096];
    let mut p = Parser::new();
    let t = Instant::now();
    for _ in 0..1024 {
        p.push(&chunk);
        while p.next_frame().is_some() {}
    }
    let s = p.stats();
    eprintln!(
        "4 MiB of 0xFE parsed in {:?} (debug_assertions={}), length_errors={}",
        t.elapsed(),
        cfg!(debug_assertions),
        s.length_errors
    );
    assert_eq!(s.crc_errors, 0);
    assert!(s.length_errors >= 4 * 1024 * 1024 - 8);
}

/// A second companion connection flooding 0xFE used to starve the real
/// companion and the flight controller telemetry: the watchdog tripped, the
/// vehicle heartbeat was declared lost and telemetry went stale.
#[tokio::test]
async fn mg8_byte_flood_from_one_peer_does_not_lock_out_the_companion() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fc_port = listener.local_addr().unwrap().port();
    let cfg = config(
        &format!("fc = \"tcp://127.0.0.1:{fc_port}\""),
        "max_radius_m = 100.0\nmax_horiz_speed_mps = 5.0\nmax_yaw_rate_rad_s = 1.0",
        "",
    );
    let sink = MemorySink::new();
    let audit: Box<dyn AuditSink> = Box::new(sink.clone());
    let daemon = Daemon::bind(&cfg, audit).await.unwrap();
    let comp_addr = daemon.companion_addrs()[0].unwrap();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let join = tokio::spawn(daemon.run(async move {
        let _ = stop_rx.await;
    }));
    let (stream, _) = listener.accept().await.unwrap();
    let mut fc = Link::tcp(stream, 1, 1);

    // Vehicle armed in GUIDED: heartbeat at 5 Hz, position at 50 Hz.
    let fcs = fc.sender();
    let start = Instant::now();
    tokio::spawn(async move {
        loop {
            fcs.send(id::HEARTBEAT, &vehicle_heartbeat(4, true));
            for _ in 0..10 {
                fcs.send(
                    id::GLOBAL_POSITION_INT,
                    &gpi_north(0.0, start.elapsed().as_millis() as u32),
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    });
    // The real companion: heartbeat and a setpoint every 50 ms.
    let comp = Link::connect_tcp(
        &comp_addr.to_string(),
        COMPANION.0,
        COMPANION.1,
        Duration::from_secs(5),
    )
    .await;
    let cs = comp.sender();
    // Setpoints are numbered in `time_boot_ms`, so that each one offered can be
    // matched with its arrival at the flight controller.
    let next_setpoint = Arc::new(AtomicU64::new(0));
    let numbers = next_setpoint.clone();
    tokio::spawn(async move {
        loop {
            cs.send(id::HEARTBEAT, &companion_heartbeat());
            let mut setpoint = velocity_setpoint(1.0, 0.0, 0.0);
            let n = numbers.fetch_add(1, Ordering::Relaxed) as u32;
            setpoint[..4].copy_from_slice(&n.to_le_bytes());
            cs.send(id::SET_POSITION_TARGET_LOCAL_NED, &setpoint);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    tokio::time::sleep(Duration::from_millis(800)).await;
    fc.drain();

    // A second local peer floods 0xFE as fast as loopback allows, and reads
    // whatever it is sent so that it is never dropped as a slow client.
    let flooding = Arc::new(AtomicBool::new(true));
    let flood = TcpStream::connect(comp_addr).await.unwrap();
    let (mut rd, mut wr) = flood.into_split();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        while matches!(rd.read(&mut buf).await, Ok(n) if n > 0) {}
    });
    let flooded = Arc::new(AtomicU64::new(0));
    {
        let (flooding, flooded) = (flooding.clone(), flooded.clone());
        tokio::spawn(async move {
            let chunk = vec![0xFEu8; 65536];
            while flooding.load(Ordering::Relaxed) {
                if wr.write_all(&chunk).await.is_err() {
                    break;
                }
                flooded.fetch_add(chunk.len() as u64, Ordering::Relaxed);
            }
        });
    }
    let window = Duration::from_millis(2500);
    let first = next_setpoint.load(Ordering::Relaxed);
    let flooded_before = flooded.load(Ordering::Relaxed);
    let mut frames = fc.collect_for(window).await;
    let offered = first..next_setpoint.load(Ordering::Relaxed);
    // Only what was sent while the setpoints were counted. Bytes from before
    // or after would vouch for a flood that had stalled in between.
    let sent = flooded.load(Ordering::Relaxed) - flooded_before;
    // The flood goes on while the last ones offered in the window arrive.
    frames.extend(fc.collect_for(Duration::from_millis(500)).await);
    flooding.store(false, Ordering::Relaxed);
    let _ = stop_tx.send(());
    let _ = join.await;

    let arrived: BTreeSet<u64> = frames
        .iter()
        .filter(|(_, f)| {
            f.msgid == id::SET_POSITION_TARGET_LOCAL_NED && (f.sysid, f.compid) == COMPANION
        })
        .map(|(_, f)| SetPositionTargetLocalNed::decode(&f.payload_padded()).time_boot_ms as u64)
        .collect();
    let setpoints = offered.clone().filter(|n| arrived.contains(n)).count();
    let offered = offered.count();
    let events = sink.events();
    let count = |kind: Kind, reason: &str| {
        events
            .iter()
            .filter(|e| e.kind == kind && e.reason == reason)
            .count()
    };
    eprintln!(
        "flooded {sent} bytes, {setpoints} of {offered} companion setpoints forwarded during the flood"
    );
    assert_eq!(count(Kind::WatchdogTrip, "companion_heartbeat_timeout"), 0);
    assert_eq!(count(Kind::System, "vehicle_heartbeat_lost"), 0);
    assert_eq!(count(Kind::System, "telemetry_stale"), 0);
    assert_eq!(count(Kind::Denied, "watchdog_tripped"), 0);
    // About 50 are sent during the window, fewer on a machine busy with
    // other work. Most of what was sent must get through.
    assert!(offered >= 10, "the companion only sent {offered} setpoints");
    assert!(
        setpoints * 4 >= offered * 3,
        "only {setpoints} of {offered} setpoints forwarded"
    );
    assert!(count(Kind::System, "companion_rate_limited") >= 1);
    assert!(
        sent > 4 * 1024 * 1024,
        "the flood never got going ({sent} bytes)"
    );
}

// ---- MG-9 --------------------------------------------------------------------

/// After a vehicle heartbeat gap the fallback home was latched again at the
/// in-flight position, moving the fence center with the vehicle.
#[test]
fn mg9_fallback_home_stays_put_across_a_heartbeat_gap() {
    let c = std_config();
    let sink = MemorySink::new();
    let audit: Box<dyn AuditSink> = Box::new(sink.clone());
    let mut g = Guard::new(c.guard.clone(), audit, 0);
    let mut out = Vec::new();
    let hb = |sys: u8, comp: u8, payload: &[u8]| frame(sys, comp, id::HEARTBEAT, payload);
    // Disarmed at home, no HOME_POSITION from the autopilot.
    g.on_fc_frame(
        frame(1, 1, id::GLOBAL_POSITION_INT, &gpi_north(0.0, 0)),
        0,
        &mut out,
    );
    g.on_companion_frame(
        7,
        hb(COMPANION.0, COMPANION.1, &companion_heartbeat()),
        0,
        &mut out,
    );
    g.on_fc_frame(hb(1, 1, &vehicle_heartbeat(4, false)), 0, &mut out);
    g.on_fc_frame(hb(1, 1, &vehicle_heartbeat(4, true)), 100, &mut out);
    // Fly 60 m north, then lose the autopilot heartbeat for 3.5 s.
    g.on_fc_frame(
        frame(1, 1, id::GLOBAL_POSITION_INT, &gpi_north(60.0, 0)),
        2000,
        &mut out,
    );
    g.on_companion_frame(
        7,
        hb(COMPANION.0, COMPANION.1, &companion_heartbeat()),
        2000,
        &mut out,
    );
    g.on_tick(5600, &mut out);
    assert_eq!(g.state().as_str(), "AWAITING_VEHICLE");
    // The link recovers, the vehicle still armed and 60 m out.
    g.on_fc_frame(
        frame(1, 1, id::GLOBAL_POSITION_INT, &gpi_north(60.0, 0)),
        5700,
        &mut out,
    );
    g.on_companion_frame(
        7,
        hb(COMPANION.0, COMPANION.1, &companion_heartbeat()),
        5700,
        &mut out,
    );
    g.on_fc_frame(hb(1, 1, &vehicle_heartbeat(4, true)), 5700, &mut out);
    let d = g.policy().distance_from_home_m(5700).unwrap();
    assert!(
        (d - 60.0).abs() < 0.2,
        "fence center moved: {d} m from home"
    );
    let latched = sink
        .events()
        .iter()
        .filter(|e| e.reason == "home_fallback_latched")
        .count();
    assert_eq!(latched, 2, "startup fix and the observed arming only");
}

/// MG-9 follow-up (Astra review of the MG-9 fix): the autopilot was declared
/// lost only by the periodic tick. A recovery heartbeat that reached the
/// guard before the next tick was compared with the last pre-gap heartbeat,
/// so a vehicle that armed and flew off during the gap was taken for an
/// observed arming and the fallback home was latched at the in-flight
/// position. Runs both orders: tick before the recovery heartbeat, and the
/// recovery heartbeat with no tick at all since the gap began.
#[test]
fn mg9_arming_during_a_gap_never_moves_fallback_home_in_either_event_order() {
    for tick_first in [true, false] {
        let c = std_config();
        let sink = MemorySink::new();
        let audit: Box<dyn AuditSink> = Box::new(sink.clone());
        let mut g = Guard::new(c.guard.clone(), audit, 0);
        let mut out = Vec::new();
        let hb = |sys: u8, comp: u8, payload: &[u8]| frame(sys, comp, id::HEARTBEAT, payload);
        // Disarmed in GUIDED at home, no HOME_POSITION from the autopilot:
        // the first fix becomes the fallback home.
        g.on_fc_frame(
            frame(1, 1, id::GLOBAL_POSITION_INT, &gpi_north(0.0, 0)),
            0,
            &mut out,
        );
        g.on_companion_frame(
            7,
            hb(COMPANION.0, COMPANION.1, &companion_heartbeat()),
            0,
            &mut out,
        );
        g.on_fc_frame(hb(1, 1, &vehicle_heartbeat(4, false)), 0, &mut out);
        assert_eq!(g.state().as_str(), "ACTIVE");
        // The autopilot heartbeat goes silent for 3.5 s (timeout 3 s). During
        // the silence the vehicle arms and flies 60 m north; position
        // telemetry still gets through.
        g.on_fc_frame(
            frame(1, 1, id::GLOBAL_POSITION_INT, &gpi_north(60.0, 0)),
            3400,
            &mut out,
        );
        g.on_companion_frame(
            7,
            hb(COMPANION.0, COMPANION.1, &companion_heartbeat()),
            3400,
            &mut out,
        );
        if tick_first {
            g.on_tick(3450, &mut out);
            assert_eq!(g.state().as_str(), "AWAITING_VEHICLE");
        } else {
            // No tick since the last heartbeat: the guard still holds the
            // pre-gap state until the recovery heartbeat itself is judged.
            assert_eq!(g.state().as_str(), "ACTIVE");
        }
        g.on_fc_frame(hb(1, 1, &vehicle_heartbeat(4, true)), 3500, &mut out);

        let order = if tick_first {
            "tick first"
        } else {
            "heartbeat first"
        };
        let home = g.policy().home().expect("home");
        assert_eq!(home.source, HomeSource::StartupFix, "{order}");
        let d = g.policy().distance_from_home_m(3500).unwrap();
        assert!(
            (d - 60.0).abs() < 0.2,
            "{order}: fence center moved, {d} m from home"
        );
        let events = sink.events();
        let latched = events
            .iter()
            .filter(|e| e.reason == "home_fallback_latched")
            .count();
        assert_eq!(latched, 1, "{order}: only the startup fix may latch home");
        let armed: Vec<_> = events
            .iter()
            .filter(|e| e.reason == "vehicle_armed")
            .collect();
        assert_eq!(armed.len(), 1, "{order}");
        assert_eq!(armed[0].detail["transition_observed"], false, "{order}");
        let lost = events
            .iter()
            .filter(|e| e.reason == "vehicle_heartbeat_lost")
            .count();
        assert_eq!(lost, 1, "{order}: the gap is audited exactly once");
        assert_eq!(g.state().as_str(), "ACTIVE", "{order}");
    }
}
