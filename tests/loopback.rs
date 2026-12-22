//! Async loopback tests: the real daemon between a simulated flight
//! controller (TCP server) and simulated companions (TCP and UDP clients).
//! Everything runs over real sockets on 127.0.0.1 with real timers.

mod common;

use common::*;
use mavguard::audit::{AuditHandle, AuditSink, Event, Kind, MemorySink, RingWriter};
use mavguard::config::Config;
use mavguard::daemon::Daemon;
use mavguard::guard::Stats;
use mavguard::mavlink_v2::{encode, frame_checksum, Frame, Header, Version};
use mavguard::messages::{id, mav_result, CommandLong, StatusText};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

/// Long enough that other programs on a busy machine do not hold up the
/// heartbeats for this long. A watchdog trip is latched, so one such stall
/// would leave a test waiting for `ACTIVE` forever.
const WATCHDOG_MS: u64 = 1000;
const GUARD: (u8, u8) = (1, 194);
const COMPANION: (u8, u8) = (255, 190);
const STATE_ACTIVE: u32 = 1;
const STATE_YIELDED: u32 = 2;
const STATE_TRIPPED: u32 = 3;

fn config_text(fc_port: u16, audit_dir: &str) -> String {
    format!(
        r#"
[link]
fc = "tcp://127.0.0.1:{fc_port}"
companion = ["tcp-listen://127.0.0.1:0", "udp://127.0.0.1:0"]

[limits]
min_alt_m = 2.0
max_alt_m = 30.0
max_radius_m = 100.0
max_horiz_speed_mps = 5.0
max_climb_rate_mps = 2.0
max_descent_rate_mps = 1.5
max_yaw_rate_rad_s = 1.0

[commands]
allow = ["COMPONENT_ARM_DISARM", "NAV_TAKEOFF", "NAV_LAND", "NAV_RETURN_TO_LAUNCH",
         "DO_SET_MODE", "CONDITION_YAW", "REQUEST_MESSAGE", "SET_MESSAGE_INTERVAL"]
allow_arm = true

[watchdog]
companion_heartbeat_timeout_ms = {WATCHDOG_MS}
retry_interval_ms = 400
vehicle_heartbeat_timeout_ms = 1000
vehicle_state_timeout_ms = 1000

[audit]
dir = "{audit_dir}"
coalesce_window_ms = 0
stats_interval_s = 0
"#
    )
}

struct Harness {
    fc: Link,
    listener: TcpListener,
    tcp_addr: SocketAddr,
    udp_addr: SocketAddr,
    sink: MemorySink,
    mode: Arc<AtomicU32>,
    armed: Arc<AtomicBool>,
    /// When a companion heartbeat was last sent.
    last_alive: Arc<Mutex<Instant>>,
    shutdown: Option<oneshot::Sender<()>>,
    join: Option<JoinHandle<Stats>>,
}

struct Options {
    /// Background task sending vehicle HEARTBEAT and GLOBAL_POSITION_INT at 20 Hz.
    auto_telemetry: bool,
    mode: u32,
    armed: bool,
    /// Write the audit log to a real ring in this directory.
    audit_dir: Option<PathBuf>,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            auto_telemetry: true,
            mode: 4,
            armed: true,
            audit_dir: None,
        }
    }
}

impl Harness {
    async fn start(opts: Options) -> Harness {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fc_port = listener.local_addr().unwrap().port();
        let dir_text = opts
            .audit_dir
            .as_ref()
            .map(|d| d.to_string_lossy().replace('\\', "/"))
            .unwrap_or_else(|| "unused".into());
        let cfg = Config::from_toml(&config_text(fc_port, &dir_text)).unwrap();
        let sink = MemorySink::new();
        let audit: Box<dyn AuditSink> = match &opts.audit_dir {
            Some(_) => {
                let writer = RingWriter::open(cfg.audit.clone()).unwrap();
                Box::new(AuditHandle::spawn(writer, 1024).unwrap())
            }
            None => Box::new(sink.clone()),
        };
        let daemon = Daemon::bind(&cfg, audit).await.unwrap();
        let addrs = daemon.companion_addrs();
        let (tx, rx) = oneshot::channel::<()>();
        let join = tokio::spawn(daemon.run(async move {
            let _ = rx.await;
        }));
        let (stream, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .expect("daemon connects to the flight controller")
            .unwrap();
        let fc = Link::tcp(stream, 1, 1);
        let mode = Arc::new(AtomicU32::new(opts.mode));
        let armed = Arc::new(AtomicBool::new(opts.armed));
        if opts.auto_telemetry {
            let (sender, mode, armed) = (fc.sender(), mode.clone(), armed.clone());
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_millis(50));
                loop {
                    tick.tick().await;
                    sender.send(
                        id::HEARTBEAT,
                        &vehicle_heartbeat(
                            mode.load(Ordering::Relaxed),
                            armed.load(Ordering::Relaxed),
                        ),
                    );
                    sender.send(id::GLOBAL_POSITION_INT, &global_position(10.0));
                }
            });
        }
        Harness {
            fc,
            listener,
            tcp_addr: addrs[0].unwrap(),
            udp_addr: addrs[1].unwrap(),
            sink,
            mode,
            armed,
            last_alive: Arc::new(Mutex::new(Instant::now())),
            shutdown: Some(tx),
            join: Some(join),
        }
    }

    /// TCP companion with a 20 Hz heartbeat that can be switched off.
    async fn companion(&self, ids: (u8, u8)) -> (Link, Arc<AtomicBool>) {
        let link = Link::connect_tcp(
            &self.tcp_addr.to_string(),
            ids.0,
            ids.1,
            Duration::from_secs(5),
        )
        .await;
        let alive = Arc::new(AtomicBool::new(true));
        let (sender, flag) = (link.sender(), alive.clone());
        let last_alive = self.last_alive.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(50));
            loop {
                tick.tick().await;
                if flag.load(Ordering::Relaxed) {
                    *last_alive.lock().unwrap() = Instant::now();
                    sender.send(id::HEARTBEAT, &companion_heartbeat());
                }
            }
        });
        (link, alive)
    }

    async fn stop(&mut self) -> Stats {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        self.join.take().unwrap().await.unwrap()
    }

    fn events(&self, kind: Kind) -> Vec<Event> {
        self.sink
            .events()
            .into_iter()
            .filter(|e| e.kind == kind)
            .collect()
    }
}

/// Wait for the guard's own heartbeat to report the given supervisor state.
async fn wait_state(link: &mut Link, code: u32) {
    let mut seen = Vec::new();
    let got = link
        .wait_for(Duration::from_secs(4), |f| {
            f.msgid == id::HEARTBEAT && (f.sysid, f.compid) == GUARD && {
                let hb = mavguard::messages::Heartbeat::decode(&f.payload_padded());
                seen.push(hb.custom_mode);
                hb.custom_mode == code
            }
        })
        .await;
    assert!(
        got.is_some(),
        "guard never reported state {code}, only {seen:?}"
    );
}

fn from_guard(f: &Frame) -> bool {
    (f.sysid, f.compid) == GUARD
}

fn from_companion(f: &Frame) -> bool {
    (f.sysid, f.compid) == COMPANION
}

/// Frames the autopilot received from the companion, excluding heartbeats.
async fn fc_companion_traffic(h: &mut Harness, window: Duration) -> Vec<Frame> {
    h.fc.collect_for(window)
        .await
        .into_iter()
        .map(|(_, f)| f)
        .filter(|f| from_companion(f) && f.msgid != id::HEARTBEAT)
        .collect()
}

#[tokio::test]
async fn fc_telemetry_reaches_tcp_and_udp_companions_losslessly() {
    let mut h = Harness::start(Options {
        auto_telemetry: false,
        ..Options::default()
    })
    .await;
    let mut tcp =
        Link::connect_tcp(&h.tcp_addr.to_string(), 255, 190, Duration::from_secs(5)).await;
    let mut udp = Link::udp(h.udp_addr, 254, 190).await;
    // UDP peers are learned from their first datagram.
    udp.send(id::HEARTBEAT, &gcs_heartbeat());
    tokio::time::sleep(Duration::from_millis(200)).await;
    tcp.drain();
    udp.drain();

    // Build a stream of valid frames with junk and one corrupted frame mixed in.
    let mut expected: Vec<Vec<u8>> = Vec::new();
    let mut stream: Vec<u8> = Vec::new();
    for i in 0..150u32 {
        let bytes = match i % 6 {
            0 => encode(
                Header::v2(i as u8, 1, 1),
                id::HEARTBEAT,
                &vehicle_heartbeat(0, false),
            )
            .unwrap(),
            1 => encode(
                Header::v2(i as u8, 1, 1),
                id::GLOBAL_POSITION_INT,
                &global_position(i as f64),
            )
            .unwrap(),
            2 => encode(
                Header::v2(i as u8, 1, 1),
                id::STATUSTEXT,
                &StatusText {
                    severity: 6,
                    text: format!("line {i}"),
                }
                .encode(),
            )
            .unwrap(),
            // MAVLink 1 frame.
            3 => encode(
                Header {
                    version: Version::V1,
                    seq: i as u8,
                    sysid: 1,
                    compid: 1,
                    compat_flags: 0,
                },
                id::HEARTBEAT,
                &vehicle_heartbeat(0, false),
            )
            .unwrap(),
            // Message id outside the dialect table.
            4 => vec![
                0xFD, 3, 0, 0, i as u8, 1, 1, 0xCD, 0xAB, 0x00, 9, 8, 7, 0x11, 0x22,
            ],
            // Signed frame.
            _ => {
                let mut b = encode(
                    Header::v2(i as u8, 1, 1),
                    id::HEARTBEAT,
                    &vehicle_heartbeat(0, false),
                )
                .unwrap();
                b[2] = 0x01;
                let end = b.len() - 2;
                let crc = frame_checksum(&b[1..end], 50);
                b[end..].copy_from_slice(&crc.to_le_bytes());
                b.extend_from_slice(&[i as u8; 13]);
                b
            }
        };
        if i % 10 == 0 {
            stream.extend_from_slice(&[0x00, 0x11, 0x22]);
        }
        if i == 77 {
            // A frame with a broken checksum must not be forwarded.
            let mut bad = encode(
                Header::v2(0, 1, 1),
                id::HEARTBEAT,
                &vehicle_heartbeat(0, false),
            )
            .unwrap();
            let n = bad.len();
            bad[n - 1] ^= 0xFF;
            stream.extend_from_slice(&bad);
        }
        stream.extend_from_slice(&bytes);
        expected.push(bytes);
    }
    // Deliver in awkward chunk sizes to exercise reassembly.
    for chunk in stream.chunks(37) {
        h.fc.send_raw(chunk);
    }

    for (name, link) in [("tcp", &mut tcp), ("udp", &mut udp)] {
        let got: Vec<Vec<u8>> = link
            .collect_for(Duration::from_millis(1200))
            .await
            .into_iter()
            .map(|(_, f)| f)
            .filter(|f| !from_guard(f))
            .map(|f| f.raw)
            .collect();
        assert_eq!(got.len(), expected.len(), "{name}: frame count");
        assert_eq!(
            got, expected,
            "{name}: frames differ from what the autopilot sent"
        );
    }
    h.stop().await;
}

#[tokio::test]
async fn dangerous_commands_and_param_set_are_denied_end_to_end() {
    let mut h = Harness::start(Options::default()).await;
    let (mut c, _alive) = h.companion(COMPANION).await;
    wait_state(&mut c, STATE_ACTIVE).await;
    h.fc.drain();

    for command in [207u16, 183, 181, 246] {
        let sent_at = Instant::now();
        c.send(
            id::COMMAND_LONG,
            &command_long(command, [1.0, 1900.0, 0.0, 0.0, 0.0, 0.0, 0.0]),
        );
        let (at, f) = c
            .wait_for(Duration::from_secs(2), |f| {
                as_ack(f).is_some_and(|a| a.command == command)
            })
            .await
            .unwrap_or_else(|| panic!("no COMMAND_ACK for {command}"));
        let ack = as_ack(&f).unwrap();
        assert_eq!(ack.result, mav_result::DENIED);
        assert_eq!((ack.target_system, ack.target_component), COMPANION);
        assert_eq!((f.sysid, f.compid), (1, 1));
        assert!(
            at.duration_since(sent_at) < Duration::from_millis(250),
            "denial should be immediate"
        );
    }

    c.send(id::PARAM_SET, &param_set("FENCE_ENABLE", 0.0));
    let (_, f) = c
        .wait_for(Duration::from_secs(2), |f| {
            as_statustext(f).is_some_and(|s| s.text.contains("PARAM_SET"))
        })
        .await
        .expect("STATUSTEXT for denied PARAM_SET");
    assert_eq!(
        as_statustext(&f).unwrap().text,
        "mavguard: PARAM_SET FENCE_ENABLE denied"
    );
    assert!(from_guard(&f));

    // Nothing from the companion except heartbeats reached the autopilot.
    let leaked = fc_companion_traffic(&mut h, Duration::from_millis(400)).await;
    assert!(
        leaked.is_empty(),
        "leaked to autopilot: {:?}",
        leaked.iter().map(|f| f.msgid).collect::<Vec<_>>()
    );

    let denied = h.events(Kind::Denied);
    assert_eq!(denied.len(), 5);
    assert_eq!(
        denied
            .iter()
            .filter(|e| e.reason == "dangerous_command_blocked")
            .count(),
        4
    );
    assert_eq!(
        denied
            .iter()
            .filter(|e| e.reason == "param_set_disabled")
            .count(),
        1
    );
    let stats = h.stop().await;
    assert_eq!(stats.denied, 5);
}

#[tokio::test]
async fn unsafe_setpoints_and_takeoff_are_clamped_end_to_end() {
    let mut h = Harness::start(Options::default()).await;
    let (mut c, _alive) = h.companion(COMPANION).await;
    wait_state(&mut c, STATE_ACTIVE).await;
    h.fc.drain();

    // Within limits: byte-identical at the autopilot.
    let safe = c.send(
        id::SET_POSITION_TARGET_LOCAL_NED,
        &velocity_setpoint(1.0, -2.0, 0.5),
    );
    // 25 m/s north and 9 m/s climb: clamped to 5 and 2.
    c.send(
        id::SET_POSITION_TARGET_LOCAL_NED,
        &velocity_setpoint(25.0, 0.0, -9.0),
    );
    // Takeoff to 400 m: clamped to the 30 m ceiling.
    c.send(
        id::COMMAND_LONG,
        &command_long(22, [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 400.0]),
    );
    // Target 100 m above the current 10 m: clamped to 30 m above home.
    c.send(
        id::SET_POSITION_TARGET_LOCAL_NED,
        &position_setpoint(7, 0.0, 0.0, -100.0),
    );
    // Target 500 m north: outside the 100 m geofence, dropped.
    c.send(
        id::SET_POSITION_TARGET_LOCAL_NED,
        &position_setpoint(7, 500.0, 0.0, 0.0),
    );

    let got = fc_companion_traffic(&mut h, Duration::from_millis(500)).await;
    assert_eq!(got.len(), 4, "geofence violation must not be forwarded");
    assert_eq!(got[0].raw, safe);
    let sp = as_local_setpoint(&got[1]).unwrap();
    assert_eq!((sp.vx, sp.vy, sp.vz), (5.0, 0.0, -2.0));
    let takeoff: CommandLong = as_command(&got[2]).unwrap();
    assert_eq!((takeoff.command, takeoff.params[6]), (22, 30.0));
    let pos = as_local_setpoint(&got[3]).unwrap();
    assert_eq!(pos.z, -20.0);

    assert_eq!(h.events(Kind::Clamped).len(), 3);
    let denied = h.events(Kind::Denied);
    assert_eq!(denied.len(), 1);
    assert_eq!(denied[0].reason, "geofence_radius");
    h.stop().await;
}

/// How long this test got no CPU time. The daemon runs on the test's own
/// thread, so a delay caused by other programs on the machine hits both. An
/// upper bound on a reaction time stays tight on an idle machine and grows
/// only by delays that were not the guard's doing.
struct Starvation(Arc<AtomicU64>);

impl Starvation {
    fn watch() -> Self {
        const STEP: Duration = Duration::from_millis(10);
        // Timers on Windows are up to about 16 ms late on an idle machine.
        const NORMAL: Duration = Duration::from_millis(30);
        let total = Arc::new(AtomicU64::new(0));
        let sum = total.clone();
        tokio::spawn(async move {
            while Arc::strong_count(&sum) > 1 {
                let start = Instant::now();
                tokio::time::sleep(STEP).await;
                let late = start.elapsed().saturating_sub(STEP);
                if late > NORMAL {
                    sum.fetch_add(late.as_millis() as u64, Ordering::Relaxed);
                }
            }
        });
        Starvation(total)
    }

    fn total(&self) -> Duration {
        Duration::from_millis(self.0.load(Ordering::Relaxed))
    }
}

#[tokio::test]
async fn watchdog_trip_stops_vehicle_and_blocks_companion_until_guided_returns() {
    let mut h = Harness::start(Options::default()).await;
    let (mut c, alive) = h.companion(COMPANION).await;
    wait_state(&mut c, STATE_ACTIVE).await;

    // Companion is flying the vehicle.
    c.send(
        id::SET_POSITION_TARGET_LOCAL_NED,
        &velocity_setpoint(2.0, 0.0, 0.0),
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    h.fc.drain();

    // Companion stalls.
    alive.store(false, Ordering::Relaxed);
    let stalled_at = Instant::now();
    let starved = Starvation::watch();

    let (zero_at, f) =
        h.fc.wait_for(Duration::from_secs(3), |f| {
            from_guard(f) && f.msgid == id::SET_POSITION_TARGET_LOCAL_NED
        })
        .await
        .expect("zero-velocity setpoint from the guard");
    let sp = as_local_setpoint(&f).unwrap();
    assert_eq!((sp.vx, sp.vy, sp.vz, sp.yaw_rate), (0.0, 0.0, 0.0, 0.0));
    assert_eq!(
        sp.type_mask & 0x0838,
        0,
        "velocity and yaw rate must be active"
    );

    let (mode_at, f) =
        h.fc.wait_for(Duration::from_secs(3), |f| {
            from_guard(f) && as_command(f).is_some_and(|c| c.command == 176)
        })
        .await
        .expect("DO_SET_MODE from the guard");
    let cmd = as_command(&f).unwrap();
    assert_eq!((cmd.params[0], cmd.params[1]), (1.0, 5.0));

    // Not before the timeout, counted from the last heartbeat, and not long
    // after it.
    let silence = zero_at.duration_since(*h.last_alive.lock().unwrap());
    assert!(
        silence >= Duration::from_millis(WATCHDOG_MS),
        "tripped after only {silence:?} of silence"
    );
    let latency = zero_at.duration_since(stalled_at);
    let limit = Duration::from_millis(WATCHDOG_MS + 150) + starved.total();
    assert!(
        latency <= limit,
        "watchdog latency {latency:?}, limit {limit:?}"
    );
    assert!(mode_at >= zero_at);
    // What the guard itself measured, without the way to the autopilot.
    let stale = h.events(Kind::WatchdogTrip)[0].detail["stale_ms"]
        .as_u64()
        .unwrap();
    assert!(
        stale > WATCHDOG_MS && Duration::from_millis(stale) <= limit,
        "tripped {stale} ms after the last heartbeat, limit {limit:?}"
    );

    // The simulated autopilot has not changed mode yet: the guard retries.
    let retry =
        h.fc.wait_for(Duration::from_secs(2), |f| {
            from_guard(f) && as_command(f).is_some_and(|c| c.command == 176)
        })
        .await;
    assert!(retry.is_some(), "fallback is retried while still in GUIDED");

    // Autopilot enters LOITER. Companion comes back, but stays blocked.
    h.mode.store(5, Ordering::Relaxed);
    alive.store(true, Ordering::Relaxed);
    // The state is TRIPPED before and after, so it does not show whether the
    // guard has seen LOITER yet. If it had not when the pilot selects GUIDED
    // below, it would rightly stay tripped.
    let confirmed = async {
        while !h
            .events(Kind::System)
            .iter()
            .any(|e| e.reason == "watchdog_fallback_confirmed")
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), confirmed)
        .await
        .expect("the guard sees LOITER");
    wait_state(&mut c, STATE_TRIPPED).await;
    h.fc.drain();
    c.drain();
    c.send(
        id::SET_POSITION_TARGET_LOCAL_NED,
        &velocity_setpoint(2.0, 0.0, 0.0),
    );
    c.send(
        id::COMMAND_LONG,
        &command_long(115, [90.0, 10.0, 0.0, 0.0, 0.0, 0.0, 0.0]),
    );
    let (_, f) = c
        .wait_for(Duration::from_secs(2), |f| {
            as_ack(f).is_some_and(|a| a.command == 115)
        })
        .await
        .expect("denial ack while tripped");
    assert_eq!(as_ack(&f).unwrap().result, mav_result::DENIED);
    assert!(fc_companion_traffic(&mut h, Duration::from_millis(300))
        .await
        .is_empty());

    // Pilot switches back to GUIDED with a live companion: control returns.
    h.mode.store(4, Ordering::Relaxed);
    wait_state(&mut c, STATE_ACTIVE).await;
    h.fc.drain();
    c.send(
        id::SET_POSITION_TARGET_LOCAL_NED,
        &velocity_setpoint(2.0, 0.0, 0.0),
    );
    assert_eq!(
        fc_companion_traffic(&mut h, Duration::from_millis(300))
            .await
            .len(),
        1
    );

    let trips = h.events(Kind::WatchdogTrip);
    assert!(trips.len() >= 2, "trip plus at least one retry");
    assert_eq!(trips[0].reason, "companion_heartbeat_timeout");
    assert_eq!(trips[0].detail["attempt"], 1);
    let system: Vec<String> = h
        .events(Kind::System)
        .into_iter()
        .map(|e| e.reason)
        .collect();
    assert!(system.contains(&"watchdog_fallback_confirmed".to_string()));
    assert!(system.contains(&"companion_control_restored".to_string()));
    let stats = h.stop().await;
    assert!(stats.watchdog_trips >= 2);
}

#[tokio::test]
async fn pilot_override_yields_until_vehicle_returns_to_guided() {
    let mut h = Harness::start(Options::default()).await;
    let (mut c, _alive) = h.companion(COMPANION).await;
    wait_state(&mut c, STATE_ACTIVE).await;
    c.drain();

    // Pilot flips the mode switch to ALT_HOLD.
    h.mode.store(2, Ordering::Relaxed);
    let switched_at = Instant::now();
    let starved = Starvation::watch();
    let (at, f) = c
        .wait_for(Duration::from_secs(2), |f| {
            as_statustext(f).is_some_and(|s| s.text.contains("yielded"))
        })
        .await
        .expect("yield notification");
    assert_eq!(
        as_statustext(&f).unwrap().text,
        "mavguard: yielded to pilot (ALT_HOLD)"
    );
    assert!(
        at.duration_since(switched_at) < Duration::from_millis(200) + starved.total(),
        "yield must follow the next heartbeat"
    );
    wait_state(&mut c, STATE_YIELDED).await;
    h.fc.drain();

    // Every control path is closed.
    for _ in 0..10 {
        c.send(
            id::SET_POSITION_TARGET_LOCAL_NED,
            &velocity_setpoint(3.0, 0.0, 0.0),
        );
    }
    for (command, params) in [
        (22u16, [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 10.0]),
        (176, [1.0, 4.0, 0.0, 0.0, 0.0, 0.0, 0.0]),
        (400, [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]),
    ] {
        c.send(id::COMMAND_LONG, &command_long(command, params));
        let (_, f) = c
            .wait_for(Duration::from_secs(2), |f| {
                as_ack(f).is_some_and(|a| a.command == command)
            })
            .await
            .unwrap_or_else(|| panic!("no ack for {command}"));
        assert_eq!(as_ack(&f).unwrap().result, mav_result::DENIED);
    }
    // A read-only request still goes through.
    c.send(
        id::COMMAND_LONG,
        &command_long(512, [242.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]),
    );
    let got = fc_companion_traffic(&mut h, Duration::from_millis(400)).await;
    assert_eq!(got.len(), 1);
    assert_eq!(as_command(&got[0]).unwrap().command, 512);

    // Changing between pilot modes does not hand control back.
    h.mode.store(5, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(200)).await;
    c.send(
        id::SET_POSITION_TARGET_LOCAL_NED,
        &velocity_setpoint(3.0, 0.0, 0.0),
    );
    assert!(fc_companion_traffic(&mut h, Duration::from_millis(300))
        .await
        .is_empty());

    // Pilot returns to GUIDED.
    h.mode.store(4, Ordering::Relaxed);
    c.wait_for(Duration::from_secs(2), |f| {
        as_statustext(f).is_some_and(|s| s.text.contains("restored"))
    })
    .await
    .expect("restore notification");
    h.fc.drain();
    c.send(
        id::SET_POSITION_TARGET_LOCAL_NED,
        &velocity_setpoint(3.0, 0.0, 0.0),
    );
    assert_eq!(
        fc_companion_traffic(&mut h, Duration::from_millis(300))
            .await
            .len(),
        1
    );

    let overrides = h.events(Kind::PilotOverride);
    assert_eq!(overrides.len(), 1);
    assert_eq!(overrides[0].detail["to_mode_name"], "ALT_HOLD");
    let yielded = h
        .events(Kind::Denied)
        .into_iter()
        .filter(|e| e.reason == "yielded_to_pilot")
        .count();
    assert_eq!(yielded, 10 + 3 + 1);
    let stats = h.stop().await;
    assert_eq!(stats.pilot_overrides, 1);
}

#[tokio::test]
async fn companion_cannot_spoof_the_autopilot_heartbeat() {
    let mut h = Harness::start(Options::default()).await;
    let (mut c, _alive) = h.companion(COMPANION).await;
    wait_state(&mut c, STATE_ACTIVE).await;
    h.fc.drain();

    // A companion forging "autopilot is disarmed in STABILIZE" must change nothing.
    let forged = encode(
        Header::v2(0, 1, 1),
        id::HEARTBEAT,
        &vehicle_heartbeat(0, false),
    )
    .unwrap();
    for _ in 0..5 {
        c.send_raw(&forged);
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    c.send(
        id::SET_POSITION_TARGET_LOCAL_NED,
        &velocity_setpoint(1.0, 0.0, 0.0),
    );
    let got = fc_companion_traffic(&mut h, Duration::from_millis(300)).await;
    assert_eq!(got.len(), 1, "supervisor must still be ACTIVE");
    assert!(h.events(Kind::PilotOverride).is_empty());
    assert!(h
        .events(Kind::Denied)
        .iter()
        .all(|e| e.reason == "spoofed_vehicle_identity"));
    assert_eq!(h.events(Kind::Denied).len(), 5);
    h.stop().await;
}

#[tokio::test]
async fn denial_ack_goes_only_to_the_requesting_client() {
    let mut h = Harness::start(Options::default()).await;
    let (mut a, _alive_a) = h.companion(COMPANION).await;
    let (mut b, _alive_b) = h.companion((250, 191)).await;
    let mut u = Link::udp(h.udp_addr, 249, 191).await;
    u.send(id::HEARTBEAT, &companion_heartbeat());
    wait_state(&mut a, STATE_ACTIVE).await;
    b.drain();
    u.drain();

    a.send(
        id::COMMAND_LONG,
        &command_long(183, [10.0, 1900.0, 0.0, 0.0, 0.0, 0.0, 0.0]),
    );
    assert!(a
        .wait_for(Duration::from_secs(2), |f| as_ack(f)
            .is_some_and(|k| k.command == 183))
        .await
        .is_some());
    for (name, link) in [("tcp peer", &mut b), ("udp peer", &mut u)] {
        let frames = link.collect_for(Duration::from_millis(300)).await;
        assert!(!frames.is_empty(), "{name} should still receive telemetry");
        assert!(
            frames.iter().all(|(_, f)| as_ack(f).is_none()),
            "{name} received an ack that was not addressed to it"
        );
    }

    // The UDP client gets its own denial.
    u.send(
        id::COMMAND_LONG,
        &command_long(207, [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]),
    );
    let (_, f) = u
        .wait_for(Duration::from_secs(2), |f| {
            as_ack(f).is_some_and(|k| k.command == 207)
        })
        .await
        .expect("udp client denial ack");
    let ack = as_ack(&f).unwrap();
    assert_eq!(
        (ack.result, ack.target_system, ack.target_component),
        (mav_result::DENIED, 249, 191)
    );
    h.stop().await;
}

#[tokio::test]
async fn companion_and_flight_controller_links_recover_from_disconnects() {
    let mut h = Harness::start(Options {
        auto_telemetry: false,
        ..Options::default()
    })
    .await;

    // First companion session.
    let mut c1 = Link::connect_tcp(&h.tcp_addr.to_string(), 255, 190, Duration::from_secs(5)).await;
    h.fc.send(id::HEARTBEAT, &vehicle_heartbeat(4, false));
    assert!(c1
        .wait_for(Duration::from_secs(2), |f| as_vehicle_heartbeat(f)
            .is_some())
        .await
        .is_some());
    drop(c1);
    tokio::time::sleep(Duration::from_millis(150)).await;

    // The same client reconnects and is served again.
    let mut c2 = Link::connect_tcp(&h.tcp_addr.to_string(), 255, 190, Duration::from_secs(5)).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let sent = h.fc.send(id::GLOBAL_POSITION_INT, &global_position(3.0));
    let (_, f) = c2
        .wait_for(Duration::from_secs(2), |f| {
            f.msgid == id::GLOBAL_POSITION_INT
        })
        .await
        .expect("telemetry after companion reconnect");
    assert_eq!(f.raw, sent);
    c2.send(
        id::COMMAND_LONG,
        &command_long(246, [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]),
    );
    assert!(c2
        .wait_for(Duration::from_secs(2), |f| as_ack(f)
            .is_some_and(|k| k.command == 246))
        .await
        .is_some());

    // The flight controller link drops (cable pulled, autopilot rebooting).
    let old = std::mem::replace(&mut h.fc, Link::udp(h.udp_addr, 9, 9).await);
    drop(old);
    let (stream, _) = tokio::time::timeout(Duration::from_secs(8), h.listener.accept())
        .await
        .expect("daemon reconnects to the flight controller")
        .unwrap();
    h.fc = Link::tcp(stream, 1, 1);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let sent = h.fc.send(id::GLOBAL_POSITION_INT, &global_position(4.0));
    let (_, f) = c2
        .wait_for(Duration::from_secs(2), |f| {
            f.msgid == id::GLOBAL_POSITION_INT && f.raw == sent
        })
        .await
        .expect("telemetry after flight controller reconnect");
    assert_eq!(f.raw, sent);

    let system: Vec<String> = h
        .events(Kind::System)
        .into_iter()
        .map(|e| e.reason)
        .collect();
    assert_eq!(system.iter().filter(|r| *r == "fc_link_up").count(), 2);
    assert_eq!(system.iter().filter(|r| *r == "fc_link_down").count(), 1);
    assert!(
        system
            .iter()
            .filter(|r| *r == "companion_connected")
            .count()
            >= 2
    );
    assert!(system.iter().any(|r| r == "companion_disconnected"));
    h.stop().await;
}

#[tokio::test]
async fn audit_ring_records_the_session_on_disk() {
    let dir = std::env::temp_dir().join(format!(
        "mavguard-loopback-audit-{}-{}",
        std::process::id(),
        Instant::now().elapsed().as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let mut h = Harness::start(Options {
        audit_dir: Some(dir.clone()),
        ..Options::default()
    })
    .await;
    let (mut c, _alive) = h.companion(COMPANION).await;
    wait_state(&mut c, STATE_ACTIVE).await;

    c.send(
        id::COMMAND_LONG,
        &command_long(183, [10.0, 1900.0, 0.0, 0.0, 0.0, 0.0, 0.0]),
    );
    c.send(
        id::SET_POSITION_TARGET_LOCAL_NED,
        &velocity_setpoint(25.0, 0.0, 0.0),
    );
    c.send(
        id::SET_POSITION_TARGET_LOCAL_NED,
        &velocity_setpoint(1.0, 0.0, 0.0),
    );
    c.send(id::PARAM_SET, &param_set("WPNAV_SPEED", 2000.0));
    h.mode.store(5, Ordering::Relaxed);
    assert!(c
        .wait_for(Duration::from_secs(2), |f| as_statustext(f)
            .is_some_and(|s| s.text.contains("yielded")))
        .await
        .is_some());
    // Stopping the daemon flushes and closes the ring.
    h.stop().await;

    let text = std::fs::read_to_string(RingWriter::active_path(&dir)).unwrap();
    let lines: Vec<serde_json::Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).expect("every line is valid JSON"))
        .collect();
    let seqs: Vec<u64> = lines.iter().map(|l| l["seq"].as_u64().unwrap()).collect();
    assert_eq!(
        seqs,
        (1..=lines.len() as u64).collect::<Vec<_>>(),
        "sequence is contiguous from 1"
    );
    assert_eq!(lines.first().unwrap()["reason"], "startup");
    assert_eq!(lines.last().unwrap()["reason"], "shutdown");

    let find = |event: &str, reason: &str| {
        lines
            .iter()
            .find(|l| l["event"] == event && l["reason"] == reason)
            .unwrap_or_else(|| panic!("no {event} {reason} record"))
    };
    let denied = find("DENIED", "dangerous_command_blocked");
    assert_eq!(denied["command"], 183);
    assert_eq!(denied["command_name"], "DO_SET_SERVO");
    assert_eq!(denied["msg"], "COMMAND_LONG");
    assert_eq!(denied["detail"]["ack"], "MAV_RESULT_DENIED");
    let clamped = find("CLAMPED", "max_horiz_speed_mps");
    assert_eq!(clamped["detail"]["clamps"][0]["applied"], 5.0);
    find("ALLOWED", "within_policy");
    find("DENIED", "param_set_disabled");
    let over = find("PILOT_OVERRIDE", "vehicle_left_guided");
    assert_eq!(over["detail"]["to_mode_name"], "LOITER");
    for l in &lines {
        let ts = l["ts"].as_str().unwrap();
        assert!(ts.len() == 24 && ts.ends_with('Z'), "bad timestamp {ts}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn disarmed_vehicle_with_silent_companion_does_not_trip_but_is_gated() {
    let mut h = Harness::start(Options {
        armed: false,
        ..Options::default()
    })
    .await;
    let (mut c, alive) = h.companion(COMPANION).await;
    wait_state(&mut c, STATE_ACTIVE).await;
    alive.store(false, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(WATCHDOG_MS + 300)).await;
    h.fc.drain();
    c.drain();

    // No fallback was commanded on the ground.
    assert!(h.events(Kind::WatchdogTrip).is_empty());
    // A companion that does not heartbeat may not take control either.
    c.send(
        id::COMMAND_LONG,
        &command_long(400, [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]),
    );
    let (_, f) = c
        .wait_for(Duration::from_secs(2), |f| {
            as_ack(f).is_some_and(|a| a.command == 400)
        })
        .await
        .expect("denial ack");
    assert_eq!(as_ack(&f).unwrap().result, mav_result::DENIED);
    assert_eq!(
        h.events(Kind::Denied)[0].reason,
        "companion_heartbeat_stale"
    );

    // With the heartbeat back the same command is forwarded.
    alive.store(true, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(150)).await;
    h.fc.drain();
    c.send(
        id::COMMAND_LONG,
        &command_long(400, [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]),
    );
    let got = fc_companion_traffic(&mut h, Duration::from_millis(300)).await;
    assert_eq!(got.len(), 1);
    assert_eq!(as_command(&got[0]).unwrap().command, 400);
    assert!(!h.armed.load(Ordering::Relaxed));
    h.stop().await;
}
