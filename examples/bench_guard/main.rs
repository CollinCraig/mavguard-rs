//! Adversarial stress and latency benchmark for mavguard.
//!
//! ```text
//! cargo run --release --example bench_guard            # full run, about 15 seconds
//! cargo run --release --example bench_guard -- --quick # smaller counts, a few seconds
//! ```
//!
//! Prints numbers measured on the machine it runs on, from four parts:
//!
//! 1. Malformed start-byte floods through the frame parser.
//! 2. Per-frame supervision latency inside the routing core.
//! 3. Per-frame latency through the real daemon over loopback TCP.
//! 4. The adversarial corpus in `corpus.rs`: every attack class, each
//!    frame followed by valid traffic that must pass through unchanged.
//!
//! Every part also checks its result. The process exits with status 1 if
//! any invariant fails, so the benchmark doubles as a check. It uses only
//! the crate's own dependencies and the shipped `config/x500_v2.toml`.

mod corpus;

use corpus::{in_limit_velocity, to_fc, velocity_setpoint, Rng, Sim, COMPANION, SHIPPED_CONFIG};
use mavguard::audit::NullSink;
use mavguard::config::Config;
use mavguard::daemon::Daemon;
use mavguard::mavlink_v2::{encode, Header, Parser, ParserStats};
use mavguard::messages::{frame, id, GlobalPositionInt, Heartbeat, SetPositionTargetLocalNed};
use mavguard::policy::BLOCKED_COMMANDS;
use std::process::ExitCode;
use std::time::{Duration, Instant};

const DEFAULT_SEED: u64 = 0x6d61_7667_7561_7264;

struct Opts {
    seed: u64,
    per_class: u64,
    latency_samples: usize,
    loopback_samples: usize,
    flood_runs: usize,
}

const USAGE: &str = "usage: bench_guard [--quick] [--seed N] [--per-class N]";

fn parse_args() -> Result<Opts, String> {
    let mut o = Opts {
        seed: DEFAULT_SEED,
        per_class: 10_000,
        latency_samples: 200_000,
        loopback_samples: 10_000,
        flood_runs: 7,
    };
    let mut args = std::env::args().skip(1);
    let number = |v: Option<String>| -> Result<u64, String> {
        let v = v.ok_or_else(|| USAGE.to_string())?;
        let parsed = match v.strip_prefix("0x") {
            Some(hex) => u64::from_str_radix(hex, 16),
            None => v.parse(),
        };
        parsed.map_err(|e| format!("{v}: {e}"))
    };
    while let Some(a) = args.next() {
        match a.as_str() {
            "--quick" => {
                o.per_class = 1_000;
                o.latency_samples = 20_000;
                o.loopback_samples = 2_000;
                o.flood_runs = 3;
            }
            "--seed" => o.seed = number(args.next())?,
            "--per-class" => o.per_class = number(args.next())?.max(1),
            "-h" | "--help" => return Err(USAGE.to_string()),
            other => return Err(format!("unknown argument {other}\n{USAGE}")),
        }
    }
    Ok(o)
}

// ---- statistics ----------------------------------------------------------------

struct Percentiles {
    mean: f64,
    p50: u64,
    p99: u64,
    p999: u64,
    max: u64,
}

fn percentiles(mut ns: Vec<u64>) -> Percentiles {
    ns.sort_unstable();
    let at = |q: f64| ns[((ns.len() as f64 * q) as usize).min(ns.len() - 1)];
    Percentiles {
        mean: ns.iter().sum::<u64>() as f64 / ns.len() as f64,
        p50: at(0.50),
        p99: at(0.99),
        p999: at(0.999),
        max: ns[ns.len() - 1],
    }
}

/// Microseconds to 0.1 us. Single readings are no finer than the timer
/// resolution printed in the header (100 ns on Windows).
fn us(ns: u64) -> String {
    format!("{:.1} us", ns as f64 / 1000.0)
}

/// The mean of many readings resolves finer than one reading.
fn us_mean(ns: f64) -> String {
    format!("{:.2} us", ns / 1000.0)
}

/// Smallest step between two distinct `Instant::now()` readings.
fn timer_resolution_ns() -> u64 {
    let mut best = u64::MAX;
    for _ in 0..2_000 {
        let a = Instant::now();
        let mut b = Instant::now();
        while b == a {
            b = Instant::now();
        }
        best = best.min((b - a).as_nanos() as u64);
    }
    best
}

// ---- 1. start-byte floods ------------------------------------------------------

struct Flood {
    median: Duration,
    best: Duration,
    /// Frames returned by the parser, over all runs.
    frames: u64,
    /// Parser counters after the last run.
    stats: ParserStats,
}

/// Push 4 MiB of `byte` through one parser in 4 KiB reads, `runs` times.
fn flood(byte: u8, runs: usize) -> Flood {
    const TOTAL: usize = 4 << 20;
    const READ: usize = 4096;
    let chunk = vec![byte; READ];
    let mut times = Vec::with_capacity(runs);
    let mut frames = 0;
    let mut stats = ParserStats::default();
    for _ in 0..runs {
        let mut p = Parser::new();
        let t = Instant::now();
        for _ in 0..TOTAL / READ {
            p.push(&chunk);
            while p.next_frame().is_some() {
                frames += 1;
            }
        }
        times.push(t.elapsed());
        stats = p.stats();
    }
    times.sort();
    Flood {
        median: times[times.len() / 2],
        best: times[0],
        frames,
        stats,
    }
}

// ---- 2. in-process latency -----------------------------------------------------

#[derive(Clone, Copy)]
enum Probe {
    Allowed,
    Clamped,
    Denied,
}

/// Time `samples` companion frames of one kind through parser and guard,
/// one every 10 ms of simulated time (a 100 Hz setpoint stream) with the
/// autopilot and companion heartbeating. Audit records are built and handed
/// to a sink that discards them; in the daemon a separate thread writes
/// them. Returns the per-frame times and the number of frames that did not
/// get the expected outcome.
fn in_process(probe: Probe, samples: usize, seed: u64) -> (Vec<u64>, u64) {
    let cfg = corpus::shipped_config();
    let mut sim = Sim::active(&cfg, Box::new(NullSink));
    let mut rng = Rng::new(seed);
    let warmup = samples / 10;
    let mut ns = Vec::with_capacity(samples);
    let mut wrong = 0;
    for i in 0..warmup + samples {
        sim.advance(10);
        let bytes = match probe {
            Probe::Allowed => {
                let v = in_limit_velocity(&mut rng);
                let sp = velocity_setpoint(v, None, frame::LOCAL_NED, (1, 1), i as u32);
                sim.encode_as(COMPANION, id::SET_POSITION_TARGET_LOCAL_NED, &sp)
            }
            Probe::Clamped => {
                let speed = rng.range(6.0, 40.0);
                let bearing = rng.range(0.0, std::f64::consts::TAU);
                let v = [
                    (speed * bearing.cos()) as f32,
                    (speed * bearing.sin()) as f32,
                    rng.range(-8.0, 8.0) as f32,
                ];
                let sp = velocity_setpoint(v, None, frame::LOCAL_NED, (1, 1), i as u32);
                sim.encode_as(COMPANION, id::SET_POSITION_TARGET_LOCAL_NED, &sp)
            }
            Probe::Denied => {
                let (cmd, _) = BLOCKED_COMMANDS[rng.below(BLOCKED_COMMANDS.len())];
                let c = mavguard::messages::CommandLong {
                    params: [0.0; 7],
                    command: cmd,
                    target_system: 1,
                    target_component: 1,
                    confirmation: 0,
                };
                sim.encode_as(COMPANION, id::COMMAND_LONG, &c.encode())
            }
        };
        let t = Instant::now();
        let out = sim.companion(&bytes);
        let dt = t.elapsed();
        let fc = to_fc(&out);
        let ok = match probe {
            Probe::Allowed => fc.len() == 1 && fc[0] == bytes.as_slice(),
            Probe::Clamped => fc.len() == 1 && fc[0] != bytes.as_slice(),
            // Nothing to the autopilot, one COMMAND_ACK back to the sender.
            Probe::Denied => fc.is_empty() && out.len() == 1,
        };
        if !ok {
            wrong += 1;
        }
        if i >= warmup {
            ns.push(dt.as_nanos() as u64);
        }
    }
    (ns, wrong)
}

// ---- 3. loopback through the daemon ------------------------------------------

struct Loopback {
    ns: Vec<u64>,
    lost: u64,
}

/// Run the real daemon on its own thread, with the shipped configuration and
/// both links on loopback TCP, and time valid setpoints from the companion
/// socket to the flight controller socket. One setpoint per millisecond, each
/// waited for before the next.
fn loopback(samples: usize, seed: u64) -> Result<Loopback, String> {
    let e = |e: &dyn std::fmt::Display| e.to_string();
    let fc_listener = std::net::TcpListener::bind("127.0.0.1:0").map_err(|x| e(&x))?;
    let fc_port = fc_listener.local_addr().map_err(|x| e(&x))?.port();

    // The shipped configuration with only the [link] section replaced.
    let mut table: toml::Table = SHIPPED_CONFIG.parse().map_err(|x| e(&x))?;
    let mut link = toml::Table::new();
    link.insert("fc".into(), format!("tcp://127.0.0.1:{fc_port}").into());
    link.insert(
        "companion".into(),
        toml::Value::Array(vec!["tcp-listen://127.0.0.1:0".into()]),
    );
    table.insert("link".into(), toml::Value::Table(link));
    let text = toml::to_string(&table).map_err(|x| e(&x))?;
    let cfg = Config::from_toml(&text).map_err(|x| e(&x))?;

    let (addr_tx, addr_rx) = std::sync::mpsc::channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let daemon = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("daemon runtime");
        rt.block_on(async move {
            let d = match Daemon::bind(&cfg, Box::new(NullSink)).await {
                Ok(d) => d,
                Err(x) => {
                    let _ = addr_tx.send(Err(x.to_string()));
                    return;
                }
            };
            let _ = addr_tx.send(d.companion_addrs()[0].ok_or("no companion address".into()));
            d.run(async {
                let _ = stop_rx.await;
            })
            .await;
        });
    });
    let comp_addr = addr_rx.recv().map_err(|x| e(&x))??;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|x| e(&x))?;
    let result = rt.block_on(drive_loopback(fc_listener, comp_addr, samples, seed));
    let _ = stop_tx.send(());
    let _ = daemon.join();
    result
}

/// Most warm-up setpoints that may miss their 50 ms window before the
/// loopback run fails. A few miss while the daemon first sees the vehicle and
/// companion heartbeats.
const WARMUP_MAX_MISSES: u32 = 20;

/// Longest the loopback warm-up may take. The full run's 1,000 warm-up
/// setpoints at 1 kHz take about a second.
const WARMUP_DEADLINE: Duration = Duration::from_secs(10);

async fn drive_loopback(
    fc_listener: std::net::TcpListener,
    comp_addr: std::net::SocketAddr,
    samples: usize,
    seed: u64,
) -> Result<Loopback, String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let e = |e: &dyn std::fmt::Display| e.to_string();

    fc_listener.set_nonblocking(true).map_err(|x| e(&x))?;
    let listener = tokio::net::TcpListener::from_std(fc_listener).map_err(|x| e(&x))?;
    let (fc, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
        .await
        .map_err(|_| "the daemon did not connect to the flight controller socket".to_string())?
        .map_err(|x| e(&x))?;
    fc.set_nodelay(true).map_err(|x| e(&x))?;
    let comp = tokio::net::TcpStream::connect(comp_addr)
        .await
        .map_err(|x| e(&x))?;
    comp.set_nodelay(true).map_err(|x| e(&x))?;
    let (mut fc_rd, mut fc_wr) = fc.into_split();
    let (mut comp_rd, mut comp_wr) = comp.into_split();
    // The companion reads everything it is sent, so the daemon never drops
    // it as a slow client.
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        while matches!(comp_rd.read(&mut buf).await, Ok(n) if n > 0) {}
    });

    let mut seq = 0u8;
    let mut frame_bytes = |who: (u8, u8), msgid: u32, payload: &[u8]| {
        seq = seq.wrapping_add(1);
        encode(Header::v2(seq, who.0, who.1), msgid, payload).expect("encodable frame")
    };
    let start = Instant::now();
    let mut rng = Rng::new(seed);
    let mut parser = Parser::new();
    let mut buf = vec![0u8; 65536];
    let mut ns = Vec::with_capacity(samples);
    let mut lost = 0u64;
    let warmup = (samples / 10).max(200);
    let mut warm = 0;
    // Warm-up is bounded too: a daemon that never starts forwarding must
    // end the run with an error, not retry forever.
    let mut warm_misses = 0u32;
    let warm_deadline = Instant::now() + WARMUP_DEADLINE;
    let mut marker = 0u32;
    let mut last_housekeeping: Option<Instant> = None;
    let mut next_send = Instant::now();

    while ns.len() < samples {
        let warming = warm < warmup;
        let warm_timeout_err = || {
            format!(
                "warm-up did not finish within {} s ({warm} of {warmup} warm-up setpoints arrived)",
                WARMUP_DEADLINE.as_secs()
            )
        };
        if warming && Instant::now() >= warm_deadline {
            return Err(warm_timeout_err());
        }
        // Autopilot heartbeat and position, companion heartbeat: every 50 ms.
        if last_housekeeping.is_none_or(|t| t.elapsed() >= Duration::from_millis(50)) {
            last_housekeeping = Some(Instant::now());
            let t_ms = start.elapsed().as_millis() as u32;
            let hb = Heartbeat {
                custom_mode: 4,
                mav_type: 2,
                autopilot: 3,
                base_mode: 0xD1,
                system_status: 4,
                mavlink_version: 3,
            };
            let gpi = GlobalPositionInt {
                time_boot_ms: t_ms,
                lat: -353_632_610,
                lon: 1_491_652_300,
                alt: 594_000,
                relative_alt: 10_000,
                vx: 0,
                vy: 0,
                vz: 0,
                hdg: 0,
            };
            let mut fc_out = frame_bytes((1, 1), id::HEARTBEAT, &hb.encode());
            fc_out.extend(frame_bytes((1, 1), id::GLOBAL_POSITION_INT, &gpi.encode()));
            if warming {
                tokio::time::timeout_at(warm_deadline.into(), fc_wr.write_all(&fc_out))
                    .await
                    .map_err(|_| warm_timeout_err())?
                    .map_err(|x| e(&x))?;
            } else {
                fc_wr.write_all(&fc_out).await.map_err(|x| e(&x))?;
            }
            let chb = Heartbeat {
                custom_mode: 0,
                mav_type: 18,
                autopilot: 8,
                base_mode: 0,
                system_status: 4,
                mavlink_version: 3,
            };
            let c = frame_bytes(COMPANION, id::HEARTBEAT, &chb.encode());
            if warming {
                tokio::time::timeout_at(warm_deadline.into(), comp_wr.write_all(&c))
                    .await
                    .map_err(|_| warm_timeout_err())?
                    .map_err(|x| e(&x))?;
            } else {
                comp_wr.write_all(&c).await.map_err(|x| e(&x))?;
            }
        }
        // 1 kHz pacing. A spin with yields: tokio's timer is too coarse on
        // some platforms for a 1 ms period.
        while Instant::now() < next_send {
            if warming && Instant::now() >= warm_deadline {
                return Err(warm_timeout_err());
            }
            tokio::task::yield_now().await;
        }
        next_send = (next_send + Duration::from_millis(1)).max(Instant::now());

        marker += 1;
        let sp = velocity_setpoint(
            in_limit_velocity(&mut rng),
            None,
            frame::LOCAL_NED,
            (1, 1),
            marker,
        );
        let bytes = frame_bytes(COMPANION, id::SET_POSITION_TARGET_LOCAL_NED, &sp);
        let t0 = Instant::now();
        if warming {
            tokio::time::timeout_at(warm_deadline.into(), comp_wr.write_all(&bytes))
                .await
                .map_err(|_| warm_timeout_err())?
                .map_err(|x| e(&x))?;
        } else {
            comp_wr.write_all(&bytes).await.map_err(|x| e(&x))?;
        }
        let deadline = if warming {
            (t0 + Duration::from_millis(50)).min(warm_deadline)
        } else {
            t0 + Duration::from_millis(1000)
        };
        let arrived = loop {
            let read = tokio::time::timeout_at(deadline.into(), fc_rd.read(&mut buf)).await;
            match read {
                Ok(Ok(n)) if n > 0 => {
                    let t1 = Instant::now();
                    parser.push(&buf[..n]);
                    let mut found = false;
                    while let Some(f) = parser.next_frame() {
                        if f.msgid == id::SET_POSITION_TARGET_LOCAL_NED
                            && (f.sysid, f.compid) == COMPANION
                            && SetPositionTargetLocalNed::decode(&f.payload_padded()).time_boot_ms
                                == marker
                        {
                            found = true;
                        }
                    }
                    if found {
                        break Some(t1 - t0);
                    }
                }
                Ok(_) => return Err("the flight controller link closed".into()),
                Err(_) => break None,
            }
        };
        if warming && Instant::now() >= warm_deadline {
            return Err(warm_timeout_err());
        }
        match (warming, arrived) {
            (true, Some(_)) => warm += 1,
            (true, None) => {
                warm_misses += 1;
                if warm_misses >= WARMUP_MAX_MISSES {
                    return Err(format!(
                        "warm-up failed: {warm_misses} setpoints did not reach the flight controller within 50 ms ({warm} of {warmup} warm-up setpoints arrived)"
                    ));
                }
            }
            (false, Some(dt)) => ns.push(dt.as_nanos() as u64),
            (false, None) => {
                lost += 1;
                if lost > 100 {
                    return Err("over 100 setpoints never reached the flight controller".into());
                }
            }
        }
    }
    Ok(Loopback { ns, lost })
}

// ---- main ----------------------------------------------------------------------

fn main() -> ExitCode {
    let opts = match parse_args() {
        Ok(o) => o,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(2);
        }
    };
    // Withheld-heartbeat warnings and link notices would interleave with the
    // tables.
    mavguard::log::init(mavguard::log::Level::Error);
    let mut failures: Vec<String> = Vec::new();

    let cfg = corpus::shipped_config();
    let lim = &cfg.guard.policy.limits;
    println!("mavguard-rs {} bench_guard", env!("CARGO_PKG_VERSION"));
    println!(
        "build: {}, {} {}, {} hardware threads, timer resolution {} ns",
        if cfg!(debug_assertions) {
            "DEBUG (not representative, add --release)"
        } else {
            "release"
        },
        std::env::consts::OS,
        std::env::consts::ARCH,
        std::thread::available_parallelism().map_or(0, |n| n.get()),
        timer_resolution_ns()
    );
    println!(
        "config: config/x500_v2.toml (fence {} m, altitude {} to {} m, {} m/s horizontal, {} m/s climb, {} m/s descent, {} rad/s yaw)",
        lim.max_radius_m,
        lim.min_alt_m,
        lim.max_alt_m,
        lim.max_horiz_speed_mps,
        lim.max_climb_rate_mps,
        lim.max_descent_rate_mps,
        lim.max_yaw_rate_rad_s
    );

    // 1. Floods.
    println!(
        "\n1. Malformed start-byte flood: 4 MiB in 4 KiB reads through one parser, median of {} runs",
        opts.flood_runs
    );
    for (byte, what) in [
        (0xFEu8, "MAVLink 1 start byte"),
        (0xFD, "MAVLink 2 start byte"),
    ] {
        let f = flood(byte, opts.flood_runs);
        let ms = f.median.as_secs_f64() * 1e3;
        // The parser computes a checksum only for a complete candidate with
        // a known message id. A failure counts as a CRC error and a match
        // returns a frame, so with no frames the CRC errors are every
        // checksum computed.
        let checksums = f.stats.crc_errors + f.stats.frames;
        println!(
            "   0x{byte:02X} ({what}): {ms:.2} ms ({:.0} MiB/s), best {:.2} ms",
            4.0 / f.median.as_secs_f64(),
            f.best.as_secs_f64() * 1e3,
        );
        println!(
            "        frames out {}, checksums computed {}, bytes discarded {} of {}",
            f.frames,
            checksums,
            f.stats.junk_bytes,
            4u64 << 20,
        );
        if f.frames != 0 || checksums != 0 {
            failures.push(format!(
                "0x{byte:02X} flood produced frames or checksum work"
            ));
        }
    }

    // 2. In-process latency.
    println!(
        "\n2. Supervision latency per frame, in process: bytes in, parse, supervisor, policy, bytes out"
    );
    println!(
        "   {} samples each after {} warm-up, 100 Hz simulated stream, no sockets",
        opts.latency_samples,
        opts.latency_samples / 10
    );
    println!(
        "   audit: records are built, then discarded by NullSink (no audit writer, no disk I/O)"
    );
    println!(
        "   {:<44} {:>9} {:>9} {:>9} {:>9} {:>9}",
        "", "mean", "p50", "p99", "p99.9", "max"
    );
    for (probe, what) in [
        (Probe::Allowed, "in-limit setpoint, forwarded unchanged"),
        (
            Probe::Clamped,
            "over-limit setpoint, clamped and re-encoded",
        ),
        (Probe::Denied, "blocked command, refused with COMMAND_ACK"),
    ] {
        let (ns, wrong) = in_process(probe, opts.latency_samples, opts.seed);
        let p = percentiles(ns);
        println!(
            "   {:<44} {:>9} {:>9} {:>9} {:>9} {:>9}",
            what,
            us_mean(p.mean),
            us(p.p50),
            us(p.p99),
            us(p.p999),
            us(p.max)
        );
        if wrong != 0 {
            failures.push(format!("{what}: {wrong} frames with the wrong outcome"));
        }
    }

    // 3. Loopback through the daemon.
    println!(
        "\n3. Through the daemon: companion TCP socket to flight controller TCP socket, loopback"
    );
    println!(
        "   {} valid setpoints at 1 kHz after warm-up, daemon on its own thread",
        opts.loopback_samples
    );
    println!(
        "   audit: the daemon is given NullSink (no audit writer thread, no disk I/O), unlike the shipped binary"
    );
    match loopback(opts.loopback_samples, opts.seed) {
        Ok(l) => {
            let n = l.ns.len();
            let p = percentiles(l.ns);
            println!(
                "   mean {}, p50 {}, p99 {}, p99.9 {}, max {}; {} forwarded, {} lost",
                us_mean(p.mean),
                us(p.p50),
                us(p.p99),
                us(p.p999),
                us(p.max),
                n,
                l.lost
            );
            if l.lost != 0 {
                failures.push(format!("{} setpoints lost through the daemon", l.lost));
            }
        }
        Err(msg) => failures.push(format!("loopback run failed: {msg}")),
    }

    // 4. Adversarial corpus.
    println!("\n4. Adversarial corpus: each attack frame followed by one valid frame");
    println!(
        "   audit: coalesce_window_ms set to 0 (shipped: {}), so each refusal reason is checked one to one",
        cfg.guard.coalesce_window_ms
    );
    let t = Instant::now();
    let report = corpus::run(opts.per_class, opts.seed);
    print!("{}", report.render());
    println!(
        "  {} frames judged in {:.2} s",
        report.attack_frames() + report.valid_sent + report.yielded.setpoints_sent,
        t.elapsed().as_secs_f64()
    );
    if !report.passed() {
        failures.push("adversarial corpus invariants failed".into());
    }

    if failures.is_empty() {
        println!("\nresult: PASS, every invariant held");
        ExitCode::SUCCESS
    } else {
        println!("\nresult: FAIL");
        for f in &failures {
            println!("  {f}");
        }
        ExitCode::FAILURE
    }
}
