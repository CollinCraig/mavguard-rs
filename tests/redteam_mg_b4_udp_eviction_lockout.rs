//! The byte flood that the per-peer reserve survives from 7 UDP source ports
//! locks the companion out from 12 ports, because the 9th peer evicts it.
mod common;
use common::*;
use mavguard::audit::{Kind, MemorySink};
use mavguard::config::Config;
use mavguard::daemon::Daemon;
use mavguard::messages::id;
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;

/// Returns (companion heartbeats sent, forwarded, evictions, watchdog trips).
async fn run(ports: usize) -> (usize, usize, usize, usize) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let text = include_str!("../config/x500_v2.toml")
        .replace(
            "serial:///dev/ttyAMA0:921600",
            &format!("tcp://127.0.0.1:{port}"),
        )
        .replace("127.0.0.1:5770", "127.0.0.1:0")
        .replace("127.0.0.1:14550", "127.0.0.1:0");
    let cfg = Config::from_toml(&text).unwrap();
    let sink = MemorySink::new();
    let daemon = Daemon::bind(&cfg, Box::new(sink.clone())).await.unwrap();
    let udp = daemon.companion_addrs()[1].unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let join = tokio::spawn(daemon.run(async move {
        let _ = stopped.await;
    }));
    let (stream, _) = listener.accept().await.unwrap();
    let mut fc = Link::tcp(stream, 1, 1);
    let comp = Link::udp(udp, 1, 191).await;
    let sent = Arc::new(AtomicU64::new(0));
    let (cs, n) = (comp.sender(), sent.clone());
    tokio::spawn(async move {
        loop {
            cs.send(id::HEARTBEAT, &companion_heartbeat());
            n.fetch_add(1, Ordering::Relaxed);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    tokio::time::sleep(Duration::from_millis(400)).await;
    let fcs = fc.sender();
    tokio::spawn(async move {
        loop {
            fcs.send(id::HEARTBEAT, &vehicle_heartbeat(4, true));
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });
    tokio::time::sleep(Duration::from_millis(400)).await;
    fc.drain();
    let (s0, on) = (
        sent.load(Ordering::Relaxed),
        Arc::new(AtomicBool::new(true)),
    );
    let flag = on.clone();
    // About 6 MB/s in 4 KiB datagrams, the same volume whatever `ports` is.
    let flood = std::thread::spawn(move || {
        let socks: Vec<UdpSocket> = (0..ports)
            .map(|_| UdpSocket::bind("127.0.0.1:0").unwrap())
            .collect();
        let (chunk, t0, mut i) = (vec![0u8; 4096], Instant::now(), 0u64);
        while flag.load(Ordering::Relaxed) {
            if t0.elapsed().as_micros() as u64 >= i * 680 {
                let _ = socks[i as usize % ports].send_to(&chunk, udp);
                i += 1;
            } else {
                std::thread::yield_now();
            }
        }
        i
    });
    let frames = fc.collect_for(Duration::from_secs(4)).await;
    on.store(false, Ordering::Relaxed);
    let datagrams = flood.join().unwrap();
    let hb = frames
        .iter()
        .filter(|(_, f)| f.msgid == id::HEARTBEAT && f.compid == 191)
        .count();
    let ev = sink.events();
    let evicted = ev
        .iter()
        .filter(|e| {
            e.detail
                .get("cause")
                .is_some_and(|c| c.as_str().is_some_and(|s| s.starts_with("evicted")))
        })
        .count();
    let trips = ev
        .iter()
        .filter(|e| e.kind == Kind::WatchdogTrip && e.detail["attempt"] == 1)
        .count();
    let s = (sent.load(Ordering::Relaxed) - s0) as usize;
    println!("{ports} source ports, {datagrams} datagrams: {hb} of {s} companion heartbeats forwarded, {evicted} evictions, {trips} watchdog trips");
    let _ = stop.send(());
    let _ = join.await;
    (s, hb, evicted, trips)
}

#[tokio::test]
async fn many_udp_source_ports_do_not_lock_out_the_companion() {
    let (s, hb, _, _) = run(7).await;
    assert!(
        hb * 10 >= s * 7,
        "control: 7 ports at the same rate leave the companion alive ({hb}/{s})"
    );
    let (s, hb, _, trips) = run(12).await;
    assert!(
        hb * 10 >= s * 7 && trips == 0,
        "VULNERABLE: only {hb} of {s} heartbeats survived, {trips} watchdog trips"
    );
}
