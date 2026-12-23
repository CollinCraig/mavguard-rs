//! After a flight controller link stall the first old GUIDED heartbeat of the
//! backlog releases the held watchdog mode command, although the pilot's
//! mode switch is already in the same received bytes.
mod common;
use common::*;
use mavguard::audit::{Kind, MemorySink};
use mavguard::config::Config;
use mavguard::daemon::Daemon;
use mavguard::mavlink_v2::{encode, Header};
use mavguard::messages::id;
use std::time::Duration;
use tokio::net::TcpListener;

async fn run(backlog_modes: &[u32]) -> (usize, usize) {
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
    let addr = daemon.companion_addrs()[0].unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let join = tokio::spawn(daemon.run(async move {
        let _ = stopped.await;
    }));
    let (stream, _) = listener.accept().await.unwrap();
    let mut fc = Link::tcp(stream, 1, 1);
    let comp = Link::connect_tcp(&addr.to_string(), 1, 191, Duration::from_secs(5)).await;
    // Companion and vehicle alive, armed in GUIDED. Then both go silent.
    comp.send(id::HEARTBEAT, &companion_heartbeat());
    tokio::time::sleep(Duration::from_millis(100)).await;
    comp.send(id::HEARTBEAT, &companion_heartbeat());
    fc.send(id::HEARTBEAT, &vehicle_heartbeat(4, true));
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let _ = fc.collect_for(Duration::from_millis(50)).await;
    let before = sink
        .events()
        .iter()
        .filter(|e| e.kind == Kind::WatchdogTrip)
        .count();
    assert!(
        before >= 1,
        "control: the watchdog tripped during the stall"
    );
    // The stall ends: the heartbeats of the last second arrive together.
    let mut burst = Vec::new();
    for (i, m) in backlog_modes.iter().enumerate() {
        burst.extend(
            encode(
                Header::v2(i as u8, 1, 1),
                id::HEARTBEAT,
                &vehicle_heartbeat(*m, true),
            )
            .unwrap(),
        );
    }
    fc.send_raw(&burst);
    let frames = fc.collect_for(Duration::from_millis(800)).await;
    let modes = frames
        .iter()
        .filter_map(|(_, f)| as_command(f))
        .filter(|c| c.command == 176)
        .count();
    let _ = stop.send(());
    let _ = join.await;
    (modes, before)
}

#[tokio::test]
async fn mode_command_is_not_released_by_an_already_superseded_heartbeat() {
    // Control: the vehicle is still in GUIDED at the end of the backlog.
    let (modes, _) = run(&[4, 4, 4, 4, 4]).await;
    assert!(
        modes >= 1,
        "control: the held mode command goes out when still GUIDED"
    );
    // The pilot switched to STABILIZE (0) 800 ms before the stall ended.
    let (modes, _) = run(&[4, 0, 0, 0, 0]).await;
    println!("mode commands sent after the pilot's switch was received: {modes}");
    assert_eq!(
        modes, 0,
        "VULNERABLE: DO_SET_MODE sent over a pilot switch the guard had already received"
    );
}
