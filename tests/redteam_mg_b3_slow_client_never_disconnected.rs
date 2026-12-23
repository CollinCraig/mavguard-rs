//! A TCP companion that stops reading is dropped from the client list but its
//! task stays blocked in write_all: the socket, task and parser are never
//! released, its heartbeats are never read again, and the 8 client limit no
//! longer bounds open connections.
use mavguard::transport::{spawn_link, Endpoint, LinkEvent, Outbound, MAX_PEERS};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::sync::mpsc;

#[tokio::test]
async fn stalled_clients_are_disconnected_and_their_slots_released() {
    let (etx, mut erx) = mpsc::channel(4096);
    let ep: Endpoint = "tcp-listen://127.0.0.1:0".parse().unwrap();
    let link = spawn_link(&ep, 1, etx, 2048).await.unwrap();
    let addr = link.local_addr.unwrap();
    let telemetry: Arc<[u8]> = Arc::from(vec![0xAAu8; 8192]);
    let (mut up, mut down, mut held) = (0usize, 0usize, Vec::new());
    for _round in 0..3 {
        for _ in 0..MAX_PEERS {
            // Connects and never reads.
            held.push(TcpStream::connect(addr).await.unwrap());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        // Telemetry until every stalled client's queue has overflowed.
        for _ in 0..1500 {
            let _ = link
                .out
                .send(Outbound {
                    peer: None,
                    bytes: telemetry.clone(),
                })
                .await;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    tokio::time::sleep(Duration::from_secs(3)).await;
    while let Ok((_, ev)) = erx.try_recv() {
        match ev {
            LinkEvent::Up { .. } => up += 1,
            LinkEvent::Down { .. } => down += 1,
            _ => {}
        }
    }
    println!("limit {MAX_PEERS} clients: {up} accepted, {down} released, {} sockets still held by the guard", up - down);
    // Control: a client that reads is served.
    let mut ok = TcpStream::connect(addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let _ = link
        .out
        .send(Outbound {
            peer: None,
            bytes: telemetry.clone(),
        })
        .await;
    let mut b = [0u8; 16];
    let r = tokio::time::timeout(Duration::from_secs(3), ok.read_exact(&mut b)).await;
    assert!(
        matches!(r, Ok(Ok(_))),
        "control: a reading client is served"
    );
    assert!(up >= MAX_PEERS);
    assert!(
        up - down <= MAX_PEERS,
        "VULNERABLE: {} stalled connections are still open",
        up - down
    );
}
