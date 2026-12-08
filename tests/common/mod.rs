//! Shared helpers for the integration tests: a small MAVLink endpoint built
//! on the library's own codec, usable over TCP or UDP.

#![allow(dead_code)]

use mavguard::mavlink_v2::{encode, Frame, Header, Parser, ParserStats};
use mavguard::messages::{
    id, CommandAck, CommandLong, GlobalPositionInt, Heartbeat, ParamSet, SetPositionTargetLocalNed,
    StatusText,
};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;

/// A frame plus the instant it was received.
pub type Rx = (Instant, Frame);

/// One MAVLink endpoint with a background reader and writer.
pub struct Link {
    pub rx: mpsc::UnboundedReceiver<Rx>,
    /// Parser counters for everything received on this link.
    pub stats: Arc<Mutex<ParserStats>>,
    tx: mpsc::UnboundedSender<Vec<u8>>,
    seq: Arc<AtomicU8>,
    pub sysid: u8,
    pub compid: u8,
}

/// Cloneable sender half of a [`Link`], for background tasks.
#[derive(Clone)]
pub struct Sender {
    tx: mpsc::UnboundedSender<Vec<u8>>,
    seq: Arc<AtomicU8>,
    pub sysid: u8,
    pub compid: u8,
}

impl Sender {
    /// Encode and send one MAVLink 2 frame. Returns the bytes that were sent.
    pub fn send(&self, msgid: u32, payload: &[u8]) -> Vec<u8> {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let bytes = encode(Header::v2(seq, self.sysid, self.compid), msgid, payload)
            .expect("encodable message");
        let _ = self.tx.send(bytes.clone());
        bytes
    }

    /// Send raw bytes.
    pub fn send_raw(&self, bytes: &[u8]) {
        let _ = self.tx.send(bytes.to_vec());
    }
}

impl Link {
    /// Wrap a connected TCP stream.
    pub fn tcp(stream: TcpStream, sysid: u8, compid: u8) -> Link {
        let _ = stream.set_nodelay(true);
        let (mut rd, mut wr) = stream.into_split();
        let (frame_tx, frame_rx) = mpsc::unbounded_channel();
        let stats = Arc::new(Mutex::new(ParserStats::default()));
        let stats_w = stats.clone();
        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        tokio::spawn(async move {
            let mut parser = Parser::new();
            let mut buf = vec![0u8; 8192];
            loop {
                match rd.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let at = Instant::now();
                        parser.push(&buf[..n]);
                        while let Some(f) = parser.next_frame() {
                            *stats_w.lock().unwrap() = parser.stats();
                            if frame_tx.send((at, f)).is_err() {
                                return;
                            }
                        }
                    }
                }
            }
        });
        tokio::spawn(async move {
            while let Some(bytes) = out_rx.recv().await {
                if wr.write_all(&bytes).await.is_err() {
                    break;
                }
            }
        });
        Link {
            rx: frame_rx,
            stats,
            tx: out_tx,
            seq: Arc::new(AtomicU8::new(0)),
            sysid,
            compid,
        }
    }

    /// Connect to a TCP address, retrying until `deadline` elapses.
    pub async fn connect_tcp(addr: &str, sysid: u8, compid: u8, deadline: Duration) -> Link {
        let start = Instant::now();
        loop {
            match TcpStream::connect(addr).await {
                Ok(s) => return Link::tcp(s, sysid, compid),
                Err(e) => {
                    assert!(
                        start.elapsed() < deadline,
                        "could not connect to {addr} within {deadline:?}: {e}"
                    );
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
        }
    }

    /// Bind a UDP socket and talk to `remote`.
    pub async fn udp(remote: SocketAddr, sysid: u8, compid: u8) -> Link {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind udp"));
        let (frame_tx, frame_rx) = mpsc::unbounded_channel();
        let stats = Arc::new(Mutex::new(ParserStats::default()));
        let stats_w = stats.clone();
        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let rd = socket.clone();
        tokio::spawn(async move {
            let mut parser = Parser::new();
            let mut buf = vec![0u8; 65_536];
            while let Ok((n, _)) = rd.recv_from(&mut buf).await {
                let at = Instant::now();
                parser.push(&buf[..n]);
                while let Some(f) = parser.next_frame() {
                    *stats_w.lock().unwrap() = parser.stats();
                    if frame_tx.send((at, f)).is_err() {
                        return;
                    }
                }
            }
        });
        tokio::spawn(async move {
            while let Some(bytes) = out_rx.recv().await {
                if socket.send_to(&bytes, remote).await.is_err() {
                    break;
                }
            }
        });
        Link {
            rx: frame_rx,
            stats,
            tx: out_tx,
            seq: Arc::new(AtomicU8::new(0)),
            sysid,
            compid,
        }
    }

    /// Sender half for background tasks.
    pub fn sender(&self) -> Sender {
        Sender {
            tx: self.tx.clone(),
            seq: self.seq.clone(),
            sysid: self.sysid,
            compid: self.compid,
        }
    }

    /// Encode and send one MAVLink 2 frame. Returns the bytes that were sent.
    pub fn send(&self, msgid: u32, payload: &[u8]) -> Vec<u8> {
        self.sender().send(msgid, payload)
    }

    /// Send raw bytes.
    pub fn send_raw(&self, bytes: &[u8]) {
        let _ = self.tx.send(bytes.to_vec());
    }

    /// Wait for the first frame matching `pred`. Non-matching frames are
    /// consumed and discarded.
    pub async fn wait_for(
        &mut self,
        within: Duration,
        mut pred: impl FnMut(&Frame) -> bool,
    ) -> Option<Rx> {
        let deadline = tokio::time::Instant::now() + within;
        loop {
            match tokio::time::timeout_at(deadline, self.rx.recv()).await {
                Ok(Some((at, f))) => {
                    if pred(&f) {
                        return Some((at, f));
                    }
                }
                Ok(None) | Err(_) => return None,
            }
        }
    }

    /// Collect every frame that arrives during `window`.
    pub async fn collect_for(&mut self, window: Duration) -> Vec<Rx> {
        let deadline = tokio::time::Instant::now() + window;
        let mut frames = Vec::new();
        while let Ok(Some(item)) = tokio::time::timeout_at(deadline, self.rx.recv()).await {
            frames.push(item);
        }
        frames
    }

    /// Discard everything received so far.
    pub fn drain(&mut self) {
        while self.rx.try_recv().is_ok() {}
    }
}

// ---- payload builders -------------------------------------------------------

/// Autopilot heartbeat payload.
pub fn vehicle_heartbeat(mode: u32, armed: bool) -> [u8; Heartbeat::LEN] {
    Heartbeat {
        custom_mode: mode,
        mav_type: 2,
        autopilot: 3,
        base_mode: 0x51 | if armed { 0x80 } else { 0 },
        system_status: 4,
        mavlink_version: 3,
    }
    .encode()
}

/// Companion (onboard controller) heartbeat payload.
pub fn companion_heartbeat() -> [u8; Heartbeat::LEN] {
    Heartbeat {
        custom_mode: 0,
        mav_type: 18,
        autopilot: 8,
        base_mode: 0,
        system_status: 4,
        mavlink_version: 3,
    }
    .encode()
}

/// Ground station heartbeat payload.
pub fn gcs_heartbeat() -> [u8; Heartbeat::LEN] {
    Heartbeat {
        custom_mode: 0,
        mav_type: 6,
        autopilot: 8,
        base_mode: 0,
        system_status: 4,
        mavlink_version: 3,
    }
    .encode()
}

/// GLOBAL_POSITION_INT payload at the standard SITL home.
pub fn global_position(rel_alt_m: f64) -> [u8; GlobalPositionInt::LEN] {
    GlobalPositionInt {
        time_boot_ms: 0,
        lat: -353_632_610,
        lon: 1_491_652_300,
        alt: 584_000 + (rel_alt_m * 1000.0) as i32,
        relative_alt: (rel_alt_m * 1000.0) as i32,
        vx: 0,
        vy: 0,
        vz: 0,
        hdg: 0,
    }
    .encode()
}

/// COMMAND_LONG payload addressed to the autopilot.
pub fn command_long(command: u16, params: [f32; 7]) -> [u8; CommandLong::LEN] {
    CommandLong {
        params,
        command,
        target_system: 1,
        target_component: 1,
        confirmation: 0,
    }
    .encode()
}

/// Velocity-only SET_POSITION_TARGET_LOCAL_NED payload (yaw ignored, yaw
/// rate ignored) in MAV_FRAME_LOCAL_NED.
pub fn velocity_setpoint(vx: f32, vy: f32, vz: f32) -> [u8; SetPositionTargetLocalNed::LEN] {
    SetPositionTargetLocalNed {
        time_boot_ms: 0,
        x: 0.0,
        y: 0.0,
        z: 0.0,
        vx,
        vy,
        vz,
        afx: 0.0,
        afy: 0.0,
        afz: 0.0,
        yaw: 0.0,
        yaw_rate: 0.0,
        type_mask: 0x0DC7,
        target_system: 1,
        target_component: 1,
        coordinate_frame: 1,
    }
    .encode()
}

/// Position-only SET_POSITION_TARGET_LOCAL_NED payload.
pub fn position_setpoint(
    frame: u8,
    x: f32,
    y: f32,
    z: f32,
) -> [u8; SetPositionTargetLocalNed::LEN] {
    SetPositionTargetLocalNed {
        time_boot_ms: 0,
        x,
        y,
        z,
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

/// PARAM_SET payload.
pub fn param_set(name: &str, value: f32) -> [u8; ParamSet::LEN] {
    ParamSet {
        param_value: value,
        target_system: 1,
        target_component: 1,
        param_id: ParamSet::id_from_str(name),
        param_type: 9,
    }
    .encode()
}

// ---- frame predicates -------------------------------------------------------

/// Decode a COMMAND_ACK frame.
pub fn as_ack(f: &Frame) -> Option<CommandAck> {
    (f.msgid == id::COMMAND_ACK).then(|| CommandAck::decode(&f.payload_padded()))
}

/// Decode a COMMAND_LONG frame.
pub fn as_command(f: &Frame) -> Option<CommandLong> {
    (f.msgid == id::COMMAND_LONG).then(|| CommandLong::decode(&f.payload_padded()))
}

/// Decode a STATUSTEXT frame.
pub fn as_statustext(f: &Frame) -> Option<StatusText> {
    (f.msgid == id::STATUSTEXT).then(|| StatusText::decode(&f.payload_padded()))
}

/// Decode a HEARTBEAT frame from the autopilot (system 1, component 1).
pub fn as_vehicle_heartbeat(f: &Frame) -> Option<Heartbeat> {
    (f.msgid == id::HEARTBEAT && f.sysid == 1 && f.compid == 1)
        .then(|| Heartbeat::decode(&f.payload_padded()))
}

/// Decode a SET_POSITION_TARGET_LOCAL_NED frame.
pub fn as_local_setpoint(f: &Frame) -> Option<SetPositionTargetLocalNed> {
    (f.msgid == id::SET_POSITION_TARGET_LOCAL_NED)
        .then(|| SetPositionTargetLocalNed::decode(&f.payload_padded()))
}

/// Reserve a free TCP port on loopback.
pub fn free_tcp_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind")
        .local_addr()
        .expect("addr")
        .port()
}
