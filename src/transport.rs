//! Byte transports for the flight controller and companion links.
//!
//! Supported endpoint URLs:
//!
//! | URL                         | Meaning                                              |
//! |-----------------------------|------------------------------------------------------|
//! | `serial://PATH[:BAUD]`      | UART, 8N1, no flow control (default 921600 baud)     |
//! | `tcp://HOST:PORT`           | TCP client, reconnects with backoff                  |
//! | `tcp-listen://HOST:PORT`    | TCP server, several clients, each may reconnect      |
//! | `udp://HOST:PORT`           | UDP bind, peers are learned from received datagrams  |
//! | `udpout://HOST:PORT`        | UDP to a fixed remote peer                           |
//!
//! Every link runs in its own task and talks to the daemon through bounded
//! channels. Each remote party is identified by a [`PeerId`] so that replies
//! such as a denial `COMMAND_ACK` go back to the client that sent the request
//! and to nobody else.
//!
//! The flight controller link is opened with [`spawn_fc_link`]. It never has
//! more than one peer: a `udp://` flight controller endpoint accepts datagrams
//! only from the configured `fc_peer` address, and everything it sends goes to
//! that one peer. A datagram from any other source is dropped and reported as
//! [`LinkEvent::Refused`], so another process on the host cannot speak as the
//! autopilot or receive the traffic meant for it.
//!
//! Outbound data can also be cancelled ([`LinkHandle::cancel_queued`]): when
//! the pilot takes over, a fallback command that is still waiting for the link
//! must not go out after all.
//!
//! Outbound data queued while a link is disconnected is discarded, never
//! replayed: a setpoint that was valid a second ago must not be delivered
//! after a reconnect.

use crate::mavlink_v2::{straddles_frame, WireTail};
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::{sleep, timeout, Instant};

/// Default UART speed (Pixhawk TELEM2 high-rate companion link).
pub const DEFAULT_BAUD: u32 = 921_600;
/// Most simultaneous clients on a `tcp-listen` endpoint or peers on `udp`.
pub const MAX_PEERS: usize = 8;
/// UDP peers idle for longer than this are forgotten.
pub const UDP_PEER_IDLE: Duration = Duration::from_secs(30);
/// A UDP peer heard from within this time keeps its slot when all
/// [`MAX_PEERS`] are taken. A newcomer can only replace a quieter one, so a
/// sender that rotates its source port cannot push out a live companion.
pub const UDP_PEER_PROTECTED: Duration = Duration::from_secs(5);

const READ_BUF: usize = 4096;
const CLIENT_QUEUE: usize = 512;
const RECONNECT_MIN: Duration = Duration::from_millis(250);
const RECONNECT_MAX: Duration = Duration::from_secs(2);

/// A parsed endpoint URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    /// Serial port.
    Serial {
        /// Device path (`/dev/ttyAMA0`) or port name (`COM3`).
        path: String,
        /// Baud rate.
        baud: u32,
    },
    /// TCP client.
    Tcp {
        /// `host:port` to connect to.
        addr: String,
    },
    /// TCP server.
    TcpListen {
        /// `host:port` to listen on.
        addr: String,
    },
    /// UDP socket bound locally, peers learned from traffic.
    UdpBind {
        /// `host:port` to bind.
        addr: String,
    },
    /// UDP socket sending to a fixed peer.
    UdpOut {
        /// `host:port` of the remote peer.
        addr: String,
    },
}

/// Error from parsing an endpoint URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointError(pub String);

impl std::fmt::Display for EndpointError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for EndpointError {}

fn check_host_port(scheme: &str, rest: &str) -> Result<String, EndpointError> {
    let (host, port) = rest
        .rsplit_once(':')
        .ok_or_else(|| EndpointError(format!("{scheme}:// needs HOST:PORT, got '{rest}'")))?;
    if host.is_empty() {
        return Err(EndpointError(format!(
            "{scheme}:// has an empty host in '{rest}'"
        )));
    }
    port.parse::<u16>()
        .map_err(|_| EndpointError(format!("{scheme}:// has an invalid port in '{rest}'")))?;
    Ok(rest.to_string())
}

impl FromStr for Endpoint {
    type Err = EndpointError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (scheme, rest) = s
            .split_once("://")
            .ok_or_else(|| EndpointError(format!("endpoint '{s}' is missing a scheme")))?;
        match scheme {
            "serial" => {
                if rest.is_empty() {
                    return Err(EndpointError("serial:// needs a device path".into()));
                }
                // A trailing ":<digits>" is the baud rate. Anything else,
                // including a Windows "COM3" name, is the path.
                match rest.rsplit_once(':') {
                    Some((path, baud))
                        if !path.is_empty()
                            && !baud.is_empty()
                            && baud.bytes().all(|b| b.is_ascii_digit()) =>
                    {
                        let baud =
                            baud.parse::<u32>().ok().filter(|b| *b > 0).ok_or_else(|| {
                                EndpointError(format!("invalid baud rate in '{s}'"))
                            })?;
                        Ok(Endpoint::Serial {
                            path: path.to_string(),
                            baud,
                        })
                    }
                    _ => Ok(Endpoint::Serial {
                        path: rest.to_string(),
                        baud: DEFAULT_BAUD,
                    }),
                }
            }
            "tcp" => Ok(Endpoint::Tcp {
                addr: check_host_port(scheme, rest)?,
            }),
            "tcp-listen" => Ok(Endpoint::TcpListen {
                addr: check_host_port(scheme, rest)?,
            }),
            "udp" | "udpin" => Ok(Endpoint::UdpBind {
                addr: check_host_port(scheme, rest)?,
            }),
            "udpout" => Ok(Endpoint::UdpOut {
                addr: check_host_port(scheme, rest)?,
            }),
            other => Err(EndpointError(format!(
                "unsupported scheme '{other}://' (use serial, tcp, tcp-listen, udp or udpout)"
            ))),
        }
    }
}

impl std::fmt::Display for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Endpoint::Serial { path, baud } => write!(f, "serial://{path}:{baud}"),
            Endpoint::Tcp { addr } => write!(f, "tcp://{addr}"),
            Endpoint::TcpListen { addr } => write!(f, "tcp-listen://{addr}"),
            Endpoint::UdpBind { addr } => write!(f, "udp://{addr}"),
            Endpoint::UdpOut { addr } => write!(f, "udpout://{addr}"),
        }
    }
}

/// Identifies one remote party across all links of a daemon.
pub type PeerId = u64;

/// Index of a link within the daemon.
pub type LinkId = usize;

static NEXT_PEER: AtomicU64 = AtomicU64::new(1);

fn next_peer() -> PeerId {
    NEXT_PEER.fetch_add(1, Ordering::Relaxed)
}

/// Something that happened on a link.
#[derive(Debug)]
pub enum LinkEvent {
    /// A peer connected.
    Up {
        /// Peer id.
        peer: PeerId,
        /// Human readable description of the peer.
        desc: String,
    },
    /// Bytes arrived from a peer.
    Data {
        /// Peer id.
        peer: PeerId,
        /// Received bytes.
        bytes: Vec<u8>,
    },
    /// A peer disconnected.
    Down {
        /// Peer id.
        peer: PeerId,
        /// Why.
        reason: String,
    },
    /// Datagrams from a source this link does not accept were dropped. Sent
    /// for the first refusal and then at most once per
    /// [`REFUSED_REPORT_INTERVAL`] while refusals continue.
    Refused {
        /// Source of the most recent refused datagram.
        from: String,
        /// Datagrams refused on this link since it was opened.
        total: u64,
    },
}

/// Shortest interval between two [`LinkEvent::Refused`] reports of a link.
pub const REFUSED_REPORT_INTERVAL: Duration = Duration::from_secs(1);

/// Bytes to send on a link.
#[derive(Debug, Clone)]
pub struct Outbound {
    /// Destination peer, or `None` for every connected peer.
    pub peer: Option<PeerId>,
    /// One or more complete frames.
    pub bytes: Arc<[u8]>,
}

/// Sender half used by links to report events to the daemon.
pub type EventTx = mpsc::Sender<(LinkId, LinkEvent)>;

/// Capacity of the urgent outbound lane of every link.
pub const URGENT_QUEUE: usize = 64;

/// An outbound item and its place in the order the daemon queued things in.
#[derive(Debug, Clone)]
struct Queued {
    order: u64,
    urgent: bool,
    item: Outbound,
}

/// The numbering both lanes of a link share.
#[derive(Debug)]
struct LaneOrder {
    /// Number of the next item. Held locked while the item is put in its
    /// lane, so that numbers and queue order can never disagree.
    next: Mutex<u64>,
    /// Items numbered below this are cancelled.
    cancelled: watch::Sender<u64>,
}

/// Sending side of one outbound lane of a link.
///
/// Both lanes of a link number their items from one shared counter, so the
/// writer can tell which normal frames are older than an urgent one.
///
/// Invariant: within a lane, items are queued in the order of their numbers.
/// The writer relies on it when it throws away what an urgent frame or a
/// cancellation has overtaken, because it stops at the first newer item. Each
/// lane therefore has one sender, which cannot be cloned, and taking a number
/// and queueing the item are one step under a lock, so callers that share a
/// link between threads cannot interleave the two either.
#[derive(Debug)]
pub struct LaneSender {
    tx: mpsc::Sender<Queued>,
    urgent: bool,
    order: Arc<LaneOrder>,
}

impl LaneSender {
    /// Queue `item`, or fail at once when the lane is full or the link is
    /// gone.
    pub fn try_send(&self, item: Outbound) -> Result<(), mpsc::error::TrySendError<()>> {
        self.enqueue(self.tx.try_reserve()?, item);
        Ok(())
    }

    /// Queue `item`, waiting for room. Fails when the link is gone.
    pub async fn send(&self, item: Outbound) -> Result<(), mpsc::error::SendError<()>> {
        // The number is taken once there is room, so it reflects when the
        // item was queued and not when the wait began.
        self.enqueue(self.tx.reserve().await?, item);
        Ok(())
    }

    fn enqueue(&self, room: mpsc::Permit<'_, Queued>, item: Outbound) {
        let mut next = self.order.lock();
        room.send(Queued {
            order: *next,
            urgent: self.urgent,
            item,
        });
        *next += 1;
    }
}

impl LaneOrder {
    fn lock(&self) -> std::sync::MutexGuard<'_, u64> {
        self.next.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Receiving side of a link's two outbound lanes.
///
/// The urgent lane is always emptied before the normal lane is looked at, so
/// frames queued there overtake everything already waiting in the normal
/// lane and are never dropped because the normal lane is full.
///
/// Taking an urgent frame also throws away every normal frame queued before
/// it. Those were forwarded before the safety action was decided: delivered
/// after the watchdog's zero-velocity setpoint, an old companion setpoint
/// would set the vehicle moving again. Normal frames queued after the urgent
/// one, such as the guard's heartbeat from the same tick, are kept. The same
/// goes for a frame already taken off the queue, see [`OutQueue::transmit`].
#[derive(Debug)]
struct OutQueue {
    urgent: mpsc::Receiver<Queued>,
    normal: mpsc::Receiver<Queued>,
    /// First normal frame newer than the last urgent one, taken off the lane
    /// while the older ones were thrown away. Goes out before `normal`.
    held: Option<Queued>,
    /// Urgent frame that stopped a normal one from being sent. Goes out first.
    preempting: Option<Queued>,
    cancelled: watch::Receiver<u64>,
    /// Set on the flight controller link only.
    wire: Option<Wire>,
}

/// What the flight controller link has really sent. The guard checks each
/// companion frame against the ones it forwarded before, but only the writer
/// knows which of those a full queue, an urgent frame or a cancellation threw
/// away, and what therefore ends up next to each other.
#[derive(Debug, Default)]
struct Wire {
    tail: WireTail,
    refused: u64,
}

impl OutQueue {
    /// The two lanes of a link: normal sender, urgent sender, receiver.
    fn new(normal: usize, urgent: usize) -> (LaneSender, LaneSender, OutQueue) {
        let (normal_tx, normal) = mpsc::channel(normal);
        let (urgent_tx, urgent) = mpsc::channel(urgent);
        let (cancel_tx, cancelled) = watch::channel(0);
        let order = Arc::new(LaneOrder {
            next: Mutex::new(0),
            cancelled: cancel_tx,
        });
        let lane = |tx, urgent| LaneSender {
            tx,
            urgent,
            order: order.clone(),
        };
        let queue = OutQueue {
            urgent,
            normal,
            held: None,
            preempting: None,
            cancelled,
            wire: None,
        };
        (lane(normal_tx, false), lane(urgent_tx, true), queue)
    }

    /// False when `m` must not be sent because it would complete a frame that
    /// starts in the bytes sent before it. An urgent frame is always sent.
    fn may_send(&mut self, m: &Queued) -> bool {
        let Some(wire) = self.wire.as_mut().filter(|_| !m.urgent) else {
            return true;
        };
        if !straddles_frame(wire.tail.bytes(), &m.item.bytes) {
            return true;
        }
        wire.refused += 1;
        if wire.refused.is_power_of_two() {
            crate::log::warn(&format!(
                "frame not sent, it would complete one hidden in the frames before it, {} so far",
                wire.refused
            ));
        }
        false
    }

    /// Start to send `m`, the item taken last, by running `send`, which must
    /// have no effect before it completes. A link that takes nothing can hold
    /// it up for as long as it likes, and until it completes the item can still
    /// be stopped: by a cancellation, or, when it is a normal one, by an urgent
    /// frame, which is then the next item. `None` means that `m` was not sent.
    async fn transmit(
        &mut self,
        m: &Queued,
        send: impl Future<Output = io::Result<usize>>,
    ) -> Option<io::Result<usize>> {
        let sent = tokio::select! {
            biased;
            _ = until_cancelled(&mut self.cancelled, m.order) => return None,
            Some(urgent) = self.urgent.recv(), if !m.urgent => {
                // Back to where it came from. Taking the urgent frame throws
                // it away with the others, unless it was queued later.
                self.held = Some(m.clone());
                self.preempting = Some(urgent);
                return None;
            }
            sent = send => sent,
        };
        if let (Some(wire), Ok(1..)) = (self.wire.as_mut(), &sent) {
            wire.tail.push(&m.item.bytes);
        }
        Some(sent)
    }

    /// Next outbound item, urgent lane first. `None` once the daemon has
    /// dropped the link handle and both lanes are empty.
    ///
    /// Cancel safe: nothing is lost when the future is dropped.
    async fn recv(&mut self) -> Option<Outbound> {
        self.recv_queued().await.map(|m| m.item)
    }

    /// Like [`OutQueue::recv`], keeping the item's number.
    async fn recv_queued(&mut self) -> Option<Queued> {
        loop {
            let m = self.next().await?;
            if m.order >= *self.cancelled.borrow() {
                return Some(m);
            }
        }
    }

    /// Next item, cancelled or not.
    async fn next(&mut self) -> Option<Queued> {
        let urgent = self.preempting.take();
        if let Some(m) = urgent.or_else(|| self.urgent.try_recv().ok()) {
            return Some(self.overtake(m));
        }
        if let Some(m) = self.held.take() {
            return Some(m);
        }
        tokio::select! {
            biased;
            Some(m) = self.urgent.recv() => Some(self.overtake(m)),
            m = self.normal.recv() => match m {
                Some(m) => Some(m),
                // Both senders live in the same handle. Deliver whatever is
                // still waiting in the urgent lane before reporting the end.
                None => self.urgent.recv().await,
            },
        }
    }

    /// Throw away the normal frames queued before `urgent` and return it.
    fn overtake(&mut self, urgent: Queued) -> Queued {
        while self.held.as_ref().is_none_or(|m| m.order < urgent.order) {
            self.held = self.normal.try_recv().ok();
            if self.held.is_none() {
                break;
            }
        }
        urgent
    }

    /// Throw away everything queued in both lanes.
    fn discard(&mut self) {
        self.held = None;
        self.preempting = None;
        while self.urgent.try_recv().is_ok() {}
        while self.normal.try_recv().is_ok() {}
    }
}

/// Handle to a running link.
#[derive(Debug)]
pub struct LinkHandle {
    /// Queue of outbound data.
    pub out: LaneSender,
    /// Small separate queue that the link's writer drains before `out`.
    /// Reserved for frames the guard itself originates as a safety action.
    pub urgent: LaneSender,
    /// Local socket address for endpoints that bind one.
    pub local_addr: Option<SocketAddr>,
    /// Endpoint this link was opened from.
    pub endpoint: Endpoint,
}

impl LinkHandle {
    /// Cancel everything queued in both lanes so far. The writer throws it
    /// away instead of sending it, and gives up on a frame it has already
    /// taken as long as the link has not accepted any of its bytes. What the
    /// operating system has taken is beyond recall. Items queued after this
    /// call are not affected.
    pub fn cancel_queued(&self) {
        let order = &self.urgent.order;
        let next = order.lock();
        order.cancelled.send_replace(*next);
    }
}

/// Resolves once item number `order` is cancelled.
async fn until_cancelled(cancelled: &mut watch::Receiver<u64>, order: u64) {
    let link_gone = cancelled.wait_for(|below| order < *below).await.is_err();
    if link_gone {
        // Nobody is left who could cancel it.
        std::future::pending::<()>().await;
    }
}

/// Which remote parties a UDP link accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UdpPeers {
    /// Learn up to [`MAX_PEERS`] peers from their datagrams (companions).
    Many,
    /// A fixed remote (`udpout://`). Datagrams from anyone else are refused.
    Fixed(SocketAddr),
    /// Exactly one peer, which must match this address. Port 0 matches any
    /// source port on that address: the first matching sender is pinned, and
    /// released only after [`UDP_PEER_IDLE`] of silence.
    Pinned(SocketAddr),
}

/// True when `from` matches a configured peer address. Port 0 in `rule`
/// matches any port. IPv4-mapped IPv6 sources compare equal to their IPv4
/// form, so a dual-stack socket does not change the outcome.
fn peer_matches(rule: SocketAddr, from: SocketAddr) -> bool {
    let canon = |ip: IpAddr| ip.to_canonical();
    canon(rule.ip()) == canon(from.ip()) && (rule.port() == 0 || rule.port() == from.port())
}

/// Open a companion endpoint and start its I/O task.
///
/// Errors that an operator must fix (an address that cannot be bound) are
/// returned immediately. Errors that can heal (a TCP peer is down) are
/// retried in the background.
pub async fn spawn_link(
    endpoint: &Endpoint,
    link: LinkId,
    events: EventTx,
    out_queue: usize,
) -> io::Result<LinkHandle> {
    spawn(endpoint, None, link, events, out_queue, None).await
}

/// Open the flight controller endpoint and start its I/O task.
///
/// The link has at most one peer. For a `udp://` endpoint `fc_peer` is
/// required: only datagrams from that address are accepted (port 0 accepts
/// any source port on that address and pins the first sender), and outbound
/// frames go to that peer alone. `fc_peer` must be `None` for every other
/// endpoint kind, which have a single peer by construction.
pub async fn spawn_fc_link(
    endpoint: &Endpoint,
    fc_peer: Option<SocketAddr>,
    link: LinkId,
    events: EventTx,
    out_queue: usize,
) -> io::Result<LinkHandle> {
    let wire = Some(Wire::default());
    match (endpoint, fc_peer) {
        (Endpoint::UdpBind { .. }, None) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a udp:// flight controller link needs fc_peer",
        )),
        (Endpoint::UdpBind { .. }, Some(_)) => {
            spawn(endpoint, fc_peer, link, events, out_queue, wire).await
        }
        (_, Some(_)) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "fc_peer applies only to a udp:// flight controller link",
        )),
        (Endpoint::TcpListen { .. }, None) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the flight controller link cannot be a tcp-listen endpoint",
        )),
        (_, None) => spawn(endpoint, None, link, events, out_queue, wire).await,
    }
}

async fn spawn(
    endpoint: &Endpoint,
    pinned: Option<SocketAddr>,
    link: LinkId,
    events: EventTx,
    out_queue: usize,
    wire: Option<Wire>,
) -> io::Result<LinkHandle> {
    let (out_tx, urgent_tx, mut out_rx) = OutQueue::new(out_queue.max(1), URGENT_QUEUE);
    out_rx.wire = wire;
    let mut local_addr = None;
    match endpoint {
        Endpoint::Serial { path, baud } => {
            tokio::spawn(serial_task(path.clone(), *baud, link, events, out_rx));
        }
        Endpoint::Tcp { addr } => {
            tokio::spawn(tcp_client_task(addr.clone(), link, events, out_rx));
        }
        Endpoint::TcpListen { addr } => {
            let listener = TcpListener::bind(addr.as_str()).await?;
            local_addr = Some(listener.local_addr()?);
            tokio::spawn(tcp_listen_task(listener, link, events, out_rx));
        }
        Endpoint::UdpBind { addr } => {
            let socket = UdpSocket::bind(addr.as_str()).await?;
            local_addr = Some(socket.local_addr()?);
            let peers = match pinned {
                Some(rule) => UdpPeers::Pinned(rule),
                None => UdpPeers::Many,
            };
            tokio::spawn(udp_task(socket, peers, link, events, out_rx));
        }
        Endpoint::UdpOut { addr } => {
            let remote = tokio::net::lookup_host(addr.as_str())
                .await?
                .next()
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::NotFound, "no address for udpout peer")
                })?;
            let bind: SocketAddr = if remote.is_ipv4() {
                ([0, 0, 0, 0], 0).into()
            } else {
                ([0u16; 8], 0).into()
            };
            let socket = UdpSocket::bind(bind).await?;
            local_addr = Some(socket.local_addr()?);
            tokio::spawn(udp_task(
                socket,
                UdpPeers::Fixed(remote),
                link,
                events,
                out_rx,
            ));
        }
    }
    Ok(LinkHandle {
        out: out_tx,
        urgent: urgent_tx,
        local_addr,
        endpoint: endpoint.clone(),
    })
}

/// Wait for `delay` while throwing away anything queued for a dead link.
/// Returns false when the daemon has dropped the outbound queue.
async fn drain_for(out_rx: &mut OutQueue, delay: Duration) -> bool {
    let deadline = Instant::now() + delay;
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => return true,
            m = out_rx.recv() => {
                if m.is_none() {
                    return false;
                }
            }
        }
    }
}

/// Shuttle bytes between one stream and the daemon until either side fails.
/// Returns the reason the stream ended, or `None` when the daemon went away.
///
/// Both directions run side by side: a peer that is slow to accept data must
/// not stop its own bytes, the autopilot's heartbeat among them, from being
/// read.
async fn pump_stream<S>(
    stream: S,
    peer: PeerId,
    link: LinkId,
    events: &EventTx,
    out_rx: &mut OutQueue,
) -> Option<String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (rd, mut wr) = tokio::io::split(stream);
    let write = async {
        while let Some(out) = out_rx.recv_queued().await {
            if !out_rx.may_send(&out) {
                continue;
            }
            let bytes = &out.item.bytes;
            // Once the first byte is accepted the frame has to be finished, or
            // the other side would read the next one as the rest of this one.
            let Some(first) = out_rx.transmit(&out, wr.write(bytes)).await else {
                continue;
            };
            let sent = match first {
                Ok(0) if !bytes.is_empty() => Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => wr.write_all(&bytes[n..]).await,
                Err(e) => Err(e),
            };
            if let Err(e) = sent {
                return Some(format!("write error: {e}"));
            }
        }
        None
    };
    tokio::select! {
        end = read_stream(rd, peer, link, events) => end,
        end = write => end,
    }
}

/// Report everything read from one stream to the daemon. Returns the reason
/// the stream ended, or `None` when the daemon went away.
async fn read_stream<R>(mut rd: R, peer: PeerId, link: LinkId, events: &EventTx) -> Option<String>
where
    R: AsyncRead + Unpin,
{
    let mut buf = vec![0u8; READ_BUF];
    loop {
        match rd.read(&mut buf).await {
            Ok(0) => return Some("closed by peer".into()),
            Ok(n) => {
                let bytes = buf[..n].to_vec();
                let ev = LinkEvent::Data { peer, bytes };
                if events.send((link, ev)).await.is_err() {
                    return None;
                }
            }
            Err(e) => return Some(format!("read error: {e}")),
        }
    }
}

async fn tcp_client_task(addr: String, link: LinkId, events: EventTx, mut out_rx: OutQueue) {
    let mut backoff = RECONNECT_MIN;
    loop {
        match TcpStream::connect(addr.as_str()).await {
            Ok(stream) => {
                backoff = RECONNECT_MIN;
                let _ = stream.set_nodelay(true);
                let peer = next_peer();
                // Anything queued before the connection existed is stale.
                out_rx.discard();
                let up = LinkEvent::Up {
                    peer,
                    desc: format!("tcp://{addr}"),
                };
                if events.send((link, up)).await.is_err() {
                    return;
                }
                let Some(reason) = pump_stream(stream, peer, link, &events, &mut out_rx).await
                else {
                    return;
                };
                if events
                    .send((link, LinkEvent::Down { peer, reason }))
                    .await
                    .is_err()
                {
                    return;
                }
            }
            Err(_) => {
                backoff = (backoff * 2).min(RECONNECT_MAX);
            }
        }
        if !drain_for(&mut out_rx, backoff).await {
            return;
        }
    }
}

async fn serial_task(path: String, baud: u32, link: LinkId, events: EventTx, mut out_rx: OutQueue) {
    use tokio_serial::SerialPortBuilderExt;
    let mut backoff = RECONNECT_MIN;
    let mut reported: Option<String> = None;
    loop {
        let opened = tokio_serial::new(path.as_str(), baud)
            .data_bits(tokio_serial::DataBits::Eight)
            .parity(tokio_serial::Parity::None)
            .stop_bits(tokio_serial::StopBits::One)
            .flow_control(tokio_serial::FlowControl::None)
            .open_native_async();
        match opened {
            Ok(port) => {
                backoff = RECONNECT_MIN;
                reported = None;
                let peer = next_peer();
                out_rx.discard();
                let up = LinkEvent::Up {
                    peer,
                    desc: format!("serial://{path}:{baud}"),
                };
                if events.send((link, up)).await.is_err() {
                    return;
                }
                let Some(reason) = pump_stream(port, peer, link, &events, &mut out_rx).await else {
                    return;
                };
                if events
                    .send((link, LinkEvent::Down { peer, reason }))
                    .await
                    .is_err()
                {
                    return;
                }
            }
            Err(e) => {
                let msg = e.to_string();
                if reported.as_deref() != Some(msg.as_str()) {
                    crate::log::warn(&format!("serial {path}: {msg}, retrying"));
                    reported = Some(msg);
                }
                backoff = (backoff * 2).min(RECONNECT_MAX);
            }
        }
        if !drain_for(&mut out_rx, backoff).await {
            return;
        }
    }
}

/// Longest time one write to a TCP companion may block. A client that has
/// stopped reading for this long is disconnected.
const CLIENT_WRITE_TIMEOUT: Duration = Duration::from_millis(500);

/// The listener's side of one `tcp-listen` client. Dropping it ends the
/// client's I/O task, also while that task is stuck in a write.
struct Client {
    tx: mpsc::Sender<Arc<[u8]>>,
    _alive: oneshot::Sender<()>,
}

async fn tcp_client_io(
    stream: TcpStream,
    peer: PeerId,
    link: LinkId,
    events: EventTx,
    mut rx: mpsc::Receiver<Arc<[u8]>>,
    dropped: oneshot::Receiver<()>,
) {
    let (rd, mut wr) = stream.into_split();
    let write = async {
        while let Some(bytes) = rx.recv().await {
            // Without the limit a client that stopped reading would keep its
            // slot until its queue overflows, which may take very long.
            match timeout(CLIENT_WRITE_TIMEOUT, wr.write_all(&bytes)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return format!("write error: {e}"),
                Err(_) => break,
            }
        }
        "dropped: client too slow".to_string()
    };
    let reason = tokio::select! {
        end = read_stream(rd, peer, link, &events) => match end {
            Some(reason) => reason,
            None => return,
        },
        reason = write => reason,
        // The listener dropped this client (queue overflow). A client that
        // reads nothing leaves the write above blocked for good, so the write
        // alone would never notice.
        _ = dropped => "dropped: client too slow".to_string(),
    };
    let _ = events.send((link, LinkEvent::Down { peer, reason })).await;
}

async fn tcp_listen_task(
    listener: TcpListener,
    link: LinkId,
    events: EventTx,
    mut out_rx: OutQueue,
) {
    let mut clients: HashMap<PeerId, Client> = HashMap::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let Ok((stream, remote)) = accepted else {
                    sleep(Duration::from_millis(50)).await;
                    continue;
                };
                clients.retain(|_, c| !c.tx.is_closed());
                if clients.len() >= MAX_PEERS {
                    crate::log::warn(&format!(
                        "tcp-listen: refusing {remote}, {MAX_PEERS} clients already connected"
                    ));
                    drop(stream);
                    continue;
                }
                let _ = stream.set_nodelay(true);
                let peer = next_peer();
                let (tx, rx) = mpsc::channel(CLIENT_QUEUE);
                let (alive, dropped) = oneshot::channel();
                clients.insert(peer, Client { tx, _alive: alive });
                let up = LinkEvent::Up { peer, desc: format!("tcp-client {remote}") };
                if events.send((link, up)).await.is_err() {
                    return;
                }
                tokio::spawn(tcp_client_io(stream, peer, link, events.clone(), rx, dropped));
            }
            m = out_rx.recv() => {
                let Some(out) = m else { return };
                match out.peer {
                    Some(peer) => {
                        let gone = clients
                            .get(&peer)
                            .is_some_and(|c| c.tx.try_send(out.bytes).is_err());
                        if gone {
                            clients.remove(&peer);
                        }
                    }
                    None => {
                        // A client that cannot keep up is disconnected rather
                        // than allowed to stall telemetry for the others.
                        clients.retain(|_, c| c.tx.try_send(out.bytes.clone()).is_ok());
                    }
                }
            }
        }
    }
}

/// What a UDP link needs of its socket. Dropping either future before it
/// completes must leave nothing received or sent.
trait Datagrams: Send + Sync + 'static {
    fn recv_from(
        &self,
        buf: &mut [u8],
    ) -> impl Future<Output = io::Result<(usize, SocketAddr)>> + Send;
    fn send_to(
        &self,
        bytes: &[u8],
        to: SocketAddr,
    ) -> impl Future<Output = io::Result<usize>> + Send;
}

impl Datagrams for UdpSocket {
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        UdpSocket::recv_from(self, buf).await
    }

    async fn send_to(&self, bytes: &[u8], to: SocketAddr) -> io::Result<usize> {
        UdpSocket::send_to(self, bytes, to).await
    }
}

async fn udp_task(
    socket: impl Datagrams,
    mode: UdpPeers,
    link: LinkId,
    events: EventTx,
    mut out_rx: OutQueue,
) {
    struct Peer {
        id: PeerId,
        last_seen: Instant,
    }
    let mut peers: HashMap<SocketAddr, Peer> = HashMap::new();
    if let UdpPeers::Fixed(addr) = mode {
        let id = next_peer();
        peers.insert(
            addr,
            Peer {
                id,
                last_seen: Instant::now(),
            },
        );
        let up = LinkEvent::Up {
            peer: id,
            desc: format!("udpout {addr}"),
        };
        if events.send((link, up)).await.is_err() {
            return;
        }
    }
    let mut refused: u64 = 0;
    let mut refused_reported: Option<Instant> = None;
    let mut buf = vec![0u8; 65_536];
    let mut sweep = tokio::time::interval(Duration::from_secs(5));
    loop {
        tokio::select! {
            r = socket.recv_from(&mut buf) => {
                let Ok((n, from)) = r else {
                    // ICMP port-unreachable surfaces as an error on some
                    // platforms. It is not fatal for a datagram socket.
                    continue;
                };
                let now = Instant::now();
                let oldest = peers
                    .iter()
                    .min_by_key(|(_, p)| p.last_seen)
                    .map(|(a, p)| (*a, p.id, now.duration_since(p.last_seen)));
                let full = peers.len() >= MAX_PEERS;
                let accepted = match mode {
                    UdpPeers::Many => {
                        !full
                            || peers.contains_key(&from)
                            || oldest.is_some_and(|(_, _, quiet)| quiet >= UDP_PEER_PROTECTED)
                    }
                    UdpPeers::Fixed(f) => f == from,
                    // One peer only: it must match the configured address,
                    // and once a sender is pinned nobody else is accepted,
                    // not even another port on the same address.
                    UdpPeers::Pinned(rule) => {
                        peer_matches(rule, from) && (peers.is_empty() || peers.contains_key(&from))
                    }
                };
                if !accepted {
                    refused += 1;
                    let due = refused_reported
                        .is_none_or(|t| now.duration_since(t) >= REFUSED_REPORT_INTERVAL);
                    if due {
                        refused_reported = Some(now);
                        let ev = LinkEvent::Refused { from: from.to_string(), total: refused };
                        if events.send((link, ev)).await.is_err() {
                            return;
                        }
                    }
                    continue;
                }
                let id = match peers.get_mut(&from) {
                    Some(p) => {
                        p.last_seen = now;
                        p.id
                    }
                    None => {
                        if full {
                            if let Some((addr, old, _)) = oldest {
                                peers.remove(&addr);
                                let down = LinkEvent::Down {
                                    peer: old,
                                    reason: "evicted: too many udp peers".into(),
                                };
                                if events.send((link, down)).await.is_err() {
                                    return;
                                }
                            }
                        }
                        let id = next_peer();
                        peers.insert(from, Peer { id, last_seen: now });
                        let up = LinkEvent::Up { peer: id, desc: format!("udp {from}") };
                        if events.send((link, up)).await.is_err() {
                            return;
                        }
                        id
                    }
                };
                let ev = LinkEvent::Data { peer: id, bytes: buf[..n].to_vec() };
                if events.send((link, ev)).await.is_err() {
                    return;
                }
            }
            m = out_rx.recv_queued() => {
                let Some(m) = m else { return };
                if !out_rx.may_send(&m) {
                    continue;
                }
                // A pinned or fixed link holds at most one peer, so frames
                // for the flight controller are never fanned out.
                for (addr, p) in peers.iter() {
                    if m.item.peer.is_none_or(|id| id == p.id) {
                        let send = socket.send_to(&m.item.bytes, *addr);
                        if out_rx.transmit(&m, send).await.is_none() {
                            break;
                        }
                    }
                }
            }
            _ = sweep.tick() => {
                if matches!(mode, UdpPeers::Fixed(_)) {
                    continue;
                }
                let now = Instant::now();
                let idle: Vec<(SocketAddr, PeerId)> = peers
                    .iter()
                    .filter(|(_, p)| now.duration_since(p.last_seen) > UDP_PEER_IDLE)
                    .map(|(a, p)| (*a, p.id))
                    .collect();
                for (addr, id) in idle {
                    peers.remove(&addr);
                    let down = LinkEvent::Down { peer: id, reason: "udp peer idle".into() };
                    if events.send((link, down)).await.is_err() {
                        return;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::timeout;

    const FC_TEST_LINK: LinkId = 0;

    fn outbound(bytes: &[u8]) -> Outbound {
        Outbound {
            peer: None,
            bytes: Arc::from(bytes),
        }
    }

    /// Two halves of a hidden frame and what the guard saw between them. The
    /// filler never reaches the wire, so the guard's own check, which knows
    /// only what it forwarded, cannot see that the halves meet there.
    #[tokio::test]
    async fn halves_of_a_hidden_frame_never_meet_on_the_wire() {
        use crate::mavlink_v2::{encode, Header, Version};
        let v1 = Header {
            version: Version::V1,
            ..Header::v2(0, 255, 190)
        };
        let hidden = encode(v1, 11, &[4, 0, 0, 0, 1, 1]).unwrap();
        let (first, second) = hidden.split_at(7);
        for fc_link in [true, false] {
            let (normal_tx, urgent_tx, mut queue) = OutQueue::new(8, URGENT_QUEUE);
            queue.wire = fc_link.then(Wire::default);
            let (near, mut far) = tokio::io::duplex(1024);
            let (etx, _erx) = mpsc::channel(16);
            tokio::spawn(async move { pump_stream(near, 1, FC_TEST_LINK, &etx, &mut queue).await });
            normal_tx.send(outbound(first)).await.unwrap();
            let mut got = vec![0u8; first.len()];
            timeout(T, far.read_exact(&mut got)).await.unwrap().unwrap();
            // The filler is cancelled before the writer gets to run.
            normal_tx.try_send(outbound(&[0; 280])).unwrap();
            let order = &urgent_tx.order;
            order.cancelled.send_replace(*order.lock());
            normal_tx.try_send(outbound(second)).unwrap();
            normal_tx.try_send(outbound(b"next")).unwrap();
            let expected = match fc_link {
                true => b"next".to_vec(),
                // Companion links carry telemetry and are not checked.
                false => [second, b"next"].concat(),
            };
            let mut got = vec![0u8; expected.len()];
            timeout(T, far.read_exact(&mut got)).await.unwrap().unwrap();
            assert_eq!(got, expected, "fc link {fc_link}");
            // A safety frame goes out whatever came before it.
            normal_tx.send(outbound(first)).await.unwrap();
            let mut got = vec![0u8; first.len()];
            timeout(T, far.read_exact(&mut got)).await.unwrap().unwrap();
            urgent_tx.send(outbound(second)).await.unwrap();
            let mut got = vec![0u8; second.len()];
            timeout(T, far.read_exact(&mut got)).await.unwrap().unwrap();
            assert_eq!(got, second);
        }
    }

    /// Let the other tasks of this single-threaded test run until they wait.
    async fn settle() {
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
    }

    /// The writer has taken a setpoint and waits for room to send its first
    /// byte when the watchdog's stop is queued. The stop goes first and the
    /// setpoint not at all. A frame that has begun is finished.
    #[tokio::test]
    async fn urgent_frame_replaces_a_normal_one_that_has_not_begun() {
        for (before, expected) in [
            // The pipe holds 8 bytes. It is full, and "old" has not begun.
            (&b"12345678"[..], &b"12345678STOPnew"[..]),
            // The frame itself is only partly out.
            (b"123456789abc", b"123456789abcSTOPnew"),
        ] {
            let (normal_tx, urgent_tx, mut queue) = OutQueue::new(8, URGENT_QUEUE);
            let (near, mut far) = tokio::io::duplex(8);
            let (etx, _erx) = mpsc::channel(16);
            tokio::spawn(async move { pump_stream(near, 1, FC_TEST_LINK, &etx, &mut queue).await });
            normal_tx.try_send(outbound(before)).unwrap();
            normal_tx.try_send(outbound(b"old")).unwrap();
            settle().await;
            urgent_tx.try_send(outbound(b"STOP")).unwrap();
            normal_tx.try_send(outbound(b"new")).unwrap();
            settle().await;
            let mut got = vec![0u8; expected.len()];
            timeout(T, far.read_exact(&mut got)).await.unwrap().unwrap();
            assert_eq!(got, expected);
        }
    }

    /// A normal frame queued after the urgent one can already be in hand. It
    /// waits for the urgent one and is not lost.
    #[tokio::test]
    async fn normal_frame_newer_than_the_urgent_one_is_put_back() {
        let (normal_tx, urgent_tx, mut queue) = OutQueue::new(8, URGENT_QUEUE);
        urgent_tx.try_send(outbound(b"STOP")).unwrap();
        normal_tx.try_send(outbound(b"new")).unwrap();
        let newer = queue.normal.recv().await.unwrap();
        let sent = timeout(T, queue.transmit(&newer, std::future::pending())).await;
        assert!(matches!(sent, Ok(None)));
        assert_eq!(&*queue.recv().await.unwrap().bytes, b"STOP");
        assert_eq!(&*queue.recv().await.unwrap().bytes, b"new");
    }

    /// A socket whose sends wait until the test says how they end.
    struct FakeSocket {
        started: mpsc::UnboundedSender<Vec<u8>>,
        outcome: tokio::sync::Mutex<mpsc::UnboundedReceiver<bool>>,
        sent: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    impl Datagrams for FakeSocket {
        async fn recv_from(&self, _: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            std::future::pending().await
        }

        async fn send_to(&self, bytes: &[u8], _: SocketAddr) -> io::Result<usize> {
            self.started.send(bytes.to_vec()).unwrap();
            if self.outcome.lock().await.recv().await == Some(true) {
                self.sent.lock().unwrap().push(bytes.to_vec());
                return Ok(bytes.len());
            }
            Err(io::ErrorKind::ConnectionRefused.into())
        }
    }

    struct UdpRig {
        link: LinkHandle,
        started: mpsc::UnboundedReceiver<Vec<u8>>,
        outcome: mpsc::UnboundedSender<bool>,
        sent: Arc<Mutex<Vec<Vec<u8>>>>,
        _events: mpsc::Receiver<(LinkId, LinkEvent)>,
    }

    impl UdpRig {
        /// A flight controller link over a fake socket.
        fn new() -> UdpRig {
            let (out, urgent, mut queue) = OutQueue::new(8, URGENT_QUEUE);
            queue.wire = Some(Wire::default());
            let (started_tx, started) = mpsc::unbounded_channel();
            let (outcome, outcome_rx) = mpsc::unbounded_channel();
            let sent = Arc::new(Mutex::new(Vec::new()));
            let socket = FakeSocket {
                started: started_tx,
                outcome: tokio::sync::Mutex::new(outcome_rx),
                sent: sent.clone(),
            };
            let (etx, events) = mpsc::channel(16);
            let peer = UdpPeers::Fixed(([127, 0, 0, 1], 9).into());
            tokio::spawn(udp_task(socket, peer, FC_TEST_LINK, etx, queue));
            UdpRig {
                link: LinkHandle {
                    out,
                    urgent,
                    local_addr: None,
                    endpoint: "udpout://127.0.0.1:9".parse().unwrap(),
                },
                started,
                outcome,
                sent,
                _events: events,
            }
        }

        /// Wait until the link has begun to send `bytes` and is held up.
        async fn pending(&mut self, bytes: &[u8]) {
            let got = timeout(T, self.started.recv()).await.unwrap().unwrap();
            assert_eq!(got, bytes);
        }

        fn sent(&self) -> Vec<Vec<u8>> {
            self.sent.lock().unwrap().clone()
        }
    }

    /// The mode command waits for room in the socket when the pilot takes
    /// over. It was off the queue already and used to go out regardless.
    #[tokio::test]
    async fn cancellation_reaches_a_blocked_udp_send() {
        let mut r = UdpRig::new();
        r.link.urgent.try_send(outbound(b"LOITER")).unwrap();
        r.pending(b"LOITER").await;
        r.link.cancel_queued();
        r.link.out.try_send(outbound(b"after")).unwrap();
        r.pending(b"after").await;
        r.outcome.send(true).unwrap();
        settle().await;
        assert_eq!(r.sent(), [b"after"]);
    }

    /// The stop does not wait behind a setpoint that waits for the socket.
    #[tokio::test]
    async fn urgent_frame_replaces_a_blocked_normal_udp_send() {
        let mut r = UdpRig::new();
        r.link.out.try_send(outbound(b"setpoint")).unwrap();
        r.pending(b"setpoint").await;
        r.link.urgent.try_send(outbound(b"STOP")).unwrap();
        r.pending(b"STOP").await;
        r.outcome.send(true).unwrap();
        settle().await;
        assert_eq!(r.sent(), [b"STOP"]);
    }

    /// Only what was sent counts as sent. The first half of a hidden frame
    /// makes the second half refused, unless it never went out.
    #[tokio::test]
    async fn failed_or_cancelled_udp_sends_leave_no_wire_history() {
        use crate::mavlink_v2::{encode, Header, Version};
        let v1 = Header {
            version: Version::V1,
            ..Header::v2(0, 255, 190)
        };
        let hidden = encode(v1, 11, &[4, 0, 0, 0, 1, 1]).unwrap();
        let (first, second) = hidden.split_at(7);
        for how in ["sent", "failed", "cancelled"] {
            let mut r = UdpRig::new();
            r.link.out.try_send(outbound(first)).unwrap();
            r.pending(first).await;
            match how {
                "cancelled" => r.link.cancel_queued(),
                _ => r.outcome.send(how == "sent").unwrap(),
            }
            r.link.out.try_send(outbound(second)).unwrap();
            r.link.out.try_send(outbound(b"next")).unwrap();
            if how != "sent" {
                r.pending(second).await;
                r.outcome.send(true).unwrap();
            }
            r.pending(b"next").await;
            let expected = if how == "sent" { first } else { second };
            assert_eq!(r.sent(), [expected], "{how}");
        }
    }

    #[tokio::test]
    async fn urgent_lane_replaces_a_full_normal_lane() {
        let (normal_tx, urgent_tx, mut queue) = OutQueue::new(8, URGENT_QUEUE);
        // Forwarded traffic has filled the normal lane completely.
        for i in 0..8u8 {
            normal_tx.try_send(outbound(&[b'n', i])).unwrap();
        }
        assert!(
            normal_tx.try_send(outbound(b"n?")).is_err(),
            "the normal lane is full and drops"
        );
        // The guard's own frames still get in, and go out first.
        urgent_tx.try_send(outbound(b"U1")).unwrap();
        urgent_tx.try_send(outbound(b"U2")).unwrap();

        let (near, mut far) = tokio::io::duplex(64);
        let (etx, _erx) = mpsc::channel(16);
        let pump =
            tokio::spawn(async move { pump_stream(near, 1, FC_TEST_LINK, &etx, &mut queue).await });
        let mut got = [0u8; 4];
        timeout(Duration::from_secs(5), far.read_exact(&mut got))
            .await
            .expect("bytes arrive")
            .unwrap();
        assert_eq!(&got, b"U1U2");

        // The backlog was forwarded before the safety action, so none of it
        // may follow. What the guard forwards afterwards does.
        normal_tx.try_send(outbound(b"new")).unwrap();
        let mut got = [0u8; 3];
        timeout(Duration::from_secs(5), far.read_exact(&mut got))
            .await
            .expect("bytes arrive")
            .unwrap();
        assert_eq!(&got, b"new");

        // Dropping the handle ends the pump after the lanes are empty.
        drop((normal_tx, urgent_tx));
        let end = timeout(Duration::from_secs(5), pump)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(end, None);
    }

    /// A watchdog retry queues its stop first and the guard's stream requests
    /// and heartbeat right after it, all before the writer runs. The stop used
    /// to take those newer frames down together with the old setpoints.
    #[tokio::test]
    async fn urgent_frame_drops_only_what_was_queued_before_it() {
        let (normal_tx, urgent_tx, mut queue) = OutQueue::new(3, URGENT_QUEUE);
        normal_tx.try_send(outbound(b"old1")).unwrap();
        normal_tx.try_send(outbound(b"old2")).unwrap();
        urgent_tx.try_send(outbound(b"stop")).unwrap();
        normal_tx.try_send(outbound(b"hb")).unwrap();
        assert_eq!(&*queue.recv().await.unwrap().bytes, b"stop");
        // The old frames no longer take up room in the lane.
        for frame in [b"n1", b"n2", b"n3"] {
            normal_tx.try_send(outbound(frame)).unwrap();
        }
        for frame in [b"hb", b"n1", b"n2", b"n3"] {
            assert_eq!(&*queue.recv().await.unwrap().bytes, frame);
        }

        // Several urgent frames in a row: only what follows the last one is
        // left, also when an earlier one had already set a frame aside.
        urgent_tx.try_send(outbound(b"stop")).unwrap();
        normal_tx.try_send(outbound(b"mid")).unwrap();
        urgent_tx.try_send(outbound(b"mode")).unwrap();
        normal_tx.try_send(outbound(b"hb")).unwrap();
        drop((normal_tx, urgent_tx));
        for frame in [&b"stop"[..], b"mode", b"hb"] {
            assert_eq!(&*queue.recv().await.unwrap().bytes, frame);
        }
        assert!(queue.recv().await.is_none());
    }

    fn handle(out: LaneSender, urgent: LaneSender) -> LinkHandle {
        LinkHandle {
            out,
            urgent,
            local_addr: None,
            endpoint: "tcp://127.0.0.1:1".parse().unwrap(),
        }
    }

    /// The pilot takes over while a fallback command waits in the queue.
    #[tokio::test]
    async fn cancelled_frames_are_never_delivered() {
        let (normal_tx, urgent_tx, mut queue) = OutQueue::new(8, URGENT_QUEUE);
        let link = handle(normal_tx, urgent_tx);
        // One normal frame is newer than an urgent one and gets set aside.
        link.urgent.try_send(outbound(b"stop")).unwrap();
        link.out.try_send(outbound(b"hb")).unwrap();
        assert_eq!(&*queue.recv().await.unwrap().bytes, b"stop");
        link.out.try_send(outbound(b"n")).unwrap();
        link.urgent.try_send(outbound(b"LOITER")).unwrap();
        link.out.try_send(outbound(b"n")).unwrap();
        link.cancel_queued();
        // What comes after the cancellation is delivered, in order.
        link.out.try_send(outbound(b"new1")).unwrap();
        link.out.try_send(outbound(b"new2")).unwrap();
        assert_eq!(&*queue.recv().await.unwrap().bytes, b"new1");
        assert_eq!(&*queue.recv().await.unwrap().bytes, b"new2");
        // A new stop is not touched by the old cancellation.
        link.urgent.try_send(outbound(b"stop2")).unwrap();
        assert_eq!(&*queue.recv().await.unwrap().bytes, b"stop2");
        link.urgent.try_send(outbound(b"LOITER")).unwrap();
        link.cancel_queued();
        drop(link);
        assert!(queue.recv().await.is_none());
    }

    /// The writer has taken a fallback command off the queue, but the stream
    /// accepts nothing. Cancelling must reach that frame too, and must not
    /// cut the one that is already partly written.
    #[tokio::test]
    async fn cancelling_reaches_the_frame_waiting_in_the_writer() {
        let (normal_tx, urgent_tx, mut queue) = OutQueue::new(8, URGENT_QUEUE);
        let link = handle(normal_tx, urgent_tx);
        // Room for the first frame exactly, then the stream is stuck.
        let (near, mut far) = tokio::io::duplex(4);
        let (etx, _erx) = mpsc::channel(16);
        let pump =
            tokio::spawn(async move { pump_stream(near, 1, FC_TEST_LINK, &etx, &mut queue).await });
        let settle = || async {
            // Single-threaded runtime: the pump runs until it blocks.
            for _ in 0..16 {
                tokio::task::yield_now().await;
            }
        };
        link.out.try_send(outbound(b"full")).unwrap();
        settle().await;
        link.urgent.try_send(outbound(b"LOITER")).unwrap();
        settle().await;
        assert_eq!(
            link.urgent.tx.capacity(),
            URGENT_QUEUE,
            "the writer holds the frame"
        );
        link.cancel_queued();
        settle().await;
        link.out.try_send(outbound(b"after")).unwrap();
        settle().await;
        let mut got = [0u8; 9];
        timeout(T, far.read_exact(&mut got)).await.unwrap().unwrap();
        assert_eq!(&got, b"fullafter");

        // A frame the stream has started to take is finished.
        link.out.try_send(outbound(b"0123456789")).unwrap();
        settle().await;
        link.cancel_queued();
        link.out.try_send(outbound(b"next")).unwrap();
        let mut got = [0u8; 14];
        timeout(T, far.read_exact(&mut got)).await.unwrap().unwrap();
        assert_eq!(&got, b"0123456789next");
        drop(link);
        assert_eq!(timeout(T, pump).await.unwrap().unwrap(), None);
    }

    /// Callers on several threads share one link. Whatever the interleaving,
    /// each lane must hold its items in the order of their numbers.
    #[test]
    fn numbers_and_queue_order_agree_under_concurrent_senders() {
        const PER_THREAD: usize = 2000;
        let (normal_tx, urgent_tx, mut queue) = OutQueue::new(4 * PER_THREAD, 4 * PER_THREAD);
        std::thread::scope(|s| {
            for i in 0..4 {
                let lane = if i % 2 == 0 { &normal_tx } else { &urgent_tx };
                s.spawn(move || {
                    for _ in 0..PER_THREAD {
                        lane.try_send(outbound(b"x")).unwrap();
                    }
                });
            }
        });
        for lane in [&mut queue.normal, &mut queue.urgent] {
            let mut last = None;
            while let Ok(m) = lane.try_recv() {
                assert!(last < Some(m.order), "{last:?} before {}", m.order);
                last = Some(m.order);
            }
        }
    }

    #[tokio::test]
    async fn out_queue_delivers_pending_urgent_frames_before_closing() {
        let (normal_tx, urgent_tx, mut queue) = OutQueue::new(4, 4);
        normal_tx.try_send(outbound(b"n")).unwrap();
        urgent_tx.try_send(outbound(b"u")).unwrap();
        drop((normal_tx, urgent_tx));
        assert_eq!(&*queue.recv().await.unwrap().bytes, b"u");
        assert!(queue.recv().await.is_none());

        let (normal_tx, urgent_tx, mut queue) = OutQueue::new(4, 4);
        normal_tx.try_send(outbound(b"n")).unwrap();
        urgent_tx.try_send(outbound(b"u")).unwrap();
        urgent_tx.try_send(outbound(b"u")).unwrap();
        normal_tx.try_send(outbound(b"n")).unwrap();
        // The first receive sets the newer normal frame aside.
        assert_eq!(&*queue.recv().await.unwrap().bytes, b"u");
        queue.discard();
        drop((normal_tx, urgent_tx));
        assert!(queue.recv().await.is_none());
    }

    const T: Duration = Duration::from_secs(5);

    #[test]
    fn parses_every_scheme() {
        assert_eq!(
            "serial:///dev/ttyAMA0:921600".parse(),
            Ok(Endpoint::Serial {
                path: "/dev/ttyAMA0".into(),
                baud: 921_600
            })
        );
        assert_eq!(
            "serial:///dev/ttyAMA0".parse(),
            Ok(Endpoint::Serial {
                path: "/dev/ttyAMA0".into(),
                baud: DEFAULT_BAUD
            })
        );
        assert_eq!(
            "serial://COM7:115200".parse(),
            Ok(Endpoint::Serial {
                path: "COM7".into(),
                baud: 115_200
            })
        );
        assert_eq!(
            "serial://COM7".parse(),
            Ok(Endpoint::Serial {
                path: "COM7".into(),
                baud: DEFAULT_BAUD
            })
        );
        assert_eq!(
            "tcp://127.0.0.1:5760".parse(),
            Ok(Endpoint::Tcp {
                addr: "127.0.0.1:5760".into()
            })
        );
        assert_eq!(
            "tcp-listen://0.0.0.0:5770".parse(),
            Ok(Endpoint::TcpListen {
                addr: "0.0.0.0:5770".into()
            })
        );
        assert_eq!(
            "udp://127.0.0.1:14550".parse(),
            Ok(Endpoint::UdpBind {
                addr: "127.0.0.1:14550".into()
            })
        );
        assert_eq!(
            "udpin://127.0.0.1:14550".parse(),
            Ok(Endpoint::UdpBind {
                addr: "127.0.0.1:14550".into()
            })
        );
        assert_eq!(
            "udpout://localhost:14551".parse(),
            Ok(Endpoint::UdpOut {
                addr: "localhost:14551".into()
            })
        );
        assert_eq!(
            "tcp://[::1]:5760".parse(),
            Ok(Endpoint::Tcp {
                addr: "[::1]:5760".into()
            })
        );
    }

    #[test]
    fn rejects_malformed_endpoints() {
        for bad in [
            "",
            "127.0.0.1:5760",
            "tcp://127.0.0.1",
            "tcp://:5760",
            "tcp://host:notaport",
            "tcp://host:70000",
            "udp://host",
            "serial://",
            "serial:///dev/ttyAMA0:0",
            "http://example.invalid:80",
        ] {
            assert!(bad.parse::<Endpoint>().is_err(), "accepted '{bad}'");
        }
    }

    #[test]
    fn display_round_trips() {
        for s in [
            "serial:///dev/ttyAMA0:921600",
            "tcp://127.0.0.1:5760",
            "tcp-listen://127.0.0.1:5770",
            "udp://127.0.0.1:14550",
            "udpout://127.0.0.1:14551",
        ] {
            let e: Endpoint = s.parse().unwrap();
            assert_eq!(e.to_string(), s);
            assert_eq!(e.to_string().parse::<Endpoint>().unwrap(), e);
        }
    }

    async fn next_event(rx: &mut mpsc::Receiver<(LinkId, LinkEvent)>) -> LinkEvent {
        timeout(T, rx.recv())
            .await
            .expect("event in time")
            .expect("channel open")
            .1
    }

    async fn expect_up(rx: &mut mpsc::Receiver<(LinkId, LinkEvent)>) -> PeerId {
        match next_event(rx).await {
            LinkEvent::Up { peer, .. } => peer,
            other => panic!("expected Up, got {other:?}"),
        }
    }

    async fn expect_data(rx: &mut mpsc::Receiver<(LinkId, LinkEvent)>, peer: PeerId) -> Vec<u8> {
        match next_event(rx).await {
            LinkEvent::Data { peer: p, bytes } => {
                assert_eq!(p, peer);
                bytes
            }
            other => panic!("expected Data, got {other:?}"),
        }
    }

    fn out(peer: Option<PeerId>, bytes: &[u8]) -> Outbound {
        Outbound {
            peer,
            bytes: Arc::from(bytes),
        }
    }

    #[tokio::test]
    async fn tcp_listen_serves_clients_and_survives_reconnect() {
        let (etx, mut erx) = mpsc::channel(64);
        let ep: Endpoint = "tcp-listen://127.0.0.1:0".parse().unwrap();
        let link = spawn_link(&ep, 3, etx, 64).await.unwrap();
        let addr = link.local_addr.unwrap();

        let mut a = TcpStream::connect(addr).await.unwrap();
        let pa = expect_up(&mut erx).await;
        let mut b = TcpStream::connect(addr).await.unwrap();
        let pb = expect_up(&mut erx).await;
        assert_ne!(pa, pb);

        a.write_all(b"from-a").await.unwrap();
        assert_eq!(expect_data(&mut erx, pa).await, b"from-a");

        // Broadcast reaches both, unicast reaches one.
        link.out.send(out(None, b"all")).await.unwrap();
        link.out.send(out(Some(pb), b"only-b")).await.unwrap();
        let mut buf = [0u8; 3];
        timeout(T, a.read_exact(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf, b"all");
        let mut buf = [0u8; 9];
        timeout(T, b.read_exact(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf, b"allonly-b");

        // Client A drops and comes back as a new peer.
        drop(a);
        match next_event(&mut erx).await {
            LinkEvent::Down { peer, .. } => assert_eq!(peer, pa),
            other => panic!("expected Down, got {other:?}"),
        }
        let mut a2 = TcpStream::connect(addr).await.unwrap();
        let pa2 = expect_up(&mut erx).await;
        assert_ne!(pa2, pa);
        link.out.send(out(None, b"again")).await.unwrap();
        let mut buf = [0u8; 5];
        timeout(T, a2.read_exact(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf, b"again");
        timeout(T, b.read_exact(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf, b"again");
    }

    /// A client that never reads leaves its writer blocked. It used to be
    /// forgotten by the listener but never closed, so its socket, task and
    /// parser stayed around and its slot could be taken again and again.
    #[tokio::test]
    async fn tcp_client_that_stops_reading_is_disconnected() {
        let (etx, mut erx) = mpsc::channel(64);
        let ep: Endpoint = "tcp-listen://127.0.0.1:0".parse().unwrap();
        let link = spawn_link(&ep, 1, etx, 64).await.unwrap();
        let mut stalled = TcpStream::connect(link.local_addr.unwrap()).await.unwrap();
        let peer = expect_up(&mut erx).await;

        // Large chunks fill the socket buffers and then the client's queue.
        let chunk = [0u8; 65_536];
        let down = timeout(T, async {
            loop {
                tokio::select! {
                    ev = next_event(&mut erx) => return ev,
                    r = link.out.send(out(None, &chunk)) => r.unwrap(),
                }
            }
        })
        .await
        .expect("the stalled client is dropped");
        match down {
            LinkEvent::Down { peer: p, reason } => {
                assert_eq!(p, peer);
                assert!(reason.contains("too slow"), "{reason}");
            }
            other => panic!("expected Down, got {other:?}"),
        }
        // The socket is closed as well: the client drains what was buffered
        // and then sees the end of the stream.
        let mut buf = vec![0u8; 1 << 20];
        timeout(T, async {
            while matches!(stalled.read(&mut buf).await, Ok(n) if n > 0) {}
        })
        .await
        .expect("connection closed");
    }

    /// While the flight controller is slow to accept data its heartbeats
    /// still have to reach the guard.
    #[tokio::test]
    async fn a_blocked_write_does_not_stop_the_reader() {
        let (normal_tx, _urgent_tx, mut queue) = OutQueue::new(8, URGENT_QUEUE);
        let (near, mut far) = tokio::io::duplex(8);
        let (etx, mut erx) = mpsc::channel(16);
        tokio::spawn(async move { pump_stream(near, 1, FC_TEST_LINK, &etx, &mut queue).await });
        // More than the pipe holds, and nobody reads it. The first byte shows
        // that the write has started.
        normal_tx.send(outbound(&[b'x'; 64])).await.unwrap();
        let mut first = [0u8; 1];
        timeout(T, far.read_exact(&mut first))
            .await
            .unwrap()
            .unwrap();
        far.write_all(b"hb").await.unwrap();
        assert_eq!(expect_data(&mut erx, 1).await, b"hb");
    }

    #[tokio::test]
    async fn tcp_client_reconnects_and_discards_stale_output() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (etx, mut erx) = mpsc::channel(64);
        let ep: Endpoint = format!("tcp://{addr}").parse().unwrap();
        let link = spawn_link(&ep, 0, etx, 64).await.unwrap();

        let (mut s1, _) = timeout(T, listener.accept()).await.unwrap().unwrap();
        let p1 = expect_up(&mut erx).await;
        s1.write_all(b"hello").await.unwrap();
        assert_eq!(expect_data(&mut erx, p1).await, b"hello");
        link.out.send(out(None, b"cmd1")).await.unwrap();
        let mut buf = [0u8; 4];
        timeout(T, s1.read_exact(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf, b"cmd1");

        drop(s1);
        match next_event(&mut erx).await {
            LinkEvent::Down { peer, .. } => assert_eq!(peer, p1),
            other => panic!("expected Down, got {other:?}"),
        }
        // Queued while disconnected: must never be delivered.
        link.out.send(out(None, b"STALE")).await.unwrap();

        let (mut s2, _) = timeout(T, listener.accept()).await.unwrap().unwrap();
        let p2 = expect_up(&mut erx).await;
        assert_ne!(p1, p2);
        link.out.send(out(None, b"fresh")).await.unwrap();
        let mut buf = [0u8; 5];
        timeout(T, s2.read_exact(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf, b"fresh");
    }

    #[tokio::test]
    async fn udp_bind_learns_peers_and_replies_to_sender() {
        let (etx, mut erx) = mpsc::channel(64);
        let ep: Endpoint = "udp://127.0.0.1:0".parse().unwrap();
        let link = spawn_link(&ep, 1, etx, 64).await.unwrap();
        let addr = link.local_addr.unwrap();

        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        a.send_to(b"a1", addr).await.unwrap();
        let pa = expect_up(&mut erx).await;
        assert_eq!(expect_data(&mut erx, pa).await, b"a1");
        b.send_to(b"b1", addr).await.unwrap();
        let pb = expect_up(&mut erx).await;
        assert_eq!(expect_data(&mut erx, pb).await, b"b1");

        link.out.send(out(Some(pa), b"to-a")).await.unwrap();
        link.out.send(out(None, b"both")).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, _) = timeout(T, a.recv_from(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf[..n], b"to-a");
        let (n, _) = timeout(T, a.recv_from(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf[..n], b"both");
        let (n, _) = timeout(T, b.recv_from(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf[..n], b"both");
    }

    /// A sender that rotates its source port used to evict the companion:
    /// its next heartbeat then came from a brand new peer, without the
    /// parse budget reserve an established one has.
    #[tokio::test]
    async fn udp_port_rotation_does_not_evict_a_live_companion() {
        let (etx, mut erx) = mpsc::channel(64);
        let ep: Endpoint = "udp://127.0.0.1:0".parse().unwrap();
        let link = spawn_link(&ep, 1, etx, 64).await.unwrap();
        let addr = link.local_addr.unwrap();
        let companion = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        companion.send_to(b"hb", addr).await.unwrap();
        let peer = expect_up(&mut erx).await;
        assert_eq!(expect_data(&mut erx, peer).await, b"hb");

        // The other slots fill up, and every further port is refused.
        let mut ports = Vec::new();
        for _ in 1..MAX_PEERS {
            let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            s.send_to(b"flood", addr).await.unwrap();
            let p = expect_up(&mut erx).await;
            assert_eq!(expect_data(&mut erx, p).await, b"flood");
            ports.push(s);
        }
        let late = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        late.send_to(b"flood", addr).await.unwrap();
        assert_eq!(
            expect_refused(&mut erx, late.local_addr().unwrap()).await,
            1
        );
        late.send_to(b"flood", addr).await.unwrap();
        companion.send_to(b"hb2", addr).await.unwrap();
        loop {
            match next_event(&mut erx).await {
                // Reported again if more than a second has passed.
                LinkEvent::Refused { .. } => {}
                LinkEvent::Data { peer: p, bytes } => {
                    assert_eq!((p, bytes.as_slice()), (peer, &b"hb2"[..]));
                    break;
                }
                other => panic!("unexpected {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn udpout_talks_to_fixed_peer_only() {
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let raddr = remote.local_addr().unwrap();
        let (etx, mut erx) = mpsc::channel(64);
        let ep: Endpoint = format!("udpout://{raddr}").parse().unwrap();
        let link = spawn_link(&ep, 2, etx, 64).await.unwrap();
        let peer = expect_up(&mut erx).await;

        link.out.send(out(None, b"ping")).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, from) = timeout(T, remote.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"ping");

        // A stranger sending to the socket is refused and reported.
        let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        stranger.send_to(b"spoof", from).await.unwrap();
        match next_event(&mut erx).await {
            LinkEvent::Refused { from: f, total } => {
                assert_eq!(f, stranger.local_addr().unwrap().to_string());
                assert_eq!(total, 1);
            }
            other => panic!("expected Refused, got {other:?}"),
        }
        remote.send_to(b"pong", from).await.unwrap();
        assert_eq!(expect_data(&mut erx, peer).await, b"pong");
    }

    #[tokio::test]
    async fn bind_failure_is_reported_at_startup() {
        let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = taken.local_addr().unwrap();
        let (etx, _erx) = mpsc::channel(4);
        let ep: Endpoint = format!("tcp-listen://{addr}").parse().unwrap();
        assert!(spawn_link(&ep, 0, etx, 4).await.is_err());
    }

    // ---- MG-1: the flight controller link has exactly one peer ------------------

    async fn expect_refused(rx: &mut mpsc::Receiver<(LinkId, LinkEvent)>, from: SocketAddr) -> u64 {
        match next_event(rx).await {
            LinkEvent::Refused { from: f, total } => {
                assert_eq!(f, from.to_string());
                total
            }
            other => panic!("expected Refused, got {other:?}"),
        }
    }

    async fn nothing_received(sock: &UdpSocket) {
        let mut buf = [0u8; 64];
        let r = timeout(Duration::from_millis(150), sock.recv_from(&mut buf)).await;
        assert!(
            r.is_err(),
            "received {:?}",
            r.map(|x| x.map(|(n, _)| buf[..n].to_vec()))
        );
    }

    #[tokio::test]
    async fn mg1_udp_fc_link_accepts_only_the_configured_peer() {
        let real = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let spoof = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (etx, mut erx) = mpsc::channel(64);
        let ep: Endpoint = "udp://127.0.0.1:0".parse().unwrap();
        let rule = real.local_addr().unwrap();
        let link = spawn_fc_link(&ep, Some(rule), FC_TEST_LINK, etx, 64)
            .await
            .unwrap();
        let addr = link.local_addr.unwrap();

        // The spoofer speaks first: refused, never becomes a peer.
        spoof.send_to(b"fake-hb", addr).await.unwrap();
        assert_eq!(
            expect_refused(&mut erx, spoof.local_addr().unwrap()).await,
            1
        );
        real.send_to(b"real-hb", addr).await.unwrap();
        let peer = expect_up(&mut erx).await;
        assert_eq!(expect_data(&mut erx, peer).await, b"real-hb");
        // Still refused after the real peer is known. Reports are rate
        // limited, so this one may or may not produce an event.
        spoof.send_to(b"fake-hb", addr).await.unwrap();
        real.send_to(b"real-2", addr).await.unwrap();
        loop {
            match next_event(&mut erx).await {
                LinkEvent::Refused { total, .. } => assert_eq!(total, 2),
                LinkEvent::Data { peer: p, bytes } => {
                    assert_eq!((p, bytes.as_slice()), (peer, &b"real-2"[..]));
                    break;
                }
                other => panic!("unexpected {other:?}"),
            }
        }

        // Frames for the flight controller reach the real peer only.
        link.out.send(out(None, b"to-fc")).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, _) = timeout(T, real.recv_from(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf[..n], b"to-fc");
        nothing_received(&spoof).await;
    }

    #[tokio::test]
    async fn mg1_udp_fc_link_with_port_zero_pins_the_first_sender() {
        let (etx, mut erx) = mpsc::channel(64);
        let ep: Endpoint = "udp://127.0.0.1:0".parse().unwrap();
        let rule: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let link = spawn_fc_link(&ep, Some(rule), FC_TEST_LINK, etx, 64)
            .await
            .unwrap();
        let addr = link.local_addr.unwrap();
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        a.send_to(b"a1", addr).await.unwrap();
        let pa = expect_up(&mut erx).await;
        assert_eq!(expect_data(&mut erx, pa).await, b"a1");
        // Same address, other port: refused once a sender is pinned.
        b.send_to(b"b1", addr).await.unwrap();
        assert_eq!(expect_refused(&mut erx, b.local_addr().unwrap()).await, 1);
        link.out.send(out(None, b"to-fc")).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, _) = timeout(T, a.recv_from(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf[..n], b"to-fc");
        nothing_received(&b).await;
    }

    #[tokio::test]
    async fn mg1_udp_fc_link_refuses_other_addresses() {
        let (etx, mut erx) = mpsc::channel(64);
        let ep: Endpoint = "udp://127.0.0.1:0".parse().unwrap();
        // Only a peer on another address may send.
        let rule: SocketAddr = "127.0.0.2:0".parse().unwrap();
        let link = spawn_fc_link(&ep, Some(rule), FC_TEST_LINK, etx, 64)
            .await
            .unwrap();
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        s.send_to(b"x", link.local_addr.unwrap()).await.unwrap();
        assert_eq!(expect_refused(&mut erx, s.local_addr().unwrap()).await, 1);
        link.out.send(out(None, b"to-fc")).await.unwrap();
        nothing_received(&s).await;
    }

    #[tokio::test]
    async fn mg1_fc_link_peer_rules_are_enforced_at_spawn() {
        let (etx, _erx) = mpsc::channel(4);
        let udp: Endpoint = "udp://127.0.0.1:0".parse().unwrap();
        let e = spawn_fc_link(&udp, None, FC_TEST_LINK, etx.clone(), 4)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
        let tcp: Endpoint = "tcp://127.0.0.1:9".parse().unwrap();
        let peer: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let e = spawn_fc_link(&tcp, Some(peer), FC_TEST_LINK, etx.clone(), 4)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
        let listen: Endpoint = "tcp-listen://127.0.0.1:0".parse().unwrap();
        assert!(spawn_fc_link(&listen, None, FC_TEST_LINK, etx, 4)
            .await
            .is_err());
    }

    #[test]
    fn mg1_peer_matching_rules() {
        let a = |s: &str| s.parse::<SocketAddr>().unwrap();
        assert!(peer_matches(a("127.0.0.1:5760"), a("127.0.0.1:5760")));
        assert!(!peer_matches(a("127.0.0.1:5760"), a("127.0.0.1:5761")));
        assert!(peer_matches(a("127.0.0.1:0"), a("127.0.0.1:40000")));
        assert!(!peer_matches(a("127.0.0.1:0"), a("127.0.0.2:40000")));
        // A dual-stack socket reports IPv4 sources as IPv4-mapped IPv6.
        assert!(peer_matches(
            a("127.0.0.1:5760"),
            a("[::ffff:127.0.0.1]:5760")
        ));
        assert!(peer_matches(a("[::1]:0"), a("[::1]:1234")));
        assert!(!peer_matches(a("[::1]:0"), a("127.0.0.1:1234")));
    }
}
