//! MAVLink wire codec.
//!
//! Implements MAVLink 2 framing exactly as specified (STX 0xFD, 10 byte header,
//! X.25 CRC-16/MCRF4XX seeded with the per-message CRC_EXTRA byte, optional
//! 13 byte signature, payload trailing-zero truncation). MAVLink 1 frames
//! (STX 0xFE) are also recognised so that a legacy stream is inspected by the
//! same policy path instead of bypassing it.
//!
//! Every parsed [`Frame`] keeps the exact bytes it was decoded from in
//! [`Frame::raw`]. Frames that the supervisor does not need to modify are
//! forwarded from those bytes, so passthrough is lossless by construction.

use crate::crc_extra::{MsgInfo, MSG_TABLE};

/// MAVLink 2 start-of-frame marker.
pub const STX_V2: u8 = 0xFD;
/// MAVLink 1 start-of-frame marker.
pub const STX_V1: u8 = 0xFE;
/// Incompatibility flag: frame carries a 13 byte signature.
pub const IFLAG_SIGNED: u8 = 0x01;
/// Length of the MAVLink 2 signature block.
pub const SIGNATURE_LEN: usize = 13;
/// MAVLink 2 header length including the STX byte.
pub const HEADER_LEN_V2: usize = 10;
/// MAVLink 1 header length including the STX byte.
pub const HEADER_LEN_V1: usize = 6;
/// Checksum length.
pub const CRC_LEN: usize = 2;
/// Largest payload a frame can carry.
pub const MAX_PAYLOAD_LEN: usize = 255;
/// Largest possible frame on the wire (signed MAVLink 2).
pub const MAX_FRAME_LEN: usize = HEADER_LEN_V2 + MAX_PAYLOAD_LEN + CRC_LEN + SIGNATURE_LEN;

const CRC_INIT: u16 = 0xFFFF;

/// Fold one byte into an X.25 (CRC-16/MCRF4XX) checksum.
#[inline]
pub fn crc_accumulate(byte: u8, crc: u16) -> u16 {
    let mut tmp = byte ^ (crc & 0xFF) as u8;
    tmp ^= tmp << 4;
    (crc >> 8) ^ ((tmp as u16) << 8) ^ ((tmp as u16) << 3) ^ ((tmp as u16) >> 4)
}

/// X.25 checksum of a byte slice starting from the standard 0xFFFF seed.
pub fn crc_calculate(bytes: &[u8]) -> u16 {
    bytes
        .iter()
        .fold(CRC_INIT, |crc, b| crc_accumulate(*b, crc))
}

/// Checksum of a frame body (everything after STX up to the end of the
/// payload) finished with the message CRC_EXTRA byte.
pub fn frame_checksum(body: &[u8], crc_extra: u8) -> u16 {
    crc_accumulate(crc_extra, crc_calculate(body))
}

/// Look up static metadata for a message id.
pub fn msg_info(id: u32) -> Option<&'static MsgInfo> {
    MSG_TABLE
        .binary_search_by_key(&id, |m| m.id)
        .ok()
        .map(|i| &MSG_TABLE[i])
}

/// Human readable message name, or `"UNKNOWN"` for ids outside the table.
pub fn msg_name(id: u32) -> &'static str {
    msg_info(id).map(|m| m.name).unwrap_or("UNKNOWN")
}

/// Wire protocol version of a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    /// MAVLink 1 (STX 0xFE).
    V1,
    /// MAVLink 2 (STX 0xFD).
    V2,
}

/// One MAVLink frame together with the exact bytes it arrived as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// Protocol version the frame was framed with.
    pub version: Version,
    /// MAVLink 2 incompatibility flags (zero for MAVLink 1).
    pub incompat_flags: u8,
    /// MAVLink 2 compatibility flags (zero for MAVLink 1).
    pub compat_flags: u8,
    /// Sender sequence number.
    pub seq: u8,
    /// Sender system id.
    pub sysid: u8,
    /// Sender component id.
    pub compid: u8,
    /// Message id.
    pub msgid: u32,
    /// Payload exactly as carried on the wire (possibly zero-truncated).
    pub payload: Vec<u8>,
    /// Signature block when the frame is signed.
    pub signature: Option<[u8; SIGNATURE_LEN]>,
    /// The complete frame as received, byte for byte.
    pub raw: Vec<u8>,
    /// True when the checksum was validated against a known CRC_EXTRA. False
    /// for message ids outside the table, whose checksum cannot be checked.
    pub verified: bool,
}

impl Frame {
    /// Payload zero-extended to the maximum payload size. MAVLink 2 senders
    /// strip trailing zero bytes, so a decoder must treat missing bytes as
    /// zero. Decoding from this buffer makes every field offset valid. A
    /// verified MAVLink 1 frame always carries every base field: the parser
    /// rejects any other length.
    pub fn payload_padded(&self) -> [u8; MAX_PAYLOAD_LEN] {
        let mut buf = [0u8; MAX_PAYLOAD_LEN];
        let n = self.payload.len().min(MAX_PAYLOAD_LEN);
        buf[..n].copy_from_slice(&self.payload[..n]);
        buf
    }

    /// True when the frame carries a signature block.
    pub fn is_signed(&self) -> bool {
        self.signature.is_some()
    }
}

/// Errors returned by [`encode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncodeError {
    /// The message id has no CRC_EXTRA entry, so no valid checksum can be made.
    UnknownMessage(u32),
    /// The payload does not fit in a frame.
    PayloadTooLong(usize),
    /// MAVLink 1 can only carry message ids below 256.
    MsgIdNotV1(u32),
}

impl std::fmt::Display for EncodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EncodeError::UnknownMessage(id) => write!(f, "no CRC_EXTRA for message id {id}"),
            EncodeError::PayloadTooLong(n) => write!(f, "payload of {n} bytes exceeds 255"),
            EncodeError::MsgIdNotV1(id) => write!(f, "message id {id} cannot be sent as MAVLink 1"),
        }
    }
}

impl std::error::Error for EncodeError {}

/// Addressing fields of an outgoing frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// Protocol version to frame with.
    pub version: Version,
    /// Sequence number.
    pub seq: u8,
    /// Sender system id.
    pub sysid: u8,
    /// Sender component id.
    pub compid: u8,
    /// MAVLink 2 compatibility flags.
    pub compat_flags: u8,
}

impl Header {
    /// MAVLink 2 header with no flags set.
    pub fn v2(seq: u8, sysid: u8, compid: u8) -> Self {
        Header {
            version: Version::V2,
            seq,
            sysid,
            compid,
            compat_flags: 0,
        }
    }
}

/// Serialize one unsigned frame.
///
/// `payload` is the full, untruncated payload. For MAVLink 2 trailing zero
/// bytes are removed as the specification requires (the first payload byte is
/// always kept). For MAVLink 1 the payload is sent as given.
pub fn encode(header: Header, msgid: u32, payload: &[u8]) -> Result<Vec<u8>, EncodeError> {
    let info = msg_info(msgid).ok_or(EncodeError::UnknownMessage(msgid))?;
    if payload.len() > MAX_PAYLOAD_LEN {
        return Err(EncodeError::PayloadTooLong(payload.len()));
    }
    match header.version {
        Version::V2 => {
            let mut len = payload.len();
            while len > 1 && payload[len - 1] == 0 {
                len -= 1;
            }
            let mut out = Vec::with_capacity(HEADER_LEN_V2 + len + CRC_LEN);
            out.push(STX_V2);
            out.push(len as u8);
            out.push(0);
            out.push(header.compat_flags);
            out.push(header.seq);
            out.push(header.sysid);
            out.push(header.compid);
            out.push((msgid & 0xFF) as u8);
            out.push(((msgid >> 8) & 0xFF) as u8);
            out.push(((msgid >> 16) & 0xFF) as u8);
            out.extend_from_slice(&payload[..len]);
            let crc = frame_checksum(&out[1..], info.crc_extra);
            out.extend_from_slice(&crc.to_le_bytes());
            Ok(out)
        }
        Version::V1 => {
            if msgid > 255 {
                return Err(EncodeError::MsgIdNotV1(msgid));
            }
            let mut out = Vec::with_capacity(HEADER_LEN_V1 + payload.len() + CRC_LEN);
            out.push(STX_V1);
            out.push(payload.len() as u8);
            out.push(header.seq);
            out.push(header.sysid);
            out.push(header.compid);
            out.push(msgid as u8);
            out.extend_from_slice(payload);
            let crc = frame_checksum(&out[1..], info.crc_extra);
            out.extend_from_slice(&crc.to_le_bytes());
            Ok(out)
        }
    }
}

/// Counters kept by a [`Parser`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ParserStats {
    /// Frames returned with a validated checksum.
    pub frames: u64,
    /// Frames returned without checksum validation (unknown message id).
    pub unverified: u64,
    /// Candidate frames rejected because the checksum did not match.
    pub crc_errors: u64,
    /// MAVLink 1 candidates rejected at the header because the declared
    /// payload length is not the length of the message.
    pub length_errors: u64,
    /// Bytes discarded while hunting for a start-of-frame marker.
    pub junk_bytes: u64,
}

/// Incremental frame parser for a byte stream.
///
/// Feed arbitrary chunks with [`Parser::push`] and drain complete frames with
/// [`Parser::next_frame`]. When a candidate frame fails its checksum only the
/// start byte is discarded and the hunt resumes at the next byte, so a real
/// frame that begins inside a corrupted one is still recovered.
#[derive(Debug, Default)]
pub struct Parser {
    buf: Vec<u8>,
    pos: usize,
    stats: ParserStats,
}

impl Parser {
    /// Create an empty parser.
    pub fn new() -> Self {
        Parser::default()
    }

    /// Append received bytes.
    pub fn push(&mut self, data: &[u8]) {
        if self.pos > 0 && self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        } else if self.pos >= 4096 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        self.buf.extend_from_slice(data);
    }

    /// Parser counters.
    pub fn stats(&self) -> ParserStats {
        self.stats
    }

    /// Number of buffered bytes not yet consumed.
    pub fn pending(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// Return the next complete frame, or `None` when more bytes are needed.
    pub fn next_frame(&mut self) -> Option<Frame> {
        loop {
            let avail = &self.buf[self.pos..];
            let start = avail.iter().position(|b| *b == STX_V2 || *b == STX_V1);
            let Some(start) = start else {
                self.stats.junk_bytes += avail.len() as u64;
                self.pos = self.buf.len();
                return None;
            };
            self.stats.junk_bytes += start as u64;
            self.pos += start;
            let avail = &self.buf[self.pos..];
            let outcome = if avail[0] == STX_V2 {
                Self::try_v2(avail)
            } else {
                Self::try_v1(avail)
            };
            match outcome {
                Candidate::NeedMore => return None,
                Candidate::Reject { crc_error } => {
                    if crc_error {
                        self.stats.crc_errors += 1;
                    }
                    self.stats.junk_bytes += 1;
                    self.pos += 1;
                }
                Candidate::BadLength => {
                    self.stats.length_errors += 1;
                    self.stats.junk_bytes += 1;
                    self.pos += 1;
                }
                Candidate::Frame(frame) => {
                    self.pos += frame.raw.len();
                    if frame.verified {
                        self.stats.frames += 1;
                    } else {
                        self.stats.unverified += 1;
                    }
                    return Some(frame);
                }
            }
        }
    }

    fn try_v2(avail: &[u8]) -> Candidate {
        if avail.len() < HEADER_LEN_V2 {
            return Candidate::NeedMore;
        }
        let len = avail[1] as usize;
        let incompat = avail[2];
        if incompat & !IFLAG_SIGNED != 0 {
            // The specification requires dropping frames that carry
            // incompatibility flags the receiver does not understand.
            return Candidate::Reject { crc_error: false };
        }
        let signed = incompat & IFLAG_SIGNED != 0;
        let body_end = HEADER_LEN_V2 + len;
        let total = body_end + CRC_LEN + if signed { SIGNATURE_LEN } else { 0 };
        if avail.len() < total {
            return Candidate::NeedMore;
        }
        let msgid = avail[7] as u32 | ((avail[8] as u32) << 8) | ((avail[9] as u32) << 16);
        let wire_crc = u16::from_le_bytes([avail[body_end], avail[body_end + 1]]);
        let verified = match msg_info(msgid) {
            Some(info) => {
                if frame_checksum(&avail[1..body_end], info.crc_extra) != wire_crc {
                    return Candidate::Reject { crc_error: true };
                }
                true
            }
            None => false,
        };
        let signature = if signed {
            let mut sig = [0u8; SIGNATURE_LEN];
            sig.copy_from_slice(&avail[body_end + CRC_LEN..total]);
            Some(sig)
        } else {
            None
        };
        Candidate::Frame(Frame {
            version: Version::V2,
            incompat_flags: incompat,
            compat_flags: avail[3],
            seq: avail[4],
            sysid: avail[5],
            compid: avail[6],
            msgid,
            payload: avail[HEADER_LEN_V2..body_end].to_vec(),
            signature,
            raw: avail[..total].to_vec(),
            verified,
        })
    }

    fn try_v1(avail: &[u8]) -> Candidate {
        if avail.len() < HEADER_LEN_V1 {
            return Candidate::NeedMore;
        }
        let len = avail[1] as usize;
        let msgid = avail[5] as u32;
        let info = msg_info(msgid);
        // MAVLink 1 has neither extension fields nor zero truncation, so a
        // known message has exactly one valid length. A shorter payload must
        // not be zero-extended the way a MAVLink 2 one is: a HEARTBEAT cut
        // before `base_mode` would read as disarmed. Rejecting at the header,
        // before waiting for the payload or computing a checksum, also keeps
        // a stream of 0xFE bytes (each one a candidate announcing a 254 byte
        // DEBUG message) from costing a 260 byte CRC per input byte.
        if info.is_some_and(|i| len != i.v1_len as usize) {
            return Candidate::BadLength;
        }
        let body_end = HEADER_LEN_V1 + len;
        let total = body_end + CRC_LEN;
        if avail.len() < total {
            return Candidate::NeedMore;
        }
        let wire_crc = u16::from_le_bytes([avail[body_end], avail[body_end + 1]]);
        let verified = match info {
            Some(info) => {
                if frame_checksum(&avail[1..body_end], info.crc_extra) != wire_crc {
                    return Candidate::Reject { crc_error: true };
                }
                true
            }
            None => false,
        };
        Candidate::Frame(Frame {
            version: Version::V1,
            incompat_flags: 0,
            compat_flags: 0,
            seq: avail[2],
            sysid: avail[3],
            compid: avail[4],
            msgid,
            payload: avail[HEADER_LEN_V1..body_end].to_vec(),
            signature: None,
            raw: avail[..total].to_vec(),
            verified,
        })
    }
}

/// Start markers with a plausible header that one payload may contain before
/// [`hides_frame`] refuses it unseen. Ordinary payloads contain none; the bound
/// keeps a crafted one cheap to check, here and in the frames that follow it.
const MAX_HIDDEN_CANDIDATES: usize = 16;

/// A start marker followed by the header of a known message.
struct HiddenHeader {
    /// Where the payload ends and the checksum begins.
    body_end: usize,
    /// Length of the whole frame.
    total: usize,
    crc_extra: u8,
}

impl HiddenHeader {
    /// Judge `bytes` the way the MAVLink C parser in the autopilot does, which
    /// is more tolerant than [`Parser`]: it takes a MAVLink 1 frame of any
    /// length as long as the checksum matches. What the guard itself would
    /// refuse to parse can therefore still be a frame to the autopilot.
    fn read(bytes: &[u8]) -> Option<HiddenHeader> {
        let (header, id, signed) = match *bytes.first()? {
            STX_V2 if bytes.len() >= HEADER_LEN_V2 && bytes[2] & !IFLAG_SIGNED == 0 => (
                HEADER_LEN_V2,
                u32::from_le_bytes([bytes[7], bytes[8], bytes[9], 0]),
                bytes[2] & IFLAG_SIGNED != 0,
            ),
            STX_V1 if bytes.len() >= HEADER_LEN_V1 => (HEADER_LEN_V1, bytes[5] as u32, false),
            _ => return None,
        };
        let body_end = header + bytes[1] as usize;
        Some(HiddenHeader {
            body_end,
            total: body_end + CRC_LEN + if signed { SIGNATURE_LEN } else { 0 },
            crc_extra: msg_info(id)?.crc_extra,
        })
    }

    /// True when the frame is complete in `bytes` and its checksum matches.
    fn is_frame(&self, bytes: &[u8]) -> bool {
        let end = self.body_end;
        bytes.len() >= self.total
            && bytes[end..end + CRC_LEN]
                == frame_checksum(&bytes[1..end], self.crc_extra).to_le_bytes()
    }
}

/// True when sending `raw` right after `tail` would put a second valid frame on
/// the wire: one that starts inside `raw`, or inside `tail` and ends in `raw`.
///
/// A receiver that loses a few bytes (a UART overrun) resumes its hunt for a
/// start marker in the middle of a frame. If the payload there holds a complete
/// frame, the receiver acts on it although no policy ever saw it.
pub fn hides_frame(tail: &[u8], raw: &[u8]) -> bool {
    let mut candidates = 0;
    for start in 1..raw.len() {
        let Some(header) = HiddenHeader::read(&raw[start..]) else {
            continue;
        };
        // A frame that is still incomplete costs a checksum once later frames
        // complete it. It is charged to the frame that carries it and never to
        // those, or one frame could get everything sent after it refused.
        candidates += 1;
        if candidates > MAX_HIDDEN_CANDIDATES || header.is_frame(&raw[start..]) {
            return true;
        }
    }
    straddles_frame(tail, raw)
}

/// The second half of [`hides_frame`]: true when a valid frame starts inside
/// `tail` and ends in `raw`.
pub fn straddles_frame(tail: &[u8], raw: &[u8]) -> bool {
    let bytes = [tail, raw].concat();
    (0..tail.len()).any(|start| {
        // What ends within `tail` was judged when it was sent.
        HiddenHeader::read(&bytes[start..])
            .is_some_and(|h| start + h.total > tail.len() && h.is_frame(&bytes[start..]))
    })
}

/// The last bytes put on a link, as many as a frame hidden across several of
/// them can reach back.
#[derive(Debug, Clone, Default)]
pub struct WireTail(Vec<u8>);

impl WireTail {
    /// Add bytes that were sent.
    pub fn push(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
        let excess = self.0.len().saturating_sub(MAX_FRAME_LEN);
        self.0.drain(..excess);
    }

    /// The bytes, oldest first.
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

enum Candidate {
    NeedMore,
    Reject { crc_error: bool },
    BadLength,
    Frame(Frame),
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A MAVLink 1 frame with a payload length of our choosing.
    fn v1_any_length(id: u8, payload: &[u8]) -> Vec<u8> {
        let mut f = vec![STX_V1, payload.len() as u8, 0, 255, 190, id];
        f.extend_from_slice(payload);
        let crc = frame_checksum(&f[1..], msg_info(id as u32).unwrap().crc_extra);
        f.extend_from_slice(&crc.to_le_bytes());
        f
    }

    /// [`Parser`] takes a MAVLink 1 frame of the exact length only. The C
    /// parser takes any, so a hidden frame must be found at any length.
    #[test]
    fn hidden_mavlink1_frames_are_found_whatever_their_length() {
        // SET_MODE to GUIDED: exact, cut short, and too long.
        for payload in [
            &[4, 0, 0, 0, 1, 1][..],
            &[4, 0, 0, 0, 1],
            &[4, 0, 0, 0, 1, 1, 0, 0],
        ] {
            let hidden = v1_any_length(11, payload);
            let mut p = vec![1u8; 14];
            p.extend_from_slice(&hidden);
            p.push(1);
            let carrier = encode(Header::v2(0, 1, 191), 4, &p).unwrap();
            assert!(hides_frame(&[], &carrier), "{} bytes", payload.len());
            // Split over two carriers at every byte.
            for cut in 1..hidden.len() {
                let (a, b) = hidden.split_at(cut);
                assert!(!hides_frame(a, &[0; 12]));
                assert!(hides_frame(a, b), "{} bytes at {cut}", payload.len());
                assert!(straddles_frame(a, b));
            }
        }
    }

    /// Many unfinished headers in one frame must not get every frame after it
    /// refused, whoever sends that. The frame that carries them is refused.
    #[test]
    fn unfinished_headers_are_charged_to_the_frame_that_carries_them() {
        let carrier = |n: usize| {
            let mut p = [STX_V1, 250, 0, 1, 1, 0].repeat(n);
            p.push(1);
            encode(Header::v2(0, 1, 191), 233, &p).unwrap()
        };
        assert!(hides_frame(&[], &carrier(MAX_HIDDEN_CANDIDATES + 1)));
        let accepted = carrier(MAX_HIDDEN_CANDIDATES);
        assert!(!hides_frame(&[], &accepted));
        let mut tail = WireTail::default();
        tail.push(&accepted);
        for seq in 0..100 {
            let next = encode(Header::v2(seq, 1, 191), 0, &[0, 0, 0, 0, 18, 8, 0, 4, 3]).unwrap();
            assert!(!hides_frame(tail.bytes(), &next), "frame {seq}");
            tail.push(&next);
        }
    }

    /// Decode a hex string produced by the pymavlink reference implementation.
    pub(crate) fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // Reference frames packed by pymavlink (ardupilotmega dialect).
    const HB: &str = "fd090000070101000000040000000203d904038ed4";
    const GPI: &str =
        "fd1c000008010121000040e201009efeebeacccee858b8e908000a2800009600b5ffecff2823b655";
    const CMD_LONG: &str =
        "fd20000001ffbe4c000000000000000000000000000000000000000000000000000000002042160001011598";
    const HB_V1: &str = "fe0909010100040000000203d90403de34";
    const HB_SIGNED: &str = "fd0901000a0101000000040000000203d90403dfda01e80300000000e02e9f5fde3d";
    const ACK_TRUNC: &str = "fd0300000801014d0000b70004e35f";

    fn parse_one(bytes: &[u8]) -> Frame {
        let mut p = Parser::new();
        p.push(bytes);
        let f = p.next_frame().expect("frame");
        assert!(p.next_frame().is_none());
        f
    }

    #[test]
    fn crc_matches_mcrf4xx_check_value() {
        // Published check value for CRC-16/MCRF4XX over "123456789".
        assert_eq!(crc_calculate(b"123456789"), 0x6F91);
        assert_eq!(crc_calculate(b""), 0xFFFF);
    }

    #[test]
    fn crc_extra_table_is_sorted_and_has_core_values() {
        assert!(MSG_TABLE.windows(2).all(|w| w[0].id < w[1].id));
        let expect = [
            (0u32, 50u8, 9u8),
            (23, 168, 23),
            (32, 185, 28),
            (33, 104, 28),
            (75, 158, 35),
            (76, 152, 33),
            (77, 143, 10),
            (84, 143, 53),
            (86, 5, 53),
            (242, 104, 60),
            (253, 83, 54),
        ];
        for (id, crc, len) in expect {
            let info = msg_info(id).unwrap();
            assert_eq!((info.crc_extra, info.max_len), (crc, len), "msg {id}");
        }
        assert!(msg_info(0x00FF_FFFF).is_none());
        assert_eq!(msg_name(0), "HEARTBEAT");
        assert_eq!(msg_name(0x00FF_FFFF), "UNKNOWN");
    }

    #[test]
    fn parses_reference_heartbeat() {
        let bytes = hex(HB);
        let f = parse_one(&bytes);
        assert_eq!(f.version, Version::V2);
        assert_eq!((f.seq, f.sysid, f.compid, f.msgid), (7, 1, 1, 0));
        assert_eq!(f.payload, hex("040000000203d90403"));
        assert!(f.verified);
        assert_eq!(f.raw, bytes);
    }

    #[test]
    fn encode_reproduces_reference_bytes() {
        for reference in [HB, GPI, CMD_LONG, ACK_TRUNC] {
            let bytes = hex(reference);
            let f = parse_one(&bytes);
            // Re-encode from the zero-extended payload: truncation must
            // reproduce the reference frame exactly.
            let info = msg_info(f.msgid).unwrap();
            let padded = f.payload_padded();
            let out = encode(
                Header::v2(f.seq, f.sysid, f.compid),
                f.msgid,
                &padded[..info.max_len as usize],
            )
            .unwrap();
            assert_eq!(out, bytes, "msg {}", f.msgid);
        }
    }

    #[test]
    fn trailing_zero_truncation_keeps_one_byte() {
        // COMMAND_ACK with every field zero: the wire payload is one byte.
        let out = encode(Header::v2(0, 1, 1), 77, &[0u8; 10]).unwrap();
        assert_eq!(out[1], 1);
        assert_eq!(out.len(), HEADER_LEN_V2 + 1 + CRC_LEN);
        let f = parse_one(&out);
        assert_eq!(f.payload, vec![0u8]);
        assert_eq!(&f.payload_padded()[..10], &[0u8; 10]);
    }

    #[test]
    fn truncated_payload_is_zero_extended() {
        // 33 byte COMMAND_LONG whose last 5 bytes are zero is sent as 32.
        let f = parse_one(&hex(CMD_LONG));
        assert_eq!(f.payload.len(), 32);
        let padded = f.payload_padded();
        assert_eq!(padded[32], 0);
        assert_eq!(u16::from_le_bytes([padded[28], padded[29]]), 22);
    }

    #[test]
    fn parses_mavlink1_frame() {
        let bytes = hex(HB_V1);
        let f = parse_one(&bytes);
        assert_eq!(f.version, Version::V1);
        assert_eq!((f.seq, f.sysid, f.compid, f.msgid), (9, 1, 1, 0));
        assert_eq!(f.raw, bytes);
        let out = encode(
            Header {
                version: Version::V1,
                seq: 9,
                sysid: 1,
                compid: 1,
                compat_flags: 0,
            },
            0,
            &f.payload,
        )
        .unwrap();
        assert_eq!(out, bytes);
    }

    #[test]
    fn signed_frame_passes_through_with_signature() {
        let bytes = hex(HB_SIGNED);
        let f = parse_one(&bytes);
        assert!(f.is_signed());
        assert_eq!(f.incompat_flags, IFLAG_SIGNED);
        assert_eq!(f.raw, bytes);
        assert_eq!(f.raw.len(), HEADER_LEN_V2 + 9 + CRC_LEN + SIGNATURE_LEN);
    }

    #[test]
    fn rejects_corrupted_checksum_and_recovers_next_frame() {
        let mut bad = hex(HB);
        let n = bad.len();
        bad[n - 1] ^= 0x55;
        let mut stream = bad.clone();
        stream.extend_from_slice(&hex(GPI));
        let mut p = Parser::new();
        p.push(&stream);
        let f = p.next_frame().unwrap();
        assert_eq!(f.msgid, 33);
        assert!(p.next_frame().is_none());
        assert_eq!(p.stats().crc_errors, 1);
        assert_eq!(p.stats().frames, 1);
    }

    #[test]
    fn corrupted_payload_byte_is_rejected() {
        let mut bad = hex(GPI);
        bad[14] ^= 0x01;
        let mut p = Parser::new();
        p.push(&bad);
        assert!(p.next_frame().is_none());
        assert_eq!(p.stats().frames, 0);
    }

    #[test]
    fn resyncs_through_garbage_and_split_chunks() {
        let mut stream = vec![0x00, 0xFD, 0x12, 0x34, 0xFE, 0x01];
        stream.extend_from_slice(&hex(HB));
        stream.extend_from_slice(&[0xAA, 0xBB]);
        stream.extend_from_slice(&hex(CMD_LONG));
        stream.extend_from_slice(&hex(HB_V1));
        // Feed one byte at a time to exercise every partial-frame state.
        let mut p = Parser::new();
        let mut ids = Vec::new();
        for b in &stream {
            p.push(std::slice::from_ref(b));
            while let Some(f) = p.next_frame() {
                ids.push((f.version, f.msgid));
            }
        }
        assert_eq!(
            ids,
            vec![(Version::V2, 0), (Version::V2, 76), (Version::V1, 0)]
        );
    }

    #[test]
    fn false_start_marker_delays_but_never_loses_real_frames() {
        // A stray MAVLink 1 header that announces a 255 byte ENCAPSULATED_DATA
        // payload (a length that message can have, so it passes the header
        // length check). The parser has to wait for that many bytes before it
        // can reject the candidate. The reference C parser would then discard
        // everything it consumed. This one rescans, so every real frame inside
        // the bogus candidate is recovered.
        let hb = hex(HB);
        let mut stream = vec![0xFE, 0xFF, 0, 0, 0, 131];
        for _ in 0..13 {
            stream.extend_from_slice(&hb);
        }
        let mut p = Parser::new();
        p.push(&stream[..200]);
        assert!(p.next_frame().is_none(), "candidate still incomplete");
        p.push(&stream[200..]);
        let mut n = 0;
        while let Some(f) = p.next_frame() {
            assert_eq!(f.raw, hb);
            n += 1;
        }
        assert_eq!(n, 13);
        assert_eq!(p.stats().crc_errors, 1);
    }

    #[test]
    fn unknown_incompat_flags_are_dropped() {
        let mut bytes = hex(HB);
        bytes[2] = 0x02;
        let mut p = Parser::new();
        p.push(&bytes);
        assert!(p.next_frame().is_none());
    }

    #[test]
    fn unknown_message_id_is_returned_unverified_and_lossless() {
        // Message id 0x00ABCD is not in the table.
        let mut bytes = vec![
            STX_V2, 3, 0, 0, 1, 1, 1, 0xCD, 0xAB, 0x00, 9, 8, 7, 0x11, 0x22,
        ];
        let tail = hex(HB);
        bytes.extend_from_slice(&tail);
        let mut p = Parser::new();
        p.push(&bytes);
        let f = p.next_frame().unwrap();
        assert!(!f.verified);
        assert_eq!(f.msgid, 0xABCD);
        assert_eq!(f.raw, &bytes[..15]);
        let f2 = p.next_frame().unwrap();
        assert_eq!(f2.raw, tail);
        assert_eq!(p.stats().unverified, 1);
    }

    #[test]
    fn encode_rejects_bad_input() {
        assert_eq!(
            encode(Header::v2(0, 1, 1), 0x00AB_CDEF, &[0]),
            Err(EncodeError::UnknownMessage(0x00AB_CDEF))
        );
        assert_eq!(
            encode(Header::v2(0, 1, 1), 0, &[0u8; 256]),
            Err(EncodeError::PayloadTooLong(256))
        );
        let v1 = Header {
            version: Version::V1,
            seq: 0,
            sysid: 1,
            compid: 1,
            compat_flags: 0,
        };
        assert_eq!(encode(v1, 11000, &[0]), Err(EncodeError::MsgIdNotV1(11000)));
    }

    #[test]
    fn buffer_does_not_grow_without_bound() {
        let mut p = Parser::new();
        let frame = hex(GPI);
        for _ in 0..10_000 {
            p.push(&frame);
            assert!(p.next_frame().is_some());
        }
        assert!(p.buf.capacity() < 16 * 1024);
        assert_eq!(p.stats().frames, 10_000);
    }

    /// MG-8: a flood of 0xFE bytes used to open a 254 byte MAVLink 1
    /// candidate at every byte and compute a CRC over it before rejecting it
    /// (2.2 MB/s in release in the audit). Every candidate is now refused at
    /// the header: no checksum is computed and no payload is awaited.
    #[test]
    fn stx_v1_flood_is_rejected_at_the_header_without_checksums() {
        let mut p = Parser::new();
        let chunk = vec![STX_V1; 4096];
        for _ in 0..64 {
            p.push(&chunk);
            assert!(p.next_frame().is_none());
            // Nothing is held back waiting for a payload that never comes.
            assert!(p.pending() < HEADER_LEN_V1, "pending {}", p.pending());
        }
        let s = p.stats();
        assert_eq!(s.crc_errors, 0, "no checksum may be computed");
        assert!(s.length_errors >= 64 * 4096 - 64 * HEADER_LEN_V1 as u64);
        // A real frame after the flood is still found. The last few flood
        // bytes cannot form a header yet; a short gap resolves them.
        let hb = hex(HB_V1);
        p.push(&[0u8; 16]);
        p.push(&hb);
        let f = p.next_frame().expect("frame after flood");
        assert_eq!(f.raw, hb);
        assert_eq!(f.version, Version::V1);
    }

    /// MAVLink 1 does not truncate trailing zeros, so a short payload with a
    /// valid checksum is malformed. Zero-extending it turned an armed vehicle's
    /// 6 byte HEARTBEAT into a disarmed one.
    #[test]
    fn mavlink1_payload_must_have_the_exact_base_length() {
        let v1 = Header {
            version: Version::V1,
            seq: 0,
            sysid: 1,
            compid: 1,
            compat_flags: 0,
        };
        let parse = |msgid: u32, payload: &[u8]| {
            let mut p = Parser::new();
            // encode() sends a MAVLink 1 payload as given, checksum included.
            p.push(&encode(v1, msgid, payload).unwrap());
            (p.next_frame(), p.stats())
        };
        let heartbeat = [4, 0, 0, 0, 2, 3, 0xD1, 4, 3];
        for len in 0..heartbeat.len() {
            let (frame, stats) = parse(0, &heartbeat[..len]);
            assert_eq!(frame, None, "{len} byte heartbeat accepted");
            assert_eq!(stats.frames, 0);
            assert!(stats.length_errors >= 1);
        }
        assert_eq!(parse(0, &heartbeat).0.unwrap().payload, heartbeat);

        // COMMAND_ACK is 3 bytes in MAVLink 1 and 10 with its extensions,
        // which MAVLink 1 does not carry.
        assert!(parse(77, &[0; 3]).0.is_some());
        assert!(parse(77, &[0; 10]).0.is_none());

        // The same short heartbeat is legal in MAVLink 2.
        let mut p = Parser::new();
        p.push(&encode(Header::v2(0, 1, 1), 0, &[4, 0, 0, 0, 2, 3, 0, 0, 0]).unwrap());
        assert_eq!(p.next_frame().unwrap().payload.len(), 6);
    }

    #[test]
    fn mavlink1_lengths_cover_every_id_mavlink1_can_send() {
        for m in &MSG_TABLE {
            assert_eq!(m.v1_len > 0, m.id <= 255, "{}", m.name);
            assert!(m.v1_len <= m.max_len, "{}", m.name);
        }
        for (id, len) in [
            (0u32, 9u8),
            (1, 31),
            (33, 28),
            (77, 3),
            (242, 52),
            (253, 51),
        ] {
            assert_eq!(msg_info(id).unwrap().v1_len, len, "msg {id}");
        }
    }

    #[test]
    fn mavlink1_length_is_checked_against_the_message_table() {
        // HEARTBEAT (max 9 bytes) announcing 10 bytes: refused at the header.
        let mut bytes = hex(HB_V1);
        bytes[1] = 10;
        let mut p = Parser::new();
        p.push(&bytes[..HEADER_LEN_V1]);
        assert!(p.next_frame().is_none());
        assert_eq!(p.stats().length_errors, 1);
        // An unknown message id cannot be length-checked and is returned
        // unverified, as before.
        let mut unknown = vec![STX_V1, 2, 0, 9, 9, 3, 1, 2, 0x11, 0x22];
        assert!(msg_info(3).is_none());
        unknown.extend_from_slice(&hex(HB_V1));
        let mut p = Parser::new();
        p.push(&unknown);
        let f = p.next_frame().unwrap();
        assert!(!f.verified);
        assert_eq!(p.next_frame().unwrap().raw, hex(HB_V1));
    }
}
