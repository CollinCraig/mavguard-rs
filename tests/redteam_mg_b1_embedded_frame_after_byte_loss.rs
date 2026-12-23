//! A frame the guard refuses, hidden in the payload of a frame it forwards,
//! becomes a real frame at the autopilot after lost UART bytes.
mod common;
use common::*;
use mavguard::audit::NullSink;
use mavguard::config::Config;
use mavguard::guard::{Guard, Output};
use mavguard::mavlink_v2::{encode, frame_checksum, msg_info, Header, Parser, Version};
use mavguard::messages::*;

/// Byte-at-a-time port of mavlink_frame_char_buffer / mavlink_parse_char
/// (MAVLink C library, the parser ArduPilot uses): a frame with a bad checksum
/// is thrown away whole, the hunt for STX resumes after it.
fn c_parser(stream: &[u8]) -> Vec<(u32, Vec<u8>)> {
    let (mut got, mut i) = (Vec::new(), 0);
    while i < stream.len() {
        let v2 = stream[i] == 0xFD;
        if !v2 && stream[i] != 0xFE {
            i += 1;
            continue;
        }
        let hdr = if v2 { 10 } else { 6 };
        if i + hdr > stream.len() {
            break;
        }
        let h = &stream[i..i + hdr];
        if v2 && h[2] & !1 != 0 {
            i += 3;
            continue;
        }
        let len = h[1] as usize;
        let id = if v2 {
            u32::from_le_bytes([h[7], h[8], h[9], 0])
        } else {
            h[5] as u32
        };
        let end = i + hdr + len + 2;
        let total = end + if v2 && h[2] & 1 != 0 { 13 } else { 0 };
        if total > stream.len() {
            break;
        }
        let ok = msg_info(id).is_some_and(|m| {
            frame_checksum(&stream[i + 1..end - 2], m.crc_extra).to_le_bytes()
                == stream[end - 2..end]
        });
        if ok {
            got.push((id, stream[i + hdr..end - 2].to_vec()));
            i = total;
        } else if stream[total - 1] == 0xFD {
            i = total - 1;
        } else {
            i = total;
        }
    }
    got
}

fn shipped_guard(mode: u32) -> Guard {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("config/x500_v2.toml");
    let cfg = Config::load(&path).unwrap();
    let mut g = Guard::new(cfg.guard, Box::new(NullSink), 0);
    let mut out = Vec::new();
    for (sys, comp, id, p) in [
        (1, 191, id::HEARTBEAT, companion_heartbeat().to_vec()),
        (1, 1, id::HEARTBEAT, vehicle_heartbeat(mode, true).to_vec()),
        (
            1,
            1,
            id::GLOBAL_POSITION_INT,
            global_position(10.0).to_vec(),
        ),
    ] {
        let mut ps = Parser::new();
        ps.push(&encode(Header::v2(0, sys, comp), id, &p).unwrap());
        let f = ps.next_frame().unwrap();
        if comp == 1 {
            g.on_fc_frame(f, 10, &mut out);
        } else {
            g.on_companion_frame(1, f, 10, &mut out);
        }
    }
    g
}

/// Everything the guard puts on the flight controller link for `bytes`.
fn route(g: &mut Guard, bytes: &[u8]) -> Vec<u8> {
    let (mut p, mut out, mut wire) = (Parser::new(), Vec::new(), Vec::new());
    p.push(bytes);
    while let Some(f) = p.next_frame() {
        g.on_companion_frame(1, f, 20, &mut out);
    }
    for o in out {
        if let Output::ToFc(b) | Output::ToFcUrgent(b) = o {
            wire.extend_from_slice(&b);
        }
    }
    wire
}

fn v1(msgid: u32, payload: &[u8]) -> Vec<u8> {
    let h = Header {
        version: Version::V1,
        seq: 0,
        sysid: 255,
        compid: 190,
        compat_flags: 0,
    };
    encode(h, msgid, payload).unwrap()
}

/// SET_MODE (id 11, refused by the guard): GUIDED on system 1.
fn hidden_set_mode_guided() -> Vec<u8> {
    v1(11, &[4, 0, 0, 0, 1, 1])
}

/// COMMAND_LONG DO_FLIGHTTERMINATION(1), which can never be allowlisted.
fn hidden_flight_termination() -> Vec<u8> {
    let mut p = [0u8; 33];
    p[..4].copy_from_slice(&1f32.to_le_bytes());
    p[28..30].copy_from_slice(&185u16.to_le_bytes());
    p[30..32].copy_from_slice(&[1, 1]);
    v1(76, &p)
}

fn check(name: &str, mode: u32, carrier: &[u8], hidden: &[u8], want: u32) {
    let mut g = shipped_guard(mode);
    // Control: the hidden frame sent openly is refused.
    assert!(
        route(&mut g, hidden).is_empty(),
        "control: refused when sent openly"
    );
    let stream: Vec<u8> = carrier.repeat(5);
    let wire = route(&mut g, &stream);
    // Control: without loss the autopilot never sees it.
    assert!(c_parser(&wire)
        .iter()
        .all(|(id, p)| *id != want || !hidden.windows(p.len()).any(|w| w == p)));
    let body = &hidden[6..hidden.len() - 2];
    let mut hits = 0;
    for lost in [1usize, 2, 8, 32] {
        let mut n = 0;
        // Every position in the first two frames.
        let last = 2 * carrier.len();
        for cut in 0..last {
            let mut lossy = wire.clone();
            lossy.drain(cut.min(wire.len())..(cut + lost).min(wire.len()));
            n += c_parser(&lossy)
                .iter()
                .any(|(id, p)| *id == want && p == body) as usize;
        }
        println!("{name}: {lost} byte(s) lost: hidden message {want} executed for {n} of {last} positions");
        hits += n;
    }
    assert_eq!(
        hits, 0,
        "VULNERABLE: {name}: hidden frame reaches the autopilot after lost bytes"
    );
}

#[test]
fn set_mode_guided_inside_param_request_read_while_pilot_has_control() {
    // PARAM_REQUEST_READ, standard length, passthrough in every state. The
    // 14 byte SET_MODE frame sits in the 16 byte parameter name.
    let mut p = vec![0xFF, 0xFF, 1, 1];
    p.extend_from_slice(&hidden_set_mode_guided());
    p.resize(20, 1);
    let c = encode(Header::v2(0, 1, 191), 20, &p).unwrap();
    check(
        "PARAM_REQUEST_READ carrier, pilot in LOITER",
        5,
        &c,
        &hidden_set_mode_guided(),
        11,
    );
}

#[test]
fn flight_termination_inside_an_overlong_passthrough_frame() {
    // PING is 14 bytes; the guard accepts any longer MAVLink 2 payload.
    let mut p = vec![1u8; 14];
    p.extend_from_slice(&hidden_flight_termination());
    p.push(1);
    let c = encode(Header::v2(0, 1, 191), 4, &p).unwrap();
    check(
        "over-long PING carrier",
        5,
        &c,
        &hidden_flight_termination(),
        76,
    );
}
