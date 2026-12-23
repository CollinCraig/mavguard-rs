//! Allowed and clamped control commands, and TCP reconnects, are not
//! coalesced: one record per frame pushes watchdog and pilot override records
//! out of the ring, which the reference says a flood cannot do.
mod common;
use common::*;
use mavguard::audit::MemorySink;
use mavguard::config::Config;
use mavguard::guard::Guard;
use mavguard::mavlink_v2::{encode, Header, Parser};
use mavguard::messages::id;

/// Records written for `n` copies of one frame inside one second.
fn records(n: u32, payload: &[u8]) -> (usize, usize) {
    let cfg = Config::from_toml(include_str!("../config/x500_v2.toml")).unwrap();
    let sink = MemorySink::new();
    let mut g = Guard::new(cfg.guard, Box::new(sink.clone()), 0);
    let mut out = Vec::new();
    let f = |s, c, id, p: &[u8]| {
        let mut ps = Parser::new();
        ps.push(&encode(Header::v2(0, s, c), id, p).unwrap());
        ps.next_frame().unwrap()
    };
    g.on_companion_frame(
        1,
        f(1, 191, id::HEARTBEAT, &companion_heartbeat()),
        10,
        &mut out,
    );
    g.on_fc_frame(
        f(1, 1, id::HEARTBEAT, &vehicle_heartbeat(4, true)),
        10,
        &mut out,
    );
    g.on_fc_frame(
        f(1, 1, id::GLOBAL_POSITION_INT, &global_position(10.0)),
        10,
        &mut out,
    );
    let before = sink.events().len();
    out.clear();
    for i in 0..n {
        g.on_companion_frame(
            1,
            f(9, 9, id::COMMAND_LONG, payload),
            20 + (i as u64 * 400 / n as u64),
            &mut out,
        );
    }
    (sink.events().len() - before, out.len())
}

#[test]
fn a_command_flood_costs_a_bounded_number_of_records() {
    let n = 5000;
    let (denied, _) = records(n, &command_long(183, [0.0; 7]));
    let (allowed, _) = records(n, &command_long(115, [10.0, 20.0, 1.0, 0.0, 0.0, 0.0, 0.0]));
    let (clamped, _) = records(
        n,
        &command_long(115, [10.0, 900.0, 1.0, 0.0, 0.0, 0.0, 0.0]),
    );
    println!(
        "{n} frames in 0.4 s: denied {denied} record(s), allowed {allowed}, clamped {clamped}"
    );
    assert!(denied <= 2, "control: denials are coalesced");
    assert!(
        allowed < 100 && clamped < 100,
        "VULNERABLE: one audit record per allowed or clamped command"
    );
}
