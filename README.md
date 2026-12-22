# Onboard MAVLink Safety Proxy (mavguard-rs)

[![CI](https://github.com/CollinCraig/mavguard-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/CollinCraig/mavguard-rs/actions/workflows/ci.yml)

![mavguard-rs: companion to safety envelope to flight controller, showing what is forwarded, clamped and refused](docs/assets/mavguard-preview.png)

`mavguard` lets autonomy code, AI agent tools and field consoles command a
drone without being trusted with it. It runs on the companion computer, owns
the link to the flight controller, and is the only way companion software can
reach the autopilot. Every companion frame is parsed, checked against a fixed
policy, and then forwarded, clamped to fit the limits, or dropped. Telemetry
from the autopilot passes back untouched.

A planner can have bugs, and a model can ask for something absurd. Neither can
command the vehicle outside its envelope or take it back from the pilot.

It stops a companion from:

- commanding a target outside the altitude window or geofence cylinder, or a
  speed, climb, descent or yaw rate over its limit
- sending dangerous commands: fence disable, servo and relay output, reboot,
  flight termination, motor test, forced arming, and in the shipped config any
  arming at all (the pilot's RC switch arms, the companion may only disarm)
- writing parameters, uploading missions, overriding RC, or sending anything
  the guard doesn't inspect or explicitly allow
- taking control back after the pilot switches out of GUIDED
- posing as the autopilot, the guard or the ground station

If the companion goes silent while the vehicle is armed in GUIDED, the guard
sends a zero-velocity setpoint and switches the vehicle to LOITER, or to LAND
if the autopilot refuses LOITER twice (both configurable). Mode commands only
go out while the autopilot's newest heartbeat is at most 500 ms old and still
shows GUIDED, so a pilot switch the guard has not seen yet is overridden at
most within that window. While the guard holds a mode command back on a stale
view, the autopilot's own Lua watchdog
([`companion_watchdog.lua`](https://github.com/CollinCraig/x500-v2-bringup/blob/main/scripts/companion_watchdog.lua))
is the backstop.

**Status.** Built for a Raspberry Pi 5 wired to a Pixhawk 6C running
ArduCopter. Tested in ArduCopter SITL and on a physical Pixhawk 6C over USB
(props off, from a Windows PC and natively on the Pi 5). TELEM2 UART wiring and
flight tests are still pending.

## Quick start

Rust 1.85 or newer. Run these from a checkout so the example config is there.

```
cargo install --locked --git https://github.com/CollinCraig/mavguard-rs
mavguard --config config/x500_v2.toml --check   # validate and print a summary
mavguard --config config/x500_v2.toml           # run
```

Then point companion software at `tcp://127.0.0.1:5770` or
`udp://127.0.0.1:14550` instead of the serial port.

To throw the attack corpus at it on your own machine (no hardware or
simulator; exits 1 if any check fails, `-- --quick` for a short run):

```
cargo run --release --example bench_guard
```

## How it works

```
   untrusted                              trusted
 +-------------------+          +------------------------------------------+
 | companion apps    |   TCP    | mavguard                                 |
 |  autonomy stack   | <------> |  transport   one parser per peer, CRC    |
 |  agent tools      |   UDP    |  supervisor  who has authority right now |
 |  field console    |          |  policy      allow / clamp / deny        |
 +-------------------+          |  audit       bounded JSONL ring          |
                                +------|-----------------------------------+
                                       | serial 921600, TCP or UDP
                                       v
                                +-------------------+
                                | flight controller | <---- RC receiver
                                | ArduCopter        |       (pilot)
                                +-------------------+
```

The daemon is a single-threaded tokio runtime. One task owns all supervisor
and policy state, so decisions need no locks. A decision is a
parse, a handful of comparisons and at most one re-encode. The audit log has
its own writer thread so storage never delays a forwarding decision.

Commands and messages are default-deny. Only commands the guard knows how to
validate can be allowlisted, and a fixed list (fence disable, servo, reboot,
flight termination, motor test and others) can never be allowlisted at all.
Refused commands get a normal `COMMAND_ACK` with `MAV_RESULT_DENIED`, so
companion software sees a refusal instead of a timeout.

### Who has control

The guard follows the autopilot's heartbeat. As soon as a fresh heartbeat shows
a mode other than GUIDED, it yields and refuses every companion control request,
including a request to go back to GUIDED. Only the pilot or a ground station
can hand control back. If the autopilot's heartbeat goes quiet for more than
500 ms (`vehicle_state_timeout_ms`), companion control is refused until it
returns, because a mode switch in a lost heartbeat would otherwise go unseen.

### Design choices

- **Decisions are pure functions.** The policy and the supervisor take
  telemetry and a timestamp and return a verdict. No clock, no I/O, so a
  race between a pilot switch and a companion command is an ordinary
  repeatable test.
- **Unknown means no.** Missing telemetry, NaN in a field the request
  uses, an unsupported frame or an unlisted message is a refusal, never a
  pass. A field that a setpoint's type mask turns off is not checked. The
  exception is a setting: with `require_valid_telemetry = false`, velocity
  setpoints pass without a position, so neither the altitude window nor the
  fence applies to them.
- **Checked the way the autopilot reads it.** ArduCopter takes a yaw rate of
  1e-8 for "use the default rate" and truncates a 0.5 µs stream interval to
  0. The guard judges those values as the autopilot will act on them.
- **The stop goes first, and the pilot before that.** Watchdog frames have
  their own lane to the flight controller, and companion frames queued before
  them are thrown away. When the vehicle leaves GUIDED or disarms, whatever is
  still queued is cancelled. The guard retries a fallback until the autopilot
  confirms it, but over a dead link it cannot deliver one: keep the
  autopilot's own failsafes on.
- **Every resource has a bound.** Parse bytes per peer, peers per endpoint,
  queues, audit records per second and audit disk use, so a runaway client
  costs itself and not the companion that is flying.
- **No `unsafe`** in the crate, enforced by the compiler.

## Benchmark

`cargo run --release --example bench_guard` throws an adversarial corpus at
the routing core: spoofed ids, geofence breaches, over-limit velocity,
`PARAM_SET` on failsafe parameters, forced commands, RC override, wrong-target
frames and attempts to take control back from the pilot, with a valid frame
after every attack. The run passes only if no attack reaches the flight
controller and every valid frame is forwarded byte for byte. `cargo test` runs
the same corpus in `tests/adversarial_corpus.rs`.

Timings, corpus counts and what the numbers leave out (no audit disk I/O, one
desktop, not flight data) are in [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

## Scope and limits

- **It filters commands; it doesn't fly.** If the autopilot overshoots a
  commanded stop, the vehicle overshoots. In SITL, approaching a 40 m fence at
  3 m/s, the vehicle peaked 39.46 m from home. Leave margin, and keep the
  autopilot's own fence and failsafes on. The guard stops companions from
  turning them off.
- **Position targets are bounded in space, not speed.** The autopilot flies to
  them at its own waypoint speed (8.9 m/s in SITL with a 3 m/s velocity limit).
  Lower the autopilot's waypoint speed or set `allow_position_targets = false`.
- **A slow TCP autopilot link can delay the watchdog fallback.** With
  `fc = "tcp://..."` to something that drains slower than companions send,
  such as a serial bridge, frames already in the socket buffers go out first:
  1.9 to 3.1 s in a flood test. Use the serial link, or keep companion
  traffic well below the link rate.
- **Absolute yaw is not rate limited.** Set `ATC_SLEW_YAW` at or below
  `max_yaw_rate_rad_s`. Yaw rates and `CONDITION_YAW` are clamped.
- **It protects one link.** A second telemetry port or USB bypasses it. Wire
  the companion to the autopilot only through mavguard.
- **The pilot needs a mode switch** that reaches the autopilot directly.
  Override detection relies on the autopilot's heartbeat.
- **Companion identity is not authenticated.** Pin it with `companion_sysid`
  and `companion_compid` (the shipped config pins 1/191, the identity the
  autopilot's Lua watchdog also expects), so only that identity feeds the
  watchdog. MAVLink 2 signing is passed through, not validated.
- **If mavguard stops,** the companion is cut off and the autopilot keeps its
  last GUIDED target. Configure the autopilot's GCS failsafe.
- **ArduCopter only.** `allowed_modes` and the watchdog fallback are limited
  at load time to LOITER, RTL, LAND, BRAKE and SMART_RTL. Other vehicle types
  number their modes differently and need that list in `src/config.rs`
  changed as well as `guided_mode`, `watchdog_fallback_mode` and
  `allowed_modes`.
- **Test on your airframe.** Treat it as one layer, start with props off,
  and keep a pilot on the sticks.

The full list is in [Scope and limits](docs/REFERENCE.md#scope-and-limits).

## Configuration

`config/x500_v2.toml` is a complete, commented example for outdoor flight,
sized inside the autopilot's own fence. `config/x500_v2_indoor_cage.toml` is
the same file for an indoor netted cage (0.5 to 2 m, 3 m radius, 0.5 m/s, no
RTL). Unknown keys are an error, so a typo can't silently disable a limit.
The seven limits have no defaults and must be written out:

```toml
[limits]
min_alt_m = 2.0             # floor above home
max_alt_m = 30.0            # ceiling
max_radius_m = 45.0         # geofence cylinder around home
max_horiz_speed_mps = 5.0
max_climb_rate_mps = 2.0
max_descent_rate_mps = 1.5
max_yaw_rate_rad_s = 1.0
```

Every key and endpoint form: [Configuration](docs/REFERENCE.md#configuration).
The JSONL audit ring: [Audit log](docs/REFERENCE.md#audit-log).

## Deploy on a Raspberry Pi 5

A static ARM64 binary needs no cross C toolchain:

```
rustup target add aarch64-unknown-linux-musl
RUSTFLAGS="-C linker=rust-lld" cargo build --release --target aarch64-unknown-linux-musl
```

`deploy/mavguard.service` runs the daemon as an unprivileged user with no
capabilities, a read-only filesystem apart from its log directory, and network
access limited to loopback. Wiring, autopilot parameters and install steps are
in [Deployment](docs/REFERENCE.md#deployment-on-a-raspberry-pi-5).

## Verification

```
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test
```

- `cargo test` runs on Rust stable and on 1.85.0 (the Pi 5 compiler): unit,
  loopback (real TCP and UDP sockets), security regression, adversarial corpus
  and property tests. The property tests check that no companion frame can
  undo a pilot mode switch, a failsafe or a watchdog trip.
- CI runs fmt, clippy, tests and `cargo package` on stable, repeats clippy and
  tests on Rust 1.85, and cross-builds for `aarch64-unknown-linux-gnu`.
- A live ArduCopter SITL test flies the vehicle through mavguard and reads
  back what the autopilot actually did, with a positive control on a bypass
  port (`cargo test --test sitl_live -- --ignored`, with `MAVGUARD_SITL_BIN`
  and `MAVGUARD_SITL_PARM` set).
- On a physical Pixhawk 6C (ArduCopter 4.7.3, USB, props off), motor test,
  flight termination, reboot, fence disable, forced arming and a `PARAM_SET`
  of `FENCE_ENABLE=0` were all refused, and a fresh parameter read from the
  Pixhawk showed `FENCE_ENABLE` still at 1. That readback is the point: it
  checks the autopilot, not the guard's own log. Transcripts are in
  `verification/`.

Results, SITL tables and hardware runs: [Verification](docs/REFERENCE.md#verification).

## Repository map

| Path | What it is |
| --- | --- |
| `src/policy.rs` | Pure decision logic. No I/O, no clock, no globals |
| `src/supervisor.rs` | Authority state machine with an injected clock |
| `src/guard.rs` | Ties the parser to supervisor, policy and audit |
| `src/mavlink_v2.rs` | Frame codec: CRC, CRC_EXTRA, signed frames, MAVLink 1 |
| `src/audit.rs`, `src/config.rs` | JSONL audit ring; TOML loading and validation |
| `src/daemon.rs`, `src/transport.rs` | Event loop; serial, TCP and UDP links |
| `config/`, `deploy/` | Outdoor and indoor profiles; hardened systemd unit |
| `examples/bench_guard/` | Stress and latency benchmark, adversarial corpus |
| `tests/` | Loopback, security regression, corpus, property and SITL tests |
| `docs/REFERENCE.md` | Everything this README leaves out |

## License

MIT. See `LICENSE`.
