# mavguard-rs

[![CI](https://github.com/CollinCraig/mavguard-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/CollinCraig/mavguard-rs/actions/workflows/ci.yml)

`mavguard` is a MAVLink safety supervisor. It runs on the companion computer,
owns the serial link to the flight controller, and is the only path by which
companion software can talk to the autopilot. Every frame a companion sends
is parsed, checked against a fixed policy, and then forwarded, rewritten to
fit the limits, or dropped. Telemetry from the autopilot passes back
unmodified.

The supervisor limits the commands experimental autonomy code can send,
blocks changes to protected autopilot settings, and yields control when the
pilot switches out of GUIDED mode.

Target platform: Raspberry Pi 5 (64-bit) wired to a Pixhawk 6C running
ArduCopter, TELEM2 at 921600 baud. Verified in ArduCopter software-in-the-loop
(SITL) and on a physical Holybro Pixhawk 6C running official ArduCopter 4.7.3
over `serial://` (USB-only bench verification, props off). Pi 5 TELEM2 wiring
and flight tests are pending.

## Architecture

```
   untrusted                              trusted
 +-------------------+          +------------------------------------------+
 | companion apps    |   TCP    | mavguard                                 |
 |  autonomy stack   | <------> |                                          |
 |  agent tools      |   UDP    |  transport   one parser per peer,        |
 |  field console    |          |              MAVLink 1 and 2, CRC check  |
 +-------------------+          |      |                                   |
                                |      v                                   |
                                |  supervisor  who has authority right now |
                                |              (watchdog, pilot override)  |
                                |      |                                   |
                                |      v                                   |
                                |  policy      allow / clamp / deny        |
                                |      |                 |                 |
                                |      |                 v                 |
                                |      |           audit ring (JSONL)      |
                                +------|-----------------------------------+
                                       | serial 921600, TCP or UDP
                                       v
                                +-------------------+
                                | flight controller | <---- RC receiver
                                | ArduCopter        |       (pilot)
                                +-------------------+
```

The daemon is a single-threaded tokio runtime. One task owns all supervisor
and policy state, so there are no locks on the data path. Links run as
separate tasks connected by bounded queues. The audit log has its own writer
thread so that storage latency never delays a forwarding decision. There is
no garbage collector and no allocation-heavy path: a decision is a parse, a
handful of comparisons, and at most one re-encode.

| Module | Role |
| --- | --- |
| `src/mavlink_v2.rs` | Frame codec: X.25 CRC, CRC_EXTRA, payload truncation and zero extension, signed frames, MAVLink 1 |
| `src/crc_extra.rs` | Generated message table (ArduPilot dialect, 301 messages) |
| `src/messages.rs` | Typed views of the messages the guard inspects or originates |
| `src/policy.rs` | Pure decision logic. No I/O, no clock, no globals |
| `src/supervisor.rs` | Authority state machine with an injected clock |
| `src/guard.rs` | Ties parser output to supervisor, policy and audit |
| `src/audit.rs` | Bounded, crash-tolerant JSONL ring |
| `src/transport.rs` | `serial://`, `tcp://`, `tcp-listen://`, `udp://`, `udpout://` |
| `src/daemon.rs` | Event loop |

## What it enforces

All limits are in meters, seconds and radians. Altitudes are above home.

**Altitude window.** `min_alt_m` to `max_alt_m`. The vehicle's altitude is
taken only from `GLOBAL_POSITION_INT.relative_alt`. A raw local `z` is never
trusted on its own because ArduCopter measures it from the EKF origin, not
from home: for `MAV_FRAME_LOCAL_NED` targets the current
`LOCAL_POSITION_NED` is used to cancel the origin, and if that message is
missing the target is refused. Position targets outside the window are moved
onto its edge. Vertical velocity is limited so the vehicle cannot cross an
edge within `velocity_horizon_s`. `NAV_TAKEOFF` altitude is clamped into the
window.

**Geofence cylinder.** `max_radius_m` around home. Home comes from
`HOME_POSITION`; until that arrives, the first valid position fix is used. A
position target outside the cylinder is dropped. A velocity that would leave
the cylinder within the look-ahead horizon is scaled down, and on or outside
the boundary only the component pointing back at home is kept.

**Rate limits.** Horizontal speed is scaled as a vector so direction is
preserved. Climb rate, descent rate and yaw rate are clamped individually.

**Frames.** `SET_POSITION_TARGET_LOCAL_NED` in `LOCAL_NED`,
`LOCAL_OFFSET_NED`, `BODY_NED` and `BODY_OFFSET_NED`.
`SET_POSITION_TARGET_GLOBAL_INT` in the relative-altitude frames. AMSL
frames are refused unless `allow_absolute_alt_frames` is set. Terrain frames,
acceleration and force setpoints, partial axis masks and non-finite values
are refused.

**Stale telemetry.** With `require_valid_telemetry` (default), every motion
request is refused when there is no `GLOBAL_POSITION_INT` newer than
`telemetry_timeout_ms`. A limit that cannot be evaluated is treated as
violated.

**Commands.** `COMMAND_LONG` and `COMMAND_INT` are default-deny. Only
commands on the allowlist are forwarded, and only commands the guard knows
how to validate can be put on the allowlist:

| Command | Check |
| --- | --- |
| `NAV_TAKEOFF` | altitude clamped to the window |
| `NAV_LAND`, `NAV_RETURN_TO_LAUNCH` | none |
| `DO_SET_MODE` | custom mode must be in `allowed_modes` |
| `COMPONENT_ARM_DISARM` | forced arm and forced disarm refused |
| `CONDITION_YAW` | rate clamped to `max_yaw_rate_rad_s` |
| `DO_CHANGE_SPEED` | clamped to the rate limits |
| `REQUEST_MESSAGE`, `SET_MESSAGE_INTERVAL`, `GET_HOME_POSITION`, `REQUEST_PROTOCOL_VERSION`, `REQUEST_AUTOPILOT_CAPABILITIES` | the guard's own streams (`HEARTBEAT`, `GLOBAL_POSITION_INT`, `LOCAL_POSITION_NED`) cannot be slowed below 2 Hz or stopped |

A second list can never be allowlisted, whatever the configuration says:
`DO_FENCE_ENABLE`, `DO_SET_SERVO`, `DO_REPEAT_SERVO`, `DO_SET_RELAY`,
`DO_REPEAT_RELAY`, `PREFLIGHT_REBOOT_SHUTDOWN`, `PREFLIGHT_CALIBRATION`,
`PREFLIGHT_STORAGE`, `DO_SET_HOME`, `DO_FLIGHTTERMINATION`,
`DO_MOTOR_TEST`, `MISSION_START`, `DO_PARACHUTE`, `DO_GRIPPER`,
`FLASH_BOOTLOADER` and the rest of `BLOCKED_COMMANDS` in `src/policy.rs`.
Listing one of them in the configuration is a startup error.

Every denied command produces an audit record and a synthesized
`COMMAND_ACK` with `MAV_RESULT_DENIED`, sent only to the client that asked,
so companion software sees a normal protocol-level refusal instead of a
timeout.

**Parameters.** `PARAM_SET` is refused unless `allow_param_set` is true, and
then only for names in `param_allowlist` if that list is not empty. A refusal
produces an audit record and a `STATUSTEXT` warning to the client.

**Everything else.** Messages from a companion to the autopilot are
default-deny: heartbeats, the inspected messages above, and the ids in
`passthrough_msg_ids` are forwarded. Mission upload, `SET_MODE`,
`RC_CHANNELS_OVERRIDE`, `MANUAL_CONTROL`, `SET_ATTITUDE_TARGET`,
`FILE_TRANSFER_PROTOCOL` and similar can never be put on the passthrough
list. A companion frame that claims the autopilot's or the guard's own
system and component id is dropped, as is any frame whose message id is not
in the dialect table (its checksum cannot be verified).

### Companion heartbeat watchdog

The companion must send `HEARTBEAT`. If none arrives for
`companion_heartbeat_timeout_ms` (default 500) while the vehicle is armed in
GUIDED, the guard:

1. sends a zero-velocity `SET_POSITION_TARGET_LOCAL_NED`,
2. sends `DO_SET_MODE` to `watchdog_fallback_mode` (default 5, LOITER), and
   repeats both every `retry_interval_ms` until the autopilot reports the new
   mode,
3. writes `WATCHDOG_TRIP` to the audit log and blocks companion control.

The block is latched. A heartbeat that comes back does not restore control:
the vehicle has to leave GUIDED and be put back into GUIDED (by the pilot or
a ground station) while the companion is alive. On the ground, a silent
companion does not trigger a mode change, but its commands are refused until
it heartbeats again.

### Pilot override

The guard follows the autopilot's `HEARTBEAT`, accepted only from the
configured vehicle system id and component 1. The moment that heartbeat
shows a mode other than GUIDED, the guard enters `YIELDED_TO_PILOT`, writes
`PILOT_OVERRIDE`, drops every companion setpoint and answers every control
command with `MAV_RESULT_DENIED`, including `DO_SET_MODE` back to GUIDED. A
companion cannot take control back. Only a mode change to GUIDED made
somewhere else returns it. Read-only requests keep working throughout.

Detection is bounded by the heartbeat interval the guard requests from the
autopilot (`heartbeat_rate_hz`, default 5 Hz, so 200 ms worst case).

### Supervisor states

The guard's own 1 Hz `HEARTBEAT` (component 194) carries the state in
`custom_mode`, and each transition is announced to companions as
`STATUSTEXT`.

| `custom_mode` | State | Companion control |
| --- | --- | --- |
| 0 | `AWAITING_VEHICLE` | blocked: no autopilot heartbeat yet, or it stopped |
| 1 | `ACTIVE` | allowed, within policy |
| 2 | `YIELDED_TO_PILOT` | blocked until the vehicle is back in GUIDED |
| 3 | `WATCHDOG_TRIPPED` | blocked until the vehicle leaves and re-enters GUIDED |

## Scope and limits

Read this before trusting the envelope.

- mavguard filters commands. It does not fly the vehicle. If the autopilot
  overshoots a commanded stop, the vehicle overshoots: in the SITL flight
  below the vehicle came to rest 0.69 m beyond a 40 m cylinder after
  approaching it at 3 m/s. Size the envelope with margin, and keep the
  autopilot's own fence and failsafes configured. They are the last line, and
  the guard blocks companions from turning them off.
- Position targets are bounded in space, not in speed. The autopilot flies to
  a position target at its own waypoint speed (8.9 m/s in the SITL flight
  below, with a 3 m/s velocity limit configured). Set the autopilot's
  waypoint speed parameters at or below your limits, or set
  `allow_position_targets = false` to accept velocity setpoints only.
- The pilot must be able to change mode. Override detection relies on the
  autopilot's heartbeat, so an RC receiver (or ground station) with a
  mode switch that reaches the autopilot directly is required.
- It protects one link. Anything that reaches the autopilot by another route
  (a second telemetry port, USB) is outside its control. Wire the companion
  to the autopilot only through mavguard.
- If mavguard itself stops, the companion is cut off and the autopilot keeps
  flying its last GUIDED target. ArduCopter stops a velocity target after its
  own 3 second timeout. Position targets persist. Configure the autopilot's
  GCS failsafe if that matters for your operation.
- MAVLink 2 signing is passed through, not validated. A signed companion
  frame that has to be rewritten is re-emitted unsigned.
- Mode numbers in the defaults are ArduCopter's. Other vehicle types need
  `guided_mode`, `watchdog_fallback_mode` and `allowed_modes` changed.
- This software has been tested against ArduCopter SITL, not flown on
  hardware by its tests. Treat it as one layer, test it on your airframe
  with props off first, and keep a pilot on the sticks.

## Build and run

A recent stable Rust toolchain (developed and tested with 1.100.1).

```
cargo build --release
./target/release/mavguard --config config/x500_v2.toml --check
./target/release/mavguard --config config/x500_v2.toml
```

```
mavguard --config <FILE> [--check] [--log-level <LEVEL>]

    -c, --config <FILE>      TOML configuration file
        --check              Validate the configuration, print a summary, exit
        --log-level <LEVEL>  error, warn, info or debug (overrides the file)
    -V, --version            Print the version
    -h, --help               Print this help

Exit status: 0 clean shutdown or successful --check, 1 runtime failure,
2 usage or configuration error.
```

Operational logs go to stderr (with journald priority prefixes under
systemd). Decisions go to the audit ring. `SIGTERM` and `SIGINT` shut down
cleanly and flush the ring.

## Configuration

`config/x500_v2.toml` is a complete, commented example. Unknown keys are an
error, so a typo cannot silently disable a limit. The seven limits have no
defaults and must be written out.

### `[link]`

| Key | Meaning |
| --- | --- |
| `fc` | Flight controller endpoint |
| `companion` | List of endpoints companions connect to |

Endpoint forms:

| URL | Behavior |
| --- | --- |
| `serial:///dev/ttyAMA0:921600` | Serial port, 8N1. Baud defaults to 921600. Reopened if the device disappears |
| `tcp://host:port` | TCP client with reconnect and backoff |
| `tcp-listen://host:port` | TCP server, up to 8 clients, each with its own parser. A client that stops reading is disconnected |
| `udp://host:port` | UDP bound to that address. Peers are learned from their first datagram and forgotten after 30 s of silence |
| `udpout://host:port` | UDP sent to a fixed remote |

Bind companion endpoints to loopback unless you have a reason not to.
mavguard does not authenticate clients.

### `[identity]`

| Key | Default | Meaning |
| --- | --- | --- |
| `vehicle_sysid` | 1 | Autopilot system id |
| `vehicle_compid` | 1 | Autopilot component id |
| `guard_sysid` | 1 | System id mavguard uses for frames it originates |
| `guard_compid` | 194 | Component id for the same |
| `emit_heartbeat` | true | Send the 1 Hz state heartbeat |

### `[limits]`

| Key | Default | Meaning |
| --- | --- | --- |
| `min_alt_m` | required | Floor above home |
| `max_alt_m` | required | Ceiling above home |
| `max_radius_m` | required | Geofence cylinder radius around home |
| `max_horiz_speed_mps` | required | Horizontal speed limit |
| `max_climb_rate_mps` | required | Climb rate limit |
| `max_descent_rate_mps` | required | Descent rate limit |
| `max_yaw_rate_rad_s` | required | Yaw rate limit |
| `require_valid_telemetry` | true | Refuse motion without a fresh position |
| `telemetry_timeout_ms` | 1500 | Age at which telemetry is stale |
| `allow_absolute_alt_frames` | false | Accept AMSL frames, converted through home altitude |
| `allow_position_targets` | true | Accept position targets at all |
| `velocity_horizon_s` | 1.0 | Look-ahead for slowing near a limit |

### `[commands]`

| Key | Default | Meaning |
| --- | --- | --- |
| `allow` | takeoff, land, RTL, set mode, yaw, request message, message interval | Allowlisted commands, by name or number. Arming is not in the default |
| `allowed_modes` | `[4, 5, 6, 9, 17]` | Modes `DO_SET_MODE` may select (GUIDED, LOITER, RTL, LAND, BRAKE) |
| `allow_param_set` | false | Forward `PARAM_SET` |
| `param_allowlist` | `[]` | If not empty, the only parameters `PARAM_SET` may touch |
| `passthrough_msg_ids` | `[4, 20, 21, 40, 43, 47, 51, 66, 111]` | Message ids forwarded without inspection (ping, parameter and mission read, stream requests, timesync) |

### `[watchdog]`

| Key | Default | Meaning |
| --- | --- | --- |
| `companion_heartbeat_timeout_ms` | 500 | Silence that trips the watchdog |
| `watchdog_fallback_mode` | 5 | Mode commanded on a trip |
| `retry_interval_ms` | 1000 | Repeat interval until the mode change is confirmed |
| `guided_mode` | 4 | The mode in which companions have authority |
| `vehicle_heartbeat_timeout_ms` | 3000 | Autopilot silence that returns the guard to `AWAITING_VEHICLE` |
| `companion_sysid`, `companion_compid` | any | Restrict which heartbeat counts as the companion |

### `[telemetry]`

| Key | Default | Meaning |
| --- | --- | --- |
| `request_streams` | true | Ask the autopilot for the messages the guard needs |
| `position_rate_hz` | 10 | `GLOBAL_POSITION_INT` and `LOCAL_POSITION_NED` rate |
| `heartbeat_rate_hz` | 5 | Autopilot `HEARTBEAT` rate. Bounds pilot override detection |

### `[audit]`

| Key | Default | Meaning |
| --- | --- | --- |
| `dir` | required | Directory for the ring |
| `max_file_bytes` | 8388608 | Size at which the active file rotates |
| `max_files` | 4 | Files kept, so disk use is bounded by the product |
| `sync_interval_ms` | 1000 | `fdatasync` cadence for `ALLOWED` and `CLAMPED` records |
| `coalesce_window_ms` | 1000 | Identical high-rate records are folded into one per window |
| `log_allowed` | true | Record forwarded requests |
| `stats_interval_s` | 60 | Periodic counters record, 0 to disable |

### `[log]`

`level`: `error`, `warn`, `info` (default) or `debug`.

## Audit log

One JSON object per line in `mavguard-audit.jsonl`, rotated to
`mavguard-audit.1.jsonl` and so on.

```json
{"seq":11,"ts":"2026-12-08T06:18:17.580Z","mono_ms":44969,"event":"CLAMPED","state":"ACTIVE","msg":"COMMAND_LONG","msgid":76,"src_sys":1,"src_comp":191,"command":22,"command_name":"NAV_TAKEOFF","reason":"max_alt_m","detail":{"clamps":[{"applied":10.0,"field":"param7","limit":"max_alt_m","requested":50.0}]}}
```

| Field | Meaning |
| --- | --- |
| `seq` | Monotonic sequence number, continued across restarts. A gap means lost records |
| `ts` | UTC wall clock, RFC 3339, milliseconds |
| `mono_ms` | Milliseconds since the daemon started, unaffected by clock steps |
| `event` | `ALLOWED`, `CLAMPED`, `DENIED`, `WATCHDOG_TRIP`, `PILOT_OVERRIDE`, `SYSTEM` |
| `state` | Supervisor state when the event was recorded. Absent on summary records |
| `msg`, `msgid`, `src_sys`, `src_comp` | The frame that caused it |
| `command`, `command_name` | For command messages |
| `reason` | Stable machine-readable code, for example `geofence_radius` |
| `suppressed` | Number of further identical events folded into this record |
| `detail` | Event-specific values: requested and applied values for clamps, mode names, latencies |

High-rate identical events (a 10 Hz setpoint stream being clamped the same
way) are written once per `coalesce_window_ms` with a `suppressed` count.
When such a burst ends, the count still pending is written as a summary
record marked `"coalesced_tail": true`. The sum of `1 + suppressed` over the
records of an event class therefore equals the number of decisions made,
which the SITL test checks against the daemon's own counters.

Durability: `DENIED`, `WATCHDOG_TRIP`, `PILOT_OVERRIDE` and `SYSTEM` records
are synced to storage as they are written. `ALLOWED` and `CLAMPED` records
are synced on a timer. Records are appended whole. On startup a torn final
line left by a power cut is repaired and the sequence resumes from the last
complete record. If the writer cannot keep up, records are dropped rather
than delaying a decision, and the number dropped is itself recorded.

## Deployment on a Raspberry Pi 5

### Cross-compiling for ARM64

A static binary needs no cross C toolchain, only the Rust target and the
linker that ships with Rust:

```
rustup target add aarch64-unknown-linux-musl
RUSTFLAGS="-C linker=rust-lld" \
    cargo build --release --target aarch64-unknown-linux-musl
```

The result is `target/aarch64-unknown-linux-musl/release/mavguard`.

For a glibc build, install a cross linker and point cargo at it:

```
sudo apt install gcc-aarch64-linux-gnu
rustup target add aarch64-unknown-linux-gnu
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
    cargo build --release --target aarch64-unknown-linux-gnu
```

Building on the Pi itself with `cargo build --release` also works. The
serial backend is built without libudev, so there are no system library
dependencies either way.

### Wiring and autopilot setup

- Pixhawk 6C TELEM2 to the Pi's GPIO 14 and 15 UART: TX to RX, RX to TX,
  ground to ground. Do not connect the 5 V pin.
- On the Pi, enable the UART (`dtparam=uart0=on` in
  `/boot/firmware/config.txt`) and remove the serial console from
  `cmdline.txt`. The port appears as `/dev/ttyAMA0`.
- On the autopilot: `SERIAL2_PROTOCOL = 2` (MAVLink 2) and
  `SERIAL2_BAUD = 921`.
- Keep the RC receiver, and a mode switch with GUIDED and at least one
  manual mode on it, connected to the autopilot.

### systemd

`deploy/mavguard.service` runs the daemon as an unprivileged user with no
capabilities, a read-only filesystem apart from `/var/log/mavguard`, device
access limited to the autopilot UART, and network access limited to
loopback. Installation steps are in the header of that file:

```
sudo install -m 0755 mavguard /usr/local/bin/mavguard
sudo useradd --system --no-create-home --shell /usr/sbin/nologin --groups dialout mavguard
sudo install -d -m 0755 /etc/mavguard
sudo install -m 0644 config/x500_v2.toml /etc/mavguard/mavguard.toml
sudo install -m 0644 deploy/mavguard.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now mavguard
journalctl -u mavguard -f
```

The unit validates the configuration before each start and restarts the
daemon one second after any exit. Point companion software at
`tcp://127.0.0.1:5770` or `udp://127.0.0.1:14550` instead of the serial
port.

## Verification

All results below are from real runs on x86-64 Linux (Ubuntu 22.04) with
Rust 1.100.1.

```
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test
```

| Check | Result |
| --- | --- |
| `cargo fmt --all --check` | pass |
| `cargo clippy --workspace --all-targets -- -D warnings` | pass, 0 warnings |
| `cargo test` | 194 passed, 0 failed: 184 unit tests and 10 loopback tests that run the daemon over real TCP and UDP sockets |
| `cargo test --test sitl_live -- --ignored` | 1 passed: 32 of 32 checks against live ArduCopter SITL |
| `cargo build --release` | 1,225,192 byte stripped binary (x86-64, glibc) |
| ARM64 cross build (musl, static) | 1,156,168 byte stripped binary. Built, not executed: no ARM64 machine or emulator was available |

The unit tests cover the codec against pymavlink reference frames (CRC,
CRC_EXTRA, truncation, zero extension, signing, MAVLink 1, resynchronization
after garbage), every policy rule and clamp, every denial path with its
`COMMAND_ACK`, the watchdog and pilot override state machine, configuration
validation, and audit ring rotation, torn-line repair and sequence resume.

### Live ArduCopter SITL flight

`tests/sitl_live.rs` starts a real ArduCopter SITL binary and the real
`mavguard` binary, connects a companion client through mavguard, and connects
a second client straight to another SITL serial port to play the pilot and to
read back what the autopilot actually did. It is ignored by default because
it needs an ArduPilot build:

```
MAVGUARD_SITL_BIN=/path/to/ardupilot/build/sitl/bin/arducopter \
MAVGUARD_SITL_PARM=/path/to/ardupilot/Tools/autotest/default_params/copter.parm \
    cargo test --test sitl_live -- --ignored --nocapture
```

`MAVGUARD_SITL_DIR` sets the scratch directory (default: a
`mavguard-sitl-test` directory under the system temp directory) and
`MAVGUARD_SITL_INSTANCE` the SITL instance number (default 7). Nothing is
written inside the repository, and the SITL process is killed when the test
ends.

Results of the run recorded for this README: ArduCopter V4.8.0-dev SITL,
quad frame, real-time (speedup 1), default parameters. mavguard limits:
altitude 2 m to 10 m, radius 40 m, 3 m/s horizontal, 2 m/s climb, 1.5 m/s
descent, watchdog 500 ms. The flight lasted 113 s from takeoff to touchdown.

Clamps and denials, measured at the autopilot:

| Companion request | What ArduCopter received and did |
| --- | --- |
| Arm while the vehicle is in STABILIZE | `COMMAND_ACK` DENIED, vehicle stayed disarmed |
| `NAV_TAKEOFF` to 50 m | climbed to 10.01 m and held 9.99 m |
| 25 m/s north for 18 s | guided velocity target 3.00 m/s, ground speed peak 3.03 m/s |
| the same, on reaching the cylinder | commanded speed faded to 0.00 m/s, vehicle stopped 40.69 m from home (radius 40 m) |
| 8 m/s climb at the ceiling | climb target 0.01 m/s, altitude peak 10.00 m |
| 8 m/s descent for 10 s | descent target 1.50 m/s, sink rate peak 1.57 m/s, lowest altitude 1.97 m |
| Global target at 120 m altitude | autopilot target 10.00 m above home, altitude peak 10.02 m |
| Local target 100 m straight up | autopilot target 10.00 m above home, altitude peak 10.02 m |
| Local target 500 m away, and an AMSL-frame target | guided target unchanged (moved 0.00 m), vehicle stayed within 0.42 m |
| `DO_FENCE_ENABLE`, `DO_SET_SERVO`, `DO_SET_RELAY`, `PREFLIGHT_REBOOT_SHUTDOWN` (`COMMAND_LONG`), `DO_FENCE_ENABLE` (`COMMAND_INT`) | `COMMAND_ACK` DENIED within 0.4 to 0.5 ms each |
| `PARAM_SET FS_THR_ENABLE 0`, `PARAM_SET FENCE_ENABLE 1` | `STATUSTEXT` "mavguard: PARAM_SET ... denied" |
| state read back from the autopilot afterwards | `FENCE_ENABLE` 0, fence status bit off, `FS_THR_ENABLE` 1, servo 10 output 0, armed, GUIDED: all unchanged |
| `CONDITION_YAW`, `REQUEST_MESSAGE` | accepted and executed by ArduCopter |

Positive control: the same servo, parameter and fence requests sent to the
autopilot on the port that bypasses mavguard took effect (servo 10 output 0
to 1900, `FS_THR_ENABLE` 1 to 0, fence status bit on), so the read-backs
above would have shown a leak.

Watchdog (companion heartbeat stopped while flying at 1.98 m/s in GUIDED):

| Measurement | Value |
| --- | --- |
| last companion heartbeat to mavguard trip notice | 509.8 ms (timeout 500 ms, 10 ms tick) |
| last companion heartbeat to ArduCopter `HEARTBEAT.custom_mode` 4 -> 5 | 511.9 ms |
| mavguard's own measure, trip to mode confirmed (audit record) | 2 ms |
| ground speed 4 s later | 0.03 m/s, altitude unchanged, still armed, in LOITER |
| companion heartbeat resumed, then `CONDITION_YAW` and `DO_SET_MODE` GUIDED | both DENIED, vehicle stayed in LOITER |
| pilot re-selects GUIDED | control restored 0.2 ms after the GUIDED heartbeat |

Pilot override (pilot link switches ArduCopter to ALT_HOLD mid-flight):

| Measurement | Value |
| --- | --- |
| mode switch request to mavguard yield notice | 1.4 ms |
| yield notice relative to the ALT_HOLD heartbeat on the pilot link | 0.3 ms |
| `DO_SET_MODE` GUIDED, `NAV_TAKEOFF`, `CONDITION_YAW`, `NAV_LAND` while yielded | all DENIED |
| setpoints streamed at 10 Hz while yielded | none reached the autopilot |
| pilot changes to LOITER, companion asks for GUIDED again | DENIED |
| pilot re-selects GUIDED | control restored, companion velocity target accepted |

The pilot-link heartbeat was requested at 10 Hz for this test, so the yield
figures show mavguard reacting on the first heartbeat that carried the new
mode. With the default 5 Hz the worst case is 200 ms plus one 10 ms tick.

Wire compatibility:

| Measurement | Value |
| --- | --- |
| ArduCopter frames decoded inside mavguard | 4607, 0 checksum errors, 0 unknown message ids |
| non-MAVLink bytes discarded on the autopilot link | 164: ArduPilot's boot banner on its console port |
| frames received by the companion through mavguard | 4691, 0 checksum errors |
| frames received on the direct pilot link | 8097, 0 checksum errors |

Audit ring for the flight: 93 records, sequence 1 to 93 with no gaps.

| Event | Records | Decisions represented |
| --- | --- | --- |
| `ALLOWED` | 11 | 55 |
| `CLAMPED` | 39 | 324 |
| `DENIED` | 24 | 60 |
| `WATCHDOG_TRIP` | 1 | 1 |
| `PILOT_OVERRIDE` | 2 | 2 (ALT_HOLD by the pilot, LAND at the companion's own request) |
| `SYSTEM` | 16 | 16 |

The decision totals equal the daemon's own counters at shutdown (55
allowed, 324 clamped, 60 denied). Clamps by first limit hit: 180 horizontal
speed, 100 descent rate, 40 climb rate, 3 altitude ceiling, 1 yaw rate.
Denials: 44 yielded to pilot, 7 watchdog tripped, 5 dangerous command, 2
`PARAM_SET`, 1 geofence radius, 1 AMSL frame.

One thing this flight shows that is easy to miss: on the global position
target the vehicle transited at 8.92 m/s. That is the autopilot's waypoint
speed, not a companion velocity command, and it is why
`allow_position_targets` exists. See "Scope and limits".

### Physical Holybro Pixhawk 6C USB bench run (2026-12-14)

Transcript: `verification/hw_bench_pixhawk6c_20261214.txt`.

`mavguard` ran on `serial://COM5:115200` directly in front of a bare physical
Holybro Pixhawk 6C running official `ArduCopter 4.7.3-official (d9c5097c)` (USB
power only, zero motors, zero propellers, zero battery) with an untrusted
companion client connected over `tcp://127.0.0.1:15770`:

- **Unmodified telemetry passthrough:** 33 live `HEARTBEAT` frames, 106 live
  `ATTITUDE` frames, `AUTOPILOT_VERSION`, `SYS_STATUS`, and `NAMED_VALUE_FLOAT`
  from the autopilot's Lua battery guard passed through with `0` CRC errors and
  `0` junk bytes.
- **Fail-closed enforcement (6 of 6 denied, 2 read-only allowed):**
  `DO_MOTOR_TEST`, `DO_FLIGHTTERMINATION`, `PREFLIGHT_REBOOT_SHUTDOWN`,
  `DO_FENCE_ENABLE(0)`, and forced `COMPONENT_ARM_DISARM` each received a
  synthesized `COMMAND_ACK` with `MAV_RESULT_DENIED` (2) in under 1 ms;
  `PARAM_SET FENCE_ENABLE=0` was refused with a `STATUSTEXT` warning and
  verified unchanged (`1.0`) by live readback from the Pixhawk 6C; the
  autopilot stayed live without rebooting.

### Native ARM64 Raspberry Pi 5 <-> Pixhawk 6C bench run (2026-12-14)

Transcript: `verification/hw_bench_pi5_pixhawk6c_20261214.txt`.

`mavguard` was built natively on a Raspberry Pi 5 (8 GB, Debian 13 trixie
aarch64, `rustc 1.85.1`, 1.2 MiB stripped LTO binary, 184/184 library tests
passing in 0.28 s) and run on `serial:///dev/ttyACM0:115200` against the
physical Holybro Pixhawk 6C (`3162:0053`, `ArduCopter 4.7.3-official d9c5097c`):

- **Live telemetry:** 350 FC frames (`0` CRC errors, `0` dropped frames), 30
  autopilot heartbeats, 5 mavguard heartbeats, `AUTOPILOT_VERSION`, and live
  Lua `NAMED_VALUE_FLOAT` (`SBG_PCT`, `SBG_VREST`, `SBG_LOAD`).
- **Fail-closed enforcement (6 of 6 denied):** identical `MAV_RESULT_DENIED`
  enforcement across all 5 dangerous commands plus `PARAM_SET FENCE_ENABLE=0`
  refused with `STATUSTEXT` and `FENCE_ENABLE=1.0` verified unchanged on live
  Pixhawk 6C readback. `TELEM2` UART link (`serial:///dev/ttyAMA0:921600`) will
  be verified once the custom X500 carrier PCB is assembled.

## MAVLink notes

- `MAV_RESULT_DENIED` is 2 in the MAVLink common dialect. The value 4 is
  `MAV_RESULT_FAILED`. mavguard sends 2, and the encoding is pinned by a
  reference vector from pymavlink in `src/messages.rs`.
- Synthesized `COMMAND_ACK` frames carry the system and component id the
  command was addressed to and name the requester in `target_system` and
  `target_component`, so clients that match acknowledgements by source
  accept them.
- Frames from the autopilot are forwarded as the exact bytes received,
  including messages the guard does not know and signed frames.
- A companion frame that is forwarded unchanged is forwarded as the exact
  bytes received. A clamped frame is re-encoded with the sender's sequence
  number, system id and component id.

## Development

```
tools/gen_crc_extra.py     regenerate src/crc_extra.rs from pymavlink
scripts/check_repo.sh      pre-commit gate: no em dashes, machine paths,
                           private addresses, credentials or artifacts
```

The policy engine and the supervisor are deterministic and take time as an
argument, so their tests need no sleeps. `tests/loopback.rs` runs the whole
daemon over real sockets against a scripted autopilot.

## License

MIT. See `LICENSE`.
