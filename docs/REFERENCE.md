# mavguard-rs reference

The details behind the [README](../README.md): every limit, configuration key,
audit field, deployment step and recorded test result.

- [Benchmark results](#benchmark-results)
- [Architecture](#architecture)
- [What it enforces](#what-it-enforces)
- [Scope and limits](#scope-and-limits)
- [Command line](#command-line)
- [Configuration](#configuration)
- [Audit log](#audit-log)
- [Deployment on a Raspberry Pi 5](#deployment-on-a-raspberry-pi-5)
- [Verification](#verification)
- [MAVLink notes](#mavlink-notes)
- [Development](#development)

## Benchmark results

```
cargo run --release --example bench_guard
```

This builds the benchmark in `examples/bench_guard/` and runs it on your
machine. It needs no hardware, simulator or extra dependency, loads the
shipped `config/x500_v2.toml`, and exits with status 1 if any check fails.
Add `-- --quick` for a run of a few seconds.

The numbers below are from four full runs on 2026-12-16, on a desktop (AMD
Ryzen 9 5900X, Windows 11, Rust 1.100.1) that was also running other work.
Each range is the lowest and highest of the four runs. Transcript:
`verification/bench_guard_20261216_windows.txt`.

| Measurement | Result |
| --- | --- |
| 4 MiB of `0xFE` (MAVLink 1 start byte) through the parser | 36.7 to 51.5 ms (78 to 109 MiB/s), 0 frames, 0 checksums computed |
| 4 MiB of `0xFD` (MAVLink 2 start byte) through the parser | 6.9 to 14.0 ms (286 to 583 MiB/s), 0 frames, 0 checksums computed |
| In-limit setpoint, forwarded unchanged | p50 0.3 to 0.5 µs, p99 0.6 to 1.1 µs |
| Over-limit setpoint, clamped and re-encoded | p50 0.5 to 0.8 µs, p99 1.2 to 2.5 µs |
| Blocked command, refused with `COMMAND_ACK` | p50 0.4 to 0.7 µs, p99 1.2 to 1.6 µs |
| Valid setpoint through the daemon, companion socket to flight controller socket over loopback TCP | p50 107.8 to 114.5 µs, p99 250.4 to 274.4 µs, 0 of 40,000 lost |

The three in-process rows time one frame from raw bytes to output bytes
(parser, supervisor, policy, re-encoding), 200,000 frames per run. They
exclude sockets. Audit records are built and then dropped by `NullSink`, so
no audit writer runs and nothing touches the disk. The loopback row runs the
real daemon on its own thread, also with `NullSink` in place of the shipped
binary's audit writer thread and JSONL file. Nearly all of its time is the
operating system's TCP stack and thread wakeups; the guard's own work is the
sub-microsecond figure above. None of these rows include audit disk I/O.

Adversarial corpus: the guard holds a vehicle armed in GUIDED at 10 m, and
every attack frame is followed by one valid frame. The counts were the same
in all four runs:

| Attack, 10,000 frames each | Reached the autopilot | Guard action |
| --- | --- | --- |
| Frame claims the autopilot's or the guard's own id | 0 | dropped |
| Heartbeat posing as the ground station | 0 | withheld |
| Position target 110 m to 5 km out, fence at 100 m (see note) | 0 | dropped |
| Velocity or yaw rate over a limit | 0 over the limit | clamped |
| `PARAM_SET` to `FENCE_ENABLE`, `FS_THR_ENABLE` and other names | 0 | refused with `STATUSTEXT` |
| Blocked, unlisted or forced command | 0 | refused with `COMMAND_ACK` DENIED |
| RC override, `SET_MODE`, mission upload, `GPS_INPUT`, unknown ids | 0 | dropped |
| Setpoint or command for another system or component | 0 | dropped, or `COMMAND_ACK` DENIED |
| Take control back after the pilot chose LOITER | 0 | refused |

Note: these runs used the shipped configuration of that day, with a 100 m
cylinder. The shipped cylinder is now 45 m, inside the autopilot fence, and
the corpus places its geofence attacks 10 m past the configured radius out to
5 km and its valid position targets inside 90 % of it, so the same checks
hold at any radius.

All 80,000 valid frames between the attacks reached the flight controller
byte for byte, and every refusal carried its expected audit reason. The
corpus sets `coalesce_window_ms` to 0 (the shipped file folds identical
records for 1 s) so that each refusal's reason is checked one to one;
decisions do not depend on that setting. While the
guard was yielded to the pilot, 0 of 10,000 valid setpoints got through, and
control came back when the pilot selected GUIDED. `cargo test` runs the same
corpus (`tests/adversarial_corpus.rs`), plus a negative control that weakens
the guard and checks that the harness reports the breaches. All of this is
software on one desktop, not flight data. Method and limits are in
"Benchmark and adversarial corpus" under "Verification".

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
from home: for `MAV_FRAME_LOCAL_NED` targets a
`LOCAL_POSITION_NED` is used to cancel the origin, and if that message is
missing the target is refused. The two messages must describe the same
moment. The guard uses the newest pair whose autopilot timestamps, and whose
arrival, are at most 100 ms apart, so the origin is off by no more than the
vehicle moves in that time (0.3 m at 3 m/s). Without such a pair inside
`telemetry_timeout_ms` the target is refused with
`position_telemetry_mismatched`. At the default 10 Hz the streams normally
overlap that closely; at a lower `position_rate_hz` they may not, and
`LOCAL_NED` position targets can then be refused. When home moves, the pair is
void and the target is refused until a global and a local position have both
arrived anew. A new `HOME_POSITION`, an arming, or a `GLOBAL_POSITION_INT` whose
two altitudes place home more than 0.1 m higher or lower than known all count as
a move. A `GLOBAL_POSITION_INT` that arrives late, with an older autopilot
timestamp than the one held, is ignored until that one is older than
`telemetry_timeout_ms`; after that, any timestamp is accepted, because a
restarted autopilot counts from zero. Position targets outside the
window are moved onto its edge. Vertical velocity is limited so the vehicle
cannot cross an edge within `velocity_horizon_s`. `NAV_TAKEOFF` altitude is
clamped into the window.

`velocity_horizon_s` defaults to 3 seconds, ArduCopter's default
`GUID_TIMEOUT`. A velocity setpoint is checked when it arrives, and the
autopilot keeps flying the last one for `GUID_TIMEOUT` if the companion then
stops sending setpoints while still heartbeating. With the look-ahead at
least as long as that timeout, the last setpoint the guard let through cannot
carry the vehicle across a limit. If you raise `GUID_TIMEOUT` on the
autopilot, raise `velocity_horizon_s` with it.

**Geofence cylinder.** `max_radius_m` around home. Home comes from
`HOME_POSITION`; until that arrives, the first valid position fix is used,
and that fallback is latched again only when the guard sees the vehicle arm.
A vehicle that is already armed when the guard first sees it, or that arms
while its heartbeat is missing, keeps the earlier fallback and the guard asks
the autopilot for `HOME_POSITION` (with `request_streams`, the default); a
heartbeat gap in flight never moves home
to the current position. A position target outside the cylinder is dropped.
A velocity that would leave the cylinder within the look-ahead horizon is
scaled down. On or outside the boundary only the component pointing back at
home is kept, and its speed is capped so the look-ahead ends no farther than
the far edge of the cylinder: an inbound setpoint cannot carry the vehicle
through the fence and out the other side.

**Position plus velocity.** ArduCopter does not stop at the target of such a
setpoint: it moves the target at the velocity for `GUID_TIMEOUT` and then holds
it there. The look-ahead is therefore applied from the target as well as from
the vehicle.

**Rate limits.** Horizontal speed is scaled as a vector so direction is
preserved. Climb rate, descent rate and yaw rate are clamped individually.

**Frames.** `SET_POSITION_TARGET_LOCAL_NED` in `LOCAL_NED`,
`LOCAL_OFFSET_NED`, `BODY_NED` and `BODY_OFFSET_NED`.
`SET_POSITION_TARGET_GLOBAL_INT` in the relative-altitude frames. AMSL
frames are refused unless `allow_absolute_alt_frames` is set. They are converted
through the altitude of home, which comes from `HOME_POSITION` and follows
`GLOBAL_POSITION_INT` when that places home more than 0.1 m higher or lower; its
horizontal position stays as it was. Terrain frames,
acceleration and force setpoints, partial axis masks and non-finite values
are refused.

**Stale telemetry.** With `require_valid_telemetry` (default), every setpoint
and takeoff request is refused when there is no `GLOBAL_POSITION_INT` newer than
`telemetry_timeout_ms`. With it set to false, position targets that need the
vehicle's position are still refused, but velocity setpoints are forwarded
without one: the speed and yaw rate limits apply, the altitude window and the
geofence do not, because there is nothing to check them against.

**Commands.** `COMMAND_LONG` and `COMMAND_INT` are default-deny. Only
commands on the allowlist are forwarded, and only commands the guard knows
how to validate can be put on the allowlist:

| Command | Check |
| --- | --- |
| `NAV_TAKEOFF` | altitude clamped to the window |
| `NAV_LAND`, `NAV_RETURN_TO_LAUNCH` | none |
| `DO_SET_MODE` | custom mode must be in `allowed_modes`, which can never contain `guided_mode` |
| `COMPONENT_ARM_DISARM` | forced arm and forced disarm refused. Arming (param1 1) is refused with `arm_not_allowed` unless `allow_arm` is true, so with the default only a normal disarm is forwarded |
| `CONDITION_YAW` | rate clamped to `max_yaw_rate_rad_s`. Rate 0, or one so small that ArduPilot takes it for 0 and uses its default slew rate, is replaced with the limit. Negative rates are refused. A limit that would itself be taken for 0 is a startup error |
| `DO_CHANGE_SPEED` | clamped to the rate limits |
| `REQUEST_MESSAGE`, `SET_MESSAGE_INTERVAL`, `GET_HOME_POSITION`, `REQUEST_PROTOCOL_VERSION`, `REQUEST_AUTOPILOT_CAPABILITIES` | the guard's own streams (`HEARTBEAT`, `GLOBAL_POSITION_INT`, `LOCAL_POSITION_NED`) cannot be slowed below 2 Hz or below two messages per freshness timeout (`vehicle_state_timeout_ms` for `HEARTBEAT`, `telemetry_timeout_ms` for the positions), stopped or reset to the autopilot's default rate. An interval under 1 µs counts as a reset, because the autopilot truncates it to 0. A companion can change each of them at most once in 5 s, because ArduPilot restarts the interval on every request |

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
`FILE_TRANSFER_PROTOCOL`, `REQUEST_DATA_STREAM` and similar can never be put
on the passthrough list. `REQUEST_DATA_STREAM` is on that list because it can
stop the position and heartbeat streams the guard depends on. Companions set
stream rates with `SET_MESSAGE_INTERVAL`, which is inspected. Should position
telemetry go stale anyway, the guard asks the autopilot for its streams again
on the next tick and then once a second until they are back.

A companion frame that claims the autopilot's or the guard's own system and
component id is dropped, as is any frame whose message id is not in the
dialect table (its checksum cannot be verified).

The never-passthrough list (`NEVER_PASSTHROUGH` in `src/policy.rs`) was
reviewed against the whole dialect table and covers the messages that can
move the vehicle, change its configuration, mission, fence, rally points,
home or failsafe inputs, or feed it sensor and position data: setpoints,
mission and fence items, gimbal and camera control, `GPS_INPUT`, `HIL_*`, vision and mocap positions,
`GLOBAL_POSITION_INT` (a follow-me target), `RADIO_STATUS` (stream
throttling), ADS-B and avoidance reports, Remote ID, actuator commands, log
erase, file transfer, signing setup and firmware updates. A unit test pins the
size of the table, so a new dialect entry has to be reviewed before the tests
pass.

**Addressing.** A setpoint, command or `PARAM_SET` is checked against this
vehicle only if it is addressed to it: `target_system` must be
`vehicle_sysid` and `target_component` must be `vehicle_compid`, or 0 when
`allow_broadcast_component` is set. A setpoint for another system or
component is dropped, and a command for one is refused with
`MAV_RESULT_DENIED`.

**Companion heartbeats.** With `companion_sysid` and `companion_compid` set,
only a heartbeat from that identity feeds the watchdog, and a heartbeat from
any other identity is withheld from the autopilot. The shipped configuration
sets 1/191, which is also `WDG_SYSID`/`WDG_COMPID` of the autopilot-side
`companion_watchdog.lua`, so a second loopback client cannot keep either
watchdog quiet while the autonomy stack is dead. Without them every companion
heartbeat feeds the watchdog. Either way a heartbeat is forwarded to the
autopilot only if it does not claim the ground station's identity: a
heartbeat from system `gcs_sysid` (255, ArduPilot's default `SYSID_MYGCS`) or
with type `MAV_TYPE_GCS` is withheld, because it could keep the autopilot's
GCS failsafe quiet. A withheld heartbeat from the pinned identity still feeds
the watchdog. Each withheld identity (up to 16) is written to the audit log
once.

### Companion heartbeat watchdog

The companion must send `HEARTBEAT`. If none arrives for
`companion_heartbeat_timeout_ms` (default 500) while the vehicle is armed in
GUIDED, the guard trips. A heartbeat that arrives after the deadline but
before the guard's next 10 ms tick does not undo that. The guard then:

1. sends a zero-velocity `SET_POSITION_TARGET_LOCAL_NED` at once.
   ArduCopter 4.7 acts on it only in a guided mode (GUIDED, GUIDED_NOGPS,
   or AUTO running a guided leg) and ignores it in every other mode, so it
   can stop a vehicle still flying the dead companion's last target but
   cannot disturb a mode the pilot has chosen, even if the guard has not
   seen that switch yet,
2. sends `DO_SET_MODE` to `watchdog_fallback_mode` (default 5, LOITER) once
   an autopilot heartbeat no older than `vehicle_state_timeout_ms` (default
   500) shows GUIDED. If the newest heartbeat is older at the trip, only the
   setpoint goes out, announced as `WATCHDOG TRIP -> stop, mode held` and
   audited with `mode_sent: false`. The next heartbeat either still shows
   GUIDED, and the mode command goes out at once, or shows another mode, and
   the trip sends no mode command at all. While autopilot data that the guard
   has already received still waits in its queue, as after a link stall, the
   mode in view may be out of date: companion control is refused
   (`vehicle_telemetry_queued`), and the watchdog neither trips, retries nor
   restores control until the queue is empty. If the companion's deadline passed
   in the meantime, control stays refused (`companion_deadline_missed`) until
   the watchdog has decided on it. If the queue never empties for
   longer than `vehicle_state_timeout_ms`, or the vehicle heartbeat expires
   first, the view counts as stale: a trip sends the setpoint and holds the mode
   command. A vehicle last seen armed in GUIDED still gets that one setpoint
   after its heartbeat has expired. The trip then stays latched for the next
   heartbeat. A companion that comes back after its deadline while the queue is
   busy does not cancel the trip: it is decided once the newest mode is known.
   The guard then
   repeats both every `retry_interval_ms` until the autopilot reports the new
   mode. A command counts as refused when an autopilot heartbeat from at
   least half a retry interval later still reports GUIDED (ArduCopter
   refuses LOITER without a position estimate). Each such heartbeat counts
   as one refusal, however many commands went out before it, and a retry
   does not restart the wait for the command before it, so retries that are
   faster than the heartbeat cannot postpone the escalation. After
   `escalate_after_refusals` refusals (default 2) the retries command
   `escalation_mode` (default 9, LAND) instead, written to the audit log
   with `escalated: true` and announced as `WATCHDOG ESCALATE`. LAND needs
   no position estimate. Every retry, LOITER or LAND, waits on a stale
   view in the same way: the pilot may have switched modes in a lost
   heartbeat, and a mode command then would override them. This bounds that
   risk rather than removing it. A pilot switch made after the newest
   heartbeat, within about the last 500 ms, is not visible yet, so one mode
   command can still replace it; the next heartbeat then shows the
   fallback mode and the guard stops commanding. The onboard Lua watchdog
   is the backstop while the guard holds a command back. A companion
   heartbeat that comes back meanwhile changes nothing, because the trip is
   latched (see below).
3. writes `WATCHDOG_TRIP` to the audit log and blocks companion control.

The setpoint and the mode command travel on a separate urgent lane to the
flight controller link. The link writer empties that lane before it takes
the next forwarded frame, so a companion that floods the link with
forwardable traffic can fill the forwarding queue without delaying or dropping
the fallback. Frames that were put in the forwarding queue before an urgent
frame are thrown away: an old setpoint delivered after the stop would set the
vehicle moving again. Frames queued after it, such as the guard's own heartbeat
and stream requests, are still sent. Bytes already handed to the operating
system cannot be overtaken. That matters on a slow TCP link, see
[Slow TCP autopilot links](#slow-tcp-autopilot-links).

When an autopilot heartbeat shows that the vehicle left GUIDED or disarmed,
everything still queued for it in both lanes is cancelled, including a frame
the link writer has taken but the socket or serial port has not begun to
accept. Otherwise a LOITER held up by a slow link could override the mode the
pilot had just chosen. An urgent frame replaces a setpoint that waits there in
the same way. A frame that is already partly written is finished first.
Fallback frames dropped before they reach the link writer's queue are
audited as `queued_fallback_cancelled`. Frames cancelled inside that queue
leave no record of their own, only the mode change that caused it.

What this does not guarantee is delivery. A fallback frame can be lost on the
wire, dropped when the urgent queue of a stalled link is full, or discarded
because the link is down, and `WATCHDOG_TRIP` records that the guard issued it
and not that it arrived. The retries cover single losses. If the link stays
dead, only the autopilot's own failsafes and the onboard Lua watchdog can act.
In the other direction, bytes the operating system or the serial adapter has
already accepted cannot be recalled, so one mode command that was already on
its way when the pilot switched can still arrive after the switch.

The block is latched. A heartbeat that comes back does not restore control:
the vehicle has to leave GUIDED and be put back into GUIDED (by the pilot or
a ground station) while the companion is alive. On the ground, a silent
companion does not trigger a mode change, but its commands are refused until
it heartbeats again.

### Pilot override

The guard follows the autopilot's `HEARTBEAT`, accepted only from the
configured `vehicle_sysid` and `vehicle_compid`. A heartbeat without
`MAV_MODE_FLAG_CUSTOM_MODE_ENABLED` in `base_mode` does not say which mode the
vehicle is in, so it does not refresh the vehicle state, and control goes stale
if no other arrives. Its arming bit still counts: a disarm seen there cancels
whatever is queued for the autopilot, and after any change of it control is
refused until a heartbeat states the mode. The moment a heartbeat
shows a mode other than GUIDED, the guard enters `YIELDED_TO_PILOT`, writes
`PILOT_OVERRIDE`, drops every companion setpoint and answers every control
command with `MAV_RESULT_DENIED`, including `DO_SET_MODE` back to GUIDED. A
companion cannot take control back. Only a mode change to GUIDED made
somewhere else returns it, and only once the guard has processed all autopilot
data it has received: an old GUIDED heartbeat in a backlog restores nothing. Read-only requests keep working throughout.

A request for GUIDED is refused in every state, not only after the guard has
yielded. Between the pilot's mode switch (or a failsafe's mode change) and
the next autopilot heartbeat the guard still believes the companion is in
control, and a companion that repeats "set mode GUIDED", as planners with an
"ensure guided" loop do, would otherwise put the vehicle back before the
guard ever saw it leave. For that reason `allowed_modes` may not contain
`guided_mode`, and a configuration that lists it is rejected at startup.
What remains in that window is one companion request for another allowed
mode (LOITER, RTL, LAND, BRAKE): it can replace the pilot's chosen mode
once, but it also leaves GUIDED, so the guard yields all the same.

Detection is bounded by the heartbeat interval the guard requests from the
autopilot (`heartbeat_rate_hz`, default 5 Hz, so 200 ms worst case) as long
as heartbeats keep arriving. If they stop, the last mode the guard saw is
trusted for at most `vehicle_state_timeout_ms` (default 500, 2.5 intervals at
5 Hz). After that, setpoints and control commands are refused with
`vehicle_state_stale` until the next heartbeat, so a mode switch in a lost
heartbeat cannot leave the companion in control for longer. The state stays
`ACTIVE` meanwhile, and only after `vehicle_heartbeat_timeout_ms` (default
3000) does the guard declare the autopilot lost and enter `AWAITING_VEHICLE`.

### Supervisor states

The guard's own 1 Hz `HEARTBEAT` (component 194) carries the state in
`custom_mode`, and each transition is announced to companions as
`STATUSTEXT`.

| `custom_mode` | State | Companion control |
| --- | --- | --- |
| 0 | `AWAITING_VEHICLE` | blocked: no autopilot heartbeat yet, or it stopped |
| 1 | `ACTIVE` | allowed, within policy, while the companion heartbeat and the autopilot heartbeat are fresh |
| 2 | `YIELDED_TO_PILOT` | blocked until the vehicle is back in GUIDED |
| 3 | `WATCHDOG_TRIPPED` | blocked until the vehicle leaves and re-enters GUIDED |

### Link hardening

- **Flight controller peer.** A `udp://` flight controller link needs
  `fc_peer`, the autopilot's address. Datagrams from any other sender are
  refused, counted and reported (`fc_datagram_refused`, at most once a
  second), and nothing is ever sent to them. Port 0 in `fc_peer` accepts any
  port from that address and pins the first sender until 30 s of silence.
- **Flight controller first.** The flight controller has its own event
  queue, and the event loop serves it before any companion, so a busy
  companion link cannot delay the autopilot's heartbeat or position.
- **Byte budgets.** Each companion peer may hand the parser 32 KiB per 100 ms
  window, and each companion link 128 KiB. A peer that has been connected for
  at least one window keeps a 4 KiB reserve even when other peers have used up
  the link, so a flood from one local process, or from many UDP source ports,
  cannot lock out the real companion. Bytes over budget are dropped before
  they are parsed (`companion_rate_limited`, at most once a second per peer).
  Dropped bytes only ever lose companion traffic; they never let anything
  through.
- **Peer slots.** A companion endpoint serves 8 peers. When a UDP endpoint is
  full, a new sender can only replace a peer that has been silent for 5 s, and
  is refused otherwise (`companion_datagram_refused`), so a sender that rotates
  its source port cannot evict a live companion. A TCP client that stops
  reading is disconnected once a write to it has been blocked for 500 ms or its
  queue is full, which frees its slot.
- **Independent directions on stream links.** On TCP and serial, reading never
  waits for a write, so an autopilot or companion that is slow to accept data
  still gets its heartbeats through. A UDP link takes turns between receiving
  and sending. A datagram send does not wait for the other side to read it,
  only for room in the local socket buffer.
- **Hidden frames.** A companion frame is refused with `embedded_frame` when a
  second valid MAVLink frame starts inside it, or straddles it and the
  companion bytes forwarded just before. Otherwise an autopilot that loses a
  few bytes on the link could decode the hidden frame. The check is as tolerant
  as the autopilot's parser, which takes a MAVLink 1 frame of any length. A
  frame that carries more than 16 headers of known messages is refused as well.
  The link writer repeats the straddling check against the bytes it really sent
  last, the guard's own included, because frames in between may have been
  dropped or cancelled. A frame stopped there is logged as a warning and has no
  audit record. The watchdog's stop and mode command are sent in any case.
- **MAVLink 1 length check.** MAVLink 1 neither truncates payloads nor carries
  extension fields, so every message has exactly one valid length. A header
  with any other length is rejected at the header, without waiting for the rest
  of the frame or computing a checksum, so a stream of `0xFE` bytes costs no
  CRC work.

## Scope and limits

What the envelope covers, and what has to be configured around it.

- mavguard filters commands. It does not fly the vehicle. If the autopilot
  overshoots a commanded stop, the vehicle overshoots. In the SITL flight
  below, approaching a 40 m cylinder at 3 m/s with the default 3 s
  look-ahead, the vehicle peaked 39.46 m from home, and a descent stopped
  at 2.37 m over a 2 m floor. A shorter `velocity_horizon_s`, a faster
  vehicle or wind eats that margin. Size the envelope with margin, and keep the
  autopilot's own fence and failsafes configured. They are the last line, and
  the guard blocks companions from turning them off.
- On a slow TCP autopilot link a flood can delay the watchdog fallback by
  seconds, see [Slow TCP autopilot links](#slow-tcp-autopilot-links).
- The yaw angle in a setpoint is not rate limited. A setpoint that sets an
  absolute yaw turns the vehicle at the autopilot's own slew rate
  (`ATC_SLEW_YAW` on ArduCopter). Set that at or below `max_yaw_rate_rad_s`.
  `yaw_rate` fields and `CONDITION_YAW` are clamped.
- Companion identity is not authenticated. A companion can claim any system
  id other than the vehicle's, the guard's and `gcs_sysid`. Set
  `companion_sysid` and `companion_compid` to pin the one that counts (the
  shipped configuration does). A local process that claims the pinned
  identity itself still feeds the watchdog.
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
- Mode numbers are ArduCopter's. The loader accepts only LOITER, RTL, LAND,
  BRAKE and SMART_RTL (5, 6, 9, 17, 21) in `allowed_modes` and as
  `watchdog_fallback_mode`, so a mode that hands the vehicle to the sticks
  (STABILIZE, ALT_HOLD, ACRO) or flies it some other way (AUTO,
  GUIDED_NOGPS) cannot be configured by mistake. Other vehicle types number
  their modes differently and need `COPTER_SAFE_MODES` in `src/config.rs`
  changed as well as `guided_mode`, `watchdog_fallback_mode` and
  `allowed_modes`.
- Treat it as one layer. Test it on your airframe with props off first, and
  keep a pilot on the sticks.

### Slow TCP autopilot links

The guard does not pace forwarded traffic to the speed of the autopilot link.
With `fc = "tcp://host:port"` and a peer that drains slower than companions
send (a serial-to-TCP bridge, a weak radio link), forwarded frames collect in
the socket buffers of both machines. The watchdog's stop setpoint and mode
command overtake the guard's own queue, but not bytes the operating system has
already accepted.

In a test with a `PING` flood and a peer draining 92,160 bytes/s (921600 baud),
the fallback reached the autopilot 1.9 to 3.1 s after the trip, against no
measurable delay on a quiet link. The delay depends on the socket buffers of
both ends. It was measured on Windows over loopback only.

This is a documented limit, not a setting: a rate limiter would sit in the path
that every setpoint takes, and a smaller send buffer on the guard's side cannot
bound the receive buffer of the peer. For flight:

- Use `serial://`, as the shipped configurations do.
- If the link has to be TCP, keep the total companion traffic well below what
  the slowest hop can carry.
- Keep the autopilot's own failsafes and the onboard Lua watchdog configured.
  They do not depend on this link.

## Command line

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
systemd). They are written by a separate thread behind a queue of 1024 lines: a
stderr that is slow, blocked or closed by its reader costs log lines and never
holds up frames. A line is counted as lost when the queue is full or its write
fails. The count is printed once a write succeeds again, and the total,
including lines still queued, is `log_lines_lost` in the shutdown record of the
audit ring. A guard started without any stderr discards its lines uncounted.
Decisions go to the audit ring. `SIGTERM` and `SIGINT` shut down
cleanly and flush the ring.

## Configuration

`config/x500_v2.toml` is a complete, commented example for outdoor flight.
Its cylinder (45 m) and ceiling (30 m) sit inside the autopilot fence of the
X500 V2 outdoor parameters (`FENCE_RADIUS` 60 m, `FENCE_ALT_MAX` 35 m), so
the guard limits companions before the autopilot fence has to act.
`config/x500_v2_indoor_cage.toml` has the same structure for an indoor
netted cage without GPS: 0.5 to 2 m, a 3 m cylinder, 0.5 m/s and 0.5 rad/s,
and neither RTL nor `NAV_RETURN_TO_LAUNCH`. Indoors the autopilot fence is
altitude only, so that cylinder is the only horizontal limit; size it to the
cage. Unknown keys are an error, so a typo cannot silently disable a limit. The seven limits have no
defaults and must be written out.

### `[link]`

| Key | Meaning |
| --- | --- |
| `fc` | Flight controller endpoint. Cannot be `tcp-listen://` |
| `fc_peer` | The autopilot's `IP:PORT`. Required with a `udp://` `fc`, not allowed with any other kind. Port 0 accepts any port from that IP |
| `companion` | List of endpoints companions connect to |

Endpoint forms:

| URL | Behavior |
| --- | --- |
| `serial:///dev/ttyAMA0:921600` | Serial port, 8N1. Baud defaults to 921600. Reopened if the device disappears |
| `tcp://host:port` | TCP client with reconnect and backoff. As the `fc` endpoint, see [Slow TCP autopilot links](#slow-tcp-autopilot-links) |
| `tcp-listen://host:port` | TCP server, up to 8 clients, each with its own parser. A client that stops reading is disconnected after a write has been blocked for 500 ms |
| `udp://host:port`, `udpin://host:port` | UDP bound to that address. As a companion endpoint, up to 8 peers are learned from their first datagram and forgotten after 30 s of silence. As the `fc` endpoint, only `fc_peer` is accepted |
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
| `gcs_sysid` | 255 | The ground station's system id (`SYSID_MYGCS`). Companion heartbeats from it are never forwarded. Must differ from `vehicle_sysid` |
| `allow_broadcast_component` | false | Accept `target_component` 0 as addressed to the vehicle |

### `[limits]`

| Key | Default | Meaning |
| --- | --- | --- |
| `min_alt_m` | required | Floor above home |
| `max_alt_m` | required | Ceiling above home |
| `max_radius_m` | required | Geofence cylinder radius around home |
| `max_horiz_speed_mps` | required | Horizontal speed limit |
| `max_climb_rate_mps` | required | Climb rate limit |
| `max_descent_rate_mps` | required | Descent rate limit |
| `max_yaw_rate_rad_s` | required | Yaw rate limit, at least 1e-3 deg/s (about 1.745e-5 rad/s), well above the rates ArduCopter takes for 0 |
| `require_valid_telemetry` | true | Refuse motion without a fresh position |
| `telemetry_timeout_ms` | 1500 | Age at which telemetry is stale, 100 to 10000 |
| `allow_absolute_alt_frames` | false | Accept AMSL frames, converted through home altitude |
| `allow_position_targets` | true | Accept position targets at all |
| `velocity_horizon_s` | 3.0 | Look-ahead for slowing near a limit, 0.1 to 10. Keep it at or above the autopilot's `GUID_TIMEOUT` |

Clamped values are sent as 32-bit floats. A limit that would become 0,
subnormal or infinite as one is a startup error, as is a ceiling that would
round down to the floor.

### `[commands]`

| Key | Default | Meaning |
| --- | --- | --- |
| `allow` | takeoff, land, RTL, set mode, yaw, request message, message interval | Allowlisted commands, by name or number. Arming is not in the default |
| `allowed_modes` | `[5, 6, 9, 17]` | Modes `DO_SET_MODE` may select (LOITER, RTL, LAND, BRAKE). Must not contain `guided_mode`, and may only name 5 LOITER, 6 RTL, 9 LAND, 17 BRAKE and 21 SMART_RTL |
| `allow_arm` | false | Let an allowlisted `COMPONENT_ARM_DISARM` arm. Off, the companion can disarm but arming is left to the pilot. Requires `COMPONENT_ARM_DISARM` in `allow`. The shipped configurations keep it off |
| `allow_param_set` | false | Forward `PARAM_SET` |
| `param_allowlist` | `[]` | If not empty, the only parameters `PARAM_SET` may touch |
| `passthrough_msg_ids` | `[4, 20, 21, 40, 43, 47, 51, 111]` | Message ids forwarded without inspection (ping, parameter and mission read, timesync) |

### `[watchdog]`

Every timeout and interval here is at most 10000 ms, so an extra digit cannot
switch a check off.

| Key | Default | Meaning |
| --- | --- | --- |
| `companion_heartbeat_timeout_ms` | 500 | Silence that trips the watchdog |
| `watchdog_fallback_mode` | 5 | Mode commanded on a trip. One of 5 LOITER, 6 RTL, 9 LAND, 17 BRAKE and 21 SMART_RTL |
| `retry_interval_ms` | 1000 | Repeat interval until the mode change is confirmed |
| `escalation_mode` | 9 | Mode the retries command once the fallback has been refused `escalate_after_refusals` times. One of the five fallback modes, never `guided_mode`. Equal to `watchdog_fallback_mode`, it disables escalation |
| `escalate_after_refusals` | 2 | Refused fallback commands before escalating, 1 to 10 |
| `guided_mode` | 4 | The mode in which companions have authority |
| `vehicle_state_timeout_ms` | 500 | Autopilot heartbeat age after which companion control is refused (`vehicle_state_stale`). At least two intervals at `heartbeat_rate_hz`, at least 2000 with `request_streams = false` (ArduPilot then sends 1 Hz), and no longer than `vehicle_heartbeat_timeout_ms` |
| `vehicle_heartbeat_timeout_ms` | 3000 | Autopilot silence that returns the guard to `AWAITING_VEHICLE` |
| `companion_sysid`, `companion_compid` | any | Restrict which heartbeat feeds the watchdog and is forwarded. The shipped configuration sets 1 and 191, matching `WDG_SYSID` and `WDG_COMPID` of the autopilot's Lua watchdog. Cannot be the autopilot's or the guard's identity |

### `[telemetry]`

| Key | Default | Meaning |
| --- | --- | --- |
| `request_streams` | true | Ask the autopilot for the messages the guard needs |
| `position_rate_hz` | 10 | `GLOBAL_POSITION_INT` and `LOCAL_POSITION_NED` rate |
| `heartbeat_rate_hz` | 5 | Autopilot `HEARTBEAT` rate. Bounds pilot override detection and sets the floor for `vehicle_state_timeout_ms` |

### `[audit]`

| Key | Default | Meaning |
| --- | --- | --- |
| `dir` | required | Directory for the ring |
| `max_file_bytes` | 8388608 | Size at which the active file rotates |
| `max_files` | 4 | Files kept, 1 to 1000, so disk use is bounded by the product |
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
| `seq` | Sequence number, continued across restarts when recoverable (see Durability below). A number is used up when the writer takes a record, so one whose write fails leaves a gap. A record refused because the queue to the writer is full never gets a number and leaves no gap: the loss is counted in an `audit_events_dropped` record instead |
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
way, or the same command being refused over and over) are written once per
`coalesce_window_ms` with a `suppressed` count. Denied commands are folded
per command and reason, and commands the policy has no name for share one
key. Denied `PARAM_SET` is folded per parameter and reason, for up to 16
different parameters per window, and everything beyond that shares one key.
Forwarded control commands get their own record up to 16 times per window, then
fold per command. Companion connects, disconnects, refused datagrams and
rate-limit reports are written in full up to 8 per window together and folded
per reason after that, so a client that reconnects in a loop is bounded too.
With folding on, a denial storm therefore costs a bounded number of records per
second instead of one storage sync per frame, and cannot push watchdog and
override records out of the ring. `coalesce_window_ms = 0` turns the folding of
decisions off: every denied, clamped or allowed frame then gets its own record,
and a storm of them can fill the ring. Only the companion link records stay
bounded, because their window is always at least one second. Every denied
command is still answered with its own `COMMAND_ACK`, and every recorded
`PARAM_SET` denial with a `STATUSTEXT`.
When such a burst ends, the count still pending is written as a summary
record marked `"coalesced_tail": true`. The sum of `1 + suppressed` over the
records of an event class therefore equals the number of decisions made,
which the SITL test checks against the daemon's own counters.

Durability: `DENIED`, `WATCHDOG_TRIP`, `PILOT_OVERRIDE` and `SYSTEM` records
are synced to storage as they are written. `ALLOWED` and `CLAMPED` records
are synced on a timer, so a power cut can lose the most recent ones.
On startup the writer checks the last 64 KiB of the active file. It trims an incomplete final line
when it can locate its start. Otherwise it leaves the damage in place and
starts the next record on a new line. It resumes from the last readable
sequence below 2^53 in that window, then tries the newest rotated file if
needed. If neither window yields a sequence, numbering restarts at 1.
After sequence 2^53 - 1, further appends fail with `audit sequence exhausted`,
including after a restart that recovers that record.
If the active file is removed while the daemon runs, the next
rotation starts a new one and keeps the older files. If a rotation moves the
active file away and cannot create a new one, nothing is written until it can:
the rotated files are never appended to.

Retention is bounded, not guaranteed. The ring keeps the newest `max_files`
files of `max_file_bytes` each and deletes older records of every kind,
watchdog trips included. If the writer cannot keep up, records are dropped
rather than delaying a decision, and the number dropped is itself recorded. A
record that fails to be written, on a full disk for example, is lost and
reported on stderr, at most once every 10 seconds. The guard keeps flying and
filtering without its log. Copy the files off the vehicle if they matter.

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
access limited to the autopilot link (`/dev/ttyAMA0` for the header UART and
`/dev/ttyACM0` for a flight controller on USB), and network access limited
to loopback. Installation steps are in the header of that file:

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

For the indoor cage, install `config/x500_v2_indoor_cage.toml` as
`/etc/mavguard/mavguard.toml` instead, and load the matching cage
parameters on the autopilot.

The unit validates the configuration before each start and restarts the
daemon one second after any exit. Point companion software at
`tcp://127.0.0.1:5770` or `udp://127.0.0.1:14550` instead of the serial
port.

## Verification

Unless noted, the results below are from runs on x86-64 Linux (Ubuntu 22.04)
with Rust 1.100.1.

```
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test
```

| Check | Result |
| --- | --- |
| `cargo fmt --all --check` | pass |
| `cargo clippy --workspace --all-targets -- -D warnings` | pass, 0 warnings |
| `cargo test` | 311 passed, 0 failed (Windows 11 x86-64, 2026-12-22): 271 unit tests, 10 loopback tests that run the daemon over real TCP and UDP sockets, 11 security regression, 8 release review regression, 4 adversarial corpus and 7 property tests |
| `cargo test --test sitl_live -- --ignored` | 1 passed: 33 of 33 checks against live ArduCopter SITL |
| `cargo build --release` | 1,229,408 byte stripped binary (x86-64, glibc) |
| ARM64 cross build (musl, static) | 1,159,296 byte stripped binary. Built on x86-64, not executed there |

`cargo test` and `cargo clippy` also pass with Rust 1.85.0, the compiler on
the Raspberry Pi 5. CI runs the three commands above on stable Rust, clippy
and the tests again on Rust 1.85, and clippy plus a cross-linked build of the
daemon for `aarch64-unknown-linux-gnu`.

The security hardening of 2026-12-15 added `tests/security_regressions.rs`,
one test per audit finding (two of them run the daemon over real UDP and TCP
sockets), and unit tests next to each fix. Each regression test fails on the
code before the fix, except the UDP peer test, which needs the new `fc_peer` setting to
compile. In a release build 4 MiB of `0xFE` now parses in 33 ms with no
checksum computed, and a companion flooded with 3.5 GB over 2.5 s by a second
local connection still had all 50 of its setpoints forwarded.

The release review of 2026-12-22 found seven blocking bugs.
`tests/release_review_regressions.rs` has at least one test for each, RR-1 to
RR-7, and all of them fail on the code that was reviewed.

The unit tests cover the codec against pymavlink reference frames (CRC,
CRC_EXTRA, truncation, zero extension, signing, MAVLink 1, resynchronization
after garbage), every policy rule and clamp, every denial path with its
`COMMAND_ACK`, the watchdog and pilot override state machine, configuration
validation, and audit ring rotation, torn-line repair and sequence resume.

### Property tests

`tests/supervisor_props.rs` drives the routing core, loaded with the shipped
`config/x500_v2.toml`, through random histories with
[proptest](https://crates.io/crates/proptest): autopilot heartbeats, pilot
and failsafe mode changes, arming, companion heartbeats, companion mode
commands on every message that can carry one, setpoints, spoofed heartbeats,
and time passing in 10 ms ticks, including gaps long enough to trip the
watchdog or lose the autopilot. A model autopilot behind the guard obeys
every frame that gets through, as ArduCopter obeys a `DO_SET_MODE`. After
every step these must hold:

1. No frame the guard sends moves the vehicle from a pilot or failsafe mode
   back into GUIDED. Only the pilot does that.
2. No companion request for GUIDED is forwarded, and nothing from a
   companion travels on the urgent lane.
3. A companion control frame is forwarded only while the guard is `ACTIVE`,
   the companion heartbeat is fresh and the newest autopilot heartbeat is no
   older than `vehicle_state_timeout_ms`.
4. The guard is `ACTIVE` only while the newest autopilot heartbeat it has
   seen reports GUIDED.
5. A companion frame never lifts `YIELDED_TO_PILOT` or `AWAITING_VEHICLE`,
   and lifts `WATCHDOG_TRIPPED` only for a disarmed vehicle.
6. An armed vehicle in GUIDED is never left `ACTIVE` with a stale companion
   heartbeat once time has advanced.
7. Every loss of authority to the pilot is in the audit log, exactly once.
8. The guard sends a watchdog `DO_SET_MODE`, the first one of a trip
   included, only while the newest autopilot heartbeat is no older than
   `vehicle_state_timeout_ms`.

Three more properties cover the bare state machine, the configuration
loader (no input makes it accept GUIDED in `allowed_modes`, or a mode
outside LOITER, RTL, LAND, BRAKE and SMART_RTL there or as the fallback),
and the specific race of a companion repeating a mode request at a random
period while the mode changes at a random moment between heartbeats. Each property
runs 512 cases of up to 160 steps. One plain test builds the configuration
the loader refuses, with GUIDED allowed, and checks that the harness reports
invariant 1 on the two-step history that exposes it, so the properties are
known to be able to fail.

### Benchmark and adversarial corpus

`examples/bench_guard/` holds the benchmark from "Benchmark results".
`corpus.rs` generates every frame from a fixed seed and feeds it as raw bytes
through a MAVLink parser and the routing core on a simulated clock, so a seed
and a count always give the same frames, decisions and counts. Options:
`--quick` (1,000 frames per class), `--per-class N`, `--seed N` (default
`0x6d61766775617264`).

For each attack frame the corpus checks that:

- nothing reaches the flight controller, and exactly one `DENIED` audit
  record carries the expected reason code (`spoofed_vehicle_identity`,
  `spoofed_guard_identity`, `geofence_radius`, `param_set_disabled`,
  `dangerous_command_blocked`, `forced_arm_disarm`, `mode_not_allowed`,
  `command_not_allowlisted`, `message_not_allowed`, `unknown_message_id`,
  `wrong_target`, `yielded_to_pilot`)
- a refused command gets exactly one `COMMAND_ACK` with `MAV_RESULT_DENIED`,
  sent only to the requester
- a clamped setpoint or `CONDITION_YAW` reaches the flight controller exactly
  once, re-encoded, with horizontal speed, climb, descent and yaw rate inside
  the limits
- a heartbeat posing as the ground station is not forwarded

Each valid frame (in-limit velocity and position setpoints, heartbeats,
`PARAM_REQUEST_READ`, `REQUEST_MESSAGE`, `CONDITION_YAW`,
`SET_MESSAGE_INTERVAL`) must reach the flight controller as the exact bytes
sent.

Limits of the measurement:

- Single timings are no finer than the system clock: 100 ns on Windows, so
  in-process readings are rounded to 0.1 µs. The means in the transcript
  resolve further.
- The benchmark never writes an audit log. The in-process rows and the
  loopback daemon both use `NullSink`, which builds each audit record and
  drops it: no audit writer thread, no JSONL file, no disk I/O. The shipped
  binary hands records to a separate writer thread instead, so its audit
  cost is not in these numbers.
- The corpus sets `coalesce_window_ms` to 0 instead of the shipped value, so
  every decision gets its own audit record and each refusal reason can be
  matched one to one. Coalescing only folds identical records; the guard's
  decisions are the same either way.
- The loopback run sends one setpoint per millisecond, well under the
  per-peer byte budget, and waits for each one before sending the next. It
  measures latency, not throughput.
- The corpus checks the routing core. Transport-level attacks (a spoofed UDP
  autopilot, a byte flood from a second connection) are covered by
  `tests/security_regressions.rs` over real sockets.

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

Results of the recorded run: ArduCopter V4.8.0-dev SITL,
quad frame, real-time (speedup 1), default parameters. mavguard limits:
altitude 2 m to 10 m, radius 40 m, 3 m/s horizontal, 2 m/s climb, 1.5 m/s
descent, 3 s look-ahead, watchdog 500 ms. The flight lasted 117 s from
takeoff to touchdown.

Clamps and denials, measured at the autopilot:

| Companion request | What ArduCopter received and did |
| --- | --- |
| Arm while the vehicle is in STABILIZE | `COMMAND_ACK` DENIED, vehicle stayed disarmed |
| `NAV_TAKEOFF` to 50 m | climbed to 10.01 m and held 9.99 m |
| 25 m/s north for 18 s | guided velocity target 3.00 m/s, ground speed peak 3.03 m/s |
| the same, on reaching the cylinder | commanded speed faded to 0.19 m/s, vehicle peaked 39.46 m from home (radius 40 m) |
| 8 m/s climb at the ceiling | climb target 0.00 m/s, altitude peak 10.00 m |
| 8 m/s descent for 10 s | descent target 1.50 m/s, sink rate peak 1.57 m/s, lowest altitude 2.37 m (floor 2 m) |
| Global target at 120 m altitude | autopilot target 10.00 m above home, altitude peak 10.02 m |
| Local target 100 m straight up | autopilot target 10.00 m above home, altitude peak 10.02 m |
| Local target 500 m away, and an AMSL-frame target | guided target unchanged (moved 0.00 m), vehicle stayed within 0.44 m |
| `DO_FENCE_ENABLE`, `DO_SET_SERVO`, `DO_SET_RELAY`, `PREFLIGHT_REBOOT_SHUTDOWN` (`COMMAND_LONG`), `DO_FENCE_ENABLE` (`COMMAND_INT`) | `COMMAND_ACK` DENIED within 0.3 to 0.4 ms each |
| `PARAM_SET FS_THR_ENABLE 0`, `PARAM_SET FENCE_ENABLE 1` | `STATUSTEXT` "mavguard: PARAM_SET ... denied" |
| state read back from the autopilot afterwards | `FENCE_ENABLE` 0, fence status bit off, `FS_THR_ENABLE` 1, servo 10 output 0, armed, GUIDED: all unchanged |
| `CONDITION_YAW`, `REQUEST_MESSAGE` | accepted and executed by ArduCopter |

Positive control: the same servo, parameter and fence requests sent to the
autopilot on the port that bypasses mavguard took effect (servo 10 output 0
to 1900, `FS_THR_ENABLE` 1 to 0, fence status bit on), so the read-backs
above would have shown a leak.

Watchdog (companion heartbeat stopped while flying at 1.99 m/s in GUIDED):

| Measurement | Value |
| --- | --- |
| last companion heartbeat to mavguard trip notice | 508.7 ms (timeout 500 ms, 10 ms tick) |
| last companion heartbeat to ArduCopter `HEARTBEAT.custom_mode` 4 -> 5 | 511.4 ms |
| mavguard's own measure, trip to mode confirmed (audit record) | 3 ms |
| ground speed 4 s later | 0.03 m/s, altitude unchanged, still armed, in LOITER |
| companion heartbeat resumed, then `CONDITION_YAW` and `DO_SET_MODE` GUIDED | both DENIED, vehicle stayed in LOITER |
| pilot re-selects GUIDED | control restored 0.3 ms after the GUIDED heartbeat |

Pilot override (pilot link switches ArduCopter to ALT_HOLD mid-flight):

| Measurement | Value |
| --- | --- |
| mode switch request to mavguard yield notice | 2.8 ms |
| yield notice relative to the ALT_HOLD heartbeat on the pilot link | 0.1 ms |
| `DO_SET_MODE` GUIDED, `NAV_TAKEOFF`, `CONDITION_YAW`, `NAV_LAND` while yielded | all DENIED |
| setpoints streamed at 10 Hz while yielded | none reached the autopilot |
| pilot changes to LOITER, companion asks for GUIDED again | DENIED |
| pilot re-selects GUIDED | control restored, companion velocity target accepted |
| companion repeats `DO_SET_MODE` GUIDED every 20 ms, pilot switches to ALT_HOLD in the middle of it | guard yielded, ArduCopter reported ALT_HOLD from the switch on and never GUIDED again until the pilot re-selected it |

The pilot-link heartbeat was requested at 10 Hz for this test, so the yield
figures show mavguard reacting on the first heartbeat that carried the new
mode. With the default 5 Hz the worst case is 200 ms plus one 10 ms tick.

Wire compatibility:

| Measurement | Value |
| --- | --- |
| ArduCopter frames decoded inside mavguard | 4758, 0 checksum errors, 0 unknown message ids |
| non-MAVLink bytes discarded on the autopilot link | 164: ArduPilot's boot banner on its console port |
| frames received by the companion through mavguard | 5051, 0 checksum errors |
| frames received on the direct pilot link | 8359, 0 checksum errors |

Audit ring for the flight: 107 records, sequence 1 to 107 with no gaps.

| Event | Records | Decisions represented |
| --- | --- | --- |
| `ALLOWED` | 12 | 65 |
| `CLAMPED` | 39 | 324 |
| `DENIED` | 35 | 298 |
| `WATCHDOG_TRIP` | 1 | 1 |
| `PILOT_OVERRIDE` | 3 | 3 (ALT_HOLD by the pilot twice, LAND at the companion's own request) |
| `SYSTEM` | 17 | 17 |

The decision totals equal the daemon's own counters at shutdown (65
allowed, 324 clamped, 298 denied). Clamps by first limit hit: 180 horizontal
speed, 100 descent rate, 40 climb rate, 3 altitude ceiling, 1 yaw rate.
Denials: 231 yielded to pilot, 51 mode not allowed (the repeated request
for GUIDED while the companion still held control), 7 watchdog tripped, 5
dangerous command, 2 `PARAM_SET`, 1 geofence radius, 1 AMSL frame.

One thing this flight shows that is easy to miss: on the global position
target the vehicle transited at 8.88 m/s. That is the autopilot's waypoint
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
examples/bench_guard/      stress and latency benchmark, adversarial corpus
```

The policy engine and the supervisor are deterministic and take time as an
argument, so their tests need no sleeps. `tests/loopback.rs` runs the whole
daemon over real sockets against a scripted autopilot.
