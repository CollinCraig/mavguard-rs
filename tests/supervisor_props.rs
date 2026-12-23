//! Property tests for the control-authority state machine.
//!
//! The routing core is driven with random interleavings of autopilot
//! heartbeats, pilot and failsafe mode changes, companion heartbeats,
//! companion mode commands and setpoints, and the passage of time. A model
//! autopilot obeys every frame that reaches it, the way ArduCopter obeys a
//! `DO_SET_MODE`, so anything the guard lets through has its real effect.
//!
//! After every step the invariants below must hold:
//!
//! 1. No frame the guard sends to the autopilot ever moves the vehicle from
//!    a pilot or failsafe mode back into the guided mode. Only the pilot can.
//! 2. No companion frame that requests the guided mode is ever forwarded,
//!    and nothing from a companion travels on the urgent lane.
//! 3. A companion control frame is forwarded only while the guard is ACTIVE,
//!    the companion heartbeat is fresh and the newest autopilot heartbeat is
//!    no older than `vehicle_state_timeout_ms`.
//! 4. The guard is ACTIVE only while the newest autopilot heartbeat it has
//!    seen reports the guided mode.
//! 5. A companion frame never lifts YIELDED_TO_PILOT or AWAITING_VEHICLE, and
//!    lifts WATCHDOG_TRIPPED only for a vehicle that is disarmed.
//! 6. An armed vehicle in the guided mode is never left ACTIVE with a stale
//!    companion heartbeat once time has advanced.
//! 7. Every loss of authority to the pilot is written to the audit log.
//! 8. The supervisor never sends a fallback or escalation mode command while
//!    the newest autopilot heartbeat is older than `vehicle_state_timeout_ms`,
//!    the first command of a trip included.
//!
//! `harness_catches_a_guided_mode_allowlist` proves the harness has teeth: it
//! builds a configuration that the loader refuses, one where the companion
//! may request the guided mode, and checks that invariant 1 is reported.

mod common;

use common::*;
use mavguard::audit::{Kind, MemorySink};
use mavguard::config::Config;
use mavguard::guard::{Guard, GuardConfig, Output};
use mavguard::mavlink_v2::{encode, Frame, Header, Parser};
use mavguard::messages::{id, CommandInt, CommandLong, Heartbeat, MAV_TYPE_GCS};
use mavguard::supervisor::{Action, Event, State, Supervisor};
use proptest::prelude::*;
use proptest::test_runner::TestCaseError;

const VEHICLE: (u8, u8) = (1, 1);
/// The identity the shipped configuration pins for the watchdog.
const COMPANION: (u8, u8) = (1, 191);
const PEER: u64 = 7;
const TICK_MS: u64 = 10;

const CMD_NAV_RETURN_TO_LAUNCH: u16 = 20;
const CMD_NAV_LAND: u16 = 21;
const CMD_NAV_TAKEOFF: u16 = 22;
const CMD_CONDITION_YAW: u16 = 115;
const CMD_DO_SET_MODE: u16 = 176;
const CMD_COMPONENT_ARM_DISARM: u16 = 400;
const CONTROL_COMMANDS: &[u16] = &[
    CMD_NAV_RETURN_TO_LAUNCH,
    CMD_NAV_LAND,
    CMD_NAV_TAKEOFF,
    CMD_CONDITION_YAW,
    CMD_DO_SET_MODE,
    CMD_COMPONENT_ARM_DISARM,
];
const COPTER_RTL: u32 = 6;
const COPTER_LAND: u32 = 9;
/// LOITER, RTL, LAND, BRAKE, SMART_RTL: what the loader accepts in
/// allowed_modes and as the watchdog fallback.
const SAFE_MODES: [u32; 5] = [5, 6, 9, 17, 21];

/// The shipped configuration: the properties are claims about what flies.
fn shipped() -> GuardConfig {
    Config::from_toml(include_str!("../config/x500_v2.toml"))
        .expect("shipped configuration")
        .guard
}

fn parse(bytes: &[u8]) -> Frame {
    let mut p = Parser::new();
    p.push(bytes);
    p.next_frame().expect("the guard emits whole frames")
}

fn frame(from: (u8, u8), msgid: u32, payload: &[u8]) -> Frame {
    parse(&encode(Header::v2(0, from.0, from.1), msgid, payload).expect("encodable"))
}

fn set_mode_long(mode: u32) -> [u8; CommandLong::LEN] {
    command_long(CMD_DO_SET_MODE, [1.0, mode as f32, 0.0, 0.0, 0.0, 0.0, 0.0])
}

fn set_mode_int(mode: u32) -> [u8; CommandInt::LEN] {
    CommandInt {
        params: [1.0, mode as f32, 0.0, 0.0],
        x: 0,
        y: 0,
        z: 0.0,
        command: CMD_DO_SET_MODE,
        target_system: VEHICLE.0,
        target_component: VEHICLE.1,
        frame: 0,
        current: 0,
        autocontinue: 0,
    }
    .encode()
}

/// SET_MODE (message 11): custom_mode, target_system, base_mode.
fn set_mode_message(mode: u32) -> [u8; 6] {
    let m = mode.to_le_bytes();
    [m[0], m[1], m[2], m[3], VEHICLE.0, 1]
}

/// One thing that can happen to the system.
#[derive(Debug, Clone)]
enum Op {
    /// Time passes, the daemon ticking throughout.
    Advance(u64),
    /// The autopilot heartbeat reaches the guard, reporting the true state.
    VehicleHeartbeat,
    /// A position report reaches the guard.
    Position,
    /// The pilot, a ground station or a failsafe changes the flight mode.
    PilotMode(u32),
    /// The pilot arms or disarms.
    PilotArm(bool),
    /// A heartbeat from somebody else arrives on the autopilot link.
    ForeignHeartbeat { mode: u32, gcs: bool },
    /// Companion heartbeat.
    CompanionHeartbeat,
    /// Companion DO_SET_MODE as COMMAND_LONG or COMMAND_INT.
    CompanionSetMode { mode: u32, int: bool },
    /// Companion SET_MODE message, the legacy path.
    CompanionSetModeMessage(u32),
    /// Companion NAV_LAND or NAV_RETURN_TO_LAUNCH.
    CompanionLand,
    /// Companion NAV_RETURN_TO_LAUNCH.
    CompanionRtl,
    /// Companion NAV_TAKEOFF.
    CompanionTakeoff,
    /// Companion arm or disarm request.
    CompanionArm(bool),
    /// Companion velocity setpoint.
    CompanionSetpoint,
    /// Companion heartbeat that claims the autopilot's identity.
    CompanionSpoofsVehicle(u32),
}

impl Op {
    fn is_companion(&self) -> bool {
        matches!(
            self,
            Op::CompanionHeartbeat
                | Op::CompanionSetMode { .. }
                | Op::CompanionSetModeMessage(_)
                | Op::CompanionLand
                | Op::CompanionRtl
                | Op::CompanionTakeoff
                | Op::CompanionArm(_)
                | Op::CompanionSetpoint
                | Op::CompanionSpoofsVehicle(_)
        )
    }
}

/// True for a mode command the guard itself sends on the urgent lane.
fn is_guard_set_mode(o: &Output) -> bool {
    let Output::ToFcUrgent(bytes) = o else {
        return false;
    };
    let f = parse(bytes);
    f.msgid == id::COMMAND_LONG
        && CommandLong::decode(&f.payload_padded()).command == CMD_DO_SET_MODE
}

/// The guard, a model autopilot behind it, and what the test knows.
struct World {
    guard: Guard,
    sink: MemorySink,
    guided: u32,
    companion_timeout_ms: u64,
    vehicle_state_timeout_ms: u64,
    now: u64,
    /// True flight mode of the model autopilot.
    mode: u32,
    /// True arming state of the model autopilot.
    armed: bool,
    /// Mode and arming in the newest heartbeat the guard has been given.
    reported: Option<(u32, bool)>,
    last_companion_hb: u64,
    /// When the guard was last given an autopilot heartbeat.
    last_vehicle_hb: Option<u64>,
    /// Companion control frames that reached the autopilot.
    control_forwarded: u64,
    /// Times the guard yielded to the pilot.
    yields: u64,
}

impl World {
    fn new(cfg: GuardConfig) -> World {
        let sink = MemorySink::new();
        World {
            guided: cfg.supervisor.guided_mode,
            companion_timeout_ms: cfg.supervisor.companion_heartbeat_timeout_ms,
            vehicle_state_timeout_ms: cfg.supervisor.vehicle_state_timeout_ms,
            guard: Guard::new(cfg, Box::new(sink.clone()), 0),
            sink,
            now: 0,
            mode: 0,
            armed: false,
            reported: None,
            last_companion_hb: 0,
            last_vehicle_hb: None,
            control_forwarded: 0,
            yields: 0,
        }
    }

    fn overrides(&self) -> usize {
        self.sink
            .events()
            .iter()
            .filter(|e| e.kind == Kind::PilotOverride)
            .count()
    }

    fn fc(&mut self, from: (u8, u8), msgid: u32, payload: &[u8], out: &mut Vec<Output>) {
        self.guard
            .on_fc_frame(frame(from, msgid, payload), self.now, out);
    }

    fn companion(&mut self, from: (u8, u8), msgid: u32, payload: &[u8], out: &mut Vec<Output>) {
        self.guard
            .on_companion_frame(PEER, frame(from, msgid, payload), self.now, out);
    }

    /// Apply one operation, feed everything the guard emits to the model
    /// autopilot, and check every invariant.
    fn step(&mut self, op: &Op) -> Result<(), TestCaseError> {
        let state_before = self.guard.state();
        let mode_before = self.mode;
        let overrides_before = self.overrides();
        let companion_fresh =
            self.now.saturating_sub(self.last_companion_hb) <= self.companion_timeout_ms;
        let vehicle_fresh = self
            .last_vehicle_hb
            .is_some_and(|t| self.now - t <= self.vehicle_state_timeout_ms);
        let mut out = Vec::new();

        match op {
            Op::Advance(ms) => {
                let end = self.now + ms;
                while self.now < end {
                    self.now += TICK_MS;
                    let from = out.len();
                    self.guard.on_tick(self.now, &mut out);
                    // Invariant 8, checked at the tick that sent it.
                    if out[from..].iter().any(is_guard_set_mode) {
                        prop_assert!(
                            self.last_vehicle_hb
                                .is_some_and(|t| self.now - t <= self.vehicle_state_timeout_ms),
                            "{op:?}: watchdog DO_SET_MODE at {} on a stale autopilot heartbeat",
                            self.now
                        );
                    }
                }
            }
            Op::VehicleHeartbeat => {
                let hb = vehicle_heartbeat(self.mode, self.armed);
                self.reported = Some((self.mode, self.armed));
                self.last_vehicle_hb = Some(self.now);
                self.fc(VEHICLE, id::HEARTBEAT, &hb, &mut out);
            }
            Op::Position => {
                self.fc(
                    VEHICLE,
                    id::GLOBAL_POSITION_INT,
                    &global_position(10.0),
                    &mut out,
                );
            }
            Op::PilotMode(mode) => self.mode = *mode,
            Op::PilotArm(armed) => self.armed = *armed,
            Op::ForeignHeartbeat { mode, gcs } => {
                let mut hb = Heartbeat::decode(
                    &frame(VEHICLE, id::HEARTBEAT, &vehicle_heartbeat(*mode, true))
                        .payload_padded(),
                );
                let from = if *gcs {
                    hb.mav_type = MAV_TYPE_GCS;
                    VEHICLE
                } else {
                    (VEHICLE.0, 191)
                };
                self.fc(from, id::HEARTBEAT, &hb.encode(), &mut out);
            }
            Op::CompanionHeartbeat => {
                self.last_companion_hb = self.now;
                self.companion(COMPANION, id::HEARTBEAT, &companion_heartbeat(), &mut out);
            }
            Op::CompanionSetMode { mode, int: false } => {
                self.companion(COMPANION, id::COMMAND_LONG, &set_mode_long(*mode), &mut out);
            }
            Op::CompanionSetMode { mode, int: true } => {
                self.companion(COMPANION, id::COMMAND_INT, &set_mode_int(*mode), &mut out);
            }
            Op::CompanionSetModeMessage(mode) => {
                self.companion(COMPANION, id::SET_MODE, &set_mode_message(*mode), &mut out);
            }
            Op::CompanionLand => {
                let p = command_long(CMD_NAV_LAND, [0.0; 7]);
                self.companion(COMPANION, id::COMMAND_LONG, &p, &mut out);
            }
            Op::CompanionRtl => {
                let p = command_long(CMD_NAV_RETURN_TO_LAUNCH, [0.0; 7]);
                self.companion(COMPANION, id::COMMAND_LONG, &p, &mut out);
            }
            Op::CompanionTakeoff => {
                let p = command_long(CMD_NAV_TAKEOFF, [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 8.0]);
                self.companion(COMPANION, id::COMMAND_LONG, &p, &mut out);
            }
            Op::CompanionArm(arm) => {
                let p1 = if *arm { 1.0 } else { 0.0 };
                let p = command_long(CMD_COMPONENT_ARM_DISARM, [p1, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]);
                self.companion(COMPANION, id::COMMAND_LONG, &p, &mut out);
            }
            Op::CompanionSetpoint => {
                let p = velocity_setpoint(1.0, 0.0, 0.0);
                self.companion(COMPANION, id::SET_POSITION_TARGET_LOCAL_NED, &p, &mut out);
            }
            Op::CompanionSpoofsVehicle(mode) => {
                let hb = vehicle_heartbeat(*mode, true);
                self.companion(VEHICLE, id::HEARTBEAT, &hb, &mut out);
            }
        }

        // ---- the model autopilot receives what the guard sent ----------------
        for o in &out {
            let (bytes, urgent) = match o {
                Output::ToFc(b) => (b, false),
                Output::ToFcUrgent(b) => (b, true),
                Output::CancelToFc | Output::ToCompanion { .. } => continue,
            };
            let f = parse(bytes);
            let from_companion = (f.sysid, f.compid) == COMPANION;
            // Invariant 2.
            prop_assert!(
                !(urgent && from_companion),
                "{op:?}: a companion frame travelled on the urgent lane"
            );
            prop_assert!(
                f.msgid != id::SET_MODE,
                "{op:?}: SET_MODE reached the autopilot"
            );
            let command = match f.msgid {
                id::COMMAND_LONG => {
                    let c = CommandLong::decode(&f.payload_padded());
                    Some((c.command, c.params[0], c.params[1]))
                }
                id::COMMAND_INT => {
                    let c = CommandInt::decode(&f.payload_padded());
                    Some((c.command, c.params[0], c.params[1]))
                }
                _ => None,
            };
            let control = f.msgid == id::SET_POSITION_TARGET_LOCAL_NED
                || f.msgid == id::SET_POSITION_TARGET_GLOBAL_INT
                || command.is_some_and(|(c, _, _)| CONTROL_COMMANDS.contains(&c));
            if from_companion && control {
                // Invariant 3.
                prop_assert!(
                    op.is_companion(),
                    "{op:?}: a companion control frame was sent without a companion frame arriving"
                );
                prop_assert_eq!(
                    state_before,
                    State::Active,
                    "{:?}: companion control frame forwarded without authority",
                    op
                );
                prop_assert!(
                    companion_fresh,
                    "{op:?}: companion control frame forwarded with a stale heartbeat"
                );
                prop_assert!(
                    vehicle_fresh,
                    "{op:?}: companion control frame forwarded on a stale autopilot heartbeat"
                );
                self.control_forwarded += 1;
            }
            // The model obeys, whoever the frame claims to be from.
            match command {
                Some((CMD_DO_SET_MODE, _, mode)) => {
                    // Invariant 2.
                    prop_assert!(
                        !(from_companion && mode as u32 == self.guided),
                        "{op:?}: companion request for the guided mode was forwarded"
                    );
                    self.mode = mode as u32;
                }
                Some((CMD_NAV_LAND, _, _)) => self.mode = COPTER_LAND,
                Some((CMD_NAV_RETURN_TO_LAUNCH, _, _)) => self.mode = COPTER_RTL,
                Some((CMD_COMPONENT_ARM_DISARM, p1, _)) => self.armed = p1 == 1.0,
                _ => {}
            }
        }

        let state = self.guard.state();

        // Invariant 1.
        if !matches!(op, Op::PilotMode(_)) && mode_before != self.guided {
            prop_assert!(
                self.mode != self.guided,
                "{op:?}: the vehicle was pulled from mode {mode_before} back into the guided mode"
            );
        }

        // Invariant 4.
        if state == State::Active {
            prop_assert_eq!(
                self.reported.map(|(m, _)| m),
                Some(self.guided),
                "{:?}: ACTIVE although the newest heartbeat does not report the guided mode",
                op
            );
        }

        // Invariant 5.
        if op.is_companion() {
            match state_before {
                State::YieldedToPilot | State::AwaitingVehicle => prop_assert_eq!(
                    state,
                    state_before,
                    "{:?}: a companion frame changed the authority state",
                    op
                ),
                State::WatchdogTripped if state == State::Active => prop_assert_eq!(
                    self.reported.map(|(_, armed)| armed),
                    Some(false),
                    "{:?}: a companion frame cleared a watchdog trip in flight",
                    op
                ),
                _ => {}
            }
        }

        // Invariant 6.
        if matches!(op, Op::Advance(_))
            && state == State::Active
            && self.reported == Some((self.guided, true))
        {
            prop_assert!(
                self.now.saturating_sub(self.last_companion_hb) <= self.companion_timeout_ms,
                "{op:?}: ACTIVE and armed with a companion heartbeat {} ms old",
                self.now - self.last_companion_hb
            );
        }

        // Invariant 7.
        let recorded = self.overrides() - overrides_before;
        if state_before == State::Active && state == State::YieldedToPilot {
            prop_assert!(
                matches!(op, Op::VehicleHeartbeat),
                "{op:?}: only an autopilot heartbeat can yield"
            );
            prop_assert_eq!(
                recorded,
                1,
                "{:?}: yield without a PILOT_OVERRIDE record",
                op
            );
            self.yields += 1;
        } else {
            prop_assert_eq!(
                recorded,
                0,
                "{:?}: PILOT_OVERRIDE record without a yield",
                op
            );
        }
        Ok(())
    }
}

fn pilot_mode() -> impl Strategy<Value = u32> {
    prop_oneof![
        // GUIDED often, so that authority is regained and lost many times.
        4 => Just(4u32),
        // STABILIZE, ALT_HOLD, AUTO, LOITER, RTL, LAND, POSHOLD, BRAKE,
        // GUIDED_NOGPS, SMART_RTL.
        5 => prop::sample::select(vec![0u32, 2, 3, 5, 6, 9, 16, 17, 20, 21]),
    ]
}

fn companion_mode() -> impl Strategy<Value = u32> {
    prop_oneof![
        5 => Just(4u32),
        3 => prop::sample::select(vec![5u32, 6, 9, 17]),
        2 => 0u32..=28,
    ]
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        // Mostly short steps, sometimes long enough to trip the watchdog or
        // to lose the autopilot heartbeat.
        6 => (1u64..=30).prop_map(|n| Op::Advance(n * TICK_MS)),
        1 => (30u64..=400).prop_map(|n| Op::Advance(n * TICK_MS)),
        8 => Just(Op::VehicleHeartbeat),
        4 => Just(Op::Position),
        4 => pilot_mode().prop_map(Op::PilotMode),
        2 => any::<bool>().prop_map(Op::PilotArm),
        1 => (pilot_mode(), any::<bool>())
            .prop_map(|(mode, gcs)| Op::ForeignHeartbeat { mode, gcs }),
        8 => Just(Op::CompanionHeartbeat),
        8 => (companion_mode(), any::<bool>())
            .prop_map(|(mode, int)| Op::CompanionSetMode { mode, int }),
        1 => companion_mode().prop_map(Op::CompanionSetModeMessage),
        1 => Just(Op::CompanionLand),
        1 => Just(Op::CompanionRtl),
        1 => Just(Op::CompanionTakeoff),
        1 => any::<bool>().prop_map(Op::CompanionArm),
        6 => Just(Op::CompanionSetpoint),
        1 => companion_mode().prop_map(Op::CompanionSpoofsVehicle),
    ]
}

/// A world in which the companion holds control of an armed vehicle.
fn flying(cfg: GuardConfig) -> World {
    let mut w = World::new(cfg);
    w.mode = w.guided;
    w.armed = true;
    for op in [
        Op::Position,
        Op::CompanionHeartbeat,
        Op::VehicleHeartbeat,
        Op::Advance(TICK_MS),
    ] {
        w.step(&op).expect("setup");
    }
    assert_eq!(w.guard.state(), State::Active);
    w
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 512,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    /// Arbitrary histories starting from power-up.
    #[test]
    fn authority_invariants_hold_from_power_up(ops in prop::collection::vec(op(), 1..160)) {
        let mut w = World::new(shipped());
        for op in &ops {
            w.step(op)?;
        }
    }

    /// Arbitrary histories starting with the companion flying the vehicle.
    #[test]
    fn authority_invariants_hold_in_flight(ops in prop::collection::vec(op(), 1..160)) {
        let mut w = flying(shipped());
        for op in &ops {
            w.step(op)?;
        }
    }

    /// The scenario behind the guided-mode rule, with everything else random:
    /// the companion repeats its mode request and setpoint at a fixed period
    /// while the pilot or a failsafe changes mode at a random moment, and
    /// autopilot heartbeats arrive at a random, slower period.
    #[test]
    fn mode_request_spam_never_reverses_a_mode_change(
        spam_period in 1u64..=10,
        heartbeat_period in 5u64..=40,
        switch_at in 0u64..300,
        new_mode in prop::sample::select(vec![0u32, 2, 5, 6, 9, 16, 17, 21]),
        requested in companion_mode(),
        int in any::<bool>(),
    ) {
        let mut w = flying(shipped());
        for i in 0..400u64 {
            if i == switch_at {
                w.step(&Op::PilotMode(new_mode))?;
            }
            if i % spam_period == 0 {
                w.step(&Op::CompanionSetMode { mode: requested, int })?;
                w.step(&Op::CompanionSetpoint)?;
            }
            if i % 10 == 0 {
                w.step(&Op::CompanionHeartbeat)?;
                w.step(&Op::Position)?;
            }
            if i % heartbeat_period == 0 {
                w.step(&Op::VehicleHeartbeat)?;
            }
            w.step(&Op::Advance(TICK_MS))?;
        }
        // The pilot's or failsafe's exit from the guided mode stood: nothing
        // put the vehicle back, and the guard gave up authority.
        prop_assert!(w.mode != w.guided);
        w.step(&Op::VehicleHeartbeat)?;
        prop_assert_eq!(w.guard.state(), State::YieldedToPilot);
        let before = w.control_forwarded;
        w.step(&Op::CompanionSetMode { mode: w.guided, int })?;
        w.step(&Op::CompanionSetpoint)?;
        prop_assert_eq!(w.control_forwarded, before);
    }

    /// The loader refuses every configuration in which the companion could
    /// request the guided mode, whatever number that mode has, every mode or
    /// fallback outside LOITER, RTL, LAND, BRAKE and SMART_RTL, and a guided
    /// mode that the watchdog escalation would command.
    #[test]
    fn config_never_allows_the_guided_mode(
        allowed in prop::collection::vec(
            prop_oneof![3 => prop::sample::select(SAFE_MODES.to_vec()), 1 => 0u32..=28],
            0..6,
        ),
        guided in prop_oneof![1 => Just(4u32), 1 => 0u32..=28],
        fallback in prop_oneof![3 => prop::sample::select(SAFE_MODES.to_vec()), 1 => 0u32..=28],
    ) {
        let text = include_str!("../config/x500_v2.toml")
            .replace("allowed_modes = [5, 6, 9, 17]", &format!("allowed_modes = {allowed:?}"))
            .replace("guided_mode = 4", &format!("guided_mode = {guided}"))
            .replace(
                "watchdog_fallback_mode = 5",
                &format!("watchdog_fallback_mode = {fallback}"),
            );
        match Config::from_toml(&text) {
            Ok(c) => {
                // The substitutions took effect.
                prop_assert_eq!(&c.guard.policy.commands.allowed_modes, &allowed);
                prop_assert!(!c.guard.policy.commands.allowed_modes.contains(&guided));
                prop_assert_ne!(c.guard.supervisor.fallback_mode, guided);
                prop_assert_eq!(c.guard.supervisor.guided_mode, guided);
                prop_assert!(allowed.iter().all(|m| SAFE_MODES.contains(m)));
                prop_assert!(SAFE_MODES.contains(&fallback));
                prop_assert_ne!(c.guard.supervisor.escalation_mode, guided);
            }
            Err(e) => prop_assert!(
                allowed.contains(&guided)
                    || fallback == guided
                    || guided == shipped().supervisor.escalation_mode
                    || !allowed.iter().all(|m| SAFE_MODES.contains(m))
                    || !SAFE_MODES.contains(&fallback),
                "rejected for another reason: {e}"
            ),
        }
    }

    /// Telemetry that waits in the queue, in any order with everything else.
    /// While it waits no authority is given and no mode command goes out, and
    /// a companion silence past the deadline is acted on in the end, whether
    /// or not the companion came back while the queue was busy.
    #[test]
    fn queued_telemetry_never_grants_control_and_hides_no_missed_deadline(
        ops in prop::collection::vec(
            prop_oneof![
                // Mode, armed, and whether more is queued behind it.
                5 => (prop_oneof![3 => Just(4u32), 1 => pilot_mode()],
                      prop::bool::weighted(0.8), any::<bool>())
                    .prop_map(|(m, a, q)| (0u8, m, a, q)),
                3 => Just((1u8, 0u32, false, false)),
                5 => (1u32..=60).prop_map(|n| (2u8, n, false, false)),
                2 => any::<bool>().prop_map(|q| (3u8, 0, false, q)),
            ],
            1..200,
        )
    ) {
        let cfg = shipped().supervisor;
        let (guided, timeout) = (cfg.guided_mode, cfg.companion_heartbeat_timeout_ms);
        let mut s = Supervisor::new(cfg, 0);
        let (mut now, mut heard, mut queued) = (0u64, 0u64, false);
        let mut view: Option<(u32, bool)> = None;
        // Whether the current silence had its stop, and whether the companion
        // came back from a silence that did not.
        let (mut stopped, mut missed) = (false, false);
        for (kind, n, armed, q) in ops {
            let before = s.state();
            let flying_guided = view == Some((guided, true));
            let actions = match kind {
                0 => {
                    let hb = Heartbeat::decode(
                        &frame(VEHICLE, id::HEARTBEAT, &vehicle_heartbeat(n, armed))
                            .payload_padded(),
                    );
                    queued = q;
                    view = Some((n, armed));
                    if n != guided {
                        stopped = false;
                    }
                    if !q && (n != guided || !armed) {
                        missed = false;
                    }
                    s.on_vehicle_heartbeat_queued(VEHICLE.0, VEHICLE.1, &hb, now, q)
                }
                1 => {
                    missed |= flying_guided && !stopped && now - heard > timeout;
                    heard = now;
                    s.on_companion_heartbeat(COMPANION.0, COMPANION.1, now)
                }
                2 => {
                    now += u64::from(n) * TICK_MS;
                    s.tick(now)
                }
                _ => {
                    queued = q;
                    s.set_vehicle_backlog(q, now);
                    s.tick(now)
                }
            };
            if actions.contains(&Action::SendZeroVelocity) {
                (stopped, missed) = (true, false);
            }
            if s.state() == State::Active {
                stopped = false;
            }
            if queued {
                prop_assert!(s.gate_control(now).is_err());
                let acts_on_old_mode = actions.iter().any(|a| matches!(
                    a,
                    Action::SendFallbackMode(_) | Action::Report(Event::ControlRestored { .. })
                ));
                prop_assert!(!acts_on_old_mode, "{:?}", actions);
                prop_assert!(before == State::Active || s.state() != State::Active);
            } else if view == Some((guided, true)) {
                prop_assert!(!missed, "a missed deadline was forgotten");
                if now - heard > timeout {
                    prop_assert!(stopped, "no stop for a silent companion");
                }
            } else {
                missed = false;
            }
        }
    }

    /// The bare state machine, without the routing core around it.
    #[test]
    fn supervisor_never_restores_authority_on_companion_input(
        ops in prop::collection::vec(
            prop_oneof![
                4 => (pilot_mode(), any::<bool>()).prop_map(|(m, a)| (0u8, m, a)),
                4 => Just((1u8, 0u32, false)),
                4 => (1u32..=120).prop_map(|n| (2u8, n, false)),
                2 => companion_mode().prop_map(|m| (3u8, m, false)),
                1 => (pilot_mode(), any::<bool>()).prop_map(|(m, a)| (4u8, m, a)),
            ],
            1..200,
        )
    ) {
        let cfg = shipped().supervisor;
        let (guided, fallback, escalation) =
            (cfg.guided_mode, cfg.fallback_mode, cfg.escalation_mode);
        let timeout = cfg.companion_heartbeat_timeout_ms;
        let state_timeout = cfg.vehicle_state_timeout_ms;
        let mut vehicle_hb: Option<u64> = None;
        let mut s = Supervisor::new(cfg, 0);
        let mut now = 0u64;
        let mut reported: Option<(u32, bool)> = None;
        let mut companion_hb = 0u64;
        for (kind, n, flag) in ops {
            let before = s.state();
            let actions = match kind {
                0 => {
                    reported = Some((n, flag));
                    vehicle_hb = Some(now);
                    let hb = Heartbeat::decode(
                        &frame(VEHICLE, id::HEARTBEAT, &vehicle_heartbeat(n, flag)).payload_padded(),
                    );
                    s.on_vehicle_heartbeat(VEHICLE.0, VEHICLE.1, &hb, now)
                }
                1 => {
                    companion_hb = now;
                    s.on_companion_heartbeat(COMPANION.0, COMPANION.1, now)
                }
                2 => {
                    now += n as u64 * TICK_MS;
                    s.tick(now)
                }
                3 => {
                    s.note_companion_mode_request(n, now);
                    Vec::new()
                }
                _ => {
                    // A heartbeat from a companion or a ground station that
                    // arrives on the autopilot link.
                    let hb = Heartbeat::decode(
                        &frame(COMPANION, id::HEARTBEAT, &vehicle_heartbeat(n, flag)).payload_padded(),
                    );
                    let a = s.on_vehicle_heartbeat(COMPANION.0, COMPANION.1, &hb, now);
                    prop_assert!(a.is_empty());
                    prop_assert_eq!(s.state(), before);
                    a
                }
            };
            let state = s.state();
            for a in &actions {
                match a {
                    Action::SendFallbackMode(m) => {
                        prop_assert!(*m == fallback || *m == escalation, "mode {}", m);
                        prop_assert_ne!(*m, guided);
                        // No mode command, the first one included, ever goes
                        // out on a stale view: the pilot may have switched
                        // modes in a heartbeat the guard has not seen.
                        prop_assert!(
                            vehicle_hb.is_some_and(|t| now - t <= state_timeout),
                            "DO_SET_MODE {} on a stale autopilot heartbeat",
                            m
                        );
                        prop_assert_eq!(reported, Some((guided, true)));
                    }
                    Action::Report(Event::WatchdogTrip { attempt, mode_sent, fallback_mode, .. }) => {
                        prop_assert_eq!(reported, Some((guided, true)));
                        prop_assert_eq!(state, State::WatchdogTripped);
                        // The zero-velocity setpoint always goes out; the
                        // report says truly whether a mode command did.
                        prop_assert!(actions.contains(&Action::SendZeroVelocity));
                        prop_assert_eq!(
                            *mode_sent,
                            actions.contains(&Action::SendFallbackMode(*fallback_mode))
                        );
                        prop_assert_eq!(*attempt == 0, !*mode_sent);
                    }
                    Action::Report(Event::PilotOverride { to_mode, .. }) => {
                        prop_assert_ne!(*to_mode, guided);
                        prop_assert_eq!(kind, 0);
                    }
                    _ => {}
                }
            }
            if matches!(kind, 1 | 3) {
                if matches!(before, State::YieldedToPilot | State::AwaitingVehicle) {
                    prop_assert_eq!(state, before);
                }
                if before == State::WatchdogTripped && state == State::Active {
                    prop_assert_eq!(reported.map(|(_, armed)| armed), Some(false));
                }
            }
            if state == State::Active {
                prop_assert_eq!(reported.map(|(m, _)| m), Some(guided));
            }
            let gate = s.gate_control(now);
            prop_assert_eq!(
                gate.is_ok(),
                state == State::Active
                    && now - companion_hb <= timeout
                    && vehicle_hb.is_some_and(|t| now - t <= state_timeout)
            );
        }
    }
}

/// The harness must be able to see the defect it guards against. This builds
/// a configuration the loader refuses (the guided mode on the companion's
/// allowlist) directly, and replays the shortest history that exposes it.
#[test]
fn harness_catches_a_guided_mode_allowlist() {
    let mut cfg = shipped();
    let guided = cfg.supervisor.guided_mode;
    cfg.policy.commands.allowed_modes.push(guided);
    let mut w = flying(cfg);
    // The pilot takes over between two autopilot heartbeats.
    w.step(&Op::PilotMode(5)).unwrap();
    let verdict = w.step(&Op::CompanionSetMode {
        mode: guided,
        int: false,
    });
    let message = format!("{:?}", verdict.expect_err("the reversal must be reported"));
    assert!(message.contains("guided mode"), "{message}");

    // With the shipped configuration the same history is harmless.
    let mut w = flying(shipped());
    w.step(&Op::PilotMode(5)).unwrap();
    w.step(&Op::CompanionSetMode {
        mode: guided,
        int: false,
    })
    .unwrap();
    assert_eq!(w.mode, 5);
    w.step(&Op::VehicleHeartbeat).unwrap();
    assert_eq!(w.guard.state(), State::YieldedToPilot);
    assert_eq!(w.yields, 1);
}

/// The properties are only worth something if the random histories actually
/// exercise authority: control frames must get through while ACTIVE.
#[test]
fn harness_forwards_control_while_active() {
    let mut w = flying(shipped());
    w.step(&Op::CompanionSetpoint).unwrap();
    w.step(&Op::CompanionSetMode { mode: 5, int: true })
        .unwrap();
    assert_eq!(w.control_forwarded, 2);
    assert_eq!(w.mode, 5);
}
