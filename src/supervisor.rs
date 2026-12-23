//! Companion heartbeat watchdog and pilot override yield.
//!
//! A deterministic state machine. It reads no clock: every entry point takes
//! a monotonic timestamp in milliseconds. It performs no I/O: it returns
//! [`Action`] values that the caller turns into MAVLink frames and audit
//! records.
//!
//! Control authority model:
//!
//! * The companion may steer the vehicle only while the autopilot reports the
//!   configured guided mode (ArduCopter GUIDED, custom_mode 4) and the
//!   companion heartbeat is fresh. That is the [`State::Active`] state.
//! * The moment the autopilot reports any other mode the supervisor enters
//!   [`State::YieldedToPilot`]. Only a mode change back to guided, which the
//!   companion itself cannot request while yielded, restores authority. It
//!   does so only once no newer autopilot data is waiting to be processed.
//! * If the companion heartbeat stalls while the vehicle is armed in guided
//!   mode the supervisor trips: it stops the vehicle, commands the fallback
//!   mode and stays in [`State::WatchdogTripped`] until the vehicle has left
//!   guided mode and later returned to it with a live companion. If the
//!   autopilot keeps refusing the fallback mode (LOITER needs a position
//!   estimate), the retries switch to the escalation mode (LAND).

use crate::messages::{Heartbeat, MAV_AUTOPILOT_INVALID, MAV_TYPE_GCS};

/// Supervisor configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupervisorConfig {
    /// Companion heartbeat age that trips the watchdog, milliseconds.
    pub companion_heartbeat_timeout_ms: u64,
    /// Autopilot heartbeat age after which vehicle state is unknown.
    pub vehicle_heartbeat_timeout_ms: u64,
    /// Autopilot heartbeat age after which companion control is refused in
    /// [`State::Active`], milliseconds. Shorter than
    /// `vehicle_heartbeat_timeout_ms`: a pilot mode change can only be seen
    /// in a heartbeat, so control must not outlive the last one for long.
    pub vehicle_state_timeout_ms: u64,
    /// Custom mode in which the companion may hold control (GUIDED = 4).
    pub guided_mode: u32,
    /// Custom mode commanded when the watchdog trips (LOITER = 5).
    pub fallback_mode: u32,
    /// Interval between fallback retries while still in guided mode.
    pub retry_interval_ms: u64,
    /// Custom mode the retries command instead of `fallback_mode` once the
    /// autopilot has refused the fallback `escalate_after_refusals` times
    /// (LAND = 9).
    pub escalation_mode: u32,
    /// Refused fallback attempts after which the retries escalate.
    pub escalate_after_refusals: u32,
    /// System id of the autopilot.
    pub vehicle_sysid: u8,
    /// Component id of the autopilot.
    pub vehicle_compid: u8,
    /// When set, only heartbeats from this system id feed the watchdog.
    pub companion_sysid: Option<u8>,
    /// When set, only heartbeats from this component id feed the watchdog.
    pub companion_compid: Option<u8>,
}

/// Control authority state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// No current autopilot heartbeat: mode and arming are unknown.
    AwaitingVehicle,
    /// Vehicle in guided mode, companion may command it.
    Active,
    /// Vehicle in a pilot mode, companion control is blocked.
    YieldedToPilot,
    /// Companion heartbeat was lost in flight, fallback commanded.
    WatchdogTripped,
}

impl State {
    /// Stable identifier used in audit records and the guard heartbeat.
    pub fn as_str(&self) -> &'static str {
        match self {
            State::AwaitingVehicle => "AWAITING_VEHICLE",
            State::Active => "ACTIVE",
            State::YieldedToPilot => "YIELDED_TO_PILOT",
            State::WatchdogTripped => "WATCHDOG_TRIPPED",
        }
    }

    /// Numeric code published in the guard heartbeat custom_mode field.
    pub fn code(&self) -> u32 {
        match self {
            State::AwaitingVehicle => 0,
            State::Active => 1,
            State::YieldedToPilot => 2,
            State::WatchdogTripped => 3,
        }
    }
}

/// Something the supervisor observed or decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// First usable autopilot heartbeat (or first after a silence).
    VehicleSeen {
        /// Reported custom mode.
        mode: u32,
        /// Reported arming state.
        armed: bool,
    },
    /// Autopilot heartbeat went silent.
    VehicleLost {
        /// Time since the last heartbeat.
        silent_ms: u64,
    },
    /// Vehicle armed, and the disarmed-to-armed transition itself was seen.
    Armed,
    /// Vehicle reported armed, but the moment of arming was not seen: it was
    /// already armed in the first heartbeat, or it armed during a heartbeat
    /// gap. The vehicle may already be in flight.
    ArmedUnobserved,
    /// Vehicle disarmed.
    Disarmed,
    /// Vehicle left guided mode while the companion held control.
    PilotOverride {
        /// Mode before the change.
        from_mode: u32,
        /// Mode after the change.
        to_mode: u32,
        /// True when a companion mode request explains the change.
        companion_requested: bool,
    },
    /// Watchdog fired or retried.
    WatchdogTrip {
        /// Age of the last companion heartbeat (or time since start).
        stale_ms: u64,
        /// Number of this mode command: 1 for the first, higher for
        /// retries, 0 for a trip whose mode command is held back.
        attempt: u32,
        /// Mode being commanded (or, when held back, the one planned).
        fallback_mode: u32,
        /// True when the fallback was refused often enough that the
        /// escalation mode is being commanded instead.
        escalated: bool,
        /// False when only the zero-velocity setpoint went out: the newest
        /// autopilot heartbeat was too old to know the vehicle is still in
        /// guided, so the mode command waits for a fresh one.
        mode_sent: bool,
    },
    /// Vehicle left guided mode after a trip.
    FallbackConfirmed {
        /// Mode the vehicle is now in.
        mode: u32,
        /// Time from the trip to this heartbeat.
        latency_ms: u64,
    },
    /// Companion control authority restored.
    ControlRestored {
        /// Why control came back.
        reason: &'static str,
    },
}

/// Output of the state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Drop everything still waiting to be sent to the autopilot. The vehicle
    /// just left guided mode or disarmed, so whatever was decided before is
    /// void: a queued fallback command would override the pilot's mode.
    CancelPending,
    /// Send a zero-velocity setpoint to the autopilot.
    SendZeroVelocity,
    /// Command the autopilot into this custom mode.
    SendFallbackMode(u32),
    /// Record this event.
    Report(Event),
}

#[derive(Debug, Clone, Copy)]
struct Vehicle {
    mode: u32,
    armed: bool,
    last_hb_ms: u64,
    /// False once a heartbeat without a mode has changed `armed`: the mode is
    /// then from before that change and allows nothing.
    mode_current: bool,
}

#[derive(Debug, Clone, Copy)]
struct Trip {
    at_ms: u64,
    last_action_ms: u64,
    /// Mode commands sent so far. 0 while the first one waits for a fresh
    /// autopilot heartbeat.
    attempts: u32,
    /// Attempts the autopilot visibly refused: a heartbeat arrived well after
    /// the command and still reported the guided mode. Each heartbeat counts
    /// at most once.
    refusals: u32,
    /// When the oldest mode command that no heartbeat has judged yet was
    /// sent. Later retries do not move it: with retries more frequent than
    /// heartbeats, the newest command is always too young to be judged.
    unjudged_ms: Option<u64>,
    left_guided: bool,
}

/// The watchdog and override state machine.
#[derive(Debug, Clone)]
pub struct Supervisor {
    cfg: SupervisorConfig,
    state: State,
    vehicle: Option<Vehicle>,
    companion_last_hb_ms: Option<u64>,
    start_ms: u64,
    trip: Option<Trip>,
    companion_mode_request: Option<(u32, u64)>,
    /// Since when flight controller data newer than `vehicle` has been waiting
    /// without a break, see [`Supervisor::set_vehicle_backlog`].
    backlog_since_ms: Option<u64>,
    /// Length of a companion silence past the deadline that ended while the
    /// watchdog was waiting for the queue. Judged once the queue is empty.
    missed_deadline_ms: Option<u64>,
}

/// Window in which a guided-mode exit is attributed to a companion request.
const COMPANION_REQUEST_WINDOW_MS: u64 = 3000;

impl Supervisor {
    /// Create a supervisor. `now_ms` starts the companion heartbeat grace
    /// period: a companion that has never been heard counts as stale only
    /// once a full timeout has elapsed.
    pub fn new(cfg: SupervisorConfig, now_ms: u64) -> Self {
        Supervisor {
            cfg,
            state: State::AwaitingVehicle,
            vehicle: None,
            companion_last_hb_ms: None,
            start_ms: now_ms,
            trip: None,
            companion_mode_request: None,
            backlog_since_ms: None,
            missed_deadline_ms: None,
        }
    }

    /// Say whether flight controller data that arrived after the newest
    /// processed heartbeat is still waiting. Call it before
    /// [`Supervisor::tick`] and [`Supervisor::on_companion_heartbeat`].
    ///
    /// While data waits, the mode in view may be out of date, so companion
    /// control is refused, no authority is restored and the watchdog sends no
    /// mode command. The decision falls once the queue is empty. A queue that
    /// stays busy for longer than `vehicle_state_timeout_ms`, or until the
    /// vehicle heartbeat expires, counts as a stale view: the watchdog can
    /// then still trip, but sends only the zero-velocity setpoint, which a
    /// pilot mode ignores, and holds the mode command back.
    pub fn set_vehicle_backlog(&mut self, pending: bool, now_ms: u64) {
        self.backlog_since_ms = pending.then(|| self.backlog_since_ms.unwrap_or(now_ms));
    }

    /// Current control authority state.
    pub fn state(&self) -> State {
        self.state
    }

    /// Last reported autopilot custom mode.
    pub fn vehicle_mode(&self) -> Option<u32> {
        self.vehicle.map(|v| v.mode)
    }

    /// Last reported arming state.
    pub fn vehicle_armed(&self) -> bool {
        self.vehicle.is_some_and(|v| v.armed)
    }

    /// True when the given source is the configured autopilot.
    pub fn is_vehicle(&self, sysid: u8, compid: u8) -> bool {
        sysid == self.cfg.vehicle_sysid && compid == self.cfg.vehicle_compid
    }

    /// Age of the newest companion heartbeat, or time since start when none
    /// has been received.
    pub fn companion_age_ms(&self, now_ms: u64) -> u64 {
        now_ms.saturating_sub(self.companion_last_hb_ms.unwrap_or(self.start_ms))
    }

    /// True when the companion heartbeat is older than the timeout.
    pub fn companion_stale(&self, now_ms: u64) -> bool {
        self.companion_age_ms(now_ms) > self.cfg.companion_heartbeat_timeout_ms
    }

    /// Age of the newest autopilot heartbeat, or `None` before the first.
    pub fn vehicle_age_ms(&self, now_ms: u64) -> Option<u64> {
        self.vehicle.map(|v| now_ms.saturating_sub(v.last_hb_ms))
    }

    /// Decide whether a companion control request may proceed right now.
    /// Returns the reason code when it may not.
    ///
    /// In [`State::Active`] the vehicle mode the decision rests on must be
    /// recent: a pilot mode switch shows up only in the next autopilot
    /// heartbeat, so once the newest one is older than
    /// `vehicle_state_timeout_ms` control is refused, long before the
    /// vehicle heartbeat timeout declares the autopilot lost. For the same
    /// reason control is refused while newer flight controller data waits, and
    /// until a companion deadline missed in that time has been judged.
    pub fn gate_control(&self, now_ms: u64) -> Result<(), &'static str> {
        match self.state {
            State::AwaitingVehicle => Err("vehicle_state_unknown"),
            State::YieldedToPilot => Err("yielded_to_pilot"),
            State::WatchdogTripped => Err("watchdog_tripped"),
            State::Active => {
                if self.companion_stale(now_ms) {
                    Err("companion_heartbeat_stale")
                } else if self
                    .vehicle_age_ms(now_ms)
                    .is_none_or(|age| age > self.cfg.vehicle_state_timeout_ms)
                    || self.vehicle.is_some_and(|v| !v.mode_current)
                {
                    Err("vehicle_state_stale")
                } else if self.backlog_since_ms.is_some() {
                    Err("vehicle_telemetry_queued")
                } else if self.missed_deadline_ms.is_some() {
                    Err("companion_deadline_missed")
                } else {
                    Ok(())
                }
            }
        }
    }

    /// Record that a companion mode-changing command was just forwarded, so
    /// that the resulting guided-mode exit is attributed correctly.
    pub fn note_companion_mode_request(&mut self, mode: u32, now_ms: u64) {
        self.companion_mode_request = Some((mode, now_ms));
    }

    /// Feed a HEARTBEAT received on the companion side.
    pub fn on_companion_heartbeat(&mut self, sysid: u8, compid: u8, now_ms: u64) -> Vec<Action> {
        if self.cfg.companion_sysid.is_some_and(|s| s != sysid)
            || self.cfg.companion_compid.is_some_and(|c| c != compid)
        {
            return Vec::new();
        }
        // A companion can never speak for the autopilot.
        if self.is_vehicle(sysid, compid) {
            return Vec::new();
        }
        let mut actions = Vec::new();
        // The silence this heartbeat ends is judged first. A companion that
        // came back after its deadline but before the next tick was still
        // lost, and refreshing the timestamp would hide it.
        self.evaluate(now_ms, &mut actions);
        if self.backlog_since_ms.is_some() && self.trip_due(now_ms) {
            // No verdict yet: the queue may hold a pilot's mode change. Keep
            // the overrun, or the queue would hide it.
            let silent = self.companion_age_ms(now_ms);
            self.missed_deadline_ms = self.missed_deadline_ms.max(Some(silent));
        }
        self.companion_last_hb_ms = Some(now_ms);
        self.evaluate(now_ms, &mut actions);
        actions
    }

    /// Feed a HEARTBEAT received on the flight controller link.
    ///
    /// Only heartbeats from the configured autopilot system and component are
    /// used. Heartbeats of ground stations, gimbals or companions that the
    /// autopilot routes onto this link can therefore not spoof vehicle state.
    /// A heartbeat without `MAV_MODE_FLAG_CUSTOM_MODE_ENABLED` does not say
    /// which mode the vehicle is in, so it refreshes nothing and the state goes
    /// stale. Its arming bit still counts: a disarm cancels pending commands.
    ///
    /// A heartbeat that ends a silence longer than the vehicle heartbeat
    /// timeout is a recovery, whether or not [`Supervisor::tick`] ran during
    /// the silence: the vehicle is declared lost first, so an arming that
    /// happened during the silence is reported as [`Event::ArmedUnobserved`],
    /// never as an observed [`Event::Armed`].
    pub fn on_vehicle_heartbeat(
        &mut self,
        sysid: u8,
        compid: u8,
        hb: &Heartbeat,
        now_ms: u64,
    ) -> Vec<Action> {
        self.on_vehicle_heartbeat_queued(sysid, compid, hb, now_ms, false)
    }

    /// Like [`Supervisor::on_vehicle_heartbeat`]. `superseded` says that newer
    /// flight controller bytes are already waiting, as after a link stall. The
    /// mode in this heartbeat may then be out of date, so it updates the state
    /// but sends nothing, see [`Supervisor::set_vehicle_backlog`].
    pub fn on_vehicle_heartbeat_queued(
        &mut self,
        sysid: u8,
        compid: u8,
        hb: &Heartbeat,
        now_ms: u64,
        superseded: bool,
    ) -> Vec<Action> {
        let mut actions = Vec::new();
        if !self.is_vehicle(sysid, compid)
            || hb.autopilot == MAV_AUTOPILOT_INVALID
            || hb.mav_type == MAV_TYPE_GCS
        {
            return actions;
        }
        self.set_vehicle_backlog(superseded, now_ms);
        // The previous heartbeat is judged against this heartbeat's own
        // arrival time, not against whatever the last tick concluded.
        self.expire_vehicle(now_ms, &mut actions);
        let Some(mode) = hb.flight_mode() else {
            self.on_arming_bit(hb.armed(), &mut actions);
            return actions;
        };
        let prev = self.vehicle;
        let now = Vehicle {
            mode,
            armed: hb.armed(),
            last_hb_ms: now_ms,
            mode_current: true,
        };
        self.vehicle = Some(now);
        let guided = now.mode == self.cfg.guided_mode;

        // First, so that nothing decided below is cancelled with the rest.
        let left_guided = prev.is_some_and(|p| p.mode == self.cfg.guided_mode) && !guided;
        let disarmed = prev.is_some_and(|p| p.armed) && !now.armed;
        if left_guided || disarmed {
            actions.push(Action::CancelPending);
        }

        self.report_arming(prev.map(|p| p.armed), now.armed, &mut actions);

        match self.state {
            State::AwaitingVehicle => {
                actions.push(Action::Report(Event::VehicleSeen {
                    mode: now.mode,
                    armed: now.armed,
                }));
                // A trip that was pending when the autopilot went silent stays
                // latched: only leaving and re-entering guided clears it.
                self.state = match self.trip.as_mut() {
                    Some(trip) => {
                        if !guided {
                            trip.left_guided = true;
                        }
                        State::WatchdogTripped
                    }
                    None if guided && !superseded => State::Active,
                    // Guided, but newer data waits: see settle_return.
                    None => State::YieldedToPilot,
                };
            }
            State::Active => {
                if !guided {
                    let companion_requested = matches!(
                        self.companion_mode_request,
                        Some((m, t)) if m == now.mode
                            && now_ms.saturating_sub(t) <= COMPANION_REQUEST_WINDOW_MS
                    );
                    self.state = State::YieldedToPilot;
                    actions.push(Action::Report(Event::PilotOverride {
                        from_mode: prev.map_or(self.cfg.guided_mode, |p| p.mode),
                        to_mode: now.mode,
                        companion_requested,
                    }));
                }
            }
            State::YieldedToPilot => {}
            State::WatchdogTripped => {
                if !guided {
                    if let Some(trip) = self.trip.as_mut() {
                        if !trip.left_guided {
                            trip.left_guided = true;
                            actions.push(Action::Report(Event::FallbackConfirmed {
                                mode: now.mode,
                                latency_ms: now_ms.saturating_sub(trip.at_ms),
                            }));
                        }
                    }
                }
            }
        }
        self.settle_return(now_ms, &mut actions);
        self.evaluate(now_ms, &mut actions);
        actions
    }

    /// Take the arming bit from a heartbeat that does not state a mode. The
    /// mode and its age stay as they are, and count for nothing after a change
    /// until a heartbeat with a mode arrives.
    fn on_arming_bit(&mut self, armed: bool, actions: &mut Vec<Action>) {
        let Some(v) = self.vehicle.as_mut().filter(|v| v.armed != armed) else {
            return;
        };
        v.armed = armed;
        v.mode_current = false;
        if !armed {
            actions.push(Action::CancelPending);
        }
        self.report_arming(Some(!armed), armed, actions);
    }

    /// Report a change of the arming state since the previous heartbeat. Call
    /// it after [`Supervisor::expire_vehicle`]: a state other than
    /// AwaitingVehicle then means that heartbeat was within the timeout.
    fn report_arming(&self, before: Option<bool>, armed: bool, actions: &mut Vec<Action>) {
        // Not armed is what a vehicle never heard from counts as.
        if before.unwrap_or(false) == armed {
            return;
        }
        actions.push(Action::Report(if !armed {
            Event::Disarmed
        } else if before.is_some() && self.state != State::AwaitingVehicle {
            Event::Armed
        } else {
            // The first heartbeat, or the first after a gap: it armed at a
            // moment and place nobody saw.
            Event::ArmedUnobserved
        }));
    }

    /// Advance time. Call this at least every few tens of milliseconds.
    pub fn tick(&mut self, now_ms: u64) -> Vec<Action> {
        let mut actions = Vec::new();
        self.expire_vehicle(now_ms, &mut actions);
        self.settle_return(now_ms, &mut actions);
        self.evaluate(now_ms, &mut actions);
        actions
    }

    /// Give control back after the vehicle left guided and returned to it,
    /// once the newest vehicle heartbeat shows guided, is recent, and nothing
    /// newer waits behind it. After a trip the companion must be alive too.
    /// Until then the state stays as it is. Never run on companion input.
    fn settle_return(&mut self, now_ms: u64, actions: &mut Vec<Action>) {
        if self.vehicle_mode() != Some(self.cfg.guided_mode) || !self.vehicle_fresh(now_ms) {
            return;
        }
        match self.state {
            State::YieldedToPilot => self.restore("vehicle_returned_to_guided", actions),
            State::WatchdogTripped
                if self.trip.is_some_and(|t| t.left_guided)
                    && !self.companion_stale(now_ms)
                    && self.missed_deadline_ms.is_none() =>
            {
                self.restore("companion_recovered_and_vehicle_guided", actions);
            }
            _ => {}
        }
    }

    /// Declare the autopilot lost once its newest heartbeat is older than the
    /// timeout. Both [`Supervisor::tick`] and vehicle heartbeat ingestion run
    /// this, so expiry never depends on whether a tick happened to fire
    /// between two heartbeats.
    fn expire_vehicle(&mut self, now_ms: u64, actions: &mut Vec<Action>) {
        let Some(v) = self.vehicle else {
            return;
        };
        let silent = now_ms.saturating_sub(v.last_hb_ms);
        if self.state != State::AwaitingVehicle && silent > self.cfg.vehicle_heartbeat_timeout_ms {
            self.state = State::AwaitingVehicle;
            actions.push(Action::Report(Event::VehicleLost { silent_ms: silent }));
        }
    }

    /// True when the newest autopilot heartbeat is recent enough to act on
    /// the mode it reports, and nothing newer is waiting.
    fn vehicle_fresh(&self, now_ms: u64) -> bool {
        self.backlog_since_ms.is_none()
            && self.vehicle.is_some_and(|v| v.mode_current)
            && self
                .vehicle_age_ms(now_ms)
                .is_some_and(|age| age <= self.cfg.vehicle_state_timeout_ms)
    }

    /// Send the zero-velocity setpoint and, when `send_mode`, the mode
    /// command for this attempt.
    fn fire(
        &mut self,
        now_ms: u64,
        attempt: u32,
        refusals: u32,
        send_mode: bool,
        actions: &mut Vec<Action>,
    ) {
        let escalated = refusals >= self.cfg.escalate_after_refusals;
        let mode = if escalated {
            self.cfg.escalation_mode
        } else {
            self.cfg.fallback_mode
        };
        actions.push(Action::SendZeroVelocity);
        if send_mode {
            actions.push(Action::SendFallbackMode(mode));
        }
        actions.push(Action::Report(Event::WatchdogTrip {
            stale_ms: self
                .companion_age_ms(now_ms)
                .max(self.missed_deadline_ms.take().unwrap_or(0)),
            attempt,
            fallback_mode: mode,
            escalated,
            mode_sent: send_mode,
        }));
    }

    /// Trip the watchdog. The zero-velocity setpoint goes out at once: the
    /// autopilot acts on it only in a guided mode, so it can stop a vehicle
    /// that still flies the dead companion's last target but cannot disturb
    /// a pilot mode. The mode command needs a fresh heartbeat that shows
    /// guided, or it would override a pilot takeover the guard has not seen
    /// yet. When the view is stale it waits for the next heartbeat: guided
    /// sends it then, any other mode ends the trip's mode commands.
    ///
    /// A trip on a lost vehicle leaves the state at [`State::AwaitingVehicle`]
    /// and stays latched for the next heartbeat.
    fn trip(&mut self, now_ms: u64, actions: &mut Vec<Action>) {
        let lost = self.state == State::AwaitingVehicle;
        let fresh = !lost && self.vehicle_fresh(now_ms);
        if !lost {
            self.state = State::WatchdogTripped;
        }
        self.trip = Some(Trip {
            at_ms: now_ms,
            last_action_ms: now_ms,
            attempts: u32::from(fresh),
            refusals: 0,
            unjudged_ms: fresh.then_some(now_ms),
            left_guided: false,
        });
        self.fire(now_ms, u32::from(fresh), 0, fresh, actions);
    }

    fn restore(&mut self, reason: &'static str, actions: &mut Vec<Action>) {
        self.state = State::Active;
        self.trip = None;
        actions.push(Action::Report(Event::ControlRestored { reason }));
    }

    /// True when the vehicle was last seen armed in guided, the companion is
    /// silent or was for too long while the queue was busy, and no trip has
    /// stopped the vehicle since it entered guided. The authority state does
    /// not matter: the stop is also due while a return to guided waits for the
    /// queue, and after the vehicle heartbeat has expired.
    fn trip_due(&self, now_ms: u64) -> bool {
        self.vehicle
            .is_some_and(|v| v.armed && v.mode == self.cfg.guided_mode)
            && (self.companion_stale(now_ms) || self.missed_deadline_ms.is_some())
            && self.trip.is_none_or(|t| t.left_guided)
    }

    fn evaluate(&mut self, now_ms: u64, actions: &mut Vec<Action>) {
        let Some(v) = self.vehicle else {
            return;
        };
        let guided = v.mode == self.cfg.guided_mode;
        let stale = self.companion_stale(now_ms);
        let trip_due = self.trip_due(now_ms);
        if let Some(since) = self.backlog_since_ms {
            // Newer telemetry waits. Only a trip may go ahead, and only when
            // the queue has not run empty for a whole state timeout, or when
            // the vehicle heartbeat expired before that.
            let overdue = self.state == State::AwaitingVehicle
                || now_ms.saturating_sub(since) > self.cfg.vehicle_state_timeout_ms;
            if trip_due && overdue {
                self.trip(now_ms, actions);
            }
            return;
        }
        if trip_due {
            self.trip(now_ms, actions);
            return;
        }
        // The newest mode is in view and asks for no stop: the pilot has the
        // vehicle, it is disarmed, or it was stopped already.
        self.missed_deadline_ms = None;
        match self.state {
            State::AwaitingVehicle | State::YieldedToPilot | State::Active => {}
            State::WatchdogTripped => {
                let Some(trip) = self.trip else {
                    // Unreachable by construction. Recover to the safe side.
                    self.trip(now_ms, actions);
                    return;
                };
                if !guided || trip.left_guided {
                    // A return to guided is up to settle_return.
                    return;
                }
                if v.armed {
                    // Still in guided as far as the guard knows: the fallback
                    // has not taken effect. A retry, fallback or escalation,
                    // goes out only on a fresh view of the vehicle. While the
                    // newest heartbeat is older than vehicle_state_timeout_ms
                    // the pilot may already have switched to a mode of their
                    // own in a heartbeat that was lost, and a mode command
                    // now would override it. The retry waits instead, and
                    // the next heartbeat either shows guided (the retry goes
                    // out at once) or shows the pilot's mode (retries end).
                    let fresh = self.vehicle_fresh(now_ms);
                    // A command counts as refused when a heartbeat from at
                    // least half a retry interval later still reports guided.
                    // One sent before the autopilot acted on the command
                    // proves nothing.
                    let settle = self.cfg.retry_interval_ms / 2;
                    let mut trip = trip;
                    if trip.unjudged_ms.is_some_and(|t| v.last_hb_ms >= t + settle) {
                        trip.refusals += 1;
                        // Attempts are a full interval apart, so only the
                        // newest can still be too young for this heartbeat.
                        trip.unjudged_ms = (trip.last_action_ms + settle > v.last_hb_ms)
                            .then_some(trip.last_action_ms);
                        self.trip = Some(trip);
                    }
                    if fresh && trip.attempts == 0 {
                        // The trip found the view stale and held the first
                        // mode command back. This fresh heartbeat still shows
                        // guided: send it now.
                        self.trip = Some(Trip {
                            last_action_ms: now_ms,
                            attempts: 1,
                            unjudged_ms: Some(now_ms),
                            ..trip
                        });
                        self.fire(now_ms, 1, 0, true, actions);
                    } else if fresh
                        && now_ms.saturating_sub(trip.last_action_ms) >= self.cfg.retry_interval_ms
                    {
                        let attempt = trip.attempts + 1;
                        self.trip = Some(Trip {
                            last_action_ms: now_ms,
                            attempts: attempt,
                            unjudged_ms: trip.unjudged_ms.or(Some(now_ms)),
                            ..trip
                        });
                        self.fire(now_ms, attempt, trip.refusals, true, actions);
                    }
                } else if !stale && self.vehicle_fresh(now_ms) {
                    // Disarmed on the ground without ever leaving guided. An
                    // old heartbeat does not count: it may have armed since.
                    self.restore("vehicle_disarmed_and_companion_recovered", actions);
                }
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn test_config() -> SupervisorConfig {
        SupervisorConfig {
            companion_heartbeat_timeout_ms: 500,
            vehicle_heartbeat_timeout_ms: 3000,
            vehicle_state_timeout_ms: 500,
            guided_mode: 4,
            fallback_mode: 5,
            retry_interval_ms: 1000,
            escalation_mode: 9,
            escalate_after_refusals: 2,
            vehicle_sysid: 1,
            vehicle_compid: 1,
            companion_sysid: None,
            companion_compid: None,
        }
    }

    pub(crate) fn hb(mode: u32, armed: bool) -> Heartbeat {
        Heartbeat {
            custom_mode: mode,
            mav_type: 2,
            autopilot: 3,
            base_mode: 0x51 | if armed { 0x80 } else { 0 },
            system_status: 4,
            mavlink_version: 3,
        }
    }

    fn events(actions: &[Action]) -> Vec<&Event> {
        actions
            .iter()
            .filter_map(|a| match a {
                Action::Report(e) => Some(e),
                _ => None,
            })
            .collect()
    }

    fn has_trip(actions: &[Action]) -> bool {
        actions.contains(&Action::SendZeroVelocity)
            && actions.contains(&Action::SendFallbackMode(5))
            && events(actions)
                .iter()
                .any(|e| matches!(e, Event::WatchdogTrip { .. }))
    }

    /// Supervisor that is Active, armed and flying with a live companion.
    fn flying(now: u64) -> Supervisor {
        let mut s = Supervisor::new(test_config(), 0);
        s.on_companion_heartbeat(255, 190, now);
        s.on_vehicle_heartbeat(1, 1, &hb(4, true), now);
        assert_eq!(s.state(), State::Active);
        s
    }

    /// Newer telemetry is queued behind an old GUIDED heartbeat and the tick
    /// is due. The mode in view may be out of date, so nothing is decided
    /// until the queue is empty, and the pilot's mode then ends the matter.
    #[test]
    fn tick_waits_for_queued_vehicle_telemetry() {
        for last_mode in [0, 4] {
            let mut s = flying(0);
            assert!(s
                .on_vehicle_heartbeat_queued(1, 1, &hb(4, true), 600, true)
                .is_empty());
            for t in [600, 610, 620] {
                s.set_vehicle_backlog(true, t);
                assert_eq!(s.tick(t), Vec::new(), "tick on an outdated mode at {t}");
            }
            let a = s.on_vehicle_heartbeat_queued(1, 1, &hb(last_mode, true), 630, false);
            s.set_vehicle_backlog(false, 630);
            if last_mode == 4 {
                assert!(has_trip(&a), "still guided: the trip goes out now");
            } else {
                assert_eq!(s.state(), State::YieldedToPilot);
                assert!(!a.contains(&Action::SendZeroVelocity), "{a:?}");
                assert_eq!(s.tick(640), Vec::new());
            }
        }
    }

    /// The companion's own heartbeat runs the same evaluation as the tick.
    #[test]
    fn companion_heartbeat_waits_for_queued_vehicle_telemetry() {
        // A retry of the mode command is due.
        let mut s = flying(0);
        assert!(has_trip(&s.on_vehicle_heartbeat(1, 1, &hb(4, true), 501)));
        s.on_vehicle_heartbeat_queued(1, 1, &hb(4, true), 1600, true);
        s.set_vehicle_backlog(true, 1600);
        let a = s.on_companion_heartbeat(255, 190, 1600);
        assert_eq!(a, Vec::new(), "mode command on an outdated mode");

        // The pilot took over and the view shows a passing return to guided.
        s.on_vehicle_heartbeat(1, 1, &hb(0, true), 1700);
        s.on_vehicle_heartbeat_queued(1, 1, &hb(4, true), 1800, true);
        let a = s.on_companion_heartbeat(255, 190, 1800);
        assert_eq!(a, Vec::new());
        assert_eq!(s.state(), State::WatchdogTripped, "authority restored");
        s.on_vehicle_heartbeat(1, 1, &hb(0, true), 1810);
        assert_eq!(s.state(), State::WatchdogTripped);
        // Once guided is the newest mode, authority does come back.
        s.on_vehicle_heartbeat(1, 1, &hb(4, true), 1900);
        assert_eq!(s.state(), State::Active);
    }

    /// A queue that never runs empty must not switch the watchdog off. The
    /// trip then stops the vehicle and holds the mode command back.
    #[test]
    fn endless_backlog_trips_without_a_mode_command() {
        let mut s = flying(0);
        let mut actions = Vec::new();
        for t in (600..=1200).step_by(10) {
            let mut a = s.on_vehicle_heartbeat_queued(1, 1, &hb(4, true), t, true);
            s.set_vehicle_backlog(true, t);
            a.extend(s.tick(t));
            assert!(t > 1100 || a.is_empty(), "{t}: {a:?}");
            actions.extend(a);
        }
        assert_eq!(s.state(), State::WatchdogTripped);
        let stops = actions
            .iter()
            .filter(|a| **a == Action::SendZeroVelocity)
            .count();
        assert_eq!(stops, 1);
        assert!(!actions
            .iter()
            .any(|a| matches!(a, Action::SendFallbackMode(_))));
        // The queue is empty again and the vehicle is still guided.
        let a = s.on_vehicle_heartbeat(1, 1, &hb(4, true), 1300);
        assert!(a.contains(&Action::SendFallbackMode(5)), "{a:?}");
    }

    /// The pilot has control and the queue still holds telemetry behind an old
    /// GUIDED heartbeat. Control must not come back until the queue is empty.
    #[test]
    fn control_is_not_restored_while_vehicle_telemetry_is_queued() {
        for last_mode in [0, 4] {
            let mut s = flying(0);
            s.on_vehicle_heartbeat(1, 1, &hb(0, true), 100);
            assert_eq!(s.state(), State::YieldedToPilot);
            let mut a = s.on_vehicle_heartbeat_queued(1, 1, &hb(4, true), 200, true);
            for t in [200, 210, 220] {
                s.set_vehicle_backlog(true, t);
                a.extend(s.tick(t));
                a.extend(s.on_companion_heartbeat(255, 190, t));
                assert_eq!(s.state(), State::YieldedToPilot, "at {t}");
                assert!(s.gate_control(t).is_err(), "control allowed at {t}");
            }
            assert_eq!(a, Vec::new());
            let a = s.on_vehicle_heartbeat_queued(1, 1, &hb(last_mode, true), 230, false);
            if last_mode == 4 {
                assert_eq!(events(&a).len(), 1);
                assert_eq!(s.gate_control(230), Ok(()));
            } else {
                // The passing GUIDED ends. Nothing is sent, and what may
                // still wait for the autopilot is void.
                assert_eq!(a, vec![Action::CancelPending]);
                assert_eq!(s.gate_control(230), Err("yielded_to_pilot"));
            }
        }
    }

    /// The queue behind the GUIDED heartbeat held no further heartbeat: the
    /// tick that finds it empty gives control back, a companion frame never.
    #[test]
    fn deferred_restoration_completes_on_the_tick_after_the_queue_drains() {
        let mut s = flying(0);
        s.on_vehicle_heartbeat(1, 1, &hb(0, true), 100);
        s.on_vehicle_heartbeat_queued(1, 1, &hb(4, true), 200, true);
        s.set_vehicle_backlog(false, 205);
        assert_eq!(s.on_companion_heartbeat(255, 190, 205), Vec::new());
        assert_eq!(s.gate_control(205), Err("yielded_to_pilot"));
        let a = s.tick(210);
        assert_eq!(
            events(&a),
            vec![&Event::ControlRestored {
                reason: "vehicle_returned_to_guided"
            }]
        );
        assert_eq!(s.gate_control(210), Ok(()));

        // The same after a trip whose fallback was confirmed.
        let mut s = flying(0);
        assert!(has_trip(&s.on_vehicle_heartbeat(1, 1, &hb(4, true), 501)));
        s.on_vehicle_heartbeat(1, 1, &hb(5, true), 600);
        s.on_companion_heartbeat(255, 190, 650);
        s.on_vehicle_heartbeat_queued(1, 1, &hb(4, true), 700, true);
        s.set_vehicle_backlog(false, 705);
        assert_eq!(s.on_companion_heartbeat(255, 190, 705), Vec::new());
        assert_eq!(s.gate_control(705), Err("watchdog_tripped"));
        assert_eq!(events(&s.tick(710)).len(), 1);
        assert_eq!(s.gate_control(710), Ok(()));

        // Drained too late: that heartbeat no longer proves the mode.
        let mut s = flying(0);
        s.on_vehicle_heartbeat(1, 1, &hb(0, true), 100);
        s.on_vehicle_heartbeat_queued(1, 1, &hb(4, true), 200, true);
        s.on_companion_heartbeat(255, 190, 400);
        s.on_companion_heartbeat(255, 190, 700);
        s.set_vehicle_backlog(false, 701);
        assert_eq!(s.tick(701), Vec::new());
        assert_eq!(s.state(), State::YieldedToPilot);
    }

    /// The same after a vehicle silence, and for control that is already held.
    #[test]
    fn queued_vehicle_telemetry_refuses_control_in_every_state() {
        let mut s = flying(0);
        assert_eq!(s.gate_control(10), Ok(()));
        s.set_vehicle_backlog(true, 10);
        assert_eq!(s.state(), State::Active);
        assert_eq!(s.gate_control(10), Err("vehicle_telemetry_queued"));
        s.set_vehicle_backlog(false, 20);
        assert_eq!(s.gate_control(20), Ok(()));

        let mut s = Supervisor::new(test_config(), 0);
        s.on_companion_heartbeat(255, 190, 10);
        s.on_vehicle_heartbeat_queued(1, 1, &hb(4, true), 10, true);
        assert_ne!(s.state(), State::Active);
        assert!(s.gate_control(10).is_err());
        s.set_vehicle_backlog(false, 20);
        s.tick(20);
        assert_eq!(s.gate_control(20), Ok(()));
    }

    /// Run ticks through a flood in which no heartbeat is processed. Returns
    /// the times of the stops and whether any mode command went out.
    fn flood(s: &mut Supervisor, from: u64, backlog_at: u64, to: u64) -> (Vec<u64>, bool) {
        let (mut stops, mut mode) = (Vec::new(), false);
        for t in (from..=to).step_by(10) {
            s.set_vehicle_backlog(t >= backlog_at, t);
            let a = s.tick(t);
            if a.contains(&Action::SendZeroVelocity) {
                stops.push(t);
            }
            mode |= sends_mode(&a);
        }
        (stops, mode)
    }

    /// The vehicle heartbeat expires before the queue counts as stale. The
    /// stop must go out all the same, once and without a mode command.
    #[test]
    fn flood_stop_survives_the_vehicle_heartbeat_expiry() {
        // All timeouts are 1000 ms and the queue fills at once.
        let mut cfg = test_config();
        cfg.companion_heartbeat_timeout_ms = 1000;
        cfg.vehicle_heartbeat_timeout_ms = 1000;
        cfg.vehicle_state_timeout_ms = 1000;
        let mut equal = Supervisor::new(cfg, 0);
        equal.on_companion_heartbeat(255, 190, 0);
        equal.on_vehicle_heartbeat(1, 1, &hb(4, true), 0);
        assert_eq!(flood(&mut equal, 10, 10, 5000), (vec![1010], false));

        // The shipped timeouts: queue at 2600, companion stale at 2810,
        // vehicle expired at 3010, queue older than 500 ms only at 3110.
        let mut shipped = flying(0);
        for t in (300..=2300).step_by(400) {
            shipped.on_companion_heartbeat(255, 190, t);
        }
        assert_eq!(flood(&mut shipped, 2310, 2600, 6000), (vec![3010], false));

        // The queue empties and the vehicle is still guided: the mode command
        // that was held back goes out. In a pilot mode it never does.
        for (s, t) in [(equal, 5010), (shipped, 6010)] {
            assert_eq!(s.state(), State::AwaitingVehicle);
            let mut guided = s.clone();
            let a = guided.on_vehicle_heartbeat(1, 1, &hb(4, true), t);
            assert!(a.contains(&Action::SendFallbackMode(5)), "{a:?}");
            let mut pilot = s;
            assert!(!sends_mode(&pilot.on_vehicle_heartbeat(
                1,
                1,
                &hb(0, true),
                t
            )));
            assert_eq!(pilot.state(), State::WatchdogTripped);
        }
    }

    /// Whatever the order of queue start, companion loss and vehicle expiry,
    /// a flood gives exactly one stop and no mode command.
    #[test]
    fn flood_never_misses_the_stop() {
        for companion_ms in [200, 500, 1000, 4000] {
            for vehicle_ms in [500, 1000, 3000] {
                for backlog_at in (10..=4000).step_by(190) {
                    let mut cfg = test_config();
                    cfg.companion_heartbeat_timeout_ms = companion_ms;
                    cfg.vehicle_heartbeat_timeout_ms = vehicle_ms;
                    let mut s = Supervisor::new(cfg, 0);
                    s.on_companion_heartbeat(255, 190, 0);
                    s.on_vehicle_heartbeat(1, 1, &hb(4, true), 0);
                    // A stop before the queue starts may carry the mode.
                    let (stops, _) = flood(&mut s, 10, backlog_at, 9000);
                    assert_eq!(
                        stops.len(),
                        1,
                        "companion {companion_ms}, vehicle {vehicle_ms}, queue at {backlog_at}"
                    );
                }
            }
        }
    }

    /// Back in GUIDED with a dead companion while the queue never empties:
    /// deferring the restoration must not defer the stop as well.
    #[test]
    fn flood_stop_covers_a_return_to_guided() {
        // From a yield, and from a trip whose fallback was confirmed.
        for tripped in [false, true] {
            let mut s = flying(0);
            if tripped {
                assert!(has_trip(&s.on_vehicle_heartbeat(1, 1, &hb(4, true), 501)));
            }
            s.on_vehicle_heartbeat(1, 1, &hb(5, true), 600);
            let mut stops = 0;
            for t in (700..=4000).step_by(10) {
                let mut a = s.on_vehicle_heartbeat_queued(1, 1, &hb(4, true), t, true);
                a.extend(s.tick(t));
                assert!(!sends_mode(&a), "tripped {tripped}, {t}: {a:?}");
                assert!(s.gate_control(t).is_err());
                stops += a.iter().filter(|a| **a == Action::SendZeroVelocity).count();
            }
            assert_eq!(stops, 1, "tripped {tripped}");
            assert_eq!(s.state(), State::WatchdogTripped);
        }
    }

    #[test]
    fn starts_blocked_until_vehicle_heartbeat() {
        let mut s = Supervisor::new(test_config(), 0);
        assert_eq!(s.state(), State::AwaitingVehicle);
        assert_eq!(s.gate_control(0), Err("vehicle_state_unknown"));
        s.on_companion_heartbeat(255, 190, 10);
        assert_eq!(s.gate_control(10), Err("vehicle_state_unknown"));
        let a = s.on_vehicle_heartbeat(1, 1, &hb(4, false), 20);
        assert!(matches!(
            events(&a)[0],
            Event::VehicleSeen {
                mode: 4,
                armed: false
            }
        ));
        assert_eq!(s.state(), State::Active);
        assert_eq!(s.gate_control(20), Ok(()));
    }

    #[test]
    fn vehicle_in_pilot_mode_at_startup_is_yielded() {
        let mut s = Supervisor::new(test_config(), 0);
        s.on_companion_heartbeat(255, 190, 10);
        s.on_vehicle_heartbeat(1, 1, &hb(0, false), 20);
        assert_eq!(s.state(), State::YieldedToPilot);
        assert_eq!(s.gate_control(20), Err("yielded_to_pilot"));
    }

    #[test]
    fn foreign_heartbeats_cannot_spoof_vehicle_state() {
        let mut s = Supervisor::new(test_config(), 0);
        s.on_companion_heartbeat(255, 190, 0);
        s.on_vehicle_heartbeat(1, 1, &hb(5, true), 0);
        assert_eq!(s.state(), State::YieldedToPilot);
        // Ground station, wrong component, wrong system, non-autopilot
        // component on the right ids: all ignored.
        let gcs = Heartbeat {
            mav_type: MAV_TYPE_GCS,
            ..hb(4, true)
        };
        let periph = Heartbeat {
            autopilot: MAV_AUTOPILOT_INVALID,
            ..hb(4, true)
        };
        assert!(s
            .on_vehicle_heartbeat(255, 190, &hb(4, true), 10)
            .is_empty());
        assert!(s.on_vehicle_heartbeat(1, 191, &hb(4, true), 10).is_empty());
        assert!(s.on_vehicle_heartbeat(2, 1, &hb(4, true), 10).is_empty());
        assert!(s.on_vehicle_heartbeat(1, 1, &gcs, 10).is_empty());
        assert!(s.on_vehicle_heartbeat(1, 1, &periph, 10).is_empty());
        assert_eq!(s.state(), State::YieldedToPilot);
        assert_eq!(s.vehicle_mode(), Some(5));
    }

    #[test]
    fn companion_heartbeat_with_vehicle_identity_is_ignored() {
        let mut s = Supervisor::new(test_config(), 0);
        s.on_companion_heartbeat(1, 1, 400);
        assert_eq!(s.companion_age_ms(600), 600);
    }

    #[test]
    fn companion_filter_restricts_watchdog_source() {
        let mut cfg = test_config();
        cfg.companion_sysid = Some(245);
        cfg.companion_compid = Some(191);
        let mut s = Supervisor::new(cfg, 0);
        s.on_companion_heartbeat(255, 190, 100);
        s.on_companion_heartbeat(245, 190, 100);
        assert_eq!(s.companion_age_ms(600), 600);
        s.on_companion_heartbeat(245, 191, 400);
        assert_eq!(s.companion_age_ms(600), 200);
    }

    #[test]
    fn watchdog_trips_exactly_after_timeout_when_armed_in_guided() {
        let mut s = flying(1000);
        assert!(s.on_vehicle_heartbeat(1, 1, &hb(4, true), 1400).is_empty());
        assert!(
            s.tick(1500).is_empty(),
            "exactly at the timeout is still fresh"
        );
        assert_eq!(s.gate_control(1500), Ok(()));
        let a = s.tick(1501);
        assert!(has_trip(&a));
        assert_eq!(
            a,
            vec![
                Action::SendZeroVelocity,
                Action::SendFallbackMode(5),
                Action::Report(Event::WatchdogTrip {
                    stale_ms: 501,
                    attempt: 1,
                    fallback_mode: 5,
                    escalated: false,
                    mode_sent: true,
                }),
            ]
        );
        assert_eq!(s.state(), State::WatchdogTripped);
        assert_eq!(s.gate_control(1501), Err("watchdog_tripped"));
    }

    #[test]
    fn heartbeats_keep_the_watchdog_quiet() {
        let mut s = flying(0);
        for t in (200..=10_000).step_by(200) {
            assert!(s.on_companion_heartbeat(255, 190, t).is_empty());
            assert!(s.tick(t + 100).is_empty());
            if t % 1000 == 0 {
                assert!(s.on_vehicle_heartbeat(1, 1, &hb(4, true), t).is_empty());
            }
        }
        assert_eq!(s.state(), State::Active);
    }

    #[test]
    fn watchdog_does_not_trip_when_disarmed_but_control_is_gated() {
        let mut s = Supervisor::new(test_config(), 0);
        s.on_companion_heartbeat(255, 190, 0);
        s.on_vehicle_heartbeat(1, 1, &hb(4, false), 0);
        s.on_vehicle_heartbeat(1, 1, &hb(4, false), 4000);
        assert!(s.tick(5000).is_empty());
        assert_eq!(s.state(), State::Active);
        assert_eq!(s.gate_control(5000), Err("companion_heartbeat_stale"));
    }

    #[test]
    fn watchdog_does_not_trip_outside_guided() {
        let mut s = Supervisor::new(test_config(), 0);
        s.on_companion_heartbeat(255, 190, 0);
        s.on_vehicle_heartbeat(1, 1, &hb(5, true), 0);
        s.on_vehicle_heartbeat(1, 1, &hb(5, true), 4000);
        assert!(s.tick(5000).is_empty());
        assert_eq!(s.state(), State::YieldedToPilot);
    }

    #[test]
    fn never_seen_companion_trips_after_grace_period() {
        let mut s = Supervisor::new(test_config(), 1000);
        let a = s.on_vehicle_heartbeat(1, 1, &hb(4, true), 1100);
        assert!(!has_trip(&a), "within the startup grace period");
        assert!(has_trip(&s.tick(1501)));
    }

    #[test]
    fn fallback_is_retried_until_the_vehicle_leaves_guided() {
        let mut s = flying(0);
        s.on_vehicle_heartbeat(1, 1, &hb(4, true), 200);
        assert!(has_trip(&s.tick(501)));
        assert!(s.tick(1000).is_empty());
        // Retries need a fresh autopilot heartbeat that still shows GUIDED.
        s.on_vehicle_heartbeat(1, 1, &hb(4, true), 1200);
        let a = s.tick(1501);
        assert!(matches!(
            events(&a)[0],
            Event::WatchdogTrip { attempt: 2, .. }
        ));
        assert!(has_trip(&a));
        // Heartbeat recovery alone does not cancel the fallback or unblock.
        s.on_companion_heartbeat(255, 190, 1600);
        assert_eq!(s.gate_control(1600), Err("watchdog_tripped"));
        s.on_vehicle_heartbeat(1, 1, &hb(4, true), 2200);
        let a = s.tick(2501);
        // The third attempt is the LAND escalation (see the L3 tests).
        assert!(matches!(
            events(&a)[0],
            Event::WatchdogTrip {
                attempt: 3,
                fallback_mode: 9,
                ..
            }
        ));
        // The autopilot reports LOITER: retries stop.
        let a = s.on_vehicle_heartbeat(1, 1, &hb(5, true), 2600);
        assert_eq!(
            events(&a),
            vec![&Event::FallbackConfirmed {
                mode: 5,
                latency_ms: 2099
            }]
        );
        assert!(s.tick(3500).is_empty());
        assert_eq!(s.state(), State::WatchdogTripped);
    }

    /// The mode a trip or retry commanded, with its escalation flag.
    fn commanded(actions: &[Action]) -> Option<(u32, u32, bool)> {
        events(actions).iter().find_map(|e| match e {
            Event::WatchdogTrip {
                attempt,
                fallback_mode,
                escalated,
                mode_sent,
                ..
            } => {
                assert!(actions.contains(&Action::SendZeroVelocity));
                if *mode_sent {
                    assert!(actions.contains(&Action::SendFallbackMode(*fallback_mode)));
                    Some((*attempt, *fallback_mode, *escalated))
                } else {
                    assert!(!sends_mode(actions), "held trip sent a mode command");
                    None
                }
            }
            _ => None,
        })
    }
    fn sends_mode(actions: &[Action]) -> bool {
        actions
            .iter()
            .any(|a| matches!(a, Action::SendFallbackMode(_)))
    }

    /// L3: LOITER needs a position estimate, so the autopilot can refuse it
    /// and stay in GUIDED. After two attempts that heartbeats show refused,
    /// the retries command LAND, whether or not the companion has come back.
    #[test]
    fn l3_refused_fallback_escalates_to_land() {
        let mut s = flying(0);
        s.on_vehicle_heartbeat(1, 1, &hb(4, true), 200);
        assert_eq!(commanded(&s.tick(501)), Some((1, 5, false)));
        // Heartbeats well after each command still report GUIDED.
        assert!(s.on_vehicle_heartbeat(1, 1, &hb(4, true), 1200).is_empty());
        assert_eq!(commanded(&s.tick(1501)), Some((2, 5, false)));
        // The companion comes back: the trip stays latched and escalates.
        s.on_companion_heartbeat(255, 190, 1600);
        assert_eq!(s.gate_control(1600), Err("watchdog_tripped"));
        s.on_companion_heartbeat(255, 190, 2000);
        assert!(s.on_vehicle_heartbeat(1, 1, &hb(4, true), 2200).is_empty());
        assert_eq!(commanded(&s.tick(2501)), Some((3, 9, true)));
        // Escalation stays on for the rest of this trip.
        s.on_vehicle_heartbeat(1, 1, &hb(4, true), 3100);
        assert!(s.tick(3400).is_empty());
        assert_eq!(commanded(&s.tick(3501)), Some((4, 9, true)));
        // The autopilot accepts LAND: retries stop.
        let a = s.on_vehicle_heartbeat(1, 1, &hb(9, true), 3600);
        assert_eq!(
            events(&a),
            vec![&Event::FallbackConfirmed {
                mode: 9,
                latency_ms: 3099
            }]
        );
        assert!(s.tick(4600).is_empty());
        assert_eq!(s.state(), State::WatchdogTripped);
        // A later trip starts from the configured fallback again.
        let a = s.on_vehicle_heartbeat(1, 1, &hb(4, true), 4700);
        assert_eq!(commanded(&a), Some((1, 5, false)));
    }

    /// Review fix: a retry, and above all the LAND escalation, goes out only
    /// on a fresh view of the vehicle. With the newest heartbeat older than
    /// vehicle_state_timeout_ms the pilot may have switched modes unseen, so
    /// the retry waits for the next heartbeat instead of overriding them.
    #[test]
    fn l3_stale_heartbeat_holds_back_the_escalation() {
        // Two refusals, so the next retry would be LAND.
        let two_refusals = || {
            let mut s = flying(0);
            s.on_vehicle_heartbeat(1, 1, &hb(4, true), 200);
            assert_eq!(commanded(&s.tick(501)), Some((1, 5, false)));
            s.on_vehicle_heartbeat(1, 1, &hb(4, true), 1200);
            assert_eq!(commanded(&s.tick(1501)), Some((2, 5, false)));
            // The last heartbeat, then silence.
            s.on_vehicle_heartbeat(1, 1, &hb(4, true), 1900);
            s
        };
        let mut s = two_refusals();
        // Due at 2501, but the newest heartbeat is 601 ms old.
        assert!(s.tick(2501).is_empty());
        assert!(s.tick(2900).is_empty());
        assert_eq!(s.state(), State::WatchdogTripped);
        // A fresh heartbeat that still shows GUIDED releases it at once.
        assert_eq!(
            commanded(&s.on_vehicle_heartbeat(1, 1, &hb(4, true), 3000)),
            Some((3, 9, true))
        );
        // Re-commanding LAND waits for fresh state just the same.
        assert!(s.tick(4000).is_empty());
        assert!(s.tick(4400).is_empty());

        // The plain LOITER retry is held back too.
        let mut s = flying(0);
        s.on_vehicle_heartbeat(1, 1, &hb(4, true), 200);
        assert_eq!(commanded(&s.tick(501)), Some((1, 5, false)));
        assert!(s.tick(1501).is_empty());
        assert!(s.tick(2501).is_empty());
    }

    /// Review fix: when the first fresh heartbeat after a stale spell shows a
    /// mode the pilot chose, retries and the escalation end there.
    #[test]
    fn l3_fresh_pilot_mode_ends_the_retries() {
        let mut s = flying(0);
        s.on_vehicle_heartbeat(1, 1, &hb(4, true), 200);
        assert_eq!(commanded(&s.tick(501)), Some((1, 5, false)));
        s.on_vehicle_heartbeat(1, 1, &hb(4, true), 1200);
        assert_eq!(commanded(&s.tick(1501)), Some((2, 5, false)));
        s.on_vehicle_heartbeat(1, 1, &hb(4, true), 1900);
        assert!(s.tick(2501).is_empty(), "stale: LAND held back");
        // The pilot switched to ALT_HOLD in a lost heartbeat.
        let a = s.on_vehicle_heartbeat(1, 1, &hb(2, true), 3000);
        assert_eq!(
            a,
            vec![
                Action::CancelPending,
                Action::Report(Event::FallbackConfirmed {
                    mode: 2,
                    latency_ms: 2499
                })
            ]
        );
        for t in [3500u64, 4000, 5000] {
            s.on_vehicle_heartbeat(1, 1, &hb(2, true), t);
            assert!(s.tick(t + 1).is_empty(), "t={t}");
        }
        assert_eq!(s.vehicle_mode(), Some(2));

        // Same after the escalation was already sent: LAND is not repeated
        // over the pilot's STABILIZE.
        let mut s = flying(0);
        s.on_vehicle_heartbeat(1, 1, &hb(4, true), 200);
        s.tick(501);
        s.on_vehicle_heartbeat(1, 1, &hb(4, true), 1200);
        s.tick(1501);
        s.on_vehicle_heartbeat(1, 1, &hb(4, true), 2200);
        assert_eq!(commanded(&s.tick(2501)), Some((3, 9, true)));
        assert!(s.tick(3501).is_empty(), "stale: LAND not repeated");
        let a = s.on_vehicle_heartbeat(1, 1, &hb(0, true), 3600);
        assert!(commanded(&a).is_none());
        assert!(s.tick(4601).is_empty());
    }

    /// Review fix: the first mode command needs a fresh view too. On a stale
    /// view the trip sends only the zero-velocity setpoint, which ArduCopter
    /// acts on only in a guided mode, so it cannot disturb a pilot mode.
    #[test]
    fn stale_view_trip_sends_the_setpoint_but_holds_the_mode_command() {
        let mut s = flying(0);
        // The newest autopilot heartbeat is 501 ms old at the trip.
        let a = s.tick(501);
        assert_eq!(
            a,
            vec![
                Action::SendZeroVelocity,
                Action::Report(Event::WatchdogTrip {
                    stale_ms: 501,
                    attempt: 0,
                    fallback_mode: 5,
                    escalated: false,
                    mode_sent: false,
                }),
            ]
        );
        assert_eq!(s.state(), State::WatchdogTripped);
        assert_eq!(s.gate_control(501), Err("watchdog_tripped"));
        // Still no heartbeat: nothing more goes out, however long it takes.
        for t in [800u64, 1501, 2501] {
            assert!(s.tick(t).is_empty(), "t={t}");
        }
    }

    #[test]
    fn held_mode_command_goes_out_on_the_next_fresh_guided_heartbeat() {
        let mut s = flying(0);
        assert!(commanded(&s.tick(501)).is_none());
        let a = s.on_vehicle_heartbeat(1, 1, &hb(4, true), 900);
        assert_eq!(commanded(&a), Some((1, 5, false)));
        assert!(has_trip(&a));
        // That command starts the retry clock: no repeat before 1900.
        s.on_vehicle_heartbeat(1, 1, &hb(4, true), 1500);
        assert!(s.tick(1899).is_empty());
        assert_eq!(commanded(&s.tick(1900)), Some((2, 5, false)));
        // The FallbackConfirmed latency still counts from the trip.
        let a = s.on_vehicle_heartbeat(1, 1, &hb(5, true), 2000);
        assert_eq!(
            events(&a),
            vec![&Event::FallbackConfirmed {
                mode: 5,
                latency_ms: 1499
            }]
        );
    }

    #[test]
    fn held_mode_command_is_dropped_when_the_fresh_heartbeat_shows_a_pilot_mode() {
        let mut s = flying(0);
        assert!(commanded(&s.tick(501)).is_none());
        // The pilot switched to ALT_HOLD in a lost heartbeat.
        let a = s.on_vehicle_heartbeat(1, 1, &hb(2, true), 900);
        assert_eq!(
            a,
            vec![
                Action::CancelPending,
                Action::Report(Event::FallbackConfirmed {
                    mode: 2,
                    latency_ms: 399
                })
            ]
        );
        for t in [1500u64, 2500, 3500] {
            assert!(!sends_mode(&s.on_vehicle_heartbeat(1, 1, &hb(2, true), t)));
            assert!(s.tick(t + 1).is_empty(), "t={t}");
        }
        assert_eq!(s.state(), State::WatchdogTripped);
    }

    #[test]
    fn l3_escalation_follows_the_configuration() {
        let mut cfg = test_config();
        cfg.escalate_after_refusals = 1;
        cfg.escalation_mode = 17;
        let mut s = Supervisor::new(cfg, 0);
        s.on_companion_heartbeat(255, 190, 0);
        s.on_vehicle_heartbeat(1, 1, &hb(4, true), 200);
        assert_eq!(commanded(&s.tick(501)), Some((1, 5, false)));
        s.on_vehicle_heartbeat(1, 1, &hb(4, true), 1100);
        assert_eq!(commanded(&s.tick(1501)), Some((2, 17, true)));
    }

    #[test]
    fn trip_stays_latched_across_a_vehicle_link_outage() {
        let mut s = flying(0);
        s.tick(501);
        let a = s.tick(4000);
        assert!(events(&a).contains(&&Event::VehicleLost { silent_ms: 4000 }));
        assert_eq!(s.state(), State::AwaitingVehicle);
        // The link returns with the vehicle still in guided and the
        // companion alive again: the trip has not been cleared by a pilot.
        s.on_companion_heartbeat(255, 190, 5000);
        s.on_vehicle_heartbeat(1, 1, &hb(4, true), 5000);
        assert_eq!(s.state(), State::WatchdogTripped);
        assert_eq!(s.gate_control(5000), Err("watchdog_tripped"));
        s.on_vehicle_heartbeat(1, 1, &hb(5, true), 5200);
        s.on_companion_heartbeat(255, 190, 5300);
        s.on_vehicle_heartbeat(1, 1, &hb(4, true), 5400);
        assert_eq!(s.state(), State::Active);
    }

    #[test]
    fn trip_clears_only_after_recovery_and_return_to_guided() {
        let mut s = flying(0);
        s.tick(501);
        s.on_vehicle_heartbeat(1, 1, &hb(5, true), 700);
        // Companion comes back while the vehicle is in LOITER: still blocked.
        s.on_companion_heartbeat(255, 190, 800);
        assert_eq!(s.state(), State::WatchdogTripped);
        assert_eq!(s.gate_control(800), Err("watchdog_tripped"));
        // Pilot switches back to GUIDED with a live companion: restored.
        s.on_companion_heartbeat(255, 190, 1000);
        let a = s.on_vehicle_heartbeat(1, 1, &hb(4, true), 1100);
        assert_eq!(
            events(&a),
            vec![&Event::ControlRestored {
                reason: "companion_recovered_and_vehicle_guided"
            }]
        );
        assert_eq!(s.state(), State::Active);
        assert_eq!(s.gate_control(1100), Ok(()));
    }

    #[test]
    fn returning_to_guided_with_dead_companion_trips_again() {
        let mut s = flying(0);
        s.tick(501);
        s.on_vehicle_heartbeat(1, 1, &hb(5, true), 700);
        let a = s.on_vehicle_heartbeat(1, 1, &hb(4, true), 3000);
        assert!(has_trip(&a));
        assert!(matches!(
            events(&a)[0],
            Event::WatchdogTrip { attempt: 1, .. }
        ));
        assert_eq!(s.state(), State::WatchdogTripped);
    }

    #[test]
    fn entering_guided_from_yield_with_dead_companion_trips_immediately() {
        let mut s = Supervisor::new(test_config(), 0);
        s.on_vehicle_heartbeat(1, 1, &hb(5, true), 100);
        assert_eq!(s.state(), State::YieldedToPilot);
        let a = s.on_vehicle_heartbeat(1, 1, &hb(4, true), 2000);
        assert!(has_trip(&a));
        assert_eq!(s.state(), State::WatchdogTripped);
    }

    #[test]
    fn tripped_on_ground_recovers_when_disarmed_and_companion_back() {
        let mut s = flying(0);
        s.tick(501);
        // Autopilot refused the fallback and then disarmed, still in guided.
        s.on_vehicle_heartbeat(1, 1, &hb(4, false), 900);
        assert_eq!(s.state(), State::WatchdogTripped);
        s.on_vehicle_heartbeat(1, 1, &hb(4, false), 4500);
        assert!(s.tick(4900).is_empty(), "no retries while disarmed");
        // 500 ms old: the last moment at which the heartbeat still counts.
        let a = s.on_companion_heartbeat(255, 190, 5000);
        assert_eq!(
            events(&a),
            vec![&Event::ControlRestored {
                reason: "vehicle_disarmed_and_companion_recovered"
            }]
        );
        assert_eq!(s.state(), State::Active);
    }

    /// A disarmed heartbeat past the freshness limit proves nothing: the
    /// vehicle may have armed since. It must not clear the trip, or the next
    /// armed guided heartbeat gives control without a confirmed mode exit.
    #[test]
    fn stale_disarmed_heartbeat_does_not_clear_the_trip() {
        let mut s = flying(0);
        s.tick(501);
        assert_eq!(s.state(), State::WatchdogTripped);
        s.on_vehicle_heartbeat(1, 1, &hb(4, false), 900);
        // The companion is back, but the disarmed heartbeat is 600 ms old.
        assert!(s.on_companion_heartbeat(255, 190, 1500).is_empty());
        assert!(s.tick(1501).is_empty());
        assert_eq!(s.state(), State::WatchdogTripped);
        s.on_vehicle_heartbeat(1, 1, &hb(4, true), 1600);
        assert_eq!(s.gate_control(1600), Err("watchdog_tripped"));

        // A fresh disarmed heartbeat with the companion alive does clear it.
        s.on_companion_heartbeat(255, 190, 1900);
        let a = s.on_vehicle_heartbeat(1, 1, &hb(4, false), 2000);
        assert!(events(&a).contains(&&Event::ControlRestored {
            reason: "vehicle_disarmed_and_companion_recovered"
        }));
        assert_eq!(s.gate_control(2000), Ok(()));
    }

    #[test]
    fn leaving_guided_yields_to_pilot_immediately() {
        let pilot_modes = [0u32, 2, 5, 6, 9, 16, 17, 21];
        for mode in pilot_modes {
            let mut s = flying(0);
            let a = s.on_vehicle_heartbeat(1, 1, &hb(mode, true), 100);
            assert_eq!(
                a,
                vec![
                    Action::CancelPending,
                    Action::Report(Event::PilotOverride {
                        from_mode: 4,
                        to_mode: mode,
                        companion_requested: false
                    })
                ],
                "mode {mode}"
            );
            assert_eq!(s.state(), State::YieldedToPilot);
            assert_eq!(s.gate_control(100), Err("yielded_to_pilot"));
        }
    }

    #[test]
    fn yield_persists_across_pilot_modes_until_guided() {
        let mut s = flying(0);
        s.on_vehicle_heartbeat(1, 1, &hb(5, true), 100);
        for (i, mode) in [2u32, 0, 6, 5].iter().enumerate() {
            let t = 200 + i as u64 * 100;
            s.on_companion_heartbeat(255, 190, t);
            assert!(s.on_vehicle_heartbeat(1, 1, &hb(*mode, true), t).is_empty());
            assert_eq!(s.gate_control(t), Err("yielded_to_pilot"));
        }
        s.on_companion_heartbeat(255, 190, 900);
        let a = s.on_vehicle_heartbeat(1, 1, &hb(4, true), 900);
        assert_eq!(
            events(&a),
            vec![&Event::ControlRestored {
                reason: "vehicle_returned_to_guided"
            }]
        );
        assert_eq!(s.gate_control(900), Ok(()));
    }

    #[test]
    fn companion_requested_mode_change_is_attributed() {
        let mut s = flying(0);
        s.note_companion_mode_request(9, 50);
        let a = s.on_vehicle_heartbeat(1, 1, &hb(9, true), 400);
        assert_eq!(
            events(&a),
            vec![&Event::PilotOverride {
                from_mode: 4,
                to_mode: 9,
                companion_requested: true
            }]
        );
        // A stale request or a different mode is not attributed.
        let mut s = flying(0);
        s.note_companion_mode_request(9, 50);
        let a = s.on_vehicle_heartbeat(1, 1, &hb(5, true), 400);
        assert!(matches!(
            events(&a)[0],
            Event::PilotOverride {
                companion_requested: false,
                ..
            }
        ));
    }

    #[test]
    fn vehicle_heartbeat_loss_blocks_control_and_recovers() {
        let mut s = flying(0);
        for t in (400..=2900).step_by(500) {
            s.on_companion_heartbeat(255, 190, t);
        }
        assert!(s.tick(3000).is_empty());
        s.on_companion_heartbeat(255, 190, 3000);
        let a = s.tick(3001);
        assert_eq!(events(&a), vec![&Event::VehicleLost { silent_ms: 3001 }]);
        assert_eq!(s.state(), State::AwaitingVehicle);
        assert_eq!(s.gate_control(3001), Err("vehicle_state_unknown"));
        // The companion stays healthy, so only the vehicle was lost.
        for t in [3400, 3800, 4000] {
            assert!(s.on_companion_heartbeat(255, 190, t).is_empty());
        }
        let a = s.on_vehicle_heartbeat(1, 1, &hb(4, true), 4000);
        assert!(events(&a).iter().any(|e| matches!(
            e,
            Event::VehicleSeen {
                mode: 4,
                armed: true
            }
        )));
        assert_eq!(s.state(), State::Active);
    }

    #[test]
    fn arming_edges_are_reported() {
        let mut s = Supervisor::new(test_config(), 0);
        s.on_companion_heartbeat(255, 190, 0);
        let a = s.on_vehicle_heartbeat(1, 1, &hb(4, false), 0);
        assert!(!events(&a).contains(&&Event::Armed));
        let a = s.on_vehicle_heartbeat(1, 1, &hb(4, true), 100);
        assert_eq!(events(&a), vec![&Event::Armed]);
        assert!(s.vehicle_armed());
        s.on_companion_heartbeat(255, 190, 150);
        let a = s.on_vehicle_heartbeat(1, 1, &hb(4, false), 200);
        assert_eq!(events(&a), vec![&Event::Disarmed]);
    }

    #[test]
    fn state_codes_are_stable() {
        assert_eq!(State::AwaitingVehicle.code(), 0);
        assert_eq!(State::Active.code(), 1);
        assert_eq!(State::YieldedToPilot.code(), 2);
        assert_eq!(State::WatchdogTripped.code(), 3);
        assert_eq!(State::YieldedToPilot.as_str(), "YIELDED_TO_PILOT");
    }

    /// M1: the last vehicle mode used to count as current for the whole 3 s
    /// heartbeat timeout, so a pilot mode switch in a lost heartbeat left the
    /// companion in control for up to 3 s. Control now needs a heartbeat no
    /// older than `vehicle_state_timeout_ms`.
    #[test]
    fn m1_active_control_needs_a_recent_vehicle_heartbeat() {
        let mut s = flying(0);
        s.on_companion_heartbeat(255, 190, 400);
        assert_eq!(s.vehicle_age_ms(500), Some(500));
        assert_eq!(s.gate_control(500), Ok(()), "exactly at the bound");
        assert_eq!(s.gate_control(501), Err("vehicle_state_stale"));
        // Refusing control is all it does: no state change, no fallback.
        assert!(s.tick(501).is_empty());
        assert_eq!(s.state(), State::Active);
        // A fresh heartbeat in guided gives control back at once.
        s.on_companion_heartbeat(255, 190, 800);
        assert!(s.on_vehicle_heartbeat(1, 1, &hb(4, true), 900).is_empty());
        assert_eq!(s.gate_control(900), Ok(()));
        s.on_companion_heartbeat(255, 190, 1300);
        assert_eq!(s.gate_control(1401), Err("vehicle_state_stale"));
        // The heartbeat timeout still decides when the vehicle is lost.
        for t in (1800..=3800).step_by(500) {
            s.on_companion_heartbeat(255, 190, t);
        }
        assert!(s.tick(3900).is_empty());
        assert_eq!(s.state(), State::Active);
        assert_eq!(s.gate_control(3900), Err("vehicle_state_stale"));
        assert!(events(&s.tick(3901)).contains(&&Event::VehicleLost { silent_ms: 3001 }));
        assert_eq!(s.gate_control(3901), Err("vehicle_state_unknown"));
    }

    #[test]
    fn m1_vehicle_state_bound_follows_the_configuration() {
        let mut cfg = test_config();
        cfg.vehicle_state_timeout_ms = 1200;
        let mut s = Supervisor::new(cfg, 0);
        s.on_companion_heartbeat(255, 190, 0);
        s.on_vehicle_heartbeat(1, 1, &hb(4, false), 0);
        s.on_companion_heartbeat(255, 190, 1000);
        assert_eq!(s.gate_control(1200), Ok(()));
        assert_eq!(s.gate_control(1201), Err("vehicle_state_stale"));
        // A stale companion is reported first: it is the one that must act.
        assert_eq!(s.gate_control(1501), Err("companion_heartbeat_stale"));
    }

    fn cancels(actions: &[Action]) -> bool {
        actions.contains(&Action::CancelPending)
    }

    /// Commands decided on the old state are void once the vehicle leaves
    /// guided or disarms, whoever caused it and whatever the guard's state.
    #[test]
    fn leaving_guided_or_disarming_cancels_pending_commands() {
        // Flying, and with the watchdog already tripped.
        for tripped in [false, true] {
            for (mode, armed) in [(2, true), (5, true), (4, false), (0, false)] {
                let mut s = flying(0);
                if tripped {
                    assert!(has_trip(&s.on_vehicle_heartbeat(1, 1, &hb(4, true), 501)));
                }
                let a = s.on_vehicle_heartbeat(1, 1, &hb(mode, armed), 502);
                assert_eq!(
                    a[0],
                    Action::CancelPending,
                    "{tripped} {mode} {armed}: {a:?}"
                );
                // Once per transition.
                assert!(!cancels(&s.on_vehicle_heartbeat(
                    1,
                    1,
                    &hb(mode, armed),
                    503
                )));
            }
        }
        // Also when the change is first seen after a heartbeat gap.
        let mut s = flying(0);
        assert!(cancels(&s.on_vehicle_heartbeat(1, 1, &hb(2, true), 5000)));

        // Back in guided with the companion still dead: the new stop comes
        // after the cancel, never before it.
        let mut s = flying(0);
        s.tick(501);
        assert!(cancels(&s.on_vehicle_heartbeat(1, 1, &hb(2, true), 600)));
        let a = s.on_vehicle_heartbeat(1, 1, &hb(4, true), 601);
        assert!(has_trip(&a) && !cancels(&a), "{a:?}");
        // Staying in guided, or arming in it, cancels nothing.
        let mut s = Supervisor::new(test_config(), 0);
        for armed in [false, true, true] {
            assert!(!cancels(&s.on_vehicle_heartbeat(1, 1, &hb(4, armed), 10)));
        }
    }

    /// Retries every 100 ms and heartbeats at 5 Hz, each one 10 ms after a
    /// retry: judged against the newest retry only, no command ever counted
    /// as refused and LAND never came.
    #[test]
    fn retries_faster_than_heartbeats_still_escalate() {
        for phase in (0..200).step_by(10) {
            let mut cfg = test_config();
            cfg.retry_interval_ms = 100;
            let mut s = Supervisor::new(cfg, 0);
            s.on_companion_heartbeat(255, 190, 0);
            s.on_vehicle_heartbeat(1, 1, &hb(4, true), 320 + phase);
            let mut first_land = None;
            let mut judging = 0;
            for t in (510..3000).step_by(10) {
                let mut a = Vec::new();
                if (t - 320 - phase) % 200 == 0 {
                    a.extend(s.on_vehicle_heartbeat(1, 1, &hb(4, true), t));
                    judging += u32::from(t >= 510 + 50);
                }
                a.extend(s.tick(t));
                if a.contains(&Action::SendFallbackMode(9)) {
                    first_land = Some(t);
                    break;
                }
            }
            let t = first_land.unwrap_or_else(|| panic!("phase {phase}: never escalated"));
            assert!(t <= 1200, "phase {phase}: LAND only at {t}");
            // Two refusals need two heartbeats, not one heartbeat seen twice.
            assert!(
                judging >= 2,
                "phase {phase}: LAND after {judging} heartbeats"
            );
        }
    }

    /// One heartbeat is one observation, however many commands preceded it.
    #[test]
    fn one_heartbeat_counts_as_one_refusal() {
        let mut cfg = test_config();
        cfg.retry_interval_ms = 100;
        let mut s = Supervisor::new(cfg, 0);
        s.on_companion_heartbeat(255, 190, 0);
        s.on_vehicle_heartbeat(1, 1, &hb(4, true), 400);
        for t in (510..=710).step_by(10) {
            s.tick(t);
        }
        s.on_vehicle_heartbeat(1, 1, &hb(4, true), 760);
        for t in (770..=1250).step_by(10) {
            let a = s.tick(t);
            assert!(!a.contains(&Action::SendFallbackMode(9)), "t={t}");
        }
    }

    /// The heartbeat that ends a silence past the deadline used to reset the
    /// clock before anyone had looked at it. The trip must not depend on
    /// whether a tick fell between the deadline and that heartbeat.
    #[test]
    fn late_companion_heartbeat_does_not_hide_the_expired_deadline() {
        let mut s = flying(0);
        s.on_vehicle_heartbeat(1, 1, &hb(4, true), 400);
        assert!(s.tick(500).is_empty());
        let a = s.on_companion_heartbeat(255, 190, 505);
        assert!(has_trip(&a), "{a:?}");
        assert!(matches!(
            events(&a)[0],
            Event::WatchdogTrip {
                stale_ms: 505,
                attempt: 1,
                ..
            }
        ));
        assert_eq!(events(&a).len(), 1, "one trip, not two");
        assert_eq!(s.gate_control(505), Err("watchdog_tripped"));
        assert!(s.tick(510).is_empty());

        // Exactly at the timeout is still on time, the boundary tick() uses.
        let mut s = flying(0);
        s.on_vehicle_heartbeat(1, 1, &hb(4, true), 400);
        assert!(s.on_companion_heartbeat(255, 190, 500).is_empty());
        assert_eq!(s.gate_control(500), Ok(()));
        // On the ground a late heartbeat is only a heartbeat.
        let mut s = Supervisor::new(test_config(), 0);
        s.on_companion_heartbeat(255, 190, 0);
        s.on_vehicle_heartbeat(1, 1, &hb(4, false), 400);
        assert!(s.on_companion_heartbeat(255, 190, 700).is_empty());
        assert_eq!(s.gate_control(700), Ok(()));
    }

    /// The same with telemetry queued. The verdict has to wait for the newest
    /// mode, and the heartbeat that arrives meanwhile must not cancel it.
    #[test]
    fn queued_telemetry_does_not_hide_a_missed_companion_deadline() {
        for (last_mode, last_armed) in [(4, true), (0, true), (4, false)] {
            let mut s = flying(0);
            s.on_vehicle_heartbeat_queued(1, 1, &hb(4, true), 400, true);
            assert!(s.on_companion_heartbeat(255, 190, 700).is_empty());
            assert!(s.on_companion_heartbeat(255, 190, 750).is_empty());
            assert!(s.tick(760).is_empty());
            let a = s.on_vehicle_heartbeat(1, 1, &hb(last_mode, last_armed), 800);
            if (last_mode, last_armed) == (4, true) {
                assert!(has_trip(&a), "{a:?}");
                assert!(events(&a)
                    .iter()
                    .any(|e| matches!(e, Event::WatchdogTrip { stale_ms: 700, .. })));
                assert_eq!(s.gate_control(800), Err("watchdog_tripped"));
            } else {
                // The pilot has it, or it is on the ground. The overrun is
                // settled and does not come back with the next flight.
                assert!(!sends_mode(&a) && !a.contains(&Action::SendZeroVelocity));
                s.on_companion_heartbeat(255, 190, 850);
                let a = s.on_vehicle_heartbeat(1, 1, &hb(4, true), 900);
                assert!(!a.contains(&Action::SendZeroVelocity), "{a:?}");
                assert_eq!(s.gate_control(900), Ok(()));
            }
        }

        // After a confirmed fallback and a return to guided it counts again,
        // and control is not handed back for a moment first.
        let mut s = flying(0);
        s.on_vehicle_heartbeat(1, 1, &hb(4, true), 501);
        s.on_vehicle_heartbeat(1, 1, &hb(5, true), 600);
        s.on_vehicle_heartbeat_queued(1, 1, &hb(4, true), 700, true);
        s.on_companion_heartbeat(255, 190, 710);
        s.set_vehicle_backlog(false, 720);
        let a = s.tick(720);
        assert!(has_trip(&a), "{a:?}");
        assert_eq!(events(&a).len(), 1, "{a:?}");

        // An overrun the watchdog has acted on is not judged twice.
        let mut s = flying(0);
        for t in (10..=1100).step_by(10) {
            s.set_vehicle_backlog(true, t);
            s.tick(t);
        }
        assert_eq!(s.state(), State::WatchdogTripped);
        s.on_companion_heartbeat(255, 190, 1110);
        s.on_vehicle_heartbeat_queued(1, 1, &hb(5, true), 1120, true);
        let a = s.on_vehicle_heartbeat(1, 1, &hb(4, true), 1130);
        assert!(!a.contains(&Action::SendZeroVelocity), "{a:?}");
        assert_eq!(s.state(), State::Active);
    }

    /// The queue runs empty without another vehicle heartbeat, and a setpoint
    /// comes before the next tick: the watchdog has not judged the overrun yet.
    #[test]
    fn control_stays_refused_until_a_missed_deadline_is_settled() {
        let mut s = flying(0);
        s.on_vehicle_heartbeat_queued(1, 1, &hb(4, true), 400, true);
        assert!(s.on_companion_heartbeat(255, 190, 700).is_empty());
        s.set_vehicle_backlog(false, 701);
        assert_eq!(s.state(), State::Active);
        assert_eq!(s.gate_control(701), Err("companion_deadline_missed"));
        assert!(has_trip(&s.tick(702)));
        assert_eq!(s.gate_control(702), Err("watchdog_tripped"));
    }

    /// The arming bit is valid without a mode. A disarm voids what is queued,
    /// but such a heartbeat gives no authority and lifts no trip.
    #[test]
    fn disarm_without_the_custom_mode_flag_cancels_pending_commands() {
        let unflagged = |armed: bool| Heartbeat {
            base_mode: if armed { 0x80 } else { 0 },
            ..hb(0, armed)
        };
        for tripped in [false, true] {
            let mut s = flying(0);
            if tripped {
                assert!(has_trip(&s.on_vehicle_heartbeat(1, 1, &hb(4, true), 501)));
            }
            let a = s.on_vehicle_heartbeat(1, 1, &unflagged(false), 510);
            assert_eq!(
                a,
                vec![Action::CancelPending, Action::Report(Event::Disarmed)],
                "tripped {tripped}"
            );
            // Once per disarm.
            assert!(s
                .on_vehicle_heartbeat(1, 1, &unflagged(false), 520)
                .is_empty());
            // A companion that is back changes nothing while the mode is old.
            assert!(s.on_companion_heartbeat(255, 190, 530).is_empty());
            assert!(s.tick(540).is_empty());
            assert!(s.gate_control(540).is_err());
            assert_eq!(s.state() == State::WatchdogTripped, tripped);
            // A heartbeat with a mode settles it.
            s.on_vehicle_heartbeat(1, 1, &hb(4, false), 550);
            assert_eq!(s.gate_control(550), Ok(()), "tripped {tripped}");
        }

        // Armed again without a mode: the watchdog still stops the vehicle, on
        // the setpoint alone because the mode is old.
        let mut s = flying(0);
        s.on_vehicle_heartbeat(1, 1, &unflagged(false), 100);
        let a = s.on_vehicle_heartbeat(1, 1, &unflagged(true), 200);
        assert_eq!(a, vec![Action::Report(Event::Armed)]);
        let a = s.tick(501);
        assert!(
            a.contains(&Action::SendZeroVelocity) && !sends_mode(&a),
            "{a:?}"
        );
    }

    /// `custom_mode` means nothing without MAV_MODE_FLAG_CUSTOM_MODE_ENABLED,
    /// so mode number 4 in such a heartbeat is not GUIDED.
    #[test]
    fn heartbeat_without_the_custom_mode_flag_grants_nothing() {
        let unflagged = |mode, base_mode| Heartbeat {
            base_mode,
            ..hb(mode, true)
        };
        let mut s = Supervisor::new(test_config(), 0);
        s.on_companion_heartbeat(255, 190, 0);
        for base_mode in [0x80, 0x00, 0xD0] {
            assert!(s
                .on_vehicle_heartbeat(1, 1, &unflagged(4, base_mode), 10)
                .is_empty());
            assert_eq!(s.state(), State::AwaitingVehicle);
            assert_eq!(s.gate_control(10), Err("vehicle_state_unknown"));
        }
        // It does not lift a yield, and does not keep an old GUIDED fresh.
        let mut s = flying(0);
        s.on_vehicle_heartbeat(1, 1, &hb(5, true), 10);
        s.on_vehicle_heartbeat(1, 1, &unflagged(4, 0x80), 20);
        assert_eq!(s.gate_control(20), Err("yielded_to_pilot"));
        let mut s = flying(0);
        s.on_companion_heartbeat(255, 190, 400);
        s.on_vehicle_heartbeat(1, 1, &unflagged(4, 0x80), 450);
        assert_eq!(s.gate_control(501), Err("vehicle_state_stale"));
        // Nor does it end a trip as if the vehicle had left guided.
        let mut s = flying(0);
        s.on_vehicle_heartbeat(1, 1, &hb(4, true), 400);
        assert!(has_trip(&s.tick(501)));
        assert!(s
            .on_vehicle_heartbeat(1, 1, &unflagged(0, 0x80), 600)
            .is_empty());
        s.on_vehicle_heartbeat(1, 1, &hb(4, true), 1400);
        assert!(has_trip(&s.tick(1501)));
    }

    /// MG-9: leaving AwaitingVehicle while armed used to report Armed again,
    /// which re-latched the fallback home at the in-flight position.
    #[test]
    fn mg9_arming_is_reported_as_observed_only_on_a_seen_transition() {
        // Observed disarmed -> armed: Armed.
        let mut s = Supervisor::new(test_config(), 0);
        s.on_companion_heartbeat(255, 190, 0);
        s.on_vehicle_heartbeat(1, 1, &hb(4, false), 0);
        let a = s.on_vehicle_heartbeat(1, 1, &hb(4, true), 100);
        assert_eq!(events(&a), vec![&Event::Armed]);

        // Heartbeat gap with the vehicle armed throughout: nothing.
        for t in (500..=3000).step_by(500) {
            s.on_companion_heartbeat(255, 190, t);
        }
        s.tick(3200);
        assert_eq!(s.state(), State::AwaitingVehicle);
        s.on_companion_heartbeat(255, 190, 3300);
        let a = s.on_vehicle_heartbeat(1, 1, &hb(4, true), 3300);
        assert!(
            !events(&a)
                .iter()
                .any(|e| matches!(e, Event::Armed | Event::ArmedUnobserved)),
            "{a:?}"
        );
        assert_eq!(s.state(), State::Active);
    }

    #[test]
    fn mg9_arming_during_a_gap_or_before_startup_is_unobserved() {
        // Armed in the very first heartbeat.
        let mut s = Supervisor::new(test_config(), 0);
        s.on_companion_heartbeat(255, 190, 0);
        let a = s.on_vehicle_heartbeat(1, 1, &hb(4, true), 0);
        assert!(events(&a).contains(&&Event::ArmedUnobserved));
        assert!(!events(&a).contains(&&Event::Armed));

        // Disarmed before a gap, armed after it.
        let mut s = Supervisor::new(test_config(), 0);
        s.on_companion_heartbeat(255, 190, 0);
        s.on_vehicle_heartbeat(1, 1, &hb(4, false), 0);
        s.tick(3100);
        assert_eq!(s.state(), State::AwaitingVehicle);
        s.on_companion_heartbeat(255, 190, 3200);
        let a = s.on_vehicle_heartbeat(1, 1, &hb(4, true), 3200);
        assert!(events(&a).contains(&&Event::ArmedUnobserved));
        assert!(!events(&a).contains(&&Event::Armed));

        // Armed before a gap, disarmed after it: still a Disarmed edge.
        let mut s = flying(0);
        s.tick(3100);
        s.on_companion_heartbeat(255, 190, 3200);
        let a = s.on_vehicle_heartbeat(1, 1, &hb(4, false), 3200);
        assert!(events(&a).contains(&&Event::Disarmed));
    }

    /// MG-9 follow-up: the vehicle was declared lost only in tick(), so a
    /// recovery heartbeat that arrived before the next tick was compared
    /// with the pre-gap heartbeat and an arming during the gap was reported
    /// as observed. The outcome must not depend on the order of the two.
    #[test]
    fn mg9_gap_is_judged_by_the_heartbeat_itself_not_by_the_tick() {
        let recover = |tick_first: bool, before_armed: bool, after_armed: bool| {
            let mut s = Supervisor::new(test_config(), 0);
            s.on_companion_heartbeat(255, 190, 0);
            s.on_vehicle_heartbeat(1, 1, &hb(4, before_armed), 0);
            // The companion stays healthy, so only the vehicle is lost.
            for t in (500..=3000).step_by(500) {
                s.on_companion_heartbeat(255, 190, t);
            }
            let mut a = Vec::new();
            if tick_first {
                a.extend(s.tick(3500));
            }
            a.extend(s.on_vehicle_heartbeat(1, 1, &hb(4, after_armed), 3500));
            assert_eq!(s.state(), State::Active);
            a
        };
        for (before, after) in [(false, true), (true, true), (true, false), (false, false)] {
            let ticked = recover(true, before, after);
            let unticked = recover(false, before, after);
            assert_eq!(ticked, unticked, "before={before} after={after}");
            let ev = events(&unticked);
            assert_eq!(ev[0], &Event::VehicleLost { silent_ms: 3500 });
            assert!(!ev.contains(&&Event::Armed), "{ev:?}");
            assert_eq!(
                ev.contains(&&Event::ArmedUnobserved),
                !before && after,
                "{ev:?}"
            );
            assert_eq!(ev.contains(&&Event::Disarmed), before && !after, "{ev:?}");
        }

        // A heartbeat exactly one timeout after the last is still on time,
        // the same boundary tick() uses: the arming edge was observed.
        let mut s = Supervisor::new(test_config(), 0);
        s.on_companion_heartbeat(255, 190, 0);
        s.on_vehicle_heartbeat(1, 1, &hb(4, false), 0);
        s.on_companion_heartbeat(255, 190, 3000);
        let a = s.on_vehicle_heartbeat(1, 1, &hb(4, true), 3000);
        assert_eq!(events(&a), vec![&Event::Armed]);
        // One millisecond later it is a gap.
        let mut s = Supervisor::new(test_config(), 0);
        s.on_companion_heartbeat(255, 190, 0);
        s.on_vehicle_heartbeat(1, 1, &hb(4, false), 0);
        s.on_companion_heartbeat(255, 190, 3001);
        let a = s.on_vehicle_heartbeat(1, 1, &hb(4, true), 3001);
        assert!(events(&a).contains(&&Event::ArmedUnobserved));
        assert!(!events(&a).contains(&&Event::Armed));
    }
}
