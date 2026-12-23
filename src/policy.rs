//! Hard safety policy engine.
//!
//! This module is pure: it performs no I/O, reads no clock and holds no global
//! state. Callers feed it vehicle telemetry and a monotonic timestamp, and ask
//! it to judge companion requests. The same inputs always give the same
//! verdict, which is what makes the rules unit-testable one by one.
//!
//! Rules of thumb used throughout:
//!
//! * Altitude limits are evaluated in meters above home, derived from
//!   `GLOBAL_POSITION_INT.relative_alt`. A local NED `z` value is never
//!   trusted on its own, because the EKF origin is not the home position.
//! * A limit that cannot be evaluated (missing telemetry, unknown frame,
//!   non-finite number) fails closed: the request is denied.
//! * Rates are clamped, because a slower motion in the same direction is
//!   always safer. Position targets outside the geofence are denied, because
//!   silently moving a destination is not.

use crate::messages::{
    frame, type_mask, GlobalPositionInt, HomePosition, LocalPositionNed,
    SetPositionTargetGlobalInt, SetPositionTargetLocalNed,
};

/// Earth radius used for the local tangent plane (matches ArduPilot).
pub const EARTH_RADIUS_M: f64 = 6_378_100.0;

/// Largest valid latitude magnitude in MAVLink `degE7` units (90 degrees).
const MAX_LAT_E7: u32 = 900_000_000;
/// Largest valid longitude magnitude in MAVLink `degE7` units (180 degrees).
const MAX_LON_E7: u32 = 1_800_000_000;

/// MAV_CMD ids referenced by the policy.
pub mod cmd {
    /// MAV_CMD_NAV_RETURN_TO_LAUNCH
    pub const NAV_RETURN_TO_LAUNCH: u16 = 20;
    /// MAV_CMD_NAV_LAND
    pub const NAV_LAND: u16 = 21;
    /// MAV_CMD_NAV_TAKEOFF
    pub const NAV_TAKEOFF: u16 = 22;
    /// MAV_CMD_CONDITION_YAW
    pub const CONDITION_YAW: u16 = 115;
    /// MAV_CMD_DO_SET_MODE
    pub const DO_SET_MODE: u16 = 176;
    /// MAV_CMD_DO_CHANGE_SPEED
    pub const DO_CHANGE_SPEED: u16 = 178;
    /// MAV_CMD_DO_SET_RELAY
    pub const DO_SET_RELAY: u16 = 181;
    /// MAV_CMD_DO_SET_SERVO
    pub const DO_SET_SERVO: u16 = 183;
    /// MAV_CMD_DO_FENCE_ENABLE
    pub const DO_FENCE_ENABLE: u16 = 207;
    /// MAV_CMD_PREFLIGHT_REBOOT_SHUTDOWN
    pub const PREFLIGHT_REBOOT_SHUTDOWN: u16 = 246;
    /// MAV_CMD_COMPONENT_ARM_DISARM
    pub const COMPONENT_ARM_DISARM: u16 = 400;
    /// MAV_CMD_GET_HOME_POSITION
    pub const GET_HOME_POSITION: u16 = 410;
    /// MAV_CMD_SET_MESSAGE_INTERVAL
    pub const SET_MESSAGE_INTERVAL: u16 = 511;
    /// MAV_CMD_REQUEST_MESSAGE
    pub const REQUEST_MESSAGE: u16 = 512;
    /// MAV_CMD_REQUEST_PROTOCOL_VERSION
    pub const REQUEST_PROTOCOL_VERSION: u16 = 519;
    /// MAV_CMD_REQUEST_AUTOPILOT_CAPABILITIES
    pub const REQUEST_AUTOPILOT_CAPABILITIES: u16 = 520;
}

/// How a command interacts with vehicle control.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandClass {
    /// Read-only requests. Allowed in every supervisor state.
    Telemetry,
    /// Anything that changes what the vehicle does. Only allowed while the
    /// companion holds control authority.
    Control,
}

/// A command the policy knows how to validate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommandSpec {
    /// MAV_CMD id.
    pub id: u16,
    /// Name without the `MAV_CMD_` prefix.
    pub name: &'static str,
    /// Control class.
    pub class: CommandClass,
}

/// Commands that may appear in the allowlist. Each one has a dedicated
/// validator in [`PolicyEngine::evaluate_command`]. Anything else cannot be
/// allowlisted, so an operator cannot open a path the engine does not check.
pub const SUPPORTED_COMMANDS: &[CommandSpec] = &[
    CommandSpec {
        id: cmd::NAV_RETURN_TO_LAUNCH,
        name: "NAV_RETURN_TO_LAUNCH",
        class: CommandClass::Control,
    },
    CommandSpec {
        id: cmd::NAV_LAND,
        name: "NAV_LAND",
        class: CommandClass::Control,
    },
    CommandSpec {
        id: cmd::NAV_TAKEOFF,
        name: "NAV_TAKEOFF",
        class: CommandClass::Control,
    },
    CommandSpec {
        id: cmd::CONDITION_YAW,
        name: "CONDITION_YAW",
        class: CommandClass::Control,
    },
    CommandSpec {
        id: cmd::DO_SET_MODE,
        name: "DO_SET_MODE",
        class: CommandClass::Control,
    },
    CommandSpec {
        id: cmd::DO_CHANGE_SPEED,
        name: "DO_CHANGE_SPEED",
        class: CommandClass::Control,
    },
    CommandSpec {
        id: cmd::COMPONENT_ARM_DISARM,
        name: "COMPONENT_ARM_DISARM",
        class: CommandClass::Control,
    },
    CommandSpec {
        id: cmd::GET_HOME_POSITION,
        name: "GET_HOME_POSITION",
        class: CommandClass::Telemetry,
    },
    CommandSpec {
        id: cmd::SET_MESSAGE_INTERVAL,
        name: "SET_MESSAGE_INTERVAL",
        class: CommandClass::Telemetry,
    },
    CommandSpec {
        id: cmd::REQUEST_MESSAGE,
        name: "REQUEST_MESSAGE",
        class: CommandClass::Telemetry,
    },
    CommandSpec {
        id: cmd::REQUEST_PROTOCOL_VERSION,
        name: "REQUEST_PROTOCOL_VERSION",
        class: CommandClass::Telemetry,
    },
    CommandSpec {
        id: cmd::REQUEST_AUTOPILOT_CAPABILITIES,
        name: "REQUEST_AUTOPILOT_CAPABILITIES",
        class: CommandClass::Telemetry,
    },
];

/// Commands that are refused unconditionally and can never be allowlisted.
/// Each one can defeat a safety layer, move an actuator, or brick the vehicle.
pub const BLOCKED_COMMANDS: &[(u16, &str)] = &[
    (179, "DO_SET_HOME"),
    (180, "DO_SET_PARAMETER"),
    (181, "DO_SET_RELAY"),
    (182, "DO_REPEAT_RELAY"),
    (183, "DO_SET_SERVO"),
    (184, "DO_REPEAT_SERVO"),
    (185, "DO_FLIGHTTERMINATION"),
    (207, "DO_FENCE_ENABLE"),
    (208, "DO_PARACHUTE"),
    (209, "DO_MOTOR_TEST"),
    (211, "DO_GRIPPER"),
    (217, "DO_SEND_SCRIPT_MESSAGE"),
    (218, "DO_AUX_FUNCTION"),
    (222, "DO_GUIDED_LIMITS"),
    (241, "PREFLIGHT_CALIBRATION"),
    (242, "PREFLIGHT_SET_SENSOR_OFFSETS"),
    (243, "PREFLIGHT_UAVCAN"),
    (245, "PREFLIGHT_STORAGE"),
    (246, "PREFLIGHT_REBOOT_SHUTDOWN"),
    (252, "OVERRIDE_GOTO"),
    (300, "MISSION_START"),
    (500, "START_RX_PAIR"),
    (526, "STORAGE_FORMAT"),
    (5300, "DO_SET_SAFETY_SWITCH_STATE"),
    (32000, "CAN_FORWARD"),
    (42006, "FIXED_MAG_CAL_YAW"),
    (42007, "SET_EKF_SOURCE_SET"),
    (42424, "DO_START_MAG_CAL"),
    (42425, "DO_ACCEPT_MAG_CAL"),
    (42600, "DO_WINCH"),
    (42650, "FLASH_BOOTLOADER"),
    (42651, "BATTERY_RESET"),
    (42701, "SCRIPTING"),
    (43003, "EXTERNAL_POSITION_ESTIMATE"),
];

/// Message ids that may never be placed on the companion passthrough list.
/// Each one is an alternate control, configuration or sensor-input path that
/// would bypass the inspected setpoint and command messages. Listing one in
/// `passthrough_msg_ids` is a startup error, and the engine refuses to pass
/// them even when built from a configuration that skipped validation.
///
/// Every id in the dialect table was reviewed against this list. A test pins
/// the table size so that regenerating the table forces another review.
pub const NEVER_PASSTHROUGH: &[(u32, &str)] = &[
    // Mode, operator and clock.
    (2, "SYSTEM_TIME"),
    (5, "CHANGE_OPERATOR_CONTROL"),
    (11, "SET_MODE"),
    // Parameters and calibration.
    (23, "PARAM_SET"),
    (50, "PARAM_MAP_RC"),
    (151, "SET_MAG_OFFSETS"),
    (323, "PARAM_EXT_SET"),
    // Mission, fence and rally writes.
    (38, "MISSION_WRITE_PARTIAL_LIST"),
    (39, "MISSION_ITEM"),
    (41, "MISSION_SET_CURRENT"),
    (44, "MISSION_COUNT"),
    (45, "MISSION_CLEAR_ALL"),
    (54, "SAFETY_SET_ALLOWED_AREA"),
    (73, "MISSION_ITEM_INT"),
    (160, "FENCE_POINT"),
    (175, "RALLY_POINT"),
    // Home and EKF origin.
    (48, "SET_GPS_GLOBAL_ORIGIN"),
    (243, "SET_HOME_POSITION"),
    // Stream control. REQUEST_DATA_STREAM can stop the position and heartbeat
    // streams the supervisor depends on, bypassing the protected-stream check
    // that guards SET_MESSAGE_INTERVAL. RADIO and RADIO_STATUS make ArduPilot
    // slow the streams on the link they arrive on, which is this one.
    (66, "REQUEST_DATA_STREAM"),
    (109, "RADIO_STATUS"),
    (166, "RADIO"),
    // Direct flight control.
    (69, "MANUAL_CONTROL"),
    (70, "RC_CHANNELS_OVERRIDE"),
    (75, "COMMAND_INT"),
    (76, "COMMAND_LONG"),
    (81, "MANUAL_SETPOINT"),
    (82, "SET_ATTITUDE_TARGET"),
    (84, "SET_POSITION_TARGET_LOCAL_NED"),
    (86, "SET_POSITION_TARGET_GLOBAL_INT"),
    (144, "FOLLOW_TARGET"),
    (332, "TRAJECTORY_REPRESENTATION_WAYPOINTS"),
    (333, "TRAJECTORY_REPRESENTATION_BEZIER"),
    (42001, "ICAROUS_KINEMATIC_BANDS"),
    (50001, "CUBEPILOT_RAW_RC"),
    // Actuators, gimbal, camera trigger, lights and buzzer.
    (139, "SET_ACTUATOR_CONTROL_TARGET"),
    (154, "DIGICAM_CONFIGURE"),
    (155, "DIGICAM_CONTROL"),
    (156, "MOUNT_CONFIGURE"),
    (157, "MOUNT_CONTROL"),
    (186, "LED_CONTROL"),
    (201, "GIMBAL_CONTROL"),
    (218, "GOPRO_SET_REQUEST"),
    (258, "PLAY_TUNE"),
    (282, "GIMBAL_MANAGER_SET_ATTITUDE"),
    (284, "GIMBAL_DEVICE_SET_ATTITUDE"),
    (287, "GIMBAL_MANAGER_SET_PITCHYAW"),
    (288, "GIMBAL_MANAGER_SET_MANUAL_CONTROL"),
    // Position, velocity and attitude injected into the estimator, or the
    // position of a target the autopilot follows.
    (33, "GLOBAL_POSITION_INT"),
    (101, "GLOBAL_VISION_POSITION_ESTIMATE"),
    (102, "VISION_POSITION_ESTIMATE"),
    (103, "VISION_SPEED_ESTIMATE"),
    (104, "VICON_POSITION_ESTIMATE"),
    (138, "ATT_POS_MOCAP"),
    (296, "GLOBAL_POSITION_SENSOR"),
    (331, "ODOMETRY"),
    (9000, "WHEEL_DISTANCE"),
    (11011, "VISION_POSITION_DELTA"),
    // GNSS injection.
    (113, "HIL_GPS"),
    (123, "GPS_INJECT_DATA"),
    (232, "GPS_INPUT"),
    (233, "GPS_RTCM_DATA"),
    // Other sensor inputs: flow, range, obstacles, landing target, terrain,
    // airspeed, engine and rotor speed.
    (100, "OPTICAL_FLOW"),
    (106, "OPTICAL_FLOW_RAD"),
    (132, "DISTANCE_SENSOR"),
    (134, "TERRAIN_DATA"),
    (149, "LANDING_TARGET"),
    (225, "EFI_STATUS"),
    (295, "AIRSPEED"),
    (330, "OBSTACLE_DISTANCE"),
    (339, "RAW_RPM"),
    (10151, "LOWEHEISER_GOV_EFI"),
    (11037, "OBSTACLE_DISTANCE_3D"),
    // Hardware-in-the-loop state, sensors and controls.
    (90, "HIL_STATE"),
    (91, "HIL_CONTROLS"),
    (92, "HIL_RC_INPUTS_RAW"),
    (93, "HIL_ACTUATOR_CONTROLS"),
    (107, "HIL_SENSOR"),
    (114, "HIL_OPTICAL_FLOW"),
    (115, "HIL_STATE_QUATERNION"),
    // Traffic and collision avoidance inputs, which can trigger avoidance
    // maneuvers or failsafes.
    (246, "ADSB_VEHICLE"),
    (301, "AIS_VESSEL"),
    (340, "UTM_GLOBAL_POSITION"),
    (10001, "UAVIONIX_ADSB_OUT_CFG"),
    (10003, "UAVIONIX_ADSB_TRANSCEIVER_HEALTH_REPORT"),
    (10004, "UAVIONIX_ADSB_OUT_CFG_REGISTRATION"),
    (10005, "UAVIONIX_ADSB_OUT_CFG_FLIGHTID"),
    (10007, "UAVIONIX_ADSB_OUT_CONTROL"),
    // Remote ID: identity, operator location and the arming status that
    // feeds the autopilot's pre-arm checks.
    (12900, "OPEN_DRONE_ID_BASIC_ID"),
    (12901, "OPEN_DRONE_ID_LOCATION"),
    (12902, "OPEN_DRONE_ID_AUTHENTICATION"),
    (12903, "OPEN_DRONE_ID_SELF_ID"),
    (12904, "OPEN_DRONE_ID_SYSTEM"),
    (12905, "OPEN_DRONE_ID_OPERATOR_ID"),
    (12915, "OPEN_DRONE_ID_MESSAGE_PACK"),
    (12918, "OPEN_DRONE_ID_ARM_STATUS"),
    (12919, "OPEN_DRONE_ID_SYSTEM_UPDATE"),
    // Files, logs, consoles, buses, raw payloads, signing, firmware and
    // device configuration.
    (110, "FILE_TRANSFER_PROTOCOL"),
    (121, "LOG_ERASE"),
    (126, "SERIAL_CONTROL"),
    (248, "V2_EXTENSION"),
    (256, "SETUP_SIGNING"),
    (299, "WIFI_CONFIG_AP"),
    (385, "TUNNEL"),
    (386, "CAN_FRAME"),
    (387, "CANFD_FRAME"),
    (388, "CAN_FILTER_MODIFY"),
    (11000, "DEVICE_OP_READ"),
    (11002, "DEVICE_OP_WRITE"),
    (11004, "SECURE_COMMAND"),
    (11033, "OSD_PARAM_CONFIG"),
    (50004, "CUBEPILOT_FIRMWARE_UPDATE_START"),
];

/// True when the message id may never be passed through uninspected.
pub fn is_never_passthrough(msgid: u32) -> bool {
    NEVER_PASSTHROUGH.iter().any(|(id, _)| *id == msgid)
}

/// Telemetry streams the supervisor depends on. A companion may not slow
/// these below [`PROTECTED_STREAM_MAX_INTERVAL_US`], or below two messages
/// per freshness timeout when that is faster, or switch them off.
pub const PROTECTED_STREAMS: &[u32] = &[0, 32, 33];
/// Longest interval a companion may ever request for a protected stream. A
/// short freshness timeout lowers it, see
/// [`PolicyEngine::with_heartbeat_freshness_ms`].
pub const PROTECTED_STREAM_MAX_INTERVAL_US: f32 = 500_000.0;
/// Shortest interval a companion may request for a protected stream. The
/// autopilot truncates the float to an integer, so anything below 1 arrives
/// as 0, which means "reset to the default rate" and can be slow or off.
const PROTECTED_STREAM_MIN_INTERVAL_US: f32 = 1.0;
/// Largest message id MAVLink 2 can carry (24 bits). An id above it cannot
/// name a message, and converting one past 2^32 wraps to a real id on some
/// autopilot targets.
const MAX_MSG_ID: f32 = 16_777_215.0;

/// Messages forwarded from companion to flight controller without inspection
/// when no explicit list is configured. All are read-only requests or protocol
/// housekeeping.
pub const DEFAULT_PASSTHROUGH: &[u32] = &[
    4,   // PING
    20,  // PARAM_REQUEST_READ
    21,  // PARAM_REQUEST_LIST
    40,  // MISSION_REQUEST
    43,  // MISSION_REQUEST_LIST
    47,  // MISSION_ACK
    51,  // MISSION_REQUEST_INT
    111, // TIMESYNC
];

/// `CONDITION_YAW` rates below this, in deg/s, are treated as 0. ArduCopter
/// tests the rate, in rad/s or deg/s depending on the version, against
/// `FLT_EPSILON` (1.2e-7) and falls back to its default slew rate below it.
/// That is 6.9e-6 deg/s at most. The limit here is far above that, and slower
/// than one turn in four days, so no real request is affected. The configured
/// yaw rate limit may not be below it either: a request clamped to such a limit
/// would turn at the default slew rate.
pub(crate) const MIN_YAW_RATE_DEG_S: f32 = 1e-3;

/// Name of a MAV_CMD the policy knows about.
pub fn command_name(id: u16) -> Option<&'static str> {
    SUPPORTED_COMMANDS
        .iter()
        .find(|c| c.id == id)
        .map(|c| c.name)
        .or_else(|| {
            BLOCKED_COMMANDS
                .iter()
                .find(|(i, _)| *i == id)
                .map(|(_, n)| *n)
        })
}

/// Parse a command given as a number, a bare name or a `MAV_CMD_` name.
pub fn parse_command(s: &str) -> Option<u16> {
    let t = s.trim();
    if let Ok(n) = t.parse::<u16>() {
        return Some(n);
    }
    let upper = t.to_ascii_uppercase();
    let bare = upper.strip_prefix("MAV_CMD_").unwrap_or(&upper);
    SUPPORTED_COMMANDS
        .iter()
        .find(|c| c.name == bare)
        .map(|c| c.id)
        .or_else(|| {
            BLOCKED_COMMANDS
                .iter()
                .find(|(_, n)| *n == bare)
                .map(|(i, _)| *i)
        })
}

/// True when the command is on the unconditional block list.
pub fn is_blocked_command(id: u16) -> bool {
    BLOCKED_COMMANDS.iter().any(|(i, _)| *i == id)
}

/// Specification of a supported command.
pub fn supported_command(id: u16) -> Option<&'static CommandSpec> {
    SUPPORTED_COMMANDS.iter().find(|c| c.id == id)
}

/// Motion envelope.
#[derive(Debug, Clone, PartialEq)]
pub struct Limits {
    /// Lowest altitude above home a companion may command, meters.
    pub min_alt_m: f64,
    /// Highest altitude above home a companion may command, meters.
    pub max_alt_m: f64,
    /// Geofence cylinder radius around home, meters.
    pub max_radius_m: f64,
    /// Horizontal speed limit, m/s.
    pub max_horiz_speed_mps: f64,
    /// Climb rate limit, m/s.
    pub max_climb_rate_mps: f64,
    /// Descent rate limit, m/s.
    pub max_descent_rate_mps: f64,
    /// Yaw rate limit, rad/s.
    pub max_yaw_rate_rad_s: f64,
    /// Deny every motion request while position telemetry is stale.
    pub require_valid_telemetry: bool,
    /// Age after which telemetry counts as stale, milliseconds.
    pub telemetry_timeout_ms: u64,
    /// Accept AMSL altitude frames by converting through the home altitude.
    pub allow_absolute_alt_frames: bool,
    /// Accept setpoints that carry a position target. The autopilot flies to
    /// a position target at its own waypoint speed, which this supervisor
    /// cannot bound, so strict speed enforcement needs this set to false.
    pub allow_position_targets: bool,
    /// Look-ahead used to slow velocity setpoints near a limit, seconds.
    pub velocity_horizon_s: f64,
}

/// Command and message rules.
#[derive(Debug, Clone, PartialEq)]
pub struct CommandRules {
    /// Allowlisted MAV_CMD ids.
    pub allow: Vec<u16>,
    /// Custom modes a companion may request with DO_SET_MODE.
    pub allowed_modes: Vec<u32>,
    /// Whether an allowlisted COMPONENT_ARM_DISARM may arm (param1 = 1).
    /// When false only a normal disarm is forwarded, so arming is left to
    /// the pilot's RC switch.
    pub allow_arm: bool,
    /// Whether PARAM_SET is forwarded at all.
    pub allow_param_set: bool,
    /// When non-empty, the only parameter names PARAM_SET may touch.
    pub param_allowlist: Vec<String>,
    /// Message ids forwarded to the flight controller without inspection.
    pub passthrough_msg_ids: Vec<u32>,
}

/// Complete policy configuration.
#[derive(Debug, Clone, PartialEq)]
pub struct PolicyConfig {
    /// Motion envelope.
    pub limits: Limits,
    /// Command and message rules.
    pub commands: CommandRules,
}

/// Largest difference in age between a GLOBAL_POSITION_INT and a
/// LOCAL_POSITION_NED that are used together to locate the EKF origin
/// relative to home. Whatever the vehicle moves in between ends up as an
/// error in the origin, so this bounds it: 0.3 m at 3 m/s.
pub const MAX_POSITION_PAIR_SKEW_MS: u64 = 100;

/// Largest change of the altitude a GLOBAL_POSITION_INT measures its relative
/// altitude from that still counts as the same home: 0.1 m. The messages count
/// in millimeters, so the last micrometer only absorbs floating point error.
const HOME_ALT_TOLERANCE_M: f64 = 0.1 + 1e-6;

/// Latest valid global position fix.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GlobalFix {
    /// Latitude, degrees.
    pub lat_deg: f64,
    /// Longitude, degrees.
    pub lon_deg: f64,
    /// Altitude above home, meters.
    pub rel_alt_m: f64,
    /// Altitude above mean sea level, meters.
    pub alt_amsl_m: f64,
    /// Heading in radians, when the autopilot reports one.
    pub heading_rad: Option<f64>,
    /// Autopilot time of the observation, milliseconds since its boot.
    pub boot_ms: u32,
    /// Monotonic receive time, milliseconds.
    pub t_ms: u64,
}

impl GlobalFix {
    /// Altitude of home, AMSL meters. The relative altitude is measured from
    /// the autopilot's home, so this recovers it wherever the vehicle is.
    fn home_alt_amsl_m(&self) -> f64 {
        self.alt_amsl_m - self.rel_alt_m
    }
}

/// Latest local position fix.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LocalFix {
    /// North of the EKF origin, meters.
    pub n: f64,
    /// East of the EKF origin, meters.
    pub e: f64,
    /// Down from the EKF origin, meters.
    pub d: f64,
    /// Autopilot time of the observation, milliseconds since its boot.
    pub boot_ms: u32,
    /// Monotonic receive time, milliseconds.
    pub t_ms: u64,
}

/// Where the tracked home position came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HomeSource {
    /// HOME_POSITION message from the autopilot.
    HomePosition,
    /// First valid GLOBAL_POSITION_INT after startup.
    StartupFix,
    /// GLOBAL_POSITION_INT at the moment the vehicle armed.
    ArmingFix,
}

impl HomeSource {
    /// Stable identifier used in audit records.
    pub fn as_str(&self) -> &'static str {
        match self {
            HomeSource::HomePosition => "HOME_POSITION",
            HomeSource::StartupFix => "startup_fix",
            HomeSource::ArmingFix => "arming_fix",
        }
    }
}

/// Tracked home position.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Home {
    /// Latitude, degrees.
    pub lat_deg: f64,
    /// Longitude, degrees.
    pub lon_deg: f64,
    /// Altitude above mean sea level, meters.
    pub alt_amsl_m: f64,
    /// Origin of this value.
    pub source: HomeSource,
}

/// One limit that was applied to a request.
#[derive(Debug, Clone, PartialEq)]
pub struct Clamp {
    /// Configuration key of the limit that fired.
    pub limit: &'static str,
    /// Message field that was changed.
    pub field: &'static str,
    /// Value the companion asked for.
    pub requested: f64,
    /// Value that was forwarded.
    pub applied: f64,
}

/// Reason a request was refused.
#[derive(Debug, Clone, PartialEq)]
pub struct Deny {
    /// Stable machine-readable reason code.
    pub code: &'static str,
    /// Human-readable specifics.
    pub detail: String,
}

fn deny<T>(code: &'static str, detail: impl Into<String>) -> Verdict<T> {
    Verdict::Deny(Deny {
        code,
        detail: detail.into(),
    })
}

/// Outcome of judging a setpoint.
#[derive(Debug, Clone, PartialEq)]
pub enum Verdict<T> {
    /// Forward unchanged.
    Allow,
    /// Forward the modified message.
    Clamped(T, Vec<Clamp>),
    /// Do not forward.
    Deny(Deny),
}

/// A command in a form common to COMMAND_LONG and COMMAND_INT.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CommandRequest {
    /// MAV_CMD id.
    pub command: u16,
    /// param1 through param7. For COMMAND_INT, param5 and param6 hold x and y
    /// converted to float and are informational only.
    pub params: [f32; 7],
    /// Coordinate frame for COMMAND_INT, `None` for COMMAND_LONG.
    pub frame: Option<u8>,
}

/// Outcome of judging a command.
#[derive(Debug, Clone, PartialEq)]
pub enum CommandVerdict {
    /// Forward unchanged.
    Allow,
    /// Forward with these parameters instead.
    Clamped([f32; 7], Vec<Clamp>),
    /// Do not forward.
    Deny(Deny),
}

/// Position target of a setpoint, relative to home.
struct Target {
    /// North and east of home, or `None` when only a distance is known.
    ne: Option<(f64, f64)>,
    /// Horizontal distance from home, worst case when `ne` is `None`.
    dist: f64,
    /// Altitude above home that will be forwarded.
    alt: f64,
}

struct Mask {
    pos: bool,
    vel: bool,
    yaw: bool,
    yaw_rate: bool,
}

fn parse_mask(mask: u16) -> Result<Mask, Deny> {
    let d = |code: &'static str, detail: String| Deny { code, detail };
    if mask & type_mask::FORCE_SET != 0 {
        return Err(d(
            "force_setpoint_unsupported",
            format!("type_mask 0x{mask:04x} sets the force bit"),
        ));
    }
    let pos = mask & type_mask::POS_IGNORE;
    let vel = mask & type_mask::VEL_IGNORE;
    let acc = mask & type_mask::ACC_IGNORE;
    if pos != 0 && pos != type_mask::POS_IGNORE {
        return Err(d(
            "partial_axis_mask",
            format!("type_mask 0x{mask:04x} ignores only some position axes"),
        ));
    }
    if vel != 0 && vel != type_mask::VEL_IGNORE {
        return Err(d(
            "partial_axis_mask",
            format!("type_mask 0x{mask:04x} ignores only some velocity axes"),
        ));
    }
    if acc != type_mask::ACC_IGNORE {
        return Err(d(
            "acceleration_setpoint_unsupported",
            format!("type_mask 0x{mask:04x} enables acceleration fields"),
        ));
    }
    let m = Mask {
        pos: pos == 0,
        vel: vel == 0,
        yaw: mask & type_mask::YAW_IGNORE == 0,
        yaw_rate: mask & type_mask::YAW_RATE_IGNORE == 0,
    };
    if !m.pos && !m.vel {
        return Err(d(
            "empty_setpoint",
            format!("type_mask 0x{mask:04x} carries neither position nor velocity"),
        ));
    }
    Ok(m)
}

/// North and east offset in meters of a point from a reference.
pub fn ne_offset(lat_deg: f64, lon_deg: f64, ref_lat_deg: f64, ref_lon_deg: f64) -> (f64, f64) {
    let dlat = (lat_deg - ref_lat_deg).to_radians();
    let mut dlon = lon_deg - ref_lon_deg;
    if dlon > 180.0 {
        dlon -= 360.0;
    } else if dlon < -180.0 {
        dlon += 360.0;
    }
    let mid = ((lat_deg + ref_lat_deg) * 0.5).to_radians();
    (
        dlat * EARTH_RADIUS_M,
        dlon.to_radians() * EARTH_RADIUS_M * mid.cos(),
    )
}

/// Limit a horizontal velocity so the vehicle does not cross a circle of
/// radius `radius` centered on the origin within `horizon` seconds.
///
/// `p` is the current offset from the center, `v` the requested velocity.
/// Returns the velocity to use instead, or `None` when no change is needed.
///
/// Inside the circle the vector is scaled down, which keeps its direction.
/// On or outside the circle only the component pointing straight back at the
/// center survives, and its speed is capped at `(d + radius) / horizon`, the
/// speed that ends the horizon on the far edge of the circle. Without that cap
/// a fast inbound setpoint near a small fence would carry the vehicle through
/// the cylinder and out the other side.
pub fn fence_velocity(
    p: (f64, f64),
    v: (f64, f64),
    radius: f64,
    horizon: f64,
) -> Option<(f64, f64)> {
    let speed = v.0.hypot(v.1);
    if speed == 0.0 {
        return None;
    }
    let d = p.0.hypot(p.1);
    if d + speed * horizon <= radius {
        return None;
    }
    let q = (p.0 + v.0 * horizon, p.1 + v.1 * horizon);
    if q.0.hypot(q.1) <= radius {
        return None;
    }
    if d >= radius {
        let r_hat = (p.0 / d, p.1 / d);
        let radial = v.0 * r_hat.0 + v.1 * r_hat.1;
        if radial < 0.0 {
            // Inbound. Never faster than the speed that stops at the far edge.
            let radial = radial.max(-(d + radius) / horizon);
            return Some((r_hat.0 * radial, r_hat.1 * radial));
        }
        return Some((0.0, 0.0));
    }
    // Solve |p + s v T| = R for the largest s in [0, 1).
    let a = speed * speed * horizon * horizon;
    let b = 2.0 * horizon * (p.0 * v.0 + p.1 * v.1);
    let c = d * d - radius * radius;
    let disc = (b * b - 4.0 * a * c).max(0.0);
    let s = ((-b + disc.sqrt()) / (2.0 * a)).clamp(0.0, 1.0);
    Some((v.0 * s, v.1 * s))
}

/// Largest factor in [0, 1] that keeps `p + v * horizon` inside the circle.
/// Unlike [`fence_velocity`] it never turns the vector, so it can follow a
/// limit that was applied from another point. `p` lies inside the circle.
fn drift_scale(p: (f64, f64), v: (f64, f64), radius: f64, horizon: f64) -> f64 {
    let (dn, de) = (v.0 * horizon, v.1 * horizon);
    if (p.0 + dn).hypot(p.1 + de) <= radius {
        return 1.0;
    }
    let a = dn * dn + de * de;
    let b = 2.0 * (p.0 * dn + p.1 * de);
    let c = (p.0 * p.0 + p.1 * p.1 - radius * radius).min(0.0);
    ((-b + (b * b - 4.0 * a * c).sqrt()) / (2.0 * a)).clamp(0.0, 1.0)
}

/// The policy engine. Holds configuration plus the latest telemetry.
#[derive(Debug, Clone)]
pub struct PolicyEngine {
    cfg: PolicyConfig,
    global: Option<GlobalFix>,
    local: Option<LocalFix>,
    /// Newest two fixes that describe the same moment.
    pair: Option<(GlobalFix, LocalFix)>,
    /// False from a change of home until the next global fix: the one held is
    /// then from before the change and may not be paired.
    global_pairs: bool,
    home: Option<Home>,
    /// Age at which the supervisor stops trusting the vehicle heartbeat.
    heartbeat_freshness_ms: Option<u64>,
}

impl PolicyEngine {
    /// Create an engine with no telemetry.
    pub fn new(cfg: PolicyConfig) -> Self {
        PolicyEngine {
            cfg,
            global: None,
            local: None,
            pair: None,
            global_pairs: false,
            home: None,
            heartbeat_freshness_ms: None,
        }
    }

    /// Tell the engine how old the vehicle heartbeat may get before the
    /// supervisor refuses control. The companion may then not slow that
    /// stream to less than two heartbeats in this time.
    pub fn with_heartbeat_freshness_ms(mut self, ms: u64) -> Self {
        self.heartbeat_freshness_ms = Some(ms);
        self
    }

    /// Longest interval the companion may request for a protected stream, in
    /// microseconds: two messages must fit in the time after which the data
    /// counts as stale, the same rule the configuration applies to the rates
    /// the guard requests itself.
    fn max_stream_interval_us(&self, msgid: u32) -> f32 {
        let freshness_ms = if msgid == 0 {
            self.heartbeat_freshness_ms
        } else {
            Some(self.cfg.limits.telemetry_timeout_ms)
        };
        freshness_ms.map_or(PROTECTED_STREAM_MAX_INTERVAL_US, |ms| {
            (ms as f32 * 500.0).min(PROTECTED_STREAM_MAX_INTERVAL_US)
        })
    }

    /// Active configuration.
    pub fn config(&self) -> &PolicyConfig {
        &self.cfg
    }

    /// Tracked home position.
    pub fn home(&self) -> Option<Home> {
        self.home
    }

    /// Latest global fix regardless of age.
    pub fn global_fix(&self) -> Option<GlobalFix> {
        self.global
    }

    /// True when a GLOBAL_POSITION_INT newer than the timeout is held.
    pub fn telemetry_fresh(&self, now_ms: u64) -> bool {
        self.fresh_global(now_ms).is_some()
    }

    fn fresh_global(&self, now_ms: u64) -> Option<GlobalFix> {
        self.global
            .filter(|g| now_ms.saturating_sub(g.t_ms) <= self.cfg.limits.telemetry_timeout_ms)
    }

    fn fresh_local(&self, now_ms: u64) -> Option<LocalFix> {
        self.local
            .filter(|l| now_ms.saturating_sub(l.t_ms) <= self.cfg.limits.telemetry_timeout_ms)
    }

    /// The newest global and local fix that were observed together, when both
    /// are still fresh.
    fn fresh_pair(&self, now_ms: u64) -> Option<(GlobalFix, LocalFix)> {
        self.pair.filter(|(g, l)| {
            now_ms.saturating_sub(g.t_ms.min(l.t_ms)) <= self.cfg.limits.telemetry_timeout_ms
        })
    }

    /// Remember the latest two fixes as a pair if they belong together. The
    /// autopilot's own clock decides, because a delayed link can deliver an
    /// old fix next to a new one. The receive times must agree as well, so
    /// that a restarted autopilot, whose clock starts over, cannot match a
    /// fix from before.
    fn update_pair(&mut self) {
        if !self.global_pairs {
            return;
        }
        if let (Some(g), Some(l)) = (self.global, self.local) {
            let observed = g.boot_ms.wrapping_sub(l.boot_ms) as i32;
            if u64::from(observed.unsigned_abs()) <= MAX_POSITION_PAIR_SKEW_MS
                && g.t_ms.abs_diff(l.t_ms) <= MAX_POSITION_PAIR_SKEW_MS
            {
                self.pair = Some((g, l));
            }
        }
    }

    /// Forget the pair, and pair nothing before both a global and a local fix
    /// have arrived anew. Call it when home may have moved: the relative
    /// altitude in a pair counts from the home of its time, and would shift
    /// every LOCAL_NED target judged with it by as much as home moved. The
    /// autopilot sends its messages in order, so a fix that follows the change
    /// counts from the new home.
    pub fn require_new_pair(&mut self) {
        self.pair = None;
        self.local = None;
        self.global_pairs = false;
    }

    /// Ingest GLOBAL_POSITION_INT from the autopilot. A fix at exactly
    /// (0, 0) or outside the valid coordinate range is what an autopilot
    /// reports before it has a position, and is ignored.
    ///
    /// So is a fix observed before the one held, which a UDP link can deliver
    /// late: it would bring back an old position, and an old home altitude with
    /// it. Only while the one held is fresh, though. An autopilot that restarts
    /// starts its clock over, and is heard again once that fix has expired.
    ///
    /// Returns the home position when this fix was latched as the fallback
    /// home (no HOME_POSITION has been seen yet).
    pub fn on_global_position(&mut self, g: &GlobalPositionInt, now_ms: u64) -> Option<Home> {
        // unsigned_abs: i32::MIN has no positive i32 counterpart, and abs()
        // on it panics with overflow checks on and wraps negative without.
        if (g.lat == 0 && g.lon == 0)
            || g.lat.unsigned_abs() > MAX_LAT_E7
            || g.lon.unsigned_abs() > MAX_LON_E7
        {
            return None;
        }
        // The signed difference stays right when the 32-bit clock wraps.
        if self
            .fresh_global(now_ms)
            .is_some_and(|held| (g.time_boot_ms.wrapping_sub(held.boot_ms) as i32) < 0)
        {
            return None;
        }
        let fix = GlobalFix {
            lat_deg: g.lat as f64 * 1e-7,
            lon_deg: g.lon as f64 * 1e-7,
            rel_alt_m: g.relative_alt as f64 * 1e-3,
            alt_amsl_m: g.alt as f64 * 1e-3,
            heading_rad: if g.hdg == u16::MAX {
                None
            } else {
                Some((g.hdg as f64 * 0.01).to_radians())
            },
            boot_ms: g.time_boot_ms,
            t_ms: now_ms,
        };
        // The two altitudes tell how high home is. That moved, whether or not
        // a HOME_POSITION has said so: the pair is void, and AMSL targets are
        // converted with the new altitude. Where home is horizontally, a fix
        // does not tell.
        let home_alt = fix.home_alt_amsl_m();
        let moved = |alt: f64| (alt - home_alt).abs() > HOME_ALT_TOLERANCE_M;
        if self.home.is_some_and(|h| moved(h.alt_amsl_m))
            || self.pair.is_some_and(|(g, _)| moved(g.home_alt_amsl_m()))
        {
            self.require_new_pair();
            if let Some(h) = self.home.as_mut() {
                h.alt_amsl_m = home_alt;
            }
        }
        self.global = Some(fix);
        self.global_pairs = true;
        self.update_pair();
        if self.home.is_none() {
            let home = Self::home_from_fix(&fix, HomeSource::StartupFix);
            self.home = Some(home);
            return Some(home);
        }
        None
    }

    fn home_from_fix(fix: &GlobalFix, source: HomeSource) -> Home {
        Home {
            lat_deg: fix.lat_deg,
            lon_deg: fix.lon_deg,
            alt_amsl_m: fix.home_alt_amsl_m(),
            source,
        }
    }

    /// Ingest LOCAL_POSITION_NED from the autopilot.
    pub fn on_local_position(&mut self, l: &LocalPositionNed, now_ms: u64) {
        if !(l.x.is_finite() && l.y.is_finite() && l.z.is_finite()) {
            return;
        }
        self.local = Some(LocalFix {
            n: l.x as f64,
            e: l.y as f64,
            d: l.z as f64,
            boot_ms: l.time_boot_ms,
            t_ms: now_ms,
        });
        self.update_pair();
    }

    /// Ingest HOME_POSITION from the autopilot. This is authoritative and
    /// replaces any fallback. Returns the new home when it changed.
    pub fn on_home_position(&mut self, h: &HomePosition) -> Option<Home> {
        if (h.latitude == 0 && h.longitude == 0)
            || h.latitude.unsigned_abs() > MAX_LAT_E7
            || h.longitude.unsigned_abs() > MAX_LON_E7
        {
            return None;
        }
        let home = Home {
            lat_deg: h.latitude as f64 * 1e-7,
            lon_deg: h.longitude as f64 * 1e-7,
            alt_amsl_m: h.altitude as f64 * 1e-3,
            source: HomeSource::HomePosition,
        };
        if self.home == Some(home) {
            return None;
        }
        self.home = Some(home);
        self.require_new_pair();
        // Offsets and velocities are judged from the newest fix. Until the
        // next one arrives, count its altitude from the new home as well.
        if let Some(g) = self.global.as_mut() {
            g.rel_alt_m = g.alt_amsl_m - home.alt_amsl_m;
        }
        Some(home)
    }

    /// Notify the engine that the vehicle just armed. While no HOME_POSITION
    /// has been received, the fallback home is moved to the arming location,
    /// which is where ArduPilot sets its own home.
    pub fn on_armed(&mut self, now_ms: u64) -> Option<Home> {
        // Known home or not, the autopilot may have moved it just now.
        self.require_new_pair();
        if matches!(self.home, Some(h) if h.source == HomeSource::HomePosition) {
            return None;
        }
        let fix = self.fresh_global(now_ms)?;
        let home = Self::home_from_fix(&fix, HomeSource::ArmingFix);
        self.home = Some(home);
        Some(home)
    }

    /// Current horizontal distance from home in meters, when known.
    pub fn distance_from_home_m(&self, now_ms: u64) -> Option<f64> {
        let fix = self.fresh_global(now_ms)?;
        let home = self.home?;
        let (n, e) = ne_offset(fix.lat_deg, fix.lon_deg, home.lat_deg, home.lon_deg);
        Some(n.hypot(e))
    }

    /// True when a companion message id is forwarded without inspection.
    /// Ids on [`NEVER_PASSTHROUGH`] are refused even if a configuration that
    /// skipped validation lists them.
    pub fn message_passthrough(&self, msgid: u32) -> bool {
        self.cfg.commands.passthrough_msg_ids.contains(&msgid) && !is_never_passthrough(msgid)
    }

    /// Judge SET_POSITION_TARGET_LOCAL_NED.
    pub fn evaluate_local_setpoint(
        &self,
        sp: &SetPositionTargetLocalNed,
        now_ms: u64,
    ) -> Verdict<SetPositionTargetLocalNed> {
        let lim = &self.cfg.limits;
        let mask = match parse_mask(sp.type_mask) {
            Ok(m) => m,
            Err(d) => return Verdict::Deny(d),
        };
        if mask.pos && !lim.allow_position_targets {
            return deny(
                "position_targets_disabled",
                "allow_position_targets is false: only velocity setpoints are accepted",
            );
        }
        let f = sp.coordinate_frame;
        let body = match f {
            frame::LOCAL_NED | frame::LOCAL_OFFSET_NED => false,
            frame::BODY_NED | frame::BODY_OFFSET_NED => true,
            _ => return deny("unsupported_frame", format!("coordinate_frame {f}")),
        };
        if let Some(d) = non_finite(
            &mask,
            [sp.x, sp.y, sp.z],
            [sp.vx, sp.vy, sp.vz],
            sp.yaw,
            sp.yaw_rate,
        ) {
            return Verdict::Deny(d);
        }
        let fix = self.fresh_global(now_ms);
        if lim.require_valid_telemetry && fix.is_none() {
            return deny("telemetry_stale", "no fresh GLOBAL_POSITION_INT");
        }

        let mut out = *sp;
        let mut clamps = Vec::new();
        let mut target = None;

        if mask.pos {
            let Some(fix) = fix else {
                return deny(
                    "position_target_unverifiable",
                    "no fresh GLOBAL_POSITION_INT to evaluate the target against",
                );
            };
            let Some(home) = self.home else {
                return deny("home_unknown", "home position has not been established");
            };
            // A LOCAL_NED target is relative to the EKF origin. Where that is
            // follows from a global and a local position of the same moment.
            // Mixing moments would shift the target by however far the
            // vehicle moved between them, past the ceiling or the fence.
            let (fix, local) = if f == frame::LOCAL_NED {
                match self.fresh_pair(now_ms) {
                    Some((g, l)) => (g, Some(l)),
                    None if self.fresh_local(now_ms).is_none() => {
                        return deny(
                            "local_position_unavailable",
                            "LOCAL_NED target needs fresh LOCAL_POSITION_NED to relate the EKF origin to home",
                        )
                    }
                    None => {
                        return deny(
                            "position_telemetry_mismatched",
                            format!(
                                "LOCAL_NED target needs GLOBAL_POSITION_INT and LOCAL_POSITION_NED observed within {MAX_POSITION_PAIR_SKEW_MS} ms of each other to relate the EKF origin to home"
                            ),
                        )
                    }
                }
            } else {
                (fix, None)
            };

            // Altitude above home of the target. For offset frames z is a
            // delta from the current position. For LOCAL_NED z is measured
            // from the EKF origin, so the local z of the same moment is used
            // to cancel the origin and leave a delta as well.
            let base = fix.rel_alt_m + local.map_or(0.0, |l| l.d);
            let target_alt = base - sp.z as f64;
            let bounded = target_alt.clamp(lim.min_alt_m, lim.max_alt_m);
            if bounded != target_alt {
                out.z = (base - bounded) as f32;
                clamps.push(Clamp {
                    limit: if target_alt > bounded {
                        "max_alt_m"
                    } else {
                        "min_alt_m"
                    },
                    field: "z",
                    requested: target_alt,
                    applied: bounded,
                });
            }

            // Horizontal distance of the target from home.
            let cur = ne_offset(fix.lat_deg, fix.lon_deg, home.lat_deg, home.lon_deg);
            let (x, y) = (sp.x as f64, sp.y as f64);
            let target_ne = match (f, local, fix.heading_rad) {
                (frame::LOCAL_NED, Some(l), _) => Some((cur.0 + x - l.n, cur.1 + y - l.e)),
                (frame::LOCAL_OFFSET_NED, _, _) => Some((cur.0 + x, cur.1 + y)),
                (_, _, Some(psi)) => {
                    let (n, e) = body_to_ne(x, y, psi);
                    Some((cur.0 + n, cur.1 + e))
                }
                (_, _, None) => None,
            };
            let target_dist = match target_ne {
                Some((n, e)) => n.hypot(e),
                // Heading unknown: assume the offset points straight away
                // from home, which is the worst case.
                None => cur.0.hypot(cur.1) + x.hypot(y),
            };
            if target_dist > lim.max_radius_m {
                return deny(
                    "geofence_radius",
                    format!(
                        "target {:.1} m from home exceeds max_radius_m {:.1}",
                        target_dist, lim.max_radius_m
                    ),
                );
            }
            target = Some(Target {
                ne: target_ne,
                dist: target_dist,
                alt: bounded,
            });
        }

        if mask.vel {
            let v = [sp.vx as f64, sp.vy as f64, sp.vz as f64];
            let before = clamps.len();
            let mut limited = self.limit_velocity(v, body, fix, &mut clamps);
            if let Some(t) = &target {
                let psi = fix.filter(|_| body).and_then(|g| g.heading_rad);
                limited = self.limit_target_drift(limited, t, psi.unwrap_or(0.0), &mut clamps);
            }
            if clamps.len() != before {
                out.vx = limited[0] as f32;
                out.vy = limited[1] as f32;
                out.vz = limited[2] as f32;
            }
        }

        if mask.yaw_rate {
            if let Some(yr) = self.limit_yaw_rate(sp.yaw_rate as f64, &mut clamps) {
                out.yaw_rate = yr as f32;
            }
        }

        if clamps.is_empty() {
            Verdict::Allow
        } else {
            Verdict::Clamped(out, clamps)
        }
    }

    /// Judge SET_POSITION_TARGET_GLOBAL_INT.
    pub fn evaluate_global_setpoint(
        &self,
        sp: &SetPositionTargetGlobalInt,
        now_ms: u64,
    ) -> Verdict<SetPositionTargetGlobalInt> {
        let lim = &self.cfg.limits;
        let mask = match parse_mask(sp.type_mask) {
            Ok(m) => m,
            Err(d) => return Verdict::Deny(d),
        };
        if mask.pos && !lim.allow_position_targets {
            return deny(
                "position_targets_disabled",
                "allow_position_targets is false: only velocity setpoints are accepted",
            );
        }
        let f = sp.coordinate_frame;
        let absolute = match f {
            frame::GLOBAL_RELATIVE_ALT | frame::GLOBAL_RELATIVE_ALT_INT => false,
            frame::GLOBAL | frame::GLOBAL_INT => {
                if !lim.allow_absolute_alt_frames {
                    return deny(
                        "absolute_altitude_frame_denied",
                        format!("coordinate_frame {f} uses AMSL altitude and allow_absolute_alt_frames is false"),
                    );
                }
                true
            }
            frame::GLOBAL_TERRAIN_ALT | frame::GLOBAL_TERRAIN_ALT_INT => {
                return deny(
                    "terrain_frame_unsupported",
                    format!("coordinate_frame {f} cannot be related to altitude above home"),
                )
            }
            _ => return deny("unsupported_frame", format!("coordinate_frame {f}")),
        };
        if let Some(d) = non_finite(
            &mask,
            [0.0, 0.0, sp.alt],
            [sp.vx, sp.vy, sp.vz],
            sp.yaw,
            sp.yaw_rate,
        ) {
            return Verdict::Deny(d);
        }
        let fix = self.fresh_global(now_ms);
        if lim.require_valid_telemetry && fix.is_none() {
            return deny("telemetry_stale", "no fresh GLOBAL_POSITION_INT");
        }

        let mut out = *sp;
        let mut clamps = Vec::new();
        let mut target = None;

        if mask.pos {
            let Some(home) = self.home else {
                return deny("home_unknown", "home position has not been established");
            };
            if sp.lat_int.unsigned_abs() > MAX_LAT_E7 || sp.lon_int.unsigned_abs() > MAX_LON_E7 {
                return deny(
                    "invalid_coordinates",
                    format!("lat_int {} lon_int {}", sp.lat_int, sp.lon_int),
                );
            }
            let offset = if absolute { home.alt_amsl_m } else { 0.0 };
            let target_alt = sp.alt as f64 - offset;
            let bounded = target_alt.clamp(lim.min_alt_m, lim.max_alt_m);
            if bounded != target_alt {
                out.alt = (bounded + offset) as f32;
                clamps.push(Clamp {
                    limit: if target_alt > bounded {
                        "max_alt_m"
                    } else {
                        "min_alt_m"
                    },
                    field: "alt",
                    requested: target_alt,
                    applied: bounded,
                });
            }
            let (n, e) = ne_offset(
                sp.lat_int as f64 * 1e-7,
                sp.lon_int as f64 * 1e-7,
                home.lat_deg,
                home.lon_deg,
            );
            let target_dist = n.hypot(e);
            if target_dist > lim.max_radius_m {
                return deny(
                    "geofence_radius",
                    format!(
                        "target {:.1} m from home exceeds max_radius_m {:.1}",
                        target_dist, lim.max_radius_m
                    ),
                );
            }
            target = Some(Target {
                ne: Some((n, e)),
                dist: target_dist,
                alt: bounded,
            });
        }

        if mask.vel {
            let v = [sp.vx as f64, sp.vy as f64, sp.vz as f64];
            let before = clamps.len();
            let mut limited = self.limit_velocity(v, false, fix, &mut clamps);
            if let Some(t) = &target {
                limited = self.limit_target_drift(limited, t, 0.0, &mut clamps);
            }
            if clamps.len() != before {
                out.vx = limited[0] as f32;
                out.vy = limited[1] as f32;
                out.vz = limited[2] as f32;
            }
        }

        if mask.yaw_rate {
            if let Some(yr) = self.limit_yaw_rate(sp.yaw_rate as f64, &mut clamps) {
                out.yaw_rate = yr as f32;
            }
        }

        if clamps.is_empty() {
            Verdict::Allow
        } else {
            Verdict::Clamped(out, clamps)
        }
    }

    fn limit_yaw_rate(&self, yaw_rate: f64, clamps: &mut Vec<Clamp>) -> Option<f64> {
        let max = self.cfg.limits.max_yaw_rate_rad_s;
        if yaw_rate.abs() <= max {
            return None;
        }
        let applied = max.copysign(yaw_rate);
        clamps.push(Clamp {
            limit: "max_yaw_rate_rad_s",
            field: "yaw_rate",
            requested: yaw_rate,
            applied,
        });
        Some(applied)
    }

    /// Apply every velocity limit. `v` is (x, y, z) with z down positive. In
    /// body frames x is forward and y is right. Vertical axes are the same in
    /// both, because ArduCopter only rotates by yaw.
    fn limit_velocity(
        &self,
        v: [f64; 3],
        body: bool,
        fix: Option<GlobalFix>,
        clamps: &mut Vec<Clamp>,
    ) -> [f64; 3] {
        let lim = &self.cfg.limits;
        let mut out = v;

        // Horizontal speed: scale both components to keep the direction.
        let speed = out[0].hypot(out[1]);
        if speed > lim.max_horiz_speed_mps {
            let s = lim.max_horiz_speed_mps / speed;
            out[0] *= s;
            out[1] *= s;
            clamps.push(Clamp {
                limit: "max_horiz_speed_mps",
                field: "vx,vy",
                requested: speed,
                applied: lim.max_horiz_speed_mps,
            });
        }

        // Vertical rates. z is down, so negative is a climb.
        if -out[2] > lim.max_climb_rate_mps {
            clamps.push(Clamp {
                limit: "max_climb_rate_mps",
                field: "vz",
                requested: -out[2],
                applied: lim.max_climb_rate_mps,
            });
            out[2] = -lim.max_climb_rate_mps;
        } else if out[2] > lim.max_descent_rate_mps {
            clamps.push(Clamp {
                limit: "max_descent_rate_mps",
                field: "vz",
                requested: out[2],
                applied: lim.max_descent_rate_mps,
            });
            out[2] = lim.max_descent_rate_mps;
        }

        let Some(fix) = fix else {
            return out;
        };
        let horizon = lim.velocity_horizon_s;

        // Altitude envelope: never command a vertical rate that would cross
        // the ceiling or floor within the look-ahead horizon.
        if out[2] < 0.0 {
            let allowed = ((lim.max_alt_m - fix.rel_alt_m) / horizon).max(0.0);
            if -out[2] > allowed {
                clamps.push(Clamp {
                    limit: "max_alt_m",
                    field: "vz",
                    requested: -out[2],
                    applied: allowed,
                });
                out[2] = -allowed;
            }
        } else if out[2] > 0.0 {
            let allowed = ((fix.rel_alt_m - lim.min_alt_m) / horizon).max(0.0);
            if out[2] > allowed {
                clamps.push(Clamp {
                    limit: "min_alt_m",
                    field: "vz",
                    requested: out[2],
                    applied: allowed,
                });
                out[2] = allowed;
            }
        }

        // Geofence cylinder.
        let Some(home) = self.home else {
            return out;
        };
        let p = ne_offset(fix.lat_deg, fix.lon_deg, home.lat_deg, home.lon_deg);
        let speed = out[0].hypot(out[1]);
        if speed == 0.0 {
            return out;
        }
        let fenced = match (body, fix.heading_rad) {
            (false, _) => fence_velocity(p, (out[0], out[1]), lim.max_radius_m, horizon),
            (true, Some(psi)) => {
                let ne = body_to_ne(out[0], out[1], psi);
                fence_velocity(p, ne, lim.max_radius_m, horizon).map(|(n, e)| ne_to_body(n, e, psi))
            }
            (true, None) => {
                // Heading unknown: bound the speed so that no direction can
                // reach the fence within the horizon.
                let d = p.0.hypot(p.1);
                let room = (lim.max_radius_m - d).max(0.0);
                if speed * horizon > room {
                    let s = room / (speed * horizon);
                    Some((out[0] * s, out[1] * s))
                } else {
                    None
                }
            }
        };
        if let Some((a, b)) = fenced {
            clamps.push(Clamp {
                limit: "max_radius_m",
                field: "vx,vy",
                requested: speed,
                applied: a.hypot(b),
            });
            out[0] = a;
            out[1] = b;
        }
        out
    }

    /// Limit the velocity of a setpoint that also carries a position target.
    /// ArduCopter does not fly to that target and stop: it moves the target
    /// itself at the velocity until `GUID_TIMEOUT` and then holds wherever the
    /// target ended up. The look-ahead therefore has to start at the target as
    /// well as at the vehicle. `psi` rotates body axes to north and east, 0
    /// for vectors that already are.
    fn limit_target_drift(
        &self,
        v: [f64; 3],
        target: &Target,
        psi: f64,
        clamps: &mut Vec<Clamp>,
    ) -> [f64; 3] {
        let lim = &self.cfg.limits;
        let horizon = lim.velocity_horizon_s;
        let mut out = v;

        let (limit, room) = if out[2] < 0.0 {
            ("max_alt_m", lim.max_alt_m - target.alt)
        } else {
            ("min_alt_m", target.alt - lim.min_alt_m)
        };
        let allowed = (room / horizon).max(0.0);
        if out[2].abs() > allowed {
            clamps.push(Clamp {
                limit,
                field: "vz",
                requested: out[2].abs(),
                applied: allowed,
            });
            out[2] = allowed.copysign(out[2]);
        }

        let speed = out[0].hypot(out[1]);
        if speed == 0.0 {
            return out;
        }
        let scale = match target.ne {
            Some(p) => drift_scale(
                p,
                body_to_ne(out[0], out[1], psi),
                lim.max_radius_m,
                horizon,
            ),
            None => ((lim.max_radius_m - target.dist).max(0.0) / (speed * horizon)).min(1.0),
        };
        if scale < 1.0 {
            clamps.push(Clamp {
                limit: "max_radius_m",
                field: "vx,vy",
                requested: speed,
                applied: speed * scale,
            });
            out[0] *= scale;
            out[1] *= scale;
        }
        out
    }

    /// Classify a command without looking at its parameters. Denies commands
    /// on the block list and commands that are not allowlisted.
    pub fn classify_command(&self, command: u16) -> Result<CommandClass, Deny> {
        if is_blocked_command(command) {
            return Err(Deny {
                code: "dangerous_command_blocked",
                detail: format!(
                    "MAV_CMD {} ({}) is never forwarded",
                    command,
                    command_name(command).unwrap_or("?")
                ),
            });
        }
        if !self.cfg.commands.allow.contains(&command) {
            return Err(Deny {
                code: "command_not_allowlisted",
                detail: format!("MAV_CMD {command} is not in the allowlist"),
            });
        }
        match supported_command(command) {
            Some(spec) => Ok(spec.class),
            None => Err(Deny {
                code: "command_unsupported",
                detail: format!("MAV_CMD {command} has no validator"),
            }),
        }
    }

    /// Judge a command including its parameters.
    pub fn evaluate_command(&self, req: &CommandRequest, now_ms: u64) -> CommandVerdict {
        if let Err(d) = self.classify_command(req.command) {
            return CommandVerdict::Deny(d);
        }
        let lim = &self.cfg.limits;
        let p = req.params;
        let d = |code: &'static str, detail: String| CommandVerdict::Deny(Deny { code, detail });
        match req.command {
            cmd::NAV_TAKEOFF => {
                if lim.require_valid_telemetry && self.fresh_global(now_ms).is_none() {
                    return d("telemetry_stale", "no fresh GLOBAL_POSITION_INT".into());
                }
                if let Some(f) = req.frame {
                    if f != frame::GLOBAL_RELATIVE_ALT && f != frame::GLOBAL_RELATIVE_ALT_INT {
                        return d(
                            "takeoff_frame_unsupported",
                            format!("frame {f} is not relative to home"),
                        );
                    }
                }
                let alt = p[6] as f64;
                if !alt.is_finite() {
                    return d("non_finite_value", "takeoff altitude is not finite".into());
                }
                let bounded = alt.clamp(lim.min_alt_m, lim.max_alt_m);
                if bounded != alt {
                    let mut out = p;
                    out[6] = bounded as f32;
                    return CommandVerdict::Clamped(
                        out,
                        vec![Clamp {
                            limit: if alt > bounded {
                                "max_alt_m"
                            } else {
                                "min_alt_m"
                            },
                            field: "param7",
                            requested: alt,
                            applied: bounded,
                        }],
                    );
                }
                CommandVerdict::Allow
            }
            cmd::NAV_LAND | cmd::NAV_RETURN_TO_LAUNCH => CommandVerdict::Allow,
            cmd::DO_SET_MODE => {
                if p[0] != 1.0 {
                    return d(
                        "base_mode_must_be_custom",
                        format!(
                            "param1 {} must be exactly MAV_MODE_FLAG_CUSTOM_MODE_ENABLED (1)",
                            p[0]
                        ),
                    );
                }
                let mode = p[1];
                if !mode.is_finite() || mode < 0.0 || mode.fract() != 0.0 {
                    return d(
                        "mode_not_allowed",
                        format!("custom mode {mode} is not a mode number"),
                    );
                }
                if !self.cfg.commands.allowed_modes.contains(&(mode as u32)) {
                    return d(
                        "mode_not_allowed",
                        format!("custom mode {} is not in allowed_modes", mode as u32),
                    );
                }
                CommandVerdict::Allow
            }
            cmd::CONDITION_YAW => {
                if !p[0].is_finite() || !p[1].is_finite() || p[1] < 0.0 {
                    return d(
                        "non_finite_value",
                        "CONDITION_YAW angle or rate is invalid".into(),
                    );
                }
                let max_deg_s = lim.max_yaw_rate_rad_s.to_degrees();
                // A rate of 0 does not mean "do not turn": ArduCopter reads it
                // as "use the default slew rate" (ATC_SLEW_YAW), which is
                // normally far above a tight configured limit. Treat it as a
                // request for the fastest permitted rate. The same goes for any
                // rate ArduCopter's is_positive() takes for zero, which is
                // everything below FLT_EPSILON rad/s (6.8e-6 deg/s).
                if p[1] < MIN_YAW_RATE_DEG_S || p[1] as f64 > max_deg_s {
                    let mut out = p;
                    out[1] = max_deg_s as f32;
                    return CommandVerdict::Clamped(
                        out,
                        vec![Clamp {
                            limit: "max_yaw_rate_rad_s",
                            field: "param2",
                            requested: p[1] as f64,
                            applied: max_deg_s,
                        }],
                    );
                }
                CommandVerdict::Allow
            }
            cmd::DO_CHANGE_SPEED => {
                if !p[1].is_finite() {
                    return d(
                        "non_finite_value",
                        "DO_CHANGE_SPEED speed is not finite".into(),
                    );
                }
                let kind = p[0];
                let (limit, max) = if kind == 0.0 || kind == 1.0 {
                    ("max_horiz_speed_mps", lim.max_horiz_speed_mps)
                } else if kind == 2.0 {
                    ("max_climb_rate_mps", lim.max_climb_rate_mps)
                } else if kind == 3.0 {
                    ("max_descent_rate_mps", lim.max_descent_rate_mps)
                } else {
                    return d(
                        "speed_type_unsupported",
                        format!("DO_CHANGE_SPEED speed type {kind}"),
                    );
                };
                if p[1] as f64 > max {
                    let mut out = p;
                    out[1] = max as f32;
                    return CommandVerdict::Clamped(
                        out,
                        vec![Clamp {
                            limit,
                            field: "param2",
                            requested: p[1] as f64,
                            applied: max,
                        }],
                    );
                }
                CommandVerdict::Allow
            }
            cmd::COMPONENT_ARM_DISARM => {
                if p[0] != 0.0 && p[0] != 1.0 {
                    return d(
                        "invalid_arm_request",
                        format!("param1 {} is not 0 or 1", p[0]),
                    );
                }
                if p[1] != 0.0 {
                    return d(
                        "forced_arm_disarm",
                        format!(
                            "param2 {} would bypass arming checks or disarm in flight",
                            p[1]
                        ),
                    );
                }
                // A normal disarm stays available: ArduCopter refuses it in
                // flight unless forced, and the forced form is refused above.
                if p[0] == 1.0 && !self.cfg.commands.allow_arm {
                    return d(
                        "arm_not_allowed",
                        "arming is left to the pilot (allow_arm = false)".into(),
                    );
                }
                CommandVerdict::Allow
            }
            cmd::SET_MESSAGE_INTERVAL => {
                let id = p[0];
                if !(0.0..=MAX_MSG_ID).contains(&id) || id.fract() != 0.0 {
                    return d("invalid_message_id", format!("param1 {id}"));
                }
                if PROTECTED_STREAMS.contains(&(id as u32)) {
                    let interval = p[1];
                    // ArduPilot truncates to whole microseconds, and 0 means
                    // "back to the default rate": 1 Hz for HEARTBEAT, and
                    // possibly off for the position streams.
                    let max = self.max_stream_interval_us(id as u32);
                    if !(PROTECTED_STREAM_MIN_INTERVAL_US..=max).contains(&interval) {
                        return d(
                            "protected_stream_interval",
                            format!(
                                "message {} feeds the supervisor, interval {} us would starve it (at most {} us)",
                                id as u32, interval, max
                            ),
                        );
                    }
                }
                CommandVerdict::Allow
            }
            cmd::REQUEST_MESSAGE
            | cmd::GET_HOME_POSITION
            | cmd::REQUEST_PROTOCOL_VERSION
            | cmd::REQUEST_AUTOPILOT_CAPABILITIES => CommandVerdict::Allow,
            other => d(
                "command_unsupported",
                format!("MAV_CMD {other} has no validator"),
            ),
        }
    }

    /// Judge PARAM_SET for the given parameter name.
    pub fn evaluate_param_set(&self, name: &str) -> Result<(), Deny> {
        let rules = &self.cfg.commands;
        if !rules.allow_param_set {
            return Err(Deny {
                code: "param_set_disabled",
                detail: format!("PARAM_SET {name} refused, allow_param_set is false"),
            });
        }
        if !rules.param_allowlist.is_empty() && !rules.param_allowlist.iter().any(|p| p == name) {
            return Err(Deny {
                code: "param_not_allowlisted",
                detail: format!("PARAM_SET {name} is not in param_allowlist"),
            });
        }
        Ok(())
    }
}

fn non_finite(mask: &Mask, pos: [f32; 3], vel: [f32; 3], yaw: f32, yaw_rate: f32) -> Option<Deny> {
    let bad = (mask.pos && pos.iter().any(|v| !v.is_finite()))
        || (mask.vel && vel.iter().any(|v| !v.is_finite()))
        || (mask.yaw && !yaw.is_finite())
        || (mask.yaw_rate && !yaw_rate.is_finite());
    bad.then(|| Deny {
        code: "non_finite_value",
        detail: "setpoint contains NaN or infinity in an active field".into(),
    })
}

/// Rotate a body-frame (forward, right) vector into (north, east).
fn body_to_ne(fwd: f64, right: f64, psi: f64) -> (f64, f64) {
    let (s, c) = psi.sin_cos();
    (fwd * c - right * s, fwd * s + right * c)
}

/// Rotate a (north, east) vector into body-frame (forward, right).
fn ne_to_body(n: f64, e: f64, psi: f64) -> (f64, f64) {
    let (s, c) = psi.sin_cos();
    (n * c + e * s, -n * s + e * c)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::mavlink_v2::msg_name;

    pub(crate) const HOME_LAT: i32 = -353_632_610;
    pub(crate) const HOME_LON: i32 = 1_491_652_300;
    const VEL_ONLY: u16 = 0x0DC7; // velocity + yaw rate ignored
    const VEL_YAWRATE: u16 = 0x05C7; // velocity + yaw rate
    const POS_ONLY: u16 = 0x0DF8;

    pub(crate) fn test_config() -> PolicyConfig {
        PolicyConfig {
            limits: Limits {
                min_alt_m: 2.0,
                max_alt_m: 30.0,
                max_radius_m: 100.0,
                max_horiz_speed_mps: 5.0,
                max_climb_rate_mps: 2.0,
                max_descent_rate_mps: 1.5,
                max_yaw_rate_rad_s: 1.0,
                require_valid_telemetry: true,
                telemetry_timeout_ms: 1500,
                allow_absolute_alt_frames: false,
                allow_position_targets: true,
                velocity_horizon_s: 1.0,
            },
            commands: CommandRules {
                allow: vec![22, 21, 20, 176, 115, 512, 511],
                allowed_modes: vec![5, 6, 9, 17],
                allow_arm: false,
                allow_param_set: false,
                param_allowlist: vec![],
                passthrough_msg_ids: DEFAULT_PASSTHROUGH.to_vec(),
            },
        }
    }

    /// GLOBAL_POSITION_INT at a north/east offset from home.
    pub(crate) fn gpi_at(
        north_m: f64,
        east_m: f64,
        rel_alt_m: f64,
        hdg_cdeg: u16,
    ) -> GlobalPositionInt {
        let lat0 = HOME_LAT as f64 * 1e-7;
        let dlat = (north_m / EARTH_RADIUS_M).to_degrees();
        let dlon = (east_m / (EARTH_RADIUS_M * lat0.to_radians().cos())).to_degrees();
        GlobalPositionInt {
            time_boot_ms: 0,
            lat: HOME_LAT + (dlat * 1e7).round() as i32,
            lon: HOME_LON + (dlon * 1e7).round() as i32,
            alt: 584_000 + (rel_alt_m * 1000.0).round() as i32,
            relative_alt: (rel_alt_m * 1000.0).round() as i32,
            vx: 0,
            vy: 0,
            vz: 0,
            hdg: hdg_cdeg,
        }
    }

    fn home_msg() -> HomePosition {
        HomePosition {
            latitude: HOME_LAT,
            longitude: HOME_LON,
            altitude: 584_000,
        }
    }

    /// Engine with home set and the vehicle at the given offset.
    fn engine_at(north: f64, east: f64, alt: f64, hdg: u16) -> PolicyEngine {
        let mut e = PolicyEngine::new(test_config());
        e.on_home_position(&home_msg());
        e.on_global_position(&gpi_at(north, east, alt, hdg), 1000);
        e
    }

    fn local(mask: u16, frame: u8) -> SetPositionTargetLocalNed {
        SetPositionTargetLocalNed {
            time_boot_ms: 0,
            x: 0.0,
            y: 0.0,
            z: 0.0,
            vx: 0.0,
            vy: 0.0,
            vz: 0.0,
            afx: 0.0,
            afy: 0.0,
            afz: 0.0,
            yaw: 0.0,
            yaw_rate: 0.0,
            type_mask: mask,
            target_system: 1,
            target_component: 1,
            coordinate_frame: frame,
        }
    }

    fn global(mask: u16, frame: u8, north: f64, east: f64, alt: f32) -> SetPositionTargetGlobalInt {
        let g = gpi_at(north, east, 0.0, 0);
        SetPositionTargetGlobalInt {
            time_boot_ms: 0,
            lat_int: g.lat,
            lon_int: g.lon,
            alt,
            vx: 0.0,
            vy: 0.0,
            vz: 0.0,
            afx: 0.0,
            afy: 0.0,
            afz: 0.0,
            yaw: 0.0,
            yaw_rate: 0.0,
            type_mask: mask,
            target_system: 1,
            target_component: 1,
            coordinate_frame: frame,
        }
    }

    fn clamped<T: Clone>(v: Verdict<T>) -> (T, Vec<Clamp>) {
        match v {
            Verdict::Clamped(m, c) => (m, c),
            Verdict::Allow => panic!("expected clamp, got allow"),
            Verdict::Deny(d) => panic!("expected clamp, got deny {d:?}"),
        }
    }

    fn denied<T: std::fmt::Debug>(v: Verdict<T>) -> &'static str {
        match v {
            Verdict::Deny(d) => d.code,
            other => panic!("expected deny, got {other:?}"),
        }
    }

    fn near(a: f64, b: f64) -> bool {
        (a - b).abs() < 1e-3
    }

    // ---- tables -----------------------------------------------------------

    #[test]
    fn never_passthrough_names_match_message_table() {
        for (id, name) in NEVER_PASSTHROUGH {
            assert_eq!(msg_name(*id), *name, "msg id {id}");
        }
        for id in DEFAULT_PASSTHROUGH {
            assert!(
                !NEVER_PASSTHROUGH.iter().any(|(n, _)| n == id),
                "default passthrough id {id} is on the never list"
            );
            assert_ne!(msg_name(*id), "UNKNOWN");
        }
    }

    #[test]
    fn command_tables_do_not_overlap() {
        for spec in SUPPORTED_COMMANDS {
            assert!(
                !is_blocked_command(spec.id),
                "{} is both supported and blocked",
                spec.name
            );
        }
        assert_eq!(parse_command("NAV_TAKEOFF"), Some(22));
        assert_eq!(parse_command("mav_cmd_nav_land"), Some(21));
        assert_eq!(parse_command("183"), Some(183));
        assert_eq!(parse_command("DO_SET_SERVO"), Some(183));
        assert_eq!(parse_command("NOT_A_COMMAND"), None);
        assert_eq!(command_name(207), Some("DO_FENCE_ENABLE"));
        assert_eq!(command_name(246), Some("PREFLIGHT_REBOOT_SHUTDOWN"));
    }

    // ---- telemetry --------------------------------------------------------

    #[test]
    fn motion_is_denied_without_any_telemetry() {
        let e = PolicyEngine::new(test_config());
        let mut sp = local(VEL_ONLY, frame::LOCAL_NED);
        sp.vx = 1.0;
        assert_eq!(denied(e.evaluate_local_setpoint(&sp, 0)), "telemetry_stale");
        let g = global(POS_ONLY, frame::GLOBAL_RELATIVE_ALT_INT, 0.0, 0.0, 10.0);
        assert_eq!(denied(e.evaluate_global_setpoint(&g, 0)), "telemetry_stale");
    }

    #[test]
    fn motion_is_denied_when_telemetry_goes_stale() {
        let e = engine_at(0.0, 0.0, 10.0, 0);
        let mut sp = local(VEL_ONLY, frame::LOCAL_NED);
        sp.vx = 1.0;
        assert_eq!(e.evaluate_local_setpoint(&sp, 2500), Verdict::Allow);
        assert_eq!(
            denied(e.evaluate_local_setpoint(&sp, 2501)),
            "telemetry_stale"
        );
        assert!(e.telemetry_fresh(2500));
        assert!(!e.telemetry_fresh(2501));
    }

    #[test]
    fn invalid_fix_does_not_count_as_telemetry() {
        let mut e = PolicyEngine::new(test_config());
        let mut g = gpi_at(0.0, 0.0, 10.0, 0);
        g.lat = 0;
        g.lon = 0;
        assert!(e.on_global_position(&g, 1000).is_none());
        assert!(!e.telemetry_fresh(1000));
        assert!(e.home().is_none());
    }

    #[test]
    fn without_required_telemetry_rates_are_still_clamped_and_positions_denied() {
        let mut cfg = test_config();
        cfg.limits.require_valid_telemetry = false;
        let e = PolicyEngine::new(cfg);
        let mut sp = local(VEL_ONLY, frame::LOCAL_NED);
        sp.vx = 50.0;
        let (m, _) = clamped(e.evaluate_local_setpoint(&sp, 0));
        assert!(near(m.vx as f64, 5.0));
        let mut pos = local(POS_ONLY, frame::LOCAL_OFFSET_NED);
        pos.z = -5.0;
        assert_eq!(
            denied(e.evaluate_local_setpoint(&pos, 0)),
            "position_target_unverifiable"
        );
        let g = global(POS_ONLY, frame::GLOBAL_RELATIVE_ALT_INT, 0.0, 0.0, 10.0);
        assert_eq!(denied(e.evaluate_global_setpoint(&g, 0)), "home_unknown");
    }

    // ---- home tracking ----------------------------------------------------

    #[test]
    fn home_falls_back_to_first_valid_fix_then_home_position_wins() {
        let mut e = PolicyEngine::new(test_config());
        let latched = e
            .on_global_position(&gpi_at(20.0, 0.0, 0.0, 0), 100)
            .unwrap();
        assert_eq!(latched.source, HomeSource::StartupFix);
        // A later fix does not move the fallback.
        assert!(e
            .on_global_position(&gpi_at(40.0, 0.0, 0.0, 0), 200)
            .is_none());
        assert!((e.distance_from_home_m(200).unwrap() - 20.0).abs() < 0.05);
        // HOME_POSITION is authoritative.
        let h = e.on_home_position(&home_msg()).unwrap();
        assert_eq!(h.source, HomeSource::HomePosition);
        assert!((e.distance_from_home_m(200).unwrap() - 40.0).abs() < 0.05);
        // Repeating the same HOME_POSITION is not a change.
        assert!(e.on_home_position(&home_msg()).is_none());
    }

    #[test]
    fn fallback_home_is_relatched_at_arming_but_home_position_is_kept() {
        let mut e = PolicyEngine::new(test_config());
        e.on_global_position(&gpi_at(0.0, 0.0, 0.0, 0), 100);
        e.on_global_position(&gpi_at(0.0, 30.0, 0.0, 0), 200);
        let h = e.on_armed(250).unwrap();
        assert_eq!(h.source, HomeSource::ArmingFix);
        assert!(near(e.distance_from_home_m(250).unwrap(), 0.0));

        e.on_home_position(&home_msg());
        assert!(e.on_armed(260).is_none());
        assert_eq!(e.home().unwrap().source, HomeSource::HomePosition);
    }

    #[test]
    fn fallback_home_altitude_is_recovered_from_relative_alt() {
        let mut e = PolicyEngine::new(test_config());
        // First fix arrives while already 12 m above home.
        let h = e
            .on_global_position(&gpi_at(0.0, 0.0, 12.0, 0), 100)
            .unwrap();
        assert!(near(h.alt_amsl_m, 584.0));
    }

    #[test]
    fn distance_from_home_is_accurate() {
        let e = engine_at(30.0, 40.0, 10.0, 0);
        assert!((e.distance_from_home_m(1000).unwrap() - 50.0).abs() < 0.05);
        let (n, east) = ne_offset(-35.3632610, 149.1652300, -35.3632610, 149.1652300);
        assert_eq!((n, east), (0.0, 0.0));
        // Longitude wrap across the antimeridian.
        let (_, e2) = ne_offset(0.0, -179.9995, 0.0, 179.9995);
        assert!((e2 - 111.3).abs() < 0.5, "{e2}");
    }

    // ---- altitude: position targets --------------------------------------

    #[test]
    fn offset_target_above_ceiling_is_clamped_from_relative_alt() {
        let e = engine_at(0.0, 0.0, 10.0, 0);
        let mut sp = local(POS_ONLY, frame::LOCAL_OFFSET_NED);
        sp.z = -100.0; // 100 m up from 10 m
        let (m, c) = clamped(e.evaluate_local_setpoint(&sp, 1000));
        assert!(near(m.z as f64, -20.0)); // 10 m + 20 m = ceiling
        assert_eq!(c[0].limit, "max_alt_m");
        assert!(near(c[0].requested, 110.0) && near(c[0].applied, 30.0));
    }

    #[test]
    fn offset_target_below_floor_is_clamped_up() {
        let e = engine_at(0.0, 0.0, 10.0, 0);
        let mut sp = local(POS_ONLY, frame::BODY_OFFSET_NED);
        sp.z = 9.5; // down to 0.5 m
        let (m, c) = clamped(e.evaluate_local_setpoint(&sp, 1000));
        assert!(near(m.z as f64, 8.0));
        assert_eq!(c[0].limit, "min_alt_m");
    }

    #[test]
    fn local_ned_altitude_uses_relative_alt_not_raw_down() {
        // EKF origin is 20 m above home: the vehicle is 25 m above home but
        // only 5 m above the origin.
        let mut e = engine_at(0.0, 0.0, 25.0, 0);
        e.on_local_position(
            &LocalPositionNed {
                time_boot_ms: 0,
                x: 0.0,
                y: 0.0,
                z: -5.0,
                vx: 0.0,
                vy: 0.0,
                vz: 0.0,
            },
            1000,
        );
        // Raw down says 12 m, which looks legal. Above home it is 32 m.
        let mut sp = local(POS_ONLY, frame::LOCAL_NED);
        sp.z = -12.0;
        let (m, c) = clamped(e.evaluate_local_setpoint(&sp, 1000));
        assert!(near(c[0].requested, 32.0));
        assert!(near(m.z as f64, -10.0)); // 10 m above origin = 30 m above home
    }

    #[test]
    fn local_ned_target_that_only_looks_too_high_is_allowed() {
        // EKF origin is 20 m below home: 25 m above origin is 5 m above home.
        let mut e = engine_at(0.0, 0.0, 5.0, 0);
        e.on_local_position(
            &LocalPositionNed {
                time_boot_ms: 0,
                x: 0.0,
                y: 0.0,
                z: -25.0,
                vx: 0.0,
                vy: 0.0,
                vz: 0.0,
            },
            1000,
        );
        let mut sp = local(POS_ONLY, frame::LOCAL_NED);
        sp.z = -45.0; // 45 m above origin = 25 m above home
        assert_eq!(e.evaluate_local_setpoint(&sp, 1000), Verdict::Allow);
    }

    fn lpn(boot_ms: u32, x: f32, y: f32, z: f32) -> LocalPositionNed {
        LocalPositionNed {
            time_boot_ms: boot_ms,
            x,
            y,
            z,
            vx: 0.0,
            vy: 0.0,
            vz: 0.0,
        }
    }

    fn gpi_when(boot_ms: u32, north: f64, alt: f64) -> GlobalPositionInt {
        GlobalPositionInt {
            time_boot_ms: boot_ms,
            ..gpi_at(north, 0.0, alt, 0)
        }
    }

    /// The EKF origin is at home and the vehicle descends. The local z of
    /// -11 m is older than the global altitude of 10 m. Mixed, they put the
    /// origin 1 m below home and a target 31 m up looks like 30 m.
    #[test]
    fn local_ned_target_is_not_judged_against_fixes_of_different_moments() {
        let mut sp = local(POS_ONLY, frame::LOCAL_NED);
        sp.z = -31.0;
        for (global_boot, global_rx) in [
            // Observed 400 ms apart, whatever the link did to them.
            (5400, 1400),
            (5400, 1000),
            // The autopilot clock agrees but they arrived far apart, which
            // is what a restart looks like.
            (5000, 1400),
        ] {
            let mut e = PolicyEngine::new(test_config());
            e.on_home_position(&home_msg());
            e.on_local_position(&lpn(5000, 0.0, 0.0, -11.0), 1000);
            e.on_global_position(&gpi_when(global_boot, 0.0, 10.0), global_rx);
            assert_eq!(
                denied(e.evaluate_local_setpoint(&sp, 1400)),
                "position_telemetry_mismatched",
                "global at {global_boot}, received {global_rx}"
            );
            // The matching local position settles it: 31 m, clamped to 30.
            e.on_local_position(&lpn(global_boot, 0.0, 0.0, -10.0), global_rx);
            let (m, c) = clamped(e.evaluate_local_setpoint(&sp, 1400));
            assert!(near(c[0].requested, 31.0), "{c:?}");
            assert!(near(m.z as f64, -30.0));
        }
    }

    fn gpi_with_home(boot_ms: u32, amsl: f64, home_amsl: f64) -> GlobalPositionInt {
        GlobalPositionInt {
            alt: (amsl * 1e3).round() as i32,
            ..gpi_when(boot_ms, 0.0, amsl - home_amsl)
        }
    }

    fn home_at(amsl: f64) -> HomePosition {
        HomePosition {
            altitude: (amsl * 1e3).round() as i32,
            ..home_msg()
        }
    }

    /// Home and the EKF origin are at 500 m, the vehicle at 510 m. Then home
    /// moves down to 495 m. The pair from before still says that the origin is
    /// at home, and a target 35 m above the new home looked like 30 m.
    #[test]
    fn moving_home_voids_the_cached_position_pair() {
        let mut sp = local(POS_ONLY, frame::LOCAL_NED);
        sp.z = -30.0;
        // HOME_POSITION tells, only the altitudes of the next fix do, or the
        // vehicle arms, which is when ArduPilot moves home.
        for how in ["home position", "altitudes", "armed"] {
            let mut e = PolicyEngine::new(test_config());
            e.on_home_position(&home_at(500.0));
            e.on_global_position(&gpi_with_home(5000, 510.0, 500.0), 1000);
            e.on_local_position(&lpn(5000, 0.0, 0.0, -10.0), 1000);
            assert_eq!(e.evaluate_local_setpoint(&sp, 1000), Verdict::Allow);
            let refused = |e: &PolicyEngine, t: u64, code: &str| {
                let got = denied(e.evaluate_local_setpoint(&sp, t));
                assert_eq!(got, code, "{how} at {t}");
            };
            match how {
                "home position" => assert!(e.on_home_position(&home_at(495.0)).is_some()),
                "armed" => assert!(e.on_armed(1010).is_none()),
                _ => {}
            }
            if how != "altitudes" {
                refused(&e, 1010, "local_position_unavailable");
                // A local position that would match the fix from before.
                e.on_local_position(&lpn(5050, 0.0, 0.0, -10.0), 1050);
                refused(&e, 1050, "position_telemetry_mismatched");
            }
            // The newer fix has no partner yet. Unless home was known to have
            // moved before, it is this fix that voids the local position.
            e.on_global_position(&gpi_with_home(5300, 510.0, 495.0), 1300);
            let code = match how {
                "home position" => "position_telemetry_mismatched",
                _ => "local_position_unavailable",
            };
            refused(&e, 1300, code);
            // Its partner arrives: 35 m, clamped to 30 m above the new home.
            e.on_local_position(&lpn(5300, 0.0, 0.0, -10.0), 1310);
            let (m, c) = clamped(e.evaluate_local_setpoint(&sp, 1310));
            assert!(near(c[0].requested, 35.0), "{how}: {c:?}");
            assert!(near(m.z as f64, -25.0), "{how}: {}", m.z);
        }
    }

    /// Only a global fix follows the move, 50 ms after a local one from before
    /// it. That is close enough to pair, but both have to be new.
    #[test]
    fn moving_home_voids_the_local_fix_from_before() {
        let mut sp = local(POS_ONLY, frame::LOCAL_NED);
        sp.z = -20.0;
        for how in ["home position", "altitudes", "armed"] {
            let mut e = PolicyEngine::new(test_config());
            e.on_home_position(&home_at(500.0));
            e.on_global_position(&gpi_with_home(5000, 510.0, 500.0), 1000);
            e.on_local_position(&lpn(5000, 0.0, 0.0, -10.0), 1000);
            assert_eq!(e.evaluate_local_setpoint(&sp, 1000), Verdict::Allow);
            match how {
                "home position" => assert!(e.on_home_position(&home_at(495.0)).is_some()),
                "armed" => assert!(e.on_armed(1010).is_none()),
                _ => {}
            }
            // Arming need not move home.
            let home = if how == "armed" { 500.0 } else { 495.0 };
            e.on_global_position(&gpi_with_home(5050, 510.0, home), 1050);
            assert_eq!(
                denied(e.evaluate_local_setpoint(&sp, 1050)),
                "local_position_unavailable",
                "{how}"
            );
            e.on_local_position(&lpn(5060, 0.0, 0.0, -10.0), 1060);
            assert_eq!(
                e.evaluate_local_setpoint(&sp, 1060),
                Verdict::Allow,
                "{how}"
            );
        }
    }

    /// Home was at 500 m, and the altitudes of the newest fix put it at 495 m.
    /// A target at 530 m AMSL is 35 m above it, and used to pass as 30 m.
    #[test]
    fn absolute_targets_follow_a_home_altitude_seen_in_telemetry() {
        let mut cfg = test_config();
        cfg.limits.allow_absolute_alt_frames = true;
        let mut e = PolicyEngine::new(cfg);
        let before = e.on_home_position(&home_at(500.0)).unwrap();
        e.on_global_position(&gpi_with_home(5000, 510.0, 500.0), 1000);
        let sp = global(POS_ONLY, frame::GLOBAL_INT, 0.0, 0.0, 530.0);
        assert_eq!(e.evaluate_global_setpoint(&sp, 1000), Verdict::Allow);
        e.on_global_position(&gpi_with_home(5100, 510.0, 495.0), 1100);
        let (m, c) = clamped(e.evaluate_global_setpoint(&sp, 1100));
        assert!(near(c[0].requested, 35.0), "{c:?}");
        assert_eq!(m.alt, 525.0);
        // Only the altitude follows.
        let after = e.home().unwrap();
        assert!(near(after.alt_amsl_m, 495.0));
        assert_eq!(
            (after.lat_deg, after.lon_deg, after.source),
            (before.lat_deg, before.lon_deg, before.source)
        );
    }

    /// A fix from before home moved arrives after one that showed the move. It
    /// used to bring the old home back, and 530 m AMSL passed as 30 m again.
    #[test]
    fn late_global_fix_does_not_bring_the_old_home_back() {
        let mut cfg = test_config();
        cfg.limits.allow_absolute_alt_frames = true;
        let sp = global(POS_ONLY, frame::GLOBAL_INT, 0.0, 0.0, 530.0);
        // The boot clock of the fix that shows the move, also just after a wrap.
        for boot in [5100u32, 20] {
            let mut e = PolicyEngine::new(cfg.clone());
            e.on_home_position(&home_at(500.0));
            let at = |ms_before: u32, home: f64| {
                gpi_with_home(boot.wrapping_sub(ms_before), 510.0, home)
            };
            e.on_global_position(&at(100, 500.0), 1000);
            e.on_global_position(&at(0, 495.0), 1100);
            e.on_global_position(&at(50, 500.0), 1110);
            let (m, _) = clamped(e.evaluate_global_setpoint(&sp, 1110));
            assert_eq!(m.alt, 525.0, "boot {boot}");
            // It does not count as fresh telemetry either.
            assert!(e.telemetry_fresh(2600) && !e.telemetry_fresh(2601));
        }
    }

    /// The clock of a restarted autopilot starts over. Its fixes count again as
    /// soon as the last one from before has expired.
    #[test]
    fn global_fixes_are_accepted_again_after_an_autopilot_restart() {
        let mut e = PolicyEngine::new(test_config());
        e.on_global_position(&gpi_when(600_000, 0.0, 10.0), 1000);
        e.on_global_position(&gpi_when(900, 40.0, 10.0), 2500);
        assert!(e.distance_from_home_m(2500).unwrap() < 0.1);
        e.on_global_position(&gpi_when(1000, 40.0, 10.0), 2600);
        assert!((e.distance_from_home_m(2600).unwrap() - 40.0).abs() < 0.1);
        e.on_global_position(&gpi_when(1100, 50.0, 10.0), 2700);
        assert!((e.distance_from_home_m(2700).unwrap() - 50.0).abs() < 0.1);
    }

    /// 500.1 - 500.0 is a little more than 0.1 in floating point.
    #[test]
    fn home_altitude_tolerance_is_exact_to_the_millimeter() {
        for (home, follows) in [(500.1, false), (499.9, false), (500.101, true)] {
            let mut e = PolicyEngine::new(test_config());
            e.on_home_position(&home_at(500.0));
            e.on_global_position(&gpi_with_home(5000, 510.0, home), 1000);
            let alt = e.home().unwrap().alt_amsl_m;
            assert!(near(alt, 500.0) != follows, "{home}: {alt}");
        }
    }

    /// The newest fix counts from the old home until the next one arrives.
    /// Offsets start from it, so it must follow the new home at once.
    #[test]
    fn moving_home_applies_to_offset_targets_at_once() {
        let mut e = PolicyEngine::new(test_config());
        e.on_home_position(&home_at(500.0));
        e.on_global_position(&gpi_with_home(5000, 510.0, 500.0), 1000);
        let mut sp = local(POS_ONLY, frame::LOCAL_OFFSET_NED);
        sp.z = -20.0;
        assert_eq!(e.evaluate_local_setpoint(&sp, 1000), Verdict::Allow);
        e.on_home_position(&home_at(495.0));
        let (m, c) = clamped(e.evaluate_local_setpoint(&sp, 1010));
        assert!(near(c[0].requested, 35.0), "{c:?}");
        assert!(near(m.z as f64, -15.0));
    }

    /// Two streams never arrive in the same instant. The last pair that did
    /// match stays usable until it is stale, and an unmatched newer fix is
    /// not mixed into it, in altitude or horizontally.
    #[test]
    fn local_ned_target_uses_the_last_matching_pair() {
        let mut e = PolicyEngine::new(test_config());
        e.on_home_position(&home_msg());
        // The boot clock wraps between the two fixes of the pair.
        e.on_local_position(&lpn(u32::MAX - 20, 0.0, 0.0, -11.0), 1000);
        e.on_global_position(&gpi_when(29, 0.0, 11.0), 1050);
        // Alone, 300 ms later: 40 m north and 1 m lower.
        e.on_global_position(&gpi_when(329, 40.0, 10.0), 1350);
        let mut sp = local(POS_ONLY, frame::LOCAL_NED);
        sp.z = -31.0;
        let (m, c) = clamped(e.evaluate_local_setpoint(&sp, 1400));
        assert!(near(c[0].requested, 31.0), "{c:?}");
        assert!(near(m.z as f64, -30.0));
        // 90 m north of the origin, which is home, inside the 100 m fence.
        // With the newer global fix it would look like 130 m.
        sp.z = -20.0;
        sp.x = 90.0;
        assert_eq!(e.evaluate_local_setpoint(&sp, 1400), Verdict::Allow);
        // The pair ages by its older half: 1500 ms after 1000.
        assert_eq!(e.evaluate_local_setpoint(&sp, 2500), Verdict::Allow);
        e.on_local_position(&lpn(2000, 0.0, 0.0, -10.0), 2501);
        assert_eq!(
            denied(e.evaluate_local_setpoint(&sp, 2501)),
            "position_telemetry_mismatched"
        );
    }

    #[test]
    fn local_ned_position_requires_local_position_telemetry() {
        let e = engine_at(0.0, 0.0, 10.0, 0);
        let mut sp = local(POS_ONLY, frame::LOCAL_NED);
        sp.z = -10.0;
        assert_eq!(
            denied(e.evaluate_local_setpoint(&sp, 1000)),
            "local_position_unavailable"
        );
    }

    #[test]
    fn global_relative_alt_is_clamped_to_ceiling_and_floor() {
        let e = engine_at(0.0, 0.0, 10.0, 0);
        for f in [frame::GLOBAL_RELATIVE_ALT, frame::GLOBAL_RELATIVE_ALT_INT] {
            let (m, c) =
                clamped(e.evaluate_global_setpoint(&global(POS_ONLY, f, 10.0, 0.0, 120.0), 1000));
            assert_eq!(m.alt, 30.0);
            assert_eq!(c[0].limit, "max_alt_m");
            let (m, c) =
                clamped(e.evaluate_global_setpoint(&global(POS_ONLY, f, 10.0, 0.0, 0.5), 1000));
            assert_eq!(m.alt, 2.0);
            assert_eq!(c[0].limit, "min_alt_m");
            assert_eq!(
                e.evaluate_global_setpoint(&global(POS_ONLY, f, 10.0, 0.0, 15.0), 1000),
                Verdict::Allow
            );
        }
    }

    #[test]
    fn absolute_altitude_frames_are_denied_by_default() {
        let e = engine_at(0.0, 0.0, 10.0, 0);
        for f in [frame::GLOBAL, frame::GLOBAL_INT] {
            assert_eq!(
                denied(e.evaluate_global_setpoint(&global(POS_ONLY, f, 0.0, 0.0, 600.0), 1000)),
                "absolute_altitude_frame_denied"
            );
        }
    }

    #[test]
    fn position_targets_can_be_disabled_leaving_velocity_control() {
        let mut cfg = test_config();
        cfg.limits.allow_position_targets = false;
        let mut e = PolicyEngine::new(cfg);
        e.on_home_position(&home_msg());
        e.on_global_position(&gpi_at(0.0, 0.0, 10.0, 0), 1000);
        // A position target well inside the envelope is still refused.
        match e.evaluate_global_setpoint(
            &global(POS_ONLY, frame::GLOBAL_RELATIVE_ALT_INT, 5.0, 0.0, 10.0),
            1000,
        ) {
            Verdict::Deny(d) => assert_eq!(d.code, "position_targets_disabled"),
            other => panic!("expected denial, got {other:?}"),
        }
        let mut pos = local(POS_ONLY, frame::LOCAL_OFFSET_NED);
        pos.x = 1.0;
        match e.evaluate_local_setpoint(&pos, 1000) {
            Verdict::Deny(d) => assert_eq!(d.code, "position_targets_disabled"),
            other => panic!("expected denial, got {other:?}"),
        }
        // Velocity setpoints are unaffected.
        let mut vel = local(VEL_ONLY, frame::LOCAL_NED);
        vel.vx = 1.0;
        assert_eq!(e.evaluate_local_setpoint(&vel, 1000), Verdict::Allow);
    }

    #[test]
    fn absolute_altitude_frames_convert_through_home_when_enabled() {
        let mut cfg = test_config();
        cfg.limits.allow_absolute_alt_frames = true;
        let mut e = PolicyEngine::new(cfg);
        e.on_home_position(&home_msg());
        e.on_global_position(&gpi_at(0.0, 0.0, 10.0, 0), 1000);
        // 600 m AMSL is 16 m above the 584 m home: legal.
        assert_eq!(
            e.evaluate_global_setpoint(&global(POS_ONLY, frame::GLOBAL_INT, 0.0, 0.0, 600.0), 1000),
            Verdict::Allow
        );
        // 700 m AMSL is 116 m above home: clamp to 584 + 30.
        let (m, _) = clamped(
            e.evaluate_global_setpoint(&global(POS_ONLY, frame::GLOBAL, 0.0, 0.0, 700.0), 1000),
        );
        assert_eq!(m.alt, 614.0);
    }

    #[test]
    fn terrain_and_unknown_frames_are_denied() {
        let e = engine_at(0.0, 0.0, 10.0, 0);
        for f in [frame::GLOBAL_TERRAIN_ALT, frame::GLOBAL_TERRAIN_ALT_INT] {
            assert_eq!(
                denied(e.evaluate_global_setpoint(&global(POS_ONLY, f, 0.0, 0.0, 10.0), 1000)),
                "terrain_frame_unsupported"
            );
        }
        assert_eq!(
            denied(e.evaluate_global_setpoint(&global(POS_ONLY, 1, 0.0, 0.0, 10.0), 1000)),
            "unsupported_frame"
        );
        for f in [0u8, 2, 3, 4, 5, 6, 10, 12, 20] {
            let mut sp = local(VEL_ONLY, f);
            sp.vx = 1.0;
            assert_eq!(
                denied(e.evaluate_local_setpoint(&sp, 1000)),
                "unsupported_frame"
            );
        }
    }

    // ---- geofence: position targets --------------------------------------

    #[test]
    fn global_target_outside_radius_is_denied() {
        let e = engine_at(0.0, 0.0, 10.0, 0);
        let inside = global(POS_ONLY, frame::GLOBAL_RELATIVE_ALT_INT, 60.0, 79.0, 10.0);
        assert_eq!(e.evaluate_global_setpoint(&inside, 1000), Verdict::Allow);
        let outside = global(POS_ONLY, frame::GLOBAL_RELATIVE_ALT_INT, 60.0, 81.0, 10.0);
        assert_eq!(
            denied(e.evaluate_global_setpoint(&outside, 1000)),
            "geofence_radius"
        );
    }

    #[test]
    fn global_target_with_invalid_coordinates_is_denied() {
        let e = engine_at(0.0, 0.0, 10.0, 0);
        let mut sp = global(POS_ONLY, frame::GLOBAL_RELATIVE_ALT_INT, 0.0, 0.0, 10.0);
        sp.lat_int = 910_000_000;
        assert_eq!(
            denied(e.evaluate_global_setpoint(&sp, 1000)),
            "invalid_coordinates"
        );
    }

    #[test]
    fn local_offset_target_is_measured_from_home_not_from_vehicle() {
        // Vehicle is already 80 m north of home.
        let e = engine_at(80.0, 0.0, 10.0, 0);
        let mut sp = local(POS_ONLY, frame::LOCAL_OFFSET_NED);
        sp.x = 15.0;
        assert_eq!(e.evaluate_local_setpoint(&sp, 1000), Verdict::Allow);
        sp.x = 25.0;
        assert_eq!(
            denied(e.evaluate_local_setpoint(&sp, 1000)),
            "geofence_radius"
        );
        // Moving back toward home is fine however large the step.
        sp.x = -150.0;
        assert_eq!(e.evaluate_local_setpoint(&sp, 1000), Verdict::Allow);
    }

    #[test]
    fn local_ned_target_accounts_for_ekf_origin_offset() {
        // Vehicle 50 m east of home, EKF origin 200 m west of the vehicle.
        let mut e = engine_at(0.0, 50.0, 10.0, 0);
        e.on_local_position(
            &LocalPositionNed {
                time_boot_ms: 0,
                x: 0.0,
                y: 200.0,
                z: -10.0,
                vx: 0.0,
                vy: 0.0,
                vz: 0.0,
            },
            1000,
        );
        let mut sp = local(POS_ONLY, frame::LOCAL_NED);
        sp.z = -10.0;
        sp.y = 240.0; // 40 m east of the vehicle = 90 m from home
        assert_eq!(e.evaluate_local_setpoint(&sp, 1000), Verdict::Allow);
        sp.y = 260.0; // 110 m from home
        assert_eq!(
            denied(e.evaluate_local_setpoint(&sp, 1000)),
            "geofence_radius"
        );
        // Raw magnitude is large but the point is at home: allowed.
        sp.y = 150.0;
        assert_eq!(e.evaluate_local_setpoint(&sp, 1000), Verdict::Allow);
    }

    #[test]
    fn body_frame_target_is_rotated_by_heading() {
        // 80 m north of home, facing south: forward moves toward home.
        let e = engine_at(80.0, 0.0, 10.0, 18_000);
        let mut sp = local(POS_ONLY, frame::BODY_OFFSET_NED);
        sp.x = 60.0;
        assert_eq!(e.evaluate_local_setpoint(&sp, 1000), Verdict::Allow);
        // Facing north the same request leaves the fence.
        let e = engine_at(80.0, 0.0, 10.0, 0);
        assert_eq!(
            denied(e.evaluate_local_setpoint(&sp, 1000)),
            "geofence_radius"
        );
        // BODY_NED positions are offsets too (ArduCopter semantics).
        let mut sp = local(POS_ONLY, frame::BODY_NED);
        sp.y = 70.0; // right = east when facing north
        assert_eq!(
            denied(e.evaluate_local_setpoint(&sp, 1000)),
            "geofence_radius"
        );
    }

    #[test]
    fn body_frame_target_without_heading_uses_worst_case() {
        let e = engine_at(80.0, 0.0, 10.0, u16::MAX);
        let mut sp = local(POS_ONLY, frame::BODY_OFFSET_NED);
        sp.x = -19.0;
        assert_eq!(e.evaluate_local_setpoint(&sp, 1000), Verdict::Allow);
        sp.x = -21.0;
        assert_eq!(
            denied(e.evaluate_local_setpoint(&sp, 1000)),
            "geofence_radius"
        );
    }

    // ---- velocity clamps --------------------------------------------------

    #[test]
    fn horizontal_speed_is_scaled_preserving_direction() {
        let e = engine_at(0.0, 0.0, 10.0, 0);
        let mut sp = local(VEL_ONLY, frame::LOCAL_NED);
        sp.vx = 12.0;
        sp.vy = -16.0; // 20 m/s
        let (m, c) = clamped(e.evaluate_local_setpoint(&sp, 1000));
        assert!(near(m.vx as f64, 3.0) && near(m.vy as f64, -4.0));
        assert!(near((m.vy / m.vx) as f64, (sp.vy / sp.vx) as f64));
        assert_eq!(c[0].limit, "max_horiz_speed_mps");
        assert!(near(c[0].requested, 20.0) && near(c[0].applied, 5.0));
        // Fields the policy did not touch are bit-identical.
        assert_eq!(m.vz, sp.vz);
        assert_eq!(m.type_mask, sp.type_mask);
    }

    #[test]
    fn speed_within_limits_is_allowed_unchanged() {
        let e = engine_at(0.0, 0.0, 10.0, 0);
        let mut sp = local(VEL_YAWRATE, frame::LOCAL_NED);
        sp.vx = 3.0;
        sp.vy = 4.0;
        sp.vz = -1.0;
        sp.yaw_rate = -0.9;
        assert_eq!(e.evaluate_local_setpoint(&sp, 1000), Verdict::Allow);
    }

    #[test]
    fn climb_and_descent_rates_are_clamped_separately() {
        let e = engine_at(0.0, 0.0, 15.0, 0);
        let mut sp = local(VEL_ONLY, frame::LOCAL_NED);
        sp.vz = -8.0;
        let (m, c) = clamped(e.evaluate_local_setpoint(&sp, 1000));
        assert!(near(m.vz as f64, -2.0));
        assert_eq!(c[0].limit, "max_climb_rate_mps");
        sp.vz = 8.0;
        let (m, c) = clamped(e.evaluate_local_setpoint(&sp, 1000));
        assert!(near(m.vz as f64, 1.5));
        assert_eq!(c[0].limit, "max_descent_rate_mps");
    }

    #[test]
    fn yaw_rate_is_clamped_with_sign() {
        let e = engine_at(0.0, 0.0, 10.0, 0);
        let mut sp = local(VEL_YAWRATE, frame::LOCAL_NED);
        sp.yaw_rate = -3.0;
        let (m, c) = clamped(e.evaluate_local_setpoint(&sp, 1000));
        assert_eq!(m.yaw_rate, -1.0);
        assert_eq!(c[0].limit, "max_yaw_rate_rad_s");
        // Ignored yaw rate is left alone even when large.
        let mut sp = local(VEL_ONLY, frame::LOCAL_NED);
        sp.vx = 1.0;
        sp.yaw_rate = 9.0;
        assert_eq!(e.evaluate_local_setpoint(&sp, 1000), Verdict::Allow);
    }

    #[test]
    fn global_setpoint_velocity_and_yaw_rate_are_clamped() {
        let e = engine_at(0.0, 0.0, 10.0, 0);
        let mut sp = global(VEL_YAWRATE, frame::GLOBAL_RELATIVE_ALT_INT, 0.0, 0.0, 0.0);
        sp.vx = 0.0;
        sp.vy = 50.0;
        sp.vz = -9.0;
        sp.yaw_rate = 4.0;
        let (m, c) = clamped(e.evaluate_global_setpoint(&sp, 1000));
        assert!(near(m.vy as f64, 5.0) && near(m.vz as f64, -2.0));
        assert_eq!(m.yaw_rate, 1.0);
        assert_eq!(c.len(), 3);
    }

    #[test]
    fn climb_is_stopped_at_the_ceiling() {
        let e = engine_at(0.0, 0.0, 29.5, 0);
        let mut sp = local(VEL_ONLY, frame::LOCAL_NED);
        sp.vz = -2.0;
        let (m, c) = clamped(e.evaluate_local_setpoint(&sp, 1000));
        assert!(near(m.vz as f64, -0.5));
        assert_eq!(c[0].limit, "max_alt_m");
        // At or above the ceiling no climb at all, but descent is free.
        let e = engine_at(0.0, 0.0, 31.0, 0);
        let (m, _) = clamped(e.evaluate_local_setpoint(&sp, 1000));
        assert_eq!(m.vz, 0.0);
        sp.vz = 1.0;
        assert_eq!(e.evaluate_local_setpoint(&sp, 1000), Verdict::Allow);
    }

    #[test]
    fn descent_is_stopped_at_the_floor() {
        let e = engine_at(0.0, 0.0, 2.6, 0);
        let mut sp = local(VEL_ONLY, frame::LOCAL_NED);
        sp.vz = 1.5;
        let (m, c) = clamped(e.evaluate_local_setpoint(&sp, 1000));
        assert!(near(m.vz as f64, 0.6));
        assert_eq!(c[0].limit, "min_alt_m");
        // Below the floor (for example during takeoff) climbing is allowed.
        let e = engine_at(0.0, 0.0, 1.0, 0);
        let (m, _) = clamped(e.evaluate_local_setpoint(&sp, 1000));
        assert_eq!(m.vz, 0.0);
        sp.vz = -1.0;
        assert_eq!(e.evaluate_local_setpoint(&sp, 1000), Verdict::Allow);
    }

    // ---- geofence: velocity ----------------------------------------------

    #[test]
    fn outward_velocity_is_scaled_to_stop_at_the_fence() {
        let e = engine_at(97.0, 0.0, 10.0, 0);
        let mut sp = local(VEL_ONLY, frame::LOCAL_NED);
        sp.vx = 5.0; // would be at 102 m in one second
        let (m, c) = clamped(e.evaluate_local_setpoint(&sp, 1000));
        assert!((m.vx as f64 - 3.0).abs() < 0.05, "{}", m.vx);
        assert_eq!(m.vy, 0.0);
        assert_eq!(c[0].limit, "max_radius_m");
    }

    #[test]
    fn velocity_at_the_fence_keeps_only_the_inward_component() {
        let e = engine_at(100.5, 0.0, 10.0, 0);
        let mut sp = local(VEL_ONLY, frame::LOCAL_NED);
        // Outward: fully stopped.
        sp.vx = 3.0;
        sp.vy = 1.0;
        let (m, _) = clamped(e.evaluate_local_setpoint(&sp, 1000));
        assert!(m.vx.abs() < 1e-6 && m.vy.abs() < 1e-6);
        // Tangential: stopped, so the vehicle cannot spiral outward.
        sp.vx = 0.0;
        sp.vy = 3.0;
        let (m, _) = clamped(e.evaluate_local_setpoint(&sp, 1000));
        assert!(m.vx.abs() < 1e-3 && m.vy.abs() < 1e-3);
        // Straight back toward home: untouched.
        sp.vx = -3.0;
        sp.vy = 0.0;
        assert_eq!(e.evaluate_local_setpoint(&sp, 1000), Verdict::Allow);
    }

    #[test]
    fn velocity_well_inside_the_fence_is_untouched() {
        let e = engine_at(50.0, 0.0, 10.0, 0);
        let mut sp = local(VEL_ONLY, frame::LOCAL_NED);
        sp.vx = 5.0;
        assert_eq!(e.evaluate_local_setpoint(&sp, 1000), Verdict::Allow);
    }

    #[test]
    fn body_frame_velocity_is_fenced_in_world_frame() {
        // 98 m north of home facing east: "right" points south, toward home.
        let e = engine_at(98.0, 0.0, 10.0, 9_000);
        let mut sp = local(VEL_ONLY, frame::BODY_NED);
        sp.vy = 4.0;
        assert_eq!(e.evaluate_local_setpoint(&sp, 1000), Verdict::Allow);
        // "Left" points north, out of the fence: scaled to stop at 100 m.
        sp.vy = -4.0;
        let (m, c) = clamped(e.evaluate_local_setpoint(&sp, 1000));
        assert!((m.vy as f64 + 2.0).abs() < 0.05, "{}", m.vy);
        assert!(m.vx.abs() < 1e-3);
        assert_eq!(c[0].limit, "max_radius_m");
    }

    #[test]
    fn body_frame_velocity_without_heading_is_bounded_in_every_direction() {
        let e = engine_at(98.0, 0.0, 10.0, u16::MAX);
        let mut sp = local(VEL_ONLY, frame::BODY_OFFSET_NED);
        sp.vx = 4.0;
        let (m, _) = clamped(e.evaluate_local_setpoint(&sp, 1000));
        assert!((m.vx as f64 - 2.0).abs() < 0.05);
        sp.vx = 1.5;
        assert_eq!(e.evaluate_local_setpoint(&sp, 1000), Verdict::Allow);
    }

    #[test]
    fn fence_velocity_geometry() {
        // No change when the horizon stays inside.
        assert_eq!(fence_velocity((0.0, 0.0), (5.0, 0.0), 100.0, 1.0), None);
        // Crossing chord that ends inside is allowed.
        assert_eq!(fence_velocity((99.0, 0.0), (-5.0, 3.0), 100.0, 1.0), None);
        // Scale so the endpoint lands on the circle.
        let (vn, ve) = fence_velocity((60.0, 0.0), (0.0, 100.0), 100.0, 1.0).unwrap();
        assert!(vn.abs() < 1e-9 && (ve - 80.0).abs() < 1e-6);
        // Outside the circle heading further out: stopped.
        assert_eq!(
            fence_velocity((0.0, 120.0), (1.0, 2.0), 100.0, 1.0),
            Some((0.0, 0.0))
        );
        // Outside heading obliquely in but not reaching the circle: radial only.
        let (vn, ve) = fence_velocity((0.0, 120.0), (3.0, -1.0), 100.0, 1.0).unwrap();
        assert!(vn.abs() < 1e-9 && (ve + 1.0).abs() < 1e-9);
    }

    // ---- type mask and numeric hygiene ------------------------------------

    #[test]
    fn unsupported_type_masks_are_denied() {
        let e = engine_at(0.0, 0.0, 10.0, 0);
        let cases: [(u16, &str); 6] = [
            (0x0DC6, "partial_axis_mask"),                 // x used, y z ignored
            (0x0DE7, "partial_axis_mask"),                 // some velocity axes
            (0x0C07, "acceleration_setpoint_unsupported"), // vel + acc
            (0x0D87, "acceleration_setpoint_unsupported"), // partial acc
            (0x0FC7, "force_setpoint_unsupported"),
            (0x0DFF, "empty_setpoint"),
        ];
        for (mask, code) in cases {
            let sp = local(mask, frame::LOCAL_NED);
            assert_eq!(
                denied(e.evaluate_local_setpoint(&sp, 1000)),
                code,
                "mask {mask:#06x}"
            );
            let g = global(mask, frame::GLOBAL_RELATIVE_ALT_INT, 0.0, 0.0, 10.0);
            assert_eq!(
                denied(e.evaluate_global_setpoint(&g, 1000)),
                code,
                "mask {mask:#06x}"
            );
        }
    }

    #[test]
    fn non_finite_values_are_denied() {
        let e = engine_at(0.0, 0.0, 10.0, 0);
        let mut sp = local(VEL_ONLY, frame::LOCAL_NED);
        sp.vx = f32::NAN;
        assert_eq!(
            denied(e.evaluate_local_setpoint(&sp, 1000)),
            "non_finite_value"
        );
        sp.vx = f32::INFINITY;
        assert_eq!(
            denied(e.evaluate_local_setpoint(&sp, 1000)),
            "non_finite_value"
        );
        let mut sp = local(POS_ONLY, frame::LOCAL_OFFSET_NED);
        sp.z = f32::NEG_INFINITY;
        assert_eq!(
            denied(e.evaluate_local_setpoint(&sp, 1000)),
            "non_finite_value"
        );
        let mut sp = local(VEL_YAWRATE, frame::LOCAL_NED);
        sp.yaw_rate = f32::NAN;
        assert_eq!(
            denied(e.evaluate_local_setpoint(&sp, 1000)),
            "non_finite_value"
        );
        let mut g = global(POS_ONLY, frame::GLOBAL_RELATIVE_ALT_INT, 0.0, 0.0, f32::NAN);
        assert_eq!(
            denied(e.evaluate_global_setpoint(&g, 1000)),
            "non_finite_value"
        );
        // NaN in an ignored field is not the policy's business.
        g.alt = 10.0;
        g.vx = f32::NAN;
        assert_eq!(e.evaluate_global_setpoint(&g, 1000), Verdict::Allow);
    }

    #[test]
    fn position_and_velocity_setpoint_gets_both_checks() {
        let e = engine_at(0.0, 0.0, 10.0, 0);
        let mut sp = local(0x0DC0, frame::LOCAL_OFFSET_NED);
        sp.x = 10.0;
        sp.z = -50.0;
        sp.vx = 9.0;
        let (m, c) = clamped(e.evaluate_local_setpoint(&sp, 1000));
        assert!(near(m.z as f64, -20.0) && near(m.vx as f64, 5.0));
        assert_eq!(c.len(), 2);
        sp.x = 500.0;
        assert_eq!(
            denied(e.evaluate_local_setpoint(&sp, 1000)),
            "geofence_radius"
        );
    }

    /// MG-A1: ArduCopter moves the target of a position plus velocity
    /// setpoint at the velocity for GUID_TIMEOUT, so the target must stay in
    /// the envelope for the look-ahead too, wherever the vehicle is.
    #[test]
    fn mg_a1_position_plus_velocity_cannot_carry_the_target_out() {
        let radius = test_config().limits.max_radius_m;
        for hdg in [0, 9000, u16::MAX] {
            let e = engine_at(0.0, 0.0, 10.0, hdg);
            let up = e.config().limits.max_alt_m;
            let t = e.config().limits.velocity_horizon_s;
            for f in [frame::LOCAL_OFFSET_NED, frame::BODY_OFFSET_NED] {
                // Ceiling, floor and cylinder edge, each with a velocity that
                // is harmless when looked at from the vehicle.
                for (x, z, vx, vz) in [
                    (0.0, 10.0 - up as f32, 0.0, -2.0),
                    (0.0, 8.0, 0.0, 1.5),
                    (radius as f32 - 0.5, 0.0, 5.0, 0.0),
                ] {
                    let mut sp = local(0x0DC0, f);
                    (sp.x, sp.z, sp.vx, sp.vz) = (x, z, vx, vz);
                    let (m, _) = clamped(e.evaluate_local_setpoint(&sp, 1000));
                    let alt = 10.0 - (m.z as f64 + t * m.vz as f64);
                    assert!((1.99..=up + 0.01).contains(&alt), "{f} {alt}");
                    let end = (m.x as f64 + t * m.vx as f64).hypot(m.y as f64 + t * m.vy as f64);
                    assert!(end <= radius + 0.01, "{f} {end}");
                }
            }
            let mut sp = global(0x0DC0, frame::GLOBAL_RELATIVE_ALT_INT, 0.0, 0.0, 2.0);
            sp.vz = 1.5;
            let (m, c) = clamped(e.evaluate_global_setpoint(&sp, 1000));
            assert_eq!((m.vz, c[0].limit), (0.0, "min_alt_m"));
        }
        // Well inside the envelope nothing changes.
        let mut sp = local(0x0DC0, frame::LOCAL_OFFSET_NED);
        (sp.x, sp.vx, sp.vz) = (10.0, 4.0, -1.0);
        let e = engine_at(0.0, 0.0, 10.0, 0);
        assert_eq!(e.evaluate_local_setpoint(&sp, 1000), Verdict::Allow);
    }

    // ---- commands ----------------------------------------------------------

    fn req(command: u16, params: [f32; 7]) -> CommandRequest {
        CommandRequest {
            command,
            params,
            frame: None,
        }
    }

    fn cmd_denied(v: CommandVerdict) -> &'static str {
        match v {
            CommandVerdict::Deny(d) => d.code,
            other => panic!("expected deny, got {other:?}"),
        }
    }

    #[test]
    fn dangerous_commands_are_blocked_even_if_allowlisted() {
        let mut cfg = test_config();
        // Force them into the allowlist to prove the block list wins.
        cfg.commands.allow.extend([207, 183, 181, 246]);
        let e = PolicyEngine::new(cfg);
        for (id, _) in BLOCKED_COMMANDS {
            assert_eq!(
                cmd_denied(e.evaluate_command(&req(*id, [1.0; 7]), 0)),
                "dangerous_command_blocked",
                "cmd {id}"
            );
            assert_eq!(
                e.classify_command(*id).unwrap_err().code,
                "dangerous_command_blocked"
            );
        }
    }

    #[test]
    fn commands_outside_the_allowlist_are_denied() {
        let e = engine_at(0.0, 0.0, 0.0, 0);
        // 400 is supported but not in the test allowlist. 192 and 16 are
        // motion commands with no validator. 31010 is a user command.
        for id in [400u16, 192, 16, 178, 31010, 0, u16::MAX] {
            assert_eq!(
                cmd_denied(e.evaluate_command(&req(id, [0.0; 7]), 1000)),
                "command_not_allowlisted",
                "cmd {id}"
            );
        }
    }

    #[test]
    fn allowlisted_command_without_validator_is_denied() {
        let mut cfg = test_config();
        cfg.commands.allow.push(192);
        let e = PolicyEngine::new(cfg);
        assert_eq!(
            cmd_denied(e.evaluate_command(&req(192, [0.0; 7]), 0)),
            "command_unsupported"
        );
    }

    #[test]
    fn command_classes() {
        let e = PolicyEngine::new(test_config());
        assert_eq!(e.classify_command(22), Ok(CommandClass::Control));
        assert_eq!(e.classify_command(176), Ok(CommandClass::Control));
        assert_eq!(e.classify_command(512), Ok(CommandClass::Telemetry));
        assert_eq!(e.classify_command(511), Ok(CommandClass::Telemetry));
    }

    #[test]
    fn takeoff_altitude_is_clamped_to_the_envelope() {
        let e = engine_at(0.0, 0.0, 0.0, 0);
        let mut p = [0.0f32; 7];
        p[6] = 120.0;
        match e.evaluate_command(&req(22, p), 1000) {
            CommandVerdict::Clamped(out, c) => {
                assert_eq!(out[6], 30.0);
                assert_eq!(c[0].limit, "max_alt_m");
            }
            other => panic!("{other:?}"),
        }
        p[6] = 0.5;
        match e.evaluate_command(&req(22, p), 1000) {
            CommandVerdict::Clamped(out, c) => {
                assert_eq!(out[6], 2.0);
                assert_eq!(c[0].limit, "min_alt_m");
            }
            other => panic!("{other:?}"),
        }
        p[6] = 10.0;
        assert_eq!(e.evaluate_command(&req(22, p), 1000), CommandVerdict::Allow);
        p[6] = f32::NAN;
        assert_eq!(
            cmd_denied(e.evaluate_command(&req(22, p), 1000)),
            "non_finite_value"
        );
    }

    #[test]
    fn takeoff_needs_telemetry_and_a_relative_frame() {
        let e = PolicyEngine::new(test_config());
        let mut p = [0.0f32; 7];
        p[6] = 10.0;
        assert_eq!(
            cmd_denied(e.evaluate_command(&req(22, p), 0)),
            "telemetry_stale"
        );

        let e = engine_at(0.0, 0.0, 0.0, 0);
        let mut r = req(22, p);
        r.frame = Some(frame::GLOBAL);
        assert_eq!(
            cmd_denied(e.evaluate_command(&r, 1000)),
            "takeoff_frame_unsupported"
        );
        r.frame = Some(frame::GLOBAL_RELATIVE_ALT_INT);
        assert_eq!(e.evaluate_command(&r, 1000), CommandVerdict::Allow);
    }

    #[test]
    fn land_and_rtl_are_allowed_without_telemetry() {
        let e = PolicyEngine::new(test_config());
        assert_eq!(
            e.evaluate_command(&req(21, [0.0; 7]), 0),
            CommandVerdict::Allow
        );
        assert_eq!(
            e.evaluate_command(&req(20, [0.0; 7]), 0),
            CommandVerdict::Allow
        );
    }

    #[test]
    fn set_mode_is_restricted_to_allowed_custom_modes() {
        let e = PolicyEngine::new(test_config());
        let mode = |base: f32, custom: f32| {
            let mut p = [0.0f32; 7];
            p[0] = base;
            p[1] = custom;
            e.evaluate_command(&req(176, p), 0)
        };
        for ok in [5.0, 6.0, 9.0, 17.0] {
            assert_eq!(mode(1.0, ok), CommandVerdict::Allow);
        }
        // STABILIZE, ACRO, ALT_HOLD, AUTO, GUIDED, FLIP, GUIDED_NOGPS. GUIDED
        // is refused like any pilot mode: a companion that could request it
        // could undo a pilot mode switch or a failsafe.
        for bad in [0.0, 1.0, 2.0, 3.0, 4.0, 14.0, 20.0, 4.5, -1.0, f32::NAN] {
            assert_eq!(cmd_denied(mode(1.0, bad)), "mode_not_allowed", "mode {bad}");
        }
        // base_mode other than exactly "custom mode enabled" can arm or flip
        // the safety switch on ArduPilot.
        for base in [0.0, 81.0, 129.0, 209.0] {
            assert_eq!(cmd_denied(mode(base, 5.0)), "base_mode_must_be_custom");
        }
    }

    #[test]
    fn forced_arm_and_disarm_are_denied() {
        let mut cfg = test_config();
        cfg.commands.allow.push(400);
        cfg.commands.allow_arm = true;
        let e = PolicyEngine::new(cfg);
        let arm = |p1: f32, p2: f32| {
            let mut p = [0.0f32; 7];
            p[0] = p1;
            p[1] = p2;
            e.evaluate_command(&req(400, p), 0)
        };
        assert_eq!(arm(1.0, 0.0), CommandVerdict::Allow);
        assert_eq!(arm(0.0, 0.0), CommandVerdict::Allow);
        assert_eq!(cmd_denied(arm(1.0, 2989.0)), "forced_arm_disarm");
        assert_eq!(cmd_denied(arm(0.0, 21196.0)), "forced_arm_disarm");
        assert_eq!(cmd_denied(arm(2.0, 0.0)), "invalid_arm_request");
        assert_eq!(e.classify_command(400), Ok(CommandClass::Control));
    }

    /// L1: with COMPONENT_ARM_DISARM allowlisted and allow_arm off, a
    /// companion may disarm but not arm. Forced requests and malformed
    /// param1 keep their own reason codes.
    #[test]
    fn l1_arming_is_refused_unless_allow_arm_but_disarm_passes() {
        let mut cfg = test_config();
        cfg.commands.allow.push(400);
        assert!(!cfg.commands.allow_arm);
        let e = PolicyEngine::new(cfg);
        let arm = |p1: f32, p2: f32| {
            let mut p = [0.0f32; 7];
            p[0] = p1;
            p[1] = p2;
            e.evaluate_command(&req(400, p), 0)
        };
        assert_eq!(cmd_denied(arm(1.0, 0.0)), "arm_not_allowed");
        assert_eq!(arm(0.0, 0.0), CommandVerdict::Allow);
        assert_eq!(cmd_denied(arm(1.0, 2989.0)), "forced_arm_disarm");
        assert_eq!(cmd_denied(arm(0.0, 21196.0)), "forced_arm_disarm");
        assert_eq!(cmd_denied(arm(0.5, 0.0)), "invalid_arm_request");
        assert_eq!(cmd_denied(arm(f32::NAN, 0.0)), "invalid_arm_request");
    }

    #[test]
    fn condition_yaw_rate_is_clamped() {
        let e = PolicyEngine::new(test_config());
        let mut p = [0.0f32; 7];
        p[0] = 90.0;
        p[1] = 200.0;
        match e.evaluate_command(&req(115, p), 0) {
            CommandVerdict::Clamped(out, _) => {
                assert!((out[1] as f64 - 1.0f64.to_degrees()).abs() < 1e-3);
                assert_eq!(out[0], 90.0);
            }
            other => panic!("{other:?}"),
        }
        p[1] = 30.0;
        assert_eq!(e.evaluate_command(&req(115, p), 0), CommandVerdict::Allow);
        p[1] = f32::NAN;
        assert_eq!(
            cmd_denied(e.evaluate_command(&req(115, p), 0)),
            "non_finite_value"
        );
    }

    #[test]
    fn change_speed_is_clamped_per_speed_type() {
        let mut cfg = test_config();
        cfg.commands.allow.push(178);
        let e = PolicyEngine::new(cfg);
        let speed = |kind: f32, v: f32| {
            let mut p = [0.0f32; 7];
            p[0] = kind;
            p[1] = v;
            e.evaluate_command(&req(178, p), 0)
        };
        for (kind, limit) in [(0.0, 5.0), (1.0, 5.0), (2.0, 2.0), (3.0, 1.5)] {
            match speed(kind, 40.0) {
                CommandVerdict::Clamped(out, _) => assert_eq!(out[1], limit),
                other => panic!("{other:?}"),
            }
            assert_eq!(speed(kind, 1.0), CommandVerdict::Allow);
        }
        assert_eq!(cmd_denied(speed(7.0, 1.0)), "speed_type_unsupported");
        assert_eq!(cmd_denied(speed(1.0, f32::NAN)), "non_finite_value");
    }

    #[test]
    fn companion_cannot_starve_supervisor_telemetry() {
        let e = PolicyEngine::new(test_config());
        let interval = |msg: f32, us: f32| {
            let mut p = [0.0f32; 7];
            p[0] = msg;
            p[1] = us;
            e.evaluate_command(&req(511, p), 0)
        };
        for msg in [0.0, 32.0, 33.0] {
            assert_eq!(cmd_denied(interval(msg, -1.0)), "protected_stream_interval");
            assert_eq!(cmd_denied(interval(msg, 0.0)), "protected_stream_interval");
            // MG-A3: truncated to 0 by the autopilot.
            assert_eq!(cmd_denied(interval(msg, 0.99)), "protected_stream_interval");
            assert_eq!(
                cmd_denied(interval(msg, 2_000_000.0)),
                "protected_stream_interval"
            );
            assert_eq!(
                cmd_denied(interval(msg, f32::NAN)),
                "protected_stream_interval"
            );
            // The autopilot truncates to an integer: these arrive as 0,
            // "reset to the default rate".
            for us in [f32::from_bits(1), 0.5, 0.999] {
                assert_eq!(cmd_denied(interval(msg, us)), "protected_stream_interval");
            }
            assert_eq!(interval(msg, 100_000.0), CommandVerdict::Allow);
        }
        // 2^32 wraps to message 0, the autopilot HEARTBEAT, on targets whose
        // float conversion keeps the low 32 bits.
        for id in [16_777_216.0, 4_294_967_296.0, f32::MAX] {
            assert_eq!(cmd_denied(interval(id, -1.0)), "invalid_message_id");
        }
        // Other streams are the companion's to manage.
        assert_eq!(interval(30.0, -1.0), CommandVerdict::Allow);
        assert_eq!(cmd_denied(interval(f32::NAN, 1.0)), "invalid_message_id");
        // REQUEST_MESSAGE is read-only.
        assert_eq!(
            e.evaluate_command(&req(512, [242.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]), 0),
            CommandVerdict::Allow
        );
    }

    /// The fixed 500 ms bound let the companion slow the heartbeat past a
    /// shorter freshness timeout, after which every other heartbeat interval
    /// was spent refusing control.
    #[test]
    fn protected_stream_interval_follows_the_freshness_timeouts() {
        let interval = |e: &PolicyEngine, id: u32, us: f32| {
            e.evaluate_command(&req(511, [id as f32, us, 0.0, 0.0, 0.0, 0.0, 0.0]), 0)
        };
        let mut cfg = test_config();
        cfg.limits.telemetry_timeout_ms = 300;
        let e = PolicyEngine::new(cfg).with_heartbeat_freshness_ms(400);
        for (id, max) in [(0, 200_000.0), (32, 150_000.0), (33, 150_000.0)] {
            assert_eq!(interval(&e, id, max), CommandVerdict::Allow, "msg {id}");
            for us in [max + 1.0, 500_000.0] {
                match interval(&e, id, us) {
                    CommandVerdict::Deny(deny) => {
                        assert_eq!(deny.code, "protected_stream_interval", "msg {id}")
                    }
                    v => panic!("msg {id} at {us} us: {v:?}"),
                }
            }
        }
        // Long timeouts do not raise the fixed bound.
        let mut cfg = test_config();
        cfg.limits.telemetry_timeout_ms = 60_000;
        let e = PolicyEngine::new(cfg).with_heartbeat_freshness_ms(60_000);
        for id in [0, 32, 33] {
            assert_eq!(interval(&e, id, 500_000.0), CommandVerdict::Allow);
            assert_ne!(interval(&e, id, 500_001.0), CommandVerdict::Allow);
        }
    }

    // ---- PARAM_SET and passthrough ----------------------------------------

    #[test]
    fn param_set_is_denied_by_default() {
        let e = PolicyEngine::new(test_config());
        assert_eq!(
            e.evaluate_param_set("WPNAV_SPEED").unwrap_err().code,
            "param_set_disabled"
        );
    }

    #[test]
    fn param_set_allowlist_is_enforced() {
        let mut cfg = test_config();
        cfg.commands.allow_param_set = true;
        cfg.commands.param_allowlist = vec!["WPNAV_SPEED".into()];
        let e = PolicyEngine::new(cfg.clone());
        assert!(e.evaluate_param_set("WPNAV_SPEED").is_ok());
        assert_eq!(
            e.evaluate_param_set("FENCE_ENABLE").unwrap_err().code,
            "param_not_allowlisted"
        );
        assert_eq!(
            e.evaluate_param_set("WPNAV_SPEED_UP").unwrap_err().code,
            "param_not_allowlisted"
        );
        // With an empty allowlist every parameter is writable.
        cfg.commands.param_allowlist.clear();
        let e = PolicyEngine::new(cfg);
        assert!(e.evaluate_param_set("FENCE_ENABLE").is_ok());
    }

    #[test]
    fn passthrough_list_is_exact() {
        let e = PolicyEngine::new(test_config());
        assert!(e.message_passthrough(21));
        assert!(e.message_passthrough(111));
        for id in [11u32, 39, 69, 70, 73, 82, 110, 126] {
            assert!(!e.message_passthrough(id), "msg {id}");
        }
    }

    // ---- Mythos audit regressions ------------------------------------------

    /// MG-3: on or outside the fence, the inbound speed used to be passed in
    /// full, so one setpoint could carry the vehicle through a small fence
    /// and out the far side within the horizon.
    #[test]
    fn mg3_inbound_velocity_outside_the_fence_stops_at_the_far_edge() {
        // 10 m out on a 10 m fence, 10 m/s straight in, 3 s horizon: used to
        // return the full -10 m/s and end 20 m out on the far side.
        let (vn, ve) = fence_velocity((10.0, 0.0), (-10.0, 0.0), 10.0, 3.0).unwrap();
        assert!((vn + 20.0 / 3.0).abs() < 1e-9, "{vn}");
        assert!(ve.abs() < 1e-12);
        let end = 10.0 + vn * 3.0;
        assert!(end >= -10.0 - 1e-9, "ends {end} m, past the far edge");
        // Oblique and outside: radial component only, still capped.
        let (vn, ve) = fence_velocity((0.0, 12.0), (3.0, -50.0), 10.0, 1.0).unwrap();
        assert!(vn.abs() < 1e-9 && (ve + 22.0).abs() < 1e-9, "{vn} {ve}");
        // A slow inbound velocity that ends inside is untouched, as before.
        assert_eq!(fence_velocity((10.5, 0.0), (-2.0, 0.0), 10.0, 3.0), None);
        // Property: whatever the inbound velocity, the horizon never ends
        // outside the circle.
        for (px, vx) in [(10.0, -100.0), (15.0, -9.0), (10.0, -6.67), (30.0, -1000.0)] {
            let r = 10.0;
            let t = 3.0;
            let v = fence_velocity((px, 0.0), (vx, 0.0), r, t).map_or(vx, |(n, _)| n);
            let end = px + v * t;
            assert!(end.abs() <= r.max(px) + 1e-9, "p={px} v={vx}: ends {end}");
            assert!(end >= -r - 1e-9, "p={px} v={vx}: ends {end}");
        }
    }

    #[test]
    fn mg3_engine_clamps_an_inbound_setpoint_from_outside_a_small_fence() {
        let mut cfg = test_config();
        cfg.limits.max_radius_m = 10.0;
        cfg.limits.max_horiz_speed_mps = 10.0;
        cfg.limits.velocity_horizon_s = 3.0;
        let mut e = PolicyEngine::new(cfg);
        e.on_home_position(&home_msg());
        e.on_global_position(&gpi_at(10.5, 0.0, 10.0, 0), 1000);
        let mut sp = local(VEL_ONLY, frame::LOCAL_NED);
        sp.vx = -10.0;
        let (m, c) = clamped(e.evaluate_local_setpoint(&sp, 1000));
        let cap = (10.5 + 10.0) / 3.0;
        assert!((m.vx as f64 + cap).abs() < 0.02, "{}", m.vx);
        let fence = c.iter().find(|c| c.limit == "max_radius_m").unwrap();
        assert!((fence.requested - 10.0).abs() < 1e-6);
        assert!((fence.applied - cap).abs() < 0.02);
    }

    /// MG-5: rate 0 means "use the autopilot's default slew" to ArduCopter,
    /// not "do not turn", and used to skip the yaw-rate limit.
    #[test]
    fn mg5_condition_yaw_rate_zero_is_held_to_the_yaw_limit() {
        let mut cfg = test_config();
        cfg.limits.max_yaw_rate_rad_s = 0.2;
        let e = PolicyEngine::new(cfg);
        let p = [180.0, 0.0, 1.0, 1.0, 0.0, 0.0, 0.0];
        match e.evaluate_command(&req(cmd::CONDITION_YAW, p), 0) {
            CommandVerdict::Clamped(out, c) => {
                assert!((out[1] as f64 - 0.2f64.to_degrees()).abs() < 1e-3);
                assert_eq!(out[0], 180.0);
                assert_eq!(c[0].limit, "max_yaw_rate_rad_s");
                assert_eq!(c[0].requested, 0.0);
            }
            other => panic!("{other:?}"),
        }
        // MG-A2: ArduCopter reads a rate this small as 0 as well.
        for tiny in [f32::from_bits(1), f32::MIN_POSITIVE, 1e-6, 6.8e-6] {
            let p = [180.0, tiny, 1.0, 1.0, 0.0, 0.0, 0.0];
            match e.evaluate_command(&req(cmd::CONDITION_YAW, p), 0) {
                CommandVerdict::Clamped(out, _) => {
                    assert!((out[1] as f64 - 0.2f64.to_degrees()).abs() < 1e-3)
                }
                other => panic!("{tiny:e}: {other:?}"),
            }
        }
        // ArduCopter compares against FLT_EPSILON, not against 0, so a tiny
        // positive rate selects the default slew rate as well.
        for tiny in [
            f32::from_bits(1),
            f32::MIN_POSITIVE,
            f32::EPSILON,
            f32::EPSILON.to_degrees(),
        ] {
            let p = [180.0, tiny, 1.0, 1.0, 0.0, 0.0, 0.0];
            match e.evaluate_command(&req(cmd::CONDITION_YAW, p), 0) {
                CommandVerdict::Clamped(out, _) => {
                    assert!((out[1] as f64 - 0.2f64.to_degrees()).abs() < 1e-3);
                }
                other => panic!("rate {tiny:e}: {other:?}"),
            }
        }
        // A slow but real rate is still the companion's choice.
        let p = [180.0, 0.01, 1.0, 1.0, 0.0, 0.0, 0.0];
        assert_eq!(
            e.evaluate_command(&req(cmd::CONDITION_YAW, p), 0),
            CommandVerdict::Allow
        );
        // Negative and non-finite rates stay refused.
        for bad in [-1.0, f32::NAN, f32::INFINITY] {
            let p = [90.0, bad, 1.0, 0.0, 0.0, 0.0, 0.0];
            assert_eq!(
                cmd_denied(e.evaluate_command(&req(cmd::CONDITION_YAW, p), 0)),
                "non_finite_value"
            );
        }
    }

    /// MG-6: every id the audit found accepted on the passthrough list is now
    /// refused, also at runtime when a configuration skipped validation.
    pub(crate) const MG6_AUDIT_IDS: &[u32] = &[
        41, 44, 45, 38, 101, 102, 103, 104, 138, 331, 232, 123, 233, 113, 132, 330, 100, 139, 121,
        160, 175, 386, 387, 11004, 11000, 246, 144, 50, 54,
    ];

    #[test]
    fn mg6_audit_ids_are_never_passed_through() {
        for id in MG6_AUDIT_IDS {
            assert!(is_never_passthrough(*id), "msg {id} ({})", msg_name(*id));
        }
        let mut cfg = test_config();
        cfg.commands.passthrough_msg_ids = MG6_AUDIT_IDS.to_vec();
        cfg.commands.passthrough_msg_ids.push(21);
        let e = PolicyEngine::new(cfg);
        for id in MG6_AUDIT_IDS {
            assert!(!e.message_passthrough(*id), "msg {id}");
        }
        assert!(e.message_passthrough(21));
    }

    #[test]
    fn mg6_never_passthrough_is_reviewed_against_the_whole_table() {
        // Regenerating the dialect table adds messages that nobody has
        // classified yet. Review NEVER_PASSTHROUGH, then update this count.
        assert_eq!(crate::crc_extra::MSG_TABLE.len(), 301);
        let mut ids: Vec<u32> = NEVER_PASSTHROUGH.iter().map(|(id, _)| *id).collect();
        ids.sort_unstable();
        let n = ids.len();
        ids.dedup();
        assert_eq!(ids.len(), n, "duplicate entries");
        // The documented default stays usable.
        for id in DEFAULT_PASSTHROUGH {
            assert!(!is_never_passthrough(*id), "default passthrough {id}");
        }
    }

    /// MG-7: i32::MIN has no positive i32, so abs() panicked with overflow
    /// checks on and wrapped negative (skipping the range check) without.
    #[test]
    fn mg7_lat_lon_i32_min_is_out_of_range_without_overflow() {
        let e = engine_at(0.0, 0.0, 10.0, 0);
        for (lat, lon) in [
            (i32::MIN, HOME_LON),
            (HOME_LAT, i32::MIN),
            (i32::MIN, i32::MIN),
        ] {
            let mut sp = global(POS_ONLY, frame::GLOBAL_RELATIVE_ALT_INT, 0.0, 0.0, 10.0);
            sp.lat_int = lat;
            sp.lon_int = lon;
            assert_eq!(
                denied(e.evaluate_global_setpoint(&sp, 1000)),
                "invalid_coordinates",
                "{lat} {lon}"
            );
        }
        // The same values from the autopilot are ignored, not latched.
        let mut e = PolicyEngine::new(test_config());
        let mut g = gpi_at(0.0, 0.0, 10.0, 0);
        g.lat = i32::MIN;
        assert!(e.on_global_position(&g, 0).is_none());
        assert!(e.global_fix().is_none());
        let h = HomePosition {
            latitude: HOME_LAT,
            longitude: i32::MIN,
            altitude: 0,
        };
        assert!(e.on_home_position(&h).is_none());
        assert!(e.home().is_none());
    }
}
