//! Typed views of the MAVLink messages the supervisor inspects or synthesizes.
//!
//! Field offsets follow the MAVLink wire ordering rule: base fields sorted by
//! descending type size (stable), then extension fields in definition order.
//! Decoding always reads from a zero-extended payload (see
//! [`crate::mavlink_v2::Frame::payload_padded`]), and encoding patches fields
//! into an existing payload buffer so that bytes the supervisor does not
//! understand (future extension fields) are preserved.

use crate::mavlink_v2::MAX_PAYLOAD_LEN;

/// Zero-extended payload buffer.
pub type Padded = [u8; MAX_PAYLOAD_LEN];

/// Message ids used by the supervisor.
pub mod id {
    /// HEARTBEAT
    pub const HEARTBEAT: u32 = 0;
    /// SET_MODE (legacy)
    pub const SET_MODE: u32 = 11;
    /// PARAM_SET
    pub const PARAM_SET: u32 = 23;
    /// LOCAL_POSITION_NED
    pub const LOCAL_POSITION_NED: u32 = 32;
    /// GLOBAL_POSITION_INT
    pub const GLOBAL_POSITION_INT: u32 = 33;
    /// COMMAND_INT
    pub const COMMAND_INT: u32 = 75;
    /// COMMAND_LONG
    pub const COMMAND_LONG: u32 = 76;
    /// COMMAND_ACK
    pub const COMMAND_ACK: u32 = 77;
    /// SET_POSITION_TARGET_LOCAL_NED
    pub const SET_POSITION_TARGET_LOCAL_NED: u32 = 84;
    /// SET_POSITION_TARGET_GLOBAL_INT
    pub const SET_POSITION_TARGET_GLOBAL_INT: u32 = 86;
    /// HOME_POSITION
    pub const HOME_POSITION: u32 = 242;
    /// STATUSTEXT
    pub const STATUSTEXT: u32 = 253;
}

/// MAV_FRAME values relevant to position targets.
pub mod frame {
    /// Global, altitude above mean sea level.
    pub const GLOBAL: u8 = 0;
    /// Local NED, origin at the EKF origin.
    pub const LOCAL_NED: u8 = 1;
    /// Global, altitude relative to home.
    pub const GLOBAL_RELATIVE_ALT: u8 = 3;
    /// Global (scaled integers), altitude above mean sea level.
    pub const GLOBAL_INT: u8 = 5;
    /// Global (scaled integers), altitude relative to home.
    pub const GLOBAL_RELATIVE_ALT_INT: u8 = 6;
    /// Offset from the current position, NED axes.
    pub const LOCAL_OFFSET_NED: u8 = 7;
    /// Body frame (ArduCopter treats positions as offsets).
    pub const BODY_NED: u8 = 8;
    /// Offset from the current position, body axes.
    pub const BODY_OFFSET_NED: u8 = 9;
    /// Global, altitude above terrain.
    pub const GLOBAL_TERRAIN_ALT: u8 = 10;
    /// Global (scaled integers), altitude above terrain.
    pub const GLOBAL_TERRAIN_ALT_INT: u8 = 11;
}

/// POSITION_TARGET_TYPEMASK bits.
pub mod type_mask {
    /// Ignore all three position fields.
    pub const POS_IGNORE: u16 = 0x0007;
    /// Ignore all three velocity fields.
    pub const VEL_IGNORE: u16 = 0x0038;
    /// Ignore all three acceleration fields.
    pub const ACC_IGNORE: u16 = 0x01C0;
    /// Interpret acceleration fields as force.
    pub const FORCE_SET: u16 = 0x0200;
    /// Ignore yaw.
    pub const YAW_IGNORE: u16 = 0x0400;
    /// Ignore yaw rate.
    pub const YAW_RATE_IGNORE: u16 = 0x0800;
}

/// MAV_RESULT values.
pub mod mav_result {
    /// Command accepted.
    pub const ACCEPTED: u8 = 0;
    /// Command is valid but refused (MAV_RESULT_DENIED).
    pub const DENIED: u8 = 2;
    /// Command was accepted but execution failed (MAV_RESULT_FAILED).
    pub const FAILED: u8 = 4;
}

/// MAV_SEVERITY values.
pub mod severity {
    /// Critical condition.
    pub const CRITICAL: u8 = 2;
    /// Warning condition.
    pub const WARNING: u8 = 4;
    /// Normal but significant.
    pub const NOTICE: u8 = 5;
}

/// HEARTBEAT base_mode flag: custom mode field is valid.
pub const MAV_MODE_FLAG_CUSTOM_MODE_ENABLED: u8 = 0x01;
/// HEARTBEAT base_mode flag: motors are armed.
pub const MAV_MODE_FLAG_SAFETY_ARMED: u8 = 0x80;
/// MAV_TYPE of a ground control station.
pub const MAV_TYPE_GCS: u8 = 6;
/// MAV_TYPE of an onboard companion controller.
pub const MAV_TYPE_ONBOARD_CONTROLLER: u8 = 18;
/// MAV_AUTOPILOT value for components that are not flight controllers.
pub const MAV_AUTOPILOT_INVALID: u8 = 8;
/// MAV_STATE_ACTIVE.
pub const MAV_STATE_ACTIVE: u8 = 4;

#[inline]
fn rd_u16(p: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([p[o], p[o + 1]])
}
#[inline]
fn rd_i16(p: &[u8], o: usize) -> i16 {
    i16::from_le_bytes([p[o], p[o + 1]])
}
#[inline]
fn rd_u32(p: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([p[o], p[o + 1], p[o + 2], p[o + 3]])
}
#[inline]
fn rd_i32(p: &[u8], o: usize) -> i32 {
    i32::from_le_bytes([p[o], p[o + 1], p[o + 2], p[o + 3]])
}
#[inline]
fn rd_f32(p: &[u8], o: usize) -> f32 {
    f32::from_le_bytes([p[o], p[o + 1], p[o + 2], p[o + 3]])
}
#[inline]
fn wr_u16(p: &mut [u8], o: usize, v: u16) {
    p[o..o + 2].copy_from_slice(&v.to_le_bytes());
}
#[inline]
fn wr_u32(p: &mut [u8], o: usize, v: u32) {
    p[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
#[inline]
fn wr_i32(p: &mut [u8], o: usize, v: i32) {
    p[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
#[inline]
fn wr_f32(p: &mut [u8], o: usize, v: f32) {
    p[o..o + 4].copy_from_slice(&v.to_le_bytes());
}

/// HEARTBEAT (id 0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Heartbeat {
    /// Autopilot specific mode number.
    pub custom_mode: u32,
    /// MAV_TYPE.
    pub mav_type: u8,
    /// MAV_AUTOPILOT.
    pub autopilot: u8,
    /// MAV_MODE_FLAG bitmask.
    pub base_mode: u8,
    /// MAV_STATE.
    pub system_status: u8,
    /// MAVLink version.
    pub mavlink_version: u8,
}

impl Heartbeat {
    /// Full payload length.
    pub const LEN: usize = 9;

    /// Decode from a zero-extended payload.
    pub fn decode(p: &Padded) -> Self {
        Heartbeat {
            custom_mode: rd_u32(p, 0),
            mav_type: p[4],
            autopilot: p[5],
            base_mode: p[6],
            system_status: p[7],
            mavlink_version: p[8],
        }
    }

    /// Serialize to a full payload.
    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut p = [0u8; Self::LEN];
        wr_u32(&mut p, 0, self.custom_mode);
        p[4] = self.mav_type;
        p[5] = self.autopilot;
        p[6] = self.base_mode;
        p[7] = self.system_status;
        p[8] = self.mavlink_version;
        p
    }

    /// True when the armed flag is set.
    pub fn armed(&self) -> bool {
        self.base_mode & MAV_MODE_FLAG_SAFETY_ARMED != 0
    }

    /// The flight mode, or `None` when the sender did not set
    /// `MAV_MODE_FLAG_CUSTOM_MODE_ENABLED`: `custom_mode` then has no meaning.
    pub fn flight_mode(&self) -> Option<u32> {
        (self.base_mode & MAV_MODE_FLAG_CUSTOM_MODE_ENABLED != 0).then_some(self.custom_mode)
    }
}

/// GLOBAL_POSITION_INT (id 33).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GlobalPositionInt {
    /// Milliseconds since boot.
    pub time_boot_ms: u32,
    /// Latitude, degrees * 1e7.
    pub lat: i32,
    /// Longitude, degrees * 1e7.
    pub lon: i32,
    /// Altitude above mean sea level, millimeters.
    pub alt: i32,
    /// Altitude above home, millimeters.
    pub relative_alt: i32,
    /// Ground speed north, cm/s.
    pub vx: i16,
    /// Ground speed east, cm/s.
    pub vy: i16,
    /// Ground speed down, cm/s.
    pub vz: i16,
    /// Heading in centidegrees, 65535 when unknown.
    pub hdg: u16,
}

impl GlobalPositionInt {
    /// Full payload length.
    pub const LEN: usize = 28;

    /// Decode from a zero-extended payload.
    pub fn decode(p: &Padded) -> Self {
        GlobalPositionInt {
            time_boot_ms: rd_u32(p, 0),
            lat: rd_i32(p, 4),
            lon: rd_i32(p, 8),
            alt: rd_i32(p, 12),
            relative_alt: rd_i32(p, 16),
            vx: rd_i16(p, 20),
            vy: rd_i16(p, 22),
            vz: rd_i16(p, 24),
            hdg: rd_u16(p, 26),
        }
    }

    /// Serialize to a full payload.
    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut p = [0u8; Self::LEN];
        wr_u32(&mut p, 0, self.time_boot_ms);
        wr_i32(&mut p, 4, self.lat);
        wr_i32(&mut p, 8, self.lon);
        wr_i32(&mut p, 12, self.alt);
        wr_i32(&mut p, 16, self.relative_alt);
        p[20..22].copy_from_slice(&self.vx.to_le_bytes());
        p[22..24].copy_from_slice(&self.vy.to_le_bytes());
        p[24..26].copy_from_slice(&self.vz.to_le_bytes());
        wr_u16(&mut p, 26, self.hdg);
        p
    }
}

/// LOCAL_POSITION_NED (id 32).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LocalPositionNed {
    /// Milliseconds since boot.
    pub time_boot_ms: u32,
    /// North of the EKF origin, meters.
    pub x: f32,
    /// East of the EKF origin, meters.
    pub y: f32,
    /// Down from the EKF origin, meters.
    pub z: f32,
    /// Velocity north, m/s.
    pub vx: f32,
    /// Velocity east, m/s.
    pub vy: f32,
    /// Velocity down, m/s.
    pub vz: f32,
}

impl LocalPositionNed {
    /// Full payload length.
    pub const LEN: usize = 28;

    /// Decode from a zero-extended payload.
    pub fn decode(p: &Padded) -> Self {
        LocalPositionNed {
            time_boot_ms: rd_u32(p, 0),
            x: rd_f32(p, 4),
            y: rd_f32(p, 8),
            z: rd_f32(p, 12),
            vx: rd_f32(p, 16),
            vy: rd_f32(p, 20),
            vz: rd_f32(p, 24),
        }
    }

    /// Serialize to a full payload.
    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut p = [0u8; Self::LEN];
        wr_u32(&mut p, 0, self.time_boot_ms);
        wr_f32(&mut p, 4, self.x);
        wr_f32(&mut p, 8, self.y);
        wr_f32(&mut p, 12, self.z);
        wr_f32(&mut p, 16, self.vx);
        wr_f32(&mut p, 20, self.vy);
        wr_f32(&mut p, 24, self.vz);
        p
    }
}

/// HOME_POSITION (id 242). Only the geodetic fields are decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HomePosition {
    /// Latitude, degrees * 1e7.
    pub latitude: i32,
    /// Longitude, degrees * 1e7.
    pub longitude: i32,
    /// Altitude above mean sea level, millimeters.
    pub altitude: i32,
}

impl HomePosition {
    /// Full payload length including the time_usec extension.
    pub const LEN: usize = 60;

    /// Decode from a zero-extended payload.
    pub fn decode(p: &Padded) -> Self {
        HomePosition {
            latitude: rd_i32(p, 0),
            longitude: rd_i32(p, 4),
            altitude: rd_i32(p, 8),
        }
    }

    /// Serialize to a full payload with an identity quaternion.
    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut p = [0u8; Self::LEN];
        wr_i32(&mut p, 0, self.latitude);
        wr_i32(&mut p, 4, self.longitude);
        wr_i32(&mut p, 8, self.altitude);
        wr_f32(&mut p, 24, 1.0);
        p
    }
}

/// SET_POSITION_TARGET_LOCAL_NED (id 84).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SetPositionTargetLocalNed {
    /// Sender timestamp, milliseconds since boot.
    pub time_boot_ms: u32,
    /// Position x (north or forward), meters.
    pub x: f32,
    /// Position y (east or right), meters.
    pub y: f32,
    /// Position z (down), meters.
    pub z: f32,
    /// Velocity x, m/s.
    pub vx: f32,
    /// Velocity y, m/s.
    pub vy: f32,
    /// Velocity z (down positive), m/s.
    pub vz: f32,
    /// Acceleration x, m/s^2.
    pub afx: f32,
    /// Acceleration y, m/s^2.
    pub afy: f32,
    /// Acceleration z, m/s^2.
    pub afz: f32,
    /// Yaw, radians.
    pub yaw: f32,
    /// Yaw rate, rad/s.
    pub yaw_rate: f32,
    /// POSITION_TARGET_TYPEMASK.
    pub type_mask: u16,
    /// Target system.
    pub target_system: u8,
    /// Target component.
    pub target_component: u8,
    /// MAV_FRAME.
    pub coordinate_frame: u8,
}

impl SetPositionTargetLocalNed {
    /// Full payload length.
    pub const LEN: usize = 53;

    /// Decode from a zero-extended payload.
    pub fn decode(p: &Padded) -> Self {
        SetPositionTargetLocalNed {
            time_boot_ms: rd_u32(p, 0),
            x: rd_f32(p, 4),
            y: rd_f32(p, 8),
            z: rd_f32(p, 12),
            vx: rd_f32(p, 16),
            vy: rd_f32(p, 20),
            vz: rd_f32(p, 24),
            afx: rd_f32(p, 28),
            afy: rd_f32(p, 32),
            afz: rd_f32(p, 36),
            yaw: rd_f32(p, 40),
            yaw_rate: rd_f32(p, 44),
            type_mask: rd_u16(p, 48),
            target_system: p[50],
            target_component: p[51],
            coordinate_frame: p[52],
        }
    }

    /// Patch every field into `p`, which must hold at least [`Self::LEN`] bytes.
    pub fn write(&self, p: &mut [u8]) {
        wr_u32(p, 0, self.time_boot_ms);
        wr_f32(p, 4, self.x);
        wr_f32(p, 8, self.y);
        wr_f32(p, 12, self.z);
        wr_f32(p, 16, self.vx);
        wr_f32(p, 20, self.vy);
        wr_f32(p, 24, self.vz);
        wr_f32(p, 28, self.afx);
        wr_f32(p, 32, self.afy);
        wr_f32(p, 36, self.afz);
        wr_f32(p, 40, self.yaw);
        wr_f32(p, 44, self.yaw_rate);
        wr_u16(p, 48, self.type_mask);
        p[50] = self.target_system;
        p[51] = self.target_component;
        p[52] = self.coordinate_frame;
    }

    /// Serialize to a full payload.
    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut p = [0u8; Self::LEN];
        self.write(&mut p);
        p
    }
}

/// SET_POSITION_TARGET_GLOBAL_INT (id 86).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SetPositionTargetGlobalInt {
    /// Sender timestamp, milliseconds since boot.
    pub time_boot_ms: u32,
    /// Latitude, degrees * 1e7.
    pub lat_int: i32,
    /// Longitude, degrees * 1e7.
    pub lon_int: i32,
    /// Altitude in meters, meaning depends on the frame.
    pub alt: f32,
    /// Velocity north, m/s.
    pub vx: f32,
    /// Velocity east, m/s.
    pub vy: f32,
    /// Velocity down, m/s.
    pub vz: f32,
    /// Acceleration north, m/s^2.
    pub afx: f32,
    /// Acceleration east, m/s^2.
    pub afy: f32,
    /// Acceleration down, m/s^2.
    pub afz: f32,
    /// Yaw, radians.
    pub yaw: f32,
    /// Yaw rate, rad/s.
    pub yaw_rate: f32,
    /// POSITION_TARGET_TYPEMASK.
    pub type_mask: u16,
    /// Target system.
    pub target_system: u8,
    /// Target component.
    pub target_component: u8,
    /// MAV_FRAME.
    pub coordinate_frame: u8,
}

impl SetPositionTargetGlobalInt {
    /// Full payload length.
    pub const LEN: usize = 53;

    /// Decode from a zero-extended payload.
    pub fn decode(p: &Padded) -> Self {
        SetPositionTargetGlobalInt {
            time_boot_ms: rd_u32(p, 0),
            lat_int: rd_i32(p, 4),
            lon_int: rd_i32(p, 8),
            alt: rd_f32(p, 12),
            vx: rd_f32(p, 16),
            vy: rd_f32(p, 20),
            vz: rd_f32(p, 24),
            afx: rd_f32(p, 28),
            afy: rd_f32(p, 32),
            afz: rd_f32(p, 36),
            yaw: rd_f32(p, 40),
            yaw_rate: rd_f32(p, 44),
            type_mask: rd_u16(p, 48),
            target_system: p[50],
            target_component: p[51],
            coordinate_frame: p[52],
        }
    }

    /// Patch every field into `p`, which must hold at least [`Self::LEN`] bytes.
    pub fn write(&self, p: &mut [u8]) {
        wr_u32(p, 0, self.time_boot_ms);
        wr_i32(p, 4, self.lat_int);
        wr_i32(p, 8, self.lon_int);
        wr_f32(p, 12, self.alt);
        wr_f32(p, 16, self.vx);
        wr_f32(p, 20, self.vy);
        wr_f32(p, 24, self.vz);
        wr_f32(p, 28, self.afx);
        wr_f32(p, 32, self.afy);
        wr_f32(p, 36, self.afz);
        wr_f32(p, 40, self.yaw);
        wr_f32(p, 44, self.yaw_rate);
        wr_u16(p, 48, self.type_mask);
        p[50] = self.target_system;
        p[51] = self.target_component;
        p[52] = self.coordinate_frame;
    }

    /// Serialize to a full payload.
    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut p = [0u8; Self::LEN];
        self.write(&mut p);
        p
    }
}

/// COMMAND_LONG (id 76).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CommandLong {
    /// param1 through param7.
    pub params: [f32; 7],
    /// MAV_CMD.
    pub command: u16,
    /// Target system.
    pub target_system: u8,
    /// Target component.
    pub target_component: u8,
    /// Retransmission counter.
    pub confirmation: u8,
}

impl CommandLong {
    /// Full payload length.
    pub const LEN: usize = 33;

    /// Decode from a zero-extended payload.
    pub fn decode(p: &Padded) -> Self {
        let mut params = [0f32; 7];
        for (i, v) in params.iter_mut().enumerate() {
            *v = rd_f32(p, i * 4);
        }
        CommandLong {
            params,
            command: rd_u16(p, 28),
            target_system: p[30],
            target_component: p[31],
            confirmation: p[32],
        }
    }

    /// Patch every field into `p`, which must hold at least [`Self::LEN`] bytes.
    pub fn write(&self, p: &mut [u8]) {
        for (i, v) in self.params.iter().enumerate() {
            wr_f32(p, i * 4, *v);
        }
        wr_u16(p, 28, self.command);
        p[30] = self.target_system;
        p[31] = self.target_component;
        p[32] = self.confirmation;
    }

    /// Serialize to a full payload.
    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut p = [0u8; Self::LEN];
        self.write(&mut p);
        p
    }
}

/// COMMAND_INT (id 75).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CommandInt {
    /// param1 through param4.
    pub params: [f32; 4],
    /// x (param5), usually latitude * 1e7.
    pub x: i32,
    /// y (param6), usually longitude * 1e7.
    pub y: i32,
    /// z (param7), usually altitude in meters.
    pub z: f32,
    /// MAV_CMD.
    pub command: u16,
    /// Target system.
    pub target_system: u8,
    /// Target component.
    pub target_component: u8,
    /// MAV_FRAME of x, y and z.
    pub frame: u8,
    /// Unused in command context.
    pub current: u8,
    /// Unused in command context.
    pub autocontinue: u8,
}

impl CommandInt {
    /// Full payload length.
    pub const LEN: usize = 35;

    /// Decode from a zero-extended payload.
    pub fn decode(p: &Padded) -> Self {
        let mut params = [0f32; 4];
        for (i, v) in params.iter_mut().enumerate() {
            *v = rd_f32(p, i * 4);
        }
        CommandInt {
            params,
            x: rd_i32(p, 16),
            y: rd_i32(p, 20),
            z: rd_f32(p, 24),
            command: rd_u16(p, 28),
            target_system: p[30],
            target_component: p[31],
            frame: p[32],
            current: p[33],
            autocontinue: p[34],
        }
    }

    /// Patch every field into `p`, which must hold at least [`Self::LEN`] bytes.
    pub fn write(&self, p: &mut [u8]) {
        for (i, v) in self.params.iter().enumerate() {
            wr_f32(p, i * 4, *v);
        }
        wr_i32(p, 16, self.x);
        wr_i32(p, 20, self.y);
        wr_f32(p, 24, self.z);
        wr_u16(p, 28, self.command);
        p[30] = self.target_system;
        p[31] = self.target_component;
        p[32] = self.frame;
        p[33] = self.current;
        p[34] = self.autocontinue;
    }

    /// Serialize to a full payload.
    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut p = [0u8; Self::LEN];
        self.write(&mut p);
        p
    }
}

/// COMMAND_ACK (id 77).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommandAck {
    /// MAV_CMD being acknowledged.
    pub command: u16,
    /// MAV_RESULT.
    pub result: u8,
    /// Progress percentage (extension).
    pub progress: u8,
    /// Additional result information (extension).
    pub result_param2: i32,
    /// System that sent the command (extension).
    pub target_system: u8,
    /// Component that sent the command (extension).
    pub target_component: u8,
}

impl CommandAck {
    /// Full payload length including extensions.
    pub const LEN: usize = 10;

    /// Decode from a zero-extended payload.
    pub fn decode(p: &Padded) -> Self {
        CommandAck {
            command: rd_u16(p, 0),
            result: p[2],
            progress: p[3],
            result_param2: rd_i32(p, 4),
            target_system: p[8],
            target_component: p[9],
        }
    }

    /// Serialize to a full payload.
    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut p = [0u8; Self::LEN];
        wr_u16(&mut p, 0, self.command);
        p[2] = self.result;
        p[3] = self.progress;
        wr_i32(&mut p, 4, self.result_param2);
        p[8] = self.target_system;
        p[9] = self.target_component;
        p
    }
}

/// PARAM_SET (id 23).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ParamSet {
    /// New value.
    pub param_value: f32,
    /// Target system.
    pub target_system: u8,
    /// Target component.
    pub target_component: u8,
    /// Parameter name, NUL padded.
    pub param_id: [u8; 16],
    /// MAV_PARAM_TYPE.
    pub param_type: u8,
}

impl ParamSet {
    /// Full payload length.
    pub const LEN: usize = 23;

    /// Decode from a zero-extended payload.
    pub fn decode(p: &Padded) -> Self {
        let mut param_id = [0u8; 16];
        param_id.copy_from_slice(&p[6..22]);
        ParamSet {
            param_value: rd_f32(p, 0),
            target_system: p[4],
            target_component: p[5],
            param_id,
            param_type: p[22],
        }
    }

    /// Serialize to a full payload.
    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut p = [0u8; Self::LEN];
        wr_f32(&mut p, 0, self.param_value);
        p[4] = self.target_system;
        p[5] = self.target_component;
        p[6..22].copy_from_slice(&self.param_id);
        p[22] = self.param_type;
        p
    }

    /// Parameter name with padding removed. Non UTF-8 bytes are replaced.
    pub fn name(&self) -> String {
        let end = self.param_id.iter().position(|b| *b == 0).unwrap_or(16);
        String::from_utf8_lossy(&self.param_id[..end]).into_owned()
    }

    /// Build the 16 byte padded name field.
    pub fn id_from_str(name: &str) -> [u8; 16] {
        let mut id = [0u8; 16];
        let bytes = name.as_bytes();
        let n = bytes.len().min(16);
        id[..n].copy_from_slice(&bytes[..n]);
        id
    }
}

/// STATUSTEXT (id 253).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusText {
    /// MAV_SEVERITY.
    pub severity: u8,
    /// Message text, at most 50 bytes are sent.
    pub text: String,
}

impl StatusText {
    /// Full payload length including extensions.
    pub const LEN: usize = 54;
    /// Maximum text length in bytes.
    pub const TEXT_LEN: usize = 50;

    /// Decode from a zero-extended payload.
    pub fn decode(p: &Padded) -> Self {
        let raw = &p[1..1 + Self::TEXT_LEN];
        let end = raw.iter().position(|b| *b == 0).unwrap_or(Self::TEXT_LEN);
        StatusText {
            severity: p[0],
            text: String::from_utf8_lossy(&raw[..end]).into_owned(),
        }
    }

    /// Serialize to a full payload. Text longer than 50 bytes is cut at a
    /// character boundary.
    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut p = [0u8; Self::LEN];
        p[0] = self.severity;
        let mut n = self.text.len().min(Self::TEXT_LEN);
        while !self.text.is_char_boundary(n) {
            n -= 1;
        }
        p[1..1 + n].copy_from_slice(&self.text.as_bytes()[..n]);
        p
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mavlink_v2::{encode, Header, Parser};

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn padded(reference: &str) -> (Padded, crate::mavlink_v2::Frame) {
        let mut p = Parser::new();
        p.push(&hex(reference));
        let f = p.next_frame().expect("reference frame parses");
        (f.payload_padded(), f)
    }

    // Reference frames packed by pymavlink (ardupilotmega dialect).
    const HB: &str = "fd090000070101000000040000000203d904038ed4";
    const GPI: &str =
        "fd1c000008010121000040e201009efeebeacccee858b8e908000a2800009600b5ffecff2823b655";
    const CMD_LONG: &str =
        "fd20000001ffbe4c000000000000000000000000000000000000000000000000000000002042160001011598";
    const CMD_INT: &str =
        "fd21000002ffbe4b0000000000000000000000000000000000009efeebeacccee85800007041160001010644f8";
    const SP_LOCAL: &str = "fd35000003ffbe540000e80300000000000000000000000000000000c841000060c00000a03f000000000000000000000000000000000000403fc70d010101a3d6";
    const SP_GLOBAL: &str = "fd35000004ffbe560000e80300009efeebeacccee8580000f0420000000000000000000000000000000000000000000000000000000000000000f80d010106fedc";
    const PARAM_SET: &str =
        "fd17000005ffbe1700000000fa44010157504e41565f5350454544000000000009978a";
    const ACK: &str = "fd0a00000801014d0000b700040000000000ffbebc82";
    const STATUSTEXT: &str =
        "fd1b0000080101fd0000046d617667756172643a20504152414d5f5345542064656e6965640e70";
    const HOME: &str =
        "fd1c0000080101f200009efeebeacccee85840e908000000000000000000000000000000803f6411";
    const LOCAL_POS: &str =
        "fd1c0000080101200000881300000000c03f000020c0000020c1cdcccc3dcdcc4c3e9a99993ec4ec";

    #[test]
    fn heartbeat_matches_reference() {
        let (p, f) = padded(HB);
        let hb = Heartbeat::decode(&p);
        assert_eq!(
            hb,
            Heartbeat {
                custom_mode: 4,
                mav_type: 2,
                autopilot: 3,
                base_mode: 217,
                system_status: 4,
                mavlink_version: 3
            }
        );
        assert!(hb.armed());
        let out = encode(Header::v2(7, 1, 1), id::HEARTBEAT, &hb.encode()).unwrap();
        assert_eq!(out, f.raw);
    }

    #[test]
    fn global_position_matches_reference() {
        let (p, f) = padded(GPI);
        let g = GlobalPositionInt::decode(&p);
        assert_eq!(g.time_boot_ms, 123_456);
        assert_eq!((g.lat, g.lon), (-353_632_610, 1_491_652_300));
        assert_eq!((g.alt, g.relative_alt), (584_120, 10_250));
        assert_eq!((g.vx, g.vy, g.vz, g.hdg), (150, -75, -20, 9000));
        let out = encode(Header::v2(8, 1, 1), id::GLOBAL_POSITION_INT, &g.encode()).unwrap();
        assert_eq!(out, f.raw);
    }

    #[test]
    fn local_position_matches_reference() {
        let (p, f) = padded(LOCAL_POS);
        let l = LocalPositionNed::decode(&p);
        assert_eq!((l.x, l.y, l.z), (1.5, -2.5, -10.0));
        assert_eq!((l.vx, l.vy, l.vz), (0.1, 0.2, 0.3));
        let out = encode(Header::v2(8, 1, 1), id::LOCAL_POSITION_NED, &l.encode()).unwrap();
        assert_eq!(out, f.raw);
    }

    #[test]
    fn home_position_matches_reference() {
        let (p, f) = padded(HOME);
        let h = HomePosition::decode(&p);
        assert_eq!(
            (h.latitude, h.longitude, h.altitude),
            (-353_632_610, 1_491_652_300, 584_000)
        );
        let out = encode(Header::v2(8, 1, 1), id::HOME_POSITION, &h.encode()).unwrap();
        assert_eq!(out, f.raw);
    }

    #[test]
    fn command_long_matches_reference() {
        let (p, f) = padded(CMD_LONG);
        let c = CommandLong::decode(&p);
        assert_eq!(c.command, 22);
        assert_eq!(c.params, [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 40.0]);
        assert_eq!(
            (c.target_system, c.target_component, c.confirmation),
            (1, 1, 0)
        );
        let out = encode(Header::v2(1, 255, 190), id::COMMAND_LONG, &c.encode()).unwrap();
        assert_eq!(out, f.raw);
    }

    #[test]
    fn command_int_matches_reference() {
        let (p, f) = padded(CMD_INT);
        let c = CommandInt::decode(&p);
        assert_eq!(c.command, 22);
        assert_eq!(c.frame, 6);
        assert_eq!((c.x, c.y, c.z), (-353_632_610, 1_491_652_300, 15.0));
        let out = encode(Header::v2(2, 255, 190), id::COMMAND_INT, &c.encode()).unwrap();
        assert_eq!(out, f.raw);
    }

    #[test]
    fn local_setpoint_matches_reference() {
        let (p, f) = padded(SP_LOCAL);
        let s = SetPositionTargetLocalNed::decode(&p);
        assert_eq!(s.time_boot_ms, 1000);
        assert_eq!((s.vx, s.vy, s.vz), (25.0, -3.5, 1.25));
        assert_eq!(s.yaw_rate, 0.75);
        assert_eq!(s.type_mask, 0x0DC7);
        assert_eq!(s.coordinate_frame, frame::LOCAL_NED);
        assert_eq!((s.target_system, s.target_component), (1, 1));
        let out = encode(
            Header::v2(3, 255, 190),
            id::SET_POSITION_TARGET_LOCAL_NED,
            &s.encode(),
        )
        .unwrap();
        assert_eq!(out, f.raw);
    }

    #[test]
    fn global_setpoint_matches_reference() {
        let (p, f) = padded(SP_GLOBAL);
        let s = SetPositionTargetGlobalInt::decode(&p);
        assert_eq!((s.lat_int, s.lon_int), (-353_632_610, 1_491_652_300));
        assert_eq!(s.alt, 120.0);
        assert_eq!(s.type_mask, 0x0DF8);
        assert_eq!(s.coordinate_frame, frame::GLOBAL_RELATIVE_ALT_INT);
        let out = encode(
            Header::v2(4, 255, 190),
            id::SET_POSITION_TARGET_GLOBAL_INT,
            &s.encode(),
        )
        .unwrap();
        assert_eq!(out, f.raw);
    }

    #[test]
    fn param_set_matches_reference() {
        let (p, f) = padded(PARAM_SET);
        let s = ParamSet::decode(&p);
        assert_eq!(s.name(), "WPNAV_SPEED");
        assert_eq!(s.param_value, 2000.0);
        assert_eq!(s.param_type, 9);
        assert_eq!(s.param_id, ParamSet::id_from_str("WPNAV_SPEED"));
        let out = encode(Header::v2(5, 255, 190), id::PARAM_SET, &s.encode()).unwrap();
        assert_eq!(out, f.raw);
    }

    #[test]
    fn denied_ack_matches_the_reference_encoding_of_mav_result_denied() {
        // pymavlink: command_ack(183, MAV_RESULT_DENIED, 0, 0, 1, 191) from 1/1, seq 7.
        // MAV_RESULT_DENIED is 2 in the MAVLink common dialect. 4 is MAV_RESULT_FAILED.
        const DENIED_ACK: &str = "fd0a00000701014d0000b70002000000000001bf0153";
        assert_eq!(
            (mav_result::ACCEPTED, mav_result::DENIED, mav_result::FAILED),
            (0, 2, 4)
        );
        let ack = CommandAck {
            command: 183,
            result: mav_result::DENIED,
            progress: 0,
            result_param2: 0,
            target_system: 1,
            target_component: 191,
        };
        let out = encode(Header::v2(7, 1, 1), id::COMMAND_ACK, &ack.encode()).unwrap();
        let (p, f) = padded(DENIED_ACK);
        assert_eq!(out, f.raw);
        assert_eq!(CommandAck::decode(&p), ack);
    }

    #[test]
    fn command_ack_matches_reference_including_extensions() {
        let (p, f) = padded(ACK);
        let a = CommandAck::decode(&p);
        assert_eq!(
            a,
            CommandAck {
                command: 183,
                result: mav_result::FAILED,
                progress: 0,
                result_param2: 0,
                target_system: 255,
                target_component: 190
            }
        );
        let out = encode(Header::v2(8, 1, 1), id::COMMAND_ACK, &a.encode()).unwrap();
        assert_eq!(out, f.raw);
    }

    #[test]
    fn statustext_matches_reference_and_truncates() {
        let (p, f) = padded(STATUSTEXT);
        let s = StatusText::decode(&p);
        assert_eq!(s.severity, severity::WARNING);
        assert_eq!(s.text, "mavguard: PARAM_SET denied");
        let out = encode(Header::v2(8, 1, 1), id::STATUSTEXT, &s.encode()).unwrap();
        assert_eq!(out, f.raw);

        let long = StatusText {
            severity: severity::NOTICE,
            text: "x".repeat(80),
        };
        let enc = long.encode();
        let mut padded = [0u8; MAX_PAYLOAD_LEN];
        padded[..StatusText::LEN].copy_from_slice(&enc);
        assert_eq!(StatusText::decode(&padded).text.len(), 50);
    }

    #[test]
    fn write_preserves_bytes_beyond_known_fields() {
        let (p, _) = padded(SP_LOCAL);
        let mut buf = p[..60].to_vec();
        buf[55] = 0xAB;
        let mut s = SetPositionTargetLocalNed::decode(&p);
        s.vx = 1.0;
        s.write(&mut buf);
        assert_eq!(buf[55], 0xAB);
        let mut again = [0u8; MAX_PAYLOAD_LEN];
        again[..60].copy_from_slice(&buf);
        assert_eq!(SetPositionTargetLocalNed::decode(&again).vx, 1.0);
    }
}
