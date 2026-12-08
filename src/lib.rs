//! mavguard: a MAVLink safety supervisor.
//!
//! The daemon sits on the only link between a flight controller and the
//! software that wants to command it (an autonomy stack, a field console,
//! tooling). Telemetry flows through untouched. Everything travelling toward
//! the flight controller is inspected and is forwarded, limited or refused
//! according to a fixed policy.
//!
//! Module map:
//!
//! * [`mavlink_v2`]: wire codec (framing, CRC, truncation, signatures).
//! * [`crc_extra`]: generated per-message CRC_EXTRA table.
//! * [`messages`]: typed views of the messages the supervisor touches.
//! * [`policy`]: pure safety policy (envelope, geofence, command rules).
//! * [`supervisor`]: companion watchdog and pilot override state machine.
//! * [`audit`]: bounded, crash-safe JSONL audit ring.
//! * [`guard`]: routing core that combines the three above.
//! * [`transport`]: serial, TCP and UDP endpoints.
//! * [`daemon`]: async glue between transports and the routing core.
//! * [`config`]: TOML configuration.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod audit;
pub mod config;
pub mod crc_extra;
pub mod daemon;
pub mod guard;
pub mod log;
pub mod mavlink_v2;
pub mod messages;
pub mod policy;
pub mod supervisor;
pub mod transport;
