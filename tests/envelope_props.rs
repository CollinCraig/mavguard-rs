//! Property tests for setpoints that carry a position and a velocity.
//!
//! ArduCopter moves the target of such a setpoint at its velocity, so target
//! plus look-ahead has to stay in the envelope. A LOCAL_NED target is relative
//! to an EKF origin that only a global and a local position of the same moment
//! can locate. Here the origin is known, and the forwarded setpoint is judged
//! against the truth instead of against what the policy worked out.

use mavguard::config::Config;
use mavguard::messages::{frame, GlobalPositionInt, LocalPositionNed, SetPositionTargetLocalNed};
use mavguard::policy::{PolicyConfig, PolicyEngine, Verdict};
use proptest::prelude::*;

const LAT: f64 = 47.397742;
const LON: f64 = 8.545594;
/// Position and velocity used, everything else ignored.
const POS_AND_VEL: u16 = 0x0DC0;

fn shipped() -> PolicyConfig {
    Config::from_toml(include_str!("../config/x500_v2.toml"))
        .expect("shipped configuration")
        .guard
        .policy
}

/// The vehicle at `p`, as an autopilot reports it whose home is `home_up` above
/// the first one.
fn global(boot_ms: u32, p: [f64; 3], home_up: f64, hdg: u16) -> GlobalPositionInt {
    let m_per_deg = 6_378_137.0f64.to_radians();
    GlobalPositionInt {
        time_boot_ms: boot_ms,
        lat: ((LAT + p[0] / m_per_deg) * 1e7).round() as i32,
        lon: ((LON + p[1] / (m_per_deg * LAT.to_radians().cos())) * 1e7).round() as i32,
        alt: ((500.0 + p[2]) * 1e3).round() as i32,
        relative_alt: ((p[2] - home_up) * 1e3).round() as i32,
        vx: 0,
        vy: 0,
        vz: 0,
        hdg,
    }
}

fn point(r: f64, up: std::ops::Range<f64>) -> impl Strategy<Value = [f64; 3]> {
    (-r..r, -r..r, up).prop_map(|(n, e, u)| [n, e, u])
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 4096,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn position_plus_velocity_stays_inside_for_the_whole_look_ahead(
        // North, east and up of home: vehicle, EKF origin, later movement.
        at in point(60.0, 3.0..28.0),
        origin in point(40.0, -15.0..15.0),
        moved in point(15.0, -3.0..3.0),
        lone_fix in any::<bool>(),
        // Home may move up or down before that newer position.
        home_moves in prop_oneof![Just(0.0), -8.0..8.0f64],
        which in 0usize..3,
        hdg in prop_oneof![0u16..36_000, Just(u16::MAX)],
        pos in point(90.0, -40.0..40.0),
        vel in point(9.0, -4.0..4.0),
    ) {
        let cfg = shipped();
        let lim = cfg.limits.clone();
        let mut e = PolicyEngine::new(cfg);
        // The first fix, at home and on the ground, sets home.
        e.on_global_position(&global(1, [0.0; 3], 0.0, hdg), 0);
        e.on_local_position(&LocalPositionNed {
            time_boot_ms: 5_000,
            x: (at[0] - origin[0]) as f32,
            y: (at[1] - origin[1]) as f32,
            z: (origin[2] - at[2]) as f32,
            vx: 0.0,
            vy: 0.0,
            vz: 0.0,
        }, 1_000);
        e.on_global_position(&global(5_000, at, 0.0, hdg), 1_000);
        // A newer global position without its local partner must not move the
        // origin, but it is where offsets start from.
        let mut newest = at;
        let home_up = if lone_fix { home_moves } else { 0.0 };
        if lone_fix {
            for i in 0..3 {
                newest[i] += moved[i];
            }
            e.on_global_position(&global(5_300, newest, home_up, hdg), 1_300);
        }
        let f = [frame::LOCAL_NED, frame::LOCAL_OFFSET_NED, frame::BODY_OFFSET_NED][which];
        let sp = SetPositionTargetLocalNed {
            time_boot_ms: 0,
            x: pos[0] as f32,
            y: pos[1] as f32,
            z: -pos[2] as f32,
            vx: vel[0] as f32,
            vy: vel[1] as f32,
            vz: -vel[2] as f32,
            afx: 0.0,
            afy: 0.0,
            afz: 0.0,
            yaw: 0.0,
            yaw_rate: 0.0,
            type_mask: POS_AND_VEL,
            target_system: 1,
            target_component: 1,
            coordinate_frame: f,
        };
        let sent = match e.evaluate_local_setpoint(&sp, 1_350) {
            Verdict::Allow => sp,
            Verdict::Clamped(m, _) => m,
            Verdict::Deny(d) => {
                // The pair is fresh, so only the envelope may refuse it, or a
                // home that has moved since.
                prop_assert!(
                    home_up != 0.0 || !matches!(
                        d.code,
                        "position_telemetry_mismatched" | "local_position_unavailable"
                    ),
                    "{}", d.code
                );
                return Ok(());
            }
        };
        let start = if f == frame::LOCAL_NED { origin } else { newest };
        // Heading unknown: the offset may point anywhere.
        let headings: Vec<f64> = match (f, hdg) {
            (frame::BODY_OFFSET_NED, u16::MAX) => (0..36).map(|d| f64::from(d) * 10.0).collect(),
            (frame::BODY_OFFSET_NED, h) => vec![f64::from(h) * 0.01],
            _ => vec![0.0],
        };
        for psi in headings {
            let (sin, cos) = psi.to_radians().sin_cos();
            for step in 0..=10 {
                let t = lim.velocity_horizon_s * f64::from(step) / 10.0;
                let x = f64::from(sent.x) + t * f64::from(sent.vx);
                let y = f64::from(sent.y) + t * f64::from(sent.vy);
                let n = start[0] + x * cos - y * sin;
                let east = start[1] + x * sin + y * cos;
                let up = start[2] - home_up - f64::from(sent.z) - t * f64::from(sent.vz);
                // Rounding of the coordinates and the flat earth, at most.
                prop_assert!(
                    n.hypot(east) <= lim.max_radius_m + 0.1,
                    "{} m from home after {t} s", n.hypot(east)
                );
                // A home that moved by up to 0.1 m counts as the same one.
                let slack = 0.01 + home_up.abs().min(0.11);
                prop_assert!(
                    (lim.min_alt_m - slack..=lim.max_alt_m + slack).contains(&up),
                    "{up} m up after {t} s"
                );
            }
        }
        let speed = f64::from(sent.vx).hypot(f64::from(sent.vy));
        prop_assert!(speed <= lim.max_horiz_speed_mps + 1e-4);
        prop_assert!(-f64::from(sent.vz) <= lim.max_climb_rate_mps + 1e-4);
        prop_assert!(f64::from(sent.vz) <= lim.max_descent_rate_mps + 1e-4);
    }
}
