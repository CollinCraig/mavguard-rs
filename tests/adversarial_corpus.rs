//! The adversarial corpus of `examples/bench_guard`, run as a test.
//!
//! Same generator, same configuration (`config/x500_v2.toml`) and same
//! checks as the benchmark, with fewer frames so it stays fast in a debug
//! build. Timing is not measured here. See the README section "Measured
//! locally" for the full run.

#[path = "../examples/bench_guard/corpus.rs"]
mod corpus;

/// Every attack frame is refused, dropped, withheld or clamped as expected,
/// with the expected audit reason, and every valid frame between them is
/// forwarded byte for byte.
#[test]
fn adversarial_corpus_blocks_every_attack_and_drops_no_valid_frame() {
    for seed in [1, 0x6d61_7667_7561_7264] {
        let report = corpus::run(400, seed);
        eprintln!("{}", report.render());
        assert_eq!(report.breaches(), 0, "attack reached the autopilot");
        assert_eq!(
            report.valid_forwarded, report.valid_sent,
            "valid frame dropped or altered"
        );
        assert_eq!(report.problem_count, 0, "{:#?}", report.problems);
        assert!(report.passed());
        assert_eq!(report.attack_frames(), 400 * 9);
    }
}

/// Negative control: the harness reports breaches when the guard is weaker
/// than the shipped configuration, so a clean result is not an artifact of
/// checks that cannot fail.
#[test]
fn adversarial_corpus_detects_a_weakened_guard() {
    let mut weak = corpus::shipped_config();
    weak.guard.policy.commands.allow_param_set = true;
    weak.guard.policy.limits.max_horiz_speed_mps = 100.0;
    let report = corpus::run_against(weak, 200, 1);
    eprintln!("{}", report.render());
    let class = |prefix: &str| {
        report
            .classes
            .iter()
            .find(|c| c.label.starts_with(prefix))
            .expect("class")
    };
    // Every PARAM_SET now reaches the autopilot.
    assert_eq!(class("PARAM_SET").reached_fc, 200);
    // Setpoints faster than 5 m/s now reach it too.
    assert!(class("Velocity").reached_fc > 0);
    // Classes the weakening does not touch stay clean.
    assert_eq!(class("Blocked").reached_fc, 0);
    assert_eq!(class("Position target").reached_fc, 0);
    assert!(!report.passed());
}

/// The same seed gives the same frames and decisions.
#[test]
fn adversarial_corpus_is_deterministic() {
    let a = corpus::run(50, 7).render();
    let b = corpus::run(50, 7).render();
    assert_eq!(a, b);
}
