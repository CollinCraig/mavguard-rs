//! If the active file cannot be renamed at rotation, every later record
//! deletes one more rotated file and no record is ever written again. The
//! sequence number does not advance, so no gap shows the loss.
use mavguard::audit::{Event, Kind, RingConfig, RingWriter};
use std::fs;

fn ev(i: u64) -> Event {
    Event::new(Kind::WatchdogTrip, i, "companion_heartbeat_timeout").with("pad", "x".repeat(300))
}

#[test]
fn a_moved_active_file_does_not_destroy_the_ring() {
    let dir = std::env::temp_dir().join(format!("mgb5-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let cfg = RingConfig {
        dir: dir.clone(),
        max_file_bytes: 4096,
        max_files: 4,
        sync_interval_ms: 50,
    };
    let mut w = RingWriter::open(cfg).unwrap();
    for i in 0..60 {
        w.append(&ev(i)).unwrap();
    }
    let kept = |d: &std::path::Path| {
        (1..4)
            .filter(|n| RingWriter::rotated_path(d, *n).exists())
            .count()
    };
    assert_eq!(kept(&dir), 3, "control: full ring");
    // An operator moves the live log away while the daemon runs.
    fs::rename(RingWriter::active_path(&dir), dir.join("collected.jsonl")).unwrap();
    let seq0 = w.next_seq();
    let errors = (0..60).filter(|i| w.append(&ev(100 + i)).is_err()).count();
    let (rotated, active) = (kept(&dir), RingWriter::active_path(&dir).exists());
    println!("60 records offered: {errors} failed, seq advanced by {}, rotated files left {rotated} of 3, active file present {active}", w.next_seq() - seq0);
    let _ = fs::remove_dir_all(&dir);
    assert!(
        errors <= 1 && active && rotated == 3,
        "VULNERABLE: ring destroyed and logging dead after one missing file"
    );
    assert_eq!(
        w.next_seq() - seq0,
        60,
        "VULNERABLE: lost records leave no sequence gap"
    );
}
