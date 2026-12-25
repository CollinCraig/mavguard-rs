//! The command line survives whatever it is started with. The release build
//! aborts on a panic, so one here is a crash instead of a documented exit
//! status, also for the `--check` that systemd runs before every start.

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::Command;

/// A file name that is legal on this system and not valid Unicode.
#[cfg(unix)]
fn not_unicode() -> OsString {
    std::os::unix::ffi::OsStringExt::from_vec(b"mavguard-\xff.toml".to_vec())
}

#[cfg(windows)]
fn not_unicode() -> OsString {
    let name: Vec<u16> = "mavguard-".encode_utf16().chain([0xD800]).collect();
    std::os::windows::ffi::OsStringExt::from_wide(&name)
}

fn mavguard() -> Command {
    Command::new(env!("CARGO_BIN_EXE_mavguard"))
}

fn shipped_config() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("config/x500_v2.toml")
}

#[test]
fn arguments_that_are_not_unicode_are_handled() {
    let missing = std::env::temp_dir().join(not_unicode());
    for args in [
        vec![
            "--check".into(),
            "--config".into(),
            missing.into_os_string(),
        ],
        vec![not_unicode()],
        vec!["--log-level".into(), not_unicode()],
    ] {
        let out = mavguard().args(&args).output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {err}");
        assert!(err.starts_with("error: "), "{args:?}: {err}");
    }
}

#[test]
fn output_that_nobody_reads_does_not_change_the_exit_status() {
    let config = shipped_config().into_os_string();
    for (args, status) in [
        (vec!["--config".into(), config, "--check".into()], 0),
        (vec!["--help".into()], 0),
        (vec!["--version".into()], 0),
        (vec!["--bogus".into()], 2),
        (
            vec![
                "--check".into(),
                "--config".into(),
                "no-such-file.toml".into(),
            ],
            2,
        ),
    ] {
        // Read-only handles fail every write, independent of child scheduling.
        let status_code = mavguard()
            .args(&args)
            .stdout(std::fs::File::open(shipped_config()).unwrap())
            .stderr(std::fs::File::open(shipped_config()).unwrap())
            .status()
            .unwrap()
            .code();
        assert_eq!(status_code, Some(status), "{args:?}");
    }
}
