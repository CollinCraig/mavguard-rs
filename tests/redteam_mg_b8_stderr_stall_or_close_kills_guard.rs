//! Every connect and disconnect writes to stderr from the one task that also
//! forwards frames and runs the watchdog. If nobody drains stderr, a local
//! client that connects a few hundred times freezes the guard. If the reader
//! has gone away, the next log line panics it.
use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

struct Kill(Child);
impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Bytes the autopilot side receives in 3 s after the connection churn.
fn run(keep_reader: bool, churn: usize) -> (u64, Option<i32>) {
    let fc = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let dir = std::env::temp_dir().join(format!("mgb8-{}-{port}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let text = include_str!("../config/x500_v2.toml")
        .replace(
            "serial:///dev/ttyAMA0:921600",
            &format!("tcp://{}", fc.local_addr().unwrap()),
        )
        .replace("127.0.0.1:5770", &format!("127.0.0.1:{port}"))
        .replace("127.0.0.1:14550", "127.0.0.1:0")
        .replace(
            "/var/log/mavguard",
            &dir.join("audit").to_string_lossy().replace('\\', "/"),
        );
    std::fs::write(dir.join("c.toml"), text).unwrap();
    let mut child = Kill(
        Command::new(env!("CARGO_BIN_EXE_mavguard"))
            .arg("--config")
            .arg(dir.join("c.toml"))
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let reader = child.0.stderr.take();
    let (mut s, _) = fc.accept().unwrap();
    let got = Arc::new(AtomicU64::new(0));
    let n = got.clone();
    std::thread::spawn(move || {
        let mut b = [0u8; 4096];
        while let Ok(k) = s.read(&mut b) {
            if k == 0 {
                break;
            }
            n.fetch_add(k as u64, Ordering::Relaxed);
        }
    });
    std::thread::sleep(Duration::from_millis(500));
    let held = if keep_reader {
        reader
    } else {
        drop(reader);
        None
    };
    for _ in 0..churn {
        if TcpStream::connect(("127.0.0.1", port)).is_err() {
            break;
        }
    }
    std::thread::sleep(Duration::from_millis(500));
    let before = got.load(Ordering::Relaxed);
    std::thread::sleep(Duration::from_secs(3));
    let after = got.load(Ordering::Relaxed);
    let code = child.0.try_wait().unwrap().and_then(|c| c.code());
    drop(held);
    drop(child);
    let _ = std::fs::remove_dir_all(&dir);
    (after - before, code)
}

#[test]
fn undrained_stderr_does_not_freeze_the_guard() {
    let (quiet, _) = run(true, 0);
    assert!(
        quiet > 0,
        "control: the guard heartbeat reaches the autopilot"
    );
    let (bytes, code) = run(true, 600);
    println!("undrained stderr, 600 connects: {bytes} bytes to the autopilot in 3 s (quiet: {quiet}), exit {code:?}");
    assert!(
        bytes > 0,
        "VULNERABLE: the guard is frozen in a stderr write"
    );
}

#[test]
fn closed_stderr_does_not_kill_the_guard() {
    let (bytes, code) = run(false, 5);
    println!("closed stderr, 5 connects: {bytes} bytes to the autopilot in 3 s, exit {code:?}");
    assert!(
        code.is_none() && bytes > 0,
        "VULNERABLE: a log line to a closed stderr killed the guard"
    );
}

/// Runs in a child process whose stderr has no reader, see the next test.
#[tokio::test]
async fn child_logs_to_a_closed_stderr() {
    if std::env::var_os("MGB8_CHILD").is_none() {
        return;
    }
    // The parent has dropped its end of the pipe before it writes this line.
    std::io::stdin().read_line(&mut String::new()).unwrap();
    mavguard::log::init(mavguard::log::Level::Info);
    let text = include_str!("../config/x500_v2.toml")
        .replace("serial:///dev/ttyAMA0:921600", "udpout://127.0.0.1:9")
        .replace("127.0.0.1:5770", "127.0.0.1:0")
        .replace("127.0.0.1:14550", "127.0.0.1:0");
    let cfg = mavguard::config::Config::from_toml(&text).unwrap();
    let sink = mavguard::audit::MemorySink::new();
    let daemon = mavguard::daemon::Daemon::bind(&cfg, Box::new(sink.clone()))
        .await
        .unwrap();
    for i in 0..7 {
        mavguard::log::warn(&format!("line {i}"));
    }
    mavguard::log::debug("below the level: not a lost line");
    daemon.run(async {}).await;
    let last = sink.events().pop().unwrap();
    println!("SHUTDOWN {}", last.detail["log_lines_lost"]);
}

#[test]
fn lines_lost_to_a_closed_stderr_are_counted() {
    use std::io::Write;
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child_logs_to_a_closed_stderr", "--nocapture"])
        .env("MGB8_CHILD", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stderr.take());
    child.stdin.take().unwrap().write_all(b"go\n").unwrap();
    let output = child.wait_with_output().unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    let lost: u64 = text
        .split("SHUTDOWN ")
        .nth(1)
        .and_then(|t| t.split_whitespace().next())
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("no count in {text}"));
    // Every line was lost: the seven and any the daemon logged itself.
    assert!(lost >= 7, "{lost} of at least 7 lost lines counted");
}
