//! `mavguard` command line entry point.

#![forbid(unsafe_code)]

use mavguard::audit::{AuditHandle, RingWriter};
use mavguard::config::Config;
use mavguard::daemon::Daemon;
use mavguard::log;
use std::ffi::OsString;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

// The standard printing macros panic when nobody reads the output, which
// would replace the exit status, also that of the `--check` before a start.
macro_rules! cli_output {
    ($($arg:tt)*) => {{ let _ = writeln!(io::stdout(), $($arg)*); }};
}
macro_rules! cli_error {
    ($($arg:tt)*) => {{ let _ = writeln!(io::stderr(), $($arg)*); }};
}

const USAGE: &str = "\
mavguard: MAVLink safety supervisor

USAGE:
    mavguard --config <FILE> [--check] [--log-level <LEVEL>]
    mavguard --version
    mavguard --help

OPTIONS:
    -c, --config <FILE>      TOML configuration file
        --check              Validate the configuration, print a summary, exit
        --log-level <LEVEL>  error, warn, info or debug (overrides the file)
    -V, --version            Print the version
    -h, --help               Print this help

EXIT STATUS:
    0  clean shutdown or successful --check
    1  runtime failure (endpoint could not be opened, audit log unusable)
    2  usage or configuration error
";

const AUDIT_QUEUE: usize = 4096;

struct Args {
    config: PathBuf,
    check: bool,
    log_level: Option<log::Level>,
}

enum Parsed {
    Run(Args),
    Exit(ExitCode),
}

fn parse_args(mut argv: impl Iterator<Item = OsString>) -> Parsed {
    let mut config = None;
    let mut check = false;
    let mut log_level = None;
    while let Some(arg) = argv.next() {
        // Only a file name may be something other than Unicode.
        let arg = arg.to_string_lossy();
        match &*arg {
            "-h" | "--help" => {
                let _ = write!(io::stdout(), "{USAGE}");
                return Parsed::Exit(ExitCode::SUCCESS);
            }
            "-V" | "--version" => {
                cli_output!("mavguard {}", env!("CARGO_PKG_VERSION"));
                return Parsed::Exit(ExitCode::SUCCESS);
            }
            "--check" => check = true,
            "-c" | "--config" => match argv.next() {
                Some(p) => config = Some(PathBuf::from(p)),
                None => {
                    cli_error!("error: {arg} needs a file argument\n\n{USAGE}");
                    return Parsed::Exit(ExitCode::from(2));
                }
            },
            "--log-level" => match argv.next().and_then(|l| log::parse_level(l.to_str()?)) {
                Some(l) => log_level = Some(l),
                None => {
                    cli_error!("error: --log-level needs error, warn, info or debug\n\n{USAGE}");
                    return Parsed::Exit(ExitCode::from(2));
                }
            },
            other => {
                cli_error!("error: unexpected argument '{other}'\n\n{USAGE}");
                return Parsed::Exit(ExitCode::from(2));
            }
        }
    }
    match config {
        Some(config) => Parsed::Run(Args {
            config,
            check,
            log_level,
        }),
        None => {
            cli_error!("error: --config is required\n\n{USAGE}");
            Parsed::Exit(ExitCode::from(2))
        }
    }
}

fn print_summary(cfg: &Config) {
    let l = &cfg.guard.policy.limits;
    let c = &cfg.guard.policy.commands;
    let s = &cfg.guard.supervisor;
    cli_output!("configuration OK");
    cli_output!("  fc link            {}", cfg.fc);
    if let Some(peer) = cfg.fc_peer {
        cli_output!("  fc peer            {peer} (all other senders refused)");
    }
    for ep in &cfg.companions {
        cli_output!("  companion link     {ep}");
    }
    cli_output!(
        "  altitude envelope  {} m to {} m above home",
        l.min_alt_m,
        l.max_alt_m
    );
    cli_output!("  geofence radius    {} m", l.max_radius_m);
    cli_output!(
        "  speed limits       horizontal {} m/s, climb {} m/s, descent {} m/s, yaw {} rad/s",
        l.max_horiz_speed_mps,
        l.max_climb_rate_mps,
        l.max_descent_rate_mps,
        l.max_yaw_rate_rad_s
    );
    cli_output!("  require telemetry  {}", l.require_valid_telemetry);
    cli_output!(
        "  position targets   {}",
        if l.allow_position_targets {
            "allowed (transit speed is set by the autopilot)"
        } else {
            "denied"
        }
    );
    cli_output!("  allowed commands   {:?}", c.allow);
    cli_output!("  allowed modes      {:?}", c.allowed_modes);
    cli_output!(
        "  companion arming   {}",
        if !c
            .allow
            .contains(&mavguard::policy::cmd::COMPONENT_ARM_DISARM)
        {
            "arm and disarm refused"
        } else if c.allow_arm {
            "arm and disarm"
        } else {
            "disarm only, arming is left to the pilot"
        }
    );
    cli_output!("  allow PARAM_SET    {}", c.allow_param_set);
    cli_output!(
        "  watchdog           {} ms -> mode {}, mode {} after {} refusals",
        s.companion_heartbeat_timeout_ms,
        s.fallback_mode,
        s.escalation_mode,
        s.escalate_after_refusals
    );
    cli_output!(
        "  vehicle state      control refused after {} ms, vehicle lost after {} ms",
        s.vehicle_state_timeout_ms,
        s.vehicle_heartbeat_timeout_ms
    );
    cli_output!(
        "  audit              {} ({} files x {} bytes)",
        cfg.audit.dir.display(),
        cfg.audit.max_files,
        cfg.audit.max_file_bytes
    );
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match (
            signal(SignalKind::terminate()),
            signal(SignalKind::interrupt()),
        ) {
            (Ok(mut term), Ok(mut int)) => {
                tokio::select! {
                    _ = term.recv() => {}
                    _ = int.recv() => {}
                }
            }
            _ => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn main() -> ExitCode {
    let code = run();
    log::flush();
    code
}

fn run() -> ExitCode {
    let args = match parse_args(std::env::args_os().skip(1)) {
        Parsed::Run(a) => a,
        Parsed::Exit(code) => return code,
    };
    let cfg = match Config::load(&args.config) {
        Ok(c) => c,
        Err(e) => {
            cli_error!("error: {e}");
            return ExitCode::from(2);
        }
    };
    if args.check {
        print_summary(&cfg);
        return ExitCode::SUCCESS;
    }
    log::init(args.log_level.unwrap_or(cfg.log_level));

    let writer = match RingWriter::open(cfg.audit.clone()) {
        Ok(w) => w,
        Err(e) => {
            log::error(&format!(
                "cannot open audit log in {}: {e}",
                cfg.audit.dir.display()
            ));
            return ExitCode::FAILURE;
        }
    };
    let audit = match AuditHandle::spawn(writer, AUDIT_QUEUE) {
        Ok(a) => a,
        Err(e) => {
            log::error(&format!("cannot start audit writer: {e}"));
            return ExitCode::FAILURE;
        }
    };

    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            log::error(&format!("cannot start runtime: {e}"));
            return ExitCode::FAILURE;
        }
    };
    runtime.block_on(async move {
        let daemon = match Daemon::bind(&cfg, Box::new(audit)).await {
            Ok(d) => d,
            Err(e) => {
                log::error(&format!("cannot open endpoints: {e}"));
                return ExitCode::FAILURE;
            }
        };
        log::info(&format!(
            "mavguard {} supervising {} for {} companion endpoint(s)",
            env!("CARGO_PKG_VERSION"),
            cfg.fc,
            cfg.companions.len()
        ));
        let stats = daemon.run(shutdown_signal()).await;
        log::info(&format!(
            "shutdown: {} allowed, {} clamped, {} denied, {} watchdog trips, {} pilot overrides",
            stats.allowed, stats.clamped, stats.denied, stats.watchdog_trips, stats.pilot_overrides
        ));
        ExitCode::SUCCESS
    })
}
