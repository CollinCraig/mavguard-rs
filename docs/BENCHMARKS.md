# mavguard-rs benchmark and check counts

The [README](../README.md) says what the benchmark checks. This page keeps the
numbers. Full tables, per-attack results and method are in
[REFERENCE.md: Benchmark results](REFERENCE.md#benchmark-results) and
[REFERENCE.md: Benchmark and adversarial corpus](REFERENCE.md#benchmark-and-adversarial-corpus).

## Desktop timings

Four full runs of `bench_guard` on 2026-12-16, on a desktop (AMD Ryzen 9
5900X, Windows 11, Rust 1.100.1) that was also running other work. Each range
is the lowest and highest of the four runs. Transcript:
`verification/bench_guard_20261216_windows.txt`.

| Measurement | Result |
| --- | --- |
| In-limit setpoint, forwarded unchanged | p50 0.3 to 0.5 µs, p99 0.6 to 1.1 µs |
| Over-limit setpoint, clamped and re-encoded | p50 0.5 to 0.8 µs, p99 1.2 to 2.5 µs |
| Blocked command, refused with `COMMAND_ACK` | p50 0.4 to 0.7 µs, p99 1.2 to 1.6 µs |
| Valid setpoint through the daemon, loopback TCP socket to socket | p50 107.8 to 114.5 µs, p99 250.4 to 274.4 µs, 0 of 40,000 lost |
| 4 MiB of `0xFE` / `0xFD` start bytes through the parser | 0 frames out, 0 checksums computed |

## Adversarial corpus

With the vehicle armed in GUIDED at 10 m, 9 attack classes of 10,000 frames
each (spoofed ids, geofence breaches, over-limit velocity, `PARAM_SET` on
failsafe parameters, blocked and forced commands, RC override, wrong-target
frames, retaking control from the pilot). 0 of 90,000 attack frames reached
the flight controller, and all 80,000 valid frames between them were
forwarded byte for byte. Same counts in every run. `cargo test` runs the same
corpus in `tests/adversarial_corpus.rs` with fewer frames.

## What these numbers leave out

- The benchmark never writes an audit log. Timings use `NullSink`, which builds
  each audit record and drops it: no audit writer thread, no JSONL file, no
  disk I/O. The shipped binary's audit cost is not in these numbers.
- The corpus sets `coalesce_window_ms` to 0 (shipped: 1000) so each refusal's
  audit reason can be checked one to one. Coalescing only folds identical
  records; decisions are the same either way.
- The loopback row is mostly the OS TCP stack and thread wakeups. It measures
  latency, not throughput.
- This is software on one desktop, not flight data.

## Check counts as of 2026-12-16

- `cargo test`: 278 passed, 0 failed, on Windows 11 with Rust 1.100.1
  (2026-12-16). CI repeats the suite on Rust 1.85.
- Live ArduCopter SITL (`cargo test --test sitl_live -- --ignored`): 33 of 33
  checks.
- Physical Pixhawk 6C over USB, props off: 6 of 6 dangerous requests refused,
  `FENCE_ENABLE` unchanged on readback. Transcripts in `verification/`.
