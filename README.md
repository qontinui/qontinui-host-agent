# qontinui-host-agent

A standalone, versioned host agent for fleet machines that run CI runners but no
Qontinui runner.

**Status: pre-alpha.** The Rust workspace exists, with one placeholder crate
(`crates/host-collector`); the collector itself is not written yet.

## What it is for

Some fleet machines exist only to run self-hosted GitHub Actions runners. They do
not run the Qontinui runner, so coord's computer model has no record of their
hardware or load. This agent fills that gap.

Its first feature is to report to coord's `computers` model:

- machine capacity (CPU cores, memory, swap, disk),
- disk class (NVMe / SSD / HDD, or `unknown` when the OS does not say),
- load and pressure.

It authenticates with a CI-agent credential, not a device credential, through a
coord door built for that purpose.

## Planned shape

Only the workspace skeleton and CI exist so far. The design is being settled in
an internal plan (see below).

- A Rust workspace with a collector crate, extracted later from the Qontinui
  runner's computer collector.
- One standalone binary, with release artifacts for Linux and Windows.
- Checksummed releases.
- An installer that reads the enrolment credential from a file only root (or
  SYSTEM) can read.

## Building and CI

The toolchain is pinned in `rust-toolchain.toml`. CI (`.github/workflows/ci.yml`,
workflow name `qontinui CI`) runs, on Linux and on Windows:

```bash
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

It also runs the public-repository runner-exposure check against this
repository's workflows. The scripts under `scripts/` are verbatim copies from the
fleet's configuration repository; see `scripts/README.md`.

## Plan

The design lives in the maintainers' internal plan
`2026-12-01-ci-only-hosts-report-capacity-and-load-to-coord-computers`, which is
not public. This README will carry the design once code lands.

## License

[AGPL-3.0](LICENSE), like the Qontinui runner and core library.
