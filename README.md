# qontinui-host-agent

A standalone, versioned host agent for fleet machines that run CI runners but no
Qontinui runner.

**Status: pre-alpha — scaffold only.** There is no code here yet.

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

Nothing below exists yet. The design is being settled in the plan linked below.

- A Rust workspace with a collector crate, extracted later from the Qontinui
  runner's computer collector.
- One standalone binary, with release artifacts for Linux and Windows.
- Checksummed releases.
- An installer that reads the enrolment credential from a file only root (or
  SYSTEM) can read.

## Plan

[`2026-12-01-ci-only-hosts-report-capacity-and-load-to-coord-computers`](https://github.com/qontinui/qontinui-dev-notes/blob/main/plans/2026-12-01-ci-only-hosts-report-capacity-and-load-to-coord-computers.md)
in `qontinui-dev-notes`.

## License

[AGPL-3.0](LICENSE), like the other Qontinui repositories.
