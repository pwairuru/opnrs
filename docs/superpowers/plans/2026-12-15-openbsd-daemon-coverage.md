# OpenBSD Daemon Coverage Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add native OpenBSD support for all missing base daemons with unified IPv4/IPv6 interfaces,
live repeatable OpenBSD acceptance tests, service start/stop/restart controls, and a multi-VM test
lab guide.

**Architecture:** New typed service modules in `opnrs-services` are wired into `Config` and rendered
by the existing `routing` plugin (expanded) plus new `ipsec`, `relayd`, `npppd`, `nsd`, `inetd`,
`ifstated` plugins. New API/UI modules merge into existing routers. Live tests run real `opnrsd`
on the OpenBSD VM with full backup/restore around per-daemon configs.

**Tech Stack:** Rust 2021 workspace, Axum 0.8 + Askama, OpenBSD 8.0 base daemons, POSIX sh lab
scripts, Playwright headless E2E.

**Spec:** `docs/superpowers/specs/2026-12-15-openbsd-daemon-coverage-design.md`

**Execution mode:** Subagent-driven swarm (user explicitly requested many subagents). Build commands
MUST use `CARGO_BUILD_JOBS=2`; `.cargo/config.toml` jobs = 2; never `cargo clean`; do not run
concurrent heavy builds.

## Global Constraints

- OpenBSD 8.0 base daemons only; shell-free `CommandSpec` execution; strict validation and
  redaction of secrets; files 0600 for secrets.
- `rtadvd` is absent on OpenBSD 8.0; `rad` (existing plugin) is the replacement. Do not add a fake
  rtadvd daemon.
- Build threads: `CARGO_BUILD_JOBS=2` (and `.cargo/config.toml` `jobs = 2`).
- Live tests must preserve SSH on `em0` (pf rule allows port 22 first), back up/restore system
  files and service state, and be repeatable/documented.
- Do not disrupt `/home/wairuru/opnrs-live` demo process on port 8080 (uses old binary); leave it
  running until final restart if requested.
- No new third-party dependencies unless already in workspace lockfile.

## Review Focus

- Daemon configtest flags differ (`-n -f` vs `-n -c` vs `nsd-checkconf`/`nsd-checkzone`,
  `isakmpd` legacy); verify each against the VM before finalizing validators.
- Secret material in generated files (IPsec PSKs/certs, BGP passwords, npppd users/radius,
  WireGuard) must be redacted in API/UI/audit and preserved on placeholder round-trip.
- Service names from API/UI must be validated and shell-free; non-zero rcctl exits mapped to safe
  errors; CSRF/RBAC/audit preserved.
- Live test cleanup must always restore pf/rc.conf/sysctl/hostname and stop test daemons even on
  failure.
- IPv4/IPv6 paired daemons must start only configured family and reject invalid family-specific
  values.

---
