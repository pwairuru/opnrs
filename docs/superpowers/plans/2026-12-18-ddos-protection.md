# DDoS protection implementation plan

Spec: `docs/superpowers/specs/2026-12-18-ddos-protection-design.md`

## Tasks

1. Core `opnrs-pf` model, render, validation and tests.
2. Web UI/API for settings, rule editor, DDoS page, table flush and simulated
   executor support.
3. Live OpenBSD fixtures/scripts, headless Playwright spec and docs.
4. Integrate, run workspace tests/clippy, build and run headless Playwright.
5. Sync to OpenBSD 8.0 lab VM, build natively, run live DDoS physical tests.
6. Final review and fix wave.

Task 1 owns `crates/opnrs-pf/**`; task 2 owns `crates/opnrs-web/**` and
`crates/opnrs-plugins/src/builtin.rs`; task 3 owns `scripts/lab/live/**`,
`e2e/tests/21-ddos-protection.spec.ts` and docs. Dispatched in parallel with
those disjoint file boundaries.
