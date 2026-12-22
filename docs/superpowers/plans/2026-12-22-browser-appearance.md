# Browser-local appearance controls implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans.
> Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a mobile-friendly account popover with browser-saved theme
(Light/Dark/System), derived primary colour choices and a Compact UI toggle.

**Architecture:** `static/theme.js` owns preference storage, pre-paint
application, system-theme resolution, accent palette derivation and a small
`window.opnrsAppearance` API. `templates/base.html` renders the account
trigger and popover controls. `static/app.js` wires popover accessibility and
control updates. `static/app.css` adds popover styling, density overrides
and responsive rules. No Rust server behavior changes.

**Tech Stack:** Askama, vanilla ES2020, CSS custom properties, Playwright,
Rust integration tests.

**Spec:** `docs/superpowers/specs/2026-12-22-browser-appearance-design.md`

## Global constraints

- No inline scripts, style attributes or event handlers (strict CSP).
- Browser localStorage only; no config or API mutation.
- Stored theme values remain `opnsense`, `opnsense-dark`; add `system`.
- Popover must fit a 375x812 viewport with no horizontal overflow.
- Default accent and standard density must preserve the existing visual
  tokens.

## Review focus

- User picks a very light or very dark custom accent: button text and links
  must stay readable in both light and dark themes.
- System theme is selected while the OS colour scheme changes: the resolved
  `data-theme` and derived accent tokens update without reload.
- Local storage is unavailable or contains invalid values: page still works
  with server default / default accent / standard density.
- Compact mode on a phone: no clipped account popover and touch targets stay
  usable.
- Menu keyboard behavior: Escape closes and restores focus; outside click
  closes.

---

### Task 1: Markup and static tests

**Files:**
- Modify: `crates/opnrs-web/templates/base.html`
- Modify: `crates/opnrs-web/tests/ui_pages.rs`, `crates/opnrs-web/tests/ui_forms.rs`
- Modify: `e2e/tests/02-dashboard-visual.spec.ts`, `e2e/tests/03-system.spec.ts`
- Create: `e2e/tests/23-appearance.spec.ts`

- [x] Step 1: update Rust expectations for `#account-toggle`,
  `#account-menu`, theme options, accent presets, `#density-compact`
  checkbox/switch, and removal of `#theme-toggle`; keep `theme.js` marker.
- [x] Step 2: update existing e2e theme tests to open the account menu
  and click the Light/Dark options, and `02` dark/mobile screenshots use the
  new control.
- [x] Step 3: add `23-appearance.spec.ts` covering popover visibility,
  theme Light/Dark/System with `page.emulateMedia({ colorScheme })`, accent
  preset + custom + reset persistence across reload, dark-theme contrast
  recomputation, density computed style and persistence, Escape/outside
  close, and 375px mobile viewport bounds.

### Task 2: Appearance bootstrap and palette

**Files:**
- Modify: `crates/opnrs-web/static/theme.js`

- [x] Read `opnrs.theme`, `opnrs.accent`, `opnrs.density`; resolve system
  theme; set `data-theme`, `data-theme-preference`, `data-density`.
- [x] Expose `window.opnrsAppearance` with `state()`, `setTheme()`,
  `setAccent()`, `setDensity()`, `resetAccent()`, `onChange()`, `PRESETS`,
  `DEFAULT_ACCENT`.
- [x] Implement hex validation, RGB/HSL helpers, relative luminance,
  contrast adjustment, and derived token application for light/dark.
- [x] Apply accent tokens before paint and react to `prefers-color-scheme`
  changes when preference is `system`.

### Task 3: Account popover behavior and UI

**Files:**
- Modify: `crates/opnrs-web/templates/base.html`
- Modify: `crates/opnrs-web/static/app.js`
- Modify: `crates/opnrs-web/static/app.css`

- [x] Render account trigger with role badge, popover sections for Theme,
  Primary colour (presets, custom picker, Reset), Interface size, Logout.
- [x] Wire open/close, ARIA expanded, Escape with focus restore, outside
  click, and appearance control changes through `opnrsAppearance`.
- [x] Style the popover with animation, accessible states, selected states
  and a responsive layout; remove old `.theme-toggle` / navbar logout rules.
- [x] Add compact density token and component overrides with phone-safe
  rules.

### Task 4: Docs and verification

**Files:**
- Modify: `docs/UI.md`

- [x] Document account popover, theme preference values, accent and density
  localStorage keys, presets and compact behavior.
- [x] Run `cargo test -p opnrs-web --test ui_pages --test ui_forms` and
  `cargo clippy -p opnrs-web --all-targets -- -D warnings`.
- [x] Build `opnrsd` and run `e2e/tests/23-appearance.spec.ts` plus updated
  specs; capture desktop/mobile screenshots and verify output.
