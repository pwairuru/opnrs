# Browser-local appearance controls

Date: 2026-12-22
Status: Approved in conversation; implement now.

## Intent and why

Operators want to personalise the OPNrs web interface without changing
server configuration or other users' sessions. The top-right role badge
becomes the account menu trigger, containing theme, primary colour,
interface size and Logout. All preferences live in browser `localStorage`
and apply before first paint. The design must stay usable on phones.

## Goals

- Move Theme and Logout into an account popover opened from the role badge.
- Support Light, Dark and System themes. System follows
  `prefers-color-scheme` changes live.
- Offer several primary colour presets, a custom colour picker and Reset.
  Derive readable hover, active, link, focus, soft, badge and chart tokens
  for both light and dark themes. Keep the logo and favicon as the fixed
  brand mark.
- Offer a Standard / Compact interface size switch. Compact reduces
  typography slightly and shrinks controls, table cells, panels, sidebar
  and navbar spacing while keeping text readable and phones touch-friendly.
- Persist all preferences per browser under `opnrs.theme`,
  `opnrs.accent` and `opnrs.density`. No server, API, config, revision or
  audit changes.
- Keep strict CSP: no inline scripts, style attributes or handlers.

## Approaches considered

1. Whole-page CSS zoom or transform: rejected because it blurs text,
   breaks fixed/sticky layout math and behaves inconsistently.
2. Separate sliders for every dimension and font size: rejected because
   combinations are hard to verify and rarely useful; browser zoom covers
   accessibility scaling.
3. Token-driven density switch plus derived accent palette from one colour:
   chosen. Standard keeps the current look; Compact overrides the shared
   CSS variables and selected component metrics. One JavaScript palette
   generator computes readable tokens for the resolved light or dark theme.

## Constraints

- Existing stored `opnrs.theme` values `opnsense` and `opnsense-dark`
  remain valid. `system` is added.
- `theme.js` remains synchronous before the stylesheet so there is no
  flash of default appearance. It exposes a small API for `app.js`.
- Existing theme and appearance controls are browser preferences, never
  configuration mutations.
- The account popover closes on Escape, outside click and after Logout is
  not clicked (navigation happens normally). Focus returns to the trigger
  on Escape.
- On small screens the popover stays inside the viewport, scrolls if
  needed and keeps 44px-equivalent touch targets for interactive controls.
  Compact mode does not reduce touch targets below 36px on coarse
  pointers.

## Decisions

- Account trigger displays the username/host and role badge. On narrow
  screens the username hides and the role badge plus chevron remain.
- Theme uses a three-option segmented control (Light, Dark, System) in the
  popover instead of a cycling icon. The standalone navbar sun/moon button
  is removed.
- Primary colours: six presets (OPNrs Orange `#C03E14`, Ocean Blue
  `#1F6FB2`, Forest `#2E7D4F`, Indigo `#4F46E5`, Plum `#8E3B8A`, Slate
  `#475569`), a native custom colour input, and Reset to default.
- The default accent leaves the existing CSS tokens untouched. Other
  accents set CSS custom properties through CSSOM, which strict CSP
  permits.
- Compact mode overrides tokens and component metrics under
  `html[data-density="compact"]`; the attribute is set before paint.
- The theme segmented control and density switch are always keyboard
  reachable and carry ARIA selected/checked state.
