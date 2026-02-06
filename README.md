# Orbital Ops Portal (GitHub Pages) — Fixed Build

Static, training-only web app for manual enumeration and vulnerability identification.
No server-side code. All "artifacts" are simulated in client-side JavaScript.

## Key fix in this build
`assets/js/app.js` and `assets/js/sim.js` now explicitly attach to `window.App` and `window.Sim`
so load-order checks and bootstrapping work reliably in GitHub Pages.

## Instructor rubric
- `instructor/rubric.html`
- Optional answer key passphrase (SHA-256 gated): `OOP-INSTR-2026`

## Reset
Students can reset local state by clearing site data / localStorage in the browser.
