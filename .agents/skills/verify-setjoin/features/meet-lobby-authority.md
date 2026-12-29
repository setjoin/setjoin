# Meet lobby authority

Exercises the full two-browser + guest LiveKit SFU authority flow: form login, room creation, join-by-link, lock/unlock, kick (ban) and refused rejoin, re-admit, guest knock/admit, sealed guest kick, and end-for-all terminal states.

## Sub-features

- `meet-join-media` authenticates A and B in isolated contexts with fake camera/mic and verifies PreJoin device state.
- `meet-kick-readmit` locks room, kicks B (`BZ186` refused rejoin), re-admits via roster, and confirms rejoin succeeds.
- `meet-guest-lobby` enables guest access, knocks as public guest G, admits from LobbyPanel, kicks guest (sealed `denied` state), and confirms fresh request works.
- `meet-end-for-all` terminates the meeting and verifies terminal ended views for A, B, and G.

## How to get to it (user POV)

- Host and attendee sign in via `/` (`Email`, `Password`, `Continue`), enter PreJoin (`Join`), and use the room roster/LobbyPanel controls. Guest visits the public invite link without cookies.

## Driving it with Playwright

Preconditions:

- Stack launched with `E2E_MEET_LIVE=1` (starts `livekit/livekit-server:v1.13.5` Docker container and enables `feature.meet` + `meet.guest_access`).
- `MEET_LIVE_UI=1`, `MEET_LIVE_UI_BASE`, and `MEET_LIVE_UI_DSN` exported.

- **Form login.** Clear cookies, goto `/`, fill `getByLabel('Email')` and `getByLabel('Password', { exact: true })`, click `getByRole('button', { name: 'Continue', exact: true })`, wait for `/(apps|inbox|mail)/`.
- **PreJoin.** Wait for `getByRole('button', { name: 'Join', exact: true })` and `getByTestId('prejoin-codec')` to finish probing, capture screenshot `${tag}-prejoin.png`, click `Join`.
- **Authority actions.** Drive lock/kick/re-admit/guest-admit/end-for-all via roster & LobbyPanel UI controls and confirm database `join_request` row state via `psql`.
- **Command.** From `webmail/`: `MEET_LIVE_UI=1 MEET_LIVE_UI_BASE=http://127.0.0.1:18080 MEET_LIVE_UI_DSN=postgres://mail:mail@127.0.0.1:5432/mailserver_vskill_e2e MEET_LIVE_UI_EVIDENCE="$EVIDENCE_DIR/meet" npx playwright test e2e/meet-live-ui.spec.ts --reporter=json >"$EVIDENCE_DIR/meet-live-ui.json"`.

## Gotchas

- **Gated:** requires Docker + `livekit/livekit-server:v1.13.5` and `E2E_MEET_LIVE=1`. Do not claim Meet coverage from an ordinary non-LiveKit run.
- Explicit `storageState: { cookies: [], origins: [] }` is required on A, B, and G contexts so the guest never inherits an authenticated employee session.
- Background blur button visibility depends on headless codec probe (`blurSupported=false` is an expected fallback).
