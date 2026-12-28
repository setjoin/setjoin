# asrbotd (Rust) — the Meet captions room bot (#356)

`setjoin-asrbot` is the canonical Rust `asrbotd` binary behind the unchanged systemd unit
`setjoin-asr-bot` (`ExecStart=<install>/bin/asrbotd`, env file `/etc/setjoin/asrbot.env` rendered by
`deploy/`). The authenticated `GET /readyz` switch observation probes the configured
`FUNASR_URL` with the same WebSocket and TLS settings as a recognition session. The bot returns
503 on handshake failure or after two seconds. The existing `/healthz` reports process liveness.

## Layout

- `src/control.rs`, `serve.rs` and `control_input.rs` implement the control API.
  Keep 307 redirects, 404, 405 with `Allow` and HEAD suppression. The bearer
  prefix is exact and token comparison is constant time. Start requires `room`
  and `token`. Stop requires `room`. Each command is one UTF-8 object up to
  8 KiB. Reject aliases, unknown fields, duplicates, positional arrays and
  trailers before touching room state. Return the control JSON error format.
  Status and caption JSON retain literal text. Preserve read, header and idle
  timeouts. On bind failure `main.rs` logs `"control server failed"` and exits 1 without logging
  `"asrbotd listening"` or `"shutting down"` (#211). The daemon installs the SIGTERM and
  SIGINT handlers before binding so an immediate stop on the listening socket drains normally.
- `src/registry.rs` — `RoomRegistry` (admission, capacity, cancel, compare-release; a stopping
  identity keeps its slot until the runner returns). `src/session.rs` — the real `RoomRunner`.
- [Stage B consent gate](src/consent_gate.rs) requires unanimous grants for one verified
  roster, owner, tenant, meeting, room, generation and purpose. Check each capture and
  delivery. Session revocation or consent loss cancels worker tokens immediately.
  The library guard leaves the running bot and feature switches unchanged.
- [Migrated recap preflight](src/recap_migration_wiring.rs) (#1194, #1197) takes
  host adapters for the [agent recap fence](../../crates/domains/agent/src/recap_ocr_fence.rs)
  and [split manifest guard](../../crates/domains/recording/DOX.md#split-migration-manifest-1197).
  Supply a trusted digest per cited recording. Authorize the full citation list,
  verify each split once and match the cited logical versions with holds clear.
  Keep the snapshot stable through delivery and recheck on retry. This library
  helper enables no daemon route or feature.
- `src/livekit.rs` and `src/lk_proto.rs` — a minimal LiveKit participant over `webrtc` 0.21
  (pure Rust, sans-io webrtc-rs) and in-tree `prost`/serde protocol types (`lk_proto.rs`,
  replacing `livekit-protocol` in `#449`): signalling protocol 17, dual peer connections, lazy
  publisher negotiation, data on the `_lossy` channel. `src/worker.rs` — per-track pipeline
  (RTP -> Opus -> energy VAD/F10 arbiter -> FunASR -> `cc` frames), admission gate, heartbeats,
  JWT redaction. `src/funasr.rs` — FunASR 2pass WebSocket client. `src/opus.rs` — decoder over
  `unsafe-libopus` (c2rust libopus; the only `unsafe` in the crate, no native library, so the
  glibc-floor and loong64 builds need no libopus).
- No DB or S3 credential; no token minting; never log transcripts, bearer tokens or JWTs.

## Peripheral contract

The LiveKit handshake uses `/rtc?version=2.18.1&protocol=17&&auto_subscribe=1&sdk=go&os=linux`,
`User-Agent: Go-http-client/1.1` and bearer authorization. FunASR and the diagnostic
`GET /rtc/validate` request gzip. A failed join logs the redacted validation error.
A stop during a join keeps the slot until the connection settles (at most five seconds),
then leaves the room. The bot answers a server Leave with a client Leave. A lost
signal socket or failed peer connection ends the session. Gateway reconciliation
owns the restart.

A caption received before connect completes waits up to four seconds for the
publisher (#472). A compile-time bound keeps that wait below
`RESULT_DRAIN_TIMEOUT` so an old final cannot follow the next stream's partials.
The accepting side of webrtc-rs exposes DCEP ordering but hides the retransmit limit.

## Verification

Run `cargo test --locked -p setjoin-asrbot -- --test-threads=1`. The
`control_oracle` target launches the compiled binary on loopback. Raw HTTP checks
cover routing and headers, body size and encoding, exact fields, admission,
release after connection failure, startup refusals and both shutdown signals.
The tests hold the signalling handshake open until explicitly released.

In `suite_misc`, `outbound_oracle` checks the actual process against the in-process
SFU and FunASR peers. It verifies handshake headers, signalling and channel order,
PCM frames, speaker identity, partial and final captions, reconnect, diagnostic
requests and bounded room drain. `funasr_client`, `room_session` and `wsdial_tls`
also exercise those public interfaces directly. The rollout gate still requires
a round trip with live LiveKit and FunASR services before enabling
`feature.meet_captions`.
