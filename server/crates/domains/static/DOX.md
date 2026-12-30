# Static, health, metrics and Assist (F22 + F20, #271)

`setjoin-static` owns public documents, website validation, health, metrics,
discovery and Assist logic. The gateway supplies routing, authentication
and HTTP headers through [surface](../../http-adapters/src/surface.rs),
[Assist](../../http-adapters/src/assist.rs) and
[translation](../../http-adapters/src/translate.rs).

## Routes

- Serve the public and full OpenAPI documents at `/api/openapi.{yaml,json}`
  and `/api/openapi.full.{yaml,json}`. Other assets include `/api/docs`,
  `/api/redoc.standalone.js`, `/api/logo.svg`, two `/api/fonts/` files,
  `/favicon.ico` and `/downloads/asset/{asset}`. `/downloads` and
  `/downloads/{platform}` accept GET and return 405 for HEAD.
- The English [API reader](src/redoc.html) renders the public YAML with
  the bundled Redoc script, logo and fonts. Keep vendor attribution local
  until the reader chooses to follow its link. Preserve operation anchors,
  examples and parameters. Name each format selector in its operation.
  While the mobile menu is open, align the selected group to the scroll
  origin so the reader keeps its operations expanded. Use the sticky header
  offset again when an operation opens and the article becomes active.
  Keyboard users can close mobile navigation with Escape and retain focus
  in the same selector when Redoc replaces it during a format change.
  Search uses rendered menu names, descriptions and endpoint paths.
  It reuses public operation anchors without a worker or a second fetch.
  Keep the existing gateway policy. Check local resources, keyboard
  navigation, clearing and focus in the [browser tests](../../../../webmail/e2e/csp.spec.ts).
- Update both formats and both audiences when retiring paths and schemas.
  [Asset tests](tests/units.rs) check the embedded documents. Run the
  `suite_static_misc` OpenAPI cases against the mounted listener as well.
- The listener serves `/health`, `/ready`, `/metrics`, `/api/cert-hint`,
  `/api/discover` and `/.well-known/` entries for Setjoin, autoconfig,
  CalDAV and CardDAV.
- POST routes are `/api/telemetry`, `/api/assist/complete`,
  `/api/assist/stream` and `/api/chat/messages/{id}/translate`.

The [gateway catch-all](../../../bins/setjoind/DOX.md#catch-all-mux-and-spa-416)
owns the SPA fallback and API mount.

The download index and Setjoin discovery document use
[HTTP wire JSON quoting](../../http-wire/DOX.md#errors-and-json-output).
Keep field order, omitted fields and the final LF. Autoconfig starts with
`<?xml version="1.0" encoding="UTF-8"?>`. Only domain values use HTML
template escaping, including numeric escapes for plus signs.

## Admission and output

The gateway resolves the configuration file and environment before serving
requests. The startup snapshot supplies the website, downloads, favicon
and autoconfig settings. DAV redirects follow their request-time flags.
With a redirect disabled, the root handler serves the configured SPA or 404.

Use console admission with `system.config` for the full OpenAPI documents.
Recheck active governed grants for signed admins and retain applicable
signed grants for other members. Denials write the console audit. Update
both JSON and YAML when the contract changes. Check headers, byte lengths
and SHA-256 digests of the documents served over HTTP.

`/metrics` checks `METRICS_TOKEN` or `METRICS_ALLOW_UNAUTHENTICATED`.
Traffic and runtime counters describe the current process. The identity
and work-queue gauges come from SQL. `/api/cert-hint` returns `none`.

## Assist and translation

Completion accepts one JSON object up to 1 MiB. Provide a nonempty
`messages` array of objects with `role` (`system`, `user` or `assistant`)
and nonempty `content`. `locale` and `context` are optional. Message content
and context together may use at most 512 KiB. Reject unknown or repeated
keys, invalid UTF-8 and trailing values before looking up a provider.
`POST /api/assist/stream` returns 401 for unauthenticated requests. After
member admission it returns 501 Not Implemented (`application/problem+json`)
before reading the body or contacting a provider. Use `POST /api/assist/complete`
for non-streaming requests. V311 retired `feature.assist`.

Translation checks the message ID and body, requires `targetLocale` (422
when empty) and verifies thread access for the authenticated user before
loading provider settings. When `feature.chat_compliance` is on,
`members::translate_egress` writes `translate.egress` through the
`chat_access_audit` reducer before sending text. Access and attribution
come from the verified actor and the selected message.

Both paths open EK01 values with `setjoin-config-secret` using
`identity.deployment_id` and the startup keyring, including retiring
versions. Plaintext is readable. A missing key or damaged envelope
returns 503 before provider contact. Provider responses are limited to 1 MiB.


## Webmail representations and catch-all (#416)

`website.rs` owns operator-build validation, representation negotiation and the
static cache policy. `WEBSITE_DIR` must contain a build-matched
`static-representations.v1.json` and `_app/version.json`. Every identity and
sidecar is hash/size verified before serving; undeclared files/sidecars,
symlinks, parent paths, duplicate identities, wrong build IDs and misbound or
non-saving sidecars refuse startup. Before reading the manifest, version,
identities or sidecars, check the root and each path component with
`symlink_metadata`. Require regular files. Keep the operator release tree
read-only for the lifetime of the site. Component checks and opens are
separate operations and assume no concurrent writers.

The gateway's `catchall.rs` and `catchall/static_file.rs` preserve the root/API
mux boundary, SPA fallback, asset misses, 307 clean/slash redirects and
bare mutation 308 aliases. The file responder streams at most 64 KiB per
read, selects identity/gzip/Brotli by encoding quality, forces identity for
Range, and preserves representation-specific SHA-256 ETags, Last-Modified,
HEAD, conditional requests, single and multipart ranges. Use the
[shared range parser](../../http-wire/DOX.md#responses) after evaluating
the selected representation's validators. The mounted responder uses
the original decoded request path for route-specific cache rules. SPA
fallback to `/index.html` drops long-lived cache rules. The existing
`/_app/immutable/` prefix policy remains in the mounted responder.

The public first-boot predicate is the global `COUNT(*) FROM users`: only
GET/HEAD `/` uses the aggregate to redirect to `/setup`; no identity row is
returned, and read failure serves the page normally. All other authenticated
reads take the verified user through the shared admission context. No catch-all
request writes application data, audit rows, state or notifications.

The gateway uses the validated startup directory for root requests and
`SurfaceRoute::fallback`. Its startup tests check listener settings and
refuse an invalid build.

## Stage B static asset guard

[`asset_guard::open`](src/asset_guard.rs) takes a loaded website, the original
URL path without a query, encoding preferences and range presence. It requires
an exact manifest identity. Reject empty or dot-prefixed components, controls,
backslashes, percent escapes, drive and device names, and ambiguous suffixes.
Reject links at the root, in parents and at the leaf, including Windows reparse
points and hidden entries. Apply the checks again to negotiated sidecars.

Stream the returned file handle with its coding and digest. The identity
extension determines `Content-Type` from a fixed list. Every success includes
`X-Content-Type-Options: nosniff`. Unknown types, direct sidecars and missing
files return `NotFound`. Unacceptable encodings return `NotAcceptable`.
The mounted gateway shares the path and type checks, retains direct gzip
support and supplies `nosniff` through HTTP wire. Stage B adds no route.

The guard grants one year (31,536,000 seconds) of immutable caching only
under `/_app/immutable/` for filenames with a final 8–64 digit hexadecimal
fingerprint or a mixed-case eight-character Rollup ID in SvelteKit output.
These names follow build conventions. The manifest separately verifies
file contents. HTML, JSON, web manifests, the service worker and unversioned
files under that prefix revalidate. Other assets cache for one hour.

## Device telemetry (#417)

With the feature off, return an empty 204. Otherwise read one complete
object up to 64 KiB with exact keys. Verify the device proof over the
inner `/telemetry` URI including the query. The shared verifier consumes a
deployment-wide nonce once. A legacy secret reseal is best effort and
precedes the HMAC comparison. After verification, admit at most ten
reports per device per hour in this process.

The [adapter](../../http-adapters/src/telemetry.rs) inserts one report
using the sealed `VerifiedDevice` identity and a worker pool from
`DB_WORKER_DSN`. Missing worker access fails the insert. Credential
migration, nonce consumption and the report write commit separately.
A failed insert does not restore a consumed nonce. Reports add no audit,
state bump or notification.

## Discovery and live health (#417)

`gateway::discovery` uses the system DNS resolver (Hickory) for SRV then MX,
with priority/weight ordering, a public-IP-only HTTPS dialer, verified TLS,
no redirects, five-second requests and a 64 KiB decoded document cap. Literal
IP targets, including URL-normalized numeric aliases, pass the same SSRF policy.
Successful results alone enter the five-minute, 1024-entry process cache;
expired entries are pruned and the earliest expiry is evicted at capacity.
No application rows, audit events or notifications are written by discovery.
The optional transport mapping is a test seam; main uses the system resolver.

The health gate reads history, updates its in-memory previous status and
dispatches webhooks separately. An OK-to-error transition raises
`system.health_alert` once. Failures of live SFU, egress or ASR probes
contribute to the aggregate 503 without generating a history alert.

## Verification

The `setjoin-static` library tests in [asset_guard.rs](src/asset_guard.rs)
cover path rejection, header and fingerprint boundaries, manifest admission,
negotiated files and Unix symlink replacement.

Run the affected `setjoind` test groups against a disposable database.

- [suite_static_misc](../../../bins/setjoind/tests/suite_static_misc.rs)
  covers configured assets and headers, range and cache behavior, API
  aliases, telemetry and credential rows, and real probe adapters.
  `static_assets` includes `assist_sealed_key`, `translate_sealed_key`
  and `assist_rejects_invalid_envelopes_before_provider_lookup`.
- [suite_misc](../../../bins/setjoind/tests/suite_misc.rs) includes
  `static_native`, `catchall_startup` and `authz_defer_recorded` for route
  coverage, startup, grant checks and denial effects.
- `suite_serial_platform` runs [static2_discovery](../../../bins/setjoind/tests/static2_discovery.rs)
  with DNS and certificate-verified HTTPS peers. Check SRV, MX, cache
  reuse and refusal of private targets before dialing.
- `suite_serial_drain` runs [health_alerts_recorded](../../../bins/setjoind/tests/health_alerts_recorded.rs)
  against the live listener. Check signed webhook payloads and durable
  delivery rows on a transition, a repeat and a failed live probe.
