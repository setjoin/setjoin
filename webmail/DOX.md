<!-- Detailed DOX reference, moved from AGENTS.md on 2026-09-11. -->
This is a task-selected reference, not an always-loaded rail. Root and local
AGENTS.md govern agent workflows. Domain contracts below remain binding for their
scope; historical status is not permission to implement or enable flags.

# Webmail — AGENTS.md (DOX child)

The Rust gateway serves this static SvelteKit SPA for mail, calendar,
contacts, tasks, quarantine and platform administration. The client uses
JMAP over HTTP and WebSocket.

Parent: `/AGENTS.md`. Root rail: `/AGENTS.md`.

---

## 1. Purpose

Webmail owns the browser routes under `webmail/src/routes/`, including user
settings and the admin console. The UI sends mutations through the Rust
gateway's JMAP and REST APIs. Reducers own business logic.

---

## 2. Ownership

**This doc owns:** all SvelteKit routes, lib components, stores, JMAP client, i18n, design tokens, and the UI primitive library (`src/lib/components/ui/`).

**Does not own:** Rust gateway handlers, JMAP reducers, PL/pgSQL, auth server endpoints, or the middleware that enforces RBAC — those are in `server/AGENTS.md` and `sql/AGENTS.md`. Design token sources live in `docs/design/setjoin-design-system/` (working reference only; vendored copies are canonical).

---

## 3. Local Contracts

### Svelte 5 runes (all files)

- Every `.svelte` file opens with `<svelte:options runes={true} />`.
- Reactive state: `$state`, `$derived`, `$derived.by`, `$effect`.
- Event handlers: `onclick=` (not `on:click`). `bind:value` still valid.
- Legacy syntax (`on:click`, `$:`, `<slot />`) must not appear in any file.
- Stores from `.ts` files still use `$storeName` syntax.
- `onMount` / `onDestroy` from `svelte` are still valid.

### TypeScript

- `tsconfig.json` has `"strict": true`. All lib files are `.ts`; all pages use `<script lang="ts">`.
- JMAP domain types: `src/lib/types/jmap.ts`. Add types there before implementing client/store/page.
- Svelte/TypeScript changes require `npm run check` with **0 errors, 0 warnings**; pure documentation moves use content/link/budget checks.

### Accessibility

[Page titles](src/lib/nav/pageTitle.ts) identify the current route in the
active language. Keep user content and identifiers out of tab titles.
Booking confirmation owns the title when its receipt changes; if a component
boundary replaces that receipt, the fallback emits the route's localized
title. The loading view uses a named busy main landmark. The skip link moves
keyboard focus to the active content. Mount the shared toast host once in the
root layout.

On a coarse pointer or at widths through 767 CSS pixels, small buttons
(including legacy `.btn`, `.btn-sm` and `.btn--sm`), icon buttons and
independent links in identity, application, feature, MAM, task and trace
surfaces need a 44 by 44 CSS pixel target. The draft actions can wrap.
Keep the desktop fine-pointer size. Department, assignment, message trace,
certificate, MAM device/detail/policy and task list tables scroll within
their own labelled, keyboard-focusable regions. Keyboard focus stays
visible there. Named headers and row controls localize page selection,
select-all and row actions, with row checkboxes naming their row. The
named headers of [shared tables](src/lib/components/ui/DOX.md#feedback--data-display)
preserve page selection and distinguish row actions.

Every entry route owns one level-1 heading that survives loading, empty,
error and populated states. A route-owned `Card` becomes the page title
with `headingLevel={1}`; `/admin/offline` keeps its page H1 and uses H2
for the policy list, sync preview and pending-device queue. The identity
subpages own their H1 through the console; the legacy `/admin/identity`
root keeps its own H1 and renders the console at level 2. The inbox list
and empty state expose a hidden Mail H1 and hand the single H1 to the
opened message subject. Drive, Chat and Meet keep a hidden page heading; guest join promotes its form card title instead.
Do not skip heading levels between sections and cards.

- Prefer `<button>` over clickable `<div>`. If a `<div>` must be clickable, add `role="button" tabindex="0"` and a keypress handler.
- Never put `onclick` directly on `<li>` — wrap content in a `<div role="button">` inside the `<li>`.
- Every `<label>` needs a `for=` matching an `id` on its control.
- Keep a translated, visible label on native date and selection filters.
  Use the shared form styles in [app.css](src/app.css) with
  `sj-filter-field`. A placeholder or selected option does not identify
  the field after editing. Keep read-critical hints on the caption or
  secondary foreground. Use system selection colors and a separate
  focus outline in forced colors. Show security check results in words.
- Modal overlays handle `Escape`. Focus trap + return on close. The shared
  `$lib/actions/focusTrap` owns nesting with an active-trap stack: only the
  topmost trap may contain focus or handle Tab/Escape, and destroying it
  returns focus to the trap below (or the original trigger).

### Design system — setjoin flat/indigo

The active design language is the **setjoin design system**: flat, border-first, light-first, single indigo accent `#4A50D0` (`--indigo-600`), IBM Plex Sans/Mono type, Lucide icons at `strokeWidth={1.75}`.

- **Replaced** Liquid Glass (now design history): no backdrop-filter, no aurora wallpaper, no glass surfaces/classes, no Prism-era tokens, no emoji-as-icons. These are enforced as permanent regression guards by `src/lib/theme/tokens.test.ts` plus the M8 audit greps (see §6 Verification).
- Tokens in `src/lib/theme/`: `colors.css`, `typography.css`, `spacing.css`, `base.css`, `fonts.css`, `global.css`. **The design contract that ratifies these decisions is `webmail/DESIGN.md`** (flat-over-glass, indigo-only accent, the 4px grid, IBM Plex + Noto Sans SC, the dot+colour+icon status convention, the documented inline-style exceptions, and the token-only contract — now **extended to spacing**). When DESIGN.md and the code disagree, the code is the bug.
- **Contrast / AA:** small must-read text (input hint/error, form labels, captions, timestamps, counts, stat labels) uses **`--text-caption`** (`#696D7E` light / `#888D9E` dark — ≥4.5:1 on page+card in both themes), **not** `--text-tertiary` (`--gray-500`, 3.52:1 on page — below AA, reserved for decorative/large glyphs: carets, separators, watermarks). Small-text floor: error/hint copy + recovery labels render at `--text-sm` (13px)+, not `--text-xs`/`--text-2xs`. Links keep a legible visited state via `--link`/`--link-visited` (wired globally in `base.css`). Touch targets: dense 30px rows lift to ≥44px under `@media (pointer: coarse)` in `global.css` (desktop density untouched). All 8 tag hues define `bg`/`fg`/`dot` in **both** themes (a missing dark dot breaks `Tag.svelte`).
- Compat bridge: **deleted in M8**. All surfaces use canonical setjoin tokens directly; the legacy `compat.css` Liquid-Glass-name mapping no longer exists (`tokens.test.ts` guards its absence).
- Dark mode: `data-theme="dark"` on `<html>` (set by pre-paint inline script in `app.html`). No `prefers-color-scheme` CSS fallback. Drive via `dataset.theme`, not class toggling.
- **CSP (M9):** `svelte.config.js` `csp.mode:'hash'` emits a `<meta>` CSP whose `script-src` has **no `'unsafe-inline'`** — it auto-hashes SvelteKit's inline hydration bootstrap. A `<meta>` CSP only governs content **after** it, and SvelteKit injects it after `app.html`'s pre-paint theme `<script>`, so the meta hash-locks the bootstrap + anything the app injects at runtime (the XSS surface); the pre-paint theme script is **before** the meta and is governed only by the gateway header CSP (`mailserver/internal/middleware/security.go`, which keeps `script-src 'unsafe-inline'` — it can't track the per-build bootstrap hash). Do **not** add custom inline `<script>` after `%sveltekit.head%`: it would be CSP-blocked (no hash). `style-src` keeps `'unsafe-inline'` (inline `style=""` attributes are pervasive; hash mode covers `<style>` elements, not attributes). Guards: `src/lib/theme/csp.test.ts` (script-src never regains `'unsafe-inline'`) + `e2e/csp.spec.ts` (live Chromium: meta hash-locks script-src and the app still hydrates; run `npm run test:e2e:csp` after `npm run build`). **Meet B1 Task 16b delta (locked, triple-homed):** `script-src` additionally carries `'wasm-unsafe-eval'` in all three CSP homes (this meta CSP, the gateway header, Electron's `SESSION_CSP`) — background blur's WASM segmentation model (`@livekit/track-processors`/`@mediapipe/tasks-vision`) fails `WebAssembly.instantiate` under Chromium's CSP without it; the narrower directive permits only wasm compilation, never textual `eval`/`new Function`, so `'unsafe-inline'` stays banned. WASM + the `.tflite` segmentation model are self-hosted (never a CDN URL): `scripts/vendor-blur-assets.mjs` (wired into `predev`/`prebuild`) copies the fileset out of `@mediapipe/tasks-vision`'s own `node_modules` install and downloads the model with a hard-coded SHA-256 (mirrors `lib-livekit.sh`'s checksum pattern) into `static/meet/mediapipe/` — gitignored, regenerated at build time, never committed. **Meet B3 Task 9 (whiteboard): zero CSP delta, verified not assumed.** Excalidraw's canvas rendering needs no WASM/eval and its fonts are self-hosted under the existing `font-src 'self'` — build-artifact static analysis (grepped the built chunks) found no `eval`/`new Function`/`WebAssembly` usage anywhere in the Excalidraw payload. No triple-lock process needed; all three CSP homes are unchanged by this task.
- Density: `data-density="compact"` on `<html>` tightens `--row-height` 36→30px.
- Fonts are self-hosted. IBM Plex Sans/Mono own Latin UI and metadata. CJK uses
  an explicit operating-system stack first, followed by the distinct
  `Setjoin Noto SC Fallback` family. That fallback is generated as physical
  `unicode-range` shards from the pinned sources under `assets/fonts/source/`;
  the deployed `static/fonts/` tree must never contain or reference a monolithic
  Noto SC face. Supported system-font hosts therefore transfer zero bundled CJK
  bytes, while minimal hosts fetch only the ranges they render. No font CDN.
- Icons: `Icon.svelte` wraps `lucide-svelte`; default `strokeWidth={1.75}`. Status conveyed by 6–8px solid dots, not color alone.
- No emoji in product chrome. Sentence case for all UI strings. No exclamation marks.

### UI primitive library (`src/lib/components/ui/`)

28-component library (M1; Slider added in offline #1b; ConfirmDestructive added Chat A4a Task 12). Import from `$lib/components/ui`. Barrel: `src/lib/components/ui/index.ts`.

Token-only styling; scoped `<style>` blocks. Conventions: 32px default control height (26 sm / 40 lg), radii 3/4/6/10px, `--focus-ring` on `:focus-visible`, disabled = opacity 0.5.

Child doc: `src/lib/components/ui/AGENTS.md`.

### JMAP client pattern

When adding a new JMAP domain: type in `$lib/types/jmap.ts` → client helper in `$lib/jmap/client.ts` → store in `$lib/stores/{domain}.ts` → page in `src/routes/{domain}/+page.svelte`.

**Capabilities (c4):** `jmapCall` derives the `using` array from the method names via the ONE capability table in `client.ts` (`CAP_BY_PREFIX` / `usingFor`) — do NOT hand-build `using` arrays per call site (the pre-c4 per-family `*_CAPS` constants are gone; pass an explicit `capabilities` arg only for deliberate overrides). The table mirrors the server's method registry and is pinned by a vitest in `client.test.ts` that reads the server's method metadata (`server/bins/setjoind/data/jmap_methods.tsv`), so a server-side capability move fails the webmail suite until `usingFor` is updated in the same commit. Notable: `Identity/*` requires the submission capability; `Continuity/*` requires mail; `QuickStep/*`/`SavedSearch/*`/`EmailTemplate/*` require the vendor URN (`urn:setjoin:params:jmap:mail`); `EmailSubmission/*` also declares mail for `onSuccessUpdateEmail`.

**Per-call accountId override (#13 shared-mailbox use-surface):** `client.ts`'s `accountId` is a module-singleton (the caller's own primary mailbox, set by `loadSession()` from `session.primaryAccounts.mail` — NOT `Object.keys(session.accounts)[0]`, which iterates in ascending-numeric key order and silently picked a delegated mailbox once #13 added one with a smaller id). MAIL read helpers (`mailboxGet`/`emailQuery`/`emailGet`/`threadGet`/`searchSnippetGet`) accept trailing `MailReadOptions { accountId?, errorPolicy? }`; account selection is independent from method-envelope handling (`return-empty` preserves the historical read fallback, `throw` surfaces `accountNotFound`/`forbidden`). The legacy string/null override remains as a compatibility form for existing shared-mailbox callers and preserves their exact behavior during incremental migration. MAIL mutations keep their existing explicit account override and throwing contracts; PIM families (Calendar/Contacts/Tasks) remain personal. Auth teardown invokes `resetJmapAuthContext()` synchronously: it increments a module-local generation before clearing session/account discovery caches, and `loadSession()` may write them only when its captured generation still matches, so delayed prior-user discovery cannot restore stale identity state. `getAccountId()` preserves stale-cache fallback only for refresh failure within the same generation; it rethrows `JmapAuthGenerationError` after teardown so a prior-user continuation cannot borrow the next user's account or issue a follow-on mutation. `getDelegatedAccounts()` is the ONE identity enumeration — every session account other than `primaryAccounts.mail`, reading `accountCapabilities['urn:setjoin:params:jmap:mail'].delegateGrants` (the vendor block the gateway's `Session()` populates, `mailserver/internal/jmap/handler.go`) — consumed by `MailSidebar`'s mailbox switcher, `inbox/+page.svelte`'s `accountOverride`/`?mbx=` workspace switch, and `ComposeScreen`'s From Select shared rows.

### e2e suite

Spec-writing contract lives in **`e2e/AGENTS.md`** (tag routing, network-ACK persistence pattern, dedicated fixtures, strict API teardown, toast/hygiene subtleties); `admin-crud.spec.ts` is its reference implementation.

### API paths — everything under `/api`

Migrated admin modules share `adminEdgeClient` for `no-store` requests, the `/login` redirect and plain 403 access-denied messages. User offline requests use a separate client with redirects disabled and operation-specific errors.

Family 9 rule clients use the generated EdgeContract types. Personal and admin
toggles send only the enabled field. Personal rule lists retain recursive condition
programs for display and undo, and offer the flat editor for representable rules.
`replayRule` sends the current conditions and actions to the typed Edge endpoint.
See [personal rule preview](../docs/ref/RULES.md#preview-a-personal-rule).

All app JSON is served under **`/api/…`** (the gateway mounts its API mux there via StripPrefix; registrations in `main.go` keep root-relative literals). The SPA and the API can no longer collide: an old-path GET falls through to the SPA page, an old-path non-GET gets a one-release 308 to `/api/…`. Client rules: direct `fetch`/`httpRequest`/`typedFetch` literals start with `/api` (or a pinned prefix); `adminFetch` prepends `/api` itself (its `API_BASE` seam) so its callers keep `/admin/…` paths. The only root-served surfaces are the pinned prefixes in `scripts/api-pinned-prefixes.txt` (protocol, IdP-registered, links in sent mail, pre-auth bootstrap, ops probes) — `scripts/guards/check-api-namespace.sh` (run-guards manifest) enforces the pinned-file↔`main.go` sync, pinned-vs-SPA-page collisions, and that webmail source never fetches app JSON at a root path. The service worker is deny-by-default: only exact generated public-asset paths are cache-first; `/api/` and every pinned/user-derived request are network-only (`sw-strategy.ts`).

`/guest-invite/accept` is the pre-authenticated browser landing for the pinned
`/auth/guest-invite/accept` API. The root layout must keep `/guest-invite/*`
outside its logged-out redirect. The unauthenticated root container is the
viewport-height vertical scroll owner, so long localized disclosures and wrapped
addresses cannot strand the acceptance controls below an unscrollable app shell.
The page captures the token once, strips it
from browser history/address-bar state before rendering, displays only the
server-authored disclosure (the API localizes its built-in EN/ZH/DE copy from
the browser's `Accept-Language` and names `Content-Language`), and posts the in-memory token with explicit
disclosure acceptance and the chosen password. It never logs, displays,
persists, or synthesizes the raw credential. Successful activation returns the
user to the ordinary login flow, where mandatory TOTP enrollment remains
server-authoritative. Before enabling activation it also reads the public
`/auth/password-policy` contract and mirrors the configured length and character
rules in HTML constraints plus localized inline validation. A terminal token
rejection stays enumeration-safe and offers only sign-in; transient disclosure
or policy failures show a distinct retryable state without exposing the token.
Show the local expiration year, time and zone alongside the full server disclosure.
The consent label provides a separate 44 px target. Show the configured character
minimum, UTF-8 byte limit and active ASCII character requirements before typing.
The shared ceiling is 72 bytes. The service enforces history and common-password
checks and rejects oversized inputs before writing. If activation cannot be
verified, clear sensitive fields and offer sign-in or organizer contact without
replaying the submission. See the [acceptance cases](src/routes/guest-invite/accept/guest-invite-accept.test.ts).

The root login page uses the typed Edge client to load `GET /auth/oidc/providers`
without a login redirect. Each named provider gets one sign-in link. If discovery
fails, the password form remains available.

OIDC Provider login continuation is the one post-auth protocol hand-off the
root login page accepts. An anonymous `/auth/oidc/op/complete?id=…` request is
redirected to `/?continue=…`; `$lib/auth/oidcContinue.ts` allows only that exact
same-origin route with one non-empty, at-most-256-byte `id`, and the login page
performs a full browser navigation after password, passkey, CAPTCHA, TOTP, or
mandatory-enrollment completion. External URLs, scheme-relative URLs, hashes,
duplicate IDs, extra parameters, unrelated routes, and oversized values are
discarded, so this is not a general return-URL or open-redirect mechanism. The
root layout honors the same parser to avoid racing its default first-app
redirect against the login page.

Agent confirmation and OAuth authorization tasks use a separate, bounded return
mechanism (`$lib/auth/returnTo.ts`). `parseLoginReturnTo` accepts only
same-origin `/agent/confirm/<actionId>` (strict single segment
`[A-Za-z0-9_-]{1,128}`) and `/agent/oauth/authorize` paths/queries/hashes up to
4096 printable ASCII bytes and rejects external or protocol-relative URLs,
backslashes, credentials, control bytes, oversized values, unrelated routes and
any percent-encoded path byte/dot segment or separator (`%2e%2e`, `%2f`, `%5c`).
The root layout redirects anonymous agent-task visits to `/?returnTo=…` with
`replaceState`; after password, passkey, CAPTCHA, TOTP or enrollment completion
(and in the authenticated root-layout effect), the exact safe task is resumed
with `replaceState`. Navigation priority is `continue` > explicit `returnTo` >
SSO pending; a present but invalid `returnTo` renders `login.return_to_invalid`
telling the user to reopen the original link, is never navigated to, and clears
stale SSO state; a rejected or oversized anonymous agent-task redirect lands on
`/?returnInvalid=1` with the same notice, while non-agent protected routes still
redirect to `/`. OIDC/SAML provider links also remember a validated target in a
ten-minute single-use `sessionStorage` entry consumed by the authenticated
layout, so an SSO round-trip still returns to the task even when the full OAuth
query exceeds the server's 512-byte OIDC `return_to` cookie limit. The
discriminated `consumePendingLoginReturnToResult` reports absent (`none`),
valid (`ok`), and expired, malformed, missing or unsafe (`invalid`) entries; an
invalid entry is removed and the layout surfaces the localized
`login.return_to_invalid` warning instead of silently falling back. Pending
recovery applies only on the default post-SSO landing routes (`/` and `/apps`,
`/inbox`, `/chat`, or the first-enabled app root), never on an explicit agent-task deep link
(`/agent/confirm…`, `/agent/oauth/authorize…`) or another explicit route, which
clear the stale pending target instead of being hijacked. If persistence fails
and no inline fallback preserves the task (SAML always, or OIDC above 512
bytes), the login page shows the localized `login.sso_return_unavailable`
warning and blocks navigation instead of silently dropping the target; a
shorter OIDC target still proceeds through the inline `return_to`. The pending
entry is cleared on OIDC OP continuation, foreground non-SSO sign-in,
explicit/unsafe `returnTo`, logout, and is never consumed for guest sessions,
`/blocked`, `/security-event`, explicit agent-task routes, or routes carrying
`continue`/`returnTo`. The agent pages'
auth-required state uses the same safe login link and preserves the exact task;
its Sign In action clears local auth (anonymous + `authGeneration` bump) before
navigating so the authenticated layout cannot immediately redirect back.

### Public booking

Public booking and confirmation routes stay outside the authenticated app shell.
Use [the public client](src/lib/api/publicBooking.ts) with login redirects disabled.
Unknown and disabled pages have the same response. Keep the hidden website field
out of the tab order and accessibility tree.

[Local weeks](src/routes/book/window.ts) span seven browser calendar dates. Query
inclusive schedule-zone dates that cover those instants, then filter by local
start and distinguish repeated times by offset. Keep the range announcement
separate from the visible conflict alert. A read failure hides stale slots and
allows a retry. While a booking is in flight, lock its selection and form. An
unavailable slot releases the selection but retains answers on the same page.

The server acknowledges a pending email request with `ok` and `verificationSent`.
Only the verification step confirms the booking. Remove the link query from
history after capture. Both cancellation entry points require explicit review
before the POST. Confirmation requires `ok`, cancellation requires `cancelled`,
and an uncertain response offers a way to check the result without replaying
the write. See the [route cases](src/routes/book/booking.test.ts),
[receipt tests](src/lib/api/publicBooking.test.ts) and
[browser coverage](e2e/COVERAGE.md#booking-honesty-ledger).

### Booking availability

The [owner editor](src/routes/settings/booking/+page.svelte) uses the authenticated
[booking client](src/lib/api/booking.ts). New pages start in the browser zone.
Preserve the saved page zone and every existing window for each enabled weekday.
Name each start and end field by day. Reject incomplete, equal and reversed times
before saving. A list 404 means the feature is unavailable. A refused write keeps
the draft open. An uncertain result permits a read-only check and manual comparison
before further edits. A confirmed save followed by a failed refresh retries only
the list read. Keep the single save announcement separate from manual link
selection when the clipboard is unavailable. See the [editor tests](src/routes/settings/booking/page.test.ts)
and [client tests](src/lib/api/booking.test.ts).

### i18n

Custom framework at `src/lib/i18n/` (ICU plural/select, `Intl` wrappers). EN +
简体中文 are required; German is best-effort. Catalogs are dynamically imported:
the root `+layout.ts` resolves the persisted/browser locale and awaits exactly
one full active catalog before localized content mounts. `t()` remains
synchronous after that boundary. A live switch loads and validates the target,
then atomically commits catalog plus locale; failure keeps the old catalog,
route, form state, scroll, and focus. Do not restore the root-wide `{#key
$locale}` remount or eager imports of all three catalogs. `index.test.ts`
enforces en↔zh↔de key parity and import ownership. The service worker consumes
only `push.generated.ts`, a tiny generated push dictionary with parity tests;
it must not import browser catalogs or the i18n runtime. Hardcoded English
strings must be converted to keys as each surface is migrated. The
`formatDate`/`formatDateTime`/`formatNumber`/`formatRelativeTime` wrappers resolve
the active locale via `localeCode()` (`en`→`en-US`, `de`→`de-DE`,
`zh`→`zh-CN`); bespoke `Intl` call sites must also use `localeCode()`, never a
hardcoded locale. Reverse-key guards for Meet and Chat remain required.

In `formatDate`, a date string in `YYYY-MM-DD` form keeps its calendar day in
every time zone. Timestamps, Date objects and epoch milliseconds use the
viewer's local day. Check both cases with the i18n tests in UTC,
America/Los_Angeles and Asia/Shanghai.

### App/feature gating

All app visibility and feature-dependent UI derive from the per-user effective-capabilities object in `/.well-known/jmap` (global `feature.*` toggle ∧ per-user entitlement, computed server-side). The SPA reads this on login and shows only apps explicitly enabled by the session. Rail icons, app drawer tiles, and command-palette entries use that same list. Blocked app routes redirect to the first enabled app in navigation order, or to the launcher when none is enabled. The data API enforces access independently.

The unified admin feature registry may render `dengbao.sod_mode`, but mutations for
that key always use the dedicated `/api/admin/dengbao/sod-mode` endpoint. Its role
assignment preflight is authoritative; the generic feature endpoint intentionally
rejects the key so the separation-of-duty invariant cannot be bypassed.

### Web collaboration pilot (G04, #1152)

`src/lib/collab/pilotAllowlist.ts` models synthetic SP-A checks only. Each page,
direct request and subscription requires explicit enablement, separate SP-A approval
and one current user grant for the exact tenant and internal member. Groups and
guests confer no access. Only internal chat is in scope. Rechecking a fresh snapshot
signals session removal on expiry, revocation or account replacement and returns
minimal audit metadata. Live server enforcement, UI and device integration, session
teardown, audit persistence and isolated Teams comparison remain pending.

### Native bridge (C0)

`src/lib/native/` is the **only** place native-platform APIs are reached. One web build runs identically in a plain browser and the Electron desktop shell.

- **Rule:** call the facade (`getNative()`, `isNative()`, `hasCapability()` from `$lib/native`) — **never** touch `window.setjoinNative` directly. The facade feature-detects the shell-injected `window.setjoinNative` bridge and delegates to it when present, falling back to web-platform equivalents (`localStorage`-backed `secureStore`, Web Share / clipboard, `Notification`, `<input type=file>`, `window.open`) when absent.
- **Capability-gate** every native-only feature with `hasCapability('push' | 'biometric' | 'vault' | …)` before use — the web fallbacks advertise only the subset the browser can actually do (`secureStore`, `share`, `notify`, `pickFile`, `openExternal`); `push`/`biometric`/`vault` are native-only.
- **Contract stability:** the bridge interface (`SetjoinNativeBridge`) and `BRIDGE_VERSION` live in `src/lib/native/types.ts` — the boundary a shell implements. Any breaking change to the contract **must** increment `BRIDGE_VERSION`.
- **Files:** `types.ts` (contract + `NATIVE_CAPABILITIES` + `BRIDGE_VERSION`; exports `OfflineDbBridge` — the generic per-appKey SQLCipher bridge with typed `query<T>(): Promise<T[]>`; `DbBridge` is a deprecated alias), `fallbacks.ts` (web implementations; `db` is absent — `isOfflineAvailable()` requires bridge v2, `mailDb` and the db bridge), `index.ts` (facade), `sw-strategy.ts` (pure `chooseStrategy` cache-routing helper). All have colocated `*.test.ts`.
- **Service worker** (`src/service-worker.ts`, SvelteKit-auto-registered in
  production builds): an app-shell cache only with a deny-by-default request
  classifier. Only same-origin members of the generated critical-shell
  manifest may be installed; unknown routes and every JMAP/auth/API/blob/
  download/update/user-derived response are network-only and never written to
  CacheStorage. Candidate install validates the whole bounded manifest before
  promotion. `SETJOIN_ACTIVATE_CANDIDATE` and `SETJOIN_SHELL_MOUNTED` carry an
  exact build ID; the page coordinator activates only at a safe task boundary.
  A candidate may wait indefinitely at that boundary; its durable 15-second
  mount-acknowledgement clock starts only when the worker activates, survives
  worker termination, and fails closed on absent/rolled-back time evidence.
  Candidate plus current/previous acknowledged generations are explicit, and
  one bounded recovery attempt prevents reload loops. The worker persists the activation timestamp before claiming clients.
  Fetch, mount and timeout handlers serialize their state checks and writes.
  They release the queue before network requests or window navigation. The
  page acknowledges its painted build once per controller, even if control
  arrives after paint. A requested upgrade leaves the acknowledgement to the
  reloaded document. Expiry commits once and keeps a previously acknowledged
  shell available while the worker notifies controlled windows. A late public
  response cannot reopen a failed generation. [Lifecycle tests](src/service-worker.lifecycle.test.ts)
  exercise interrupted activation, stalled timers, storage failure and recovery.
  Offline user data remains
  owned by the encrypted/native or IndexedDB JMAP offline paths, never the shell
  cache.
- **Connectivity-aware attachment transfer (E3 foundation):**
  `src/lib/offline/attachmentTransfer.ts` is a pure, strict checkpoint/Range
  state machine. It persists no bearer or URL, appends only an exact contiguous
  identity-coded 206 with the strong SHA-256 ETag, discards ambiguous partials,
  preserves verified bytes across 401/403/409 reauthorization, purges an
  authorized 404/410, caps at 8 GiB, and promotes only after exact final size and
  SHA-256. The service worker must never shell-fallback or cache
  `/mail-attachment/*`. E4 platform adapters own network and sink effects.
- **Mailbox cache coordination (ARCH-032, #776).** The signed-in member layout registers the primary mailbox with the shared `SyncCoordinator` when the native mail database supports atomic batches and discovery supplies its device-bound policy. Browsers and delegated mailboxes use online stores. Wakeup, reconnect and explicit refresh use the same per-consumer single flight. Pages share 64 records, 2 MiB and a five-second deadline. Critical activity aborts optional requests. Scope revocation detaches the adapter and fences late writes before purging the native primary-mail cache.
- **Native pages and policy.** `offline/boot.ts` uses server-resolved background admission, automatic-network and attachment-prefetch limits independently. Missing cost evidence pauses an unmetered-only request. Policy notifications invalidate admission until device-bound discovery succeeds. The mail adapter commits a bounded metadata page and its cursor in one SQLCipher batch guarded by the durable job lease. A [window scan](src/lib/sync/webmail/adapters/offlineMail.ts) keeps its cutoff and original Email state until it applies the intervening changes. The attachment adapter resumes native SHA-256 blob writes in ranges of at most 256 KiB using a freshly authorized transfer token. Native scope purge covers bytes and metadata.
- **Settings.** The authorized admin editor owns the background switch, network ceiling and attachment ceiling. Preview uses the server-resolved user/device projection. Device settings keep requested and effective values separate, save through `PUT /api/user/offline/sync-preferences` and publish the acknowledged projection for the active account. Cache status follows the registered native cache. [Boot](src/lib/offline/boot.ts) publishes the [display flag](src/lib/offline/cacheActivity.svelte.ts) synchronously. The [status and settings UI](src/lib/offline/e5ui.svelte.ts) reads the same flag when its route loads.
- **Web Push (QoL #9).** The service worker dispatches by `type`. Mail supports
  Archive and Reply. Body-free chat notifications link to the exact channel
  and sequence. `handleNotificationClick` closes immediately and registers
  exactly one `waitUntil`. [Notification commands](src/lib/push/notificationCommand.ts)
  use injected fetch and client ports. For [Archive](#inbox-workflows-902),
  check same-origin discovery, exact JMAP methods and call IDs, and
  `notUpdated`. Confirmed success returns `archived` without navigation.
  On failure, try to focus the exact target. Navigate an existing inbox
  only with an explicit, non-sensitive `idleInbox: true` attestation.
  The production `WindowClient` adapter supplies none because the URL
  cannot identify an open composer. If focus fails, attempt `openWindow`
  once, preserving other work.
- Chat copy comes only from generated `push.generated.ts`. Locale startup
  and changes post the non-sensitive `SETJOIN_PUSH_LOCALE` signal. A fresh
  worker defaults to English. Subscription requires an explicit Settings
  action. Native OS push uses the separate `window.__setjoinPushAction`
  bridge. See [Chat delivery](../server/crates/worker-adapters/DOX.md#chat-delivery)
  and [SQL reducers](../sql/AGENTS.md).
- **PWA manifest:** `static/manifest.webmanifest` (installable: `standalone`, `start_url:/`, indigo `theme_color #4A50D0`); linked from `app.html` via a non-script `<link rel="manifest">` + `<meta name="theme-color">`. Icons `static/icon-192.png` / `static/icon-512.png` are referenced but **not yet committed** — placeholder follow-up (manifest test does not assert PNG bytes).

### Dependency policy

- For dependency changes, inspect `npm outdated` and `npm audit`; do not repeat them for unrelated phases or prose edits.
- Never `npm audit fix --force` or delete the lockfile to re-resolve everything. Update selected dependencies and their lockfile entries; preserve reproducibility and review the delta.
- Include the corresponding `package-lock.json` delta when dependency changes are committed; commits still require user authorization.

### Commit discipline

- Preserve experimental work with a task-owned snapshot or isolated worktree. Do not stage/commit/push without the user's request.
- Never `git checkout -- .` unless working tree is known disposable.

---

## 4. Features / Capabilities

### App shell (`src/routes/+layout.svelte`)

The signed-in shell starts one import for the [navigation drawer, command
palette, keyboard shortcuts and welcome tour](src/lib/components/shellOverlays.ts)
when it mounts. Public login skips the import. The rail, topbar, quick
commands and route render independently. If a dialog opens during loading,
it holds focus. Escape withdraws the request and restores the trigger. Open
only the latest outstanding dialog when the import resolves. On failure,
offer a local Retry without displaying the import error or losing the
trigger. Leaving the shell clears pending requests. Apply guest restrictions
when the views mount. See the [layout tests](src/routes/layout.test.ts).

The topbar uses the same [palette shortcut](src/lib/shortcuts/format.ts)
as the full registry. The shell and tour share one [pending request](src/lib/onboarding/request.svelte.ts).
The [quick command bar](src/lib/components/QuickCommandBar.svelte) opens its
drawer immediately and loads the [editor](src/lib/components/QuickCommandEditor.svelte)
inside it. The drawer owns focus and shortcut handling throughout loading,
retry and editing. The editor and the shell's loading and retry dialogs
[block single-key inbox shortcuts](src/lib/actions/blockDialogShortcuts.ts).
[Changing accounts](src/lib/components/QuickCommandBar.test.ts) retires
the editor even if its import is still pending.

The [view loaders](src/lib/components/deferredViews.ts) request each module
separately. [Error recovery](src/lib/components/ErrorFallback.svelte) renders
its heading and actions immediately. It requests the optional copy controls
only for allowed support details. If that import fails, the disclosure
still offers the same [safe reference](src/lib/components/ErrorFallback.test.ts)
as selectable text. Never expose raw errors or import URLs.

On an authenticated guest visit to exactly `/meet`, keep the requested link
while session discovery is pending. Mount the route child only when the existing
guest app list includes Meet. Denied or unresolved access after discovery uses
the ordinary guest fallback. This changes neither the anonymous lobby nor the
separate creation policy. See [layout cases](src/routes/layout.test.ts).

- **56px app rail**: logomark; app buttons (Mail/Calendar/Contacts/Tasks, 38×38, 18px Lucide icons, `--surface-selected` wash on active); admin icons (RBAC-gated, five consoles); theme toggle; settings gear; avatar/sign-out button.
- **App visibility gating**: rail, mobile drawer, launcher tiles, and command palette all render from the per-user effective-access list in `/.well-known/jmap`. A blocked app does not appear anywhere. Guest identity adds an independent, fail-closed shell projection: even while capabilities are absent, loading, or errored, a guest sees only the current guest-safe app set (Chat and, since G3, entitlement-backed Meet) plus theme/sign-out — never Settings, admin rows, mail/PIM navigation, compose surfaces, reminders, the welcome tour, or member palette actions. The backend remains authoritative; this client projection prevents fallback-capability flashes.
- **52px per-app topbar**: title, search (where relevant), contextual actions.
- **Responsive breakpoints**: `<768` — hamburger drawer (no rail, 44px touch rows, Escape/backdrop close, `role="dialog"`); `768–1279` — rail and two panes with folders in a drawer. At `≥1280`, folders stay visible in the three-pane view.
- **Draggable pane resizing** (SplitPane/Resizer): sidebar 200–320px, message list 280–560px, reading pane min 360px; persisted per user in localStorage; double-click resets; keyboard-accessible (`role="separator"`, arrow-key stepping). Used within the inbox three-pane layout (M3) and Chat's `ChatApp` — NOT in the top-level shell (see the removed side-dock note below).
- **Split-view side dock — REMOVED (whole-pipeline review UX #19).** M2 built `SideDock.svelte` as a generic right-hand split-view slot (an outer `SplitPane` wrapping the primary app in pane A and the dock in pane B), intended to later host a second app or the Assist panel. No later task ever wired a producer into its `children` snippet, and no UI anywhere (topbar, rail, command palette) ever called the layout's `openDock()` — it was dead from the day it shipped. Because `SplitPane`'s min widths (`minA=360`/`minB=320`) are satisfied on any normal desktop viewport, this was not merely inert: it rendered as a permanent ~40%-width empty panel (with a live, going-nowhere app-switcher `<select>` in its header) next to the primary app on every desktop load. Deleted entirely — `SideDock.svelte`, `SideDock.test.ts`, the outer `SplitPane` wrap, and the `dockOpen`/`dockApp`/`openDock`/`handleDockCollapse` state in `+layout.svelte`; the primary app now renders directly in `.sj-shell-body`. If a real split-view/multi-app-pane feature is wanted later, design its content producer FIRST (what mounts in pane B, and what UI opens it) — do not resurrect the empty-slot shape.
- **Primary-pane sizing is load-bearing.** `.sj-primary-pane` is the sole flex child of `.sj-shell-body` and must retain `flex: 1; min-width: 0`; without those declarations, percentage-width PIM shells collapse the pane to 0px while leaving their accessibility trees present, so Playwright resolves controls whose clicks actually land on the outer shell. The authenticated-route E2E loop asserts `#main-content` has non-zero width.
- **Container-driven responsive layouts**: each app still responds to its container width (not viewport) via `container-type: inline-size` on its own root, independent of the removed side-dock slot.
- [Application navigation](src/lib/nav/navConfig.ts) routes Auth admin to the existing Users page under /admin/users. Keep launcher, search and remediation links inside the current console grants. An admin console and its corresponding app have separate current states. Highlight only the most specific permitted sidebar item.
- On phones the global menu and [console menu](src/routes/admin/+layout.svelte) have separate buttons and focus traps. Each returns focus to its own trigger. Keep console names and the sign-out label visible. App counts must agree in the rail and drawer and must disappear with the entitlement.
- **AppRail** (`src/lib/components/AppRail.svelte`): 56px vertical nav rail (M2). Props: `enabledApps`, `activeApp`, `adminConsoles`, `theme`, `userName`, `userEmail`, `appBadges?`, `settingsBadge?`, `guest?`, `onNavigate`, `onToggleTheme?`, `onSignOut`. Hidden below 768px via CSS. The app list, console switcher, theme, settings and named sign-out action scroll together on short screens. `AdminConsoleId` type and `RAIL_APPS`/`RAIL_ADMIN` constants imported from `$lib/nav/navConfig`. Guest G3 intersects `enabledApps` with a client-side Chat+Meet allowlist and removes admin/Settings actions; Meet appears only from server-derived effective capability and creation remains hidden unless `guest.allowMeetCreate`. The Meet empty state uses join-only copy when creation is denied, so it never tells a constrained guest to start a meeting it cannot create. Drive stays absent until G4, and an older gateway with missing capabilities cannot expose the member rail through fallback defaults; theme/sign-out remain and `+layout.svelte` retains the matching fail-closed route allowlist. **Lazy rail unread badges (`src/lib/nav/railBadges.ts`, #700, #726):** `scheduleRailBadgeHydration` hydrates Approvals (`approvalsCount` via `/api/me/approvals`, excluded for guests), Chat (`chatStore.loadConversations` via `/api/chat/conversations`), and Agent pending confirmations (`agentPendingStore` via `GET /api/v1/agent/actions`, gated on `!guestSession && $effectiveCaps.agentAccess`) lazily via `requestIdleCallback` (`setTimeout` fallback) after authenticated shell readiness (`$sessionResolved || $jmapSession !== null`), strictly gated on capabilities, passing `loginRedirect: null`, silently swallowing background probe errors, and cancelling/aborting pending work on logout or unmount. `createAgentPendingSyncAdapter` (`$lib/sync/webmail/adapters/agentPending.ts`) connects `SyncCoordinator` `AgentPending` wakeups and reconnects to `agentPendingStore` and renders `settingsBadge` + `/settings/connected-agents` link/badge only when non-guest `$effectiveCaps.agentAccess` is true; `/settings/connected-agents` manages `AgentGrant` creation via `MfaReauthHandoff` (`agent.grant.create`, default read-only scopes, opt-in `allowDelegatedMailboxes`, one-time `sja_...` reveal fenced by `$authGeneration`), `Dialog`-confirmed revocation, pending-action review links to `/agent/confirm/:actionId`, and the read-only `agent_audit_log` viewer; `/agent/oauth/authorize` renders the OAuth 2.1 PKCE browser consent UI (`GET`/`POST /api/v1/agent/oauth/authorize` with `MfaReauthHandoff` `agent.grant.create` step-up).
- **Agent confirmation & OAuth authorization (`src/routes/agent/`)**: `/agent/confirm/:actionId` previews the immutable payload (mail/calendar/drive/chat targets first, with no raw payload or approval for unknown tools), grants, scope and payload digest before a decision. Both pages key requests and submissions by `authGeneration`+account identity with `AbortController` and view generations: identity changes, logout, unmount, or late responses cannot render, update, navigate, or submit the previous account's task; 401 is handled as page data (`auth_required`) with Sign In clearing local auth before navigation rather than a generic failure, and 409/404 re-read the current server state. Load errors separate `Retry` (refetch only) from direct navigation to the first enabled application, labelled for its destination. Confirmation decisions show localized status/receipt details for executed, rejected, executing, awaiting-org-approval, expired, cancelled and failed actions; a missing or invalid decision receipt, lost response, HTTP 502 or 504, or explicit 503 unknown-outcome response shows a localized "Result unknown" receipt, disables further approve/reject, and requires `Refresh status` to re-read the server before another decision, while other errors remain normal retryable submit errors. The consent page also renders a clear unknown-outcome receipt on an explicit 503 or lost submission response and disables approve/deny until the user checks Connected Agents or reopens the original link. It groups the eleven supported scopes (shared `$lib/agent/scopes`) into localized read / local-write / confirmation-action capabilities, keeps raw scope identifiers, leaves unknown scopes as raw ids only (wrapping badges on narrow screens), and identifies the client, redirect target and PKCE method. Both pages use a 480px single-column meta/action layout for long identifiers and actions at 320/390 widths. See `agent/confirm/[actionId]/page.test.ts`, `agent/oauth/authorize/page.test.ts`, and `$lib/agent/scopes.test.ts`.
- **GlobalDrawer** (`src/lib/components/GlobalDrawer.svelte`): mobile hamburger slide-out navigation drawer (M2). Props mirror `AppRail` plus `open: boolean` and `onClose: () => void`. Renders only when `open=true` (conditional mount). Has `role="dialog"` `aria-modal="true"` `tabindex="-1"` panel + backdrop. Full focus trap: `$effect` auto-focuses drawer on open, traps Tab/Shift+Tab within panel, handles Escape → `onClose()`, returns focus to trigger on close. `AdminConsoleId` type and nav constants imported from `$lib/nav/navConfig`. Rows: app list filtered by `enabledApps`; divider; admin rows when `adminConsoles` non-empty; optional theme row; settings; sign-out; user email footer. Guest navigation includes only the entitled Chat or Meet apps, optional theme and sign-out. Each row click calls `onNavigate(path)` then `onClose()`. Width `min(304px, 85vw)`; 44px touch rows; z-index 901 (backdrop 900).
- **AppTopbar** (`src/lib/components/AppTopbar.svelte`): 52px per-app topbar (M2). Props: `title`, `showBurger?` (boolean; renders hamburger `IconButton` when true — used below 1024px), `onBurger?`, `onCommandPalette?`, `onSearch?` (renders search input with 300ms debounce when provided), `searchPlaceholder?`, `actions?` (Snippet for right-side contextual actions). Height token `--topbar-height` (52px). Includes the `Search or jump to…` (`Cmd/Ctrl+K`) Command Palette trigger and `?` Keyboard Shortcuts dialog trigger (#699). Search field: max-width 560px, `--surface-sunken` background, focused state via `$state isFocused`. Border-bottom `1px solid var(--border-default)`.
- **CommandPalette & KeyboardShortcutsDialog** (`src/lib/components/CommandPalette.svelte`, `KeyboardShortcutsDialog.svelte`, `src/lib/shortcuts/registry.ts`, #699): localized `Cmd/Ctrl+K` command palette grouped by capability-gated categories (Mail/Navigation/Actions/Administration/Preferences), plus `?` keyboard shortcuts dialog rendered from the single-source `SHORTCUT_REGISTRY`. Guest identity ignores caller-supplied member commands as well as capability-derived defaults and exposes only guest-allowed navigation/actions, closing any custom-action bypass during absent/error capability states.
- **Error boundaries & `<ErrorFallback>`** (`src/routes/+error.svelte`, `src/lib/components/ErrorFallback.svelte`, `src/lib/errors.ts`, #695): root `+error.svelte` and `<svelte:boundary>` wrappers in `+layout.svelte` (main pane + compose windows), `inbox/+page.svelte` (reading pane), `calendar/+page.svelte`, `drive/DriveApp.svelte` / `VersionDrawer.svelte` / `chat/MessageAttachments.svelte` (file viewer), and `meet/MeetApp.svelte` (whiteboard) render `<ErrorFallback>` with localized `errors.*` copy, retry/return-to-Inbox actions, and copyable safe `x-request-id` / status / code diagnostics (`extractSafeErrorDetails`). Retrying a public or authenticated main-pane boundary, or the root error route, re-renders content in place and moves focus to the recovered main landmark (`#main-content, #main, main, [role="main"]`, or the first visible heading for a public boundary), adding `tabindex="-1"` when absent. Authenticated users who hit a public boundary failure on `/blocked` or `/security-event` keep the capability-aware recovery destination and localized label; unauthenticated users keep `/` and the sign-in label.
- **Root-mounted `<Toast>` & WCAG 1.4.13 `Tooltip`** (`#694`): `<Toast />` mounts once at root `+layout.svelte` with persistent `aria-live="polite"` / `aria-live="assertive"` (`role="alert"`) containers and `--sj-toast-left-inset`; `Tooltip.svelte` (`tooltipPosition.ts`) renders viewport-clamped `position: fixed` with 500ms hover / immediate focusin, 150ms hover-bridge grace, and immediate Escape/blur dismiss.
- **WelcomeTour** (`src/lib/components/WelcomeTour.svelte`): four-step first-run non-modal coachmark tour, mounted once in the authenticated member shell (`+layout.svelte`; never for guests). It renders a labelled `role="region"`, connector, and pointer-transparent target ring while the real application remains visible, focusable, and actionable—there is no scrim, cut-out, blocker, shell `inert`, modal role, or focus trap. `src/lib/onboarding/tour.svelte.ts` owns one per-shell `createTourRun()` controller plus the per-email seen flag (`localStorage` `sj-welcome-tour:{email}`); `host.ts` carries inbox readiness; `steps.ts` freezes the visible/enabled `apps`, `compose`, `search`, and optional `organize` anchors; `geometry.ts` owns visual-viewport placement. Auto-start waits for loaded inbox state or a bounded three-second degradation and does not move focus; replay from Settings → Appearance or the command palette may focus controls and restores its trigger. Product surfaces suspend/resume the run explicitly. **Anchoring convention:** keep `[data-tour="apps|compose|search|organize"]` on the visible rail/burger, the single responsive Compose action (desktop sidebar; tablet label; mobile icon), the inbox search wrapper, and the first `MailRow`. Organize points to the subject that opens a message. Resize moves the ring, connector and description to the newly visible control. The completion message names Show welcome tour in the command palette. Browser evidence is `e2e/welcome-tour.spec.ts` plus the 4-width × 2-locale × 2-theme matrix and 16 canonical pixel baselines in `e2e/welcome-tour.visual.spec.ts`.
- **TermsAcceptance** (`src/lib/components/TermsAcceptance.svelte`, CA-3b): scroll-gated end-user Terms-of-Use acceptance modal. Props `{pending: Tou[], onAllAccepted}`; steps the queue one doc at a time, enables Accept only after scroll-to-bottom (when `require_scroll`), POSTs `/terms/accept` per doc and logs out (`POST /auth/logout`) on decline; a polite live region announces queue advance + final acceptance. The pending list comes from authserver `GET /terms/pending`. **Built + tested (`TermsAcceptance.test.ts`) but not yet mounted in the authenticated shell** — client-side ToU enforcement is not wired; the server-side `require_terms` CA verb is the actual gate.
- **DeviceNotApprovedBanner** (`src/lib/components/DeviceNotApprovedBanner.svelte`, CA-2): thin `role="alert"` warning banner mounted once in the authenticated shell (`+layout.svelte`). Renders only when `lockedDown && !approved` (derives from `$effectiveCaps.deviceLockdown`). Warning-fg/bg palette; Lucide `ShieldAlert`; i18n key `device_lockdown.report_only_banner`. Purely informational — the hard block is the `/blocked` route.
- **RiskRemediation** (`src/lib/components/RiskRemediation.svelte`, CA-3b): full-screen fixed overlay (`z-index 1001`) mounted in the authenticated shell (`+layout.svelte`), activated when the runtime CA middleware returns a `require_risk_remediation` 403 response. Props: `signals[]`, `correlationId`, `onVerified`, `initialState` (test seam). States: `idle → loading → success → error → locked` (423 = too many attempts). POSTs `POST /auth/mfa/reauth`; on success calls `onVerified()` after 1.8 s delay. Trust copy contract: never says "high risk" or "suspicious" — maps `impossible_travel`/`failed_auth_velocity` signals to reassuring copy. "What clears this?" `aria-expanded` disclosure. Correlation-ID chip with clipboard copy. Focus-trapped via `focusTrap` action; `aria-live="polite"` announcer; `prefers-reduced-motion` guards all animations. Built + tested (`RiskRemediation.test.ts`).

#### Global navigation and admin menus (W03, #893)

The [pure TypeScript Stage-0 contract](src/lib/acceptance/webmail03NavMenu.ts)
and [synthetic tests](src/lib/acceptance/webmail03NavMenu.test.ts) keep rollout
OFF by default. Fixture grants, feature flags and entitlements determine visible
destinations, title keys and permitted badge reads. Supplied measurements and
focus records cover drawers, touch targets, headings, wide tables and Assist.

The [launcher](src/routes/apps/+page.svelte) selects the first console in rail order
with a permitted landing page, preferring the rail destination. It hides the
Admin tile if live consoles have no known permitted page. Without a live
console, the existing admin entry handles role activation.
The [admin layout](src/routes/admin/+layout.svelte) waits for member discovery
and requires an admin identity, the matching console and any declared page
permission before mounting a console page or Assist. The rail, global drawer,
command palette and switcher share the launcher's permitted destinations.
Denied links prefer a permitted page in the requested console, then the first
permitted console in rail order. With live consoles but no known destination,
a denied route returns to Apps. The selected console
follows the committed URL when a switch is cancelled. The global menu and Assist focus their triggers
before opening so touch activation also supports focus return. Assist presets
use the shared minimum touch size on narrow screens and coarse pointers.
See the [launcher](src/routes/apps/apps.test.ts), [shell](src/routes/layout.test.ts)
and [console](src/routes/admin/layout.test.ts) component tests. The synthetic
contract alone supplies no live authorization or browser evidence.

---

### Login (`src/routes/+page.svelte`)

- The login card uses `Input`, `Checkbox` and `Button`. Password sign-in, CAPTCHA, required password change, authenticator verification and first enrollment share one guarded submission path. Enter and the primary action apply the same checks. Pending submissions cannot repeat.
- The card identifies the current site, uses the theme wordmark and keeps the active step, help and error messages usable at narrow widths.
- Email edits debounce the domain hint by 500 ms. Edits, submit and unmount cancel outstanding work. Late responses cannot update the form. `/api/discover` may suggest a directory name format. Discovery cannot select the sign-in destination, change the submitted identifier or supply a link.
- Deployment branding belongs to the signed-in launcher. The optional legacy `/jmap/session` branding probe on the public page does not establish a session.
- **WebAuthn/passkey login**: "Use a passkey instead" triggers the real WebAuthn flow via `startWebAuthnLogin()` from `$lib/stores/auth`.
- Both one-time-code steps require six decimal digits after removing presentation spaces. Invalid input stays associated with its field. `verifyTOTP` handles the pending login. Enrollment also requires completed setup.
- **Mandatory first-login TOTP enrollment**: `MFAEnrollmentRequiredError` retains the server's five-minute MFA-pending token. The login card calls `/auth/totp/enroll/setup`, parses the standard `provisioning_uri` into a manual secret without changing the backend wire shape, accepts the first 6-digit code, and calls `/auth/totp/enroll/confirm`; success runs the same `checkAuth` path and enters `/apps`. The pending token never becomes an app session by itself. Possession scheme v7 §1.5.1: for a C1 passkey-holder the bare enroll/setup answers the typed 403 `reauth_required` (no password bootstrap grant exists) — the login card then offers the passkey step (`mfa.enroll_uv_*`), runs `provePossessionWebAuthn('bootstrap.totp.enroll', { mfaToken })` (Mode B admission, finish `{"granted": true}` mints the pending grant), and retries setup with the UNCHANGED token; `confirmTOTPEnrollment` presents the setup-issued `enrollment_id`. An `enrollGeneration` fence retires in-flight bootstrap responses when a new login attempt starts or the back link is used (§3.1 UX fence). `login.possession.test.ts` and `stores/auth.test.ts` pin the UI and client mapping.
- **Force-password-change flow**: detected on `ForcePasswordChangeError`; inline new/confirm password form within same card.
- **Remember device**: M1 `Checkbox` with `rememberDevice` state (default checked); passed to `login(email, password, rememberDevice)` which sends `remember_device` in POST body.
- **Token binding (CA-3a)** uses `feature.token_binding` (default off).
  The [Auth store](src/lib/stores/auth.ts) supplies the browser’s public
  `dpop_jwk` on password login and each completion request, including TOTP,
  push status and WebAuthn finish. [DPoP](src/lib/auth/dpop.ts) retains
  the non-extractable P-256 key in IndexedDB. [HTTP](src/lib/http.ts)
  signs bound requests with `htm`, `htu`, `iat`, `jti` and the access-token
  hash `ath`. Session-token recovery has a [separate admission rule](../server/crates/authz/DOX.md#auth-issuance-seams-350-351-352)
  for the missing hash. See the [proof tests](src/lib/auth/dpop.test.ts)
  and [HTTP tests](src/lib/http.test.ts).
- A CAPTCHA requires its current challenge and a nonblank answer. Back clears the answer. Only `rate_limited` and `tarpit_applied` can enter the server-directed countdown. Its expiry restores the form without resubmitting. Without a usable delay, Back restores the form. Lockout, spray and policy restrictions retain support guidance without a timer.
- The shell handles an authenticated visit to `/` through the permitted OIDC continuation or the first enabled app once discovery settles. The login card keeps `session_expired`, `session_revoked` and secure-account notices distinct. It only renders predefined localized messages.
- **i18n**: `t()` for all strings (EN/DE/ZH). New keys: `login.subtitle`, `login.continue`, `login.remember_device`, `login.checking`, `login.passkey_instead`, `login.forgot_password`, `login.footer_self_hosted`, `login.footer_data_local`, `mfa.totp_title`, `mfa.totp_subtitle`, `mfa.totp_placeholder`, `mfa.verifying`, `mfa.sign_in`, `login.threat.*`, `login.captcha_submit` (CAPTCHA "Submit answer" button — distinct from `login.submit`).
- **Agent task return**: a rejected `returnTo` query value, an anonymous rejected/oversized agent-task redirect (`?returnInvalid=1`), or an expired/malformed/missing pending SSO target (`consumePendingLoginReturnToResult` → `invalid`) shows the localized `login.return_to_invalid` notice and is ignored; the OIDC/SAML provider links capture a validated `/agent/confirm/…` or `/agent/oauth/authorize…` target for single-use SSO recovery. Pending recovery applies only on default post-SSO landing routes; explicit agent-task deep links and other routes clear the stale pending target without redirecting. It clears stale pending state when no explicit target or OIDC OP continuation applies, and warns with `login.sso_return_unavailable` before navigating when storage fails and no inline fallback exists; logout also clears it. See `$lib/auth/returnTo.test.ts`, `layout.test.ts`, and `login-return-to.test.ts`.
- Forgot password opens local account-support instructions. Opening or dismissing help sends no request. The Edge recovery operations are submission endpoints. This deployment exposes no verified browser page for them. `/recover` handles [deleted mail recovery](#deleted-mail-recovery).
- `/setup` displays localized readiness, local `mailctl bootstrap-admin` and `mailctl restore` guidance, and an explicit sample-address substitution. Operator secrets stay on the server. One mount owns the `/setup/status` request and two-second follow-up timer. Language changes update the copy without restarting the probe. Explicit `false` records an open setup. Explicit `true` or a 404 after that observed `false` returns to `/` by replacement. Initial 404, unavailable or malformed replies keep polling. Unmount cancels the request and timer.

#### AD login and session revocation (T06, #16)

The [pure Stage 0 contract](src/lib/mail/adSessionRevocationEvidence.ts) and
[synthetic cases](src/lib/mail/adSessionRevocationEvidence.test.ts) stay default OFF.
During an AD outage, fresh verification and AD-dependent renewal fail explicitly
without local password fallback. A read uses the same unexpired session and epoch.
For AD disablement and forced sign-out, measure discovery and propagation separately.
After the server confirms the epoch change, the first request on each selected
path must be denied for revocation before token expiry. Elapsed time to each
observed denial includes probe delay. Changed source fingerprints yield `STALE`.

Live verification remains pending on #2, an approved identity and session bridge,
a dedicated AD lab, server enforcement, UI and device runs, and isolated Exchange
comparison. Synthetic consistency grants no access or rollout approval.

---

### Inbox (`src/routes/inbox/+page.svelte`)

#### Mail session isolation (#989)

The personal Inbox retires rows, bodies and pending detail reads on each
switch between online, local and unavailable modes. An unlocked personal
lease permits a local start without discovery or Mailbox/get. Local reads
skip nudges and automatic mark-seen writes. A shared mailbox URL withdraws
the personal page before discovery, even on the first switch. Local FTS5
search quotes each whitespace-separated term as literal text. Reconnect
resumes discovery or reloads the list. The primary folder response supplies
a unique Inbox role ID stored under the lease origin, user and account.
A missing mapping or bridge fails the local read. Only the exact loaded row
under the same current personal lease can use that ID to queue Archive
without discovery. Keep the ID separate from the empty `mailboxIds`
map because the rest of the membership is unknown.
Local rows carry neither thread IDs nor read flags. An empty legacy index
cannot rule out undownloaded mail. Verify with `src/routes/inbox-all-mail.test.ts`
and `src/lib/offline/readpath.test.ts`. The [native A01 store](../clients/DOX.md#a01)
has separate owner-scoped bodies and coverage. The current renderer bridge
does not expose these or issue a cold-start license.

When shared mailboxes are available, the folder header and switcher identify
the primary or shared mailbox by address and JMAP account ID. Each button's
accessible name is the address. Its description gives the kind and ID.
A personal-only sidebar keeps the usual Compose position. Tab reaches each
button. Arrow keys, Home and
End move focus. Enter or Space activates the focused mailbox. A new login
uses the existing sign-out and sign-in flow. This covers the current
webmail session only. Outlook Classic profiles, PST/OST import and remote
session revocation are outside this contract.

`personalSession.endMailLogin` owns the login generation and cancellation
signal exposed by `offline/mailLogin.ts`. Retire discovery, Inbox, live
editors (including minimized windows), reminders and recipient history at
the start of teardown. Keep mail reads in `jmap/client.ts`'s `scopedReads`.
Check the login after account discovery and between dependent reads.
REST callers pass the login signal and a freshness check so a retired
401 or 403 cannot redirect or request remediation in the next login. A credential refresh alone preserves the login. Retain the existing
owner check for 401 recovery. Explicit logout purges the recovery snapshot.

Switching workspaces resets the folder, rows, thread, search and selection.
Check the captured workspace signal after awaits, including failures and
returns to the same ID. Under [V025](../sql/DOX.md#delegated-send-v017),
personal `Mailbox/get` includes delegated tags and reports `accountId` only
on the response. [mailboxGet](src/lib/jmap/client.ts) batches the first
[Mailbox/query](../sql/reducers/jmap_mailbox.sql) page with that read,
checks subsequent pages against the account and state, and keeps only IDs
from the selected account. A known delegated account already has a scoped
`Mailbox/get`. Keep its read-only and send-only folders too. The client
attaches the confirmed account ID to each returned row. Neither
`mayCreateChild` nor `maySubmit` identifies ownership. The server enforces access.

Compare the destination with every live draft's mailbox, including when
returning from another app. Save and close or discard conflicting drafts.
In a new message, an explicit From change keeps the text and reloads folder
IDs when the mailbox changes. It cancels the previous Sent folder lookup,
clears the per-message destination and resets advisory labels. A refused
[restriction](#mail-sensitivity) stays with the retained text until the
user explicitly selects an advisory label. Changing the destination cannot
authorize a draft write or submission. Login teardown clears both choices.
Personal aliases finish loading for the same
login across a From change. For on-behalf grants the indicator identifies
the delegated mailbox while submission uses the user's address.
The From token, mailbox ID and sender kind
distinguish overlapping addresses. Learned recipients belong to the signed-in
owner and selected mailbox. An alias within a mailbox shares its history.
See `stores/mailIsolation.test.ts` and `jmap/scopedReads.test.ts` for synthetic delayed reads and logout.

#### Independent online archive search (#1021)

[`onlineArchiveSearch.ts`](src/lib/mail/onlineArchiveSearch.ts) is a pure
[synthetic model](src/lib/mail/onlineArchiveSearch.test.ts). Online archive
requires a distinct mailbox linked to the member's primary. Neither the
Inbox Archive filter nor storage tiering qualifies. Search excludes foreign,
held, redacted and unreadable rows before matching, counting or producing
plain-text snippets. Cursors stay in memory and bind the scope, generation,
policy, revision and filter. Replace the whole page on revalidation so stale
or unavailable access clears hits, count and cursor. Restore eligibility
is advisory. Live discovery, server authorization, search, reading and restore,
UI and device revocation handling, and isolated Outlook Classic / Exchange
and native protocol comparisons remain pending.

#### Mail security checks (#982, A16)

[Security checks](src/lib/mail/securityChecks.ts) is a pure evaluator for
[synthetic metadata](src/lib/mail/securityChecks.test.ts). It returns frozen
decisions without message content or identifiers. Missing attachment evidence,
denied access, blocked scans, damaged parts and MIME conflicts withhold the
body. S/MIME, DKIM, DMARC and ARC verdicts stay separate. Sender warnings or
inconclusive authentication require manual consent before sending a receipt.
Requests, local refusal, delivery reports and reported display stay distinct.

Live server evidence and enforcement, UI and device wiring, and isolated
Outlook Classic comparisons with test certificates and attachment digests
remain pending. This helper performs no scanning, verification or delivery.

#### Webmail 12 Stage-0 acceptance (#902)

The [pure TypeScript model](src/lib/acceptance/webmail12MailOperations.ts)
and [synthetic tests](src/lib/acceptance/webmail12MailOperations.test.ts)
cover draft exit and stale receipts, Trash, navigation, saved searches,
sample layout measurements and notification archive. Location and snooze
each allow at most one tag. Archive removes location and preserves snooze
and ordinary labels. This contract stays default OFF and changes no runtime
permissions or behavior. Live server, UI and browser E2E verification remain
pending, including draft recovery, localization, layout and push actions.

#### Inbox workflows (#902)

For online Email/query paging (#977), a changed total or an ID repeated
within or across continuation pages restarts the list at offset zero even
if query state is missing. The first page displays each ID once and counts
all returned positions. Each reported state and total is compared with its
last known value since reset. A change restarts the list. An empty page
stops pagination. Without state, disjoint pages with equal totals can still
hide a skipped message. Closing or switching messages or starting a new
conversation read invalidates pending reads. Updating the same selected ID
keeps the read active. Thread/get must identify the requested thread and
include the selection. Email/get must include the selection and return only
requested members of that thread, each at most once. A mismatch shows the
selected message alone. See
[`InboxStore` tests](src/lib/stores/inboxStore.svelte.test.ts).

Below 1280 CSS pixels the current folder, tag or saved search opens a shared
`Drawer`. At 1280 and above `MailSidebar` remains in the split view. Selection
returns to the list. Switching accounts, folders or tags clears the old query,
saved-search label and work filter, so an explicitly chosen destination is never
overridden by an earlier `in:` scope and Trash keeps its `/recover` link. A
search typed while in All Mail keeps the All Mail scope: ordinary labels, dates
and keywords narrow it. Delegated mail keeps the existing four views and grant checks.
Saved searches, tags, All Mail and Scheduled use the flat list. Only the
unfiltered personal Scheduled view pages through `EmailSubmission/query`
and `EmailSubmission/get`. It clears pending searches and hides message
search, filters and sorting. Keep the folder drawer, saved searches and
cancellation available. Selecting a tag returns to All Mail. Require a
matching `messageId` and `cancelled: true` from `EmailSubmission/cancel`.
Reject a conflicting `accountId` if supplied. Suppress duplicate clicks
while cancellation is pending. After a valid receipt, refresh the list
and show [confirmation without Undo](src/routes/inbox-all-mail.test.ts).
On refusal or uncertainty, refresh without claiming success. Never resubmit
the message. Limit both refresh and feedback to the [originating login
and mailbox](src/lib/stores/emailActionStore.svelte.test.ts).

[Command palette](src/lib/components/CommandPalette.svelte) folder actions
clear the thread link and keep the current mailbox. Once its folders load,
apply the latest `folder` parameter, including on retry or same-page navigation.
Remove the command from the URL without replaying it on refresh. Ignore
unavailable destinations. Shared workspaces omit Starred and offer Compose
only for the current delegate with full access or a sending grant. A stale
or unresolved selection cannot open a personal composer. Omit Search mail
in Scheduled. Ignore consumed shortcuts and IME composition.

[Search previews](src/lib/search/searchIntent.ts) map `is:flagged` to
starred and accept binary size thresholds through 1 TiB (`1t` or `1tb`).
Quoted and unknown `is:` terms remain text. Quick filters follow the last
recognized condition for each field. A toggle removes equivalent spellings
such as `is:flagged` and `is:starred` together, preserving other terms,
apostrophes and quoted spacing. The online preview shows no matches only
for a confirmed current query with zero consumed positions and a zero or
missing total.

The empty list identifies Inbox, Drafts, a search or a shared work filter.
It reflects the last applied query while the next search is being typed.
Clear removes the relevant condition and returns focus to its controls.

The personal Save search dialog holds the original query and typed name.
Enter submits once. Cancel and Escape keep the query without submitting.
A rejected save leaves the name in place and Retry repeats that save.
A stale response cannot dismiss a later dialog in another mailbox.
The list response must match the request, account and saved search format.
If the refresh fails after a confirmed save, the current mailbox keeps
the confirmed row and existing entries without repeating the write.
Selecting a saved row reruns the recorded query in All Mail.
Each saved search has its own pending removal. Removing a filter never
deletes messages. An exact current-account response must confirm the
requested row. An older list result cannot bring back a deleted row. A
failed refresh keeps the confirmed changes and other entries until a new
read. Switching accounts or opening a delegated mailbox retires the
pending filter actions.

Move to Trash requires a single applicable Trash mailbox and the current
write grant. The reading pane omits the command in Trash, including a
message found by search that already carries Trash. A stale command or
shortcut does no work in that case. A confirmed move keeps other labels
and offers Undo. An offline queue entry or uncertain receipt cannot
produce a success toast or Undo. Server retention and recovery still
apply. This surface provides no permanent purge.

Notification Archive uses fresh `/.well-known/jmap` discovery and the
same-origin `/jmap` endpoint without redirects. Validate the primary
personal mail account, message, mailbox membership and exact JMAP replies.
Remove only the confirmed Inbox ID, preserving labels such as Archive.
Only an acknowledged update for that message or a verified absence of
Inbox membership counts as success. [Worker tests](src/lib/push/notificationCommand.test.ts)
cover HTTP 401 at discovery, read and write. Stop immediately even if the
body contains a matching receipt. Concurrent identical clicks share the
attempt and its single safe open or focus fallback. Only a later explicit
click starts fresh discovery. A thread-only notification opens the target
without a mail request.

[Compose](#compose-srclibcomponentscomposescreensvelte) protects unsaved
changes in each window. [Browser checks](e2e/DOX.md#inbox-and-draft-checks-902)
cover narrow screens, the tour and draft recovery.

The coordinator uses three components in `src/lib/components/mail/`.

- **`MailSidebar`** — 9 fixed kit views (Inbox/Starred/Snoozed/Scheduled/Drafts/Sent/**Archive** (A2)/All Mail/Trash), TAGS header with "+ new tag" inline Input + an 8-swatch hue picker (`TAG_COLORS`), user tag rows with hue dots + depth-indented tree via `buildTagTree`, a **Saved searches** section, and a primary Compose `Button`. **Label management:** each USER tag row has a hover/focus-revealed edit `IconButton` (Pencil) that opens an inline rename/recolor/delete form (name `Input` + the shared `colorSwatches` snippet + Save `Button` + Delete `IconButton`). `onNewTag(name, color)` → Mailbox/set create; `onUpdateTag(id, {name?, color?})` → Mailbox/set update (rename/recolor); `onDeleteTag(id)` → Mailbox/set destroy — all wired in `inbox/+page.svelte` through one shared `mailboxSet(args)` raw-JMAP caller. System tags render no manage affordance (the tree is `buildTagTree(userTags(...))`) and the reducer independently refuses system-tag recolor/destroy. The hue is stored as the enum name and rendered via the `--tag-{color}` token; manage labels use `inbox.manage.*` i18n keys. The Archive view lists messages with no `location`-group tag (archived = location tag stripped → All Mail). Count rules (kit §3): Inbox = unread badge, Snoozed = total badge, others none. **Saved-search folders:** the Saved searches section renders only when `savedSearches` is non-empty — a `Search`-icon `SidebarItem` per row with a hover/focus-revealed delete `IconButton`. Props `savedSearches` / `onSelectSaved(s)` / `onDeleteSaved(id)`; rows are named re-runnable queries created from the topbar "Save search" affordance (an `IconButton` opening a name dialog for a nonempty personal query). Selecting one calls `store.selectSavedSearch(s)` (sets `view='all'`, clears `tagFilter`, sets `rawSearch=s.query`) then the page's `handleSearch()` re-runs the whole `parseSearch`→`loadEmails` pipeline against the live index. Backed by JMAP `SavedSearch/{list,set,delete}` via `$lib/jmap/savedsearches.ts`; the `InboxStore` owns `savedSearches` + `loadSavedSearches`/`saveSearch(name)`/`deleteSavedSearch(id)`. The raw query string is stored verbatim and re-parsed at click time (never a resolved filter).
- **`MessageList`** — virtualized threaded/flat list shell (`virtualList.ts` prefix-sum layout + Svelte 5 `$derived` windowing) rendering only visible `MailRow` components, thread headers (Lucide `ChevronRight`/`ChevronDown`, NOT emoji), optional date/group headers (`groupByDate`), and expanded child rows plus overscan, alongside `ListSkeleton` (`loading.messages`) while loading, a localized `EmptyState` with a clear action for filtered results, and a load-more `Button` when `hasMore`. Supports compact/comfortable density (observing `<html data-density>` or explicit `density` prop), `ResizeObserver`-measured row heights with scroll-anchor preservation (no scroll jump on density switch, above-viewport measurement, or thread expand/collapse), keyboard navigation (`↑`/`↓`/`j`/`k`/`Home`/`End`/`PageUp`/`PageDown` keeping focus and selection synced via `scrollToIndex`, also exported), and WAI-ARIA 1.2 `role="grid"` + `aria-rowcount` / `role="row"` + `aria-rowindex` / `role="gridcell"` semantics. Native subject and thread buttons own one roving tab stop. Prefer fully visible rows, then partially visible rows if none fit. Keep sender profiles and quick actions independently reachable within that window. Exclude overscan rows from sequential keyboard navigation so Tab preserves the scroll position and Shift+Tab can return to the view picker. Arrow navigation starts at the focused row. Activating a row replaces the previous scroll target. Keep the focused control visible through remeasurement even in an oversized row. Manual scrolling or focusing another row releases the target. Expanded and collapsed headers announce Unread if any loaded list member has a false or missing `$seen`. The row handles swipe and tour targeting. In-app `/` focuses message search outside Scheduled. Takes a single **`actions: MessageListActions`** facade (candidate 7) grouping the per-row / per-thread callbacks (`onOpen`/`onArchive`/`onStar`/`onTrash`/`onToggleRead`/`onToggleThread`/`onMuteThread`/`onArchiveThread`/`onLoadMore`/`onCancelScheduled`/`onMoveFocus`); the individual callback props remain valid and are the fallback when `actions` is absent (the resolution layer prefers `actions.*`, then the prop, then a no-op for the always-wired ones). **Focused/Other split (V078):** when the page passes `onFocusTab` (plain Inbox view only), a two-tab header (`Tabs` primitive — `Focused` | `Other` with the Other-pile unread badge) renders pinned above the scroll; `focusTab`/`otherUnread`/`otherTagId` drive it. Each `MailRow` gets `isOther` (row's `mailboxIds` carry `otherTagId`) + `onMoveFocus`; the hover cluster shows an `ArrowLeftRight` "Move to Focused/Other" button (label flips on `isOther`). Row measurements publish once per microtask before paint. A newly mounted window can trigger a second pass. Pagination and sorting reuse heights only for the same message object and virtual key. Cache the thread header and first child separately. Remeasure on width or density changes. Loading a new mailbox, empty results and teardown retire pending measurements and observers.
- **`ReadingPane`** — kit toolbar (back `ArrowLeft` on mobile, Archive, Snooze with `SnoozePicker`, Trash, Mute, **Mark read/unread** `Mail`/`MailOpen` (A2 — rendered when `onToggleRead` given; toggles `$seen`), **Flag for follow-up** `Flag` (A2 — rendered when `onFollowUp` given; opens `FollowUpPicker` in a dropdown anchor, active when `email.flagDueAt` set), **Create task** `SquareCheck` (WAVE-5 — rendered when `onCreateTask` given; the coordinator creates a Task titled with the subject, linked to the message via `linkedMessageId`+`linkedMessageReceivedAt`), **Block sender** `ShieldBan` (A2 — rendered when `onBlockSender` given), **Recall** `Undo2` (A1 — shown only when `currentRole==='sent'` and `onRecall` given; fires the inbox coordinator's `recallEmail()` → `POST /messages/{id}/recall`), **Assist** `Sparkles` (feature.assist-gated Copilot — `$effectiveCaps.assist`; ONE `Menu` merging Summarize + Translate, WAVE-5 #7 — no sibling icons. Both call `assistComplete` and render a PLAIN-TEXT result panel above the subject, never `{@html}` — the LLM output is attacker-influenceable via the quoted body; Translate targets the current UI locale (no picker v1) and adds a "Show original" dismiss that mirrors the summary's `X`), spacer, **Print** `Printer` (WAVE-5 — opens a self-contained print window via `$lib/mail/printMessage`), Star), `clamp()` subject + a follow-up due chip when `email.flagDueAt` is set, breadcrumb tag chips with "+ tag" picker, a **conversation-view card stack** (see `MessageCard` below), a **Quick Steps bar** (`QuickStepsBar`, A2 — rendered above the reply box when `quickSteps` non-empty + `onApplyQuickStep` given), inline reply `Textarea` + Send `Button`. **Conversation-view depth:** the pane renders the whole thread as stacked collapsible `MessageCard`s via the optional **`emails: Email[]`** prop (oldest→newest; falls back to `[email]` for a single message). `email` stays the _context_ message — toolbar, subject, tag chips, follow-up, read-receipt, and the reply box act on it (what the coordinator's mutations target), normally the newest/clicked message; `emails` only drives the card stack. Expanded state (`expandedIds`) is seeded to the newest card and reseeds whenever the newest id changes (thread switch, or the cross-folder thread finishing its fetch), via the same track-last-id `$effect` pattern as the read-receipt prompt. **Read-on-expand (WAVE-5 #6):** that same seed-effect, plus `toggleCard`, fire the optional **`onMarkSeen(email)`** action for an unread card the instant it becomes expanded — the auto-expanded newest on thread-open, or an older card the user manually expands — never for a card that stays collapsed. The inbox page wires `onMarkSeen: (email) => setRead(true, email)`. Reply/Forward act on the context message (per-message reply is out of scope); delivery inspection is per-card. Preserves `ExternalSenderBanner` and (per card) `EmailAnnotations`, vote buttons, and the S/MIME badge. Takes a single **`actions: ReadingPaneActions`** facade (candidate 7) grouping all ~21 mutation/intent callbacks instead of passing each individually; the individual callback props remain valid and are the fallback when `actions` is absent (a `$derived` resolution layer prefers `actions.*`, then the prop, then a no-op for the always-rendered buttons). A button is still rendered only when its (resolved) callback is supplied — `onReplyAll`/`onToggleRead`/`onFollowUp`/`onCreateTask`/`onBlockSender`/`onApplyQuickStep`/`onRecall`/`onNotSpam` stay optional. **Read-receipt prompt (Track A privacy):** when an opened message requested a receipt, an `$effect` runs `resolveReceiptAction($lib/mail/readReceipt, policy, requested)` keyed on `email.id` — `always` auto-fires `onReadReceipt(true)`, `ask` shows a consent banner (Send / Don't send) that calls `onReadReceipt(consent)`, `never` does nothing. Props: `readReceiptPolicy` (default `'ask'`), `onReadReceipt(consent)`. The inbox coordinator owns the policy (fetched once from `/user/notification-preferences`) and POSTs the decision to `/auth/me/read-receipt`; the reducer is the hard server-side gate.
- **Shared-mailbox use-surface (#13, WAVE-5 tail):** workspace = `/inbox?mbx=<delegated mailbox id>`, deep-linkable, back = own mail. `MailSidebar`'s **mailbox switcher** (`sharedMailboxes: DelegatedAccount[]`, from `getDelegatedAccounts()`) renders only with ≥1 grant; clicking a row `goto`s the `?mbx=` workspace. **Three redundant context-guard signals** (binding design pin — never fewer): (1) the sidebar's `sj-mail-sidebar__shared-header` block (mailbox name + Shared badge + back-to-my-mail X), (2) the page's persistent `sj-inbox__shared-strip` above the list (name + permission level + a manual Refresh for message changes), (3) the compose From selector showing the delegated identity or the shared draft mailbox. `inbox/+page.svelte`'s `switchContext(mbx)` sets `InboxStore.accountOverride` (threaded as the trailing `acct` arg into every MAIL JMAP call — see client.ts's per-call override above) and collapses the sidebar to the 4 shared views (Inbox/Drafts/Sent/Trash) — personal-only features (Tags/Saved searches/Snoozed/Scheduled/Archive/All Mail/Newsletter bundles/Focused-Other) are hidden, not merely disabled. **DANGER STATES:** a read-only grant (no `send_as`/`send_on_behalf`/`full_access`) disables Compose + Reply/Reply-all/Forward + the inline-reply box with a tooltip (`MailSidebar`/`MessageCard`/`ReadingPane`'s `composeDisabled`/`composeDisabledReason` props) — DISABLED, never hidden; a live `ScopeRevoked` for the active shared mailbox purges the list and reading pane via `createInboxSyncAdapter`. The adapter sets `InboxStore.accessRevoked`. If the client misses the frame, a denied manual Refresh sets the same flag. The page then replaces the whole sidebar+list+reading body with a full-pane "access removed" `EmptyState` (never a toast-loop retry) — the only way back is `backToMyMail()` (`goto('/inbox')`). Delegated replies use the full composer to show the sender choice. MessageCard displays a distinct JMAP Sender alongside From. The shared mailbox policy selects the Sent copies. The [gateway DOX](../server/bins/setjoind/DOX.md) covers delegated account access, method permissions and attachment downloads. e2e: `e2e/shared-mailbox.spec.ts`.

**Mail components:**

- `src/lib/components/mail/MessageCard.svelte` — one message of a conversation, rendered as a collapsible card (Gmail/Outlook stacked-thread view). Collapsed = a one-line summary (avatar, sender, preview, date); expanded = the full sender block (Reply/Reply all/Forward + a "More actions" → Inspect-delivery menu), `EmailAnnotations`, vote buttons, body, and attachment chips — the same `sj-reading-body__*` markup/styles the single-message pane used, so selectors are preserved. **Owns its own body render:** per-message HTML sanitization (`renderEmailBodyHTML` — the shared cid-rewrite+`sanitizeHTML` helper, computed only when expanded), the remote-image (tracking-pixel) block state (`showRemoteImages` + `hasRemoteImages` + a per-sender `senderTrusted` override from `imageTrust.svelte.ts`), the `Show HTML`/plain-text toggle, `isMonoBody`, the can't-decrypt panel, and its own per-card `DeliveryPanel`. **GATING NOTE:** `htmlSplit`/`displayHTML` (below) and the remote-image banner are all keyed behind `email.bodyHTML` (or `htmlMode`) truthy before touching `sanitizedHTML` — reading that `$derived.by` unconditionally forces a `renderEmailBodyHTML` call even for a plain-text-only message (a real regression the WAVE-5 #6 build caught: it broke `inbox.test.ts`'s `$lib/sanitize` mock, which only stubs `sanitizeHTML`). **Remote-image per-sender trust (WAVE-5 #5):** the blocked-images banner (shown only in `htmlMode`) gains a second button, "Always load images from this sender" (`t('inbox.images_always')`) — `alwaysLoadFromSender()` POSTs the exact sender address to `imageTrust.add()` (V091 `user_image_allow`, EXACT-ADDRESS grain — never domain, ponytail's V1 domain-grain proposal was overridden by the WAVE-5 tail-program eng review) with an act-then-undo toast; the durable undo surface is `/settings/privacy`'s "Trusted senders" list. Allowlist membership only ungates the remote-image FETCH — `sanitizeHTML` always still runs. **Quoted-text collapse (WAVE-5 #6):** `$lib/mail/quoteSplit.ts`'s `splitQuotedHTML`/`splitQuotedText` split the (already-sanitized, post-cid-rewrite) body at the first top-level `<blockquote>`/`.gmail_quote`/`div[type=cite]`/bare "On … wrote:" boundary (html) or the trailing `> `-quote run (plain text); a REAL `<button>` pill ("Show/Hide quoted text") sits in the PARENT DOM below the `sandbox=""` iframe — the iframe never gets `allow-scripts`, so an in-body toggle button is not an option. Whole-body-quote and no-boundary both skip the pill. **Attachment preview (WAVE-5):** previewable chips (`isPreviewable` = `image/*` + `application/pdf`) render a `<button>` that opens a wide `Dialog` — image via `<img>`, PDF via a same-origin `<iframe sandbox="">` — both pointed at the inline URL (the chip URL WITHOUT the `?type=octet-stream` download override), with a plain Download link in the footer; non-previewable types stay the download `<a>`. **Sender people-pane (WAVE-5):** the sender avatar is split out of the collapse-toggle into its own `SenderCard` trigger (siblings, never nested). Props: `email`, `expanded`, `onToggle`, `accountId`, `onReply`/`onReplyAll?`/`onForward`/`onResend?`/`onVoteResponse?` (`onResend` is relayed to this card's `DeliveryPanel` — it renders the Resend button only when a recipient bounced). **Vote buttons wired:** the `X-Mailserver-Voting` options render as `sj-reading-body__vote-btn` buttons; clicking fires `onVoteResponse(option)`, threaded `MessageCard → ReadingPaneActions → inbox page` where `castVote()` opens an addressed reply using the verified message with `composeStore.opts.voteResponse=option` (the send reducer emits the CR/LF-sanitized `X-Mailserver-Vote-Response` header). A vote is just a reply carrying that header — no tally/results side (deferred backend). Stacked by `ReadingPane` from its `emails` prop.
- `src/lib/components/mail/SenderCard.svelte` (WAVE-5) — sender people-pane popover: an avatar trigger (`aria-haspopup="dialog"`) + an absolutely-positioned card with click-outside (ref-containment via `svelte:window`, not a popover lib). On open, looks the sender up: `contactQuery({text: email})` → `contactGet`, **exact-matches the lowercased email client-side** (contactQuery is substring ILIKE — exact-match avoids false dedup), else falls back to `galSearch(email)`. Renders `Avatar` + name + email + company/title, plus an **Add to contacts** button (`createContact({displayName, emails:[{type:'other', address}]})`) shown only when not already a personal contact. Read-only beyond the add. Tests: `SenderCard.test.ts`.

**A2 triage components:**

- `src/lib/components/FollowUpPicker.svelte` — due-date preset popover (Today 17:00 / Tomorrow 09:00 / This week = coming Friday 17:00 / Custom via `DateTimePicker`) + a "Remind me" `Switch` (default on; reminder fires at the due instant). Emits `onSelect({dueAt: Date, reminderAt: Date|null})`. Mounted in `ReadingPane`'s follow-up dropdown anchor. The reminder _firing_ is A6's `scan_due_reminders()`/`remind` handler — A2 only stores `messages.flag_due_at`/`flag_reminder_at`.
- `src/lib/components/QuickStepsBar.svelte` — renders the user's Quick Steps as a row of buttons; clicking emits `onApply(id)`; `applying` id disables its button. Mounted in `ReadingPane` above the reply box.
- `src/lib/components/mail/delivery/` — the **Delivery-path inspector** (bidirectional), opened from the `ReadingPane` overflow menu on any message. `DeliveryPanel.svelte` is a right-overlay dialog (verdict digest strip + Flow/Auth/Headers/Raw tabs, focus-trap) that branches on `trace.direction`: **inbound** → `InboundTimeline.svelte` (the `Received:`-chain hop stepper with per-hop latency bars + a "Setjoin received here" trust divider); **outbound** (Sent) → `OutboundTimeline.svelte` (a per-recipient delivery-status `<ol>` — `dot+colour+icon+WORD` status chips delivered=success/bounced=danger/deferred=warning/uncertain=warning/queued=info (per-recipient `sending` was dropped — it survives only on the overall digest), mono MX + SMTP code, expand-to-attempt-history, **auto-expands the first bounce**, problems-first order from the server, never `{@html}`) with a verdict-as-hero digest ("N of M delivered" + danger/warning pills), a Refresh control, and a retention-skew caption. **Resend after NDR:** when `onResend` is supplied AND `outboundVerdict.bounced > 0`, the outbound digest shows a **Resend** `Button` (`triage.resend`) beside Refresh; it fires the coordinator's `resendEmail()` → `openComposeInContext(resendPrefill(selectedSource))` — a **brand-new** compose seeded with the original recipients/subject (no Re:/Fwd:)/body, carrying **no id** (never an un-bounce of the immutable BZ012 queue row / its Message-ID). The Resend and Forward prefills in `inboxModel.ts` leave the body blank for restricted or encrypted mail. Both use `sanitizeHTML` with its default settings for other messages. If the HTML is missing or empty after sanitization, they escape the original plain text and convert CRLF, CR and LF to `<br>`. Only Forward falls back to the message preview. `onResend` threads page → `ReadingPaneActions` → `MessageCard` → `DeliveryPanel`. The inspector closes only when `onResend` returns `true` after opening a draft. At the three-draft limit, the inspector stays open. Original attachments are not re-attached (forward skips these too — out of scope). Fed by `GET /messages/{id}/trace` via `$lib/api/delivery`; types in `$lib/types/delivery.ts`. Honest claim: outbound says "Delivered to {MX}", never "read". Keep repeated recipients and attempt numbers in server order, keyed by occurrence. Show `uncertain` as held and unconfirmed. Show Unknown if address history or a settled or held queue contradicts a queued copy. Do the same for a deferred copy under a hold. Report missing history or time without inventing an attempt or timestamp. Localize labels in en/de/zh and retain unrecognized states verbatim. Tests in `*.test.ts` alongside.

**Supporting modules:**

- The online message list follows the IDs returned by `Email/query` even if `Email/get` returns another order. A message deleted between calls drops out. Pagination advances by the number of IDs in the query page.
- `src/lib/stores/inboxStore.svelte.ts` — `InboxStore` ($state rune class): the inbox's reactive state seam. Owns the ~24 inbox vars (`mailboxes`/`emails`/`threads`/`selectedEmail`/`threadEmails`/`view`/`tagFilter`/`rawSearch`/`viewMode`/`loading`/`loadingMore`/`error`/`currentPosition`/`totalEmails`/`hasMore`/`online`/`quarantineCount`/`mutedTagId`/`focusTab`/`mutating`/`scheduledMap`/`bundles`/`readReceiptPolicy`/`quickSteps`/`applyingQuickStep`/`savedSearches`/`sortProperty`/`sortAsc`), the list-sort control (`sortProperty`/`sortAsc` feed `loadEmails`'s `Email/query` sort — backend whitelist `receivedAt`/`sentAt`/`size`/`subject`/`from`, asc/desc + pinned-first applied server-side; `setSort(property, ascending)` persists to `localStorage` (`sj-inbox-sort`, validated on read) then reloads; the inbox topbar renders a `Select` + direction-toggle `IconButton` wired to it; group-by-date/sender DEFERRED), the saved-search folder actions (`loadSavedSearches`/`selectSavedSearch(s)`/`saveSearch(name)`/`deleteSavedSearch(id)` over `$lib/jmap/savedsearches.ts`), the `$derived` projections (`counts`/`selectedRole`/`flatForView`/`effectiveViewMode`/`threadList`/`otherTagId`/`otherUnread`), the Focused/Other split (V078): `focusTab` (`'focused'|'other'`, default `focused`) + `setFocusTab(tab)` (sets it, clears the selection, reloads); `otherTagId`/`otherUnread` derived from the `Other` system tag (by name, like the page derives `mutedTagId`) drive the tab badge; `loadEmails` passes `focusTab` into `computeListFilter` (applied only on the plain Inbox view), the list/view coordination (`loadEmails` — standard `Email/query` + the Scheduled `EmailSubmission` path; `selectView`/`selectTag`; `buildThreads`; **`loadThread(email)`** — conversation-view depth: fetches the full cross-folder thread (`Thread/get` + `Email/get` with `FULL_EMAIL_PROPS`), sorts oldest→newest into `threadEmails` for `ReadingPane`'s stacked `MessageCard`s (NOT reused from `threads`, which only holds the current page/view — missing older + Sent); race-guarded on the selected thread id, falls back to the single message on error; the page calls it from `openEmail` + deep-link restore, and clears `threadEmails` on close; `loadBundles`; `refreshMailboxes`; on the online path, when the parsed filter carries a `text` query it also calls `searchSnippetGet(filter, ids)` and attaches `searchSubject`/`searchPreview` (BM25 `<mark>` highlights) per email — best-effort, skipped offline / for non-text views; `MailRow` sanitizes then renders them), and **reconnect resync anchors (#222, #225):** push wakeups now route through `SyncCoordinator` + `createInboxSyncAdapter` (`sync/webmail/adapters/jmapOnline.ts`); the store keeps two anchors for the primary account, taken ONLY from a reset (first-page / full) load: the Email state from the list's own `Email/get` (`emailGetWithState`) and the Mailbox state (`mailboxState()`, read before the list so it can only lag it). A load-more page never advances the Email anchor (earlier pages were read at the older state), and an empty result or a Scheduled/offline/shared view clears both to unknown. After a socket reconnect `resyncAfterReconnect()` calls `Email/changes` from the Email anchor and re-reads the Mailbox state, reloading if either moved (or the Mailbox anchor is unknown), falling back to a reload on `cannotCalculateChanges` (typed `isJmapMethodError` guard) or no Email anchor; a push is skipped only when EVERY inbox type it names (`Email`, `Mailbox`) equals a known anchor (no double fetch after a resync; a Mailbox-only change still reloads), and a resync superseded by a newer load does nothing; shared message changes require manual Refresh, while scope revocation purges the active shared view immediately; the page wires `onAfterPushReload` for deep-link restore before the first read resolves, and a confirmed retry restores the link too. `loadEmails` rethrows non-abort failures so the page owns the user-facing error message. Pure helpers stay in `inboxModel.ts`. **Offline (Task 19):** standard email/query path checks connectivity and `offline.effectiveOffline` when disconnected or working offline and view=inbox/no-tag-filter, routes through `loadList`/`searchList` from `$lib/offline/readpath`and maps`ListRow[]`to minimal`Email[]`; online path unchanged; Scheduled/Snoozed remain online-only.
- `src/lib/stores/inboxModel.ts` — pure filter/semantics helpers consumed by `InboxStore`. `computeListFilter({view, tagFilter, mailboxes, searchFilter, focusTab?})` implements kit §4 precedence: search `tag:` operator wins over sidebar tag filter, which wins over view (except Trash); All Mail uses [the scoped `inAllMail` filter](../sql/DOX.md#all-mail-v010). Personal searches keep this scope for ordinary labels; a user tag named `Archive` (whose server role is derived from its name) still narrows as a label. An explicitly selected system location uses its own `inMailbox` filter. A guarded page whose count and IDs disagree is re-read once before it is called unconfirmed. The list stays flat and follows query order, total and position even when a message disappears before `Email/get`. Each page checks its account, response and current read generation. A disconnected or retired primary account clears the list and selection. Never substitute cached Inbox rows or move a personal All Mail link into a delegated workspace. Verify with `src/routes/inbox-all-mail.test.ts`. The `archive` view (A2) emits `inArchive: true` together with `inAllMail: true` (no `inMailbox`) — the server filters to messages with no `location`-group tag while the All Mail scope keeps quarantined mail (which also has no location tag) hidden. **Focused/Other split (V078):** the optional `focusTab` adds `filter.focus` (`'focused'` hides the Other pile, `'other'` shows only it) **only** on the plain Inbox view — `view==='inbox'` with no `tagFilter`, no search `tag:` (`searchFilter.inMailbox`), and no search operator; a search/tag/archive/other view is left un-split (so `Other` mail stays findable). Omitting `focusTab` adds nothing (keeps the plain-view tests unchanged). `computeCounts`' `SYSTEM_NAMES` excludes `Other` (surfaced via the list tabs, never as a sidebar count) alongside `Snoozed`/`Scheduled`/`Muted`. `resolveViewMailbox(view, mailboxes)` maps the sidebar views to mailbox roles or names (`archive`→null, like `all`). See [reply addressing](#reply-addressing) for `replyRecipients` and `replyAllRecipients`. `selectionFromUrl(threadList, threadId)` returns the first email of the deep-linked thread. `computeCounts(mailboxes)` derives the sidebar badges; `isMonoBody(email)` flags machine-generated mail.
- `src/lib/stores/calendarActionStore.svelte.ts` — `CalendarActionStore` ($state rune class): the calendar's mutation seam (c12), mirroring EmailActionStore's shape. Typed `CalendarAction` union (`create`/`update`/`delete`/`rsvp`/`dragCommit`/`applyScope`/`cancelScope`) behind one `dispatch(action)`; rollback-on-failure only — deliberately NO undo surface. `dragCommit` on a recurring event stashes patch+snapshot and returns `{scopeRequired:true}` when no pending recurring drag scope (`scopePending?.dragPatch` / `#applyingScopeDrag`) is active (the view opens the scope dialog), or defensively rolls back via `patchEventTimes` and resolves `null` when one is active (edit-form and delete prompts leave recurring drags unblocked); `delete` on a recurring event (the `delete` action carries the full event, not just an id — mirroring `dragCommit` — so the store can inspect `recurrenceRule`) likewise stashes and asks scope, an override row (no `recurrenceRule`) deletes directly. `ScopePending.intent` (`'edit' | 'delete'`) drives `applyScope`'s branch: edit-intent resolves `dragPatch ?? eventData()` as before; delete-intent calls `updateOccurrence(..., {excluded:true})` for `this`/`following` or `deleteEvent` for `series` (`retired-docs:superpowers/plans/archive/2026-07-08-recurring-event-occurrence-edit.md`). `applyScope` takes `eventData` as a THUNK (`dragPatch ?? eventData()` — lazy because the drag path's form may never open). Preserves the three dragSnapshot rollback paths (including guarded overlapping/reverse-order settlement reconciliation via `rolledBackStart`/`rolledBackEnd` and `isDragBusy(...)` across reloads/recurring scope+reload), the pre-drag recurrence-id keying (`snap.start`, never the moved instant), and consumes stores/calendar.ts's throwing `assertSetApplied`. Host seam: `CalendarActionHost` (`reload`/`patchEventTimes`). Tested in `calendarActionStore.svelte.test.ts` (all rollback paths + the named pre-drag test + the delete-scope/intent branches + `isDragBusy`/overlapping drag tests). `CalendarApp.svelte`'s scope `<Dialog>` is intent-aware: `calendar.scope.deleteTitle`/`deletePrompt` (en/de/zh) + `danger`-variant buttons when `scopeIntent === 'delete'`.
- `src/lib/stores/calendarEvents.svelte.ts` — `CalendarEventsStore` rune class (module singleton `calendarEvents`) replacing the old `events` writable bag: stores `events` as `$state.raw` to preserve item object identity, tracks monotonic `dataVersion` and per-object `WeakMap` `occurrenceToken(ev)` (excluding `mergeShared`), `load(start,end)` with a monotonic load-token guard (stale responses dropped; `reset()` invalidates in-flight), `reload()`, guarded `patchEventTimes` (checking `expectedVersion`/`expectedStart`/`expectedEnd`/`occurrenceToken`), and `mergeShared`. Tested in `calendarEvents.svelte.test.ts`.
- `src/lib/stores/emailActionStore.svelte.ts` — `EmailActionStore` ($state rune class): the inbox's **mutation/intent seam** (candidate 7). Owns the ~14 reading-pane / message-list mutations as a typed **`EmailAction`** union (`archive`/`trash`/`snooze`/`mute`/`focus`/`star`/`toggleTag`/`setRead`/`followUp`/`blockSender`/`notSpam`/`applyQuickStep`/`recall`/`sendReply`/`cancelScheduled`) behind one async **`dispatch(action) → DispatchResult`**. `focus` (Focused/Other split, V078) optimistically toggles the `Other` tag on the row's `mailboxIds` — via `host.otherTagId` — then POSTs `setMessageFocus(id, focused)` (`POST /messages/{id}/focus`, which also learns a per-sender override) and reloads, reverting the optimistic patch on failure. Undoable mutations (archive/trash/snooze/mute/toggleTag-removal/blockSender) return a **`Snapshot`** (`archived` holds the removed location and affected IDs for both Archive actions, `threadPatch` holds memberships for mute, and `prevMailboxIds` holds prior memberships for other single-message actions); `recall` returns `{recall}`, `sendReply` returns `{reply}`. Queued edits return `pendingEdit`. The page's `undo(snapshot)` replays the inverse `emailSet`. State lives in the `InboxStore`, reached through the small **`ActionHost`** interface (so the two stores stay decoupled and the action store is unit-testable against a plain host object). Optimistic mutations (`star`/`setRead`/`toggleTag`) roll back and **rethrow** on write failure so the page owns the error banner. The page builds two `$derived` facades (`readingActions`/`messageListActions`) from these dispatch calls + its toast/undo glue and passes each as a single `actions`prop. Tested in`emailActionStore.svelte.test.ts`.
- `src/lib/stores/searchQuery.ts` — `parseSearch(raw, mailboxes)` parses Gmail/Outlook-style operators into JMAP `Email/query` filter conditions (all backend-supported by `jmap_email_query`; no reducer change): `tag:`/`in:`/`label:<name>`→`inMailbox`, `from:`/`to:`/`cc:`/`bcc:`/`subject:<v>` substring, `has:attachment`, `is:unread|read|starred|flagged|draft|answered`→`hasKeyword`, `before:`/`after:`/`older(_than):`/`newer(_than):<date|Nd>`→receivedAt bounds, `larger:`/`smaller:`/`size:<5M>`→`minSize`/`maxSize` (1024-based bytes), and bare words + `"quoted phrase"`→`text` FTS. Last duplicate wins; unknown `key:value` kept as text. `computeListFilter` (inboxModel.ts) forwards every present key. Follow-ups: negation `-op`, `OR`/boolean, autocomplete chips, offline-search-path operators.
- [Tag helpers](src/lib/stores/tagHelpers.ts) use `tagType` when available, otherwise the role and rename/delete rights, to distinguish user labels from system locations. Keep user labels named Archive in the sidebar, picker, chips, counts and message memberships. Append a localized tag marker when a label matches a translated view name in the sidebar or folder heading.

**Architecture:** two stores, instantiated once in `+page.svelte`. **`InboxStore`** owns the inbox's reactive state, the `$derived` projections, and list/view/reconnect coordination (push wakeups flow through `SyncCoordinator` + `createInboxSyncAdapter`). **`EmailActionStore`** (constructed with the `InboxStore` as its `ActionHost`) owns the ~13 reading-pane / message-list JMAP **mutations** behind a typed `dispatch()→Snapshot` seam. The page is a thin coordinator: it instantiates both stores, binds the template to `store.*`, and keeps only the **toast/undo copy** (thin wrappers that call `actionStore.dispatch` then `showToast` with an `onAction` that replays `actionStore.undo(snapshot)`), the **compose hand-offs** (reply/replyAll/forward/scheduleReply → `composeStore`), the read-receipt/quarantine/quick-steps loads, the deep-link/keyboard glue, and the two `$derived` action facades (`readingActions`/`messageListActions`) it hands to the children. The page passes the first visible member to the action store. Mute uses the loaded thread, while Archive resolves membership across folders. The three child components (`MailSidebar`/`MessageList`/`ReadingPane`) stay presentational, receiving data + an `actions` facade via props and emitting intent.

**Filter precedence** (kit §4, implemented in `computeListFilter`):

1. Selecting a view or sidebar tag is an explicit destination: the page clears the previous query, saved-search label and work filter before loading it, so an earlier `in:` scope cannot override the chosen view or hide Trash's `/recover` link. Running a saved search instead sets `view='all'` and its recorded query.
2. Within one load, a search `tag:`/`in:`/`label:` operator (`searchFilter.inMailbox`) wins over the sidebar tag filter and view. In All Mail, an explicit system location (Inbox/Sent/Drafts/Trash/Spam/Junk) replaces the All Mail scope with its own `inMailbox`. Ordinary labels — including a user tag named `Archive`, whose `role` is derived from its name and whose `mayRename`/`mayDelete` identify it as a user tag — keep `inAllMail: true` and narrow it, as do text, date, keyword and size operators.
3. Sidebar tag filter wins over the view, but never overrides Trash.
4. The unfiltered Scheduled view uses submissions. For message queries, filter Starred by keyword and resolve Snoozed by name and Inbox, Sent, Drafts and Trash by role. `view==='all'` with no explicit destination emits `inAllMail: true`; the `archive` view emits `inArchive: true` (tag absence) together with `inAllMail: true`, not a mailbox, so quarantined mail — which has no location tag — stays hidden exactly as in All Mail.
5. Bare text and `from:` fragments are AND-merged.

**A2 triage actions** (`inbox/+page.svelte`): `replyAllTo()` (Reply All — opens compose with To/Cc from `replyAllRecipients`, `a` shortcut), `setRead(read, email?)` (Mark read/unread — optimistic `$seen` patch with rollback, refreshes mailbox counts; `i`/`u` shortcuts; wired to `ReadingPane.onToggleRead` + each `MailRow` hover-cluster toggle threaded through `MessageList.onToggleRead`), `setFollowUp(sel)` (writes `flagDueAt`/`flagReminderAt` + `$flagged` via `Email/set` — A6 fires the reminder), `applyQuickStepTo(id)` (`QuickStep/apply` → reload + plain confirmation toast, no undo), `blockSender(email?)` (moves to Spam with Undo — a single triage action, not a rule; hidden in the Spam/Junk view). Quick Steps are loaded once on mount via `listQuickSteps()`.

For online and newly queued edits, Mark read or unread sends only `$seen`.
Star sends only `$flagged`. Follow-up sends `$flagged` with its due and
reminder times. Replay uses the stored patch unchanged. Keep the selected
object when read and flag edits overlap. Apply optimistic read and star
changes across loaded copies of that ID. On failure, restore each copy’s
prior values only where the optimistic fields still match. Apply confirmed
changes to current copies and in-flight reads. A failed count refresh
cannot undo a confirmed read.

**Act-then-undo toasts** (kit §8): Archive → "Conversation archived", Trash → "Conversation moved to Trash", Snooze → "Snoozed until …", Remove tag → "Tag removed", Mute → "Conversation muted — replies skip your inbox", Block sender → "Sender blocked" (A2). For confirmed changes, the page passes the `Snapshot` from `actionStore.dispatch(...)` to `actionStore.undo(snapshot)` through the toast's Undo action. Snooze Undo restores the prior memberships.

Single-message Archive clears only `mailboxIds/<location>` with `null`.
No location means no write. Reject ambiguous locations. After an exact
online receipt, refresh the list. Equal nonempty `oldState` and `newState`
suppress Undo. A queued edit offers no Undo. For both Archive actions,
Undo sets the removed path to `true` once in the original workspace,
preserving snooze and intervening label edits. Restoring the original
location replaces any newer exclusive location.

Thread Archive requires one initiating system location and a matching
`Thread/get` with distinct IDs including every visible member. Verify every
`Email/get` batch, including off-page members, before writing. A missing,
duplicate or wrong-thread row stops the action. Remove only that location
from matching members. Read, write and undo in batches of up to 128. Offer
one Undo only after all updates are confirmed.
A queued batch or incomplete receipt cannot produce an Undo.
See [action tests](src/lib/stores/emailActionStore.svelte.test.ts).

**Deep links (S13):** Selecting a thread calls `goto(\`/inbox?t=${threadId}\`)`; `$page.url.searchParams.get('t')`is read on mount, after a confirmed retry and after WS reloads to restore selection via`selectionFromUrl` (the reload hook is installed even when the first read fails). Closing the reading pane (`onBack`) navigates to `/inbox`(clears`t`).

**Newsletter bundles:** `NewsletterBundle.svelte` (grouped-row treatment by `List-Id`); wired to server-side B5 `Email/bundles` backend method (backend-wave2). Per-user opt-out via settings.

**Keyboard shortcuts** (`src/lib/hooks/useKeyboard.svelte.ts`):
`c` compose · `r` reply · `a` reply-all · `f` forward · `e` archive · `#` delete · `s` star · `z` snooze/undo · `i` mark read · `u` mark unread · `j`/`k` next/prev · `/` search outside Scheduled · `Ctrl+K` command palette.

The page shortcuts `j` and `k` follow the active work filter without
wrapping. If a refresh leaves no visible selection, `j` opens the first
visible conversation and `k` does nothing.

#### Reply addressing

Use a full `Email/get` for the selected message and thread. Reuse a verified
card or await the pending pane read. A list row or fallback card cannot prove
Reply-To is absent. Discard a late result after a selection, mailbox, login,
discovery or grant change. Keep known sensitivity restrictions and refuse
ciphertext. A nudge verifies its own message and thread. A follow-up on
sent mail addresses the nudge's counterpart.

[Reply](src/lib/stores/inboxModel.ts) uses all distinct Reply-To addresses
in order, falling back to From only for missing or blank Reply-To. Exclude
the actor and supplied shared addresses case-insensitively. Reply All adds
remaining To and Cc recipients to Cc, promoting the first if the original
destination was self. Reject ambiguous addresses, more than 1,000 recipients
or an empty To. Votes open an addressed editor without sending.

Personal inline Send uses the same recipients for the `Email/set` draft
and `EmailSubmission/set` envelope. The five-second Cancel action follows the
accepted reply in its original mailbox through `actionStore.cancelReply`.

**Schedule send** opens a new full composer without submitting.
Transfer the untrimmed text as authored plain text and guard it as an edit.
Clear the inline field only after the returned session ID identifies a new
active editor with matching source, mailbox and text and the inline revision
is unchanged. A full dock, failed read or intervening edit keeps the text.
See [pane cases](src/lib/components/mail/ReadingPane.test.ts) and
[inbox cases](src/routes/inbox.test.ts).

---

### Cross-terminal notifications and accessibility (#984)

[A18](src/lib/mail/notificationA11yMatrix.ts) defines pure synthetic checks
for reading, sending and meeting responses in zh/en/de on Windows, macOS,
Web, iOS and Android. Record keyboard completion and exit, focus, localized
announcements, reflow at 200% zoom, reduced motion and contrast separately
from visual and spoken previews, duplicate delivery, reconnect and click
access. Missing observations stay pending. Lock or sharing uncertainty
requires redaction. Do Not Disturb suppresses the alert.

No server, UI, service worker or native device wiring changes here. Live
delivery, second-terminal replay, revocation and the isolated Outlook Classic
and Windows screen reader comparison remain pending. Keep sample digests,
builds, role, locale, region, settings, steps and redacted reference and
candidate results with the eventual review. Unexplained differences cannot pass.

### Deleted mail recovery

The personal Trash view links to `/recover`. The link stays out of delegated
workspaces, search and tag results. The protected layout waits for authentication
on direct visits and refreshes. Anonymous users return to sign-in. Members
without a mailbox go to `/apps`. Keep credential recovery and draft recovery
separate from this route.

- The [page](src/routes/recover/+page.svelte) requests fresh discovery through
  [the JMAP client](src/lib/jmap/client.ts) at `/.well-known/jmap`. Match the
  signed-in user and personal primary. Use that explicit account on every
  method, even when the shared client cache or a lower-numbered delegated
  mailbox suggests a different account. Retire previews of pending actions,
  selections, messages and receipts when the owner or mailbox changes.
- `Email/deletedQuery` uses `limit` 100 and zero-based `position`. Validate the
  response method, call ID, account, range and ordered unique IDs against the
  list. The empty result can have a null ID aggregate. Distinguish read failure
  from verified empty. Page changes and refreshes clear page-only selection.
- `purgeConfig.deletedPurgeDays` is optional alongside `spamPurgeDays`. A positive
  value gives the mailbox-reported period and an estimate based on
  `deletedAt`. Zero means configured off. Missing or invalid values and failed
  discovery mean unknown with a read retry. Never invent a 30-day fallback.
  Missing dates leave the estimate unknown.
- Review every permanent deletion with its count, ID, sender, subject and
  consequence. Keep a reported hold out of purge. Cancel and Escape return
  focus to the opener if it still belongs to the active page. Lock the reviewed
  IDs during submission. Only matching `Email/recover` or `Email/purge` receipts
  can confirm success. Pair the returned ID arrays with `notRecovered` or
  `notPurged`, keeping missing or contradictory results unconfirmed. Re-read
  the current page and preserve the itemized receipt if the read fails.

### Quarantine decisions

The [member page](src/routes/quarantine/+page.svelte) proves a fresh session
before fetching `/api/quarantine`. The [admin queue](src/routes/admin/(mail)/quarantine/+page.svelte)
uses `adminFetch` for `/api/admin/quarantine` within the granted mail console.
Both use [quarantine response checks](src/lib/mail/quarantine.ts) and 50-item
windows with `limit` and `offset`. Stop at offset 1,000,000. The endpoints do
not supply a filtered total. The member badge counts active mail. Admin
statistics cover the accessible buckets. Keep filters and retry targets bound
to the latest query through response decoding.

- Member release has a six-second undo window. One timer per item owns its
  inline Undo and any toast action. Replacing, hovering or focusing a toast
  cannot extend the deadline. Canceling before dispatch sends nothing. Leaving
  the page or losing the owner clears unsent releases. A member rejection marks
  the message deleted and requires confirmation.
- This service registers preview only for admins with `mail.export`. The legacy
  member preview request can be unavailable. Preserve the selected message
  context, report the limitation and offer a same-target retry on temporary
  errors. Never borrow an admin route. [QuarantinePreview](src/lib/components/mail/QuarantinePreview.svelte)
  sanitizes HTML, prepends the restrictive resource CSP and renders in an
  iframe with an empty sandbox. Only the admin preview offers escaped source
  text. Its drawer clears the local mobile menu and stays below confirmations.
- Admin release and rejection require `security.write`. The gateway enforces
  grants and reach. [Access Preview](src/lib/admin/capabilityCatalog.ts)
  describes permissions only. Bind each decision to the original active
  quarantine ID and reviewed metadata, including recipient, reason and
  consequence. Admin rejection permanently deletes the message. Block repeated
  and opposite decisions while submitting. Disable action on processed rows.
- Both audiences require HTTP 200 with the matching `released` or `rejected`
  status. Release changes tags and does not prove final delivery. Distinguish
  refusal from uncertainty and reconcile unknown results by reading. Keep
  accepted outcomes separate from list or statistics failures. Invalidate old
  requests, private state and dialogs on owner or access loss.

### Retention settings

The [admin retention page](src/routes/admin/(mail)/retention/+page.svelte)
keeps drafts, read failures and receipts independent. The
[retention helpers](src/routes/admin/(mail)/retention/retention.ts) validate
complete values. The [admin client](src/lib/admin/client.ts) preserves the
existing shared configuration contract.

- Save only `deleted_items_purge_days` or `spam_purge_days` under
  `system.config`. Numeric and digit-string zero mean configured off. A failed
  or unverified read leaves that setting unknown and blocks its save. The
  retention caller opts into a 204 receipt and reads back only that key.
- Keep `compliance.write` for policy, log and prune commands. Log replacement
  requires all four values, including the unedited `webhookDeliveryDays`.
  Blank editable log fields mean permanent retention and map to null. Recheck
  the saved snapshot before replacement, then verify all four fields after
  the 204. This check cannot guarantee atomic conflict detection.
- Policy creation requires 201 with the created ID. Updates and deletions
  require 204. Verify by ID and scope on reread. A permanent policy can be
  created or retained. The update adapter omits null fields. Explain and
  block attempts to turn an existing finite policy into a permanent one or
  clear an existing domain to global. Keep the server's domain restrictions.
- Require typed `PRUNE` or `DELETE` once per confirmed operation. Prune uses
  saved settings and reports validated table counts from its 200 response.
  Keep refusal and retry on the reviewed target. Never replay an ambiguous
  write to repair a failed read.

**Service boundary for #922.** At the #898 baseline the
[discovery query](../server/crates/domains/jmap/src/sql.rs) can mask global
zero as 30 and [session loading](../server/crates/domains/jmap/src/session.rs)
can default a failed read. The scheduled
[deleted-message sweep](../sql/reducers/jmap_email.sql) uses a calendar month.
#922 owns aligning discovery and that sweep with mailbox overrides, inherited
days, explicit zero and unknown settings. A successful UI readback is no
guarantee of deletion time or worker behavior. This switch does not govern
independent compliance expiry, manual purge, IMAP expunge or mailbox lifecycle.

Run the layout, Inbox, recover, member and admin quarantine, retention, JMAP,
admin-client and i18n Vitest suites on hosted runners. Exercise direct and
in-app navigation, partial receipts, permission loss, focus return, narrow
screens and overlapping operations with isolated synthetic fixtures. These
checks provide no authorization to purge real mail or change release settings.

### Policy archive and controlled export (#1017)

The [pure TypeScript preflight](src/lib/mail/policyArchiveExport.ts) and
[synthetic tests](src/lib/mail/policyArchiveExport.test.ts) model a scoped
grant for an exact message list and a UTC date range with an exclusive end.
Preview reports bytes, attachment counts and overlapping hold and retention
counts. Confirmation rechecks the current grant and selection. Archive plans
preserve originals on the server. Export requires explicit sensitivity and
DLP clearance for every message. Cancellation or revocation invalidates
the review and manifest when supplied in the current snapshot.

SHA-256 covers metadata with placeholder MIME digests. Live server enforcement,
byte verification, UI and device wiring, and isolated Outlook Classic comparison
remain pending. This helper performs no mail changes, downloads or PST moves.

### Post-GA DLP override evaluation (#852)

The [pure Stage-0 model](src/lib/mail/dlpOverridePolicy.ts) and
[synthetic tests](src/lib/mail/dlpOverridePolicy.test.ts) explore a required
filing blocked by DLP. Overrides stay OFF under
[ARCH-042](../docs/adr/ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md).
First Core GA rejects blocked mail before ordinary review and rechecks policy
at dispatch. Neither external-send approval nor administrator preview qualifies.

A hypothetical candidate requires justification, explicit policy permission
and a separate authorized DLP reviewer. Expiry or a change to the request,
submission or policy invalidates review. The frozen audit snapshot omits free
text. The model persists nothing, adds no switch and never authorizes sending.
The post-GA decision owner, validated need and architecture decision remain
open. Live server, UI and E2E verification are pending.

### Mail governance review (#983)

The [pure evaluator](src/lib/mail/governanceReview.ts) and [synthetic tests](src/lib/mail/governanceReview.test.ts)
separate visible, archived, trashed and recoverable mail from policy expiry.
An active hold overrides expiry. Incomplete evidence preserves originals.
Dates include both UTC boundary days. Export review requires a distinct
authorized approver, an active case, the approved scope and ordered items,
and permission and audit evidence for each item. The restricted review receipt
records redactions and withheld exemptions. Logs contain only counts or refusal
codes. Recheck the receipt against fresh evidence after permission or case changes.

This model performs no deletion or export. Live server evidence, admin UI and
device integration, and isolated Outlook Classic comparison remain unverified.

---

### Compose (`src/lib/components/ComposeScreen.svelte`)

**Sent copy (#987)** — [SentCopyPicker](src/lib/components/mail/SentCopyPicker.svelte)
uses [per-compose state](src/lib/mail/sentCopy.svelte.ts). Untouched messages
keep server-managed Sent. Switching sender mailboxes clears the selection.
Explicit destinations require online verification after staging. Check each
folder's confirmed account and add rights separately. Shared filing requires
full access. Hide the picker for draft-only and submit-only delegates.
Destinations are Sent, Inbox,
Archive and subscribed user tags. Scheduling, including a custom time still
being chosen, requires the default because the scheduled creation receipt
identifies a draft. Held and queued messages have no confirmed Sent copy to move.

After immediate acceptance, only the creation receipt's `id` identifies the
Sent message. Recheck access and patch the selected memberships and tags with
online Email/set, preserving other labels. Custom filing and tagging require
immediate delivery and disable Undo. If filing fails, the window keeps a
copy-only retry until closed or reloaded. No recovery path submits a message.
Only a refused Send or
a new filing failure can focus the picker, and active overlays retain focus.

Full-screen overlay (absolute, inset:0, z-index:100) inside the mail app's `position: relative` root. Opened by `composeStore` (`src/lib/stores/compose.ts`) on `c` shortcut or compose button. Minimize keeps the editor mounted.

**Multi-compose sessions (QoL #18):** `composeStore` in `compose.ts` is no longer a one-window singleton — it holds `sessions: ComposeSession[]` (each `{id, opts, minimized, subject, recipient, saveError}`). `+layout.svelte` renders ONE `<ComposeScreen session={s}>` per session, **keyed by id**, so every window keeps its OWN live `ComposeStore` + TipTap editor. Minimize CSS-hides the panel (`display:none`) — it is **never unmounted** (that would lose in-flight uploads + unsaved edits). Invariant: **exactly one session maximized** — `open(opts)` minimizes the current + maximizes the new (swap; returns the new id, or `null` at the 3-session cap → `inbox`'s `openComposeInContext` toasts `compose.cap_reached`), `restore(id)` swaps symmetrically. Each ComposeScreen pushes `{subject, recipient, saveError}` to its session via `setMeta` (dedupes to avoid an effect↔store loop). The minimized dock is **`ComposeDock.svelte`** (rendered once in `+layout`): one `<button>` bar per minimized session (subject/recipient truncated, **roving tabindex** + Arrow-key nav, an autosave-error badge when `saveError`, a close X). On the auto-minimize swap, focus moves into the new maximized compose (its own focus effect) and a polite `aria-live` region in `+layout` announces `compose.auto_minimized_announce`. Field ids are per-window (`cmp-{sessionId}-to` etc.) so concurrent windows don't collide. ComposeScreen falls back to `sessions[0]` when rendered without a `session` prop (unit tests). Store spec: `compose.test.ts`; dock spec: `ComposeDock.svelte.test.ts`.

**OOO advisory (QoL #7):** a single consolidated out-of-office banner above Subject — `t('compose.ooo_summary')` ("N recipients are out of office"), expandable to a per-person list (localized "until {date}" or indefinite), `aria-live=polite`, dismissible per compose session (sticky — no re-nag on the mailtips refocus refetch), never blocks Send. Fed by the existing mailtips fetch (`compose.fetchMailTips` → `GET /auth/me/mailtips`), whose OOO branch now routes through the **`recipients_ooo_status(p_mailbox_id, p_emails)`** reducer (dates only, resolves via `resolve_identity` so external/unknown addresses are absent — no directory-enumeration oracle; the prior raw-SQL vacation query that leaked the auto-reply subject is gone). Warnings of `type:'ooo'` drive this banner; other mailtips (`large_audience`/`external_recipient`/`no_send_as`) stay inline badges.

**External identity labels:** the existing default-on organization toggle `feature.external_sender_warn` and default-on per-user `users.external_sender_warning` setting control both directions; effective access is their AND. The user-facing Switch lives in `/settings/privacy`, persists through `GET/PUT /api/settings/external-sender`, and refreshes the JMAP session after save. `effective_capabilities.features.external_labels` is the fail-closed browser capability. Inbound `Email.isExternal` renders an `External` Badge beside the sender in expanded and collapsed `MessageCard` identity rows plus the existing warning banner; compose renders localized `[EXTERNAL] recipient` MailTips for external To/Cc/Bcc addresses. Both the handler and SPA filter recipient warnings when disabled. Name-spoof and first-time annotations retain their independent feature flags.

**DLP compose-time policy tip (Feature #8):** a `.dlp-tip` banner below the OOO advisory, driven by `compose.dlpTip` (`fetchDlpCheck`/`debounceDlpCheck`, composeStore.svelte.ts — same recipient-seam `$effect` as mailtips PLUS a subject/bodyText `$effect`, 1s debounce vs mailtips' 500ms since a body payload travels, `POST /auth/me/dlp-check`). This dry-runs the **exact same `dlp_check()` seam send.sql step 5a enforces** (`dlp_evaluate_draft` reducer) — the tip can never disagree with send-time enforcement; pinned by `dlp_evaluate_draft.pg` tests 12-14. `action='block'` → `role="alert"`, `aria-live="assertive"`, never dismissible, and disables Send (extends the existing upload-gate disabled expression + reuses the `send-upload-gate` status slot for the gate copy). `warn`/`quarantine`/`notify_admin` all render at the **warn tier** — `role="status"`, `aria-live="polite"`, dismissible — since only `block` actually refuses to send (quarantine/notify_admin still deliver, with a consequence). Dismissal is scoped to the CURRENT `policyId` (tracked via a plain `lastDlpPolicyId` compared by value, not object identity — `dlpTip` is replaced wholesale on every fetch) so a _different_ policy hit re-surfaces even if the prior one was dismissed. Styles: `--info-bg`/`--info-fg` (warn) vs `--danger-bg`/`--danger-fg` (block) — token-only, mirrors ooo-advisory. The endpoint never returns the regex/matched text, only policy name + action + a coarse `reasonKind` (evasion-oracle guard). Known gap (documented, accepted): attachments are NOT evaluated by this dry-run (v1 non-goal) — send.sql's own attachment-metadata bug fix (real `message_attachments` JSONB via `p_source_message_id`) means an attachment-type/size DLP policy can now block at send with no prior tip; see `reducers/README.md`'s DLP row.

**Draft-content state (`src/lib/stores/composeStore.svelte.ts`):** `ComposeStore` ($state rune class, instantiated **per mount** — NOT a singleton; distinct from the `composeStore` open/minimize/opts writable in `compose.ts`). A6 slice-1 of the ComposeScreen god-component extraction: owns the draft-content group (`fromEmail`/`to`/`cc`/`bcc`/`replyTo`/`subject`/`bodyHtml`/`bodyText`/`categories`/`newCategory`/`attachments`/`signature`/`useSignature`/`signatures`/`selectedSignatureId`/`scheduledAt`/`readReceipt`/`voteOptions`/`voteResponse`/`useVoting`/`priority`/`sensitivity`/`sendTags`/`plainTextOnly`/`encryptionMode`/`smimeSign`/`mailboxes`), the `attachmentBytes` derived, and the read-only helpers `parseAddrList`/`getDraftsId`/`getSentId`/`getBodyHTML`/`getBodyText`/`buildMsg`. `resetOwnedState()` is the single draft-state reset used only after successful send, held-state acceptance, or explicit discard; it cancels/revokes attachment resources but deliberately does not own editor DOM, focus, toast/undo timers, menus, window close, identity/signature configuration, or responsive layout. Validation/upload/submission failure never calls it and therefore preserves the draft. **System-folder selection** uses the [account-scoped folder list](#mail-session-isolation-989). Resolve Drafts and Sent by the selected shared account or the discovered primary account and require a unique role match. An ambiguous or foreign role cannot supply a draft or Sent ID. Folder access never grants submission rights. **Editor seam (arch-A3 echo-loop guard):** the RichTextEditor `content` prop is read once at mount, body writes/reads go imperatively through the editor handle, and the store's body-reading methods take that handle as a **parameter** (`getBodyHTML(editor)` / `getBodyText(editor)` / `buildMsg(editor, userEmail)`) — the store never owns the `bind:this` ref, and there is no reactive content `$effect`. The component instantiates `new ComposeStore()`, binds the template to `compose.*`(Svelte 5 class-field`bind:value`), and keeps everything else (send/draft/GAL/mailtips/attachment-upload/signature-load/UI-toggle logic + all 6 `$effect`s); later slices continue the extraction. Tested in `composeStore.svelte.test.ts` (`buildMsg`payload + address parsing + mailbox lookups +`attachmentBytes` + reset/failure preservation).

**Draft hydration guard:** `ComposeStore.beginHydration()` returns a per-instance generation plus a fingerprint of draft fields that background discovery does not legitimately change. `applyHydration()` validates and applies the synchronous store portion, then returns an updated ticket that also guards the delayed post-`tick()` editor write. `ComposeScreen.loadDraft` therefore applies a response only while both phases remain current; typing or `resetOwnedState()` makes it inert. `fromEmail` is deliberately outside the generic fingerprint because background mailbox/account discovery may initialize or correct it; only the user-driven `handleFromSelectChange()` calls `invalidateHydration()`. Its failure path uses the same ticket, so an old rejected load cannot publish `draftLoadError` into a newer edit/reset while a current failure still uses the existing banner and preserves the draft. Mailbox/signature background loads are deliberately non-invalidating, and one compose window cannot invalidate another. `ComposeScreen.test.ts` drives delayed `emailGet` against the real TipTap editor and real Svelte `tick`, including background From initialization versus manual From intent, pre-response edits, the store/editor phase boundary, two parallel compose instances, current single application, stale/current failure, failure preservation, and exact-once success/held/discard reset.

A shared draft without a From header uses the draft-only mailbox address
when available. Otherwise leave From empty until discovery resolves a
permitted sender. Only personal drafts fall back to the user's email.

**Architecture:** Message column (`.sj-compose-main`) + 312px options sidebar (`.sj-compose-options`, stacks below at `<1024px`). 52px header (Pencil icon, title, Minus/close IconButtons). Full-screen replaces the prior floating draggable modal. The overlay is a `role="dialog" aria-modal="true"` with Escape-to-close, a Tab/Shift+Tab focus trap, auto-focus of the To field on open, and focus return to the trigger on close.

**Message column (left/top):**

- **Delegated compose (#974)** binds the selected mailbox and explicit `delegateMode`. Send-as uses a shared selector. On behalf uses the actor selector and the server writes shared From plus actor Sender. Full access and leased drafts retain the draft path. Without edit rights, send one online `EmailSubmission/set` with vendor mail and `inlineEmail`, without autosave or offline fallback. Unsupported message options fail before submission. The first shared save locks the sender address and mode because MailDraft/replace checks the original final sender. Inline submission keeps the editor in memory and blocks close during submission and Undo cancellation. Acceptance dismisses any discard prompt. A forbidden shared submission refreshes discovery and requires explicit sender selection, subject to the existing lease lock. Navigation pairs each recoverable draft with its session ID because pending inline submissions omit their snapshots. Recovery and shared draft Undo match the mailbox, selector address and saved delegation mode against current grants. Older snapshots without a mode require a unique address match to send. A missing or ambiguous match for a saved delegation mode blocks save and send until the user chooses a sender. See [V017](../sql/DOX.md#delegated-send-v017).
- **From-selector**: mono-font `<select>` of the canonical primary email + personal aliases (`data.aliases`) from `/auth/me`. A fresh compose always selects `own` and submits the primary `users.email`; every non-primary address is an explicit user choice. The server only returns non-primary aliases on the caller's enabled primary mailbox, and the `send` reducer independently authorizes the chosen From (send.sql §1.5), so the picker cannot offer an alias the personal accountId would reject. On change (and once on a fresh compose, after `loadSignatures`), `pickSignatureForAlias` auto-selects the signature: an exact alias match wins, else the **A1 `default_for` discriminator** picks the role-default — a reply/forward (`composeStore.opts.replyTo` set) prefers `'reply'`/`'both'`, a fresh compose prefers `'new'`/`'both'` — falling back to the legacy `is_default` flag then the auto stub. Skipped when restoring a draft (the saved body is authoritative). The signature menu marks the selected row with `aria-current`. **#13 shared-mailbox rows:** appends a primary `sendAsShared` row plus one row per `sendAsAliases` address only with explicit `send_as`; each alias token pins both the alias From and that shared `accountId`, so draft/send/Sent-copy use the same mailbox the reducer authorizes. Ignore aliases without that grant. Show `send_on_behalf` independently. With `full_access` alone, delegates can read, organize and save shared drafts. The editor identifies the draft mailbox, leaves the sender unselected and disables submission, including the keyboard shortcut. Only JMAP discovery supplies delegated identities. Ignore legacy personal delegate entries. The `<select>` binds an **opaque token** (`own`/`a:<email>`/`s:<id>:as`/`s:<id>:alias:<encoded-email>`/`s:<id>:onbehalf`), not `fromEmail` directly. `handleFromSelectChange` resolves the token to `compose.fromEmail` + `compose.sharedAccountId` (null = personal; threaded as the trailing `acct` into every JMAP call `ComposeScreen` makes — mailboxGet/emailGet/emailSet/emailSubmissionSet/emailSubmissionCancel). Opening compose from a shared workspace or a reply/forward on a shared message presets the token via `composeStore.open({accountId, from})`; the live caption (`cp-from-caption`) identifies the sender and mailbox, with `compose.sendingAsShared`/`compose.sendingOnBehalf` for shared grants.
- **To/Cc/Bcc** use an ARIA combobox with arrow keys, Enter and Escape.
  Link the field to its listbox with `aria-expanded`, `aria-controls` and
  `aria-activedescendant`. Reveal Cc and Bcc on demand. `recordSend`
  tracks recipients by sender mailbox. Users can remove cached suggestions
  with `removeRecipient`. Load groups on open and call `expandGroup` on pick.
  Search the comma-delimited entry at the caret. Groups and cached addresses
  resolve locally. Personal contacts and GAL search wait 200 ms. Directory
  cache entries require fresh GAL validation. Apply the five-suggestion
  cache limit after validation and duplicate filtering. Keyboard order is groups,
  personal contacts, cache, GAL. A pick replaces only the searched entry.
  Escape from a suggestion returns focus to its field. Dismissing the list,
  including removing its last suggestion, cancels pending search results.
  Block Send until each selected group resolves or its entry is edited or
  removed. Failed, empty and malformed expansions keep the guard, as do
  unrelated edits, body mentions and sender mailbox changes. Apply members
  together only while the lookup is current and the field is unchanged.
  Review addresses, source and visibility by field before sending. Keep Bcc
  separate.
  See [recipient tests](src/lib/stores/composeStore.svelte.test.ts).
- **Subject**: `<input>` with 998-char max, bold weight.
- **TipTap rich text editor** (`RichTextEditor.svelte` + `RichTextEditorToolbar.svelte`): bold/italic/underline/lists/links + **inline image** (TipTap `Image`, URL-only, `allowBase64:false`; toolbar opens an image-URL dialog mirroring the link dialog) + **table** (TipTap `TableKit` from `@tiptap/extension-table`, `3.26` line, configured `table:{resizable:true}` — `resizable` lives under `table:`, not top-level; toolbar has an insert-table rows×cols dialog cloned from the image dialog + contextual add-row/delete-row/add-column/delete-column/delete-table `IconButton`s shown only when `editor.isActive('table')`; table tags/attrs already sanitizer-allowlisted, so no `sanitize.ts` change; editor-only gridline CSS in `RichTextEditor.svelte`, inline per-cell borders for received-mail parity deliberately skipped) + **font family / size / text color** (TipTap `TextStyle`/`Color`/`FontFamily`/`FontSize`, all bundled in `@tiptap/extension-text-style` on the 3.26 line; toolbar `Font`/`Size` selects + `<input type=color>`). Imperative methods `insertImage(src,alt)`, `setFontFamily(family)`, `setTextColor(color)` (A1).
- **@-mentions in the body** (`mentionExtension.ts`): typing `@` opens a GAL autocomplete; picking a person inserts a `<span class="mention">@Label</span>` chip AND adds them to the **To** recipients. Built on `@tiptap/extension-mention` (`^3.29.2`, pulls first-party `@tiptap/suggestion` for the `@`-trigger / caret `clientRect` / range-replace) — not hand-rolled caret parsing. `createMentionExtension(controller)` configures the Mention node (`{id,label}`, `renderText`/`renderHTML` → `@Label`, cloned from `templateVariableExtension.ts`) with a `suggestion` whose `items` = `galSearch(query, 8)` and whose `command` inserts the chip + calls `controller.onPick`. RichTextEditor registers it **only when the `onMentionPick` prop is given** (compose-only; other RichTextEditor uses stay plain), drives the popup from the suggestion lifecycle into `$state`, and renders it with the compose `.gal-dropdown` visual language anchored to the caret via `position: fixed` (the editor box's `overflow-y:auto` would otherwise clip it). ComposeScreen wires `onMentionPick → compose.mentionRecipient(label,email)`, which **forces `galTarget='to'` first** (a stray Cc/Bcc focus would otherwise leak the mention into the wrong field) then `appendRecipient`. Out of scope: recipient dedupe, mailtips refresh on mention-add, Cc/Bcc targeting. Tests: `mentionExtension.test.ts` + `composeStore.svelte.test.ts` (`mentionRecipient`).
- **Insert → Signature** (A1): a send-bar pen-tool button opens a menu listing the user's signatures (loaded from `/settings/signatures`); selecting one appends its sanitized HTML to the body.
- **Insert → Template** (Quick Parts): a send-bar `FileText` button (`insert-template-btn`) opens a menu listing the account's compose templates (loaded once on open via `emailTemplateList()` from `$lib/jmap/emailTemplates`, over `EmailTemplate/list`); `insertTemplate(tpl)` drops the template body **at the cursor** via `editorRef.getEditor()?.commands.insertContent(sanitizeHTML(tpl.bodyHtml))` — the body is user-authored HTML flowing into the editor + outbound mail, so it MUST pass through `sanitizeHTML` (never inserted raw; guarded by `ComposeScreen.templates.test.ts`). Subject fills in only when the compose subject is still empty. Templates are managed at `/settings/templates`.
- **Attachments**: drag-drop zone, name+size chips, remove ×. **Upload progress (WAVE-5 #3):** each chip carries its own lifecycle (`preparing`→`uploading`→`done`/`failed`, `ComposeStore.handleFiles`/`#uploadOne`) — an indeterminate `Progress` bar during the pre-upload SHA-256 hash, a real-percentage bar during the `putBlob` XHR (`onprogress`), a per-chip Retry on `failed`, and a Cancel-`×` that aborts the in-flight XHR (`cancelUpload`, `AbortController`) and removes the chip rather than leaving a zombie upload. Send is gated ("Uploading N of M…") while any chip is `preparing`/`uploading` (`compose.uploading`, now `$derived` off per-chip status, not a single flag) and blocked on any `failed` chip (`compose.failedUploads`); `buildMsg` only ever includes `done` chips. A same-bytes dedupe fast-path (matching `blobId` already `done`) skips the redundant PUT and jumps straight to 100.
- **Inline body images (WAVE-5 #2):** paste/drag an image (or the toolbar Insert-image dialog's "upload from computer" input) into the body — whitelisted types only (`INLINE_IMAGE_TYPES`: png/jpeg/gif/webp; SVG is script-bearing and the compose preview is NOT sandboxed, so it falls through to the ordinary file-attachment path instead of being inlined). `ComposeStore.stageInlineImage` is `handleFiles`'s inline sibling — same row shape (`ComposeAttachment` gains `inline`/`cid`/`previewUrl`), same `#uploadOne` machinery, so `uploading`/`failedUploads`/`attachmentBytes` (the shared 25 MiB budget) cover it for free; a rejected file (bad type or over budget) is forwarded to the normal attach-as-file path (`onNonInlineFiles`) rather than dropped, so an oversized/mixed paste shows the SAME `attachmentTooLarge` toast either way. `RichTextEditor`'s `handlePaste`/`handleDrop` (editorProps) intercept image files ahead of the compose container's own paste/drop-to-attach handlers (`stopPropagation`) and insert an `<img>` via `InlineImage` (`inlineImageExtension.ts` — the stock TipTap Image node plus one extra `uploadId` attribute, `data-upload-id`, used only to locate the node; status/progress live purely in the reactive `ComposeAttachment` row, never as node attrs, so an upload's many progress ticks never touch the ProseMirror doc/undo history). A live upload shows a `position:fixed` progress overlay tracked over the `<img>` (`inlineUploads` prop, same rect-tracking technique as the mention dropdown above); a FAILED upload's `<img>` is removed from the body (`removeInlineImage`) and the row survives as an ordinary failed file-attachment chip instead (reuses that list's retry/remove UI — no separate in-body error state). `pruneOrphanedInlineImages(html)` (called from `handleUpdate` on every edit) drops/cancels a row whose `<img>` the user deleted directly (backspace), so it can't eat the budget or keep Send gated invisibly. At submit, `buildMsg` rewrites each `done`, still-referenced inline image's `blob:` preview URL to `cid:<id>@setjoin.inline` **before** `sanitizeHTML` (DOMPurify's default URI allowlist has no `blob:` scheme but does allow `cid:`) and adds `{cid, disposition:'inline'}` to its attachment entry. During sanitization, `renderEmailBodyHTML` resolves only whole incoming image sources with an unambiguous content ID to `/api/blobs/<sha>`. For the opaque email frame, [inlineBody](src/lib/mail/inlineBody.ts) fetches each visible mapped image once through the authenticated parent. Only PNG, JPEG, GIF and WebP bytes within the shared 25 MiB budget become data URLs. Unavailable images retain their alt text. Collapsing the card or switching away cancels pending reads.
- **Mailtips**: debounced 500ms poll; banners for large audience, external recipient, vacation auto-reply, no-send-as.
- **Send bar**: `Button variant="primary"` (Send/Schedule send, disabled when To empty), `IconButton` for attach/discard, undo-window hint, draft-save-error retry.
- **Undo-send** uses the remaining cancellation time, capped by the configured preference. Ordinary personal sends use a future `sendAt` for this window. Require a pending receipt with matching account, staged message IDs and future deadline. Reopen the staged draft only after confirmed cancellation.
- **Draft autosave** waits five seconds. `editingDraftId` tracks the in-progress draft.
  Escape, header Close and the dock close button ask the owning editor to close.
  A nested popup consumes Escape first. A dirty editor offers Save and close,
  Keep editing, Minimize or Discard changes. Keep editing and Minimize
  withdraw a close request during a save. They leave the write in progress.
  Its receipt cannot close a later prompt. Incomplete uploads prevent
  autosave from confirming a draft without its attachment. Retry the
  upload or remove the file before saving. Discard abandons local edits and
  leaves an existing server draft intact. A failed save remains visible in the
  editor and on its dock entry. Only a confirmed save for the same editor,
  revision, login and source mailbox can finish the exit. A rejected save can
  be retried. An uncertain write requires checking Drafts before another attempt.
  Apply the [draft ownership rules](#draft-and-message-ownership) on reopen.
  An editable online draft opens in its existing editor or a new one.
  Trash, Scheduled, local mail and read-only drafts use the reading pane.
  The close prompt writes no new recovery storage.
  An image, table or rule without body text cannot be recovered through
  the text-only reopen path, even when a recipient or subject is present.
  Keep that editor open until a supported save or explicit discard.
  The body editor passes plain Escape to the compose handler before its
  normal selection shortcut. Mention suggestions and IME composition retain
  keyboard priority.
- **Identity-fenced `401` draft recovery (`src/lib/stores/draftRecovery.ts`, #697)**: before `httpRequest` redirects an expired session to `/?reason=session_expired`, `captureDraftSnapshotBeforeRedirect()` snapshots live non-guest, non-impersonating compose drafts (`sj-401-draft-recovery` in `sessionStorage`, 30-min TTL, 512 KiB cap, `blob:` URLs stripped) fenced to `authIdentity()`. `+layout.svelte` surfaces a one-click restore banner only when the signed-in identity matches and purges mismatches/guest/impersonation immediately; `+page.svelte` surfaces the localized `session_expired` banner.

**Options sidebar (right/bottom at `<1024px`):**

- **Delivery** offers Send now, next Monday at 08:00, next Friday at 17:00 and a custom `DateTimePicker`. Store `scheduledAt` as an instant. A missing or expired scheduled time blocks submission and reopens Custom. Keep the read receipt switch independent.
- **Meeting** invitations are disabled in this editor.
- **Tag on send** applies selected tags to the confirmed Sent copy through the filing path.
- **More disclosure** (`ChevronDown`/`ChevronUp`): Priority select, Voting buttons Switch, S/MIME **Encrypt** Switch, S/MIME **Sign** Switch (A1; per-message `smimeSign` flag → `signSMIME: true` in the submission create map → signing handled by the gateway in `EmailSubmission/set` before the reducer; D5 compose UX: sign failures surface as per-creationId `notCreated[*].type` markers mapped to human copy — `smime_no_cert` → "Add an S/MIME certificate in Settings → Security to sign mail." + Settings link, `smime_no_matching_cert` → "Can't sign as {From} — there's no certificate for that address.", `smime_sign_failed` → "Couldn't sign this message. Try again."; draft is PRESERVED on all three; raw marker codes are never shown. Toggle-time no-cert hint: when Sign is turned on and `hasDefaultCert` is false, a `cp-smime-hint` paragraph is shown immediately — before Send — so the user isn't surprised at send time. **S/MIME Encrypt (SP1 Phase 4):** the Encrypt switch sets `encryptSMIME: true` on the submission create so the gateway runs the fail-closed cert-availability check; its three `notCreated[*].type` markers map the same way — `smime_encrypt_no_cert` → "Can't encrypt to {addresses} …" listing EVERY recipient without a usable cert (from the entry's `addresses` array; falls back to a localized "some recipients"), `smime_encrypt_no_sender_cert` → "Add your own S/MIME certificate in Settings → Security …", `smime_encrypt_no_journal_cert` → "… contact your admin" (never blames the user); unknown encrypt markers fall through to the generic `compose.send_failed`. See [protected and encrypted mail](#protected-and-encrypted-mail-1022).), **Plain text only** Switch (A1; drops the HTML body part in `buildMsg()` so recipients get text only), Categories chip input.
- **Attachment reminder** (A1): on Send, `mentionsAttachment(subject, body, locale)` (`$lib/utils/attachmentReminder.ts`) scans subject+body (EN/ZH/DE keyword sets, URLs stripped to avoid `…/attachments/…` false positives); with zero attachments it warns once (sets `error`) and a second Send goes through. Re-armed whenever the attachment set changes.
- **Assist panel** (gated on `effectiveCaps.features.assist`): 4 action buttons (Draft it/Polish/Translate/Shorten) → `POST /assist/complete` (B4); result writes into TipTap body.

**Send toast** offers cancellation only while the accepted submission has time remaining. Filing uses the copy picker instead.

**Minimize** places a session in `ComposeDock`. Selecting its title restores only that session through `composeStore.restore(id)`.

**Reply/forward.** Follow [reply addressing](#reply-addressing). Keep the parent message ID (`inReplyTo`) separate from the outgoing Reply-To address. Changing mailboxes clears the parent. A submit-only delegate cannot send a reply through `inlineEmail`. The inbox seeds an advisory forward with the subject and preview. See [mail sensitivity](#mail-sensitivity) for restrictions on reuse.

#### Mail sensitivity

The Delivery picker uses [mail sensitivity policy](src/lib/mail/sensitivity.ts).
Normal leaves the wire field unset. Personal, Private and Confidential use
the existing advisory `sensitivity` field and restrict no actions.
Requesting restrictions keeps a refused selection in that editor and its
identity-fenced local recovery snapshot. Webmail has no recipient grants or
protected submission transport. It treats To, Cc and Bcc grants as unknown
and blocks draft writes, scheduling and sending until explicit reselection.
The request never enters an ordinary JMAP payload or offline queue.

The reader accepts optional structured `Email.sensitivityPolicy` metadata.
No current server integration supplies or enforces this policy. Unreadable
policy metadata blocks all three actions. Per-message controls cover
forwarding and resend, attachment and raw downloads, and printing. The
forward shortcut checks the selected message. Combine restrictions across
selected, thread and list projections of the source ID, including replies
from nudges. Advisory labels follow inline and full replies, forwards and resends.

Any enforceable policy prevents resend and automatic quoting. Withhold
Quick Steps because a macro can forward mail and change after loading.
When forwarding itself is blocked, refuse the action. If other restrictions
apply, open a refused forward without the original preview. Revoking raw
download access clears cached content and cancels pending reads.
These local controls provide no DRM, Purview or OME
guarantees and cannot protect copies outside webmail.

#### Protected and encrypted mail (#1022)

[Protected mail](src/lib/mail/protectedMail.ts) distinguishes standard delivery
(no message encryption), signed mail and hosted S/MIME encryption. Webmail
offers no OpenPGP, OME or Purview protection. S/MIME does not grant usage
rights or satisfy a restricted sensitivity request. Real Outlook Classic
and OME/Purview interoperability remains pending in U15 (#1060).

Compose checks the dates in the existing identity certificate list before
staging. Missing, invalid and expired certificates block encrypted sending.
Only the gateway can confirm address matches, key usage, revocation, recipient
coverage and journal requirements. Online submission stages the original
content on the server and requests `encryptSMIME: true`. Failures keep the
editor and never retry as standard mail. The mode follows From changes,
Undo and owner-bound session recovery. Ordinary draft saves and offline
queueing cannot preserve this guarantee and are disabled while requested.
Earlier saved drafts and local recovery text have no encryption guarantee.

On encrypted mail, only a full, account-confirmed `Email/get` with successful
hosted decryption can supply text, subject, signer and attachment details.
Full reads request `bodyText`, `blobId` and signer metadata. The sealed
message omits the ciphertext blob ID. Partial reads retain the encryption
type but discard decryption outcomes so they cannot override a full read.
The reader checks the message ID, live login and mailbox on access. Switching
workspaces or ending the login revokes access even on return to the same ID.
Recipient headers confer no rights. Lists, highlights, offline metadata and
prefetch omit protected content. Ignore residual HTML and inline images.
Locked cards explain the refusal and withhold previews, downloads, raw source
and print. Existing sensitivity restrictions still apply after decryption.
Webmail withholds Assist, Quick Steps, reply, forward and resend on encrypted
messages to avoid copying cleartext into other workflows. These controls
cannot recall copies already downloaded or printed.

#### OME and Purview interoperability (U15, #1060)

The [pure TypeScript contract](src/lib/acceptance/omePurviewInterop.ts) is
OFF by default. It compares redacted synthetic observations for one identity
and build pair. Missing approval, reviewer, isolated service, test entitlements
or matching independent samples block comparison. Native S/MIME stays separate.
All Microsoft cases remain unverified and refer back to the original system.
Nothing executes, decrypts or sends mail. Server and UI integration, second-device
checks and live comparison with Outlook Classic and licensed Microsoft protection
services in an approved isolated environment remain pending.

#### Organization templates

The U02 candidate is off by default. Only builds with `VITE_ORG_MAIL_TEMPLATES=true`
show the picker to members with explicit Mail access in an editable compose window.
`stores/organizationTemplates.ts` owns the read-only, localized catalog packaged
with webmail. The signature uses the session's organization name as plain text.
Personal Quick Parts remain separate. There is no organization publishing API.

The Options button opens `OrganizationTemplatePicker.svelte` in the shared Dialog.
Previewing either format leaves the draft alone. `sanitizeTemplateFragment` parses
inert content, discards supplied styles and resource attributes, and replaces
images with alt text. `mail/organizationTemplates.ts` applies a local font from
the allowlist and derives the preview, heading and accessibility hints from the
editor document. Insert prepends the same blocks before existing text or a reply
quote. The signature is part of those blocks. Subsequent edits regenerate the
plain part from live text blocks and hard breaks. Plain text only omits the HTML
part. Verify with `organizationTemplates.test.ts` and `ComposeScreen.test.ts`.

---

### Calendar (`src/routes/calendar/+page.svelte`)

The calendar uses local dates and 24-hour times for editing, proposed
changes and display. Preserve instants across local midnight. Keyboard
activation of a nested item does not create a second event. On narrow
screens the calendar controls remain available in a panel. Keep validation
errors in the active editor and ask before discarding changes. A committed
event survives an unsuccessful meeting attachment. A known refusal may
retry just the attachment. Reconcile an unknown result with that same event
before another action. See the [component cases](src/lib/components/CalendarApp.test.ts)
and [calendar store cases](src/lib/stores/calendar.test.ts).

[CalendarEventsStore](src/lib/stores/calendarEvents.svelte.ts) publishes a
personal window only after checking all `CalendarEvent/query` and `get` pages
of up to 256 against the originating login, discovery and mailbox. Verify the
method, call ID, position, stable state and total, unique IDs and complete
details. Discard stale reads and clear visible events on a session change.
Shared reads match the requested owner and the viewer's user ID.

Before the UI publishes discovery, request fresh discovery and limit reads
to the requested dates. After discovery, look back up to 36,600 days for
earlier series masters. Reuse only their IDs under the same login, mailbox
and event state. Reread their details. Expand supported personal rules in
the series time zone, count slots before exclusions and show moved exceptions
at their actual times. Omit cancelled events and starts at the window's
right edge. For unsupported rules, show only the stored event if it overlaps.
See [window tests](src/lib/stores/calendarEvents.svelte.test.ts).

- **Views**: month, week, **work week** (Mon–Fri, 5 columns; `viewMode='workweek'` — Monday-start via `(getDay()+6)%7`, reuses the week grid/filtering/drag verbatim), day, agenda — toggled by `viewMode` store. Day, Week and Work Week expose each slot’s date and hour to keyboard users. Keep 24 rows and disable skipped local hours on the affected date.
- **View options (sidebar, webmail-only, no backend)**: **working-hours shading** — two `<Input type="time">` persisted in `localStorage['sj-cal-work-start'|'sj-cal-work-end']` (defaults `09:00`/`17:00`); hour-slots outside the range get a `.off-hours` tint (`isOffHours(h)`; an inverted/empty range shades nothing). The same persisted values seed the scheduling-assistant working-hours prefill. **Second time zone** — a native `<select>` (IANA list from `Intl.supportedValuesOf('timeZone')`, stored value validated so a bad entry can't blank the grid) persisted in `localStorage['sj-cal-tz2']`; when set, a second read-only `.time-gutter` renders before the day columns in week/work-week/day views, labelled via `formatHourTz(day,h,tz)` including midnight. Use the selected date, falling back to Monday for a weekend selection in Work Week. Leave a skipped hour on that reference date blank. Display-only.
- **Multi-calendar** shows color and a visibility toggle per calendar.
  Store personal visibility under `selected_calendar_ids:<account>`.
  A missing or malformed preference defaults to all personal calendars.
  An explicit empty list keeps them hidden across refresh and reconnect.
  Read the legacy global list only as a fallback and ignore nonempty lists
  with no matching personal calendar. Shared selections last for this visit.
- **Event CRUD**: create/edit/detail modal with title, calendar selector, start/end date-time, all-day toggle, location, description, recurrence, attendees (required + a separate **Optional attendees** field → `role:'optional'`; the three attendee buckets — required / optional / resource — stay disjoint on read and are concatenated on write; the detail list shows the role next to participation status via `attendeeRoleLabel`), delegation, a per-event color, a "Show as" free/busy status (`Select` → `CalendarEvent.freeBusyStatus` 'free'|'busy'|'tentative', default 'busy'; the organizer's own busy status, orthogonal to attendee RSVP; round-trips through `event_get`/`event_set`), and a **"Private" toggle** (`Checkbox` → `CalendarEvent.privacy` 'public'|'private', default 'public'; the v1 UI is binary — 'secret'/CONFIDENTIAL exists in the type but is not surfaced; non-owner shared viewers are server-side-redacted). Color: `<input type="color">` in the editor patches `CalendarEvent.color` (nullable — empty clears it, inheriting the calendar color); the grid renders each event via `eventColor(ev)` = `ev.color ? safeColor(ev.color) : getCalendarColor(...)`, so the user/shared-calendar-controlled `ev.color` passes the same `safeColor()` (#hex-only) CSS-injection guard as calendar color.
- **Event reminders ("Remind me")**: a `Select` in the event modal (mirrors the freeBusyStatus Select) — none / at start / 5 / 15 / 30 min / 1 hour / 1 day before. `buildValarm(start, reminder)` computes an **ABSOLUTE trigger** client-side (`start − N`) and writes `CalendarEvent.valarm = [{trigger:<ISO>, action:'DISPLAY'}]` (empty array clears it). The value is RECOMPUTED on every save (create AND update) from the possibly-edited start, so a start-time change moves the reminder; the reducer's `valarm` patch is patch-present-guarded. Editing an event reverses the stored trigger back to the nearest preset via `reminderFromValarm`. Firing is the existing `scan_due_reminders()` → `remind` handler ledger (fires once at the client-computed absolute instant); recurring-event (RRULE) alarms + `ACTION:EMAIL` are DEFERRED.
- **Agenda printing** uses the loaded events from the selected calendars and
  visible date range. [printAgenda](src/lib/calendar/printAgenda.ts) escapes
  every event field and passes static HTML to the shared print window.
  Use the visible range as the heading and accessible table name. Each
  time labels one row. Keep the translated empty state for a blank range.
  Wrap long fields in narrow previews without changing normal A4 pagination.
- **ICS file import**. The toolbar enables **Import** after the latest calendar list has loaded and contains a writable calendar. The dialog selects the first writable calendar. Users can choose a different destination and a conflict strategy (skip, rename or overwrite). While reading the file, the dialog locks those choices. Closing the dialog, leaving the view or losing the destination during the read stops the submission. A sent request may still commit. The store calls `CalendarEvent/import` with the chosen ID and strategy. The server verifies ownership through `calendar_import_ics`. The dialog displays the imported and skipped counts.
- **Recurrence (A3)**: `RecurrenceEditor.svelte` (`lib/components/calendar/`) — freq/interval/BYDAY/end controls that compose a real RRULE via the pure `lib/calendar/rrule.ts` (`buildRrule`/`parseRrule`, the single home for RRULE string logic). Editing a recurring event opens an **occurrence-vs-series prompt** (This occurrence / This and following / All events); the first two call the `updateOccurrence` store action (`CalendarEvent/setOccurrence`), the last patches the master.
  For All events, omit unchanged bounds so editing a later occurrence
  preserves the series start. Compare timed instants and local all-day
  dates. Send both editor bounds when removing recurrence, changing times
  or all-day mode, submitting an absolute reminder or attaching a meeting.
- **Shared calendars (A3, A04)**. Opening selects the read-only calendars from `Calendar/getShared`. Each view refresh and reconnect reads `CalendarEvent/getShared` with the owner email and both view bounds. The server identifies the viewer and expands and redacts occurrences. Replace old results, keeping distinct starts for the same master. Hide cancelled attendee rows retained by iTIP. On reconnect, recheck opened owners before loading events. A failed permission check removes that owner and their cached events while personal and other authorized calendars continue refreshing. Track the latest request by address and calendar ID until auth teardown so a late alias response cannot restore revoked or downgraded access. Reopening the same calendar ID through an alias replaces the previous owner address and permissions. Revocation or a change in detail access closes the affected dialog and discards cached and pending occurrences for that calendar. Open shared details follow the refreshed calendar ID, event ID and occurrence start. A missing occurrence, changed privacy or transition to a redacted `Busy` block closes the dialog. The shared reducer omits `privacy` and clears location, description and recurrence on redaction. Personal and other authorized calendars finish loading for the selected dates before shared event read errors propagate to the caller. Auth teardown clears opened owners and cached events and invalidates pending reads. See [store cases](src/lib/stores/calendar.test.ts) and [reconnect cases](src/lib/components/PimSyncLifecycle.test.ts).
- **Calendar sharing (A3 + sharing-spec §6-A)**: `ShareCalendarDialog.svelte` — per-calendar grant/revoke with a level picker (Free/busy → `freebusy`, Can view → `read`, Full details/Editor → `write`, Owner → `admin`) via `shareCalendar`/`revokeShare`/`loadShares` (`Calendar/shareSet`/`shareGet`). **Default-visibility section** (spec 2026-06-27-sharing-delegation §6-A): rendered only when `GET /api/me/sharing` reports `defaultsEnabled: true` (the server-computed `sharing.defaults` toggle — the load fails closed to hidden); audience `Select` (Everyone in my org / A department via the user-facing `directoryTree()`; a group audience is kept display-only — no user-facing group source exists) + the shared `LevelSegment` 无/闲忙/详细 radiogroup; Save upserts the user-scope default via `setMyDefault` (`PUT /api/me/sharing/default`); a status line names the most-specific inherited org/OU/group baseline ("… — your setting overrides it"); on save failure the prior persisted value stays selected (§6-D). Client: `$lib/api/sharing.ts`. Tests: `ShareCalendarDialog.test.ts`.
- **Rooms (A3)**: `RoomFinder.svelte` — capacity-filtered bookable-room picker (`listResources` → `CalendarEvent/resourceList`); picking a room appends a `role:'resource'` attendee (the gateway books it on create).
- **RSVP** sends the event response via `rsvpEvent`. Refresh the original
  detail by calendar and event ID, also matching the start instant for a
  recurring event. Close it if the occurrence disappears. Show failures in
  that detail or, if it has closed or changed, on the calendar.
  **Delegate respond (A3).** When `listDelegations` (`Calendar/delegateList`)
  includes the organizer, “Respond on behalf of {name}” calls `rsvpOnBehalf`
  with the manager email. The gateway resolves the manager mailbox and
  checks `mailbox_delegates`.
- **Send update (A3)**: organized meetings with attendees show a "Send update" button → `sendMeetingUpdate(eventId)` (`CalendarEvent/sendUpdate`) which bumps SEQUENCE and re-issues the iTIP REQUEST.
- **Scheduling assistant** uses local date, work hours and the browser time zone. It shows the checked date range and can continue at the next unexamined day. With only the personal calendar, `CalendarEvent/queryFreeSlots` takes the verified mailbox ID in `userIds`. The self-only path cannot infer access to another calendar from a mail delegation or an email address.
- **Find a meeting time** uses the [directory availability method](../server/crates/domains/jmap/DOX.md#personal-calendar-availability) when the personal calendar and Contacts share an enabled account. Pick a directory card to resolve a person. The query uses up to 32 additional person IDs, one to seven local work windows, duration and zone. An unresolved entry sends a null position. Unknown availability, an unsupported server or an invalid reply cannot establish a free slot. Each person’s gaps refer only to the displayed windows. [AvailabilityResults](src/lib/components/calendar/AvailabilityResults.svelte) shows conflicts and ranked options.
- Before each directory lookup, group search or slot recheck, [the store](src/lib/stores/calendar.ts) compares fresh session discovery with the original username and personal mailbox. Calendar and Contacts must still share that mailbox and both grants. Cancellation covers discovery and the read. [Mailbox observers](src/lib/sync/webmail/runtime.svelte.ts) follow replacement coordinators while the picker stays mounted. A mailbox alias can carry its own primary flag alongside the user's primary address.
- [CalendarApp](src/lib/components/CalendarApp.svelte) expires suggestions after one minute. Returning to the tab repeats the current range. Expiry cancels a pending pick and unlocks search. An unknown participant withholds group suggestions. A verified empty result needs no retry. A pick first rechecks that exact interval for the same people. Only a verified free result updates the draft time. The toolbar opens a clean draft with the selected time. An existing editor retains its original baseline. Exact start and end instants belong only to that editor. Looking up a time never saves an event or books a room. With an open editor, existing invitees, optional attendees and room fields stay in the draft. Changing the list, session, identity, mailbox, date or hours retires pending results. A change to directory availability alone removes card associations and retains typed addresses as unresolved. Verify the picker, old-server fallback, stale reads and time changes with [CalendarApp.test.ts](src/lib/components/CalendarApp.test.ts), the [JMAP contracts](src/lib/jmap/availability.test.ts) and [browser scenario](e2e/DOX.md#calendar-availability).
- **Free/busy**: backend `free_busy` JMAP method integration.
- **Identities**: loaded via `loadIdentities`; used for organizer field.
- **WebSocket push & view lifetime (#555, #844, #845)**: reloads on `SyncWakeup` frames for `Calendar`/`CalendarEvent` (`SyncCoordinator` + `WebmailWakeupTransport`). `CalendarApp` keeps its visible range's due tasks in view-local `calendarTasks` via `fetchTasks` (isolated from the Tasks board's `$tasks` store), clears prior-range tasks when navigating to a new range (`loadedTaskRangeKey`), routes post-mutation reloads through `CalendarActionHost` (`refreshEvents`), allows a late drag rollback after unmount only when the cached preview still matches the original data version, occurrence token and expected times, and gates `eventsStore.load` (`isActive`, preserved across `eventsStore.reload()`), `fetchTasks`, and `refreshError` updates on `alive`, `refreshSeq`, and `eventsStore.loadSeq` (preserving action/init `error`) so late, superseded, or failed prior-range responses cannot overwrite newer months or the Tasks board. `CalendarApp`, `ContactsApp`, and `TasksApp` each gate async `onMount` initialization (replaying search/filter edits made during Contacts init while isolating `refreshError`), `SyncCoordinator` registration, and refresh callbacks (propagating `AbortSignal` + sequence/lifetime checks through personal `runPersonalRefresh` / `TasksActionCoordinator` adapter and `loadTasks` so superseded post-action reads and closed reconnects cannot leak errors or follow-up `Task/get` calls) on `alive` lifetime, unregistering on `onDestroy` so closed or superseded views issue zero reconnect refreshes while preserving other live consumers on `mailbox:primary`.
- **Container-responsive**: extracts to `<CalendarApp>` component for split-view slot mounting (M6).

---

### Contacts & GAL (`src/routes/contacts/+page.svelte`)

- **Address books**: switch between personal books and GAL from the sidebar.
  When a new contact opens before the first list arrives, bind the editor
  to the first verified selection in that login. A later book change still
  invalidates the draft target. Keep any photo and typed fields for review.
- [Personal contacts](src/lib/stores/contacts.ts) load in pages of up to 100.
  Keep one account, book, state and total across pages. Verify the position,
  distinct IDs and every requested card before publishing in query order.
  A changed search cancels the earlier read during debounce. A cleared book,
  a newer load or logout retires outstanding pages. See
  [paging tests](src/lib/stores/contacts.test.ts).
- **GAL search** uses `ContactCard/galSearch`. Import requires the same result
  and selected personal book that opened the editor. Copy the primary address,
  aliases, UPN and work phone without duplicating legacy fields. Only the
  person's primary address carries the primary flag on the new card.
- **GAL/directory address set (ARCH-004)**: the directory/GAL is **org-wide and address-aware** — `gal_search` / `directory_members` / `directory_search` return each person's FULL address set (`users.email` primary ∪ `aliases.email` ∪ `users.ad_upn`) under an `addresses` array of `{email, type: 'primary'|'alias'|'upn', isPrimary}`, deduplicated primary-first (Exchange GAL parity). The webmail renders the whole set, not just one email: `DirectoryMemberList` lists the primary plus a secondary list of aliases/UPN (each tagged with its kind), the GAL **list card** shows the primary + a `+N more` indicator, and the GAL **detail modal** lists every address with a Primary/Alias/UPN kind label. Personal contacts (which carry `emails`, not `addresses`) are unchanged. Pure shaping in `src/lib/utils/directoryAddresses.ts` (`normalizeAddresses` / `addressKindKey`); `addresses?: DirectoryAddress[]` added to `ContactCard` and `DirectoryMember`. Labels: `directory.address.{alias,upn,primary,other,emails,more}` (en/de/zh).
- **Directory tree mode** (`directoryMode`): `DirectorySidebar.svelte` shows org-chart department tree; `DirectoryMemberList.svelte` shows members of selected dept (with their full address set); loads from `src/lib/stores/directory.ts`.
- **Contact CRUD**: create/edit/detail modal with displayName, firstName, lastName, company, jobTitle, department, multi-value email array, multi-value phone array, notes, avatar.
- **Contact photo render**: the list/grid card, the detail modal, and the duplicate-merge cards render the stored contact photo via the `Avatar` `src` prop (blob at `/api/blobs/{blobId}`). The editor saves the verified upload hash and previews the selected file through a local object URL. Replacing the file, closing the editor or unmounting it releases that URL. Local `avatarSrc(c)` helper narrows `ContactCard.avatar` (`string` bare-blobId | `{blobId}`) to the URL; empty/dead/non-image blob → Avatar's initials fallback. (The `SenderCard` avatar is deliberately NOT wired — it needs a sender→contact resolve that carries the photo; see the ponytail note in `SenderCard.svelte`.)
- **Saving contacts** requires an acknowledgement for the exact creation key or contact ID. Per-item failures keep edits and photo previews in the dialog. Updates omit unchanged photos, including older stored hashes. Only a new selection needs upload verification.
- **Contact import — CSV + vCard (A4)** opens `CsvImportModal.svelte` from Import CSV.
  CSV posts the file to `/api/contacts/import/csv/preview` for headers, mapping and a
  sample. Users can adjust the field mapping (index `-1` skips a column) and choose
  skip or overwrite before posting the file, address book, strategy and mapping to
  `/api/contacts/import/csv`. A `.vcf` file skips preview and mapping. The dialog
  posts the file, address book and strategy to `/api/contacts/import/vcf`.
  Close on a clean receipt with imported or skipped records. Keep empty
  results, partial failures and rejections open with counts and errors.
  Preview and import replies belong to one opening. After dismissal, a late
  receipt can refresh the list only if it reports imported contacts.
  Bulk vCard import recognizes a complete `BDAY:YYYYMMDD`. Skip mode omits
  unsupported birthdays such as yearless dates. Overwrite rejects a card
  with an explicit unsupported birthday before replacement.
  The [Rust handler](../server/crates/domains/calendar/src/http/contacts.rs) checks
  address book ownership, parses cards and notifies other sessions after successful imports.
- **Personal contact groups (A4)**: a "Groups" sidebar section (non-directory view) lists user-created groups with member counts; "New group" + per-group edit/delete open `ContactGroupModal.svelte` (name + member picker over the `contacts` store list + a free-email input; computes an add/remove member delta on save). Selecting a group filters the main pane to its expanded recipients via `expandGroup`. Backed by the `contactGroups` store and the `ContactGroup/*` JMAP methods. Distinct from admin/SCIM org distribution lists — these are strictly per-mailbox.
- **Find and merge duplicates** shows a cluster of contacts sharing an address.
  Review one keeper and one removed entry at a time. A changed cluster or
  login invalidates confirmation. Check the exact keeper returned by
  `ContactCard/merge` before reloading. A failed reload after confirmation
  offers a read retry without repeating the write. Recheck larger groups
  after each pair. Verify the [JMAP results](src/lib/jmap/client.contract.test.ts)
  and the [editor](src/lib/components/ContactsApp.test.ts).
- Narrow views expose address books, groups and the global address list
  through Browse. On close, distinguish unmodified forms from pending edits.
  Keep valid inputs when another email or phone needs correction. Confirm
  the exact contact or group before deletion. Discard old results after a
  login change, including outstanding loads and confirmations.
- **View modes**: list vs. grid toggle.
- **Search**: `searchText` filters contacts; debounced query.
- **OrgChart** (`OrgChart.svelte`): organizational chart component.
- **Contact ranking** (`src/lib/utils/contactRanking.ts`): tracks send frequency to weight GAL autocomplete suggestions. Entry shape `{[email]: {count, name}}` (legacy bare-`number` shape still read for back-compat). Exposes `recordSend(email, name?)`, `getSendCount`, `rankContacts`, plus the A4 auto-complete cache: `suggestRecipients(query, limit)` (frequency-ranked, prefix/substring over name OR address) and `removeRecipient(email)`. Consumed by the compose recipient autocomplete.
- **Container-responsive**: extracts to `<ContactsApp>` for split-view slot (M6).

#### vCard preview and exchange (#1018)

[Pure TypeScript](src/lib/contacts/vcardExchange.ts) and [synthetic cases](src/lib/contacts/vcardExchange.test.ts)
cover one UTF-8 vCard 3.0 or 4.0 at a time. Limits are 64 KiB per card, 4 KiB per
unfolded line, 128 properties and 16 entries per list. Select public names, company,
department, title, phones, emails and HTTPS references for export. Exclude notes and
birthdays from the public preview, copy and download.
Preview returns plain text and photo alt text without loading resources. Review
all email or phone matches before choosing fields. No merge writes occur.
UI, live server and device integration, photo loading policy and the isolated
Outlook Classic comparison remain pending. Existing import and forwarding are unchanged.

#### Organization address maps (#1019)

`src/lib/contacts/orgAddressMap.ts` is a pure helper with synthetic cases in
`orgAddressMap.test.ts`. It performs no lookup or navigation. On click, show
only the approved HTTPS host and whether the service receives the postal
address (`{address}`) or coordinates (`{lat}` and `{lon}`) in query values.
Keep the address local for copying. Only explicit confirmation with current
connectivity, availability and unchanged approved template yields a link.
Cancel, missing or disabled configuration and invalid inputs yield no link.
Live server policy and postal fields, localized UI, browser and device
handoff, and isolated provider and Outlook Classic comparisons remain pending.

#### Personal contacts and calendar sync (#1016)

The [pure planner](src/lib/contacts/pimClientSyncContract.ts) and
[synthetic cases](src/lib/contacts/pimClientSyncContract.test.ts) cover one
existing personal resource. Loss of approval or a change of account, device
or login requires discarding the old replica. An unconfirmed base sync token
blocks reads and writes. CTag drift calls for a collection refresh. Competing
edits require review, writes require a strong matching ETag and confirmed
deletions block replay. Only collection sync may advance the cursor.

The sample fields cover up to 128 group IDs, UTC instants with a named zone,
counted repeats (366 occurrences, interval 1–30, five nominal years maximum)
and a reminder up to one day before start. These are synthetic bounds.
Live DAV integration, UI, persistent device wipe, revocation enforcement
and isolated Outlook Classic and native client comparisons remain pending.

#### Contact presence and DND (G08, #1176)

`src/lib/collab/presenceDndControl.ts` is a default-OFF, pure Stage 0 model
with synthetic tests only. It omits cross-tenant, external, federated and
ungranted views. Local grants expose presence or just free/busy, without
meeting details or location. A disconnected or stale session (120 seconds
in the fixture) yields unknown. Manual DND counts as busy and takes priority
on a live session. Cancellation or expiry restores current calendar and
device state. Live server authorization and calendar integration, UI,
multi-device checks and approved isolated comparisons with Skype for Business
and Teams remain pending.

---

### Notes

For private notes (#998), the [message menu](src/lib/components/mail/MessageCard.svelte) sends only the
selected mailbox, message ID and original receive timestamp to the idempotent
quick-note endpoint. Mail checks the returned page's sharing status
before opening it in [Notes](src/lib/components/notes/NotesApp.svelte). Shared
pages require a second explicit action. Retry reuses the original request and
key within the same message and discovery generation. Once the page ID is
known, retry only reads the page. Creating a notebook selects it even when
a quick note was open. The private list filters
by category and retains only titles, page IDs and pagination state. Quick
containers are absent from the notebook picker, so reopen by authorized page
read. The editor saves body, categories and color against the page revision,
shows server timestamps in local time and displays only mail link status.
An inaccessible link never supplies a preview. Sharing remains a separate copy.

The Quick Notes editor normalizes each category to NFC and collapses only
ASCII whitespace. It allows up to 20 nonempty lines before server-side
deduplication and 64 Unicode code points per normalized category. Reject
NUL and unpaired surrogates. Field errors block creation and revision saves
while keeping the draft editable. The [category filter](src/lib/notes/categories.ts)
uses the same rules for one category. Notebook outlines label unnamed
copies with a localized fallback and reopen them by page ID without
changing the saved title.

### Notes sharing

The [Notes route](src/routes/notes/+page.svelte) requires explicit Notes access in
the current member session. Each discovery generation owns a new in-memory
[store](src/lib/notes/store.svelte.ts). No Notes data enters offline storage.
The [outline](src/lib/notes/outline.ts) groups rows by parent in server order.
Owners can create subpages and [move a subtree](src/lib/components/notes/MoveNotePage.svelte)
within one notebook using both section versions and an optional sibling anchor.
Moves require non-negative safe integer section versions, a matching page
version and the same source parent.
The entire subtree must fit within eight levels. Only a moved or unchanged receipt
matching the notebook, page, section and parent confirms a move. Both section
versions must advance by one for a move or stay equal for an unchanged result.
Add files to a subpage after creation because multipart creation has no parent field.
The [editor](src/lib/components/notes/NotePageEditor.svelte) edits v1 paragraphs,
ordered and bulleted lists, direct list and task text, link marks and task status.
The read-only viewer and conflict preview [group adjacent text runs](src/lib/notes/types.ts)
within each list or task item into one display paragraph, even across mark changes.
A structural child ends the group. Editing keeps the original nodes and marks.
The 2,000-node limit includes the root and text added to empty paragraphs. Confirmed writes clear old
hits and repeat the active search. After invalidation the search field follows
the submitted query restored on reload or retry. Unsubmitted input is discarded.
See `NotePageEditor.test.ts`, `NotesApp.move.test.ts` and `store.test.ts`.

Owners create shared notebooks, select visible directory members and confirm an
independent copy against the displayed audience and source revision. Copying
excludes mail references. Editors preserve existing formatted text segments
and may save conflict copies. Download access is independent of page access.
The [client](src/lib/notes/api.ts) sends strong revision tags on removal and
uses one multipart request for an attached page. An unknown write outcome
retains the same request and operation key for explicit retry.

A Notes revocation carries decimal membership and ACL numbers. Notes never
attaches as a sync scope. The coordinator synchronously invalidates all mixed
search hits, drafts, attachment state and pending operations on a Notes control
or reconnect. The route reloads current permissions, including on restoration
from the browser back-forward cache. Check the Notes store and sync validation
tests and exercise owner, reader and editor in separate browser contexts.

### Webmail 11 collaboration acceptance (#901)

The [pure Stage 0 contract](src/lib/acceptance/webmail11CollabSurface.ts)
and [synthetic cases](src/lib/acceptance/webmail11CollabSurface.test.ts)
model task controls, request-specific approval drafts and receipts, reviewed
chat members and channel joins. Only a unique visible alias or UPN resolves
to a local member and primary email. Organization, account, user and session
IDs must match independently. This model stays **default OFF** and changes
no authority, capability or route. Live server checks, desktop and narrow
UI checks and [E2E verification](e2e/DOX.md#team-actions-901) remain pending.

#### Quick note to shared page (E05, #1109)

The [pure Stage 0 model](src/lib/notes/sharedPageCopy.ts) is default OFF and
uses [synthetic inputs](src/lib/notes/sharedPageCopy.test.ts) only. The author
must choose a shared section and its full audience. Review shows members,
selected note text and the count of excluded mail references. Only selected,
explicitly enabled reference IDs can pass, and only when the author and every
reader already have mail access. Mail bodies, attachments and grants never
transfer. Cancellation yields no page. Confirmation rechecks the preview and
returns one independent snapshot per attempt.

Live server authorization and idempotent writes, UI integration, second-device
checks and the approved isolated Outlook Classic and OneNote comparison with
two readers remain pending.

### Tasks (`src/routes/tasks/+page.svelte`)

Personal mail can supply a task title, the message ID and received instant,
and optional follow-up times. Shared inboxes withhold this action. Editors
display local minutes and preserve unedited instants. Email changes refresh
task links. Revocation retires outstanding personal and shared reads before
redacting links. Task wakeups refresh calendar deadlines. Calendar checks
returned due dates against the requested range and clears deadlines and the
open task drawer on access loss, including `accountNotFound`. List and
reading-pane reads request both follow-up times. Unflagging clears them
across loaded copies, including conversation cards. List, pane and thread
reads apply flag changes confirmed while the read was in flight.
Inbox task creation reports duplicates separately and discards feedback after
a workspace switch.

Task reads and updates remain tied to the login that sent them. A late
response cannot redirect a replacement session. Restore a copy only for
the captured task owner and original list membership. Confirm the one
requested creation or removal even when other result sections are null.
A fresh list summary can withdraw one list and restore another together.

- **View modes**: Kanban (columns by status) vs. list toggle; `viewMode` store.
- **Drag-and-drop reorder and Kanban move (QoL #20).** Native HTML drops
  insert before a card or row using visible siblings. Dropping a child on
  the next parent puts it last among its own visible siblings. Skip a drop
  before the current successor. Use `computeReorderSortOrder` to choose a
  fractional `sortOrder` accounting for hidden keys. Empty column space
  appends to the global order (V103, `tasks.sort_order`). Patch the captured
  target via `Task/set` or `TaskList/taskSet`, adding status only on a column
  change. Start and Done remain keyboard alternatives.
- **Filtered personal drops.** Hold the task through [fetchTaskOrder](src/lib/stores/tasks.ts)
  and recheck the captured session and access before writing. Read the full
  unfiltered order in pages of up to 256. Require a stable nonempty query
  state and total, unique IDs, complete rows and finite keys. Keep these
  rows out of the filtered board and My Day. A failed or retired lookup
  sends no write. A current denial clears personal rows. Unfiltered and
  shared boards use loaded rows. This read does not serialize other clients
  or repair existing equal keys.
- **Scopes and status.** The compact toolbar and desktop sidebar use the same personal, assigned and shared-list selections. The PimShell container switches at 768px. Personal searches use `Task/query`. Assigned and shared views filter only their loaded rows by status and clear that local filter on a scope change. A matching subtask remains reachable when its parent is outside the result. Keep first-use, filtered, pending and failed reads distinct.
- **Task controls.** Enter in Title and the Save button submit through one guarded form. Cards have separate detail and status buttons. Table rows keep native semantics and independently named open, checkbox, edit and delete controls. Visible priority text supplements color. Assignee and comment mention popups support arrow movement, Enter and Escape. Their Escape layer dismisses suggestions first. Close, Escape, backdrop or repeated New on a modified editor or list name requires keep or discard. A pending submitted creation can be dismissed without giving its eventual response control of a newer draft.
- **Task CRUD**: create/edit/detail modal with title, description, status, priority (0–9 numeric), due date, reminder, categories, **assignee**, **recurrence**, **parent task** (subtasks). If the editor retains later edits after an acknowledged update, compare date changes with the last confirmed schedule even when the board refresh fails. Preserve the original instant for unchanged local minutes, omit a still-empty field and send `null` to clear a stored date.
- **Task actions.** `src/lib/tasks/actionCoordinator.svelte.ts` captures the personal or shared-list target for create, update, delete, move, reorder and restore. Duplicate submissions share one action. Conflicting actions on the same task are blocked while unrelated tasks can proceed. Each successful write starts one refresh of its original target while the component and session remain active. Shared-list saves disable implicit reloads and use `refreshListTaskTarget(listId, isCurrent)` to publish only the latest result for that list and session.
- **New task confirmation.** A returned task ID releases Save and closes only the submitted dialog. The board refresh can finish later. A missing ID keeps Save locked through the refresh attempt, then reports the unconfirmed write. A rejected write starts no refresh. Save failures preserve the draft and focus its local `role="alert"`. A current refresh error stays on the originating board, even if a different draft opens. A newer read, unmount or session change invalidates stale results. Personal and shared-list loading and errors stay separate. Verify with `src/routes/tasks.test.ts`, `TasksApp.behavior.test.ts`, `tasks/actionCoordinator.test.ts` and `stores/taskLists.test.ts`.
- **U09 task reading/focus contract (#988, candidate).** Task rows use native table semantics and kanban cards are `role="listitem"`; the title is its own `View task — <title>` button and every action is named `<action> — <title>` (`Start`, `Reopen`, `Done`, `Edit task`, `Delete task`, `Mark task done`), with the completed checkbox named `Reopen task — <title>`. After a status move the list checkbox keeps focus and renames to Reopen; a moved kanban card focuses its new status action; when a status filter removes the row, focus moves to the next surviving action or the visible status filter. The View button describes status, due time and reminder. See the [U09 verification record](e2e/tasks-u09.report.md) for keyboard steps and pending Windows comparisons. Closing Edit opened from Detail returns to the opener (else the task's View trigger); a whitespace-only title focuses the first invalid field whose `aria-describedby` carries the message; an Assigned-to-me status failure is announced once by its `role="alert"` banner (no toast). Verify with `TasksApp.u09.test.ts`, `TasksApp.behavior.test.ts`, `routes/tasks.test.ts`, `PimSyncLifecycle.test.ts`; Windows screen-reader and Outlook Classic comparison remain unverified.
- **Restore copy.** After a confirmed deletion, the action remains available across navigation in the same active session. It creates a new identity with only title, description, status, priority, due date, reminder and categories. The original ID, start, assignment, recurrence, linkage, checklist, hierarchy, comments and activity are excluded. The review names the task and scope before any delete. A missing or uncertain deletion receipt blocks another attempt until the explicit check publishes a current list. The personal store returns true only when it publishes the result, including a valid empty list. Cancelling the dialog, aborting or superseding its read keeps the deletion blocked. A copy consumes its recipe once and must have a different ID. The lifetime in `src/lib/tasks/lifetime.ts` retires actions on sign-out, scope loss and membership withdrawal, including after route unmount.
- **Verification.** The Tasks stores opt into exact JMAP method, call ID, echoed scope and collection checks. Single create, update and delete results must match the command with no conflicting item or rejection; `TaskAssigned/setStatus` must echo the requested task id and status, single `TaskList/set` commands require exact list receipts, `TaskListMember/set` requires the exact list roster with no `notAdded`/`notRemoved` entries, and `TaskComment/set` requires a canonical activity ID. An unconfirmed write surfaces an error instead of refreshing as success. Unrelated callers retain optional collection fallbacks and mixed writes. See `src/lib/jmap/client.test.ts`, `client.fallbacks.test.ts` and [team actions](e2e/DOX.md#team-actions-901).
- **Subtasks (ONE level, Outlook/Gmail parity)**: a **parent-task `<Select>`** in the create/edit modal (bound to `form.parentId`) whose options come from the already-loaded `$tasks` store — top-level tasks only (`!t.parentId`), excluding self, and empty when the edited task already HAS children (so no 2-level chain can form). No server call, no autocomplete: the candidate set is bounded and local, so a native `<Select>` replaces the assignee GAL pattern. On **create** `parentId` is omitted when blank (the create reducer parses it as raw `BIGINT` — an empty string would error); on **edit** it is sent present-possibly-empty so `NULLIF(...,'')` in `jmap_task_set_update` clears it back to top-level. The reducer rejects self/cross-tenant parents. The **list view** renders top-level rows with their children indented beneath (client-side parent→children map mirroring `groupByStatus`), and each parent shows a `$derived` "N/M done" roll-up (`tasks.subtasks_progress`). Kanban is unchanged (flat by status). i18n: `tasks.parent`, `tasks.parent_none`, `tasks.subtasks_progress` (en/de/zh).
- **Assignee picker**: a debounced (200ms) GAL-autocomplete text field (`galSearch` → `ContactCard[]` dropdown; mirrors the compose recipient picker but single-value — a task has ONE assignee). Selecting a directory person stores their email; free-typing an email is allowed too. The form sends **`assigneeEmail`** (a string) — never `assigneeUserId`; the reducer (`jmap_task_set_create/update`) resolves the email to an internal user (case-insensitive) and fails the object (`notCreated`/`notUpdated`) on an unresolvable/non-internal address. Sent **present-but-empty** (not omitted) so an edit can unassign. Displayed as `assigneeName || assigneeEmail` on the kanban card, list row, and detail.
- **Recurrence**: a preset `<Select>` (Does not repeat / Daily / Weekly / Monthly / Yearly) ↔ an RFC-5545 **`recurrenceRule`** string (`FREQ=DAILY`…; '' = none), threaded through `createTask`/`updateTask` (`taskSet` passes `Partial<Task>` verbatim — no whitelist). Seeded from the task's stored rule on edit; an unrecognised rule shows a read-only "Custom" option and is preserved untouched. Completing a recurring task auto-spawns the next occurrence server-side; the UI only sets the rule.
- **In-task checklist (QoL #21)**: a compact `<Checkbox>`+`<Input>` list in the create/edit modal (below Categories) editing `form.checklist` (`{id,text,done}[]`); saved as `data.checklist` on the existing `Task/set` path (whole-array replace — the `task_checklist_normalize` reducer helper validates each item + assigns a server `id`, reused by create + update). The kanban card and list row show a `n/m` progress badge (`checklistProgress`, `tasks.checklist_progress`). Backed by the V104 `tasks.checklist` JSONB column (top-level array CHECK; item shape validated in-reducer). Distinct from the heavyweight one-level `parent_id` subtasks. i18n: `tasks.checklist*` (en/de/zh).
- **Activity feed + comments (QoL #17)**: the **detail modal** carries a collapsible `<details>` **Activity** section — the unified feed (`TaskComment/get` → `taskActivityList`) of comments (verbatim body) + system change-log rows (`status_change`/`assignee_change`/`due_change`, rendered client-side from `kind`+`meta` via `activitySystemText`). A labeled native two-row textarea posts a comment (`TaskComment/set` → `taskCommentCreate`); a lightweight caret-position **`@`-mention** trigger reuses the same debounced `galSearch(q,8)` as the assignee picker (no TipTap), collecting picked emails into `commentMentions` sent with the comment (the reducer resolves + best-effort notifies each). i18n: `tasks.activity*`, `tasks.comment_*` (en/de/zh).
- **Status grouping**: `groupByStatus` helper groups tasks by status for Kanban columns.
- **Priority display**: `priorityLabel` + `priorityColor` helpers.
- **Overdue detection**: `isOverdue` helper.
- **Date formatting**: `formatDateShort`.
- **Container-responsive**: extracts to `<TasksApp>` for split-view slot (M6).
- **Shared/team task lists (Phase 1, plan `2026-07-08-shared-team-task-lists.md`)**: available within the existing Tasks route. The service enforces current membership and role for each operation. `src/lib/stores/taskLists.ts` owns the lists array (`taskLists`), the active-view discriminated union (`activeView`: `personal`|`assigned`|`list{listId}`, switched via `setActiveView`), the assigned-to-me rows (`assignedTasks`), and the on-screen list's tasks (`listTasks`/`listState`) — a monotonic load-token guard (the `stores/tasks.ts` pin, ported) protects `loadActiveView` from an out-of-order response. **The existing kanban/list board is reused, not forked**: `TasksApp.svelte`'s `boardTasks` derived picks `$listTasks` vs `$tasks`; its coordinator adapter selects list-scoped `TaskList/taskSet` or personal `Task/set` from the captured target, never from the post-await current view. The assignee field in the create/edit form swaps to a member-roster `<Select>` when a list is active (assignment must land on a member, BZ133 server-side) — the personal view keeps the free-email GAL picker. **Assigned-to-me** (`$activeView.kind === 'assigned'`) is a separate list-mode-only render (no kanban — the only legal mutation is status) with a status `<select>` wired to `setAssignedStatus` (optimistic update; a failed status change rolls back and is announced once by its `role="alert"` banner, no toast). Sidebar nav: My Tasks / Assigned to me (open-count badge) / Shared lists (color dot + openCount + owner-only kebab — Rename/Members/Delete via the `Menu` primitive) / + New list. List creation and rename use a focused `Dialog`. A separate list deletion dialog confirms revoking members' access and returning tasks to personal lists. `TaskListMembersDialog.svelte` (new component) owns roster management: owner-only add-by-email row, self-leave/owner-remove buttons gated identically to the reducer's own authz (compares the roster row's email against `loadSession()`'s `username`). The Tasks SyncCoordinator refresh handler also calls `onTaskListPush(null)` — the shared-list seam (`notify_task_list_state`) rides the SAME `task:{mailbox_id}` channel, and the push framework abstracts it to the generic "Task changed" signal with no per-list id, so `onTaskListPush` refetches whatever's on screen rather than risk missing an update. i18n: `tasks.lists.*`/`tasks.assigned.*`/`tasks.assignee`/`tasks.unassigned`/`tasks.createdBy` (en/de/zh — zh reviewed against the Feishu 任务 vocabulary: 清单/成员/负责人). Tests: `stores/taskLists.test.ts` (view switching, monotonic-token races, captured-target refresh, push refetch scoping, optimistic-status rollback).

#### Single-submit board refresh (#945)

`src/lib/tasks/singleSubmitRefreshStability.ts` and its synthetic tests model
one task creation in pure TypeScript (Stage-0, default OFF). A local idempotency
token suppresses repeat submits. The check requires an in-flight duplicate
attempt, exactly one observed `Task/set` POST and one card for the receipt ID
on the latest refresh. It retains that ID for cleanup even if rendering fails.

The [slow-network browser case](e2e/network-resilience.spec.ts) checks the
receipt ID again on the board with `aria-busy="false"`. A push refresh can
leave old cards visible. Require exactly one matching card and one create
POST. Live server, UI and [hosted verification](e2e/DOX.md#single-task-submit-945)
remain pending. Count the isolated scenario separately from setup and
teardown, then run the unchanged strict browser workflow. No W0 promotion.

#### Native My Day planner (U07, #1020)

`src/lib/tasks/myDayPlanner.ts` is a pure, in-memory model with synthetic cases in
`myDayPlanner.test.ts`. Frozen snapshots hold ordered task IDs for one account.
Moving or removing an ID leaves the source task intact. Completion updates its
synthetic source status. The first action or explicit rollover on a later day
in the supplied time zone carries open members forward in order. Foreign
accounts and earlier days cannot change the snapshot.

`/tasks/my-day-planner` shows read-only suggestions from the last unfiltered
personal Tasks board read. The route makes no requests. Open Tasks and clear
filters to refresh it. A verified empty batch shows no tasks. Missing, failed,
partial or ambiguous reads leave the planner unavailable. A locked or revoked
session hides the panel and moves focus back to the page heading.

`stores/tasks.ts` binds that read to the current member, login, auth generation
and discovery publication. Both sessions must agree on the JMAP endpoint,
username and personal primary mailbox for Mail and Tasks. Replacing the owner
or board invalidates the preview. It expires at UTC midnight. The pure
`tasks/myDayPreview.ts` checks queried IDs and projects only task identity,
status, title, priority and UTC deadlines. V020 mail references, descriptions
and reminders stay out of the projection. Floating dates in the standalone
panel retain their calendar day. Verify with `myDayPreview.test.ts`,
`MyDayPlannerPanel.test.ts` and `my-day-planner-page.test.ts`.

Plan writes and device persistence remain unwired. Outlook Classic and
Microsoft To Do comparisons are pending. No Microsoft To Do sync is
implemented or claimed.

#### Microsoft To Do connector applicability (#1059)

`src/lib/acceptance/todoConnectorApplicability.ts` is a pure synthetic check.
It requires an approved isolated environment, matching eligible build, reviewer,
approved test account, current consent, `Tasks.ReadWrite`, synthetic data,
privacy and egress approval, and connectivity. Missing evidence stays pending.
Revocation stops the check. Offline or blocked results keep local tasks and
source mappings intact. Repeated pulls compare account, list and task IDs
and flag duplicates or conflicting normalized statuses.

The connector stays OFF and no result permits writeback. Live server, UI,
second-device and cloud permission checks remain pending, including the
isolated Microsoft To Do and Outlook Classic comparison using independent
copies of the same sample for create, offline, update, revoke and repeat pulls.

---

### Directory (`src/routes/directory/+page.svelte`)

The directory heading stays above both tabs and the narrow member view.
The organization chart lists reports under a second-level heading.
Select a department to load members. Only a successful, empty response
means the department has no members. Retry a failed page against the same
department. Ignore late results from earlier selections. In narrow views,
keep a way back to the tree. See the [directory tests](src/routes/directory/directory.test.ts).

- Standalone directory browser; org-chart + member list view of the company directory.
- Uses `DirectorySidebar` + `DirectoryMemberList` components and `src/lib/stores/directory.ts`.

#### Outlook Classic directory and delegation (#1057)

`src/lib/mail/classicDirectoryContract.ts` is a pure model for synthetic
fixtures. Select visible GAL matches by mailbox ID within the organization.
Check the actor, login and grant revision on each use. Revocation and
regrant must advance the revision. Mailbox read, send as, send on behalf,
calendar management and calendar visibility are separate. Free/busy exposes
only merged intervals from complete windows of expanded occurrences.
Live server enforcement, UI wiring and approved Windows Outlook Classic
device checks remain pending, including recipient identities, room and
recurrence behavior, and rejection of old sessions.

---

### Reminders (`src/lib/components/RemindersWindow.svelte`, A6)

The window loads the [visual rows](src/lib/components/ReminderRows.svelte)
only for an unlocked, nonempty list. The window keeps its subscription and
live region while the rows load. [Retry](src/lib/components/RemindersWindow.test.ts)
repeats only the failed import, preserving the list and announcement without
another read. Locking or clearing the list retires pending rows.
Five minutes and one hour use elapsed time even across a repeated local
hour. Tomorrow uses 09:00 on the next local calendar day.

- The Scheduled-Actions reminder surface — a fixed bottom-right panel that lists active reminders fired by the `remind` handler (calendar VALARM / task `reminder_at` / flagged email), each with a Dismiss `IconButton` + three inline snooze `Button`s (`5m`/`1h`/tomorrow); Dismiss All in the header; the panel renders **only when the list is non-empty**. Lucide `CalendarClock`/`SquareCheck`/`Flag`/`BellRing` by source type, i18n (`reminders.*`, keys already present in all three locales), token-only styling, `<section aria-label>`. **SECURITY: reminder title/body render as TEXT (never `{@html}`)** — they carry attacker-influenceable event/task text. Backed by `RemindersStore` (`$lib/stores/reminders.svelte.ts`, `$state` runes class: `load`/`dismiss`/`dismissAll`/`snooze`, all optimistic + re-sync on failure; `presetToISO(preset)` resolves a snooze preset to an absolute instant). Mounted **once per mail login** outside teardown in the authenticated shell (`src/routes/+layout.svelte`). Live refresh: on mount `store.load()`, plus `SyncWakeup` invalidation via `$lib/jmap/websocket` (`subscribeControl` / `WebmailWakeupTransport` wakeups) that re-fetches on reminder/inbox wakeup events. Backed by client.ts `reminderGet`/`reminderDismiss`/`reminderSnooze` (`Reminder/{get,dismiss,snooze}`). A polite `role="status"` region persists within one login. Login changes clear the list and retire the announcement region. Reminder wakeups refresh the panel. A scope change clears cached rows, fences old reads and reloads remaining sources. Only login teardown or unmount disposes the store. The panel keeps up to 500 seen `${id}:${snoozedUntil ?? firedAt ?? fireAt}` keys in tab-scoped `sessionStorage` under `setjoin.reminders.seen.${userId}`. Reloading the tab as the same user preserves them. Logout, an account switch or scope revocation clears them. While the vault is locked, including after reconnect or unsuccessful unlock, the panel is absent and the live region is empty. Lock clears tab storage but the mounted window keeps previously announced firing keys in memory so only new firings are announced on unlock. Successful unlock restores those keys to tab storage even if the list is empty or unchanged. Login generations stay in memory. A snoozed reminder that fires again gets a new key. Same-key refreshes do not rewrite it, emptying the list (e.g. Dismiss) clears the region, and every Dismiss/snooze control is named `<action> — <title>`. Verify with `RemindersWindow.test.ts`; exact utterance counts still need a real screen reader.

---

### Approvals (`src/routes/approvals/+page.svelte`)

Members see Approvals when `apps.approvals` is true. `ApprovalsApp.svelte` reads `GET /api/me/approvals` on mount and every minute. `pendingForMe`, `myRequests` and the rail count cover JIT role activation, outbound mail, moderated group mail, guest invitations, Drive access, Drive sharing and Drive export. Other administrative processes use their own consoles. The queue accepts decisions on existing requests only.

- **Evidence.** A guest invitation can include the requester's name, invited address and optional message. A Drive access request carries the requested permissions and grant epoch. No other consumer exposes its internal payload. Display names are optional.
- **Decisions.** `POST /api/me/approvals/{id}/decide` sends `approve` or `deny` and a comment. The UI requires a reason to deny. A Drive access approval also carries the exact decimal string epoch and may narrow capabilities, propagation, expiry and maximum uses. An own pending request can be cancelled with an empty `POST /api/me/approvals/{id}/cancel`. Expiry disables all three actions. The server checks live authority and stores the decision revision.
- **Request ownership.** The login, queue, request ID, creation time, requester, consumer and Drive grant revision keep drafts and decisions separate. Drafts stay in memory. A pending request locks only its controls. An unavailable read preserves verified drafts and offers retry. Confirmed read denial clears both queues, private details, references and badge. Poll removal returns focus to the next available queue control, or to the active queue tab when the last row is removed. Pending projections and lazy badge publication share self-exclusion by user ID or normalized email.
- **Outcomes.** Show success only for the expected `applied`, `denied` or `cancelled` response. A late response updates its original row. An older poll cannot bring back a completed request. BZ108 and BZ125 remove stale actions and leave a queue notice. BZ107 reports an authorization failure. BZ005 keeps the current mail policy in force. Only an uncertain mail release can supply a delivery reference via `X-Operation-ID`. Named status messages survive selection changes. An unconfirmed result offers a queue check without replaying the decision.
- **Verification.** See `src/routes/approvals.test.ts`, the guest and Drive detail tests, `src/lib/nav/railBadges.test.ts` [browser approvals](e2e/DOX.md#approval-workflows) and [team actions](e2e/DOX.md#team-actions-901).

---

### PdfSet

[PdfSet / 版集](src/routes/pdf/+page.svelte) (#1533) requires a matching member
session with an explicit PDF grant. The Phase A shell edits sample page
references in memory. Selection follows the page ID through moves and history.
Deleted pages stay in the rail for restoration. Rendering belongs to #1521.

The [verification badge](src/lib/components/pdf/PdfSetToolbar.svelte) starts
unverified. The [gate](src/lib/pdf/operations.ts) requires a true burn and a
successful audit with zero faux redactions and zero recoverable text in the
affected areas. Overlays always fail. The badge grants no save permission.
See [ARCH-048](../docs/adr/ARCH-048-ten-app-suite-sidecar-engines-and-exchange-clean-room.md).

The [#1521 viewport bridge](src/lib/pdfset/wasmViewportBridge.ts) defaults to
`phaseA` (sidecar). Only explicit `wasmQualification` enables offline protocol
checks. The host owns a network-free channel per authorized version, enforces
memory and deadlines, and discards the channel on grant or policy changes.
Replies and interactions require plain or null-prototype records with own
data properties. A matching sequence consumes the pending request even if
the result is malformed. Only the current completed tile accepts interactions.
P01 and the server audit of the exact burned copy remain authoritative.

Run the [dependency guard](../scripts/guards/check-pdfset-wasm-deps.py) with
`--self-test`, then `--allowlist reviewed.json --graph resolved.json` for each
candidate build. Supply separate JSON arrays of reviewed names and all resolved
packages (`name`, `spdx`, `classes`), including transitive dependencies.
Each input must be a regular UTF-8 file of at most 1 MiB. The guard rejects
symlinks and duplicate JSON keys. It matches excluded names on whole
hyphen-separated segments after normalizing case and underscores. The exact
names `artcraft-accounting` and `craft-libs-extra` still require review.

### Drive (`src/routes/drive/+page.svelte`, P1)

VersionDrawer and the read-only version graph show Delete-Protected Version,
Legal Hold (channel or case) and WORM independently. Any one blocks deletion
and overwrite of that version. Only the drawer offers a tag change, with
`canSetDeleteProtection: true` from the version list (non-guest owners and
active managers of ordinary spaces). Removing the tag leaves holds and WORM
in force. Missing or inconsistent flags, stale lists and unconfirmed writes
keep the version blocked and hide the control. A matching receipt updates
the row and requests a refresh. Changing files retires the pending request.

- **Office foundation and Drive history.** `VersionDrawer.svelte` loads `/drive/files/{id}/history` into Current, Timeline and Details. Only an absent history route (uncoded 404) falls back to the version list. A coded BZ139 or lost access clears the selected file. A 401 clears session data. Office choices are also progressive: web exposes only reducer-authorized online providers; Electron additionally asks the native bridge for installed apps after the server authorizes local-open. Online launch POSTs the short-lived token to the configured HTTPS editor, never in its URL; native local-open passes only `(spaceId,nodeId,appId)`, never a renderer path or credential. `/admin/(system)/office` is the provider task hub: configure, SSRF-safe qualify with a real synthetic save receipt, and explicit activate remain distinct `office.view`/`office.manage` actions. `/admin/(system)/apps` is the `apps.view`/`apps.manage` curated Collabora CODE test card: it requests a fixed install, polls authoritative operation state, shows digest/license/support ownership and stops at `connected_inactive`. Neither UI can directly enable an unqualified provider; every mutation requires an audit reason.

Capability-gated the same way as mail/calendar/contacts/tasks (the `appForPath` route guard in `+layout.svelte`, `'drive'` in `AppId`/`APP_ORDER`/`APP_PATHS`/`RAIL_APPS`), behind `feature.drive` (DEFAULT OFF).

- **`DriveApp.svelte`** (`src/lib/components/drive/`) owns layout + routing only (arch-hardening C7 shrank it from a data-fetching-and-mutation monolith): `SpaceList` (spaces from `GET /api/drive/spaces`, personal pinned first by SERVER order — the component never re-sorts; classification badge is icon+text together, never color-only; a `Progress` quota bar renders when `quotaBytes` is set), `DriveTree` (self-fetching lazy per-folder tree — `GET /api/drive/spaces/{id}/tree` with no `parent` for root, `?parent=` per expand, cached in a `Map`; `role="tree"`/`"treeitem"`, `aria-expanded`; Arrow-Right/Left expand/collapse, Enter opens), `FileList` (presentational; row actions rename/trash/restore/destroy call back to `DriveApp`, which performs the API call + reloads; trash-view toggle), `VersionDrawer` (timeline with a Conflict badge on any version whose `conflictOf` is non-null, Download for `regular`-classification spaces only — secure/gxp show a "View" button (P3's `SecureViewer`) instead of a download link), `MembersSheet` (self-fetching roster + manager-gated grant/revoke; its add flow reuses JMAP `directorySearch`, resolves the selected employee card's decimal `users.id`, filters current members, rejects malformed IDs, and ignores stale async responses; closing/reopening or switching `spaceId` resets the pending person, role, results, errors, and in-flight generation so grant intent never crosses contexts; guests never enter this picker because the shared SQL visibility seam excludes the guest discriminator and the authoritative Drive reducer separately forbids ad-hoc guest grants), `UploadProgress` (per-file tray, now backed by `uploadOrchestrator.svelte.ts` below). 30-second `GET /api/drive/changes` poll is the §4.2 floor (the SSE nudge is P2's sync engine). Version-save (the gxp change-note gate + the BZ149 save-as-branch offer) and upload bookkeeping moved out into their own modules (below); `DriveApp` passes them getters/callbacks for the bits that stay its own concern (selection state, tree reload, the shared banner).
- The active Drive view registers one background consumer with the shared SyncCoordinator. WebSocket and reconnect events and the 30-second polling fallback wake the same consumer. Each changes or folder page receives its remaining record and byte budgets and abort signal. ACL-filtered changes can advance the journal even when the visible array is empty. Folder refreshes stage rows until all pages from one journal head arrive, then replace the view and advance the cursor together. Expired journals rebuild from the folder snapshot's head.
- **Transport**: `$lib/drive/api.ts` calls the typed EdgeClient over `httpRequest`. Drive, Chat and Meet expose the native `ProblemError` as `DriveError`, `ChatError` and `MeetError`. Callers receive the HTTP status, request ID, code, detail and extensions such as the Drive lock holder ID. Chat and Meet use `problemFetch(base)` for JSON, void and raw responses. Drive content and preview use streaming responses. Each app owns the UI actions and localized messages for its error codes.
- **Errors**: `$lib/drive/errors.ts` — `driveErrorMessage(e, fallbackKey?)` (arch-hardening C5) is the ONE blind BZ-code→i18n mapping (`drive.errors.BZ*`) every Drive surface now calls, replacing 11 near-identical local copies (3 divergent behaviors: no localization, a narrow per-site allow-list, a wider-but-still-partial allow-list) that had drifted across components.
- **Initial uploads.** [DriveApp](src/lib/components/drive/DriveApp.svelte) keeps
  each selected file and GxP note in [initialUploads.ts](src/lib/drive/initialUploads.ts)
  for this mounted view and login. Only a successful create receipt supplies a
  retryable node ID. Retry in the original folder reuses that ID, file and note.
  It never creates a second node or adopts a file by name. Leaving the folder
  pauses a transfer. A late create receipt keeps the reservation for the
  original folder without starting a transfer elsewhere. Dismissal, revocation,
  logout, an identity change or unmount releases the local retry state.
  None of these operations deletes the server node. After a reload, review
  the file in Drive before saving a version.
- Before sending bytes and again before saving, Drive checks fresh space and node
  metadata, the parent’s create permission, the file’s write permission, its
  original name and content type, and the absence of a head or active branch.
  An uncertain result prompts a read and a listing refresh. A changed node or
  grant retires the retry. Only a version receipt can report success, a replay
  or a conflict branch. [Drive route tests](src/routes/drive.test.ts) exercise
  the picker, note dialog and retry tray.
- [upload.ts](src/lib/drive/upload.ts) hashes the file incrementally with
  `@noble/hashes` and each chunk of up to 4 MiB with WebCrypto. Retry checks
  possession with HEAD and sends only missing chunks. In ACL spaces the probe
  and PUT include the created node ID and original ACL epoch. All requests for
  one attempt share its abort signal. [uploadOrchestrator.svelte.ts](src/lib/drive/uploadOrchestrator.svelte.ts)
  owns the tray. [VersionSaveFlow](src/lib/drive/versionSave.svelte.ts) collects
  GxP notes and handles BZ149 branch prompts for existing versions.
- **Version manifest contract:** every chunk reaches `putVersion` as lossless `{sha256,size}` data. The reducer validates the size sum and fixed-size boundaries; the typed API and `upload.test.ts` guard prevent browser uploads from silently dropping `size` and turning every non-empty upload into BZ141/HTTP 422.
- **Watches**: `$lib/drive/watches.svelte.ts` (arch-hardening C7, singleton `driveWatches`) is the single reactive cache of the caller's own change-subscriptions (§5.6) — replaces `DriveApp`/`VersionDrawer`/`SubscriptionsSheet` each running a private `api.listWatches()` fetch into its own local cache, which meant toggling a watch in one (e.g. the VersionDrawer bell) never updated the other two until their own next mount/open.
- Tests: `src/routes/drive.test.ts` (space-list ordering + badge, tree a11y, version-drawer conflict badge, quota-bar `aria-valuenow`, BZ148 upload alert outside the persistent polite banner, pending storage lock notice in the banner), `src/lib/components/drive/MembersSheet.test.ts` (self-fetch, employee search/select/grant/reload, existing-member filtering, short-query floor, stale-response suppression, search error, close/reopen + space-switch reset, revoke/leave), `src/lib/stores/directory.test.ts` (current-account sentinel resolution, explicit-account preservation, missing-primary failure), `src/lib/drive/upload.test.ts` (chunk-split math, per-chunk/whole-file hash correctness, 0-byte file), `src/lib/i18n/drive-keys.test.ts` (en/de/zh key-parity + source-scan completeness gate).
- **P2 — the shared sync engine + desktop sync-status UI.** `src/lib/drive/sync/` (`types.ts`/`names.ts`/`schema.ts`/`protocol.ts`/`engine.ts`) is a **pure, adapter-pure TS package** consumed by BOTH this webmail's vitest suite (the only place it's exercised in-browser-toolchain) AND the Electron desktop shell's main process (`clients/desktop/electron/src/drive/`, five `../` up, `.js`-suffixed relative imports so both the Vite and esbuild toolchains resolve the same source) — zero Svelte/SvelteKit/Node/Electron imports anywhere in the directory; the only mode-varying seam is the `ContentStore`/`MirrorContentStore` interface FolderMirror (desktop) implements — **P3's `VaultStore` (`sync/vaultstore.ts`) is the second implementation**, see below.
- [The mirror bridge](src/lib/drive/mirrorBridge.svelte.ts) requires the native `driveMirror` capability and matching `DRIVE_MIRROR_VERSION`. `SyncStatusPill.svelte` polls status for the Drive toolbar and announces changes through `aria-live="polite"`. The plain browser has no mirror controls. On a hosted desktop, the renderer requests a scoped bearer from `POST /api/drive/native-token` at startup, after configuration and when a space reports `auth-expired`. It hands the bearer to main through `driveMirror.refreshToken`. A detached selection showing `policy-blocked` alone does not trigger renewal. Packaged Windows uses the paired session in main.
- [Selective Sync](src/lib/components/drive/SelectiveSyncSheet.svelte) offers
  regular ACL spaces only. Each opening waits for outstanding saves, then
  reads the [native selection](../clients/DOX.md#drive-roots) through a fresh
  scoped handoff. The sheet loads top-level folders for each editable selection.
  Main marks inaccessible rows unavailable, withholds their filters and keeps
  them intact on other edits. The sheet preserves prefixes absent from the folder list.
  A new Drive page recovers confirmed settings while the native service runs.
  A missing, stale or malformed selection blocks edits. Retry reads the
  settings again without starting a sync pass, even on paused spaces whose
  last pass reported expired credentials. A newly checked space stays out of
  configuration writes until its folders load. A failed first inclusion offers
  a retry on that row. Closing the sheet discards late reads. See the
  [remount tests](src/lib/components/drive/SelectiveSyncSheet.selection.test.ts).
- **Re-check all files** runs a manual pass for one included space, then refreshes
  only its top-level folder choices. It preserves exclusions in the open sheet
  without saving settings or resuming background sync. A paused mirror
  can still show `auth-expired` after handoff. Use **Retry** on that space to
  request a fresh pass. Continued expiry or a failed read leaves a retryable
  error. A locked or blocked mirror has no re-check action. The sheet also
  exposes pause, resume, open folder and the issue ledger. Use `drive.sync.*`
  labels in English, German and Chinese. See
  [handoff recovery](src/lib/components/drive/SelectiveSyncSheet.recovery.test.ts).
- **[Windows root selection](../clients/DOX.md#drive-roots) (#1000)** uses the adapter-free `rootSelection.ts` policy and `rootSelection.test.ts`. Electron provides an epoch-consistent visibility snapshot, directory observations and previously indexed heads. The policy checks stable identity, directory overlap, reserved names, explicit download grants, capacity and affected paths. The optional `SyncEngine.includesHead` hook limits Windows materialization to approved main heads. Windows grant loss revokes local content even under a selective exclusion. Full reconciliation commits cleanup before downloads and advances cursors only after the complete pass succeeds. Other stores retain branch and conflict handling.
- [Mirror downloads](src/lib/drive/sync/protocol.ts) request at most 4 MiB
  of a known version per range. Require an unredirected HTTP 206, matching
  `Content-Range` and `Content-Length`, identity or absent encoding and the
  exact byte count. Aborting cancels the stream and prevents retries.
  Playback keeps its separate streaming API and open-ended seeks.
- The adapter-free Drive sync candidates `reconcile.ts`, `resume.ts` and `revocation.ts` plan offline reconciliation, retry and receipt recovery, and grant revocation with controlled-cache purges respectively, and still need persistence, `MirrorService` integration and per-pass enforcement before enabling.
- **Drive ACL/access-governance UI and sync (V184–V193).** `NodeAccessDrawer.svelte` self-fetches the exact access projection and is the only grant/inheritance/request interaction owner; presets remain bounded and every mutation is epoch-fenced. `DriveQuickView.svelte`/`SpaceList` expose Shared with me, Shares, and Requests as virtual views without inventing folders. The UI distinguishes path-only ancestors, configured/inherited sources, request-only state, stale impact, and disabled governance in en/de/zh. `sync/engine.ts` keeps content cursor, opaque invalidation cursor, and ACL epoch separate; it consumes revocation first, runs an epoch-consistent full visibility snapshot on unknown/pruned cursors, and removes unauthorized mirror/vault bytes before exposure. A visibility snapshot requires HTTP 200 on every page and the final empty probe. Partial responses leave mirror rows and cursors unchanged. `SelectiveSyncSheet` reports quarantine/full-reconcile state. Unit, contract, Electron fake-server, and `drive-acl.visual.spec.ts` pixel tests pin desktop/mobile, light/dark, keyboard, and mismatch behavior.
- **Drive ACL mutation recovery.** Grant/request wrappers send the same UUID in
  the header and body. A 409 never auto-retries a changed mutation: grant and
  revoke retain explicit user intent after refreshing exact access; inheritance
  refreshes access and re-runs the bounded impact preview before confirmation.
- **P3 — the secure-vault ContentStore + in-app viewer (ARCH-017).** `sync/vaultstore.ts`'s `VaultStore` implements `ContentStore` (not the desktop-only `MirrorContentStore`) over `window.setjoinNative.drive` (the offline-core byte plane) + the generic `db` bridge: `fetchChunk`/`pushChunk`/`hasChunk` are thin native calls (a `tls:`-prefixed rejection is re-thrown as `DriveTlsError`, grill G's last hop before a localized hint); `putLocal` fetches only missing chunks (idempotent) and records a `dc_manifests` row (TS-owned metadata — Rust owns only `dc_chunks` bytes, never a raw `DELETE` from here); `pin`/`unpin`/`enforceQuota` implement pin-exempt LRU eviction against the space's device-side `vault_quota_mb` (distinct from the server's `quota_bytes`), evicting via `drive.deleteChunks` — never a direct SQL delete of chunk rows. `sync/nativeToken.ts`'s `getNativeToken()` mints/caches (re-mints ~60s before expiry) the same `POST /api/drive/native-token` bearer P2's `mirrorBridge` mints, via `nativeToken.ts`'s cache, never a second auth path. `src/lib/drive/opener.svelte.ts` is the spec §8.1 `SecureOpener` R4 seam — ONE v1 impl (`inAppRenderer`): reactive state (no imperative "mount a component" convention exists in this codebase — every dialog/sheet here is state-driven from its host), so `DriveApp.svelte` watches `inAppRenderer.current` and renders `SecureViewer.svelte` against it. `SecureViewer.svelte` (`src/lib/components/drive/`) dispatches by content-type: image → RAM-blob `<img>`; SVG **never** via `<img>` (routes through `sanitize.ts` + a `sandbox=""` `srcdoc` iframe instead, reusing `MessageCard.svelte`'s precedent — SVG can carry script/`foreignObject`); pdf / a `ready` office rendition → `<embed type="application/pdf">` (the browser's own PDF viewer — native feature over a pdf.js dependency); html/eml → the same sandboxed iframe; text → escaped `<pre>`; AV → a RAM blob, or (vault-mode AV, or any content over the 512 MiB RAM cap) the native loopback ticket URL (`http://127.0.0.1:<port>/t/<hex>` from `drive.serveStart`/`serveGrant`, revoked on close) — no plaintext temp file either way. Office renditions always re-ask the server (`GET /api/drive/versions/{id}/preview`, parsing a 404 problem's `detail` for the live `status=` word) rather than trusting the viewer's snapshotted `previewStatus` prop, since `getPreview` (Go) is the single source of truth and also owns the lazy `'none'→'pending'` flip. Currently only `{kind:'online'}` sources are wired from the UI (`VaultStore`'s `{kind:'vault'}` path is exercised at the unit level only — no "pin for offline" action exists yet to populate the vault from this screen). i18n: `drive.viewer.*` + `drive.version.view`, en/de/zh. CSP: the gateway header, the SvelteKit meta CSP, and Electron's `SESSION_CSP` all carry the `media-src http://127.0.0.1:*` / `connect-src`+`img-src blob:` / **`object-src 'self' blob:`** delta the viewer needs (`mailserver/internal/middleware/security.go`, `svelte.config.js`, `clients/desktop/electron/src/security/session-lockdown.ts`) — script-src is untouched everywhere. **object-src is the pdf/office `<embed>`'s own gate** (not img-src/media-src — `<object>`/`<embed>`/`<applet>` resource loading is object-src's job specifically), so a bare `'none'` there silently blanked every ready pdf/office preview with no error (B5, 2026-07-11 codebase review, fixed). Tests: `sync/vaultstore.test.ts` (node:sqlite-backed, real SQL), `sync/nativeToken.test.ts`, `components/drive/SecureViewer.test.ts`, `e2e/drive-secure.spec.ts` (I-11(b): blob/loopback-only render + the server secure gate + G3 view-audit dedupe — I-11(a) no-plaintext-on-disk is the Rust marker-scan gate in `offline-core/tests/drive_test.rs`, I-11(c) downloadURL-never-invoked is the Electron `session-lockdown.test.ts` spy).

#### Webmail 13 Drive operations and sharing (#903)

The [pure TypeScript Stage-0 contract](src/lib/acceptance/webmail13DriveOps.ts)
and [synthetic tests](src/lib/acceptance/webmail13DriveOps.test.ts) bind reads,
reviews and receipts to the current selection. Each retry gets a fresh request
object. Access loss discards the affected view. The drawer separates effective
capabilities, named grants and explicit link recipients. Lock selection, audit
identity and sharing fallback checks use current observations.

Drive stays default-OFF. This model performs no writes or cache deletion.

In the UI, `DriveApp` discards late shared and historical listings on navigation.
Background sync cannot replace a listing during folder navigation or install
root rows while shared access is pending. If the view declines a listing, sync
defers the wakeup without advancing the cursor and retries from the last
committed cursor on the next wakeup or poll.
`NodeAccessDrawer` checks the grant preview against the node, space, recipient,
preset, scope and validity bounds. A draft edit or access reload invalidates
the review. Submission uses the reviewed inputs and original ACL epoch.
Inheritance changes require matching node, space, ACL epoch and inheritance
state, a real change in the requested direction and nonnegative safe integer
impact counts. Count Unicode code points after trimming the access request reason.
Admin Drive rereads locks before breaking an active checkout and requires the
same node, holder and acquisition time. The unlock reducer has no atomic
holder or acquisition precondition, so a replacement after this read can still
be released. Admin Sharing rechecks rule identity, owner, resource, audience,
level and the same-audience fallback before deletion. A changed fallback
requires renewed confirmation. A further change detected after deletion
triggers a warning.
Personal rules use the owner's oversight projection. Organization rules show the
domain baseline. Other audiences and explicit grants still require server resolution.
The DriveApp, NodeAccessDrawer, drive-admin and sharing-admin component tests
cover these transitions.
Live server authorization, revocation and fallback behavior, UI integration,
keyboard and touch access, narrow layouts and browser E2E verification remain pending.

#### Share link audience and reissue (#1001)

`src/lib/drive/shareAudience.ts` and `shareAudience.test.ts` are a pure model
with synthetic fixtures for one node and link. Owner, direct, inherited and
link paths keep separate limits. Each link action checks the current revision,
verified member or external identity, expiry and permissions. Reissue must fit
both the previous link and the owner's current rights. Reissue and revocation
invalidate the old revision. Stale reads return no audience.

Live UI and service wiring, authoritative access checks on every request and
isolated OneDrive comparison remain pending. Revocation cannot recall plaintext
copies already downloaded.

#### Drive discovery views (#1002, synthetic only)

`src/lib/drive/discoveryViews.ts` projects Recent, Shared with me, Shares,
Favorites and scoped name search from candidate IDs and a fresh account-bound
lookup on each read. Rows, totals and suggestions use the same visible nodes.
The current parent supports return navigation. Thumbnails and previews both
require preview access to a file with a current version. Reset pagination on
scope or ordering changes and replace earlier pages when `restarted` is true.

`discoveryViews.test.ts` uses synthetic inputs. Live data, UI invalidation on
revocation, server checks at open time and isolated OneDrive comparison remain
pending. The projection cannot recall downloaded plaintext copies.

### Drive retention and disposition preview (#1003)

[`retentionLifecycle.ts`](src/lib/drive/retentionLifecycle.ts) and its
[synthetic tests](src/lib/drive/retentionLifecycle.test.ts) model per-file and
per-version decisions with an explicit clock. Each action needs a fresh,
scoped policy and effective hold lookup. Holds block destructive actions.
Review approval requires a separate disposition check. Trash, admin-bin
purge and history pruning have distinct effects. Export checks each item
and source retirement requires coverage of every listed governance rule.
The pure preview emits minimal audit metadata and proves no destruction or
recall of downloaded copies. Live server enforcement and receipts, UI and
device integration, and isolated OneDrive comparison remain pending.

### Controlled Drive file API and change notifications (#1042)

[`fileApiWebhooks.ts`](src/lib/drive/fileApiWebhooks.ts) is a pure TypeScript
model with [synthetic tests](src/lib/drive/fileApiWebhooks.test.ts). The trusted
host supplies current object rights and a fresh grant ID per authorization.
List, download and version writes require independent grants. Signed cursors
and deltas bind tenant, space, principal, app, grant, node and purpose.
Revocation, credential failure or throttling retires the grant immediately.

Only verified subscriptions can send or accept bounded HMAC hints. Unsubscribe
blocks queued hints too. Poll from the last confirmed delta even if hints are
lost, and restart listing after token expiry. Replay tracking is in memory.
Rollout stays off. Live server enforcement, key custody, durable replay checks,
UI and device wiring, and isolated OneDrive comparison remain pending.
Downloaded plaintext copies cannot be recalled.

#### Two Windows file inventories (F07, #1150)

The [comparator](src/lib/acceptance/twoDeviceFileManifest.ts) and its
[tests](src/lib/acceptance/twoDeviceFileManifest.test.ts) use synthetic
observations only. Drive stays default OFF. For one run, account and space,
align two distinct devices on the same client build and an optional gateway
by file ID. Compare Windows relative paths, sizes, SHA-256, tombstones,
conflict parents and ordered restore history. A missing row does not imply
deletion. Matching device lists without a gateway remain incomplete.

Check live paths separately in each inventory after Windows case and separator
normalization. An exact collision or a file used as an ancestor directory in
either order stops comparison with `duplicate-path` and no file results.
Tombstoned ancestors and mere text prefixes are allowed. Scope mismatches,
unexpected deletions, divergent deletion states and reported unconfirmed
queue loss also stop comparison.

Lab status stays pending even when all observations match. Live server capture,
review UI, two real Windows devices and an approved isolated OneDrive comparison
with pinned builds, event order and reviewer findings remain pending.

### Single file batch freeze and cutover (H08, #1154)

The [Stage 0 model](src/lib/migration/fileBatchFreezeCutover.ts) and
[tests](src/lib/migration/fileBatchFreezeCutover.test.ts) use pure TypeScript
and synthetic evidence only. File migration stays default OFF and requires
separate approval from mail migration. Both sides stay read-only during review.
Old client, offline or browser writes pause the batch. An unreliable delta
requires a complete full scan. Only matching approved files, version histories
and grants can switch together. Retained files need approved read-only locations.

Cancellation keeps source authority. After handoff the model rejects stale
writes and permits rollback only at unchanged, fenced snapshot revisions.
Live server enforcement and snapshot retention, admin UI, device replay and
an approved isolated OneDrive comparison remain unverified.

### Post-cutover file recovery (H10, #1169)

`src/lib/migration/filePostCutoverDelta.ts` and its tests are a default-OFF,
pure TypeScript Stage-0 model using synthetic observations. Each file has
independent contiguous source and target cursors and before/after receipts.
Stop on gaps or conflicting replay. Deletions retain tombstones. Effective
readers require both grants and exclude everyone revoked during the run.
Only a simulated pause and approval of the current snapshot can yield a
reverse proposal against an unchanged source version. Unsafe cases retain
both branches for forward repair. The model performs no writes.

Live server pause, authorization and replay, review UI, device checks and
approved isolated OneDrive comparison remain pending.

### Office editor entry points

Version rows and comparison panes show a display name or a localized
unknown author. Timeline events use the backend kind, including dotted
Office and audit actions. The version drawer uses the main head from the
receipt and then the refreshed listing. Save and restore report new versions,
conflict branches and replays separately. A timeout or an unknown commit
outcome triggers a refresh without resubmitting the change. Keep these
behaviors covered by DriveApp, VersionDrawer, CompareView and versionSave tests.

In Drive, Enter or Space on a file opens version history. The inline drawer
focuses the file heading. Overlay drawers and nested prompts use the shared
focus stack. Tab and Shift+Tab reach the editor choices, save actions and
version controls. Check out and Check in share one button to preserve focus.
Escape dismisses the innermost field or prompt first. Cancelling a change
note or branch prompt returns to Save. A refused launch leaves the editor
button available for retry. Closing history returns to the keyed file
button, or to Search or Back when the original result has disappeared.
If session expiry or lost file or folder access removes the row, dismiss
pending save prompts before focusing the alert's Close button. Keep the
file button mounted during version and label refreshes.

Word (DOCX), Excel (XLSX) and PowerPoint (PPTX) controls describe the file,
the web or desktop destination and applicable restrictions. Provider discovery
and launch still depend on existing grants. Keep focus outlines visible in
forced colors and wrap actions and scroll short dialogs at high zoom.
With the View action enabled, an empty Word preview or PowerPoint notice
can receive programmatic focus when no paragraph or slide is available.
The drawer announces save receipts, recoverable conflicts and label changes
politely. Label feedback stays out of the Save button's description.
Blocking refusals and failures use an alert linked to the affected control.
Typing and save progress stay quiet. Drive announces closure of its editing
options after the drawer unmounts. The upload tray handles errors after the
author leaves. The handoff API cannot observe external editor closure,
external saves or document comments.

The read-only grid and formula bar at `/office/excel` restore the first
workbook view's zero-based `activeTab` on open, recalculation and version
change. A missing attribute selects the first tab. The reader accepts unsigned
decimal digits with an optional leading `+` and surrounding whitespace.
Invalid or out-of-range indices block the preview and save. Browsing tabs
leaves XLSX bytes intact.

`OfficeEntry.test.ts` covers keyboard and announcement behavior in Drive
with mocked handoffs. Cross-family parity verification with native Windows
Office LTSC 2024 desktop and OS screen readers (NVDA and Narrator) remains
pending for Word, Excel and PowerPoint (#1064).

### Excel LTSC 2024 function catalog (C10, #995)

`src/lib/office/ltsc2024FunctionCatalog.ts` is a pure, default-OFF Stage 0
model with synthetic fixtures in `ltsc2024FunctionCatalog.test.ts`. It joins
the alphabetical and category indexes by spelling, preserves aliases and
index differences such as JIS, and excludes Microsoft 365-only and preview
entries. Assign each discovery a work package. A version lock describes
the supplied Windows build, language, region and redacted input, wizard
and reopen observations. It compares supplied SHA-256 digests without
fetching catalogs or opening workbooks.

When given a reviewed catalog, the [formula picker](src/lib/components/office/XlsxFormulaBar.svelte)
checks each built-in spelling and legacy alias independently. Require a
non-excluded `version-locked` row with actual availability for both input
and wizard insertion. Reopen availability is separate. Insert only a current
filtered match at the caret, leaving commit to the user. The [picker tests](src/lib/components/office/XlsxFormulaBar.test.ts)
use synthetic aliases. The Excel route keeps its formula bar read-only.
Catalog integration, device checks, authorized comparisons with isolated
Excel originals and sign-off remain pending.

### Collaborative file conflicts (F13, #1120)

[`collabLockConflict.ts`](src/lib/drive/collabLockConflict.ts) is a pure
[synthetic model](src/lib/drive/collabLockConflict.test.ts) for DOCX, XLSX
and PPTX. Desktop and cloud edits require a current base, an allowed editor,
edit access and a confirmed checkout for this user, session and ref. Expiry
allows a reclaim request. A stale base or lost checkout leaves the draft
with its caller. Explicit Save As requires separate permission and plans a
create-only sibling linked to the source, base, observed head and draft.
Revocation blocks writes. Downloaded plaintext remains outside remote control.

Live editor and Drive wiring, server-confirmed session and lock generations,
atomic save checks, durable copy history and isolated OneDrive/Office
comparison remain pending. The model neither stores edits nor changes rollout.

### Legacy macro and add-in inventory (#1007)

[`macroInventory.ts`](src/lib/extensions/macroInventory.ts) compares approved
synthetic descriptions of macros, VBA modules, XLM, Office Scripts, COM, VSTO,
Office.js, connectors and workflows with separate static reviews. Supply
plain data and record automatic triggers in `events`. A denial blocks the
item. Missing evidence, approval, capabilities or an exact sample match
leaves review pending. A reviewed null action means no native equivalent.
Events, permissions, external dependencies or side effects require separate
approval before a mapped workflow can be a native rebuild candidate.

The [synthetic tests](src/lib/extensions/macroInventory.test.ts) cover these
decisions and English, Chinese and German summaries. Retaining originals
inactive is a recommendation. Original compatibility remains unverified.
The pure model opens no files, loads no add-ins and executes or migrates
nothing. Live inventory, approval and UI wiring and host validation remain pending.

### Windows COM/VSTO boundary (#1051)

[`comVstoBoundary.ts`](src/lib/extensions/comVstoBoundary.ts) compares synthetic
metadata with an independent review and an isolated Windows Office profile.
Only an exact approved sample with trusted signature evidence, scoped permissions,
matching Office build, process bitness, dependencies, user registration and a
restore point can be a trial candidate. Browser and Electron always refuse
native loading and execution. Ribbon commands and task panes are possible web
replacements. They provide no evidence of original compatibility.

The [pure tests](src/lib/extensions/comVstoBoundary.test.ts) cover refusal and
exit decisions. Exit records describe required cleanup without performing it.
Rollout remains off. Live inventory, signature and approval checks, UI wiring,
isolated Office comparison and verified restoration remain pending. Production
Office stays untouched.

### Scripts, cloud connectors and Python in Excel (#1052)

[`assessScriptsConnectors`](src/lib/extensions/scriptsConnectorsAssessment.ts)
is a pure assessment of synthetic metadata. Only a workbook-only Office Script
rewrite without secrets or egress is a local candidate. Cloud paths require
a matching script service, connector provider or Python compute service,
isolated processing of selected inputs and separate transfer approval. Other
paths are unsupported. For authorized samples the model compares redacted
trigger, input, output, return type, retry, offline, replay and revocation
labels for the same operation. Missing evidence,
uncertain reproducibility or an unavailable required service keeps review
pending. Differences, denials and revocations block it.

[Synthetic tests](src/lib/extensions/scriptsConnectorsAssessment.test.ts) cover
these rules and English, Chinese and German summaries. Keep the original tool.
Nothing runs, uploads a workbook or requests system access. Live UI, approval
and service wiring and authorized comparisons with originals remain pending.

### Cross-host action sign-off (I14, #1157)

[`crossHostActionSignoff.ts`](src/lib/acceptance/crossHostActionSignoff.ts) is a
pure, default-OFF evidence model with [synthetic tests](src/lib/acceptance/crossHostActionSignoff.test.ts).
Use one plan per directed Word, Excel or Outlook operation. Bind both independent
copies to the approved COM/VSTO original, sample and package digests, builds,
role, locale, region, configuration and isolated receiver. An all-zero
package or sample digest invalidates the plan. An all-zero pre-rollback
or restored digest on either copy leaves return to host pending even if
the values agree. Supply redacted records only. The model loads no add-in
and delivers nothing.

Each scope compares output, permissions and state through interruption,
revocation, uninstall and return to the original host. Missing proof or an
unexplained difference stays pending. Approved differences are partial and
failed checks are unavailable. Native alternatives are listed separately.
Local results cannot certify server, second-device, peripheral or license
coverage. Live server and UI integration, device checks and authorized
isolated Windows Office comparisons remain pending. No rollout is enabled.

### Office.js add-in inspection and revocation (#1124)

[`officeJsHost.ts`](src/lib/extensions/officeJsHost.ts) inspects a structured
`office-js` manifest for Word, Excel, PowerPoint or Outlook. The trusted shell
supplies the active host and exact build plus a matrix of verified capabilities.
Unknown builds stay blocked. Requirement set versions are numeric minima.
Commands, task panes, permissions and lifecycle hooks must match declared IDs.
A partial match reports each gap with an English, Chinese or German reason label
and cannot open any entry. Inspection preserves the original HTTPS source and
version. It neither loads code nor substitutes a local plugin.

Keep the host controller in the trusted shell. Approval requires the current
review object, tenant, account and exact permission grants. Bind entry cleanup
and pending lifecycle work to their abort signals. Call `changeIdentity` on
account or tenant changes and pass `null` on sign-out. These changes and
uninstall retire the instance. Revocation and manifest replacement synchronously
invalidate the session and require fresh approval, even for a version-only
change. A rejected replacement leaves the instance closed. The gateway still
enforces data access. [Unit tests](src/lib/extensions/officeJsHost.test.ts)
use synthetic profiles and make no claim of live Office.js availability.

### Outlook mailbox actions (#1156)

[`officeJsOutlook.ts`](src/lib/extensions/officeJsOutlook.ts) is a pure model
for one approved Outlook add-in and item revision. The trusted shell supplies
the exact build, verified mailbox service, APIs, mailbox kind and effective
grants. Read, compose, attachment access, delegated or shared use and
`OnMessageSend` require separate grants. Missing evidence blocks the action.
Call `changeContext` on sender, item, mailbox or login changes (`null` on
sign-out) and `revoke` on permission loss. Bind work to the abort signal and
check `finish` against the current context before using a result. Send review
cancels pending edits and accepts one explicit verdict. No mail is sent.

[Tests](src/lib/extensions/officeJsOutlook.test.ts) use synthetic inputs only.
Rollout stays off. Live host and gateway wiring, event delivery and comparison
with an approved original add-in in isolated Outlook Classic remain pending.

### Office.js document operations (#1155)

[`officeJsDocSheet.ts`](src/lib/extensions/officeJsDocSheet.ts) binds one
approved review and one document object to exactly one of `ReadDocument`,
`WriteDocument` or `ReadWriteDocument`. The trusted shell opens entries with
an authoritative snapshot. Word supports range text, Excel a zero-based
rectangle of literal scalar values, and PowerPoint slide shape text. Only
readers can read content or subscribe to `selected` and `changed` events.
Only a matching save receipt with a newer revision publishes a change.
Failed, conflicting or uncertain saves require reopening on fresh state.
Closing or revoking an entry aborts pending work and clears listeners
synchronously. The host must enforce authorization, atomic revision checks
and durable request deduplication across approvals and terminals.

[Synthetic tests](src/lib/extensions/officeJsDocSheet.test.ts) cover the
adapter. No live bridge or rollout is enabled. Original add-in verification
remains pending separately for Word, Excel and PowerPoint. Record each
package digest and version, host builds, role, locale, selection, event order,
saved and reopened values, failures and permission changes independently.

### VSTO runtime and events (#1126)

[`vstoAddinBoundary.ts`](src/lib/extensions/vstoAddinBoundary.ts) is a pure
TypeScript model for one synthetic document run. The trusted shell supplies
the approved package ID, version and digest, both manifest checks, signature
and publisher trust, and the isolated managed Windows Office profile. Exact
Office, CLR and VSTO runtime versions, event support and capability grants
gate startup. Dispatch the reviewed sequence by position and name. Bind work
to its abort signal and revoke on policy changes. Teardown retires the session
before abort listeners run. Record uninstall recovery separately.

[Synthetic tests](src/lib/extensions/vstoAddinBoundary.test.ts) load no plugin.
Live server, UI and device integration and comparison with an approved original
on isolated Windows Office remain pending. COM, Office.js and rewrites cannot
establish VSTO parity. Rollout stays off.

### Original COM add-in boundary (#1125)

[`inspectComAddinBoundary`](src/lib/extensions/comAddinBoundary.ts) compares
redacted synthetic traces for one command, from discovery and load through
object calls, ordered events, release and unload. It checks the original
package, signer, Office bitness, isolation and per-member grants against
supplied evidence. Browser and Electron hosts are blocked. A crash or denial
stops comparison at that step and preserves the observed session state.
Office.js mappings describe separate web capabilities only.

The [pure tests](src/lib/extensions/comAddinBoundary.test.ts) exercise fixture
policy and trace differences. No code loads a plugin or verifies a signature.
Native compatibility remains unverified. Live server policy, UI and device
wiring and comparison with the approved original in isolated Windows Office
remain pending.

### Office.js original add-in sign-off (#1170)

[`officeJsSignoffMatrix.ts`](src/lib/acceptance/officeJsSignoffMatrix.ts)
is a pure review model with [synthetic tests](src/lib/acceptance/officeJsSignoffMatrix.test.ts).
Supply one plan per host, package version, build pair, sample and scope.
An all-zero package or sample SHA-256 leaves all nine checks pending even
when both copies repeat it.
Record redacted steps and results for independent copies of the same synthetic
input. Keep load, commands, events, data, task results, rollback, offline use,
revocation and uninstall rollback separate. Record missing calls explicitly
and cite an approved decision for each intentional difference.

Word, Excel, PowerPoint and Outlook share no evidence. Rewrites and retained
environments give no original-package credit. All sign-offs remain pending
and rollout stays OFF by default. Live server and UI integration, second-device,
peripheral and license checks, and independently reviewed comparisons with
approved isolated originals on fixed reference hosts remain pending.

### Self-hosted extension approval (#1050)

[`extensionApproval.ts`](src/lib/extensions/extensionApproval.ts) is a pure,
in-memory model for the trusted shell. Each frozen review binds organization,
account, extension ID, HTTPS source, host, version and requested permissions.
Admins select scopes for reading or editing documents and sending content.
Users can consent only within that selection. Manifest replacement invalidates
both decisions. Organization denial persists until a new admin decision.

Bind work to its scope's abort signal. Revocation removes access before abort
listeners run. Call `changeIdentity` on organization or account changes and
pass `null` on sign-out to retire the instance. [Tests](src/lib/extensions/extensionApproval.test.ts)
use synthetic inputs only. Rollout remains off. Live policy and identity
checks, gateway enforcement, host integration and product acceptance are pending.

### Assist and external processing (#1008)

[`prepareAssist`](src/lib/extensions/assistGovernance.ts) builds a local preview
of the action, object revision, exact text range, processor, location, retention
and exit mechanism. Explicit consent to that preview releases only the scoped
payload. The host assigns a unique request ID and supplies fresh identity,
approval, access, time and connectivity at each step. Authorize immediately
before handoff. Offline, expired, revoked or mismatched requests have no fallback.
Writeback requires confirmation of the exact plain-text result and retains its
request, approval and result trace.

[Synthetic tests](src/lib/extensions/assistGovernance.test.ts) target the pure
module. It performs no transport, storage or edits. Existing Assist callers
do not use this flow yet. Server enforcement, human review UI and live egress
verification remain pending. This work does not enable rollout.

### Native macro outcomes (#1048, synthetic only)

[`nativeMacroActions.ts`](src/lib/extensions/nativeMacroActions.ts) models two
sample workflows. `PostExpenseTotal` sums 1–1000 nonnegative integer cent
amounts and replaces one report total. `PostAndNotifyExpenseTotal` also
stages a notification for one recipient. Show the input, calculation, previous
total and each effect’s scope and approver before explicit confirmation.
The trusted caller must retain the latest returned state per tenant and actor,
pass current grants at preview and execution, and confirm the exact pending
review. Failure discards staged changes and requires a fresh preview. Only
success reserves a key. Repeating the same input returns the existing receipt
in state and changed input conflicts. Audit entries omit individual amounts.

[Synthetic tests](src/lib/extensions/nativeMacroActions.test.ts) cover this
in-memory model. It has no UI binding, durable authorization, persistence or
delivery. It runs no legacy code and makes no compatibility claim. Comparison
with approved samples in isolated original Office remains pending.

### Named VBA and XLM4 migration assessment (#1049)

[`assessVbaModules`](src/lib/extensions/vbaAssessment.ts) inventories uniquely
named VBA exports and XLM4 sheet text. It keeps exact source and one-based
line evidence for syntax, Office objects, functions, events and external
dependencies. API, COM, process, network, filesystem and XLM4 findings take
precedence (`Blocked`). Dynamic or unrecognized code needs `ManualReview`.
Only direct numeric wrappers for Abs, Sqr, Sgn or Int can be
`NativeReplacement` candidates. Other recognized code needs `RewriteRequired`.

These heuristics neither resolve the full call graph nor run macros.
English, Chinese and German summaries keep the original environment pending
approved isolated comparisons of parameters, return values and trigger order.
[Synthetic tests](src/lib/extensions/vbaAssessment.test.ts) cover static decisions
only. Windows Excel and Word comparisons and external dependencies remain unverified.

#### Photo timeline and scans (F15, #1004)

`src/lib/drive/photoScanTimeline.ts` is a pure presentation module with synthetic
fixtures only. Album references grant no access. Each call checks the current
owner/share snapshot and exact version digest before grouping or counting.
Days use the recorded offset, with upload time labeled only when capture data
is absent. Ambiguous times and scans with inaccessible pages fail closed.
Scan order and local deskew/OCR metadata preserve original page references
on processing failure. No location data or media leaves the module.
Live authorization, preview UI, device capture, PDF generation, OCR and
isolated OneDrive comparison remain pending. F15 stays off.

### Guest G4 Drive view-only behavior

`SecureViewer.svelte` reads the fail-closed session `allowDownload` hint and
combines JMAP guest identity with the independently loaded `/auth/me`
`accountType`, so a failed capability load cannot expose member affordances. A
view-only guest requests only office-PDF preview bytes, always renders
`WatermarkOverlay`, and shows a metadata-only fallback for every other format
without calling raw content. `MessageAttachments.svelte` mirrors that rule: no
image thumbnail or voice/audio raw fetch, office files open the watermarked
viewer, and download/open links remain hidden. Members and download-enabled
guests keep existing behavior; SQL remains authoritative. The Guests admin
profile copy explicitly says watermarking deters casual capture but cannot stop
screenshots or another camera.
The Chat conversations envelope reports `attachmentsEnabled:false` for a guest
claim, so Composer file, drag/drop, paste-image, and voice controls stay absent;
the reducer-backed pre-storage BZ140 remains the malicious-client authority.

---

### Collaboration apps and bots (G20, #1168)

[`appsBotsAccess.ts`](src/lib/collab/appsBotsAccess.ts) and its
[synthetic cases](src/lib/collab/appsBotsAccess.test.ts) are a pure Stage 0
design. Access defaults OFF. Each self-hosted tab, bot or meeting extension
requires separate SP-D approval and an administrator grant for its manifest
revision, entry, exit and actions. Each action checks the organization, current
user and resource. Posts identify the app and surface. With a fresh snapshot,
denial, revocation or exit drops the subscription and blocks queued delivery.
Reapproval requires a new grant generation.

No marketplace, live installation or rollout change. Server enforcement and
subscription cancellation, admin and user UI, second-device checks and an
approved isolated Teams and app directory comparison remain unverified.

### Collaboration retention and legal holds (G21, #1153)

[`policyLegalHold.ts`](src/lib/collab/policyLegalHold.ts) and its
[synthetic tests](src/lib/collab/policyLegalHold.test.ts) are a pure Stage 0
design, default OFF. Active holds block deletion and automatic expiry without
changing member visibility. History requires current membership and membership
at send time. Case access is separate, excludes subjects and limits reports to
approved fields. Export requires a distinct reviewer for the same case and
record revision. Unverified preservation stops migration.

Live server enforcement and audit, admin and member UI, second-device checks
and approved isolated Teams comparison remain pending. No rollout changed.

### Chat (`src/routes/chat/+page.svelte`, A1 Task 13 — shell only)

If bounded replay returns HTTP 409 with `cannotCalculateChanges`, the
[Chat adapter](src/lib/sync/webmail/adapters/chatOnline.ts) requests a
replacement window. A successful replacement can lower both the channel
cursor and the coordinator's wakeup sequence. It clears the old continuation
and retains pending and failed local messages. If the conversation list
refresh fails, keep the rejected continuation for retry. Session reset fences late
snapshots and access denial evicts the channel. See
[coordinator coverage](src/lib/sync/webmail/syncWebmail.test.ts).

Capability-gated the same way as mail/calendar/contacts/tasks/drive (the `appForPath` route guard in `+layout.svelte`, `'chat'` in `AppId`/`APP_ORDER`/`APP_PATHS`/`RAIL_APPS`), behind `feature.chat` (DEFAULT OFF, enforced server-side at the reducer/route layer — the client guard here is UX only).

- **`ChatApp.svelte`** (`src/lib/components/chat/`) owns the shell: first-run member empty state (no conversations — Create-channel / New-DM / Browse-channels CTAs), while a guest with zero memberships gets the honest `Waiting for access` empty state with none of those member-creation actions. The same projection applies after a guest has conversations: create/browse/New-DM, Add people, Start call, moderation, broadcast, and channel-management affordances are hidden/disabled; New DM remains unavailable until a server-authoritative `canInitiateDm` projection exists. Guests can still compose in channels the server authorizes. It owns the 2-region desktop layout (`ChannelList` | a main-pane placeholder Tasks 14/15 fill with `MessageList`+`Composer`+`ThreadPane`), mobile stack nav (`ChannelList` self-collapses via its own `cl--conversation-open` class once a channel is active — mirrors `MailSidebar`'s self-managed mobile collapse rather than the parent reaching into the child), and the three member dialogs (create-channel with a public/private `Select` defaulting public; new-DM with verified local participants or one external address; browse-channels with independent per-channel joins). Member sessions retain `subscribeEvent<ChatWireEvent>('ChatEvent',...)` on the established bidirectional JMAP WebSocket hub. Authenticated guests instead use `$lib/chat/guestEventSource.ts`'s read-only `/api/jmap/eventsource?types=*&ping=30` client: it listens only to named `chat` events, parses object JSON, drops malformed/non-object frames, and closes on component teardown. Its optional `onOpen` callback fires on the initial connection and every reconnect (on `error`, `guestEventSource.ts` closes the failed `EventSource` to suppress native fixed-interval auto-reconnect and reopens with `$lib/ws/backoff.ts`'s full-jitter exponential backoff, #389). ChatApp triggers bounded replay for its active channel on initial open. The coordinator schedules subsequent reconnects and refreshes conversations after the last page. Both transports feed the same `chatStore.applyEvent` owner: it serializes per-channel message replay and gives each auth generation one conversation-metadata request in flight plus one dirty-bit trailing rerun, so a burst never scales by event count while an invalidation arriving during an old snapshot is not lost. Reset makes the old cycle and its queued rerun inert; a failed attempt preserves readable state and still performs its already-dirty trailing retry. `federation_removed` applies immediately fail-closed before either request and cannot be erased by stale/failed responses. The store returns only the active-roster refresh intent the view owns. The guest path never asks the server to accept JMAP Request frames on a mailbox-less WebSocket. `store.svelte.test.ts` pins burst bounds, failed-first retry, auth-generation reset and fail-closed revocation; `guestEventSource.test.ts` pins two open events/valid-dispatch/malformed-drop/listener-removal/close; `ChatApp.test.ts` pins the guest-vs-member split plus missed-row backfill and conversation refresh on initial open/reopen.
- **Direct messages.** `ChatParticipants.svelte` offers `ContactCard/directorySearch` only to admitted Chat members with Contacts, a matching session username and an explicit personal primary mailbox. Active local roster choices require matching member IDs, a verified actor, explicit lifecycle flags and distinguishable names. A missing identity, unresolved number, duplicate or already-present selection blocks a partial list. Add people reviews the original local members and starts a new enlarged conversation. External messaging has a separate mode and sends only one address. Directory lookups and selections expire with their scope. A directory refusal, missing account or method, or device block clears the current selection.
- **Channel and DM receipts.** Creation requires HTTP 201 and both DM operations require 200 with a positive safe channel ID. Browse separates loading, read failure with retry, empty and results. A join has one pending operation per channel through close and reopen, and succeeds only on 204. Recheck uncertain outcomes by reading conversations or membership. Recheck the active session after decoding channel receipts and rosters. A failed refresh cannot replay a confirmed write. The server still decides channel access, guest restrictions and peer policy. Verify with `ChatApp.test.ts`, `ChatParticipants.test.ts`, `src/lib/chat/api.contract.test.ts` and [team actions](e2e/DOX.md#team-actions-901).
- The Chat view and Meet panel share one coordinator consumer per displayed channel. Member and guest reconnects, live message/reaction/pin events, and the composer's poll echo use its 64-record, 2 MiB, five-second replay budget. Old events request their row again from `seq - 1`. A burst retains the earliest requested sequence and one trailing replay. Undisplayed message events refresh the conversation list. Typing, read, presence and other ephemeral events keep their named handlers.
- While scrolled up, the [jump pill](src/lib/components/chat/MessageList.svelte)
  counts live messages newly added at the end of the active channel's top-level
  list. An edit to an existing message, a reply or an insertion in older history
  adds nothing. A new root still counts if an edited reply follows it in replay.
  Deleted roots drop out of the count. Returning to the bottom clears it.
  The **New** divider skips deleted rows and uses the read position at channel open.
  Channel and thread unread totals remain separate server values.
- If replay arrives before a send receipt, [ChatStore](src/lib/chat/store.svelte.ts)
  uses the returned message ID to remove just the pending copy. The replayed
  message keeps any later edit or deletion.
- **Chat replay cursor + session isolation (Guest G2):** `GET /chat/channels/{id}/messages/since` keeps its established bare `ChatMessage[]` body and adds `X-Setjoin-Chat-Cursor`, the same-snapshot high-water mark for complete replay or the last applied prefix for a bounded continuation. `$lib/chat/api.ts` lifts body+header into the client-only `ChatReplay` envelope; `ChatStore` keeps the cursor per channel independently of `messagesByChannel` and advances it monotonically even when the response has zero rows because every intervening edit/delete is below a guest's immutable history floor. Subsequent backfills start after that high-water mark; rendered message arrays never receive a cursor placeholder or hidden message id/content/type. The coordinator serializes each channel’s pages so the server snapshot and application order agree even for same-sequence reaction updates. A separate monotonic **auth-session generation** is mandatory: `reset()` increments it, clears every public/private user slice (conversations/messages/active channel/read/presence/typing/uploads/pending/scheduled/translations/poll caches/space promises/replay registrations+cursors), aborts uploads and timers, and makes queued/in-flight old-session continuations inert. A numeric channel reused by the next identity therefore starts at cursor 0. `api.test.ts` pins header parsing/rolling fallback; `store.svelte.test.ts` pins the hidden-gap flow, serialized snapshots, full reset, old-session replay rejection, and cursor-zero reuse.
- **`ChannelList.svelte`** — presentational list (SpaceList's prop shape: `conversations`/`activeChannelId`/`onSelect` + header action callbacks). Resolves a DM/group_dm's title from `chat_channel_roster` (memberIds minus self) and polls `GET /chat/presence` via `$lib/chat/presencePoller.ts` (jittered >=60s steady-state cadence + full-jitter exponential backoff on transient failures, #389) for the DM counterparts it renders (ponytail: "visible" == "in this list", no virtualization). Unread badge caps at 99+; a mentioned conversation gets the danger palette instead of the default accent pill (distinct styling, not color-alone — same badge shape either way).
- **Guest G2 External/lifecycle contract:** `api.ts` requires server-derived `Conversation.hasExternalMembers`, `ChatMessage.authorExternal`/`authorRemoved`, and `RosterMember.external`/`removed`; no client infers guest status from names, email domains, or current membership. `ChannelList` and the active header render their container External/外部 badge directly from `hasExternalMembers` without a channel-roster fan-out. `MessageRow` preserves historical authorship and adds External plus Removed/已移除 only from the author booleans; the settings roster does the same from its person booleans. Optimistic rows render no lifecycle badge until the server projection reconciles them.
- **Guest G2 release contract:** the admin guest console owns invite/re-invite,
  disable/enable/extend, profile CRUD/assignment, and the seven-app profile
  matrix while consuming the backend's frozen camelCase payloads. Guest detail
  loads are generation-scoped and invalidated on close or current-request
  failure, so a deferred response cannot reopen/overwrite another guest and a
  failed fetch cannot leave a backdrop-only modal. New profiles choose a named domain
  from the `guests.view`/`guests.manage`-scoped reachable-domain endpoint; edit
  keeps that ownership domain locked. The guest
  shell remains fail-closed even while capabilities are absent/errored, exposes
  only Chat plus entitlement-backed Meet, redirects every other app route to
  `/chat`, and removes member actions in both empty and
  non-empty Chat. Exact-email member
  preview is bound to the current channel and normalized email so stale
  responses cannot add a guest. The combined backend lifecycle/EventSource
  tracer plus the admin/chat/layout component suites are the G2 release gate;
  `feature.guest_accounts` remains seeded OFF after the gate.
- **Guest invite terminal-lifecycle release contract (V148):** the existing guest detail sheet renders one actionable current-invitation region and a read-only latest-10 history with exact decimal-string ids and Pending/Expired/Accepted/Superseded/Revoked/Historical outcome unavailable labels. Creator attribution is nullable and displayed as unavailable rather than inferred. Revoke sends the inspected id as compare-and-set input and refreshes on 404/409. Both the guest console and Channel Settings surface treat `invite_delivery_unconfirmed` as a committed-but-uncertain state: they show the exact id, never automatically replay create, offer refresh, and route an explicit replacement through `reinviteGuest`. en/de/zh copy and focused component/API tests pin these states.
- **`MessageRow.svelte` / `Composer.svelte`** (A3 QoL Task 15, on top of A1/A2's original build): top-level row actions are react + reply + a **⋯ overflow menu** (`role="menu"`, reusing the react-popover dismiss pattern) holding pin (channel: admin-gated via `canModerate`; DM/group-DM: any member — reads `chatStore.conversations`' own `kind`, no new prop), save (personal bookmark, self-scoped), translate (`feature.assist`-gated via `$effectiveCaps`, renders inline with a "Show original" toggle, never replacing the body), edit, delete. **Read receipts (DES-010)**: computed entirely from existing store state (`chatStore.selfUserId`/`messagesByChannel`/`peerReadSeq`) on the caller's own LATEST message only — a DM tick once the peer's watermark passes, a channel "Read by N" caption fetched via `chatApi.getChannelReaders` on render.
  - **Reactions.** Pills expose the current selection with `aria-pressed`. While
    a toggle is pending, [MessageRow](src/lib/components/chat/MessageRow.svelte)
    disables all reactions on that row, including the picker. On failure the store
    restores the prior reactions. A mounted row asks the user to refresh and
    check the message before retrying because the toggle may have succeeded.
  - **Voice.** The [composer](src/lib/components/chat/Composer.svelte) mic toggles
    `MediaRecorder` on click or tap. The queue for each channel and thread keeps the
    recording's ID and duration in memory through upload retry and reopening the thread.
    `sendVoice(durationMs, parentId, clipId)` sends one recording with an empty
    body and leaves typed text and other files for the next send. Picked audio
    files are ordinary attachments. Playback uses `<audio controls>`.
  - **Pending attachments.** With attachments enabled, retry or remove a failed
    recording before sending. A failed ordinary upload still permits text.
    If attachments become unavailable, queued files remain visible and removable
    while text can go through alone. A send collects only the ready files selected
    for that attempt. Later additions stay queued. A capability change while
    waiting cancels that selection. Send and Enter both ignore repeat submissions
    while a send is pending. Retry a failed message from its row without uploading
    again. See [composer cases](src/lib/components/chat/Composer.attachments.test.ts).
  - **Polls**: `msgType==='poll'` renders a `fieldset`/`radiogroup` (or checkbox group when `multi`) from `chatStore.pollResultsByPollId`, tallies+voter names (fixed row footprint — a clipped one-line voter list so a growing vote count never changes height), Close offered to the creator (`isMine`, since the poll's anchor-message `authorId` IS the creator — no `createdBy` field exists on `chat_poll_results` to duplicate) or `canModerate`. **Unfurl card**: a fixed ~88px card off `message.payload.preview`, collapsible, image via `chatApi.unfurlImageUrl`. **Send-later**: a split-button beside Send (quick presets + a custom-datetime dialog showing the resolved IANA timezone explicitly) plus an "N scheduled" chip opening a cancel-only queue where a failed row renders with a distinct danger badge + reason + the still-readable body. `MessageList.svelte`/`ThreadPane.svelte` both forward their own `roster` prop straight through to `MessageRow` (one-line addition each) purely for poll voter-name resolution — no other behavior change. [Message sends](src/lib/chat/api.ts) use `POST /chat/channels/{id}/messages` with `msgType` and `payload` for voice. **Per-genre split (whole-pipeline review arch #9):** the poll/call/attachment body renderers described above now live in their own components — `MessageBodyPoll.svelte` (poll render+vote+close), `MessageBodyCall.svelte` (the call card), `MessageAttachments.svelte` (voice player + image/file chips + the lightbox `Dialog`, bundled together because all three ride the SAME node-meta→content-blob resolution pipeline, incl. the module-scope `withFetchSlot` concurrency gate that moved with it) — `MessageRow.svelte` keeps the dispatch chain (`isDeleted`/`editing`/`isPoll`/`isCall`/else), the ordinary text/markdown/translation/unfurl body, and every row-level action (react/reply/pin/save/translate/edit/delete, read receipts). The sanitizing markdown pipeline (`renderChatMarkdown` immediately followed by `{@html}`, XSS-load-bearing) stayed exactly where it was — untouched, still in `MessageRow.svelte`. Tests: `MessageBodyPoll.test.ts`/`MessageBodyCall.test.ts`/`MessageAttachments.test.ts` carry the exhaustive per-genre coverage moved out of `MessageRow.test.ts`, which keeps one wiring-smoke test per genre plus everything dispatch-chain-specific (e.g. soft-delete blanking).
- **Self-identity (whole-pipeline review UX #17, closed):** `/auth/me` now projects `user_id` (authserver `session.go:Me`, straight off the validated JWT claims, R2 — never a request field); the webmail `AuthUser`/`user` store (`$lib/stores/auth.ts`) carries it as `userId`. `ChatApp.svelte`'s `resolveSelfUserId` reads `$user.userId` directly and sets `chatStore.selfUserId` from it — no roster fetch, no displayName comparison. The prior displayName-matching-against-the-first-DM-roster hack (wrong in duplicate-displayName orgs — DM titles, "mine" highlights, self read-tick filtering) is kept ONLY as a fallback for an old gateway that hasn't shipped the `user_id` field yet. Server-side `p_user_id` from the session was always the real authorization boundary regardless of this client-side identity. The New-DM dialog still takes raw comma-separated user ids (same shape as Drive's `MembersSheet` numeric-id gap — no email→userId directory-lookup route on the chat surface; unrelated to this fix).
- **Panels/views/settings (A3 QoL Task 16, pure webmail — no Go/reducer change).** `ChatApp` gained a `mainView` state machine (`'conversation'|'saved'|'threads'|'search'`) that swaps what renders BESIDE `ChannelList` in the main pane; selecting a real channel always resets it to `'conversation'`. Four new presentational components, each a one-shot `chatApi` load (no live-push arm — same "no live fetch for invisible state" posture DES-010 already accepts):
  - **`PinsPanel.svelte`** — a channel-scoped SIDE panel (not a main-view swap) reusing the exact same `.chat-app__thread-region` slide-in/mobile-overlay `ThreadPane` uses; `ChatApp` keeps the two mutually exclusive (opening one closes the other). Lists `chatApi.listPins`, each row an inline unpin action.
  - **`SavedView.svelte`** / **`MyThreadsView.svelte`** — main-view swaps for the ChannelList's two new FIXED rows ("Saved"/"Threads", Slack's "Later"/"Threads" placement, `Bookmark`/`MessageSquare` icons) added above the regular conversation list in `ChannelList.svelte`; the Threads row carries an aggregate unread badge (`chat_my_threads`' `unreadCount`, summed — `ChannelList` fetches this itself, refreshed on the same `conversations`-change effect its own `listMembers`/`getPresence` calls already ride, no new poll timer). Both resolve a channel's display NAME off `chatStore.conversations` only — a DM/group_dm row falls back to the generic "Direct message" label rather than a per-row roster resolve (ponytail, documented inline; `ChannelList`'s own `resolveDmTitles` is where that real resolution is worth the round trip).
  - **`SearchView.svelte`** — the two entry points the plan calls for: `ChannelList`'s new header search `Input` (global, Enter-submits, no live-as-you-type) and the conversation header's search `IconButton` (pre-scoped to the open channel via `initialChannelId`, with a "This channel only" `Checkbox` to broaden without retyping). Results group by channel — `chat_search` returns newest-first on the global id (see `internal/chat/AGENTS.md`), so grouping by first-occurrence order sorts groups "most-recently-active channel first" for free, no extra sort. `Load more` pages via `before` (the last-seen `messageId`).
  - **`ChannelSettingsSheet.svelte`** — the gear `IconButton` in the conversation header. One sheet, two authority levels: the per-channel `notifLevel` select is the CALLER'S OWN mute preference (every member may set it) and always renders; the `postPermission`/`broadcastPermission` selects (Task 8) are channel-wide owner/admin policy and render only when `canManage && kind==='channel'` — a plain member sees the notif control plus a one-line explanatory note instead of a disabled-and-confusing select. Saving is two independent calls (`chatApi.setChannelNotif` always-attempted-if-changed; `chatApi.updateChannel({postPermission, broadcastPermission})` only when `canManage`), then `chatStore.loadConversations()` refreshes the fields everywhere they're read. Guest G2 also threads the already-fetched active roster into this sheet for lifecycle badges and gives non-guest channel managers an exact-email preview. `activeGuest` discloses join-time versus full-history access before calling the existing `addMember`; `inviteRequired` never guesses an identity — `guests.manage` callers reuse `$lib/admin/guests`' direct invite, while ordinary members reuse the approval-backed G1 `InviteGuestButton`. A direct invite does not auto-grant the channel: the copy requires adding the guest after acceptance.
  - **Guest invite entry (Guest G1 Task 7, consumed by G2):** `InviteGuestButton` stays the ordinary-member branch after an exact-email preview returns `inviteRequired`. It remains visible-but-disabled with an explanatory tooltip when guest accounts are on but approval is off, opens a kit dialog when both effective bits are true, and strictly posts `{invitedEmail,message}` to `/api/me/guest-invites`. Success/error are inline and localized in en/de/zh; guest callers and sessions with guest accounts OFF never see the exact-email entry.
  - All four rows/click-throughs funnel into ONE handler, `ChatApp.jumpTo(channelId, seq)` — sets `mainView='conversation'` and calls `chatStore.openChannelAt` (Task 10's jump-to-message substrate), matching the plan's "all click-throughs → openChannelAt."
  - **Live fields this task exposed for the first time on the client**: `api.ts`'s `Conversation` type gained `notifLevel`/`postPermission`/`broadcastPermission` (sent by `chat_conversation_list` since Tasks 7/8, but never typed until the settings sheet needed to read them) and `updateChannel`'s parameter type widened to accept the two permission fields (the route has taken them since Task 8; the client type didn't). `ChatApp`'s `composerDisabled` — previously hard-coded `false` with a "nothing to gate on yet" ponytail comment — now reads `postPermission` for real.
  - **Mute consequence** (`ChannelList.svelte`): a conversation's own `notifLevel` drives BOTH badge visibility (`'none'` suppresses it outright; `'mentions'` shows it only for an actual mention, never a plain unread count; `'all'`/absent behaves as before) and a `BellOff` glyph + caption-color row name. This is the per-channel vocabulary (`'all'|'mentions'|'none'`) — NOT the global `user_notification_prefs.chat_notifications` (`'all'|'mentions'|'off'`), see `internal/chat/AGENTS.md`'s "two different vocabularies" note.
- Tests: `src/lib/components/chat/ChannelList.test.ts`, `src/lib/components/chat/ChatApp.test.ts`, `PinsPanel.test.ts`, `SavedView.test.ts`, `MyThreadsView.test.ts`, `SearchView.test.ts`, `ChannelSettingsSheet.test.ts`.
- **Meet↔Chat bridge UX (pipeline-review fixes, webmail-only, consuming already-landed backend keys).** `api.ts`'s `Conversation` gains `meetingId?: number | null` (`chat_conversation_list` has sent it since backend V131 — the meeting whose bridged chat this channel is) — `ChannelList.svelte`'s row icon renders `Video` + the `--accent` color (`.cl__icon--meeting`) instead of the generic `MessageCircle`/`Users` whenever `meetingId != null`, so a meeting-bridged channel reads as a call, not an unlabeled ghost channel with permanent unread. **The chat→meet huddle bridge had no SENDER**: `meeting_create` accepts `chatChannelId` (huddle: post a `'call'` card into the channel) and `MessageRow` already rendered the receiver-side call card, but nothing in webmail ever posted one — `ChatApp.svelte`'s conversation header gains a "Start call" `IconButton` (`Video` icon, next to Search/Pins/Settings), gated on `enabledApps.includes('meet')`, calling `meetApi.createMeeting({ title: activeTitle, chatChannelId: conv.channelId })` then `goto('/meet?slug=' + created.slug)` (design #14's canonical deep-link shape). **`MessageRow.svelte`'s call card** now hides the Join button (replaced by a "Meeting unavailable" caption) whenever `'meet'` is absent from `$effectiveCaps.enabledApps` — with `feature.meet` OFF, Join used to 404 code-less and dead-end into the Mail app via the layout guard's silent bounce to `$firstEnabledApp`, with zero explanation. New i18n: `chat.list.meetingChannel`, `chat.header.startCall`, `chat.call.unavailable` (en/de/zh). Tests: `ChannelList.test.ts` (meeting icon render), `ChatApp.test.ts` (Start-call visibility/gating/click), `MessageRow.test.ts` (meet-off Join guard).
- **Compliance minimum (Chat A4a Task 13, deliberately minimal per the plan).** A channel-header **WORM badge** (`ShieldCheck`, icon+tooltip) renders when `conversation.classification === 'gxp'`, and a separate **retention indicator** (`Clock`, icon+tooltip) whenever `retentionDays` is non-null — both read from `api.ts`'s `Conversation` type, which gained `classification`/`retentionDays` this task (`chat_conversation_list` has sent both since Task 8; no client type declared them until now, same pattern as `postPermission`/`broadcastPermission` before it). `retentionNotice(classification, retentionDays)` is single-homed in `store.svelte.ts` so the header tooltip and `ChannelSettingsSheet`'s new read-only Retention row can never diverge on the pinned destroy-ceiling-vs-WORM-floor wording (a swap reads as the opposite of what the knob does and destroys customer data — see `internal/chat/AGENTS.md`'s vocabulary block). **`legalHold` is deliberately never projected to end users** (tipping-off — a custodian must not learn their own channel is under hold) and **`last_purged_seq` is deliberately never projected** (provenance, not a client-visible cursor) — both decisions, not oversights. `chatErrorReason`/`chatErrorMessage` map **BZ193** → `chat.error.wormImmutable`, **BZ196** → `chat.error.rateLimited` (any other code passes the server's own `detail` through). Fixed two real gaps this task's design review found: `MessageRow.saveEdit`/`doDelete` used to `await` the store with no `try/catch` (the store re-throws) — a gxp channel's BZ193 used to leave the edit box open with zero signal and a rejected delete raised silently; both now `try/catch` + `showToast(chatErrorMessage(err), {variant:'danger'})`, and the edit box only ever clears on the success path. `#doSend`'s catch now stamps `errorCode` from a `ChatError` onto the failed row, so a BZ196-rate-limited send's Retry button finally shows a reason. i18n `chat.compliance.*`/`chat.error.*` (en/de/zh), retention wording byte-identical to `admin.chatCompliance.retention.destroyCeiling`/`wormFloor`.

#### Channel history by membership interval (#1175)

`src/lib/collab/channelHistoryWindow.ts` is a pure Stage 0 model with synthetic
fixtures only. Chat remains default OFF. A single current interval admits
messages from its join through the snapshot sequence. Removal closes access
immediately. Rejoining excludes earlier memberships and gaps. Missing or
ambiguous membership denies access even when records are retained.
Quotes, thread links, search, summary sources, attachments and offline recovery
use the same visible message metadata. Live server enforcement, UI integration,
second-device recovery and an authorized isolated Teams comparison remain pending.

#### Silent channel history import (H06, #1184)

[`channelHistoryImportSilent.ts`](src/lib/migration/channelHistoryImportSilent.ts)
and its [synthetic cases](src/lib/migration/channelHistoryImportSilent.test.ts)
model one source team and channel in pure TypeScript. Stage 0 stays default OFF.
Preview returns counts only. Restore requires an isolated target and returns a
frozen in-memory archive. Both require separate channel approval and explicit
notification suppression. No push, email or mention delivery is wired.
Retries check source message IDs against the prior archive. Member reads use
the current join window and require existing attachment access on both sides.
Live server enforcement, UI, second-device checks and an authorized isolated
Teams comparison remain unverified.

#### Team recovery after cutover (H11, #1196)

[`teamPostCutoverDelta.ts`](src/lib/migration/teamPostCutoverDelta.ts) and its
[synthetic cases](src/lib/migration/teamPostCutoverDelta.test.ts) model one
paused channel in pure TypeScript. Stage 0 remains default OFF. Replay accepts
contiguous log positions, ignores exact retries and blocks gaps or conflicts.
Removal revokes all reads immediately. Silent backfill keeps the original
author and limits readers to the source audience within their current membership
interval. Deletion survives late arrivals. A writer recommendation requires an
explicit choice and matching readback from a return or approved read-only copy.
No writes resume here. Live server enforcement, UI, second-device recovery and
an authorized isolated Teams comparison remain unverified.

#### Cross-organization chat boundary (G18, #1189)

[`federationBoundary.ts`](src/lib/collab/federationBoundary.ts) and its
[synthetic cases](src/lib/collab/federationBoundary.test.ts) are a pure Stage 0
model, default OFF. Both organizations must approve the exact partner domain,
subject and route. Guests stay local. External chat, host-scoped shared channels
and protocol federation have separate grants. Sends also require consent and
bilateral message or file permission. Each retry checks both current policy
revisions. Copy reports keep each side's retention, deletion and missing evidence
distinct. The model creates no accounts and has no connection to live Chat.
Server enforcement and cutoff, UI and second-device behavior, and isolated
Teams and Skype for Business comparisons remain unverified.

---

### Team and channel membership (G05, #1166)

[`teamChannelMembership.ts`](src/lib/collab/teamChannelMembership.ts) is a
pure, default-OFF Stage 0 model. Its [synthetic scenarios](src/lib/collab/teamChannelMembership.test.ts)
replay one team from creation. Standard channels follow the team roster.
Public discovery exposes metadata only. Private channels have separate owners
and admit only active team members with explicit grants. Owners must hand off
each affected role before removal or reassignment. Reassignment keeps team
membership and clears private grants. Rejoining starts a new history window.

Attachments stay off. The model has no live wiring or authorization role.
Server enforcement, UI integration, second-device revocation checks and an
approved isolated Teams comparison remain unverified.

#### Internal direct and group messages (G07, #1167)

`src/lib/collab/directGroupChat.ts` is a pure Stage 0 model for synthetic inputs only.
Chat stays default OFF. No route, transport, persistent queue or federation is connected.
Review binds names to internal IDs and membership versions. Offline callers retain the
command and retry with a fresh snapshot. Exact retries return the original receipt with
no new recipients. Only the author can edit or withdraw at the expected revision.
New and returning members cannot read earlier messages. Withdrawal or lost access hides
the link target and summary and halts the modeled subscription.

Live server authorization, durable idempotency, UI and second-device reconnect and
revocation checks remain pending. Teams and Skype for Business each require separate
approved isolated comparisons. Neither has been measured.

#### Private and federated chat migration (H12, #1192)

The [pure Stage 0 preview](src/lib/migration/privateFederatedChatMigration.ts)
and [synthetic cases](src/lib/migration/privateFederatedChatMigration.test.ts)
keep private chat and external federation OFF by default. Channel and mailbox
approvals grant no access. Each participant needs confirmation, authorization
and a unique existing target identity. An unmapped external identity keeps the
whole chat at source. Exclusions require approved read-only retention or the
preview stops. Each history respects the current join, exit and separate
message and attachment grants. The model writes nothing, creates no members
and sends no messages. Live server enforcement, UI and second-device checks
and an authorized isolated Teams comparison remain pending.

---

### Private chat meetings (G09, #1177)

[Model](src/lib/collab/privateChatMeeting.ts) and [tests](src/lib/collab/privateChatMeeting.test.ts)
cover pure Stage 0 synthetic scenarios only. G09 remains **default OFF** and
disconnected from the existing Start call flow. Either member of a verified
two-person DM can start a meeting and invite specific users. A forwarded link
grants nothing. Invitations grant no chat, file download or recording rights.
Revocation returns all affected media session IDs with the updated roster.
Leaving ends one session and preserves chat membership and invitations.
Live server enforcement, media eviction, UI and second-device checks, and
isolated Skype for Business and Teams comparisons remain pending.

### Channel meeting roles (G10, #1179)

[Channel meeting roles](src/lib/collab/channelMeetingRoles.ts) and its
[synthetic cases](src/lib/collab/channelMeetingRoles.test.ts) are a pure Stage 0
model, default OFF. Only the organizer invites, locks and removes. Presenters
can present, attendees can publish media and observers can only receive media
and read live updates. Channel loss leaves only independently granted rights.
Losing the last grant stops both live paths in the model. Meeting removal
blocks both sources and old links. These roles have no live Meet API mapping.
Server enforcement and eviction, UI, second-device checks and approved
Teams comparison in isolation remain pending.


### Collaboration message search and follow-up (G12, #1180)

[`messageSearchFollowup.ts`](src/lib/collab/messageSearchFollowup.ts) is a pure
Stage 0 model for [synthetic fixtures](src/lib/collab/messageSearchFollowup.test.ts).
G12 stays OFF by default. Replace the whole view on access changes. Viewer,
session, membership, history and parent checks precede literal highlighting
and counts. Jumps recheck references. Personal flags belong to the viewer,
and channel pin changes require current pin permission. Neither intent writes data.
Live server enforcement and search parity, UI wiring, second-device revocation
and an authorized isolated Teams comparison remain unverified.

#### Chat attachment revocation (G13 #1181)

`src/lib/collab/chatAttachmentRevocation.ts` and its synthetic tests describe a
pure Stage 0 model. Chat attachments are OFF by default and require approval outside
minimal SP-A. Readable text alone grants no file access. Download, attachment
search and cached handles require current membership, the admission history
floor, the bound chat space and the original message and file versions. Removal
invalidates handles immediately in the model. Rejoining cannot revive old shares.
External links confer no chat rights. Ordinary Drive grants remain separate.
There is no claim of recalling plaintext already delivered.

Pending work includes live server enforcement, UI verification of the shared
version (the UI currently resolves the node head), device cache invalidation
and an approved comparison with Teams and a controlled file service in isolation.

---

### Guest history scope (G17, #1182)

`src/lib/collab/guestHistoryScope.ts` and its synthetic tests are a pure
Stage 0 design, default OFF. Accepting an invitation grants no membership.
Only a unique guest with a current grant for an explicitly listed, guest-eligible
channel can see content from the latest join. The model exposes no directory.
Revocation, departure or either expiry immediately signals eviction across
history, files, search, realtime and meetings.

Live server enforcement and session eviction, invitation UI, second-device
checks and an approved isolated Teams comparison remain unverified.

### Directory, calendar and device status (G22, #1183)

The [pure model](src/lib/collab/directoryCalendarDeviceSync.ts) and
[synthetic cases](src/lib/collab/directoryCalendarDeviceSync.test.ts) cover
Stage 0 design only. The feature stays OFF by default. Directory and recent
conversations share contact privacy rules. Manual DND takes precedence over
calendar busy time. Expired observations become unknown. Device telemetry
requires opt-in for the same organization, user, mailbox, session and device.
Forwarded links and device switches require separate review. Legacy SIP and
external services retain their original entry. No path connects or grants access.

Live server authorization, UI integration, second-device and peripheral checks
remain pending. Comparisons with Skype for Business, Teams and Outlook in an
approved isolated directory have not run.

### Meet (`src/routes/meet/+page.svelte`, B1 core + B2 recording)

Capability-gated the same way as mail/calendar/contacts/tasks/drive/chat (the `appForPath` route guard in `+layout.svelte`, `'meet'` in `AppId`/`APP_ORDER`/`APP_PATHS`/`RAIL_APPS`), behind `feature.meet` (DEFAULT OFF); recording controls additionally gate on `feature.meet_recording` (DEFAULT OFF, B2).

Each signed-in session owns a fresh [MeetStore](src/lib/meet/store.svelte.ts).
Logout immediately disconnects live and pending rooms. Removing the slug,
leaving or reopening even the same meeting retires earlier joins, knocks,
reconnects and push reads. A replacement login cannot replay the previous
link. Accept one prejoin submission through admission and consent. While joining,
disable both join actions, device selectors and media toggles together. After
a failed join, the next preview uses the submitted microphone and camera
preferences.

On initial connection and breakout moves, apply the selected microphone
and camera IDs before enabling capture. Keep muted tracks off. An unavailable
selection or failure to start a required track disconnects the room and shows
a device error. Leave unselected devices at their defaults. See
[admission tests](src/lib/meet/store.svelte.test.ts).

On a roster change or reconnect, clear the active speaker, connection quality
and raised hand for any remote participant absent from the full roster. A
returning participant needs fresh indicators. Cached member names remain
available for the room.

The landing page keeps creation and joining in separate forms. The
[link parser](src/lib/meet/links.ts) accepts a bare code or a local public or
in-app meeting link. Only the code goes to the existing resolver. Keep the
guest creation gate on both the entry and submit paths. A single successful
creation must return HTTP 201 and a valid [meeting receipt](src/lib/meet/api.ts).
Open that meeting by ID. If the read fails, retry only the read. If creation is
uncertain, check the list without replaying the write or matching by title.
Ignore stale completions before showing a toast or opening a meeting. Show
the meeting ID and available local times to distinguish same-name sessions.
See the [landing cases](src/lib/components/meet/MeetApp.test.ts) and
[transport tests](src/lib/meet/api.test.ts).

The [public lobby](src/routes/meet/join/join.test.ts) shares the initial
session check with protected routes. Guests can enter a name. Signed-in
visitors go to the meeting. Public booking skips this check. Leaving the wait
returns focus to the editable name. The host may still see the earlier request.
Stop local polling and [preview tracks](src/lib/components/meet/PreJoin.test.ts).
Discard late admission, replacement, device and reconnect results after exit
or a change of meeting. The [shared poll](src/lib/components/meet/LobbyWaiting.test.ts)
retains its original pending cadence and rate-limit backoff. A new attempt
requires an explicit request. Recording consent still precedes connection
when the admission or reconnect reports an active recording.

- **`MeetApp.svelte`** (`src/lib/components/meet/`, arch review #A12) owns the in-meeting shell: prejoin screen, gallery/speaker layout, `ControlsBar`, bridged in-meeting chat (a meeting's chat IS a `chat_channels` row — the Chat components above render inline, no separate meet-chat implementation), self-hosted WASM background blur (probe-gated via a codec/HW try-encode probe, `@livekit/track-processors`, the one CSP delta — see the CSP note at the top of this file). **State ownership (`$lib/meet/store.svelte.ts`, `MeetStore`, arch review #A12):** the meeting/view/push slice — `view`/`meeting`/`room`/`errorMessage`/`meetings`/`sidePanel`/`whiteboardOpen`/`knockCreds`/`openGeneration`/the recording+captions+breakout+moveInterstitial fields, the view-FSM transitions (`openMeeting`/`openBySlug`/`openEndedMeeting`/`declinePreJoin`/`handlePreJoin`/`handleKnockAdmitted`/`connectRoom`/`leave`/`teardownRoom`/`teardownLiveRoom`/`loadMeetings`), and the ~240-line `MeetEvent` push-reconciliation handler (`applyEvent`, the `ChatStore.applyEvent` precedent) — lives in `MeetStore`, a rune class instantiated per mount and replaced on session teardown. `MeetStore implements MeetActionHost` directly (its fields ARE the interface — no accessor facade), fixing the PRIOR inverted-ownership shape (`MeetActionHost` mutating MeetApp's own component `$state` through get/set accessors, vs every other app where the store owns state and the component reads). `MeetStore` constructs `MeetActions(this)` and owns the generation that guards its asynchronous operations. What stayed in MeetApp.svelte (component-lifecycle territory — `$effect`s constructed in a class constructor would throw `effect_orphan` when a test instantiates `MeetStore` standalone): DOM refs + the focus-restore/disconnect/slug-deep-link `$effect`s, the `breakoutAssignments` meeting-reseed `$effect`, template-only `$derived` projections (`sheetParticipants`/`hasGuestParticipant`/`bannedList`/`chatEnabled`), the landing-page create/join form (`createTitle`/`joinLinkInput`/`createMeeting`/`joinByLink`/`extractSlug`), `galleryView`/`currentTheme`, and the `doStartRecording`/…/`doSetRole`/`doReAdmit` thin call-throughs onto `store.actions.*` (unchanged shape from arch #9, just reached via `store.actions` instead of a local `actions` instance). The WS subscription itself (`subscribeEvent('MeetEvent', (evt) => store.applyEvent(evt))`) also stays component-side, the `ChatApp`/`chatStore.applyEvent` precedent. See `actions.svelte.test.ts` for host actions, `store.svelte.test.ts` for teardown and `MeetApp.test.ts` for session, push and device behavior.
- **Guest G3 Meet shell:** authenticated guest sessions use named `meet` EventSource frames and the embedded Meet chat uses named `chat` EventSource frames; members retain the bidirectional JMAP WebSocket. Reconnect reconciles the current meeting and Chat backlog. A guest BZ215 on join alone starts an authenticated slug-bound knock; member BZ215 remains an error and member BZ187 retains the existing knock behavior. Create is hidden unless the session's fail-closed guest policy carries `allowMeetCreate`. Participant tiles and the participant sheet render External only from the signed LiveKit `setjoin.external=true` attribute (`participantAttributes.ts`), never from identity prefixes; anonymous `g:` identities keep Guest. The existing recording-in-progress interstitial and non-dismissible live banner are explicitly pinned for authenticated guests, including admission racing a recording state change.
- **B2 additions (Task 10, on top of the B1 shell):**
  - **Consent banner** — non-dismissible, driven ONLY by server state (`meeting_get`'s live recording state via `MeetEvent`/`recording_state` pushes — never local/optimistic state; a client that missed the push still sees the truth on its next poll/reconnect). Maps `requested|active|stopping` → visually "recording ON" (the truthful lifecycle: a stop shows `stopping…` immediately, `stopped` only lands once `egress_ended` actually confirms it — never a premature "recording off" the moment a host clicks Stop).
  - **Join interstitials** — both the member and the guest-lobby belt show the SAME truthful recording-state banner before granting a live view of the room, so nobody joins (or is admitted into) a recording mid-flight without warning; this is the disable-recording-when-guest-present invariant's CLIENT-side mirror of the server's `FOR UPDATE`-enforced BZ199 (the client never trusts its own copy — a race is still resolved server-side, this is UX only).
  - **Recording controls** (`ControlsBar`) — host/cohost-only start/stop button; in-flight states disable the confirm control and show an in-progress chip/`stopping…` label rather than a spinner-less no-op; `egressBusy` (503, distinguishable RFC7807 `code`) renders its own toast copy, not the generic "could not start" message.
  - **Recordings list w/ playback** — a per-meeting list (from `meeting_get`'s `recordings[]`, host/cohost + post-end attendee visible only, `meeting_attendee_role`-gated server-side) with inline playback off the Drive content route (`GET /api/drive/versions/{id}/content`, the same Range-streaming path any Drive file uses — no separate meet-recording byte path).
  - **Attendance panel + CSV** (the third B1-inherited-by-name item) — reads `meeting_get`'s `attendance[]` (host/cohost + post-end, same gate as recordings), renders a table, and exports CSV client-side (no server export route — the array is already small and host-only).
  - **Always-mounted live region + interstitial focus move** (design review D-5): the recording-state announcement region is mounted unconditionally (not created/destroyed with the banner) so a screen reader never misses a state flip that happens between two DOM-diff passes; opening a join interstitial moves focus into it.
  - i18n: full en/de/zh triads for every string above, `formatDateTime` for every timestamp, a never-blank-name fallback for a recording's display name.
- **Unauthenticated guest join page** (B1) — the one public Meet surface; guests get media + reactions only, no chat rail (no `users` row — guest-accounts program), no recording controls (host/cohost only) and no recordings-list access (arm 3 keys on `users` rows, guests have none — `docs/features.md`'s Meet entry).
- **ponytail gap**: no numeric self-user-id exposed to the client beyond what B1 already resolves (same shape as Drive's `MembersSheet`/Chat's New-DM gap) — not new to B2.
- Tests: component tests for the consent banner (server-state-only, never local-state regression), the interstitial gate, and the recording controls' in-flight/egressBusy states; e2e coverage rides the existing Meet B1 suite plus the B2 additions above.
- Full server-side contract + the B2 honesty ledger (live Valkey+Egress round-trip not run in this sandbox): `mailserver/internal/meet/AGENTS.md`.
- **Meet↔Chat bridge UX (pipeline-review fixes, webmail-only).** `MeetApp.svelte`'s `doEnd`/`doLock`/`doKick`/`doSetRole`/`createMeeting`/`loadMeetings` used to catch failures into `errorMessage`, a `$state` that only ever renders when `view==='error'` — none of those six handlers set that view, so a failed host-control action (or a failed create/list) vanished with zero UI feedback. All six now `showToast(errText(e))`, the SAME idiom the recording/captions handlers already used. **Huddle non-member chat gating (V131 consequence)**: `api.ts`'s `Meeting` gains `chatChannelMember?: boolean` (`meeting_get` — whether the caller is actually a member of `chatChannelId`; `normalizeMeeting` defaults it `true` so a pre-V131 server response, where every bound channel WAS auto-join, behaves unchanged) — `MeetApp.svelte`'s chat-panel/Poll gates (`onOpenChat`/`onOpenPoll`/the `sidePanel==='chat'` render) now additionally require `meeting.chatChannelMember`, so a participant who joined a huddle bound to a pre-existing channel they are NOT a member of (Slack semantics: meeting only, never the channel's history) never sees an empty/erroring chat panel. **`MeetChatPanel.svelte`** never called `chatStore.loadConversations()` — `MessageList`'s `markReadIfEligible` looks the channel up in `chatStore.conversations` before marking anything read, and `chatStore.openChannel()` alone never populates that array, so a message read live in-meeting was never actually marked read (a phantom unread left behind once the meeting ended); fixed with an `onMount` call. Tests: `MeetApp.test.ts` (toast-on-failure for all six handlers, behavioral for lock/end/createMeeting + a structural regex pin for all six; the `chatChannelMember` gating), `MeetChatPanel.test.ts` (`loadConversations` called on mount), `api.test.ts` (`chatChannelMember` default/pass-through).
- **B1 live-gate ledger fixes (2026-07-16, webmail-only, three own commits).** The B1 webmail-UI authority-flow run ledgered three UI gaps in `TODOS.md`'s Meet B1 section, since fixed. **Kicked member freeze:** `notify_meet_state`'s fan-out excludes the just-kicked identity itself (`meeting_kick` stamps `left_at` before the `PERFORM` runs, and the fan-out `SELECT` filters `left_at IS NULL`) — the kicked member's own client never sees the `participant_kicked` push, so the only signal it gets is LiveKit's own `Disconnected` event with reason `PARTICIPANT_REMOVED` (`room.svelte.ts`'s `disconnectReason` field existed for exactly this but had no consumer). `MeetApp.svelte`'s pre-existing breakout-disconnect `$effect` now checks `disconnectReason` FIRST, ahead of the breakout auto-return branch (a kick landing mid-breakout must show the removed view, not race a doomed `rejoinMain()` — `banned_at` would just reject the `join` with BZ186), and transitions to a new `'kicked'` `MeetView` via `teardownLiveRoom()` (stops media, nulls `room` — idempotent on the effect's own rerun, no reintroduction of the BZ190-rejoin retry-loop class fixed in `fc7672f8`). **Re-admit affordance:** `meeting_set_role` IS the re-admit path (its own comment: assigning a role to a banned identity clears `banned_at`) — the SAME reducer call the pre-existing "Make co-host" button already wires, so no new backend route. `ControlsBar`'s participants Dialog gained a host/cohost-only "Removed from this meeting" section (new `banned`/`onReAdmit` props) built from the Meet store's `bannedMembers`. It is seeded from the meeting's `banned` projection, updated by the `participant_kicked` event and cleared only on the confirming `participant_role` push (push-is-truth, never optimistic on the Re-admit click itself — the recording/captions/breakouts genre). Re-admit is confirm-free (reversible — a re-kick is one click away), unlike kick's confirm Dialog. The room remembers member display names until teardown so a media disconnect before the kick notification still produces a named Re-admit row. **Raw identity leak:** `MeetingRoom.svelte`'s leave a11y announcement used the bare LiveKit identity (`u:1 left the meeting`) instead of resolving `.name` the way the "joined" branch already did — fixed with a small identity→name cache populated every render while a participant is still present, plus a generic `meet.a11y.someone` ("A participant") fallback (never the raw identity) for a participant who never set a display name. Tests: `MeetApp.test.ts` (kicked-view transition incl. the mid-breakout-priority and no-auto-rejoin-loop cases, the banned/re-admit push lifecycle), `ControlsBar.test.ts` (the Removed section's visibility/confirm-free Re-admit), `MeetingRoom.test.ts` (leave announcement name resolution + the no-display-name fallback).
- **B3 Task 6 (store-layer plumbing — Task 7 built the first panel on top):** `$lib/meet/api.ts` gains `Breakout {breakoutId, idx, title, roomName?}` + `openBreakouts`/`assignBreakout`/`closeBreakouts`/`joinBreakout` (the `breakouts.go` wire shapes verbatim); `Meeting` gains `breakoutsEnabled`/`breakouts`/`myBreakoutId`/`captionsEnabled`/`captionsOn` — additive-safe: a private `normalizeMeeting()` defaults all five on every route returning a `Meeting` (`getMeeting`/`listMeetings`/`resolveSlug`/`join`'s nested `meeting`) so a pre-Task-7/13 server response still type-checks AND behaves at runtime, never `undefined`. `$lib/meet/room.svelte.ts`'s `MeetRoom` constructor gains a second arg, `attestedCcIdentity = ''`. The data-channel envelope (`#handleData`) grows three families: `{t:'cc', sid, p, text, final}` enters the six-entry `captionSegments` ring only from the attested sender. An empty `attestedCcIdentity` accepts no captions (F8). `{t:'wb', elements}` / `{t:'wb_req'}` / `{t:'wb_sync', part, of, seq, elements}` drive the whiteboard — `sendWhiteboard` (unchunked live delta), `requestWhiteboardSync` (asks any peer for the full board), `sendWhiteboardSync` (chunks a full-state answer at `WB_CHUNK_BYTES = 14000` — F15, LiveKit's ~15KiB reliable-data cap — into sequence-numbered parts a receiver reassembles out-of-order-tolerant, discarding an in-flight buffer the moment a newer `seq` supersedes it), `onWhiteboard`/`onWhiteboardRequest` (single-listener subscriptions Task 9's `WhiteboardPanel` wires). `moveTo(token, wsPath)` is the D1 forced-breakout-move choreography — the self-hosted SFU has no `MoveParticipant`, so a move is disconnect-the-old-`Room` + build-and-connect-a-fresh-one with the child token, preserving `localMuted`/`localCameraOff`/`blurEnabled` across the ~1-2s gap (device state is session-scoped); per D4, room-scoped state does NOT survive the move — `captionSegments`, `finalsLog`, and any in-flight `wb_sync` reassembly buffer are cleared, and the new room immediately re-issues `requestWhiteboardSync()` since the whiteboard is per-room, never inherited from the room just left. **B3 retro fix (eng finding #9):** `moveTo` also calls `oldRoom.removeAllListeners()` before reassigning `this.room` (a stray event still in flight on the disconnected old `Room` must never mutate state through a closure that reads `this.room`/`this.*` as if it were live) and resets every other room-scoped field a move could otherwise leak across — `raisedHands`/`reactions`/`dominantSpeakerId`/`connectionQuality`/`disconnectReason`/`screenSharing`.
- **B3 Task 7 (BreakoutsPanel + the forced-move/auto-return choreography — the first B3 panel; Task 8's Q&A tab and Task 9's WhiteboardPanel reuse its side-panel mechanism/main-stage precedent respectively):** SQL step 0 first — `meeting_read.sql`'s `meeting_get` gains `breakoutsEnabled` (the `recordingEnabled` toggle-read genre, `feature.meet_breakouts`), `breakouts[]` (ALWAYS-present anti-oracle array, `{breakoutId, idx, title}` for ANY participant, PLUS a per-row `assignees[]` key — present ONLY on a host/cohost's projection, absent entirely, not merely empty, for a plain member — of `{identity, displayName}`), and `myBreakoutId` (the caller's own assignment, null for a roaming host/cohost per D7). `sql/tests/meet_read.pg` grew from 34 to 52 assertions pinning all three.
  - **`BreakoutsPanel.svelte`** (new, host/cohost-only): a count `Select` (1–20, the "stepper"), an `autoAssign` `Switch`, Open → `openBreakouts`; once open, per-assignable-participant `Select`s (D3: `g:` guests and self are filtered client-side — banned/departed participants are never in the LIVE roster `MeetApp` feeds it to begin with, so nothing else needs filtering) calling `assignBreakout`; Close all (in-flight-disabled). Two local-state mirrors reseeded from props on every change (the `LobbyPanel` pattern): `rows` (structural room list) and `localAssignments` (identity→breakoutId, optimistic). `assignments` is fed by `MeetApp`'s own live panel map (`breakoutAssignments`, updated on every `breakout_assigned` push with **zero re-fetch**), not the `breakouts[].assignees` snapshot directly — that field's only consumer is `MeetApp` seeding the map once per load/refetch.
    **B3 retro fix (design finding #4):** `assign()`'s optimistic write is reverted on a genuine failure now, not unconditionally kept. `meetApi.assignBreakout`'s rejection is branched on `MeetError.status`: **5xx** (the eviction-502 case — the reducer's own assignment already committed, only the route's `RemoveParticipant` eviction call failed and the worker heals it) keeps the optimistic write and shows the informational `meet.breakouts.assignFailed` ("saved") copy, unchanged from before; **4xx/network** (a genuine BZ201 anti-oracle rejection, or no response at all) REVERTS `localAssignments[identity]` to its prior value and shows the new `meet.breakouts.assignRejected` ("could not assign — please try again") copy instead.
    **B3 retro fix (design finding #1 — host/cohost roaming):** the panel gained a per-room "Join" button (`onJoinRoom?: (breakoutId: number) => void`, the `onOpenChat` hide-when-undefined idiom — undefined hides every button; the panel is host/cohost-only to begin with, so a plain member never reaches this component) wired in `MeetApp` to the SAME `moveToBreakout` choreography a forced assignment uses, plus a "Return to main" affordance (`onReturnToMain?: () => void`, wired to `rejoinMain`) shown while `selfCurrentBreakoutId !== null` — a new prop mirroring `MeetApp`'s own `currentBreakoutId`, since a host/cohost's server-side `meeting_participants.breakout_id` stays NULL even while roaming (D7) and this client-tracked value is the only place that fact is knowable. Before this fix a host/cohost had NO way to visit a breakout room at all despite the reducer/route layer fully supporting it — stranded alone in main, the core host loop every competitor has. i18n: `meet.breakouts.joinRoom` (reuses `meet.breakouts.mainRoom` for the return affordance), full en/de/zh triads.
  - **`MeetApp.svelte`** — `sidePanel: 'chat' | 'breakouts' | null` replaces the old bare `showChat` boolean (design D6's exclusive side slot — opening one closes the other; `ControlsBar`'s new `onOpenBreakouts`/`breakoutsEnabled` props mirror `onOpenChat`, gated inside the same host/cohost block as the recording button, the `Columns3` icon). `currentBreakoutId` (which room the SELF caller is actually connected to — seeded from the FRESH `join()`/`joinBreakout()` response at every `connectRoom`/`rejoinMain` call, never a stale pre-join snapshot, B3 retro fix eng finding #7/#11) drives the top-anchored banner swap: `meet.breakouts.notRecorded` replaces `RecordingBanner` while non-null (§9, DN4). The move choreography (`moveToBreakout`/`rejoinMain`) shows a `position:fixed;inset:0` interstitial (design D6 "over everything" — video grid, side panels, AND `ControlsBar`, since the caller has no working media during the gap anyway) that takes focus on mount (the B2 D-5 lesson) and restores focus to the room-main region on exit (B3 retro fix design finding #11 — focus used to drop to `<body>`) and is guarded, both for its own transient connectionState blips during `room.moveTo`'s internal teardown+reconnect AND against a meeting-switch racing in mid-move, by the pre-existing `openGeneration` counter (read-only here) plus `moveInterstitial === null`. D1's one-retry is a **plain loop-local counter inside `moveToBreakout`** (`for (let attempt = 0; attempt < 2; attempt++)`), not persisted component state — it cannot outlive a single call, so there is nothing for `teardownLiveRoom` to separately clear for it. `breakout_closed`, the D1 move-failure fallback, an unexpected mid-breakout `Disconnected`, AND a roaming host/cohost's own "Return to main" click all route through the SAME `rejoinMain()`, which uses the plain `join` route (not `joinBreakout`) and re-seeds `recordingActive`/`captionsOn` from ITS OWN response (D3: a member returning into a live recording sees the banner, asserted not assumed). `teardownLiveRoom` additionally clears `sidePanel`/`breakoutAssignments`/`currentBreakoutId`/`moveInterstitial`/`whiteboardOpen` (D4) — `captionSegments`/`finalsLog`/the wb reassembly buffer are `MeetRoom`-internal and die with the room object itself, nothing extra to clear here.
    **B3 retro fixes (post-Task-18 two-reviewer retrospective — HIGH eng finding #1, the D10-redirect bug):** `rejoinMain` previously hard-set `currentBreakoutId = null` unconditionally on success — WRONG whenever the plain `join` route's own D10 redirect (an assignment still live server-side) lands the caller back in the CHILD room instead of main (the D1 move-failure fallback racing a live assignment; a mid-breakout `Disconnected` racing the SAME); the stale `null` un-suppressed captions and dropped the "not recorded" banner while actually still in a child room, AND made a LATER `breakout_closed` push skip its own `currentBreakoutId !== null` rejoin guard, stranding the caller connected to a room the SFU had already deleted. Fixed: `currentBreakoutId = res.meeting.myBreakoutId ?? null` (the fresh join response's own fact — `null` for a genuinely-returned host/cohost roamer, since they carry no server assignment to redirect against). `moveToBreakout`'s D1 fallback now `await`s `rejoinMain()` and only toasts `moveFailed` when the fallback genuinely did NOT land the caller in the target room (`currentBreakoutId !== breakoutId`) — a still-assigned D10 redirect is a real, if belated, success, not a failure to narrate. `rejoinMain`'s catch also treats a `BZ190` (mutation against an already-ended meeting — the ended push racing this exact rejoin) as a silent no-op rather than an error screen (LOW eng finding #12): the `meeting_state:ended` handler owns that transition. **B3 confirm-pass fix (eng NEW-1):** that same `BZ190` catch now ALSO clears `currentBreakoutId` — without it, an SFU eviction landing before the `meeting_state:ended` push left the disconnect `$effect`'s guard (`currentBreakoutId !== null`) intact, re-firing `rejoinMain` every time the catch cleared `moveInterstitial` and looping one `POST /join` per iteration until the (loss-tolerant) ended push arrived. **Design finding #3 (whiteboard scene crossing rooms):** both `moveToBreakout` and `rejoinMain` now set `whiteboardOpen = false` on entry — an open board previously stayed mounted across a move and answered the NEW room's `wb_req` with the OLD room's scene. **Design finding #9 (interstitial label race):** `moveToBreakout`'s room-name lookup can race the `breakout_opened` refetch on the COMMON auto-assign path; `moveInterstitial.roomLabel` is now nullable and the template falls back to the generic `meet.breakouts.movingGeneric` copy instead of a numberless "Breakout " label. **Design finding #10 (foreign-meeting guard order):** the `breakout_closed` push handler now checks `evt.meetingId === meeting.meetingId` BEFORE clearing `breakoutAssignments`, not after — a push for a meeting the caller isn't even looking at previously wiped a DIFFERENT, still-rendered meeting's panel map.
  - **Deviation from the plan's literal file list (documented, not silent):** the interstitial and the "not recorded" banner line were implemented in `MeetApp.svelte`, not `MeetingRoom.svelte`. Rationale: the recording banner they replace already lives in `MeetApp`'s own `.meet-app__banner` slot (never inside `MeetingRoom`), and D6 requires the interstitial to cover `ControlsBar` and the side panels too — surfaces `MeetingRoom` (deliberately a dumb, plain-props video-grid renderer, "trivially testable with plain fakes") has no reach into. `MeetingRoom.svelte` itself is unchanged by Task 7.
  - **The guest join page** (`routes/meet/join/[slug]/+page.svelte`) — `ControlsBar`'s new required `breakoutsEnabled` prop is wired `false` (guests are never assignable, D7). Its `MeetRoom` construction site originally omitted the `cc:{meetingId}` attested-captions identity (the public guest-lobby wire surface carried no numeric meeting id) — **dissolved by a B3 retro fix**, see the Task 15 captions entry below.
  - i18n: full en/de/zh triads for all 15 `meet.breakouts.*` keys (`meet-keys.test.ts`'s golden covers key-parity + the referenced-but-missing direction).
- **B3 Task 8 (Poll button + Q&A tab — spec §4.2's verified zero-backend verdict: polls already function in-meeting today via the bridged `chat_channels` row; this ships only the entry point + a client-side filter, webmail-only, no Go/SQL change):**
  - **Poll button (`ControlsBar.svelte`)**: a new `onOpenPoll?: () => void` prop, same visibility rule as the pre-existing `onOpenChat` (undefined whenever the chat panel isn't mountable — `feature.chat` OFF ⇒ no panel ⇒ no button) and deliberately NOT host-gated (poll creation carries no role check, A3 Task 15). The pass-through chain: `ControlsBar`'s Poll `IconButton` calls `onOpenPoll` → `MeetApp.svelte`'s `openPoll()` sets `sidePanel = 'chat'`, `await tick()`, then calls `chatPanelRef.openPollDialog()` (a `bind:this` ref on `MeetChatPanel`, the Task 7 `sidePanel`-slot precedent) → `MeetChatPanel.svelte`'s exported `openPollDialog()` sets its own `activeTab = 'chat'` (the Q&A tab unmounts `Composer`), `await tick()`, then calls `composerRef.openPollDialog()` (a `bind:this` ref on `Composer`) → `Composer.svelte`'s `openPollDialog()` — **exported** (previously a private function; the ONLY change to Composer itself) so this is the SAME poll-creation dialog the "+" menu already opens, never a duplicate. Two `tick()`s are load-bearing: the outer one mounts `MeetChatPanel` (conditional on `sidePanel==='chat'`), the inner one mounts `Composer` (conditional on `activeTab==='chat'`) — each is invisible to its caller, so the pass-through composes cleanly without either layer knowing the other's internal mount gating.
  - **Q&A tab (`MeetChatPanel.svelte`)**: a `Tabs` (M1 primitive) header switches between Chat and Q&A — Q&A is a pure client-side filter over the SAME `chatStore.messagesByChannel[channelId]` array `MessageList` already reads (spec §4.2's "zero new message plumbing" — no new store field). A question is an ordinary chat message (`msgType==='question'`, Task 3's route allowlist); the list is `msgType==='question' && parentMessageId==null && deletedAt==null`, sorted by the existing `reactions` 👍 count desc, tie-broken by `seq` asc. "Ask a question" is a real `<form onsubmit=...>` (D6 composition rule — native submit/Enter, not a div+button) calling `chatApi.sendMessage(channelId, body, null, [], null, [], 'question')` directly (NOT `chatStore.send`, which has no `msgType` param) — the sent row arrives back through the existing WS `ChatEvent`→`chatStore.applyEvent` path this panel already subscribes to. Upvote is the existing `chatStore.toggleReaction(channelId, messageId, '👍')` — no new reducer, no new BZ.
  - **D9 "Answered" badge** — derived CLIENT-SIDE from `chatApi.threadMessages(parentId)`, fetched ONLY when a question row is expanded (never eagerly for every row in the list — that would be a fetch per question to paint a badge nobody may look at), never a new server flag. **The host/cohost signal**: there is no dedicated participant-roster-with-meeting-role read route client-side (the same accepted gap `MeetApp.svelte`'s `sheetParticipants` ponytail comment documents — cosmetic role badges only, real authority is enforced server-side regardless). The already-fetched chat-channel `roster` (`RosterMember.role`) is used as the proxy instead: `chat_channel_create` seeds the meeting's creator (the meeting host) as channel role `'owner'` (`chat_channel.sql`), and `meeting_join`'s plain `INSERT INTO chat_channel_members (channel_id, user_id)` never role-bumps anyone else — so `role IN ('owner','admin')` on the reply's author is an accurate host/cohost signal without a new route. A cohost who is never independently promoted to a chat-channel role would not trip this proxy — a documented, accepted narrowing (ponytail: add a real meeting-role roster route if this narrowing ever surfaces as a real gap, same upgrade seam the `sheetParticipants` comment names).
  - i18n: `meet.controls.poll` / `meet.qa.tab` / `meet.qa.ask` / `meet.qa.answered` / `meet.qa.empty`, full en/de/zh triads.
  - Tests: `ControlsBar.test.ts` (Poll button visibility + click), `MeetChatPanel.test.ts` (Q&A filter/sort, the real-`<form>` submit, the on-expand Answered derivation for both a plain-member and an owner-role reply, upvote), `Composer.test.ts`/`MeetApp.test.ts` unaffected (existing suites stay green — `openPollDialog`'s export is additive). No MeetApp-level end-to-end test drives the full four-hop click chain through a real LiveKit-mocked in-room render (would need `$lib/chat/api` mocked into `MeetApp.test.ts` too, a heavier harness than the risk warrants for four lines of type-checked delegation) — each hop's own contract is unit-tested instead, and `npm run check`'s 0-error pass across the whole `bind:this` chain is the wiring proof.
- **B3 Task 9 (whiteboard — Excalidraw as a lazy React chunk, client-only, no Go/SQL/toggle at all, DN6):**
  - **`$lib/meet/whiteboard.ts`** is the ONE file in the entire app that imports React/`@excalidraw/excalidraw` — every `.svelte` file stays React-free (`WhiteboardPanel.svelte` reaches it only via `await import('$lib/meet/whiteboard')` inside `onMount`, never a static import; guarded by a source-text test, not just a behavioral one). No JSX (`React.createElement` only — no build-plugin change). `mountWhiteboard(el, {theme, onChange, onExport?, onFull?}) → {applyRemote, getSceneElements, setTheme, unmount}`. Protocol logic is split into plain, React-free functions so it stays unit-testable despite `@excalidraw/excalidraw` itself being unimportable in jsdom (it feature-detects canvas support via `getContext('2d')` at MODULE-IMPORT time, and jsdom has no canvas without the optional `canvas` npm package — `whiteboard.test.ts` mocks the package entirely, the `blur.ts`/`@livekit/track-processors` genre): `isOverCap`/`WB_ELEMENT_CAP=1000` (F15 — a local edit that would push the scene over the cap is dropped from the broadcast, never sent, and reports once via `onFull`; an over-cap REMOTE payload is defensively truncated before merge, no `onFull`), `diffChangedElements`/`versionsOf` (broadcasts only elements whose `version` moved since the last send — Excalidraw's `onChange` fires on every pointer-move, so a naive full-resend would flood Task 6's `wb` channel), `wireRoomSync(room, handle)` (wires `room.onWhiteboard→handle.applyRemote`, `room.onWhiteboardRequest→room.sendWhiteboardSync(handle.getSceneElements())`, and fires `room.requestWhiteboardSync()` once on open — the late-joiner sync request — against a structurally-typed `RoomWhiteboardOps`, zero compile-time dependency on `room.svelte.ts` itself). `applyRemote` uses the package's REAL exported `reconcileElements` (version/versionNonce LWW, `@excalidraw/excalidraw`'s own collab algorithm — confirmed exported at pin time, so no reimplementation was needed) via `api.updateScene({elements, captureUpdate: CaptureUpdateAction.NEVER})` — `NEVER` keeps a remote-applied merge out of the LOCAL undo history. "Export to chat": `exportToBlob` renders the current scene to a PNG `Blob`, handed out via `onExport` to a button whiteboard.ts itself renders INSIDE Excalidraw's own `renderTopRightUI` chrome (design D9 — the ONE sanctioned exception to token-only styling anywhere in this app, since that surface is Excalidraw's own rendered DOM, not ours; everything OUTSIDE the canvas — `WhiteboardPanel.svelte`'s header/loading state — stays token-styled like every other Meet surface). `onExport` is `undefined` (button doesn't render at all) whenever there's no bridged chat channel.
  - **`WhiteboardPanel.svelte`** (new): owns the Svelte-side wiring only — the loading state (`meet.wb.loading`) while the dynamic import resolves; `exportToChat(blob)` (opens the chat channel via `chatStore.openChannel` only if it isn't already the active one, `chatStore.addAttachments(channelId, null, [pngFile])`, then `chatStore.send('', null)` — the SAME A2 chunked-upload rail Composer's file-picker uses, an attachment-only message the same shape `sendVoice` already established, so the PNG inherits Drive governance/retention for free); theme sync via a `MutationObserver` on `document.documentElement`'s `data-theme` attribute (no reactive theme store exists app-wide — theme lives on a DOM attribute applied imperatively by `$lib/theme/apply.ts` — a `MutationObserver` is the lazy way to notice a LIVE toggle without inventing a new store for this one consumer); `onDestroy` unmounts the React root AND unregisters the room's wb listeners (`room.onWhiteboard(null)` / `room.onWhiteboardRequest(null)`, a B3 retro fix, design finding #9-nit — without this, a `wb`/`wb_req` frame arriving after the panel unmounts called into the dead Excalidraw handle right up until, if ever, a future `WhiteboardPanel` re-mount overwrote the listeners; `room.svelte.ts`'s `onWhiteboard`/`onWhiteboardRequest` both now accept `null` to unregister).
  - **Entry point + composition (design D2/D6, `ControlsBar.svelte`/`MeetApp.svelte`)**: `ControlsBar`'s new `onToggleWhiteboard?: () => void` prop is unconditional for every authed member (no server toggle to gate — DN6 — and never role-gated, the Poll-button precedent: collaborative by nature) but follows the `onOpenChat`/`onOpenPoll` hide-when-undefined idiom SOLELY because of spec §11's guest exclusion (whiteboard, like breakouts/polls/Q&A, defers to the guest-accounts program) — the public guest join page (`routes/meet/join/[slug]/+page.svelte`) simply omits the prop, so the button never renders there. `MeetApp.svelte`'s `whiteboardOpen` is a MAIN-STAGE boolean, deliberately NOT part of the `sidePanel` exclusive-slot state (design D6: a 320px canvas is useless, and the whiteboard can be open AT THE SAME TIME as chat/breakouts — different screen region entirely). Opening it mounts `WhiteboardPanel` above the video region and collapses that region to a fixed-height (96px) strip via CSS only — `MeetingRoom.svelte` itself is UNCHANGED and never remounted (no track/tile state lost toggling the whiteboard) — `ponytail: the collapsed strip reuses MeetingRoom's own gallery grid at a fixed height rather than a dedicated horizontal filmstrip layout; a real filmstrip is a MeetingRoom.svelte prop change, outside this task's scope — upgrade if the squeeze ever reads as broken rather than just small.` Joins the existing D4 `teardownLiveRoom` enumeration (a meeting switch mid-whiteboard leaks nothing into the next meeting).
  - **Self-hosted assets, no CDN**: `static/excalidraw/fonts/` (~13MB, committed — the `static/fonts/` precedent for this repo's on-prem posture) is copied VERBATIM from the pinned package's own `node_modules/@excalidraw/excalidraw/dist/prod/fonts/` (every family, including the `Xiaolai` CJK fallback the package's own `FONT_FAMILY_FALLBACKS` auto-substitutes for non-Latin glyphs — dropping it would silently degrade Chinese text on the canvas for this zh-mandatory product); `window.EXCALIDRAW_ASSET_PATH = '/excalidraw/'` set once inside `mountWhiteboard` (never the package's default CDN).
  - **Integrity pin (XIAOLAI-001)**: the verbatim copy is enforced, not just prose — `excalidraw-fonts.json` (written by `scripts/vendor-excalidraw-fonts.mjs`) is the authoritative integrity manifest (per-file `bytes`+`sha256` for every shard, including all 209 `Xiaolai/*` shards; the 32-hex filename suffixes are upstream labels, not content hashes), and `src/lib/theme/font-shards.test.ts` fails on any shard modified, added without a manifest entry, or removed, and on byte drift from the installed pinned package. The one exception is the manifest `replacements` list: `Liberation/LiberationSans-Regular.woff2` is a modified Latin subset of the OFL-1.1 Liberation Sans 2.1.5, renamed "Setjoin Sans Fallback" in its name table (the OFL Reserved Font Name; the package ships GPL-2.0 1.05; notice in `THIRD_PARTY_LICENSES.md`); the vendor script keeps it and the drift test skips it.
  - **Dependency pinning (deliberate exception to this repo's usual caret-range convention)**: `react`/`react-dom`/`@excalidraw/excalidraw` are pinned EXACT (no `^`/`~`) in `package.json` — mirrors the `lib-livekit.sh` pinned-binary posture elsewhere in this program (self-hosted, on-prem, no surprise transitive bump on an embedded third-party UI toolkit).
  - **Build-pipeline fix (fix bugs before continuing, not a silent workaround)**: `@excalidraw/excalidraw`'s `index.css` package-export is gated behind custom `development`/`production` conditions with no `default` fallback; this project's `vite.config.js` had hard-coded `resolve.conditions` to `['browser']` only, which satisfies neither, so `vite build` (rolldown) failed to resolve the CSS import. Fixed by making `vite.config.js` mode-aware (`defineConfig(({mode}) => ({...}))`, appending `mode==='production'?'production':'development'` to the conditions list — restoring the automatic behavior the override had been suppressing for every OTHER package too, not just this one). A second, test-ONLY fix: `open-color` (an `@excalidraw/excalidraw` transitive dependency) ships a bare `main:"open-color.json"` CJS package with no import assertion, which Node's native ESM loader — Vitest's default path for externalized deps — rejects; `vite.config.js`'s `test.server.deps.inline` now routes `@excalidraw/excalidraw` + `open-color` through Vite's own transform instead (the real `vite build` client path never hits this, since it never externalizes to Node's loader).
  - **DN5 chunk-size verification (build-artifact proof, not just asserted)**: a before/after `vite build` diff (git-stashing Task 9's files, rebuilding, then restoring) showed the app's shared entry/root-layout chunks (`entry/app.js`, `entry/start.js`, root layout nodes 0/1) changing by single-digit bytes (minifier/hash noise, unrelated to this change) while the `/meet` route's own already-separate chunk grew ~1KB gz for the new button/panel-wrapper/state glue — the Excalidraw+React payload itself (~830KB gz total across ~55 of Excalidraw's own internally-code-split chunks, headlined by the ~230KB gz entry chunk `mountWhiteboard` lives in — in the ballpark the plan's "~1MB gz" estimate named) is reachable ONLY through the dynamic `import('$lib/meet/whiteboard')`: zero references to any of those chunk hashes exist anywhere in the app's entry/start/root-layout files.
  - **CSP verdict: NONE (verified, not assumed)** — build-artifact static analysis (grepped the built Excalidraw-tagged chunks) found zero `eval`/`new Function`/`WebAssembly` usage (so no `script-src` delta, unlike the B1 background-blur WASM path); `font-src 'self'` (already present) covers the self-hosted `/excalidraw/fonts/` path; the only external hostnames bundled (Excalidraw's own help-menu links) are user-initiated anchor navigations, never a runtime `connect-src` fetch. No triple-lock CSP process was needed.
  - i18n: `meet.wb.open` / `meet.wb.loading` / `meet.wb.exportToChat` / `meet.wb.full` / `meet.wb.ephemeral`, full en/de/zh triads.
  - Tests: `whiteboard.test.ts` (cap/diff/reconcile-wiring/export-button logic against a mocked `@excalidraw/excalidraw`), `WhiteboardPanel.test.ts` (lazy-load sequencing incl. a source-text no-eager-import guard, loading state, the chat-export glue, teardown — `$lib/meet/whiteboard` mocked wholesale), `ControlsBar.test.ts`/`MeetApp.test.ts` (button visibility, main-stage toggle, teardown) with `WhiteboardPanel.svelte` itself stubbed to `() => null` (the `OrgChart.svelte` mocking precedent) — no test anywhere in the suite attempts a real canvas render.
- **B3 Task 15 (live captions).** [MeetRoom](src/lib/meet/room.svelte.ts)
  checks the bot's identity and attributes speech to participant `p`. The wire
  `sid` identifies a reusable audio track. The room assigns a local `lineId`
  to each utterance. Revising the track's open interim moves it to the newest
  position with the same key. A final appends with that key and closes the
  utterance. The next words on that track get a new key even if they repeat.
  - [CaptionsOverlay](src/lib/components/meet/CaptionsOverlay.svelte) shows
    members and guests the two most recently updated lines, with speaker names
    from `participantNames`. A final replaces its interim on screen. Opening
    the whiteboard hides the transcript while keeping the chip and live region.
  - The always-mounted polite `role="log"` reads a separate `finalsLog` capped
    at 50 finals. Interim updates and visual ring eviction leave its entries
    untouched. Both views use `lineId`, falling back to `sid` for older inputs
    with one SID per utterance.
  - Server state controls `captionsOn`. Each attested update, including a
    revised interim or a five-second `{t:'cc', hb:true}` heartbeat, resets the
    15-second inactivity timer. Heartbeats update `lastAttestedCcAt` without
    adding lines. On timeout, members see `meet.captions.unavailable`. The
    public guest page uses `fadeOnDegrade` to hide the chip and transcript.
  - **THE GUEST-PAGE CEILING IS DISSOLVED (B3 retro fix, design findings #4/#5 — was "THE GUEST-PAGE REALITY"):** `meeting_lobby.sql`'s admitted-poll envelope now projects `ccIdentity` (`'cc:' || meetingId`) on BOTH admitted arms (guest `g:` and member-knock `u:`), unconditional on `captionsOn` (landed in the backend wave this webmail pass builds on). `LobbyWaiting.svelte`'s `onAdmitted` widened to a 4th argument carrying it; the guest join page (`routes/meet/join/[slug]/+page.svelte`) seeds `guestCcIdentity` from it and constructs `MeetRoom(choice.codec, guestCcIdentity)` — the SAME real attestation path a member gets. The old ceiling (fails closed to `attestedCcIdentity=''`, `segments` structurally always `[]`, chip always fades on a fixed 15s timer with no way to self-correct) no longer applies: a guest with live frames behaves identically to a member (real frame belt in, chip only fades once frames AND heartbeats genuinely stop). The member-knock caller (`MeetApp.handleKnockAdmitted`) ignores the same 4th argument — it already derives `cc:{meetingId}` from its own live `meeting.meetingId` state, which a knocking member always has and a guest never does.
  - **`ControlsBar.svelte`**: a captions toggle IconButton, visible only when `captionsEnabled && captionsConfigured && isHostOrCohost` (nested in the SAME host/cohost block as breakouts/recording) — `captionsEnabled` is `meeting.captionsEnabled` (Task 13's toggle-read), `captionsConfigured` is Task 14's join-envelope-only signal (whether the ASR sidecar pair is actually deployed). Click toggles by the CURRENT `captionsOn` (never local optimism — the label/icon only flips once the server's own `captions_state` push lands); a local `captionsStartBusy` disables the button for the in-flight START call only (Stop is idempotent server-side, D8, guarded instead by `MeetApp`'s own `captionsStopBusy`, the `stopBusy` genre).
  - **`MeetApp.svelte`**: `captionsOn`/`captionsConfigured` are `MeetStore`'s own `$state` (arch review #A12), seeded from the join/knock-admit envelope's `meeting.captionsOn`/`res.captionsConfigured` and flipped thereafter ONLY by the `captions_state` push (an ordinary all-live-members fan-out, the `breakout_closed` genre — every member renders the identical chip, unlike `breakout_assigned`'s targeted-by-payload shape). No F2a-style "push wins" machinery — captions carries none of recording's consent/legal weight, so a rare join-vs-push race is an accepted, simpler gap (ponytail, named inline). `doStartCaptions` catches `MeetError.code==='captionsBusy'` for its own distinguishable toast (the `egressBusy` genre); `doStopCaptions` mirrors `doStopRecording`'s `stopBusy` double-DELETE guard. Both reset in `teardownLiveRoom` (D4 enumeration). Design D4 breakout suppression is caller-side, not `MeetingRoom`'s concern: `MeetingRoom`'s `captionsOn`/`captionSegments` props are passed `false`/`[]` while `currentBreakoutId !== null` (the overlay/chip literally never know about breakouts), and `rejoinMain` re-seeds `captionsOn` from its own fresh `join()` read on return to main — the same catch-up-read posture `recordingActive` already uses for the SAME return-to-main call.
  - **`MeetingRoom.svelte`**: mounts `CaptionsOverlay` inside a NEW `.meeting-room__bottom-stack` flex-column wrapper it shares with the existing connection-degraded banner (design D6 "Meet composition" — bottom-anchored, captions above the banner, `gap` alone keeps them from ever overlapping regardless of which is showing; no manual offset math). `captionsOn`/`captionSegments`/`captionsFadeOnDegrade` are optional props (default `false`/`[]`/`false`); B3 retro fixes added `captionsFinalsLog` (default `[]`, the D7 append-only region source above), `captionsHideTranscript` (default `false`, design finding #10), and `captionsLastAttestedAt` (default `0`, design finding #5a) — this component still knows nothing about breakouts or the guest-vs-member distinction; all are the caller's job.
  - **2026-07-16 delta (B3b live-gate P0 1b): the bot joins UNHIDDEN — `room.svelte.ts`'s `#syncParticipants` filters `cc:`-prefixed identities out of `participants`.** LiveKit strips a hidden participant's data-packet sender identity, which was silently killing F8 attestation (every `cc` frame dropped, captions rendered nowhere); `mailserver/internal/meet/AGENTS.md`'s Captions section carries the full A/B-proof narrative. The filter is the ONE choke point every consumer above (`MeetingRoom`'s gallery tiles/`participantNames` map, `ControlsBar`'s participants sheet via `MeetApp`'s `sheetParticipants`/`hasGuestParticipant`, the guest join page's own `sheetParticipants`) reads through — none of them needed their own filter. `#handleData`'s F8 attestation check is UNCHANGED and unaffected (it reads the `RoomEvent.DataReceived` callback's sender directly, never `participants`).
  - i18n: `meet.captions.on` / `meet.captions.off` / `meet.captions.chip` / `meet.captions.busy` / `meet.captions.unavailable`, full en/de/zh triads (pinned by `meet-keys.test.ts`'s key-parity + referenced-in-source golden checks).
  - Tests: `CaptionsOverlay.test.ts` (new — the always-mounted/finals-only region, interim-replace/final-persist dedup, per-speaker attribution, the degrade/fade timer incl. a frame-arrival reset and the member-vs-guest `fadeOnDegrade` split), `room.svelte.test.ts` (the `p`-field bugfix + a missing-`p`-is-dropped case), `MeetingRoom.test.ts` (the CaptionsOverlay mount + participantNames map), `ControlsBar.test.ts` (the 3-signal visibility gate, start/stop wiring, in-flight disable), `MeetApp.test.ts` (join/knock-admit seeding, the `captions_state` push arm incl. cross-meeting isolation, the captionsBusy toast, the stopBusy double-click guard, teardown reset), `LobbyWaiting.test.ts` (the widened 3-arg `onAdmitted`, incl. `captionsOn:true`).
- **In-room mobile collapse (whole-pipeline review UX #9).** `.meet-app__side` (the shared wrapper `MeetChatPanel`/`BreakoutsPanel`/`LobbyPanel` all render inside) gained the SAME `@media (max-width: 767px) { position: fixed; inset: 0; z-index: 30; }` overlay rule `MeetChatPanel`'s own `.meet-chat` already carried — below that, whichever panel is open covers the full viewport instead of docking at a fixed 320px beside the video (which crushed the room-main video column to a sliver on phone-width viewports for ALL THREE panels, not just chat, since only chat had its own escape-hatch CSS). **`LobbyPanel` joined the `sidePanel` exclusive slot** (`'chat' | 'breakouts' | 'lobby' | null`) instead of being unconditionally docked whenever `myRole` was host/cohost — a real behavior change on desktop too (previously always visible; now toggled via a new host/cohost-only "Waiting to join" `ControlsBar` button carrying a pending-count badge), needed because the fixed-overlay CSS above would otherwise have made it a PERMANENT full-screen overlay hiding the video for every mobile host. `LobbyPanel` gained an `onClose` prop + header close button (the `MeetChatPanel` precedent — a full-screen overlay needs its own dismiss affordance). **Bug found + fixed in the same pass**: the `join_request_created` push handler's `inThatRoom` skip ("LobbyPanel inside the room is the surface — never both") already didn't refresh `meeting.pendingJoinRequests` on that event even before this change — a host already in-room silently never saw a live knock arrive, in the panel OR via toast, until they left/reloaded. Fixed as part of the same handler rewrite this toggle needed anyway: it now always refetches `meeting` when in the SAME room (so opening the panel shows the fresh row) and only suppresses the toast when the panel is actually open (`sidePanel==='lobby'`); the toast's action button opens the panel directly (`sidePanel='lobby'`) instead of a same-room no-op page nav. Tests: `LobbyPanel.test.ts` (close button presence/click), `ControlsBar.test.ts` (button visibility/gating, badge), `MeetApp.test.ts` (toggle open/close, the toast-vs-refresh branching for both panel states).

- **MEET plan M3 — document presentation UX (all behind `feature.meet_document_presentation` AND `feature.drive`, the meeting_get `presentationEnabled` projection; default OFF hides every surface).** Components under `src/lib/components/meet/`: `PresentationPicker.svelte` (Drive picker dialog reusing the authorized `listSpaces`/`tree`/`listVersions` APIs — space/file/version → prepare → PRIVATE preview with the fidelity-warning banner → Present; supported launch modes pdf/ppt/pptx/odp/dps filtered client-side; empty/retry/stale-selection/prep-cancel/named-failure states), `PresentationStage.svelte` (the main-stage canvas: presenter + attendee layouts, prev/next + ArrowLeft/Right scoped to the focusable stage region, LOCAL zoom (announced local, never shared), reading view (explicit limitation when a page has no qualified accessible representation), ephemeral pointer/ink overlay (SVG, normalized coords, visibly temporary per R5.5 — cleared on page/source transitions, suspend, tool-off), stale banner + resync (last validated page stays visible, never inferred ended), DEGRADED banner, handoff dialog + authorized takeover, screen-share fallback button), `PresentationRail.svelte` (presenter-only thumbnails/notes rail; notes fetch is presenter-gated client-side AND server-side, bottom-sheet under 1024px). State: `$lib/meet/presentationStore.svelte.ts` (`PresentationStore`, fresh per MeetStore) — the M0 law in code: state promotes ONLY from API responses (the authorized checkpoint read / a mutation's committed fact); data-channel frames and `presentation_state` pushes are hints fed to the frozen `CheckpointRefresher`; `setPresentationContext` is fed exclusively via M2's `presentationFrameContextFromCheckpoint` (terminal ⇒ null context, fail closed) and reset on every teardown (`teardownLiveRoom` → `presentation.reset()`, the D4 genre). Transport: `$lib/meet/presentationApi.ts` — typed wrappers over the LANDED M2 routes (`internal/meet/presentation.go`: prepare/ready/start/page/presenter/end + the checkpoint read; `amPresenter`/`myParticipantId` are SERVER truth) plus the `getManifest` seam for M1's authorized meet-pages-v1 serving (absent on the wire today: the manifest read fails VISIBLY with the generic failure copy + fallback — never fabricated pages; `prepare` pins the manifest digest per M2's body contract). Pure logic: `$lib/meet/presentationClient.ts` (zoom clamp, page bounds incl. `MAX_PAGE_INDEX`, prefetch plan (current+2), pointer TTL/throttle, warning/failure vocabularies→literal i18n keys, throttle-error normalization). Room plane: `room.svelte.ts` gained the EPHEMERAL `t:'stage'` family (`StagePointerEvent`/`StageInkEvent`/`StageInkClearEvent`, per-sender monotonic `seq` dedup, `MAX_STAGE_FRAME_BYTES=2048` send cap, shape-validated receive, watermarks cleared in `moveTo`) — deliberately disjoint from the frozen `t:'presentation'` durable family so an ephemeral frame can never impersonate a durable kind. Integration: `MeetApp.svelte` (whiteboard and document are mutually exclusive MAIN-STAGE modes — opening the whiteboard suspends the stage (`suspend()` clears ephemeral ink, keeps durable truth), closing re-syncs (reloads the checkpoint); the video region collapses to the whiteboard-genre strip so captions keep flowing (the permanent sr-only log persists); breakout moves suspend (no parent-room capability; the room swap nulls the frame context); the connect effect calls `sync()` on every (re)connect — returning participants REAUTHORIZE, never reuse cached grants); `ControlsBar.svelte` gained only the additive `onPresentDocument` entry (hidden when undefined = flag OFF / live session / breakout; CSS-hidden at phone widths — V1 file selection needs a larger viewport; every existing control stays). Known M2-gap honesty: presenter GRANTS target `meeting_attendee` participant ids, which the webmail roster (LiveKit identity/name only) cannot map — the handoff dialog shows its explanatory empty state until a participant-id-bearing roster projection lands; takeover (self-target, server-fenced) works without it. Tests: `presentationStore.svelte.test.ts` (promotion-only-from-responses, hint coalescing + throttle backoff, presenter gate, grant/takeover/end fences, stage-plane TTL/cap/clear, teardown fail-closed), `presentationClient.test.ts` (pure helpers + frozen vocabularies), `room.stage.test.ts` (stage family shape/seq/cap/room-swap), `PresentationStage.test.ts`/`PresentationPicker.test.ts` (the named interaction states), i18n `meet.presentation.*` (en/de/zh).

- **MEET-DP1 — presentation session lifetime:** the existing `PresentationStore` captures the original Meeting identity and retires superseded asynchronous work on cancellation, replacement, suspension and teardown. Checkpoint/manifest/text/mutation success, rejection and finally paths cannot promote departed work; source/page/presenter text checks and monotone checkpoint promotion preserve current authorized state. The store owns the frozen refresher's injected timers (cancelled on retirement) and rendition polling timers. A late accepted preparation drains through the existing authorized end transport using its ORIGINAL Meeting/presentation IDs; no credentials are retained. One attempt runs per cancellation or explicit retry, duplicate attempts coalesce, and failures survive session reset separately from current presentation state. `MeetApp` renders the existing persistent Retry toast for those retained cleanup failures; retry uses current server authorization and success removes the record. The room effect suspends while whiteboard/breakout mode is active and reauthorizes on connected main-stage return even without an existing live session; local checkpoint promotion does not retrigger that effect. Picker dismissal cancels initial pending preparation and PREPARING/READY work, while preserving an already ACTIVE session. An authorized ACTIVE checkpoint finishes preview immediately even when the start reply is still pending; an older reply cannot replace the checkpoint or announce stale state. Controlled deferred transport and actual dialog Close/Escape tests cover cancellation, reordered results, old errors/finally, timer teardown and original-identity retry; they do not qualify the still-absent manifest route or admit rollout. Reducer, frozen-envelope and transport contracts remain required.

- D18 (#1108) — `remoteControl.ts` separates local browsing from generation-bound control leases, clears private notes on page changes or loss of access, and projects only visible slide lines for audiences.

#### Controlled meeting recap and search (G24, #1194)

`src/lib/collab/meetingRecapSearch.ts` is a default-OFF, Stage 0 pure model
with synthetic fixtures only. Indexing and each read require approved membership,
organization approval for the exact processor and location, AI consent and
separate recording or transcript consent. Only readable, unexpired source
versions qualify. Replace both views on every read, clearing them on denial.
Generated extracts and keyword hits carry citations and require human review.
The model cannot send messages or create commitments.

Live server authorization, index invalidation, AI processing, UI and second-device
checks remain pending. No isolated comparison with Teams or an approved recap
service has run.

---

### Window sharing and control (G11, #1186)

[`screenShareControl.ts`](src/lib/collab/screenShareControl.ts) is a pure,
default-OFF Stage 0 model. [Synthetic cases](src/lib/collab/screenShareControl.test.ts)
cover ordinary calls and channel meetings separately. Telephony is out of scope.
The presenter selects one granted window and explicitly approves one eligible
requester at a time. Reclaim or pause clears control. Stop, window loss,
disconnect and grant revocation clear both sharing and control. Reconnecting
or switching presenters requires a fresh grant and explicit start.

Live server authorization and revocation, UI, capture and input enforcement
on devices, and isolated two-device comparisons with Teams and Skype for
Business remain pending. The existing Meet screen-share toggle is unchanged.

### G15 breakout rooms, polls and whiteboards (#1187)

`src/lib/collab/breakoutPollsWhiteboard.ts` is a pure Stage 0 model with
synthetic fixtures in `breakoutPollsWhiteboard.test.ts`. G15 defaults OFF
and has no wiring to Meet, chat, media or storage. It models host/cohost
assignment, disconnect before rejoin, room-scoped publication and fresh
reader checks for whiteboards and file exports, including after the meeting.
Existing chat polls carry voter IDs. The anonymous model accepts only final
counts in fixed option order and withholds unanimous results and distributions
with a nonzero count below three. This provisional rule needs privacy review.

Live server enforcement, eviction, UI and device checks, post-meeting reader
verification and approved isolated Teams comparison remain pending.

---

### Meeting recording, transcription and live captions (G16 #1188)

The [pure model](src/lib/collab/recordingTranscriptConsent.ts) and
[synthetic cases](src/lib/collab/recordingTranscriptConsent.test.ts) cover Stage 0
only. All three capabilities default OFF. Each needs its own SP-C approval,
unanimous consent and confirmed audience and expiry. Withdrawal blocks capture
and access immediately. Stop and deletion require separate confirmation, and
a legal hold blocks deletion. Hosting confers no investigation rights. External
transfer stays disabled. Live server enforcement and admin readback, participant
UI, media and second-device checks, and an approved isolated Teams comparison
remain pending. No rollout or live authorization is implied.

### Recording and compliance migration (H13, #1197)

The [pure Stage 0 preview](src/lib/migration/recordingComplianceMigration.ts)
and [synthetic cases](src/lib/migration/recordingComplianceMigration.test.ts)
default OFF. Recordings, transcripts, captions and investigation records each
need custodian approval for archive or conversion, consent, matching retention
and holds, verified SHA-256 digests and custody evidence. Playback, search and
export audiences can only narrow. Expiry requires review. Failed items require
approved read-only source review or stay blocked. The preview writes nothing
and never certifies migration completion.

Live server enforcement, custodian UI, second-device checks and an approved
isolated Teams comparison of media, captions, access, expiry and holds remain pending.

### Webinars and large events (G19, #1198)

[`webinarLargeEvent.ts`](src/lib/collab/webinarLargeEvent.ts) is a pure,
default-OFF Stage 0 [synthetic preview](src/lib/collab/webinarLargeEvent.test.ts).
Registration and waiting confer no live rights. Cancellation overrides admission.
Re-registration needs a fresh generation for both the link and admission.
Only the organizer sees the minimal roster and pending question IDs. Attendees
can submit questions for review but cannot publish media or enter backstage.
Opening requires verified capacity, license and media. The preview counts the
organizer and admitted participants against capacity.

Live server enforcement and revocation, UI, second-device and media checks,
licensed load testing and isolated Teams comparison remain pending.

### Telephony, emergency calling and meeting rooms (G23, #1044)

The [Stage 0 contract](src/lib/collab/telephonyRoomsContract.ts) is pure
TypeScript and default OFF. A virtual provider can declare its scope and room
device references for one site. Availability stays false.
The [synthetic cases](src/lib/collab/telephonyRoomsContract.test.ts) specify
refusal without configuration, failed handoffs and manual fallback. Emergency
receipts always refuse handoff and identify an independent emergency service
as the fallback. The contract handles no calls, numbers, emergency addresses,
routing or hardware. Live server and admin UI integration, device checks and
independent product comparison remain pending approval and evidence.

---

### Collaboration endpoint accessibility (G25, #1195)

The [Stage 0 matrix](src/lib/collab/endpointA11yMatrix.ts) and
[synthetic tests](src/lib/collab/endpointA11yMatrix.test.ts) are pure TypeScript.
G25 stays OFF by default. Web and desktop share member expectations for join,
mute, captions, share and leave across EN/ZH/DE, including focus, shortcuts,
screen reader feedback and forced colors. Unavailable captions require a visible
and announced reason. Checking status never starts captions or transcription.

Live UI, server authorization, licensing, second endpoint and device checks
remain pending. Track mobile, virtual desktops and meeting hardware separately.
Isolated Teams and Skype for Business comparisons with Windows assistive devices
await approval. Replay independent copies of the same synthetic sample with
matching keyboard, reader, display and headset settings. Retain redacted sample
ID and digest, builds, role, language, region, configuration, steps, reference
and observed outcomes, differences and review decisions. Missing evidence stays
pending. Unexplained differences block acceptance and intentional differences
need an approved decision reference.

#### Media quality and capacity (G14, #1193)

[The Stage 0 contract](src/lib/acceptance/mediaQualityCapacity.ts) checks one
synthetic SP-B case per reference product, build pair, negotiated codec pair,
device, network, load and sampling window. Register limits before sampling.
Available bandwidth is a minimum. Other limits are maxima. Weak networks,
device hotplug, audio/video switching and excess load need separate records.
Keep the candidate result separate from paired differences and review.

The [synthetic cases](src/lib/acceptance/mediaQualityCapacity.test.ts)
require distinct copy IDs and independent snapshots of the registered plan
and both observations at review time. Match the authorization, reviewer,
registration time, license, endpoints, device conditions and limits, plus
each run's start, operation, outcome and seven readings. A revision or rerun
requires fresh review even under the same IDs. A stale decision leaves an
otherwise valid pair pending with its readings visible. A failed boundary
blocks the comparison. Even a consistent refusal or degradation leaves
support **unverified**.

Meet stays default OFF. This pure check collects no media and grants no approval.
Live server enforcement, admin UI, second endpoints, cameras and peripherals,
and licensed, authorized isolated Teams and Skype for Business comparisons
with independent review are pending. No capacity is claimed.

---

### Apps launcher (`src/routes/apps/+page.svelte`)

- The launcher uses the current discovery document and the deployment’s name and logo with a SetJoin fallback. Tagline, sign-out and progress text follow the active locale. Sign-out is single-flight.
- While the shell reads capabilities, hide every tile. A missing, stale or malformed result offers Retry. A retry needs a fresh document for this account and session generation. Only a confirmed app map can yield a successful empty state.
- The shared store includes only app IDs with an explicit `true` flag in `effectiveCaps.enabledApps`. Filter `RAIL_APPS` by that list. Intersect it with `GUEST_APPS` for guests. Only the guest discovery shape can omit a username. The Admin tile also requires a confirmed member with `isAdmin`. The shell owns routing and the server enforces access.

---

### Installation and restricted devices

- The browser action on `/blocked` opens an inline platform list. `GET /downloads` returns a JSON manifest. It is read only on request. `$lib/blocked.ts` matches the seven supported slug and extension pairs from `server/crates/domains/static/src/downloads.rs`. The empty versions map is valid. Only an explicit platform selection navigates to `/downloads/{slug}`. The server controls the redirect. Closing cancels a pending read and returns focus to the trigger.
- `blockedCopy(native)` offers administrator help on supported native bridges. A bridge or device proof alone establishes no self-enrollment capability. Preserve the isolated approval action tests for pending, retry and availability checks. The discovery probe cannot confirm approval. No supported production host currently offers this action.
- Both device restrictions and hard policy blocks use a usable configured mailbox or the existing organization-domain fallback derived from the account. Otherwise show offline support instructions. Copy the reference only on request. Announce success or manual-copy guidance, retain selectable text and ignore replies for a replaced reference.

---

### Cross-system references and link reissue (H07, #1190)

The [pure Stage 0 model](src/lib/migration/crossSystemRefReissue.ts) and
[synthetic cases](src/lib/migration/crossSystemRefReissue.test.ts) are default OFF.
Each review maps imported messages to one pinned file version and previews at
most one named link. Broken references, unknown or active old links, incomplete
identity checks, wider rights or expiry, and client/readback differences block
reissue. The model writes nothing and sends no links.

Live server enforcement, UI and second-device checks, approved read-only
destinations for unresolved records and an authorized isolated Teams/OneDrive
comparison remain pending.

### Personal migration

[Migration settings](src/routes/settings/migration/+page.svelte) first reads the
[owner receipt](../server/crates/domains/identity/SELF_SERVICE.md) with
`GET /auth/me/migration?projection=latest`. A failed or incompatible read
offers retry. Keep the last verified receipt visible with a stale status label
and disable its actions until the operator checks again. A background read
must leave keyboard focus in place and allow closing the cancel dialog.
Advancing to another active phase cannot confirm a pause or cancellation.
Only a verified empty result or a deliberate start after reviewing
a terminal job opens setup. Mail console administrators can load optional
defaults. Members can enter IMAP and EWS details manually. Every connection
edit invalidates an IMAP test, including an edit back to the previous value.

The job ID returned on creation survives a failed file upload and a failed
refresh. Receipt of file bytes cannot prove import. Check status before
starting another job after a lost reply. Active and paused jobs poll in
sequence. The client verifies the current job before a control request.
Controls address the latest eligible job on the server, so another change
can still occur after that check. An accepted signal needs a subsequent
read to establish its effect. Session changes discard pending work and inputs.

Display imported and skipped counts per category. Connector failures do not
establish skipped counts. EWS and Microsoft 365 counts have no verified split
across categories. No total is available for a percentage. See
[synthetic browser checks](e2e/DOX.md#migration-receipts).

### Webmail 16 migration, import and export (#906)

The [pure TypeScript Stage-0 contract](src/lib/acceptance/webmail16MailMigration.ts)
and [synthetic tests](src/lib/acceptance/webmail16MailMigration.test.ts) are default-OFF.
They model job recovery, scoped assessment and mailbox results, source receipts,
CSV review and cancellation retries. Unknown counts stay unknown. A lost reply
requires review before replay. Views omit credentials and raw errors.
Live server, UI and E2E verification remain pending, including narrow screens,
keyboard and screen reader checks. Permissions and rollout gates are unchanged.

### OneDrive library preflight (H02, #1045)

The [pure Stage 0 model](src/lib/migration/onedrivePreflightRisk.ts) and
[synthetic tests](src/lib/migration/onedrivePreflightRisk.test.ts) stay **default OFF**.
One approved library snapshot must match its exact object list across retries.
Gaps, conflicting pages and scope violations yield no totals. Current and historical
bytes include cloud files missing locally or barred from download. Deleted items
remain visible and excluded from target capacity. The model preserves supplied
effective grants and flags unknown protection, external links and retention
conflicts separately. It grants no access and writes nothing.

Live server inventory and permission resolution, review UI, device sync and an
isolated OneDrive comparison remain pending separate approval. Mail migration
approval does not cover this work.

### Teams channel preflight (H03, #1046)

[`teamsChannelPreflight`](src/lib/migration/teamsChannelPreflight.ts) and its
[synthetic cases](src/lib/migration/teamsChannelPreflight.test.ts) are pure
Stage 0 metadata review, default OFF and separate from mailbox migration.
Standard, private and shared channels list membership intervals, threads,
edits, deletions and source file readers. Only a complete capture matching
the controlled inventory can confirm empty history. Unreadable and uncollected
history stay distinct. Collection gaps, unresolved or external references,
missing files, reader expansion and capacity or rate risks require source
retention and an approved read-only destination. Authors are attribution only.
There are no target writes or sends. Live server scans and enforcement, UI,
second-device checks and an authorized isolated Teams comparison with the
controlled inventory as a member and non-member remain pending.

### Isolated file batch resume (H05, #1123)

The [pure Stage 0 model](src/lib/migration/isolatedFileBatchResume.ts) and
[synthetic cases](src/lib/migration/isolatedFileBatchResume.test.ts) are **default OFF**.
Preview produces a diff with no writes. Approval binds that report and records
a read-only fallback. Resume checks receipts by file and version before retrying.
Only verified source bytes can produce a hidden staging intent. Source or permission
changes require rechecking the item. Conflicting receipts and corrupt bytes block
the page until reviewed. The cursor advances only after every receipt matches.

Live server authorization, durable checkpoints and idempotent staging, admin UI,
device verification and an authorized isolated OneDrive comparison remain pending.

#### Mail migration failure recovery (T09, #20)

The [Stage-0 contract](src/lib/migration/mailFailureRecoveryDelta.ts) and
[tests](src/lib/migration/mailFailureRecoveryDelta.test.ts) use pure TypeScript
and synthetic IDs only. The feature stays OFF by default. One new message
reaches the target after cutover and before failure. Check the committed
prefix and resumed inserts, queue delivery, target write ownership and one
readable copy of every original and new message. DNS rollback alone fails.
Changed run or source evidence returns `STALE` to root. Missing or historical
evidence cannot establish a match.

Live Exchange lab status stays pending after a synthetic match. #19, isolated
old and new servers, a safe failure drill, UI and device readback and a live
comparison still need verification. This grants no write transfer or source
retirement and proves no recovery beyond the sample.

### User settings

| Route                              | File                                             | Contents                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| ---------------------------------- | ------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/settings` | `routes/settings/+page.svelte` | Profile, appearance, language, mail, offline controls and [account security](#account-security-settings). Passkey enrollment and its list refresh have independent outcomes. |
| `/settings/impersonation-policy` | `routes/settings/impersonation-policy/+page.svelte` | Direct Mail members see a read-only policy. Discovery supplies no effective assignments or resolved target, so requests stay blocked. `grantPolicy.ts` requires one active ApplicationImpersonation entry matching actor, tenant and mailbox together. FullAccess and admin roles confer no grant. `GrantReview.svelte` requires a single-line audit reason (up to 512 UTF-8 bytes) for review and discards it on scope or identity changes. The page issues no grants or network requests. |
| `/settings/auto-forward-loop` | [Forwarding protection](src/routes/settings/auto-forward-loop/+page.svelte) | Members with Mail can review forwarding safeguards. No personal transport endpoint is connected. Without a scoped report, show the 10-hop ceiling, default external block and unavailable loop check. |
| `/settings/security` | `routes/settings/security/+page.svelte` | [Account security](#account-security-settings), device records, sign-in history and session actions. `CertStatusCard` reads `/api/user/cert-status`. The S/MIME cards retain identity upload, default selection and deletion through `/auth/me/smime/certs`, and contact certificate import and deletion through `/auth/me/smime/recipient-certs`. |
| `/settings/notifications` | `routes/settings/notifications/+page.svelte` | Push preferences, quiet hours and device registration. Enable requests permission or retries registration when permission is granted. A denied browser permission shows instructions for browser settings. |
| `/settings/calendar-freebusy` | [Calendar availability sharing](src/routes/settings/calendar-freebusy/+page.svelte) | Members with calendar access can preview a sample event. The live policy remains unavailable. [The projection](src/lib/calendar/freeBusyPrivacy.ts) defaults to Free, Busy, Tentative or OOF and withholds details across tenants and without a detail grant. Each increase requires confirmation. Narrowing is immediate. Changing the session or discovery resets the preview. No calendar reads or writes occur. |
| `/settings/appearance`             | `routes/settings/appearance/+page.svelte`        | Light/dark/system theme toggle (writes `data-theme` on `<html>` + localStorage); compact density switch; saves instantly, no Save button                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `/settings/language`               | `routes/settings/language/+page.svelte`          | Display language (EN/中文/DE) + regional format preview; updates `locale` store + localStorage                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `/settings/about`                  | `routes/settings/about/+page.svelte`             | Version, aggregate system status, account info, links. `/health` is read as the public aggregate verdict only (`ok`/`warn`/`error`; `error` arrives as a 503 `{status:"error"}` body): `warn` stays distinct from Unknown, an error body renders as error rather than a generic failure, transport failures show a retry control, and an unreported/missing status stays Unknown. The current handler sends no version: an optional `version` is shown when present and otherwise reported as not reported. No legacy DB/S3/uptime fields or admin health details are read. Headings, status labels, account copy and help links are localized in en/de/zh (`settings.about.*`); a non-contract HTTP failure detail uses the localized `errors.request_failed_status` copy in en/de/zh. |
| `/settings/migration` | `routes/settings/migration/+page.svelte` | [Personal migration](#personal-migration) with IMAP or EWS, optional calendar and contact files for IMAP, and administrator help for Microsoft 365. |
| `/settings/rules` | `routes/settings/rules/+page.svelte` | Personal rules through `$lib/api/rules.ts`. The flat editor handles move, flag, read, category, archive, mute, delete and discard. Advanced programs remain inspectable as text and explain why they stay read-only, with the reason linked from the rule switch and the stored conditions/actions kept in a read-only disclosure. The personal writer can disable or delete stored forwarding rules; a disabled delivery rule explains why it cannot be enabled here. Undo appears for rules it can recreate; deleting any other stored rule opens an in-page confirmation naming the rule, its impact and why it cannot be restored. When an unconfirmed or failed list read closes that dialog, focus moves to the page Retry control or error alert instead of the document body. See [preview behavior](#personal-rule-preview). The read-only JSON disclosure wraps within its rule row at narrow widths, and list controls/confirm dialog buttons meet the 44px coarse-pointer touch floor. |
| `/settings/signatures`             | `routes/settings/signatures/+page.svelte`        | Signatures management card (A1): list/create/edit/delete per-alias signatures via `GET/PUT/DELETE /settings/signatures`; per-signature new-vs-reply default checkboxes (`default_for` ∈ new/reply/both/none) flipped via PUT. The card shows a status-announced loading message, a persistent load error with Retry, and the empty state only after a successful read. Saving edited text regenerates `signature_html` from the text; untouched text keeps the stored rich HTML. Long aliases wrap within the row, and editor fields/actions meet the 44px coarse-pointer touch floor. Linked from the Mail card on `/settings`. Tests: `routes/settings/signatures/page.test.ts`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `/settings/privacy`                | `routes/settings/privacy/+page.svelte`           | Privacy (Track A): Read-receipt policy `Select` (Ask each time / Always send / Never send). Loads + saves the global `read_receipt_policy` via `GET/PUT /user/notification-preferences` (re-sends the other global prefs unchanged so nothing else resets); instant save via `showToast`. **Trusted senders (WAVE-5 #5):** a second card lists the `user_image_allow` allowlist (`imageTrust.svelte.ts` cache, `GET/POST/DELETE /settings/trusted-senders`) with a per-row Remove — the REQUIRED durable undo surface for `MessageCard`'s "Always load images from this sender" banner button (a one-way door without it). Protected reads and writes run only after `authedBootstrap` proves the session; load failures offer in-place Retry (focus returns to Retry after a failed retry and to the trusted-senders body after success), and in-flight saves/removals/retries abort on unmount without stale toasts or errors. Retry stays fail-closed when the session is unproven. The external-label preference loads/saves through `GET/PUT /api/settings/external-sender` and refreshes the session capabilities. Linked from the Mail card on `/settings`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `/settings/approval-delegation` | `routes/settings/approval-delegation/+page.svelte` | Approval delegation: enable `Switch`, directory delegate search (member IDs must be positive integer strings), selected delegate chip, start/end `datetime-local` `Input`s with field errors and focus management, and unsaved-changes guard. Loads and saves through `/api/user/approval-delegation`; failed or malformed loads block the form and offer Retry. Result-row separators apply only to first/last/only list items, and focus-visible uses the shared ring plus a forced-colors Highlight outline. Tests: `routes/settings/approval-delegation/page.test.ts`. |
| `/settings/automatic-replies`      | `routes/settings/automatic-replies/+page.svelte` | Out-of-Office / Automatic replies (A5): enable `Switch`, a duration `Select` (indefinite or date range) revealing start/end `Input type=date`, `Subject` `Input`, separate internal-vs-external reply `Textarea`s, and an `external_audience` `Select` (all/contacts/none — the external body hides when `none`). Loads + saves via `GET/PUT /user/automatic-replies` → `get_vacation`/`set_vacation` reducers; mailbox derived from auth (R2). A failed or malformed response (including impossible `YYYY-MM-DD` dates) blocks the form and offers Retry instead of writing defaults. Dates only travel for the range duration (else `null` = indefinite); inverted ranges are guarded client-side (server `BZ047` is the source of truth). The period summary uses a live status region. Explicit Save `Button` (`data-testid="ar-save"`) with `showToast`. Linked from the Mail card on `/settings`. Tests: `routes/settings/automatic-replies/page.test.ts`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `/settings` (offline storage card) | `routes/settings/+page.svelte` | Native devices read the policy cap, opt-in and sync preferences from `effectiveCapabilities.offline` in JMAP discovery. Saving sync preferences sends the device-bound `PUT /api/user/offline/sync-preferences` and publishes the server acknowledgement to the session. |
| `/settings/storage` | `routes/settings/storage/+page.svelte` | Cloud quota is available to signed-in users. The native-only device section reads `effectiveCapabilities.offline` in JMAP discovery, displays cache and free bytes, and applies its allowed window to local storage actions. |
| `/settings/quick-steps`            | `routes/settings/quick-steps/+page.svelte`       | Quick Steps CRUD (A2): list/create/edit/delete user macros via `$lib/jmap/quicksteps`. Each macro = name + icon + an ordered action builder (`Select` action type ∈ move_to/categorize/flag/mark_read/forward_to + a value `Input` for the types that carry a param — folder/category/address; flag/mark_read take none). Client-side name/action presence guard; the action allowlist + persistence are enforced server-side. Save/delete success and failure feedback names the step and action; failed saves keep the draft and failed deletes keep the row and dialog for retry. A failed post-save or post-delete refresh keeps the last loaded list visible with an alert and Retry. Linked from the Mail card on `/settings`. Tests: `routes/settings/quick-steps/page.test.ts`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `/settings/templates`              | `routes/settings/templates/+page.svelte`         | Compose templates / Quick Parts CRUD: list/create/edit/delete named body snippets via `$lib/jmap/emailTemplates` (`EmailTemplate/{list,set,delete}`). Each template = name + subject + a plain `Textarea` HTML body (`body_html` stored VERBATIM; the compose editor sanitizes on insert — that is the XSS boundary). Client-side name-required guard; upsert-by-name + persistence enforced server-side. Save success/failure feedback names the template; a failed save keeps the editor for correction. A deletion removes the row only after `EmailTemplate/delete` returns `{deleted:true,id}` for that record. Linked from the Mail card on `/settings`; inserted from compose (see Insert → Template). Type `EmailTemplate` in `$lib/types/jmap`. Long template names wrap within the row so the Edit/Delete controls stay inside the viewport at 320px.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `/settings/sharing`                | `routes/settings/sharing/+page.svelte`           | **"Who can see my calendar / mail" review panel** (sharing spec 2026-06-27 §6-C) over `GET /api/me/sharing` (client `$lib/api/sharing.ts` — `getSharingOverview`/`grantDelegate`/`revokeDelegate`/`setMyDefault`/`clearMyDefault`; server errors surfaced from the `{error}`/`{detail}` body). Two `Card`s: **Calendar** — active-default banner (most-specific of user ▸ group ▸ OU ▸ org), the user's own default rows (revoke = `DELETE /api/me/sharing/default/{id}`), and each explicit `calendar_acls` grantee (revoke routes through the existing `revokeShare` `Calendar/shareSet` path); **Mail** — one row per primary mailbox grantee in `MailboxDelegates.svelte`, with confirmation before removing all permissions even when only one is shown (`DELETE /api/me/sharing/delegates/{userId}`) + the **"Delegate access"** button opening `ShareMailboxDialog` (§6-B, `$lib/components/ShareMailboxDialog.svelte`: skeleton rows · "No one else has access" with the add row still visible · grantee email + permission `Select` over read/send_as/send_on_behalf/full_access/manage_calendar with one-line helpers · grant → `POST /api/me/sharing/delegates` (server forces the caller's primary mailbox) · inline `role=alert` reducer errors · `aria-live` grant/revoke announces; tests `ShareMailboxDialog.test.ts`). §6-D states: skeleton lists (`role=status`), "Only you can see this", load-fail alert + Retry, revoke announces "Access removed" via `aria-live=polite`. Linked from the Mail card on `/settings`. i18n under `sharing.*` (en/de/zh). Tests: `routes/settings/sharing/page.test.ts`.                                                                                                                                                                                |
| `/settings/booking` | `routes/settings/booking/+page.svelte` | [Booking availability](#booking-availability) covers local weekday times, page questions, manual sharing and owner save receipts. |
| `/book/[slug]` | `routes/book/[slug]/+page.svelte` | [Public booking](#public-booking) uses a rolling local week, holds the submitted slot for email verification, and preserves answers across a conflict. |
| `/book/confirm` | `routes/book/confirm/+page.svelte` | [Public booking](#public-booking) separates email verification from explicit cancellation and handles uncertain receipts. |
| `/security-event`                  | `routes/security-event/+page.svelte`             | **Offline #2b remote-wipe landing screen.** Reached via `?reason=remote-wipe` after `installWipeHandler` completes the wipe-ack cycle. Reassure-don't-alarm copy: explains what happened and invites the user to sign in again from any device. Distinct from ordinary logout — no session-expired copy. No auth required; page is fully static (no API calls). Tests: `routes/security-event/page.test.ts`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `/blocked` | `routes/blocked/+page.svelte` | [Restricted device guidance](#installation-and-restricted-devices) or a policy decision. Hard blocks retain the reason, help, reference and switch-user link. Unknown modes use hard-block treatment. Step-up retains Verify now. Report-only retains the informational banner and Continue. The existing shell controls admission. |

---

The [forwarding guard](src/lib/mail/autoForwardLoop.ts) separates historical
refusals from a transport check for a specific change. The report, check and
save callback must belong to the current user, login, auth generation and
discovery revision. Only a loop-free proposal within the inclusive tenant
limit can be confirmed. External destinations also need explicit tenant
approval under an eligible policy. Replacing the report, check or callback
clears confirmation. The server must recheck the change before committing.
The [panel](src/lib/components/mail/AutoForwardLoopPanel.svelte) displays
success only when the callback confirms that commit.

Sharing and connected-agent scope controls show both localized capability descriptions and raw identifiers (unknown permissions/levels stay raw without inventing localized types); revoke controls name the object they affect, and default calendar-share revocation confirms the audience/level/impact before submission. Connected-agent audit reads fail and retry independently of grants, keep the last good rows with their last-success timestamp on refresh failure, and show the empty state only after a successful empty read. The Agent Access console's per-tab applied filters, tab and offsets are persisted under an account-scoped `sessionStorage` key normalized from the authenticated email/username, and nothing is read or written unscoped before an identity is available. One-time token copy reports success only after the clipboard write resolves and keeps a manual-copy fallback on failure.

#### Personal preferences, delegation and automatic replies (#904)

[Shared mailbox delegation](src/routes/settings/shared-sendas/+page.svelte) shows
the current member’s grants and shared mailbox Sent copy settings separately.
For each delegated account, read `messageCopyForSentAsEnabled` for Send As and
`messageCopyForSendOnBehalfEnabled` for Send on Behalf from the vendor mail
capability. A missing or non-boolean flag stays Unknown even when the other
flag or `delegatedSentPolicy` is present. The server decides final placement.

The [W14 Stage-0 contract](src/lib/acceptance/webmail14PersonalPrefs.ts) and
[synthetic tests](src/lib/acceptance/webmail14PersonalPrefs.test.ts) are pure
TypeScript and default OFF. They compare device and account preferences, model
mailbox-scoped reads, searches, saves and local discard/undo, and check supplied
keyboard, focus and contrast observations. Each visit owns its request snapshots.
Only a confirmed empty notification record admits first-use defaults.

The live settings routes use the active locale and share `LanguagePicker`.
Loading a catalog keeps the current form mounted. Inbox shortcuts check the
device preference at dispatch. Quick snooze and the picker use the same local
tomorrow morning. Migration discovery requires a resolved member with mail.
The security page reviews account security. Direct password, app password and
webhook management are unavailable there.

The home and notification pages combine the saved global mail preference with
browser permission, subscription and successful server registration. Confirmation
is held in memory for the current login and endpoint. A surviving subscription
alone leaves registration unconfirmed and allows retry. Quiet hours display
Monday first and use PostgreSQL DOW bits (Sunday 0 through Saturday 6).
Without a global row, use the device
preference if all device rows agree. The API omits the IDs used to break ties.
Conflicting device-only rows, unknown mail scopes, invalid weekday masks and
malformed quiet hours show a load error. Only the notification page requests
permission, on explicit activation. Failed reads do not authorize saving defaults.
Delegation and automatic replies retain the submitted snapshot across concurrent
edits. Enabling undated, previously disabled replies requires a duration choice.

**Automatic reply schedules (#1562)**

[Schedule validation](src/lib/mail/oofSchedule.ts) requires the end to follow
the start. The [Exchange panel](src/lib/components/mail/ExchangeOofSchedulePanel.svelte)
accepts ISO 8601 UTC seconds with a trailing `Z` and up to nine fractional
digits. The [schedule route](src/routes/settings/oof-schedule/+page.svelte)
stays read-only and shows the unavailable state until an exact schedule source
exists. It links Mail users to [Automatic replies](src/routes/settings/automatic-replies/+page.svelte),
which saves inclusive server calendar dates as `YYYY-MM-DD`. The date API
cannot supply Exchange instants.

Enabled replies require an internal message. External delivery requires a
selected audience and a separate nonblank message that differs after trimming
and normalizing line endings. Switching replies off clears the external choice
and message. An active saved audience without a separate message prompts a
review and defaults to no external replies in the editor. Only Save changes
delivery settings. Both views explain the server's daily limit per sender
for loop prevention.

`WindowPreference` reads the selected stop from `/api/settings/view`, serializes
writes within a mounted editor, and restores the last confirmed stop on failure.
New loads and selections invalidate older reads. The editor checks the account,
auth generation and current permission again between the merge GET and PUT.
A non-object or array response blocks the PUT. Home shows the saved preference
separately from the policy limit. Native sync uses `maxOfflineDays` alone for
its cutoff. E5 keeps storage as the sole editor.
Use the route tests for retry, cancellation and out-of-order responses. Browser
component checks do not replace live service or screen reader verification.

#### Account security settings

`SecurityBootstrap.svelte` mounts `authedBootstrap` for the current identity and authentication generation. A fresh discovery document is required before protected reads or retries. Replacing the owner cancels the old readers and retires pending results and dialogs. Score, devices, login history, active sessions, account metadata, passkey metadata and certificate reads settle independently. `overview.ts` checks the response shapes. A failed or malformed read offers a retry confined to its section. The history reader preserves its failed-attempt filter and offset pagination.

Show the server score out of 100, including zero, with text outcomes for each check. Only known checks offer review actions. These move focus without triggering a command. Device details preserve the supplied platform, localized 24-hour time and trust tier. Long client labels expand on request. The device list offers no removal action.

Both settings pages request `fetchPasskeyCredentials({ requireList: true })`. Only a confirmed array establishes a passkey count. The legacy no-argument fallback remains available to other callers. Missing factor metadata cannot authorize a password fallback. Keep the existing possession handoff, enrollment binding, removal and recovery-code flows. Describe manual authenticator entry when showing a setup key. Keep `REMOVE` and `SECURE` unchanged across locales.

A session DELETE requires `status=revoked`. The revoke-all POST requires `status=revoked-all`. Never infer a count from a failed list. A confirmed remote revocation announces success and refreshes only that list. A confirmed current or global revocation replaces the page with `/?reason=session_revoked`. An absent or incorrect receipt cannot trigger this navigation. Ordinary HTTP expiry behavior still applies.

Protecting the account uses an independent session preview. A failed or pending preview disables commit. The field description includes both consequences, the persistent confirmation instruction and any current input error. Only the existing secure-account command accepts a terminal 401 and follows `/?secured=1`. Cancel and Escape send no command. Verify the field description with a screen reader separately from DOM checks.

Use `settings.possession.test.ts` and `security/mfa-reauth.test.ts` for method eligibility and stale proofs. Keep `security/page.test.ts` for transport errors and cancellation, `security/security.test.ts` for history and confirmation states, and `security/security.workflows.test.ts` for independent retries, receipts and dialog descriptions. Test sign-in and recovery help with synthetic responses. Do not collect account data or include verification material in evidence.

#### Webmail 15 acceptance (#905)

The [pure TypeScript contract](src/lib/acceptance/webmail15RulesTemplates.ts)
and [synthetic tests](src/lib/acceptance/webmail15RulesTemplates.test.ts)
are Stage 0 and default OFF. They cover guarded quick step and template edits,
ordered rule previews and recovery, signature defaults and welcome email
selections, receipts and layout observations. They perform no writes, rule
execution or mail delivery.

The [signature settings tests](src/routes/settings/signatures/page.test.ts)
exercise both ways to remove one default. [ComposeScreen tests](src/lib/components/ComposeScreen.test.ts)
follow an edited signature through a mocked save, list preview, reopen and
insertion into a new message and a reply. The [browser review](e2e/settings-editors-review.spec.ts)
checks settings workflows, keyboard access, axe and German welcome email
layouts from 320 to 1280 px using mocked responses. These checks do not
verify live persistence or delivery.

#### Personal rule preview

`RulePreview.svelte` debounces complete conditions and actions by 250 ms while
creating, editing and reviewing an existing rule for a sweep. Abort pending
requests on later edits, dismissal or an authentication change. Show the
result or a retryable error for the current program before allowing Save or
Apply. A previous result cannot authorize a changed draft. Warnings and failed
checks remain advisory. Replace a rejected draft only after a confirmed
write. A lost response leaves edits visible until Cancel reloads the list.
A failed list read disables writes and provides Retry.

Every comparison except `is_true` needs a value. Reject missing and whitespace-only
operands across all branches before preview or save. Preserve significant spaces,
numeric zero and boolean values. A rule with a blank operand can still be disabled
or deleted with confirmation. It cannot be enabled, swept or recreated with Undo.
Removing the last condition requires an explicit **All mail** choice before preview
or save, including when a sweep edit removes the sole protected exception. Adding
a condition clears that choice. The wire format for all mail is an empty array.

`program.ts` appends the returned protected exception as a top-level AND term
without changing nested groups. A saved exception reopens as a pressed button.
For a sweep, narrowing saves only the revised conditions. Reopen the panel to
run the saved rule. A sweep polls until it settles or the view is dismissed.
Offer sweeps for enabled server and hybrid rules with organizing actions.
Skip forwarding rules. Preview only the organizing actions of mixed rules.
A blocked Undo stays available through a long sweep or edit and expires on
dismissal, replacement, account change or leaving this view.
The preview always covers up to 1,000 messages in 90 days, independent of
the chosen execution window. Use the [browser journey](e2e/rule-replay.spec.ts)
and `src/routes/settings/rules/replay.test.ts` to verify the behavior.

#### Rule advisor policy (SR0, #754)

[`ruleAdvisorPolicy.ts`](src/lib/rules/ruleAdvisorPolicy.ts) is a pure,
default-OFF Stage 0 model for synthetic, pre-grouped evidence and read-only
replay counts. Triage and noise suggestions require matches with zero HURT
collisions. Deliberate reviews retain collision warnings. Only the same user
can confirm the current candidate. Confirmation never activates a rule or
changes a grant. The frozen audit projection contains only actor, time, object,
change kind and review outcome. It records no successful write.

Cleanup, agent advice and rule health remain post-GA (#768, #770, #804).
Live server enforcement, audit persistence, UI integration and end-to-end
verification of this advisor are pending. Existing previews are unchanged.

#### Triage and low-engagement cleanup (SR4, #768)

The [pure Stage 0 model](src/lib/rules/triageNoiseCleanup.ts) and
[synthetic tests](src/lib/rules/triageNoiseCleanup.test.ts) are **default OFF**.
Three distinct messages sharing a list or sender and the same manual action
and target in 14 days trigger checks in List-ID, address, then domain order.
Triage and cleanup each require a complete, read-only 90-day replay for the
exact subject and action (archive for cleanup) at the current snapshot.
It must show at least one match and zero HURT. Conflicting reports veto
the proposal. Confirmation rechecks the current evidence.
Cleanup considers lists and unlisted bulk senders with at least five messages
in 30 days. Any open, read, reply, Safe Sender, personal contact or VIP vetoes
the group. A sender domain opt-out also vetoes any address or list group
containing mail from that domain in the same mailbox.

Confirmation returns an intent only. Cleanup offers reversible auto-archive
first, bundling, eligible RFC 8058 unsubscribe, dismissal and opt-out. Nothing
is created, deleted, sent or persisted. Live server enforcement, FORCE RLS
event and opt-out storage, archive undo, UI wiring, disposable PostgreSQL
integration tests and Playwright E2E verification remain pending.

#### Agent rule proposals and grant review (#770)

[`mcpRuleProposalBridge.ts`](src/lib/rules/mcpRuleProposalBridge.ts) is a pure,
synthetic Stage-0 model. The bridge defaults OFF independently of the default-ON
`agent_access` switch. Fixtures supply PolicyGate decisions and Inbox matches
for flat personal rules. `rules_list` and `rules_preview` require `mail:read`.
`rules_propose` requires `mail:act` and stages a frozen creation diff with
90-day counts and overlapping HURT reasons for human review. Approval rechecks
policy and rule caps. No rule runs and no agent memory is stored.

The Connected Agents and Admin Agent Access model follows the
[grant evidence contract](../server/crates/domains/agent/DOX.md#grant-review-evidence).
Two distinct scope-specific BZ330 denials or human rejections trigger review.
Only scopes unused for 14 days can be removed. A nonempty subset requires
fresh human step-up. Live MCP, REST and CLI wiring, atomic single-use decisions,
grant writes, both UIs, Rust replay, server integration and Playwright E2E
verification remain pending.

#### Rule Health (#804, post-GA)

`src/lib/rules/ruleHealthDiagnostics.ts` is a pure, default-OFF Stage-0 model.
Synthetic delivery classes, location changes and forwarding links support
shadow, conflict and loop checks. High regret requires at least three rescues
and a rate of at least 10%. Dead rules require complete zero-match history
over at least 60 enabled days. Seven-day attribution alone is insufficient.
Confirmation returns only a cleanup intent or a scoped dismissal for replay.
Live EdgeContract and setjoind/Postgres integration, tenant isolation checks,
durable dismissals, UI and Playwright E2E verification remain pending.

### Admin console (`src/routes/admin/`)

#### Scoped Agent audit

[Discovery](../server/crates/domains/jmap/DOX.md#scoped-agent-audit-discovery)
reports scoped Agent audit separately from role permissions. When Access
appears solely for this purpose, [navigation](src/lib/admin/guard.ts)
keeps Agent Access and My Roles. Check direct links as well as the sidebar.
When Agent audit alone adds Access, open
[Audit](src/routes/admin/(access)/agent-access/+page.svelte) without requesting
the organization overview. This includes an OU reader with a separate global
export grant. Restore a saved tab only for its original account and only
while the tab remains available. Both download formats require
export access and must honor the current reason policy. The export client
sends the reason in the query. It repeats only printable ASCII in the
optional audit header so a browser can send a reason in any language.

A change of identity or discovery revision retires pending reads, rows,
counts and downloads. A denied query clears the previous results. A denied
export preserves a still-authorized query. Keep a transient refresh error
distinct from a scope denial. See the [browser cases](e2e/DOX.md#scoped-agent-audit).

#### Exchange protocols

The [read-only page](src/routes/admin/(mail)/exchange-protocols/+page.svelte)
uses `adminEdgeClient` to get the [status report](../server/bins/setjoind/DOX.md#exchange-http).
The Mail console lists it for `reports.read` or `mail.security`. The server
requires a current global grant. A change of mail scope aborts the request
and clears the report.

Each protocol shows the route setting, implementation limits and health
separately. A missing or duplicate row has no usable readings. An older
server can omit `implementation`. Show unknown for missing details or
values that conflict with the protocol or route. A healthy probe alone
does not establish which operations work.

#### Mail administration

The LDAP connection test maps only the three public Rust dry-run failure classes to localized operator guidance. Unknown server errors keep the generic fallback. The address-policy journey confirms the saved policy and checks that cancellation sends no apply request before a single confirmed enqueue.

[Exchange assessments](#exchange-replacement-assessment) and
[mailbox transfers](#mailbox-transfers-and-folders) share a synchronous
[session guard](src/routes/admin/(mail)/mailScope.ts). Actor changes,
revocation and a new session retire the previous view, including pending
reads, forms, selected files and confirmations. The server still decides
each permission. A successful HTTP response needs its expected receipt.
An interrupted write is never automatically replayed.

[Content search](src/routes/admin/content-search/+page.svelte) requires mail console access and compliance.write. A new search retires all selections. Confirm only the visible selection with its reason. Report deleted, held and missing counts separately. Fetch a fresh list after a confirmed purge. A missing or rejected receipt keeps the original selection and reason for reconciliation. Checking status reads the list without resubmitting the purge.

[eDiscovery](src/routes/admin/ediscovery/+page.svelte) checks the current mail console read permission, compliance.write and mail.export. Search with a keyword or sender. Follow the accepted job by ID. Only a completed result tied to the chosen active case enables hold and export. A new search, case or identity withdraws old results. Recheck action permissions at confirmation. A hold receipt gives a count. Only a fresh search can establish individual status.

[Evidence downloads](src/routes/admin/ediscovery/evidenceFile.ts) use the authenticated binary export with the selected case and IDs. Before browser handoff, check the MBOX response, filename, stream length and custody header against the selection. The browser buffers at most 64 MiB. Split larger selections. The header check validates the manifest shape and selection. It does not certify the bytes independently or confirm a write to disk. Exercise both pages with the [isolated browser scenarios](e2e/DOX.md#evidence-review).

[Device management](src/routes/admin/mam/devices/+page.svelte) uses an authorized registry list. Both filters discard selection. Select all applies to the visible rows only. Each detail link contains the registry number, including on entries without a name. A [command confirmation](src/routes/admin/mam/devices/DeviceConfirmation.svelte) lists the direction and targets. Stop unsent work when access is lost. Check receipts against the string registry ID and the action. A 404 can mean the registry row lacks actionable device state. A missing or mismatched receipt needs independent verification. A filter change does not mean a device disappeared. A rejected device missing from a fresh registry read becomes unavailable. An uncertain result stays unresolved even if a device leaves and re-enters the list. Retry only confirmed rejections after a fresh read and a new confirmation.

Registry reads, policy changes and offline device decisions pass their current
screen and grant checks to the HTTP client. A late reply cannot prompt a new
operator to sign in or accept terms. Replacing a discovery session retires
private rows and pending outcomes even when the permissions match. Starting
a new device command removes the previous result. Leaving the screen never resubmits a
command or assumes that an accepted request was cancelled.

[Device details](src/routes/admin/mam/devices/[id]/+page.svelte) read registry information and activity separately. Event rows can omit both event ID and details. The event device number belongs to the server's resolved device. It cannot select a registry row. An unavailable registry read prevents writes even when history is still visible. Policy acceptance is a server receipt. The current action has no readback of the effective override. Keep the entered values visible and block an immediate repeat after an ambiguous reply. Verify these cases with the [device tests](e2e/DOX.md#device-selection).

The [outbound queue](src/routes/admin/(mail)/queue/+page.svelte) shows one
100-item status window and a separate summary. Held items overlap pending
and deferred counts. The daily bounce count does not describe all failures.
A writer with `queue.write` may retry pending or deferred delivery. Bounce
requires a deferred or held pending row, the same envelope and explicit
confirmation. A bounce cannot be undone by retrying. Only HTTP 204 confirms
the command. After an unknown outcome, refresh and verify the item before
acting again. A failed read never turns a confirmed command into a retry.
See the [queue controls](src/routes/admin/(mail)/queue/queue.test.ts).

The Users editor sends changed display names through `PUT /api/admin/users/{id}`
with `users.suspend`. A department change needs `users.create` and a separate
`POST /api/admin/departments/assign-user` with `userId` and `departmentId`.
An explicit null clears the assignment. When both change, save the name first.
Keep a confirmed name if assignment fails, explain the partial save in the
dialog and retry only outstanding changes. A session change cancels the
remaining work.

The Users quota dialog requires a signed-in member admin with the Auth
console and `users.read`. Editing also requires `users.create`. Each selection
or retry starts empty. Enable Save only after a valid HTTP 200 read. Accept
positive integer limits up to `Number.MAX_SAFE_INTEGER` bytes and 2,147,483,647
sends per day. Allow one save at a time, keep edits on rejection and refresh
Users only after HTTP 204. Closing, switching users, rediscovery or changed
access retires earlier reads and saves. See
[quota cases](src/routes/admin/(mail)/users/users-workflows.test.ts).

[Access Preview](src/lib/admin/capabilityCatalog.ts) lists `mam.read` under
Mail and `backup.read` under System. Both describe read access only.

The Mailboxes editor uses the [mailbox administration API](../server/crates/domains/mailboxes/DOX.md#slice-mailboxes-292).
Creation requires an owner and a mailbox email address. This route creates
personal mailboxes. Both forms send `displayName`. Editing requires the
returned `litigationHold`, `deletedPurgeDays` and `spamPurgeDays`. Send both
purge fields on every update, including a rename, because the server resets
omitted purge values. An empty field inherits the global setting and zero is
an explicit value. Only send hold, quota, enabled or name when changed.

System configuration import sends the original export file text to
`/admin/system/config/import?format=export` after a local syntax check.
This preserves integers beyond JavaScript's safe range and lets the server
reject duplicate fields. The result shows the imported and skipped counts.
Read-only and redacted settings stay unchanged.

The layout waits for console authorization before mounting a child. DMARC and MAM render empty collections when the server returns null. Terms keeps the language and scroll requirement across saves and reloads the creation time after an ID or empty response. System reads network settings by prefix and shows the saved values or installation defaults (`:80` and `redirect`) as read-only. Branding loads only for an authorized console.

The Mail Rules page uses `$lib/admin/policy-replay.ts` for typed previews of
new and edited drafts. Transport admins may use the guided form or retain a
complete JSON program. New rules start disabled. Existing programs are saved
only on explicit submission. An uncertain rule deletion requires a successful
list refresh and fresh confirmation before another deletion.
The DLP editor maps severity to the enforcement
action and labels keyword, confidence, extension and size inputs as preview-only.
Its existing save persists the pattern name, regex, severity and enabled state.
Preserve significant whitespace in both previewed and saved regexes. The API
replaces the whole list. Load it successfully before enabling edits, allow
one change at a time through the confirming refresh, and invalidate the edit
index on tab changes. A failed read or ambiguous write, including HTTP 408,
requires a reload.

Rule and pattern switches use the saved name. Removal requires confirming
the selected row and its effect. The local sample check covers enabled
patterns only. It lists expressions the browser could not evaluate and keeps
known matches, withholding the total until all enabled patterns are checked.
Changing the sample or saved list clears the result.

S/MIME trust anchors require a successful list read before showing an empty
state. Each anchor must have a unique ID and a 64-digit hexadecimal SHA-256 fingerprint.
Import and deletion require `mail.security`. A definite rejection keeps the
selected fingerprint and error in the dialog. After an uncertain deletion,
Retry reloads the list and any further deletion requires fresh confirmation.
TLS settings require a successful status read and `security.write` to save.
A null domain list means no configured domains. A successful save leaves
restart and certificate verification instructions visible for the rest of
the page session. Starting another save clears the previous success message.

The shared panel aborts pending previews and clears results on candidate changes,
errors or dismissal. HURT warnings are advisory. DLP shows counts only and
transport samples show headers only. API permissions and bounds are in the
[policy replay contract](../docs/ref/RULES.md#preview-an-unsaved-policy).
See [browser coverage](e2e/DOX.md#the-rules-that-keep-the-suite-deterministic).

The mail rules console offers an org-wide pipeline admin a forwarding form for their primary mailbox. Keep original defaults on. The edit form round-trips a single bound forward and its optional discard. Mixed or unbound programs remain inspectable. Personal Settings uses its organize-only editor and allows owners to stop or delete a privileged rule without resubmitting its actions. Delete offers Undo only for programs that personal create can restore, including raw arrays with nested condition objects; any other stored rule is deleted only after a record-scoped confirmation showing its name, impact and why it cannot be restored, and Cancel leaves it unchanged.

Two-layer access control: (1) rail icon renders only if the user holds the console's permissions; (2) every admin API call is guarded by `RequirePerm` on the gateway — hiding the icon is never the security boundary.

**Admin unavailable states (`$lib/components/admin/AdminUnavailableState.svelte`, `$lib/admin/unavailable.ts`, #696):** default-stack and feature-gated admin routes (`storage`, `migration`, `system`, `logs`, `recovery`, `guests`, `chat-compliance`, `drive`) map 404 (Feature-OFF, with a `system.config`-gated link to `/admin/features`) and 503 (Service-Unavailable with Retry) via `classifyAdminUnavailable` / `isUnavailableError` instead of raw `Request failed` errors, preserving copyable `x-request-id` diagnostics. Primary admin list/table routes render `<ListSkeleton>` on initial load rather than layout-shifting centered spinners.

[Console navigation](src/lib/admin/consoles.ts) groups links by permission.
[Matrix tests](src/lib/admin/matrix.test.ts) verify the permission-to-view
mapping. [Console tests](src/lib/admin/consoles.test.ts) require labels in
English, Chinese and German for every console and link.

The Identity console uses `IdentityModelConsole.svelte` with dedicated
`identity/{sources,people,conflicts,transitions,audit}` list/detail routes. A
detail route loads only its owning inventory and stable ID. The overview
keeps successful sections visible and retries each unavailable inventory
independently. See [identity review](#identity-review) for selection and preview rules. Identity-v2 client calls opt
into the [RFC 9457 body](../docs/standards/API_ERROR_SHAPE.md) and preserve safe `code`, `remediation`, and `retryable`
evidence in the operator error instead of discarding the BZ next action.

**Mail admin (scope `domains.read|queue.read|reports.read`) — `admin/(mail)/`:**

| Page                       | File                                  | Contents                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| -------------------------- | ------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Dashboard                  | `admin/+page.svelte`                  | Admin home dashboard: health (`GET /admin/health`) and live metrics (`GET /admin/monitor/live?sections=volume,threats,system`) load independently with separate last-success receipts and server timestamp. Manual Refresh refreshes both; 30s auto-refresh updates live metrics only. Five live cards preserve explicit zero vs Unknown (received/sent 24h, active tasks, RBL blocks, auth failures). All health checks render with non-OK first, summary links and `#health-problems` jump, and the final check remains reachable at 320px. |
| Domains                    | `domains/+page.svelte`                | Domain list, create/edit/delete, isLocal, isPrimary, DMARC policy, MTA-STS policy, max message size                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| Mailboxes                  | `mailboxes/+page.svelte`              | Mailbox list and management                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| Users (scope `users.read`) | `users/+page.svelte`                  | User list (server-paginated; the filter box debounce-re-fetches with the list endpoint's `?q=` email/display_name ILIKE filter, domain-scope-preserving), create/edit/delete, reset password, aliases, quota, CSV import, dept tree, impersonation, admin flag; app-access editor per user (B8). **Admin-protection gating:** per-row `manageable` + `is_self` flags from `GET /admin/users` disable the Reset Password / Suspend / Delete controls for rows the caller cannot act on. Protected rows (manageable=false, is_self=false) render a focusable `<span tabindex="0" class="sj-protection-indicator">` containing the shield icon + a `<Badge label={t('admin.protection.badge_protected')} />` (Tooltip text = `admin.protection.reason_protected`); self rows render the same pattern with `admin.protection.badge_self` / `admin.protection.reason_self`. The span's `aria-describedby` is wired by the wrapping `<Tooltip>` component (a11y guard — asserted by the Vitest suite). |
| Departments                | `departments/+page.svelte`            | Org department tree management                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| Quarantine | `quarantine/+page.svelte` | [Quarantine decisions](#quarantine-decisions) with scoped statistics, protected preview, release and rejection |
| Queue                      | `queue/+page.svelte`                  | Inspect the outbound envelope and queue ID. Retry schedules delivery. Confirming a bounce marks a terminal outcome.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| Background jobs            | `background-jobs/+page.svelte`        | Background Jobs console (U8) — one Card+Table per queue (journal/outbound/scheduled) over the F3 normalized read path. The `mail` console plus any of `domains.read`, `queue.read`, `reports.read`, `mail.pipeline`, or `mail.security` authorizes reads; `queue.write` gates retry. Cross-queue health verdict (role=status, worst-first, jump-to-queue); attention-only default + Show all toggle, server filters, Prev/Next pagination over a 100-row page cap and 1,000,000 offset bound. `summary.total` is shown as current jobs across all statuses, distinct from loaded range and page size. Per-section loading/stale/empty states; dead journal Retry remains behind one-step inline confirm; long item labels/errors expand through focusable disclosures (no hover-only detail). Full en/de/zh (`admin.jobs.*`, `admin.jobs_view.*`), token-only styling. |
| DMARC                      | `dmarc/+page.svelte`                  | Live DMARC stats (pass/fail/none/temperror), failure list, auto-refresh, trend chart                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| DNS                        | `dns/+page.svelte`                    | DNS record wizard and validation                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| TLS                        | `tls/+page.svelte`                    | TLS status, ACME challenge mode, domain list, enable/disable. A disabled (`challenge=none`) configuration still renders the persisted domains/email returned by `GET /admin/tls/status`, so disabling ACME does not erase the form on reload.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| Spam                       | `spam/+page.svelte`                   | Spam scoring configuration                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| Retention | `retention/+page.svelte` | [Retention settings](#retention-settings) for policy scope, logs, independent purge defaults and confirmed cleanup |
| Storage                    | `storage/+page.svelte`                | Blob storage status and DR scan tracking: separate status/scan-list loading, stale-response ordering and independent retries; unknown totals use an indeterminate progress bar with local last-updated time; a tracked running scan keeps its id across reloads when multiple runs exist; 401/403 reads clear sensitive state, stop polling, show the denied notice and reload when permissions return; only a successful empty list shows the empty state. Blob storage status and management                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| Rules                      | `rules/+page.svelte`                  | Admin-side mail rules management                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| Migration                  | `migration/+page.svelte`              | Admin-side migration job management (IMAP/EWS/M365 source configs, per-job overrides)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| Reports                    | `reports/+page.svelte`                | Mail volume and delivery reports                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| Trace                      | `trace/+page.svelte`                  | `adminTraceSearch`, `adminTraceExport` and `adminTraceTimeline` in [the admin client](src/lib/admin/client.ts). Committed search snapshot vs editable draft: export stays disabled while dirty or pending and uses only committed filters (no page coordinates, at most 10,000 newest matches); failed replacement keeps the previous table/scope. From/To/Subject/Event/date bounds use shared `Input`/`Select` with persistent localized labels. Local times use `localeCode()`, 24h clock, seconds and short zone; live locale switches re-render them. Table wrapper is a labelled keyboard scroll region; ≤768px rows become labelled cards. Message ID trigger and `<details>` summary have ≥44px coarse targets; the trigger keeps its visible label in the accessible name. One detail row/timeline per selected event, A–B–A token fencing, Escape restores the trigger. `DeliveryTimelineDetail.svelte` renders the selected-event lead, one timeline, live queue, recipient detail and caveats; all UI strings are en/de/zh, including event options, columns, mobile `data-label`s, loading/empty/error copy, shared `Pagination`, and the nested `OutboundTimeline` (chip, subtitle, attempt, empty and aria-label copy). Show the next attempt only for pending and deferred queue rows. Localize pending/sending/delivered/bounced/deferred/uncertain. Keep unknown machine values raw. Shared helpers live in `$lib/admin/traceFormat.ts`. Tests: `trace.test.ts`, `DeliveryTimelineDetail.test.ts`. |
| eDiscovery | `ediscovery/+page.svelte` | Search by active case, review a hold and download the selected MBOX. |
| Content search | `content-search/+page.svelte` | Verify the visible selection, delete with a reason and reconcile partial receipts. |
| MAM devices                | `mam/devices/+page.svelte`            | Mobile device list, filter by platform/compliance, lock/unlock, bulk actions; the admin wire projects platform/name/compliance/check-in from `mdm_device_state` over the stable `device_registry.id`, with registry-only rows rendered as unknown                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| MAM policies               | `mam/policies/+page.svelte`           | MDM policy management                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| S/MIME trust anchors       | `smime-trust/+page.svelte`            | Admin trust-anchor console: list, import (multipart PEM), delete with Dialog confirm; wired to `GET/POST /admin/smime/trust-anchors` + `DELETE /admin/smime/trust-anchors/{id}` (Mail console, domain-scoped)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| Email Address Policies     | `email-address-policies/+page.svelte` | Conditional email address policy CRUD + condition editor + template preview + bulk-apply trigger; gated on `feature.email_address_policy`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |

**Admin migration console visibility (T54, `admin/(mail)/migration/`):** `migrationAdmin.svelte.ts` owns the route-local state machine consumed by `+page.svelte`; tests are `migrationAdmin.test.ts` (state machine) and `migration-admin.test.ts` (page wiring). **Jobs read state:** a complete valid array (positive safe-integer `id`/`user_id`, strings, object `progress`, string-array `error_log`, nullable ISO times, unique ids) is required; bad JSON/shape is a read failure, never an empty list or renderable row. Initial network/500/malformed failures show "not read yet" with unknown last-updated and Retry; 404/503 keep `AdminUnavailableState` only before any success. A confirmed empty list has no zero stats and offers the "Set up source configuration" CTA, which scrolls to `#migration-source-config` and focuses the active source tab. Any later refresh failure (including 404/503 or after a confirmed empty list) keeps the last-good rows and timestamp as stale, never "No migration jobs". Reads are serialized: a manual refresh supersedes and aborts an in-flight read by sequence, poll ticks skip in-flight reads, failure pauses polling until Retry, and late/older responses cannot replace newer items. **Sources:** responses, receipts and requests are keyed by captured `SourceKey` plus epoch/read token; a late read or save from another tab never writes the current draft or receipt. A source GET 404 is confirmed-not-configured; any other read error keeps the draft and shows a local retry instead of confirming old values. Save receipts are per source **and per input revision**: Saved appears only after 2xx for the unchanged revision; any field edit revokes it; 4xx is rejected, network/timeout/5xx (including 503 outcome-unknown) is unconfirmed; inputs stay in memory for retry, and backend text, passwords and client secrets never enter receipts or logs. An edited input while a save is in flight supersedes it with a newer sequence; late old success/failure is ignored. EWS still rejects a blank service-account password before any save request (S19). EWS saves run one at a time and skip superseded queued drafts. Only the latest successful save or a GET that did not overlap a save can confirm the configuration for Start. Missing or unsupported saved EWS auth modes clear the selection even if other draft fields changed during the GET. Save and Test require an explicit selection afterward. Start requires a confirmed read or save matching the current EWS URL and mode (`per_user` or `impersonation`), since the runner reads both from `ews.global`. **IMAP TLS:** the TLS Mode select keeps the real mode (`tls`, legacy `ssl`→`tls`, `starttls`, explicit `none`); an unknown saved non-empty mode is preserved and fails closed (Save/Test/Start disabled with an inline error and no plaintext payload). Save sends canonical `tls_mode` (`tls|starttls|none`); Start sends `imap_ssl` (`false` only for explicit `none`) plus the exact `tls_mode`, and `StartBody` preserves `starttls` while rejecting unknown modes. **M365 disconnect:** Connected/tenant/client fields clear only after DELETE 2xx or a Recheck GET 404; DELETE failures keep last confirmed state and expose Recheck and Retry disconnect; Recheck 200 keeps "still connected", Recheck failure keeps state and offers retry; late disconnect results stay in the M365 slot and never touch the selected source. **Start:** one POST per `submitting` phase (button disabled, controller gate); a 201 `{status:'pending', ids}` is validated, numeric/string ids normalized, and shown as accepted count + ids. Only `ids.length === snapshotTargets.length` clears the list; partial acceptance keeps the list and receipt, blocks Start behind an explicit "review accepted jobs" confirmation, and never auto-resends. 4xx is rejected with the list kept; network/timeout/5xx/malformed 2xx is unconfirmed, keeps the list, disables Start, and offers GET-only "Check tasks" (new-id reconciliation against the submit-time list; job rows have no target email) plus an explicit retry confirmation. A late Start response is discarded unless source key, source settings, auth mode and target snapshot digest still match the submission; a late 201 still refreshes jobs. A failed post-accept jobs refresh marks the list stale without rolling back the accepted receipt. T54 leaves CSV parsing/import and bulk cancel to T55 and adds no permission/feature-flag changes; the start endpoint accepts the optional exact `tls_mode` for IMAP. State copy lives under `admin.migration_admin.*` (en/de/zh).

**Admin migration CSV validation and batch cancellation (T55, `admin/(mail)/migration/`):** `migrationCsv.ts` is a route-local RFC 4180 subset parser/validator (quoted commas, `""` escapes, quoted newlines, CRLF/LF, BOM; unclosed or stray quotes are file errors). Headers require `source_email`/`target_email`, plus `password` for IMAP and for EWS in `per_user` mode. The [IMAP connector](../server/crates/admin-adapters/src/migration_runner/imap.rs) logs in with each source mailbox. Only EWS supports impersonation. M365 uses application credentials. Changing source, EWS authentication mode, IMAP host/port/TLS, EWS URL or M365 cloud (including config reloads) keeps address pairs and clears row passwords, the pending Add password and CSV previews, including in-flight file reads. Changing the EWS URL or M365 cloud also clears its service password or client secret. Re-enter missing passwords in the table before starting. Missing or duplicate headers (including prototype-named columns) and files over 1,000,000 characters or 5,000 data rows are file-level errors, while unknown extra columns are reported and ignored. Every non-blank data record (only a delimiter-free line is blank; delimiter-only rows are kept) lands in exactly one bucket in fixed order: `needsCorrection` (column-count mismatch, missing/invalid email or missing per-user password), `skipped` (pair already in the target list), `duplicate` (same normalized pair as an earlier data row) or `valid`, so `total = valid + duplicate + skipped + needsCorrection`; physical line numbers are kept and nothing is silently dropped. Row results expose only `hasPassword`; the preview retains exact passwords (including surrounding spaces) only in `validEntries` and masks them as `****`; M365 ignores a leftover EWS per-user mode for Add/table/template and 401/403/5xx never leak raw backend text. The preview stores `{fileName, sourceType, authMode, targetsRevision}`; switching source, changing auth mode, manually adding/removing a target, accepting a full start, discarding or choosing another file clears it (`FileReader` is fenced by a sequence), and confirmation re-checks the identity before appending only valid rows. File errors (empty, unclosed/malformed quote, bad header, too large/too many rows, read failure) render in place; the character limit is enforced after reading (the byte pre-check only bounds memory). `migrationCancel.svelte.ts` owns selection/batch cancellation: one `canCancel` predicate (`pending|testing|fetching|importing|paused`; failed/completed/cancelled excluded) drives row checkboxes, select-all, row Cancel and retry, the selection converges to cancellable rows after every refresh, and failed rows get no checkbox/Cancel. Rows are no longer clickable; details use a dedicated button with `aria-expanded` and `aria-controls` only while the panel exists, and each checkbox/select-all has a scoped `ariaLabel` plus visible select-all help and an indeterminate state; controls are not nested inside labels. Row or bulk Cancel first snapshots `{batchId, createdAt, jobs, jobsReadSeq}` and opens a modal showing batch id/time, count, job id/user id/source/status (the API has no target email) and consequences, with zero POSTs until explicit confirmation. Confirmation is single-flight and sequential, re-checks permission and that each job is still present and cancellable before its POST, maps 2xx to `confirmed`, 4xx to `rejected`, network/timeout/5xx to `unconfirmed`, and changed/vanished or permission-lost items to `skipped_changed` without a request; 401/403 stops the remaining items. Confirmed ids stay fenced from selection/new batches/retries even when the post-batch refresh failed, results stay in the dialog and the results panel across a failed refresh, and polling pauses while a batch dialog is open. `Retry remaining` is permission-gated, re-reads jobs first (showing a checking state and disabling close/dismiss while in flight), opens a fresh confirmation only for still-cancellable rejected/unconfirmed ids, records terminal/vanished ids as skipped and never re-posts a confirmed id (a failed refresh opens nothing). Focus stays in the dialog across phase changes and falls back to the results panel when the opener unmounts; per-item results and the results panel are live regions. Tests: `migrationCsv.test.ts`, `migrationCancel.test.ts`, `migration-admin-t55.test.ts`; `migration-admin.test.ts` was updated to the T55 confirmation/detail flow. T55 copy lives under `admin.migration_t55.*` plus cancellation status labels in `admin.migration.status.*`, with en/de/zh parity; no API, permission, feature-flag or dependency changes. The T55 component arrays replaced the legacy selection Set, so the frozen `eslint-ratchets.mjs` entry for this page was removed; `migration-admin.spec.ts` is registered in the `admin-chromium` PR browser roster.

**Access console (per-page scopes) — `admin/(access)/`:** Access surfaces use the permission named in each row; the Role-group editor and Access Reviews require `roles.manage`, while Guests, Approvals, Sharing, Chat compliance, and the other specialist surfaces use their own gates. The 5th console (`access` ConsoleID). Domain-scope-confined: a scoped admin sees only assignments within their domain scope.

| Page            | File                                          | Contents                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| --------------- | --------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Roles           | `roles/+page.svelte`                          | Three-tab page: **Roles** (role-group list, create/edit/delete, member management, SoD enablement panel) + **Assignments** (per-user assignment timeline) + **Reviews** (Access Reviews tab — see below). The Reviews tab imports `AccessReviewsPanel` and exposes `reviewCampaignId` for drill-in.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| Guests          | `guests/+page.svelte`                         | Guest G2/G5/G6 administration (`guests.view` / `guests.manage`): guest list with External identity/status/expiry/sponsor/profile/grant count, generation-scoped focus-trapped detail dialog-sheet with a pointer-blocking backdrop (`aria-modal`, Escape/backdrop close invalidate pending loads and restore the invoking row focus; a current `getGuest` failure closes/resets the sheet and backdrop; nested dialogs retain their own focus traps), nullable-safe channel grants and seven read-only derived app entitlements, clean-slate disable/enable versus retained-membership extend copy, future-only extend validation, profile assignment, and fixed-field guest-profile CRUD over a named reachable-host-domain selector (locked on edit). G5 flags missing/disabled/guest sponsors, searches only server-authorized enabled member candidates, and confirms explicit sponsor plus guest-owned Chat/Drive authority transfer. G6 re-invite uses the explicit recovery endpoint and explains global sign-out plus the temporary Meet fence. V148 adds exact current/history lifecycle visibility, creator redaction, compare-and-set revoke, and committed-delivery-uncertainty recovery without automatic retry. Profile assignment, recovery, revoke, and uncertainty paths have independent re-entry/identity tests. API types/helpers live in `$lib/admin/guests.ts`; nav is permission-gated in `consoles.ts`; en/de/zh keys use `admin.guests.*`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| Scope sets      | `scope-sets/+page.svelte`                     | Scope-set console gated on `scope_sets.manage` (Super-only). Lists all `admin_scope_sets` in an M1 Table. "New scope set" opens `ScopeSetEditor` in create mode; clicking a row opens it in edit mode. `ScopeSetEditor.svelte` — create/edit dialog: name + description fields (on-blur validation: required + duplicate → the 409 detail), plus `ScopeSetMemberControl` for members. `ScopeSetMemberControl.svelte` — member chip list + add-member controls: OU picker (`DepartmentTreePicker`), group picker (fetches `adminListDirectoryGroups()`, greyed-out with reason tooltip for ineligible groups), user typeahead. Computes eligibility client-side: group must be `!isDynamic AND (scimSynced OR usableAsAdminScope)`. Unsaved-changes guard; large-population confirm dialog when the set's estimated reach exceeds a threshold. API client: `adminListScopeSets`, `adminGetScopeSet`, `adminCreateScopeSet`, `adminUpdateScopeSet`, `adminDeleteScopeSet`, `adminAddScopeSetMember`, `adminRemoveScopeSetMember`, `adminListDirectoryGroups` — all in `$lib/admin/client.ts`. Tests: `ScopeSetMemberControl.test.ts`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| Approvals       | `admin/(access)/approvals/+page.svelte`       | `approvals.view` and `approvals.manage` gate the policy and request audit console. Six policy tabs cover JIT activation, external send, group moderation, guest invitations, Drive sharing and Drive export. Drive access is audit-only here. `PolicyEditor.svelte` validates consumer-specific flat conditions and `ApproverSpecPicker.svelte` supports default admin, named user, role group or manager. Only non-Drive manager fallbacks can skip. Only creation sends `consumerType`. The server assigns priority. Drag or use the move buttons to submit a full order including disabled rows. Display the new order after acknowledgment; row actions name the specific policy, reorder announcements include the policy name and new position, successful keyboard reorders restore focus to the moved row control, and a failed or uncertain reorder reloads the server order. Policy and audit tables scroll in labelled keyboard regions. A failed initial read offers a retry and suppresses the empty editor. Delete confirmation uses the shared Dialog focus trap with the dialog (not Delete) initially focused; Escape/Cancel do not submit and return focus to the invoking row, and 409 errors stay in the dialog. An empty policy list renders a single "Add policy" primary action in the empty state. The audit view reads 50 requests at a time within the administrator's live grant scope. See `approvals-admin.test.ts` and `approvals.test.ts`. |
| Sharing         | `admin/(access)/sharing/+page.svelte`         | **Sharing console** (sharing spec 2026-06-27 §7; nav item `perm: 'sharing.read'`, manage affordances gated `sharing.manage` — the backend re-enforces both). Three tabs: **Defaults** — `sharing_defaults` CRUD over `GET/POST /api/admin/sharing/defaults` + `DELETE /api/admin/sharing/defaults/{id}` (client fns `adminListSharingDefaults`/`adminCreateSharingDefault`/`adminDeleteSharingDefault` in `$lib/admin/client.ts`, optional `X-Audit-Reason` threading like roles); the D4 precedence note renders inline both on the list and in the editor; `SharingDefaultEditor.svelte` dialog — owner scope (org → domain `Select` from `adminDomainList`, OU → `DepartmentTreePicker` embedded, group → `Select` from `adminListDirectoryGroups`) × audience (everyone/OU/group with matching ref pickers) × level (`LevelSegment`); the backend UPSERTS on the rule key so re-saving a combination edits it; submit errors render in-dialog (`role=alert`). **Per-user** — `adminUserList(q)` search → `GET /api/admin/sharing/users/{id}` oversight (defaults that apply + explicit calendar grants + mailbox delegates); manage can **Set user default** (same editor with the owner locked to the user — the §7 override path) and delete user-scope default rows. Explicit grant/delegate revocation has no admin endpoint (backend gap) — read-only here. **Audit** — `GET /api/admin/sharing/audit` (the four D8 actions), email-filter resolves to `user_id` via `adminUserList`, load-more paging; action codes render mono, untranslated (identifiers). Shared control: `$lib/components/LevelSegment.svelte` — the 无/闲忙/详细 WAI-ARIA radiogroup (roving tabindex, arrow-key nav, selection follows focus; `LevelSegment.test.ts`). Perms catalogued in `capabilityCatalog.ts` (drift guard; catalog now 22). i18n under `admin.sharing.*` (en/de/zh). Tests: `sharing-admin.test.ts`. E2E: `e2e/sharing-delegation.spec.ts` (@user grant/review/revoke + @admin toggle→default→oversight→delete, strict API teardown).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| Chat compliance | `admin/(access)/chat-compliance/+page.svelte` | **Chat records-lifecycle + oversight console** (Chat A4a Task 12 + A4b Tasks 9/10; nav item `perm: 'chat.compliance_view'`, manage affordances gated `chat.compliance_manage`, eDiscovery tab gated `chat.ediscovery` — the backend re-enforces all three, `internal/admin/admin_chat_compliance.go` Tasks 11a/11b + `admin_chat_ediscovery.go` Tasks 5/6/7). Five tabs (three A4a + two A4b): **Overview** — one workerPool round-trip (`GET /admin/chat-compliance/overview`): channels under legal hold (with the matter), gxp/WORM channel count, per-channel-override count, the last `chat.purge_run` (totals + **`drained`** — a stale/`false` last run is how a silently-failed nightly cron becomes visible), next scheduled run, and a read-only **Preview impact** (`GET /admin/chat-purge/preview`). **Retention policies** — `chat_retention_policies` CRUD (`RetentionPolicyEditor.svelte`): the 7-day `effective_at` grace is surfaced ("takes effect on «date»"); an edit that can only GROW the destroyed set shows a **before-save re-arm warning** (client-side cheap early-out mirroring the server's authoritative N4/FIX-3 `exposesAnyChannel` check); **Save is gated on having fetched the impact preview**, and the final save goes through `ConfirmDestructive` (typed `DESTROY`) stating the TOTAL backlog and the nightly-drain rate — never a one-night implication (N7); `DeletePolicy`'s `409 {code:'exposure', exposedChannels}` (FIX 3) reopens the same typed-DESTROY confirm and retries with `?confirm=DESTROY`. **Channels** — the participant-projecting `GET /admin/chat-channels?q=&userId=` list (a DM/group-DM row renders "Alice ↔ Bob" from `participants`, never a blank name cell; the hold column reflects the two-arm `chat_hold_active` predicate since A4b Task 8, so a case-held channel shows held with no boolean set); the `?userId=` deep-link's custodian affordance now routes to the **Holds tab's case-hold flow** (the A4a snapshot-loop `POST /admin/chat-holds/custodian` route was deleted in A4b Task 5); the channel name button opens `ChannelComplianceSheet.svelte` (classification upgrade to gxp — typed-confirm, no downgrade ever offered; per-channel retention override, immediate-by-design, a **shortening** edit gated by `ConfirmDestructive`, a lengthening/clearing edit is not; legal hold set/release — release requires the **matching matter** pre-filled from `legal_hold_reason`, `ConfirmDestructive`-gated, disabled if cleared; members; the audit pane — recent acts, **Verify chain** → `verdict.ts`'s `computeChatVerdict` renders **exactly three outcomes** (✓ PASS, incl. a neutral "reconciled from the purge record" sub-line; ✗ CHAIN BROKEN — the tail-truncation sub-case renders `liveHead`/`notarizedHead`; ✗ RECORD ALTERED) — **there is no fourth ⚠/"probably fine" state**; **Download evidence** streams the CSV, `GET …/audit?format=csv`). **Holds** (A4b Task 9, `CaseHoldsPanel.svelte`) — durable case/custodian holds over the mail-owned `ediscovery_cases` registry (case picker via `GET /admin/chat-ediscovery/cases`; that route exists on the chat surface because mail's own cases route is `requireMailPerm`-gated): set a custodian- or channel-scoped hold (`POST /admin/chat-ediscovery/holds`, exactly-one-scope form), list active/released holds, release (`POST …/holds/{id}/release`, reason required) — manage affordances `chat.compliance_manage`-gated. **eDiscovery** (A4b Task 10, `EDiscoveryPanel.svelte`, rendered only with `chat.ediscovery` — the D-A SoD split) — case-scoped search (`POST /admin/chat-ediscovery/search`; hits carry deleted/revision/filename/scheduled badges + provenance) → channel reader (`GET …/channels/{id}/messages`) with the **record-floor banner** (`admin.chatCompliance.ediscovery.recordFloorDisclaimer`, the L8 sentence verbatim — the record begins above a purge floor; no negative claims) → export (`GET …/export`, streamed ZIP download). **Export deliberately has NO `ConfirmDestructive`** — an export destroys nothing; typed-DESTROY is reserved for destructive acts, and diluting it on a read would train admins past it. Classification badge and the retention-days label are never rendered raw: `admin.chatCompliance.class.*` / the pinned **destroy-ceiling** (regular) vs **WORM-floor** (gxp) copy pair (`channels.ts`'s `retentionLabel`/`channelDisplayName` helpers). `ConfirmDestructive` (new M1 primitive, `$lib/components/ui/`) is reused across all five confirms above. Client: the "Chat compliance admin" + "Chat eDiscovery admin" sections of `$lib/admin/client.ts`. i18n `admin.chatCompliance.*` incl. `.holds.*`/`.ediscovery.*` (en/de/zh, `chat-compliance-keys.test.ts`). Perm rows in `capabilityCatalog.ts` (including `chat.ediscovery`); nav row in `consoles.ts` stays gated `chat.compliance_view` (single-string `perm` field — an eDiscovery officer is granted `chat.compliance_view` alongside, the disclosed D-A decision). Tests: `chat-compliance.test.ts`. |

**Conditional access**

The [conditional access console](../server/crates/domains/conditional-access/DOX.md#console-reports-and-risk-314-760)
lists locations with `ip_ranges` and `is_trusted`. Write `cidrs` and
`is_trusted` and preserve the saved description and countries. Include deleted
rows when restoring a location. A name conflict leaves both rows visible.
For strengths, read `requirement` from `auth-strengths-list` and send
`combinations` to `auth-strengths`. Supply the slug on create and preserve
it when editing. A custom DELETE returns 204 and retains the row. Check the
refreshed list and tell the operator when the strength remains.

[Policy promotion](src/lib/components/ca/PromoteDialog.svelte) reads the impact
only after the operator asks. Each sampled user has a Boolean `is_admin`.
The separate, uncapped administrator list supplies IDs and addresses.
An explicit administrator flag there must be true. Inconsistent counts,
duplicate IDs within a list or contradictory overlaps block confirmation.
The administrator warning and CSV include administrators outside the sample.

**Conditional access and risk (#909)**

- Device lockdown uses numeric `user_id`. Only a completed read for the submitted ID establishes an empty result. Revoke requires HTTP 200 with the selected device_id and state revoked before announcing success and refreshing the queue and current user. The queue defaults to enrolled, so All reads each state separately. Each array is capped at 100 in the UI. Only an unfiltered, uncapped enrolled read gives a waiting count.
- Review user IDs and addresses before a risk reset. Only 204 confirms success. In the isolated partial-reset test, 90921 succeeded and the response for 90922 was lost. Both rows returned unchanged on refresh. Only 90922 remained selected and the second confirmation submitted that ID alone. A denial stops the batch. The server checks write reach for each target.
- Coverage links open an existing policy by ID or a disabled draft. Review the scope before saving. The policy and terms tables share [responsive records](src/routes/admin/(identity)/identity-records.css). Policy restore returns 204. Read `include_deleted=1` and require unique IDs across both lists and one active match before reporting the restored state. Location deletion requires a successful check of visible direct and trust references.
- Why accepts a user, correlation ID or both. Keep the submitted window through retry. Numeric lookups require the resolved user ID and every row to match the submitted ID. Simulation requires the newest sign-in to carry the requested correlation ID and invalidates old conclusions on input changes. See [route tests](src/routes/admin/(identity)/conditional-access/f3.test.ts).
- The [synthetic contract](src/lib/acceptance/webmail19ConditionalAccess.ts) and [cases](src/lib/acceptance/webmail19ConditionalAccess.test.ts) remain default OFF. They send no requests and grant no permissions. Component fixtures do not establish live backend behavior.

**RoleMembersPanel** (`src/lib/components/admin/RoleMembersPanel.svelte`):

- `GET /admin/roles/{id}` returns each member’s `grantedBy` as an administrator ID or `null`. Display the actual ID for a manual grant and label a null grant as SSO in all three locales.
- **Protection gating**: per-member `manageable?: boolean` flag from the role detail endpoint (`GET /admin/roles/{id}`) disables the Remove button and renders the same focusable `<span tabindex="0" class="sj-protection-indicator">` + `<Badge label={t('admin.protection.badge_protected')} />` inside a `<Tooltip>` (same a11y pattern as the Users page). `manageable === false` (the explicit false check, not just falsy) is the gate — an absent flag defaults to manageable for backwards compat. Test: `src/lib/components/admin/RoleMembersPanel.test.ts` (enable button, disable button, badge presence, badge absence, focusable indicator `tabindex=0`, `aria-describedby` a11y guard, `canEdit=false` suppresses the button). **i18n keys** (`admin.protection.*` in en/de/zh): `badge_protected` ("Protected" / "Geschützt" / "受保护"), `badge_self` ("You" / "Sie" / "本人"), `reason_protected` (tooltip copy for an outranking admin row), `reason_self` (tooltip copy for the caller's own row). Key parity enforced by `index.test.ts`.
- **Single-assign scope picker (scope-set wave)**: the single-assign dialog now has a **3-radio scope picker**: "Whole org" (default, null scope) / "Limit to a department" (OU scope — loads `DepartmentTreePicker`) / "Use a scope-set" (set scope — loads a `<select>` populated from `adminListScopeSets()`). The selected `{scopeType:'ou'|'set', scopeId}` or null is threaded into `POST /admin/roles/{id}/members`. Members in the scope column display the set name (from `setName` in the API response) or the department name (from `deptMap`).
- **Bulk add (P3)**: multi-user typeahead picker renders an "Add N members" `Button` once ≥1 user is selected. The dialog includes a `DepartmentTreePicker` (same two-tier radio pattern as single-assign): "Whole domain" (default, null scope) or "Limit to a department" → the selected `{scopeType:'ou', scopeId}` is threaded into the `POST /admin/roles/{id}/members:bulk` body as a uniform OU scope applied to every target. Submit receives `{ jobId }` (202). Panel switches to a poll loop (`GET /admin/jobs/bulk_role/{jobId}` every 2 s). On `status='done'` the per-user results JSON renders inline: columns email / result ∈ assigned/updated/blocked, and for blocked rows: reason chip ∈ sod_conflict/domination/self/last_super_admin. A "View in Jobs console" link points to `/admin/background-jobs`. Enqueue errors (400/403) surface via `showToast`.
- **Bulk remove (P3)**: multi-select checkboxes on each member row enable a "Remove selected (N)" `Button`. Submit hits `DELETE /admin/roles/{id}/members:bulk` → same 202 + `jobId` poll + report table flow as bulk add. Protected rows (manageable=false) disable their checkbox and are excluded from the count.
- **i18n keys** (`admin.roles.bulk.*` in en/de/zh): `add_members` / `remove_selected` / `processing` / `view_jobs` / `result_assigned` / `result_updated` / `result_blocked` / `reason_sod_conflict` / `reason_domination` / `reason_self` / `reason_last_super`.

**Access Reviews — `roles/+page.svelte` Reviews tab** (`src/lib/components/admin/AccessReviewsPanel.svelte`, `AccessReviewCampaign.svelte`, `src/lib/admin/accessReviews.ts`):

- **`AccessReviewsPanel.svelte`** — Reviews tab body. Lists campaigns (name, status badge, item counts `reviewed/total`, created-by, timestamps) in an M1 Table; "Start Review" `Button` opens an inline form (name Input + domain-scope selector); selecting a row sets `bind:campaignId` to drill into `AccessReviewCampaign`. Loading/error/empty states. i18n keys `admin.access_reviews.*`.
- **`AccessReviewCampaign.svelte`** — Campaign detail panel. Shows campaign metadata + an items table (principal, role, scope, `is_sso` badge, decision radio keep/revoke, note Input, decided-by/at). Bulk-decide all undecided → `PUT /admin/access-reviews/{id}/items`. Per-item decide → `PUT /admin/access-reviews/{id}/items/{itemId}`. "Close & Apply" → `POST /admin/access-reviews/{id}/close` (Dialog confirm before the destructive apply step). States: `undecided`/`keep`/`revoke` with distinct M1 Badge variants; `applied_at` shows when a revoke was actually applied (vs skipped due to SSO). Full a11y: table cells use `role="radiogroup"` for decision pairs, focus-managed close Dialog. Tests: `AccessReviewsPanel.test.ts`, `AccessReviewCampaign.test.ts`.
- **`src/lib/admin/accessReviews.ts`** — Typed REST client: `listReviews()`, `getReview(id)`, `startReview(name, domainScope?)`, `decideItem(campaignId, itemId, decision, note?)`, `decideBulk(campaignId, decision)`, `closeReview(campaignId)` → `AccessReviewCampaign` / `AccessReviewItem` / `BulkResult` types (`reviewed`/`total`/`isSso`/`isSelf`/`appliedAt`).
- **i18n**: `admin.access_reviews.*` keys in en/de/zh (`tab`, `start`, `close`, `campaign_name`, `status.*`, `decision.*`, `applied_at`, `not_applied`, `bulk_decide`, `confirm_close` et al.).

**JIT activation (P3 — eligible-vs-active, time-boxed admin roles):**

- [Exchange replacement assessment](#exchange-replacement-assessment) uses six views, per-action permissions and run-scoped evidence. See [browser checks](e2e/DOX.md#assessment-and-mailbox-operations).

- **My roles** (`src/routes/admin/(access)/my-roles/+page.svelte`) lists only the signed-in member's assignments from `adminMyRoles()` (`GET /admin/me/roles`). Keep loading, denial, retry and empty states distinct. Standing roles remain active without a timed window. Eligible roles can be dormant, active or expiring. Show the local expiry and announce the nearest deadline. Invalid dates never grant an action. Deactivation errors keep the role visible. See [status logic](src/lib/admin/jitStatus.ts) and [role tests](src/routes/admin/(access)/my-roles/page.test.ts).
- **`ActivateRoleDialog.svelte`** applies the policy duration limit and justification requirement. Refusals stay in the dialog. Only a valid HTTP 200 activation receipt can confirm an active window. D6 session refresh runs first when required. A matching HTTP 202 approval request produces a pending message on the page, without refreshing privileges. Reconcile unknown outcomes before another submission. See the [dialog](src/lib/components/admin/ActivateRoleDialog.test.ts) and [receipt checks](src/lib/admin/roleActivation.test.ts).
- **Grant eligible/active toggle** (`RoleMembersPanel`, §7E): when the `rbac.jit` feature toggle is on (read once via `adminFeatureList()`), the single-assign dialog shows an **Active (standing)** vs **Eligible (JIT)** radio (tooltip on Eligible) → sends `eligible:bool` in `adminAssignMember`. Off → hidden (standing-only, today's UX). Bulk-assign stays standing-only.
- **Per-role policy editor** (`RoleActivationPolicyEditor.svelte`, §7F): embedded in `RoleMembersPanel` when `rbac.jit` on + `canEdit`; max-window `Select` + require-justification `Switch`, with the org default shown inline as the inherited fallback. `adminGetActivationPolicy` / `adminPutActivationPolicy` (`/admin/roles/{id}/activation-policy`).
- **JIT settings tab** (`JitSettingsPanel.svelte`, §7G; a `roles.manage`-gated **JIT activation** tab on `roles/+page.svelte`): the `rbac.jit` `Switch` with a **confirm-on-enable** Dialog + flip note (ON instantly dormants every eligible admin; OFF is the strict no-op) + the org-default editor (`adminGetJitDefaults` / `adminPutJitDefaults`, `/admin/system/jit-defaults`).
- **API client** (`$lib/admin/client.ts`): `adminMyRoles`, `adminActivateRole`, `adminDeactivateRole`, `adminGetActivationPolicy`, `adminPutActivationPolicy`, `adminGetJitDefaults`, `adminPutJitDefaults` + the `MyRole`/`ActivateResult`/`ActivationPolicy`/`JitDefaults` types; `adminAssignMember` (`roles.ts`) gained an optional `eligible` flag.
- **i18n**: `admin.jit.*` keys in en/de/zh (status labels, durations, dialog, grant toggle, policy editor, settings/toggle/defaults).

**Auth admin (scope `users.read`) — `admin/(identity)/`:** _(user management lives under `(mail)` above — see the Users row there; this console holds auth-config + conditional access.)_

| Page               | File                                                                              | Contents                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| ------------------ | --------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Auth               | `auth/+page.svelte`                                                               | Read-only server-configuration card (fetches `GET /admin/auth/settings` — no backend route exists yet, so it renders empty; the dead "Runtime settings" card was deleted 2026-07-03)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| Conditional access | `conditional-access/+page.svelte`                                                 | Policy list, create/edit (name, description, enabled, scope type/target, conditions JSON, actions JSON)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| Identity           | `identity/+page.svelte`, `identity/{sources,people,conflicts,transitions,audit}/` | Legacy AD/LDAP configuration plus the permission-gated Identity Model overview and dedicated source setup/detail, person detail, single-conflict decision, transition authorization/approval/recovery, and audit inventory routes. Digest-bound operations expose reason/idempotency/generation/approval inputs; recovery is exact-effect or server-computed rollback, never retry-all. The console may display normalized shadow evidence while `feature.identity_model_v2`, `feature.identity_normalized_reads`, and `feature.identity_transitions` are OFF; it must not imply production admission. Also retains per-user sign-in drill-down (`?user={id}` → `AdminSignInActivity.svelte`) and secure-account action. |

Identity transition approval IDs are opaque positive decimal strings end to
end. The client validates digits and nonzero form but never converts through a
JavaScript `number`; values above `2^53` must round-trip byte-exactly to the
gateway.
| Terms of Use | `terms-of-use/+page.svelte` | ToU doc editor (CA-3b): list/create/edit/delete org Terms-of-Use docs (name, version, lang, require-scroll, enabled, markdown body); gated `access.policy_read`/`access.policy_write` |

**Access admin (scope `roles.manage`/`access.policy_read`) — `admin/(access)/`:**

| Page                                           | File                           | Contents                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| ---------------------------------------------- | ------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Roles                                          | `roles/+page.svelte`           | RBAC role editor (`RoleEditorDialog`): list/create/edit/delete roles over the permission catalog (SoD class enforced)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| User risk                                      | `user-risk/+page.svelte`       | User-risk dashboard (CA-3b; honesty-labelled advisory, NOT auto-lockout): risk-scored user list (score/level/signals) + per-user reset; gated `access.policy_read`/`access.policy_write`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| Meet recordings (whole-pipeline review UX #11) | `meet-recordings/+page.svelte` | **MINIMAL read-only registry read** over `GET /admin/meet/recordings?state=&meetingId=` (`internal/admin/admin_meet_recordings.go`, Meet B2 Task 8 — no new backend work, this consumes the endpoint as-is). Gated on the SAME `drive.view` permission the API enforces (no new permission minted — recordings are Drive-governed content), the `/admin/drive` page's own gating pattern verbatim (`hasPermission($adminPermissions,'drive.view')`, an `$effect` re-fetch once permissions resolve). No `feature.meet_recording` toggle check (D10 — the registry row exists from `requested` onward regardless of the toggle; a findability surface). Columns: meeting title + `#id`, state (a `Badge`, the in-flight `requested`/`active`/`stopping` trio collapsed into one "in progress" chip — the `RecordingsList.svelte` `chipFor` mapping duplicated here as a private per-view function, not exported/shared), started/ended (`formatDateTime`), size (`formatBytes`). No space deep-link — the API response carries `fileNodeId`/`versionId` but no `spaceId`, so a Drive link isn't "trivially available"; not built. No filters/actions — a plain list, the server's own `LIMIT 200`/`ORDER BY id DESC` is the only shaping. Client: `adminListMeetRecordings` + `AdminMeetRecordingRow` in `$lib/admin/client.ts`. Nav: `admin.sidebar.meet_recordings` in `consoles.ts`'s **`access` console**, `perm:'drive.view'` (the consolidated-review fix for the previously-ledgered narrowing: `drive.view` now rides Go `ConsoleScopes[ConsoleAccess]` for VISIBILITY — the sharing.read/chat.compliance_view precedent — and this page + `/admin/drive` moved to `admin/(access)/` with it; it must NEVER go in `ConsoleScopes[ConsoleSystem]`, which also derives the `requireSystemPerm` route guard — backup-download/config-export would leak to drive.view holders). i18n: `admin.meetRecordings.*` (en/de/zh, formal Sie/您 register — the admin-console convention, distinct from the informal Du/你 register the user-facing Meet/Chat apps use). Tests: `meet-recordings-admin.test.ts` (no-access gate, empty state, row rendering, in-flight-state collapse, failed state, load-error). |

**System (scope `system.config|system.upgrade|backup.read`) — `admin/(system)/`:**

| Page               | File                                                                                    | Contents                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| ------------------ | --------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| System             | `system/+page.svelte`                                                                   | System health, version, schema drift, backups and configuration. Health lists the real `GET /admin/health` `checks[]` (name/status/value/threshold/details/`checked_at`) only when the session holds the Mail console (the endpoint's `MAIL_CONSOLE` gate); system-only admins see a restricted notice with no zero-filled placeholders. A UI-derived overview groups those checks into Database (db/database/pg/postgres/replication/partition checks), Object storage (minio/s3/storage/bucket/worm/object), Queue (outbound_queue/journal/work_queue/scheduled_actions/security_event_outbox/notify_intents/dispatch/queue) and Quarantine (quarantine); a category with no matching check reads “Not reported” (never zero), and an unrecognised check status reads “Unknown”. The overview is explicitly labelled as derived from reported checks and needs owner confirmation of the name mapping; it adds no API. Loading, error and stale states distinguish unknown from real zero values, keep the last successful checks with their time and can be retried. A non-contract 503 (such as gateway Problem JSON) or malformed health payload is rejected so confirmed checks stay visible instead of collapsing to an empty list. Backups read the bare `GET /admin/system/backup/list` array (`id/status/created_at/blob_total_size`; statuses `pending/running/completed/failed`); a malformed array or row fails closed with an error and keeps the last confirmed rows. Backup enqueue follows the returned `run_id` by re-reading the list until a terminal status; POST failure releases the busy state, and a failed list read keeps the accepted run busy with a manual re-check. `DELETE /admin/system/backup` is surfaced as the server's 501 (not implemented) and keeps the target dialog open; download is not offered while its endpoint remains 501. Configuration import uses a real keyboard-focusable file input: selecting a file only previews its name, target and scope; nothing is posted until “Confirm import” (single-flight), invalid JSON is rejected locally, a failed import shows safe copy and keeps the file for retry, the imported/skipped counts are shown with a correction hint, and Cancel returns focus without posting. Branding reads/writes the existing `/admin/branding` API: a failed save keeps the unsaved name/logo and shows an inline error, a successful save re-reads and shows the server-confirmed value, and a failed load warns that shown values may be defaults instead of presenting them as confirmed. The version panel accepts only a payload with a valid `version` and `advisory` and invalidates pending responses on unmount. It reads only registered health/version/config/branding APIs; the retired `/admin/system/env` phantom call and the empty “Server Configuration” projection must not return; the legacy four-card data shape is not requested (the four categories are derived locally from checks). |
| Deploy             | `deploy/+page.svelte`                                                                   | HA deployment wizard: node list (host/role/ssh), deploy step stream (`pending/running/done/failed`, legacy `ok` tolerated), status polling. Real `/admin/deploy/status` state machine: `""` (empty + node form), `deploying`/legacy `verifying` (active, auto-polled on open and after re-entry, stops at a terminal state or on leaving), `resumed` (interrupted run: recorded steps + recovery text, no start form), `done`, `failed` (failed stage, step rows/errors, recovery guidance, explicit no-steps text), unknown status, read failure and 404/503 unavailable each have a body plus refresh/retry. Starting requires a confirmed non-active state, three distinct hosts and a review dialog listing primary/standby targets; Cancel sends nothing, Confirm posts once; a rejected or lost cancel receipt reports the result and keeps checking until a confirmed terminal state; a late status response cannot overwrite a newer refresh. Starting a new deployment clears stale cancel feedback, and responses arriving after unmount do not update state or trigger follow-up reads. |
| Features           | `features/+page.svelte` | Protocols, Workloads and Security Policies panels use the typed EdgeContract switch list and update API. Each panel shows stored and effective gateway state, capability impact, required service readiness and operator warnings. A reasoned change or preset reloads both the registry and the operator's Webmail capabilities. SoD uses its dedicated conflict preflight. Unrecognized rows appear first for exact-key, audited removal and reconciliation. Registry enforcement requires a clean list. Switches expose stable localized feature names with normalized acronyms and fold the technical key into on-demand details. Presets preview each changed item's impact, warnings and unknown saved intent before a direction-labelled submit, freeze that preview for submission, and report success only after the reloaded state matches every changed key; after a partial failure the retry keeps strictly the subset of the originally reviewed preview whose write rejected (even if reload shows the desired value) or whose reloaded row is missing, `unknown`, or fails `storedStateMatches()`, never pulling in unreviewed keys (closing when none remain). Tab focus never toggles a switch, closing a dialog restores focus only to a connected enabled target (otherwise falling back to a live control), and narrow layouts collapse to one column with 44px touch targets including the clickable feature name labels. |
| Updates            | `updates/+page.svelte`                                                                  | Client-version fleet status with empty distributions for a new installation. Summary and device list load and fail independently with per-block loading/retry; missing summary or platform counts show `—` (never an invented zero); device statuses use the API value `up_to_date` (neutral badge because the service does not verify compliance) and legacy `up to date`/`current` remain tolerated; device pages use `limit=50` plus `offset` with a visible range and Load more (single-flight, same-offset retry preserves rows); malformed device payloads error instead of showing the empty state. The page is explicitly read-only/organization-wide with a client-side summary-as-of time, localized (`admin.updates.*`, en/de/zh) and separate from server release status                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| Updates/server | `updates/server/+page.svelte` | Read-only deep link to the same `system/ServerVersion.svelte` panel as System. The System console reads `GET /api/admin/system/version` via `adminSystemVersion`. Show the running build, optional staged package and server-supplied advisory status (`current`, `update_available`, `stale` or `unknown`) with nullable version and timestamps. Timestamps keep their machine-readable ISO `datetime` while rendering localized text; the read-only scope is stated explicitly. A failed or failed-refresh read never implies freshness: the last successful version stays visible with its data time, a current failed-check time, an inline error and an in-place Retry (the System page embeds the same retry); a payload without a valid `version` and `advisory` is rejected without overwriting confirmed data, and leaving the page invalidates in-flight requests; unknown status explains only that the server reported no reason, and stale notes that the advisory expired. Direct operators to package installation or `setjoinctl upgrade` to activate a staged package. No Web execution, scheduling or private operator API. |
| Logs               | `logs/+page.svelte`                                                                     | Tabbed Logs surface. System tab is an explicit unavailable state: no registered `/admin/system/logs` read/export service exists, so it never fetches, never offers export and keeps message search disabled. Auth tab mounts only with `system` + `logs` consoles and `audit.read`, embedding the shared `AuthenticationEventsPanel`; switching tabs retains message search and auth draft/applied filters. |
| Webhooks           | `webhooks/+page.svelte`                                                                 | Admin webhook management. Subscription reads distinguish loading, failure and a successful empty list, with an in-place Retry that keeps the loading state instead of the empty state while pending; creation is single-flight with a destination/event review, rejects a malformed 201 receipt without clearing the draft, and confirms the receipt from the reloaded list; event chips expose pressed state and a selected count. Rotation and deletion are confirmed in a dialog naming the destination, event scope and effect; rotation is single-flight, a failed rotation keeps the dialog open, and a confirmed deletion clears the selected delivery log and fences late log responses.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| Welcome email      | `system/welcome-email/+page.svelte` (canonical `/admin/system/welcome-email` route) | Edits the `welcome_email` config (enable, default language, per-locale subject/body/optional HTML, placeholder chips, send-test-to-me). Gated by the system console (`PermSystemConfig`); backed by `GET/PUT /admin/system/welcome-email` + `POST .../test`. CRUD fences bind the mail-login generation, account identity and `system.config` permission rather than token-generation rotation, so DPoP replay or refresh cannot discard a successful load, save or test; a load discarded by a real login/account change reports a retryable error instead of rendering an empty form. Served directly at `/admin/system/welcome-email` (`(system)` route group adds no path segment). Long localized tab sets wrap at narrow widths, the scrollable HTML preview source is keyboard-focusable, and coarse-pointer fields/actions/dialog buttons meet the 44px touch floor.                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| Offline governance | `offline/+page.svelte` | [Offline policies and pending approvals](#offline-policies-and-pending-approvals) |
| Office             | `office/+page.svelte`                                                                   | Provider qualification and routing control over `GET /admin/office`. `office.view` is explicitly read-only; provider mutations require `office.manage`, while release controls separately require `system.config`. The five-step wizard names every stage and labels the synthetic Drive save receipt separately from live discovery/proof/editor probes; the trust step reviews the full provider configuration before saving it. Activation is offered only for the provider's active qualification while it is passed, unexpired and bound to the current generation and configuration digest, and its confirmation restates the qualification, expiry, scope and eligibility. Expiry uses a reactive clock scheduled to the earliest qualification expiry so an idle page leaves `Passed` and stops offering activation without interaction. Completion is reported only after the returned activation `scope` matches the requested all-sessions scope and the reloaded state confirms routing; a missing or different scope reports a partial-outcome error without the full success toast, and stale reads are dropped.                                                                                                                                                                                                                                                                                                                                                                    |
| Applications       | `apps/+page.svelte`                                                                     | Read-only curated Collabora CODE test-channel inventory over `GET /admin/apps`. Managed installation is retired: the page shows a read-only status notice linking to `/admin/office` when `office.view` or `office.manage` is granted (without fetching Office-private configuration). Installed revisions and operation history remain readable; active/recoverable work exposes visible auto-refresh, error/effect/remedy, and server-authorized action labels without install or recover buttons.                                                                                                                                                                                                                               |

**Logs & threats (scope `audit.read`) — `admin/(logs)/`:**

| Page      | File                    | Contents                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| --------- | ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Threats   | `threats/+page.svelte`  | Threat review over `GET /admin/threat/{attempts,lockouts,feed-blocks,rate-counters}` via `threatReview.ts` + `threatView.ts`: per-view columns and server sort/dir (only declared sort keys), server pagination, filter chips/drawer, and a page-local risk filter (All/Low/Medium/High) mapped to the real `auth_attempts.outcome` CHECK vocabulary. Outcome badges show the localized meaning for known outcomes; only an unrecognized outcome falls back to the raw value (CSV export keeps raw outcome values). Timestamps show local date, 24h seconds and zone. At ≤700px the row summary keeps the primary pair + Details; opening Details reveals the remaining cells. Export dialog prepares at most 500 rows from offset 0 for the applied q/since/sort/dir, validates the CSV and blocks page-only risk/unrepresentable filters with an explanation. "Policies" opens `IPRulesDialog`. |
| Audit log | `audit/+page.svelte`    | Audit review over `GET /admin/audit` via `auditReview.ts`: fixed newest-first table of ID/Timestamp/Actor/Source IP/Action/Target/Notes/Protocol/Verification; missing fields show Not recorded and Protocol is never invented. Shared `Input` filters apply on a debounce; server sorting is intentionally absent. Verify derives the inclusive min/max ID range, calls `/admin/audit/verify` and classifies intact, complete-range invalid (Verification failed, no false incomplete-coverage copy), chain-break tamper, incomplete coverage, and retryable error. A 401/403 verify refusal preserves list, filters and page and shows an inline retry; read-only `audit.read` explains disabled export; no-read mounts neither list nor policy and renders access-required instead of a fake empty state. Export dialog explains the fixed org-wide newest 10,000 unfiltered file, shows loaded/matching counts and timestamped estimate, validates CSV and supports retry; ordinary and evidence actions use that same file. Policy editor is loaded/rendered only with read access and lowering still requires a reason; fallback English copy was removed. Tests: `event-scope.test.ts`, `audit.test.ts`. |
| Alerts    | `alerts/+page.svelte`   | Active alerts with org-wide scope and empty disclaimers: logs console + `audit.read` required (otherwise an explicit restricted state); read-only audit actors can view but not mutate. Rows show severity badge+dot, alert text, full localized last-check time or Unknown, and row-level Acknowledge/Undo that rechecks before writing, keeps the row pending, and shows inline failure/retry/reconcile without hiding the list. Tests: `alerts.test.ts`. |
| Auth log  | `auth-log/+page.svelte` | Authentication log served by the shared `AuthenticationEventsPanel.svelte` (also mounted in `/admin/logs` Auth tab): provider/event options are exactly the `auth_event_log` CHECK values and localized; email substring, time scope (Any/1h/6h/24h/7d), exact `provider/event/email/since/limit` parameters, default 200 and explicit larger read to 10,000 with count/earlier-entry notice. Time/IP use caption tokens and `localeCode()` 24h date+seconds+zone; mobile keeps user/event and expands Details via a ≥44px coarse target; the table is a labelled keyboard scroll region. Request/generation/access fences drop stale responses and reset on access loss. Tests: `auth-log.test.ts`, `logs-page.test.ts`, `availability.test.ts`. |

**Admin layout:** `admin/+layout.svelte` — M2-derived app rail, five-console sidebar (SidebarItem), content column ≤980px, mobile hamburger drawer, RBAC route guard, Assist toggle for resolved members on authorized admin pages. V311 retired the Assist feature flag. |

---

### Directory administration (W18, #908)

The [pure TypeScript contract](src/lib/acceptance/webmail18DirectoryAdmin.ts)
and [synthetic tests](src/lib/acceptance/webmail18DirectoryAdmin.test.ts) are
Stage-0 only and default OFF. They check tenant and session boundaries, scoped
role edits, account and external collaboration targets, department changes,
saved policy previews and job retries. Role fixtures allow edits only within
one delegated domain and check both the original and proposed permissions.
Audit references model outcome evidence. The contract makes no requests or writes.
Live authorization and audit evidence are outside these fixtures.

The admin pages use the existing server capabilities independently of those
fixtures. Chat compliance reads require view or management access. Confirm
the named policy before DELETE. A shorter retention period still requires
the separate typed DESTROY step after an exposure conflict with a positive
integer channel count. Each tab refreshes its own data. An in-flight confirmed
deletion keeps its target until settlement. Guest profile
creation requires a successful registry read. App settings remain editable
while inactive. Losing guest management closes mutation dialogs and blocks
submissions even if view access remains. Revocation reviews the recipient
and exact pending invite.

Role search distinguishes a missing match from an empty directory. Compare
slots track role IDs across refreshes. Scope previews retry the selected set
and ignore earlier responses. Assigning a scope-set requires a successful
preview of that set. Narrow account and peer rows keep controls
with their targets. Account dialogs, department assignments and saved
address-policy jobs have component coverage in `users-account-review.test.ts`,
`departments.test.ts` and `email-address-policies-review.test.ts`.

### Domains, delivery policy and statistics (W21, #911)

The [pure TypeScript Stage-0 contract](src/lib/acceptance/webmail21DeliveryStats.ts)
and [synthetic tests](src/lib/acceptance/webmail21DeliveryStats.test.ts) are default OFF.
They scope DNS checks to the current domain and report reads to the selected
period. Chart and table cells share verified counts. Unknown values stay
distinct from zero. Fixtures also cover policy conflicts, byte readback,
DMARC refresh targets, rule and filter changes, trust lists and TLS restart guidance.
No routes, permissions, timers or services change. Live server checks, UI integration,
responsive and forced-colors accessibility checks and browser E2E remain pending.

### Feature flags and external integrations (W23, #913)

The [pure TypeScript Stage 0 contract](src/lib/acceptance/webmail23FeatureIntegrations.ts)
and [synthetic cases](src/lib/acceptance/webmail23FeatureIntegrations.test.ts)
keep rollout OFF by default. They separate saved intent from gateway state,
Office qualification from activation, and Webhook receipts from delivery logs.
Explicit confirmations carry synthetic actor and reason references. One-time
secrets appear only as masked markers. No live settings or audit records change.
Server receipts and permissions, UI focus and screen reader behavior, localized
narrow layouts and browser E2E verification remain pending for W23.

### First-round candidate review (J01, #1010)

The [pure Stage-0 model](src/lib/governance/firstRoundCandidateAdjudication.ts)
groups 68 expected original IDs across apps. The [tests](src/lib/governance/firstRoundCandidateAdjudication.test.ts)
use synthetic records. The original roster and owner decisions remain unverified.
Supply a separate extract of 68 unique originals without proposed verdicts.
Match IDs exactly, including case and leading zeros. Report missing originals
even when a signed replacement fills the count. Without the extract, proposals
remain drafts. An invalid extract blocks every verdict.

Compare each proposal's facts with its original, including source and date,
version, scope, duplicate target, evidence, expected and actual outcomes,
device sample and lifecycle. The owner signs the entire proposal including
the verdict. A new signature cannot excuse changed facts. Keep the original
retirement date when Classic claims conflict. A matching roster still needs
68 valid reviews for completion. Outstanding device checks, conflicts or
missing evidence keep the affected rows pending. A signed review can recommend
a merge, evidence retention or a new requirement. It cannot adopt a requirement
or assign implementation.

Rollout remains OFF. Live server validation, review UI, device checks with
app-specific minimum samples and independent product comparisons remain pending.

### Rolling audit adjudication (J03, #1012)

The [pure TypeScript model](src/lib/governance/rollingAuditAdjudication.ts) and
[synthetic tests](src/lib/governance/rollingAuditAdjudication.test.ts) cover
Stage 0 only, default OFF. Each of 68 slots stays pending until product scope,
dated sources, version differences, expected and actual findings, duplicate checks
and an owner decision are recorded. Every entry, including service changes,
previews, duplicates and exclusions, needs two nonempty versions that differ
after trimming. The comparison is case-sensitive. Without a difference, withhold the
review target and all decisions. A changed version pair needs fresh review.
Only public GA evidence before the last two rounds can support a proposal.
Preview, tenant notices and independent reports stay separate. Retired items
cannot enter scope. No decision creates a requirement.

The original 68 records and owner sign-off remain unverified. Live server validation,
review UI, device checks and product comparisons remain pending.

### Cross-app applicability evidence (J04, #1013)

The [pure evaluator](src/lib/admin/applicabilityEvidence.ts) projects tenant-scoped
rows by app, feature, platform, version and workflow. Business outcome, file round
trip, legacy client compatibility, permissions and history each need a current,
approved live result for full availability. A version, build hash, configuration
digest, policy, role or key revision change invalidates prior evidence. Withdrawal
and expiry (including exception expiry) also make it stale. Active exceptions
remain restricted. Missing, ambiguous or synthetic evidence cannot establish a pass.

Filter receipts to the viewer's tenant and each target's app, feature, platform
and workflow before counting IDs. Require one receipt per cell and one use of
each valid ID across the report. Competing receipts or reuse across columns
or apps leave every affected cell pending as `ambiguous`. Withhold its ID,
expected and actual values even on first use. Unrelated scopes cannot create
a conflict. Repeated invalid IDs remain unknown.

Only authorized viewers receive rows with reason codes, expected and actual outcomes
and evidence IDs. Raw materials stay out of the projection. The
[fixtures](src/lib/admin/applicabilityEvidence.test.ts) are synthetic. Server-side
authorization and evidence validation, admin UI integration and live device checks
remain pending. No rollout or product acceptance is implied.

### Platform deployment comparisons (#1055)

[`buildPlatformDeployMatrix`](src/lib/admin/platformDeployMatrix.ts) and its
[tests](src/lib/admin/platformDeployMatrix.test.ts) use synthetic inputs only.
Profiles describe planned OS, client, browser and screen reader combinations.
Supply redacted observations from separate copies of the same fixture. Evidence
must match the device, builds and configuration. The matrix separates installation,
workload, entitlement and license blocks from missing prerequisites. Local checks
cannot establish server, second-device, peripheral, license or revocation results.
Intentional differences require an approved decision reference.

The pure helper grants no access and performs no cache cleanup. Live status stays
unverified. Rollout remains off pending approval, server and admin UI integration,
and isolated comparisons with licensed originals on each device and assistive setup.

### Identity mapping and unmigratable items (H04, #1047)

The [pure Stage 0 model](src/lib/migration/identityMappingDisposition.ts) and
[synthetic tests](src/lib/migration/identityMappingDisposition.test.ts) cover one
inventory revision. Admins review stable IDs and access ceilings. Names never
resolve identities. Conflicts block all claimants. Each item records the owner's
requested outcome and the preview result. Missing approval or evidence keeps
cutover on hold. Unknown protection blocks even with a custody plan.

Deleted, orphaned and expired identities can only retain material at source.
Retention requires approved read-only custody, an active custodian, an item-specific
lookup receipt and a future review date. The model trusts synthetic receipts and
performs no lookup, target write or delivery. H04 stays **default OFF**, separate
from mailbox migration. Live server enforcement, admin UI, device checks and
authorized isolated comparison with independent review remain pending.

### Exchange replacement assessment

A new discovery session retires open mailbox dialogs and assessment
results even when the new grants match. The shared account pickers
validate rows whether or not the caller provides cancellation options.
An older server can still return a null user list to indicate no matches.
Nonpositive identifiers and negative byte counts are invalid.

The [assessment console](src/routes/admin/(mail)/exchange-replacement/+page.svelte)
keeps six views and all 31 registry outcomes. The interface uses the active
locale. Document language selects the English or Chinese registry wording.
The permission display reflects each of the seven assessment permissions
independently. The Mail console grants navigation only.
`exchange.assessment.read` is required for projects, runs and the registry.

The server returns up to 500 runs for a project, newest ID first. Select a run
by ID. Switching project or run clears earlier evidence, inputs and confirmations.
Use **View audit** to read history without resolving claims. **Resolve claim
snapshot** creates a receipt first, then requests the audit. A failed audit
does not turn the resolution into a failed write. Retry the read separately.
History counts include prior evidence and do not certify support.

The [decision reducer](../sql/reducers/exchange_assessment_decision_set.sql)
records the signed-in actor as owner. Confirm the project, run, generation,
capability, mapping and reason. Only a waiver has an expiry, entered in UTC.
A decision invalidates previous claims. Use the subject digest of the
attested evidence or the projection digest of the verified claim snapshot
as appropriate. Both need exactly 64 lowercase hexadecimal characters.
The server owns signing, fresh authority, evidence and publication checks.
Replacement readiness remains off. A confirmed deletion request names the
project, run or artifact and means the request was accepted.

### Windows Outlook Classic fresh profiles (A09, #980)

[Stage 0](src/lib/mail/classicAutodiscoverIsolation.ts) and its
[tests](src/lib/mail/classicAutodiscoverIsolation.test.ts) are pure TypeScript,
synthetic only and default OFF. Each of two approved isolated Windows labs
pairs fresh reference Exchange and candidate profiles on the same Classic
build. Use independent copies of the same sample and a provisioned synthetic
account. Keep redacted steps, values, differences and review on the receipt.

Check approved HTTPS redirects, sign-in prompts, identity, direct MAPI/HTTP
read and write, and online NSPI lookup separately. Protocol failures, identity
mismatches and fallback stop the assessment. IMAP and EWS alone cannot prove
direct access. Missing evidence stays pending. Local consistency leaves live
server, UI, Windows device and isolated original-client comparison pending.
Existing profiles and cache redownloads remain separate under A12.

### Legacy Outlook profile and cache scope (A12, #1058)

[`assessLegacyProfileCacheScope`](src/lib/acceptance/legacyProfileCacheScope.ts)
is pure, read-only and default OFF. It uses separate existing Windows and Mac
ticket references and redacted synthetic trial receipts. It collects no customer
data. Each platform lists fresh Classic Outlook direct access, zero reconfiguration,
admin adjustment, rebuild, cache reuse and full redownload separately. IMAP,
EWS alone and proxy fallback cannot establish direct access.

The [synthetic tests](src/lib/acceptance/legacyProfileCacheScope.test.ts) cover
record consistency only. Keep the source system, including when environment
evidence or reconciliation of unsynced items is incomplete. Live server and UI
checks, Windows and Mac devices, second-device, peripheral and licence checks,
and approved isolated original-client comparisons remain pending.

### Mailbox transfers and folders

[Mailbox administration](src/routes/admin/(mail)/mailboxes/+page.svelte)
uses the mailbox read permissions. The owner picker also needs a user-list
permission and `users.create`. A directory error leaves other mailbox
operations available. The [transfer dialog](src/routes/admin/(mail)/mailboxes/MailboxTransfer.svelte)
requires an explicit mailbox ID. Verify the address, ID and file or format
before starting. Reordering search results cannot change the selected ID.
Import requires `users.create` and supports EML, MBOX and ZIP. The 50 MiB
multipart limit includes overhead. Check the count and reported failures
after upload. Review the mailbox before retrying a lost import receipt.
Export requires `mail.export` and covers the selected mailbox without a folder
filter. MBOX and ZIP of EML are available. The download alone cannot prove
that all messages were retrieved.

[Folder actions](src/routes/admin/(mail)/mailboxes/MailboxFolders.svelte)
clear the previous list on close or change. Writes require `users.create`.
Recheck the full path, mailbox and folder before deletion. Descendant folders
are also removed. The [reducer](../sql/reducers/rust_admin_folder_delete.sql)
tries to remove the matching tag. Message memberships can change and the
messages remain. A missing folder can also return 204, so refresh the listing.

### Native notes round trip (E12, #1149)

[`nativeNotesRoundtrip.ts`](src/lib/acceptance/nativeNotesRoundtrip.ts) is a pure,
default-OFF [synthetic contract](src/lib/acceptance/nativeNotesRoundtrip.test.ts).
Check access independently for private originals, shared copies and mail
references. Return `originalLookup` only for an authorized, valid
`privateOriginal` sample. A shared copy or mail reference always returns
null for that lookup, even with a separate private grant.

Bind observations to the approved notebook, environment, authorization,
reviewer, role, language, region and configuration. Require the same source,
sample and steps, two distinct copy IDs with their exact builds, and the
digest of the changed saved artifact. Discard unbound observations and
leave the steps unverified. A mismatch in cloud approval or environment
alone withholds native sync evidence while retaining local results.

Compare ink, media, attachments, page versions and section protection by kind
and object ID. Require matching SHA-256 values or the exact alternate digest
and decision in the approved manifest. Missing, duplicate or extra objects
block fidelity. Check unknown object and permission preservation separately.
Even a complete report stays unverified and never permits overwrite.

Live server enforcement, UI recovery, device checks and the approved isolated
OneNote import, edit, save, reopen and re-edit comparison remain pending. Native
cloud sync needs separate approval. Retain redacted steps, values, differences,
approved decisions and reviewer conclusions with the external evidence.

### Recovery (#912)

The [Stage-0 contract](src/lib/acceptance/webmail22HealthBackup.ts) and
[tests](src/lib/acceptance/webmail22HealthBackup.test.ts) use pure TypeScript
and synthetic receipts only. They model localized times, stale reads, job
tracking and confirmation. A completed backup or scan cannot establish
[isolated restore evidence](../docs/guides/RESTORE_REHEARSAL.md). The model remains OFF and performs no system operations. The live UI contracts
are documented under [Admin console](#admin-console-srcroutesadmin) and
[User settings](#user-settings). Use isolated fixtures for deployment, import,
backup and restore.

The System HA dialog and deployment wizard share the status and host rules in
`src/routes/admin/(system)/deployment.ts`. The dialog reviews one primary and
exactly two standbys and checks current status before submission. Closing it
invalidates pending checks. Both reviews close on loss of `system.upgrade`.
Compare SSH hosts case-insensitively, canonicalize bracketed IPv6 addresses
and compare ports numerically with 22 as the default. Both pages require
HTTP 202 with `{"status":"deploying"}` to confirm acceptance. Other 2xx
responses leave the outcome unknown and start status polling. A conflicting
start returns 409 and the wizard begins polling before refreshing status.
During polling, empty, config and unknown states cannot confirm termination.
Done and failed end tracking. Resumed stops automatic checks and directs
operators to recovery.
Branding writes can partially succeed. Keep the draft until the read-back
confirms the name and `/blob/branding/logo` for an uploaded logo. The URL alone cannot
verify the uploaded bytes.

### Migration project authorization (H01, #1006)

The [Stage 0 model](src/lib/migration/migrationProjectAuth.ts) and
[tests](src/lib/migration/migrationProjectAuth.test.ts) are pure and synthetic.
H01 stays **default OFF**. The creating organization admin owns the project.
File and team inventories require separate, unexpired grants with explicit
object IDs. Mailbox access and desktop sign-in confer no inventory rights.
Each review checks the current in-memory project snapshot, scope and grant ID.
Replace the snapshot on cancellation or source change and use a fresh grant ID
on renewal. Denial, revocation, expiry, incomplete scans and confirmed empty
results are distinct.

There are no OAuth or Graph calls or target writes. Live server enforcement,
UI and device checks, and an approved isolated source comparison covering
read, write denial, expiry and cancellation remain unverified.

### Shared / library (`src/lib/`)

#### ERP custom field lifecycle (T09)

The [Stage-0 pure synthetic TypeScript ERP boundary model](src/lib/erp/erpCardT09.ts)
stays default OFF (`enabled: false`, `g0Status: 'no-go'`, `liveVerification: 'pending'`).
The [preregistered samples](src/lib/erp/erpCardT09.test.ts) cover one company-visible
field. The fixture supplies a complete snapshot, normal authorization, an unexpired
writer grant and rows locked in ascending key order. Creation and upgrade cover
every row. A failed backfill leaves the old definition and values readable.
References prevent withdrawal. Withdrawal retains values and blocks further writes.

T01 scope and F1–F9 freeze, T06 authorization, T07 guards and the same-build
rescan are synthetic receipt inputs. Reference and Rust observations require
distinct receipts. Execution remains on hold. There is no live server, UI,
database, Odoo or migration execution. Rows 16 and 21, their link to row 20
and the T11 handoff still require independently authorized host evidence.
This model grants no rollout approval and covers neither T79 nor T80.

#### ERP purchase form comparison (T13)

The [Stage-0 pure synthetic TypeScript ERP boundary model](src/lib/erp/erpCardT13.ts)
stays OFF (`enabled: false`, `g0Status: 'no-go'`, `liveVerification: 'pending'`).
The [synthetic tests](src/lib/erp/erpCardT13.test.ts) supply a T12 decision,
the original 24 sample keys, a separate archive receipt for 79 server
observations and a sample-owner grant for one original purchase entry.
Pause and rescope retain their destination and block comparison. Both traces
must match the authorized buyer, company, language, effective view, order and
revision. The grant expires at the start of its expiry date.

The fixture compares control types, relations, defaults and writability,
then checks each revision and receipt from ordinary, section and temporary
lines through date propagation, save, reopen, a quantity edit and undo.
Temporary keys survive save. The comparator must independently detect a
wrong relation, a missing warning and a lost reopened line. Archived results
cannot replace interaction evidence. A synthetic match leaves T13 on hold
pending authorized live verification. This model runs no server, UI,
database, Odoo or migration work and provides no purchase editor.

#### ERP payment form comparison (T14, US014)

[`erpCardT14.ts`](src/lib/erp/erpCardT14.ts) is a Stage-0 pure synthetic
TypeScript ERP boundary model. It stays default OFF with `enabled: false`,
`g0Status: 'no-go'` and `liveVerification: 'pending'`. The
[synthetic tests](src/lib/erp/erpCardT14.test.ts) model one draft journal
selection on the original `account.payment` form. The original sample key
must belong to the fixed 24-sample set. A current T12 receipt must bind the
sample owner, company, clerk role, entry, view, controls, values and revision.
Paused or redirected decisions retain their destination and remain blocked.

Independent original and replacement screen records must show the same
selection and warning, an acknowledged save with exact draft readback,
and unchanged state after cancellation and viewer denial. Missing capabilities
or conflicting receipts block the comparison. Payment and formal reconciliation
(T45) are excluded. No live server, UI, database, Odoo or migration runs occur.
Execution remains on hold pending explicit owner approval and joint verification.

#### Special delivery tracking (ERP T15, US015)

The [Stage-0 pure synthetic TypeScript ERP boundary model](src/lib/erp/erpCardT15.ts)
stays OFF by default (`enabled: false`, `g0Status: 'no-go'`, `liveVerification: 'pending'`).
Its [synthetic cases](src/lib/erp/erpCardT15.test.ts) pin one `stock_delivery`
special view of `stock.picking` within the original 24 samples. A current T12
sample-owner receipt must cover that sample, shipping actor, company and revision.
Pauses and redirects retain their destination. Ordinary picking, missing or
custom-only controls and carrier calls stop the assessment.

Save, cancel and error each require a distinct receipt and a matching GRID
reread. Only save changes the tracking value and advances the revision.
Execution stays on hold. No live server, UI, database, Odoo, migration or
carrier operation runs. Synthetic alignment grants no acceptance or rollout.

#### ERP rule evidence and rollback (T17)

The [T17 model](src/lib/erp/erpCardT17.ts) and [fixtures](src/lib/erp/erpCardT17.test.ts)
form a Stage-0 pure synthetic TypeScript ERP boundary model. It defaults OFF
(`enabled: false`, `g0Status: 'no-go'`, `liveVerification: 'pending'`).
The synthetic T16 owner grant fixes the company, administrator, reviewer,
source receipts, rule revisions, strata, populations and sample stopping counts.
Expiry excludes the named day. Unsampled configurations remain explicit gaps.

For each enabled rule, the comparison checks create and update threshold hits,
a condition miss, access denial, the last allowed recursion depth and first
overflow, dependency invalidation and failure on the final ordered action.
Only hits may retain effects. Disabled rules record inactive triggers, a miss
and a denial and stay unknown. Each evidence batch needs a separate original-team
decision of covered, needs a primitive, needs a dedicated action, suspected code
or unknown. Invalid or incomplete evidence blocks the whole report.

Receipts and decisions are synthetic inputs. T17 remains on hold pending
authorized verification. No live server, UI, database, Odoo or migration runs.
The model loads no plugins, executes no rule source and supplies no T81 runtime.

#### ERP T19 data-only localization (matrix row 23)

The [Stage-0 pure synthetic TypeScript ERP boundary model](src/lib/erp/erpCardT19.ts)
and [tests](src/lib/erp/erpCardT19.test.ts) stay default OFF (`enabled: false`,
`g0Status: 'no-go'`, `liveVerification: 'pending'`). A modeled locale-owner
approval fixes one region, company, configuration revision, provider, template,
currency, precision, sample and two distinct endpoint versions. The finance
grant must be current on the supplied date, excluding its expiry date.

Each synthetic installation needs an independent receipt. Frozen snapshots
compare each business key against the approved sample on both sides. Only a
null translation falls back to source text. Nonnegative bases in millionths
and rates of 0–10,000 basis points round half-up once to currency minor units
at 0–6 decimal places. Missing records and shared errors produce differences.
No live server, UI, database, Odoo or migration runs occur. Real two-sided
installation evidence and approval remain pending. This covers neither
code-based localization (T20) nor regional product readiness (T85).

#### ERP T24.a source inventory

The [Stage-0 pure synthetic TypeScript ERP boundary model](src/lib/erp/erpCardT24a.ts)
and [fixtures](src/lib/erp/erpCardT24a.test.ts) keep `enabled: false`,
`g0Status: 'no-go'` and `liveVerification: 'pending'`. A synthetic curator grant
binds T23, G1-GO and G2-scope receipts to one company and frozen revision.
The model compares 638 in-scope sources and 36 individually justified
exclusions against an independent fixture roster. Approved signal rules
classify mechanical findings. Supplements need a distinct receipt at an
expected anchor. Source key, contributing addon and anchor identify each
behavior, including private hooks and indirect contributions without menus.
Differences withhold all rows. A match describes fixture agreement only.

Execution remains on hold pending the original team's formal G1 and scope
approval. No live server, UI, database, Odoo or migration execution occurs.
The model neither assigns assertions nor selects representative samples.

#### ERP test and assertion evidence (T24.b)

The [Stage-0 pure synthetic TypeScript ERP boundary model](src/lib/erp/erpCardT24b.ts)
stays default OFF (`enabled: false`, `g0Status: 'no-go'`, `liveVerification: 'pending'`).
[Synthetic cases](src/lib/erp/erpCardT24b.test.ts) supply the inventory, T23
G1-GO receipt and full G2 scope approval for one company, source commit,
evidence scope and revision. The curator grant must be active on the simulated
execution date. Expiry is exclusive.

T24.AC1.b retains evidence from excluded sources under the original source
key with the owner, contributing addons, stable anchor and exclusion basis.
T24.AC3 accounts for each test and assertion separately. A null assertion
key denotes the test itself. Missing decisions, declared gaps and mappings
without an inventory match remain unresolved and traceable in both directions.
Only supplied fixtures are compared. The model cannot expand source scope,
verify capabilities, decide G2 or authorize extraction. Live server, UI,
database, Odoo and migration execution remain on hold.

#### ERP export and download records (T34)

The [Stage-0 pure synthetic TypeScript ERP boundary model](src/lib/erp/erpCardT34.ts)
is default OFF (`enabled: false`, `g0Status: 'no-go'`, `liveVerification: 'pending'`).
[Synthetic scenarios](src/lib/erp/erpCardT34.test.ts) replay one T08 job effect.
Creation confirms the row count, ordered fields and filter revision. Generation
reconciles pages with the complete ordered result. Generation and download each
require current company, subject, grant, field and source evidence.

Exact retries share one task. A matching committed download audit permits one
simulated delivery. A failed check or cancellation ends the replay. Dates are
exclusive cutoffs, and retention records when removal is due. The model returns
no usable file reference. All evidence comes from fixtures. T08 integration and
live verification remain pending. No server, UI, database, Odoo or migration
runs, and T28 file storage and T84 templates remain outside this model.

#### ERP mandatory audit metadata (T35.a)

The [Stage-0 pure synthetic TypeScript ERP boundary model](src/lib/erp/erpCardT35a.ts)
is default OFF (`enabled: false`, `g0Status: 'no-go'`, `liveVerification: 'pending'`).
The [synthetic scenarios](src/lib/erp/erpCardT35a.test.ts) cover authorization
changes, cross-app writes, reversals, exports and outbound sends. Even the
minimal policy keeps category, actor, organization, company, app, action,
object key, version, result, UTC time and correlation key. Each fixture supplies
one attempt, its current scoped grant and matching evidence. New actions require
a matching audit write receipt. Submitted effects remain pending reconciliation
when audit or channel evidence is missing or ambiguous. They never authorize a retry.

Business content and audit reader permissions are out of scope. There is no live
server, UI, database, Odoo or migration execution. T08 integration and verification
at each actual write site remain pending. Synthetic cases cannot close T35.

#### ERP audit review and export (T35.b, T35.AC3)

The [Stage-0 pure synthetic TypeScript ERP boundary model](src/lib/erp/erpCardT35b.ts)
stays default OFF (`enabled: false`, `g0Status: 'no-go'`, `liveVerification: 'pending'`).
The [synthetic scenarios](src/lib/erp/erpCardT35b.test.ts) use UTC dates with
exclusive expiry. A hold blocks cleanup after expiry. Reading a retained or
held event still requires a current auditor grant for the actor, organization,
company and requested operation. Detail and export permissions are independent.

The model returns only selected metadata and a separate access record when a
committed fixture receipt matches the request, timestamp, grant generation,
snapshot revision and ordered event IDs. A failed check withholds the whole
selection. T08 integration and durable recording remain pending. This model
performs no event writes, cleanup, live server, UI, DB, Odoo or migration execution.

#### Explicit business partner and personal contact links (T36)

The [Stage-0 pure synthetic TypeScript ERP boundary model](src/lib/erp/erpCardT36.ts)
stays default OFF (`enabled: false`, `g0Status: 'no-go'`, `liveVerification: 'pending'`).
Each [scenario](src/lib/erp/erpCardT36.test.ts) follows one explicit pair of
company-scoped IDs. Matching names and emails never merge imports. A current
receipt binds each action to its actor, device, membership, selection and link
revision. Both grants must allow the displayed fields. Payment details and
personal notes never cross the link.

Linking captures a synthetic revision-one voucher with the selected fields.
Amendments leave that snapshot intact. Unlinking, departure, revocation, rename
or deletion closes this association permanently. A separate current voucher
grant limits what another account can verify after closure. Fixtures supply
the event history, grants and receipts. T27 sharing and T52 employment remain
unchanged. Live T04/T05 checks are pending. No server, UI, database, Odoo or
migration execution occurs.

#### ERP product units and company pricing (T37)

The [Stage-0 pure synthetic TypeScript ERP boundary model](src/lib/erp/erpCardT37.ts)
defaults OFF (`enabled: false`, `g0Status: 'no-go'`, `liveVerification: 'pending'`).
The [T37 scenarios](src/lib/erp/erpCardT37.test.ts) supply T04 field grants and
T05 entry generations as fixtures. Each change returns a new catalog. Callers
carry that catalog forward and supply fresh observations on every operation.

Company product codes distinguish equal names. The fixtures use count units
for goods and time units for services. Prices use inclusive calendar dates
per currency. Conversion rounds once to the nearest minor unit, with ties
rounded up. Only a product administrator with cost access can revise the
master or read cost. New selections require the current revision and generation.
Authorized history reads use the saved company, product, partner and receipt
to recover the original conversion and price without exposing cost.

T37 creates no T38 quotes or T40 inventory records. There is no live server,
UI, database, Odoo or migration execution. T04 and T05 integration remains pending.

#### Formal service quotations (T38)

The [Stage-0 pure synthetic TypeScript ERP boundary model](src/lib/erp/erpCardT38.ts)
stays OFF by default (`enabled: false`, `g0Status: 'no-go'`, `liveVerification: 'pending'`).
The [scenarios](src/lib/erp/erpCardT38.test.ts) assume four same-scope cases
with separate T22 and T23 receipts, product scope, original G1 approval, both
owner acknowledgements and explicit T38 permission. The fixture compares approved
and installed extensions for a single-company, non-demo `home(sale)` configuration
in USD and `en_US`. Scale work still requires G2 approval.

Each step takes the latest synthetic quote and current salesperson grant. Quotes
use permitted customer relationships and services invoiced on ordered quantity.
Whole-unit conversions and basis-point discounts round once per line to USD
cents. Changed terms require review. A pending confirmation locks the quote
until one receipt matches its scope, company, seller, quote, draft revision and
request. A negative result returns a new draft revision. Cancellation requires
a complete current downstream snapshot with no active documents.

Fixtures supply all evidence and state. There is no live server, UI, database,
Odoo or migration execution, inventory requirement or physical picking. Original
approvals, T22/T36/T37 integration and live acceptance remain unverified.

#### ERP opportunity handoff (T39)

The [Stage-0 pure synthetic TypeScript ERP boundary model](src/lib/erp/erpCardT39.ts)
is default OFF (`enabled: false`, `g0Status: 'no-go'`, `liveVerification: 'pending'`).
The [synthetic scenarios](src/lib/erp/erpCardT39.test.ts) supply a dated,
single-company snapshot with one grant per subject. The sale installation,
USD, en_US, no demo data and invoicing on ordered quantities are fixture
assumptions. No live server, UI, database, Odoo or migration runs.

A sales supervisor explicitly confirms the approved partner and product keys,
revisions, source team, receiving team and handler. Customer names have no
authority. A matching T38 creation or same-key lookup receipt links one
quotation and transfers ownership together. Rejection leaves the opportunity
qualified with its source team. Replay uses the returned state in the latest
snapshot. Only the current supervisor can retry, and the original link is
preserved. Search, activity and old addresses recheck current access and
return no details to the former team. T38 sales confirmation is outside T39.
Live integration and acceptance remain pending.

#### Physical order fulfillment (ERP T41)

[`erpCardT41`](src/lib/erp/erpCardT41.ts) is a Stage-0 pure synthetic TypeScript
ERP boundary model. It stays default OFF (`enabled: false`, `g0Status: 'no-go'`,
`liveVerification: 'pending'`). There is no live server, UI, database, Odoo
or migration execution. T38 and T40 integration and acceptance remain pending.

[Synthetic cases](src/lib/erp/erpCardT41.test.ts) replay one atomic batch
from a confirmed T38 order and a versioned T40 allocation. The fixture
supplies the full line count, company grant, enabled stock bridge, partial
or full reservation policy and one reservation per physical line. Lines
share opening availability only when company, product, warehouse, location,
lot, owner and unit match. Quantities use whole units.

Picking keeps units reserved. Shipment consumes the pick and hold together.
Cancellation removes unreserved demand first, then releases remaining holds
as needed. A return restores stock against a specific shipment and leaves
gross shipments, cancellations and pending demand unchanged. Each action
needs a matching receipt for both quantity changes at the batch revisions.
Even a final-line refusal discards the entire order, stock and queued-intent
projection. No intent is dispatched.

#### Sales receivables by ordered quantity (T44.a)

The [Stage-0 pure synthetic TypeScript ERP boundary model](src/lib/erp/erpCardT44a.ts)
stays OFF by default (`enabled: false`, `g0Status: 'no-go'`, `liveVerification: 'pending'`).
It performs no live server, UI, database, Odoo or migration execution and issues
no external invoices. Integration with T38, T42 and T43 remains pending.

`modelErpCardT44a` replays a complete history for one confirmed sales line
and checks one proposed draft against its BOOK receipt. Company, sales side,
order, line and currency must agree throughout. The model checks the current
grant, lock date, revisions, price version, unique posting identities, journal
lines and open balances. A blocked result returns no new receivable.

The [synthetic cases](src/lib/erp/erpCardT44a.test.ts) use whole quantities
and integer minor units in CNY, USD or EUR. Ordered quantity caps cumulative
invoices. Delivered quantity is informational (T112.c owns delivery billing).
Credits reference the original invoice and voucher. They reduce its remaining
quantity and tax, rounded half up on the remaining net amount. A reversal
requires the entire untouched invoice. Neither operation restores billing
capacity in this model. Purchase receipts and balances stay separate.

#### Purchase payables from actual receipts (ERP T44.b)

The [Stage-0 pure synthetic TypeScript ERP boundary model](src/lib/erp/erpCardT44b.ts)
stays default OFF (`enabled: false`, `g0Status: 'no-go'`, `liveVerification: 'pending'`).
[Synthetic cases](src/lib/erp/erpCardT44b.test.ts) replay a complete company,
journal and currency history from revision zero. Each supplier document covers
one purchase line. T42 supplies the approved or cancelled line and net receipts
after returns. The model uses whole units, minor currency units and half-up tax
rounding. It checks the draft against the remaining received quantity and the
T43 voucher against both the journal lines and the open payable.

Posting requires an active company and journal grant on the decision date and
an unlocked business day. Duplicate supplier references, stale revisions and
missing or conflicting evidence block replay. Credits and cancellation reversals
preserve the original voucher. A return that still leaves excess billed units
requires further credit. Sales receivables and inventory calculations stay
outside this model. No live server, UI, database, Odoo, migration or external
invoicing runs. T38, T42 and T43 integration and joint acceptance remain pending.

#### Team batch freeze and cutover (H09, #1191)

The [pure Stage 0 model](src/lib/migration/teamBatchFreezeCutover.ts) is
default OFF. [Synthetic scenarios](src/lib/migration/teamBatchFreezeCutover.test.ts)
replay one team's locked membership and channel revisions, writer freezes,
session handoffs and per-change checks. Unreliable deltas require a full scan.
Each file reference needs a verified result. Unmigrated records need an
approved read-only destination without wider access. Cutover and rollback
require separate approval and a single writer. No branch performs writes.

Inventory completeness and evidence are fixture inputs. Server enforcement,
admin UI, second-device handoff and an authorized isolated Teams comparison
across desktop, web and bot entry points remain unverified.

#### Twelve-round family review (J02, #1011)

The [pure Stage 0 model](src/lib/governance/twelveRoundFamilyAdjudication.ts)
and [synthetic tests](src/lib/governance/twelveRoundFamilyAdjudication.test.ts)
join 65 candidate records and 17 downgrade proposals to the first-round and
unverified lists by original number. These counts describe coverage only.
Both lists require sources. Within each list, reject duplicate IDs, empty
slots and surrounding whitespace. Preserve leading zeros. Only the unverified
list may be empty. Reusing an owner decision receipt anywhere in the
batch, including a returned decision, invalidates the whole dossier and
withholds all approval targets and commitments.

Version and license notes, duplicates and first-round matches add no scope.
Open disputes, missing evidence and device checks stay pending. Only explicit
owner approval of the current record can produce a simulated delivery commitment.

J02 stays OFF by default. Original records and scope await owner verification.
Live server approval checks, UI, device testing and authorized product comparisons
remain pending. No product acceptance or rollout is granted.

**JMAP client (`src/lib/jmap/`):**

- `client.ts`: `jmapCall`, `loadSession`, `mailboxGet`, `emailQuery`, `emailGet`, `searchSnippetGet(filter, ids)` (`SearchSnippet/get` — per-match `{emailId, subject, preview}` where subject/preview are ParadeDB BM25 HTML with `<mark>` highlights; default core+mail caps, same as `emailGet`), `threadGet`, `calendarEventGet`, `contactQuery`, `galSearch`, `uploadBlob` (one-shot hash+PUT, e.g. avatar upload — internally `sha256Hex(file)` + `putBlob(blobId, file)`; **`sha256Hex`/`putBlob` are exported separately (WAVE-5 #3)** so compose's upload UI can surface the two phases: the whole-file digest as an indeterminate "preparing" state, the `PUT /api/blobs/{sha}` as a real-progress "uploading" state via `XMLHttpRequest` — `fetch` can't report upload progress and has no native abort-via-signal for the request body — `putBlob` takes `{onProgress, signal}`), `emailSubmissionCancel`, `emailSubmissionGet`, `setMessageFocus(id, focused)` (Focused/Other split, V078 — `POST /messages/{id}/focus` via `httpRequest`, mirrors recall; the gateway also learns a per-sender override), `getAccountId`, `findFreeSlots`, `identities` load, `assistComplete(messages, locale?)` (B4 `POST /assist/complete` with `credentials: 'include'`; returns `data.content`, throws parsed `detail` on non-2xx). **Contact groups (A4):** `contactGroupGet(ids?)`, `contactGroupQuery(filter?)`, `contactGroupSet(create, update, destroy, members?)`, `contactGroupExpand(groupId)` — thin `ContactGroup/{get,query,set,expand}` wrappers (`CONTACT_CAPS`); `ContactGroup`/`ContactGroupMember`/`ExpandedRecipient` types in `$lib/types/jmap.ts`. **Find & merge duplicates:** `contactFindDuplicates()` (`ContactCard/findDuplicates`, `{accountId}`) returns `DuplicateCluster[]` (`{email, contactIds: string[]}`) — the reducer returns a **bare array** (not a `{list}` envelope) with `contactIds` as JSON numbers, which the client stringifies; `contactMerge(keepId, dropId)` (`ContactCard/merge`) unions drop into keep, `assertOk`-guarded. **Calendar ICS import:** `calendarEventImport(calendarId, ics, strategy)` (`CalendarEvent/import`, `CAL_CAPS`) → `{imported, skipped}`; `reminderGet`/`reminderDismiss`/`reminderSnooze` (`Reminder/{get,dismiss,snooze}`, `REMINDER_CAPS`) back the reminders window.
- [Offline-aware mail writes](src/lib/jmap/offline-client.ts) distinguish online replies, confirmed SQLCipher queue writes, unavailable browser storage and uncertain outcomes. See [personal sync issues](#personal-sync-issues-and-retries-756).
- Automatic Inbox and PIM refreshes run on the shared SyncCoordinator. The native mail-cache adapter consumes bounded pages and the device's direct discovery policy. Startup, focus and reconnect apply background policy. Explicit Resync may run under the effective network ceiling when background sync is disabled. Each checkpoint records its retention window. Retention removes expired cached rows in bounded transactions on later wakes and excludes old deltas.
- `quicksteps.ts` (A2): `listQuickSteps()`, `saveQuickStep({id?,name,icon,actions})`, `deleteQuickStep(id)`, `applyQuickStep(id, messageId)` — thin `QuickStep/{get,set,apply}` wrappers; resolve `accountId` via `getAccountId()`; surface the gateway's method-level error envelope (name "error" `{type, description}`) as a thrown `Error`. The action allowlist (move_to/categorize/flag/mark_read/forward_to) + message ownership are enforced server-side in the reducer.
- `websocket.ts`: **always-on, self-arming multi-listener push hub** — `subscribe(types, cb) => unsubscribe` over one process-global socket (`disconnect()` is explicit teardown only, e.g. logout; NOT ref-counted). The first `subscribe()` opens the socket (call-order irrelevant); each incoming `StateChange` is fanned out to every registered listener whose declared dataTypes intersect the changed type-map, each inside its own try/catch (a throwing listener never aborts the fan-out). The producer emits a JMAP-correct, accountId-keyed `StateChange` (`changed: { <accountId>: { Email, Mailbox, Calendar, Contact, Task, … } }`); the hub **unwraps one level** via `unwrapTypeMap` so listeners receive the per-account **type map** (`changes.Email`, `changes.Calendar`, `changes.Contact`, `changes.Task`) — reading type keys off the accountId wrapper is the historical dead-push bug (guarded by `websocket.test.ts`). Advertised `dataTypes` are the **union** of every live listener's types (re-advertised on reconnect); advisory only (the gateway pushes all state regardless). **Reconnect resync (#222) & jittered backoff (#389):** `subscribe(types, cb, { onReconnect })` — `onReconnect` fires (error-isolated) on every socket RE-open after a drop, never on the first open (`disconnect()` resets it so a fresh login is a first connect); StateChanges pushed while the socket was down are lost, so state-caching listeners resync from their last known state there (`Email/changes`). Reconnects use `$lib/ws/backoff.ts`'s `ReconnectBackoff` (full random jitter, 1s base, 60s cap, 15s stability-gated attempt reset) via `createWebSocketHub`; `disconnect()` clears `ws`, `listeners`, `controlHandlers`, `atTypeHandlers`, `reconnectListeners`, and `attachedScopes` before closing so explicit teardown never schedules a zombie retry or leaks handlers across identity switches. **Dynamic scope attach/detach (#555):** `setAttachedScopes(scopes)` diffs against the live scope set (capped at 512 via `sync/core/validate.ts`), sends `ScopeAttach`/`ScopeDetach` frames, and re-sends the live union on every (re)connect; `subscribeReconnect(handler)` delivers transport-level reconnect notifications independent of JMAP `dataTypes`. **Control-channel (offline #2b): `subscribeControl(type, handler) => unsubscribe`** — separate subscription table for raw control payloads (`'offline.wipe'`, `'capsChanged'`); `__handleRawMessage(raw)` (exported for tests) parses incoming WS frames and dispatches to control subscribers when the JSON `"type"` field is a known control type, otherwise to the JMAP state hub. Control payloads bypass the accountId-unwrap path and are delivered verbatim. Consumers: `inbox/+page.svelte` via `wipe.ts` `installWipeHandler`/`installCapsChangedHandler`. Consumers: `inbox/+page.svelte` (`subscribe(['Email','Mailbox'])`), `CalendarApp.svelte` (`subscribe(['Calendar'])` → `changes.Calendar || changes.CalendarEvent`), `ContactsApp.svelte` (`subscribe(['Contact'])` → `refreshContacts`), `TasksApp.svelte` (`subscribe(['Task'])` → `refreshTasks`) — each unsubscribes in `onDestroy` (D2) and wires `onReconnect` catch-up. **`@type`-keyed pushes (non-StateChange server frames, `{"@type":<T>,"event":{...}}`): `subscribeType(atType, handler) => unsubscribe`** hands the raw envelope; **`subscribeEvent<T>(atType, handler) => unsubscribe`** (arch review #A2) is the typed sibling that unwraps `payload.event` ONCE at the hub before fan-out, dropping a missing/non-object `event` there instead of at each consumer — this is the seam a raw-envelope-cast-as-event bug shipped through once (`MeetApp.svelte`'s `MeetEvent` handler). Member ChatApp sessions and every other WebSocket consumer use `subscribeEvent`, not the raw `subscribeType`: `MeetChatPanel.svelte`/member `ChatApp.svelte` (`ChatEvent`), `MeetApp.svelte` (`MeetEvent`), Drive consumers (`DriveWatch`/`DriveAlarm`). Mailbox-less guest ChatApp/MeetApp/MeetChatPanel sessions share ONE ref-counted read-only `EventSource` (`src/lib/chat/guestEventSource.ts`) listening to `'chat'`, `'meet'`, `'sync_wakeup'`, and `'scope_revoked'` with deterministic late-subscriber `onOpen` catch-up and full-jitter reconnect backoff (#389/#555).
- Enrolled native mail reads use the paired gateway for account, crypto profile, JMAP discovery and bounded cache queries. Foreground attachments use the authenticated transfer endpoint. For background prefetch the coordinator checks the active account, device policy and link cost before requesting a range and again before authorizing commit. The bridge stages a single validated 206 response of at most 256 KiB in main. The renderer receives only the offset and commits by request ID. Cancellation invalidates pending work. Native verifies the complete size and SHA-256 before publishing. Browser fallbacks expose no attachment cache.
- Attachment prefetch uses the native `attachmentTransfer` bridge for a bundled `file:` renderer. An HTTPS-hosted native renderer mints through the same-origin HTTP session. Both transports check the SHA-256, path, size, ETag and byte range before native cache writes.
- **Shared `SyncCoordinator` (`src/lib/sync/`, Wave 2.8, #555):** strictly split into `src/lib/sync/core/` (100% pure framework-free ESM with `.js`-relative imports, zero `$lib`/`$app`/Svelte/DOM/Node — directly imported by Electron main) and `src/lib/sync/webmail/` (`WebmailWakeupTransport`, `runtime.svelte.ts` sharing `offline/boot.ts`'s single `CriticalActivityCounter` per ARCH-023 and wired to `registerAuthSessionTeardown` + `registerPreWipeHook`, plus adapters `jmapOnline.ts`, `offlineMail.ts`, `driveOnline.ts`, `driveNative.ts`, `chatOnline.ts`). Enforces fail-closed frame validation (`core/validate.ts`), synchronous `revocationEpoch`/`sessionGeneration` write barriers + per-scope purge mutex, bounded steps (`64` recs / `2 MiB` / `5s`) with zero-progress guard and `MailPageCapacityError` pause, `cannotCalculateChanges` circuit breaker (max 1 automatic delta→full-resync per cycle) + `1s → 5m` jittered backoff, and security-lane bypass for `scope_revoked`/`offline.wipe`. Companion upgrades: `VaultStore` (`drive/sync/vaultstore.ts`) tracks manifest space ownership via allowlist-safe `dc_manifest_spaces` for single-space purge without `db.wipe('drive')`; `SyncEngine` (`drive/sync/engine.ts` + `schema.ts`) persists `dc_pending_revocations` for `'busy'` handles and exposes server-authoritative `reconcileVisibility()` (ARCH-020); `ChatStore` (`chat/store.svelte.ts`) supports non-additive `#553` `resync` replacement and 7-slice `revokeChannelScope()`; `InboxStore` supports shared-mailbox `revokeSharedMailbox()` without calling `db.wipe('mail')`.

**Stores (`src/lib/stores/`):**

- **Auth-session teardown:** `auth.ts` is the authoritative boundary for logout, explicit `reset()`, authenticated→unauthenticated loss, and `/auth/me` identity/impersonation changes. Each path calls the existing `websocket.disconnect()` and every callback registered through `registerAuthSessionTeardown`; `ChatStore` self-registers its complete reset, avoiding an auth→feature-store import cycle. `auth.test.ts` pins logout disconnect, registered reset teardown, and identity-switch teardown.
- `auth.ts`: token store, `login(email, password, rememberDevice?)`, `loginWithCaptcha`, `logout`, authenticated `setupTOTP`/`confirmTOTP`, pending-token `setupTOTPEnrollment`/`confirmTOTPEnrollment`, `verifyTOTP`, `startWebAuthnLogin`, `fetchPasskeyCredentials`, `base64urlToBuffer`/`bufferToBase64url` (WebAuthn buffer/base64url conversion, reused by settings passkey enrollment), `ForcePasswordChangeError`, `MFARequiredError`, `MFAEnrollmentRequiredError`, `ThreatBlockedError`, `impersonateUser`, `refreshSession` (POST `/auth/refresh` then `checkAuth` — re-mints the token + reloads live caps; used by JIT cold-start activation, **D6**), `adminConsoles`, `adminPermissions` + `hasPermission(perms, perm)`. `MFAEnrollmentRequiredError` carries the pending token; setup maps `{provisioning_uri}` to `{secret, provisioningUri}` for both login and settings. `adminConsoles`/`adminPermissions` are derived from the `/.well-known/jmap` `urn:setjoin:params:jmap:mail` → `admin: {consoles, permissions}` block; admin write controls gate per-permission via `disabled={!hasPermission($adminPermissions, '<perm>')}` — this replaced the retired always-false `isReadOnly` stub so a read-tier admin sees disabled controls, not buttons that 403 (server still enforces). **Wired across all ~27 admin pages** (and the AppAccessEditor / IPRulesDialog / SodEnablementPanel child dialogs, which gate their own write controls on the action's perm), each on the exact perm its route requires — e.g. users delete→`users.delete` / impersonate→`users.impersonate` / suspend+edit→`users.suspend`, domains→`domains.write`, quarantine→`security.write`, retention/ediscovery→`compliance.write`, identity/conditional-access/EAP→`identity.write`, mam→`mam.write`, system→`system.config`/`system.upgrade`/`backup.write`. Console-access-only routes (S/MIME trust, dry-run preview/test) and read/export controls are intentionally left enabled. `login()` sends `remember_device` in POST body; parses threat responses (403 captcha/blocked/geo_blocked/spray_detected/lockout → `ThreatBlockedError`; 429 rate_limited/tarpit → `ThreatBlockedError`; 401 problem JSON detail for error message). `AuthUser` includes `totp_enabled?: boolean` and `totp_enabled_at?: string`. Possession scheme v7 (§3.1): the reauth handoff is METHOD-AWARE — gated arms answering 403 `reauth_required` open the shared `MfaReauthHandoff.svelte` (both settings pages), which offers the account's ENROLLED proofs: C1 proves with WebAuthn-UV (`provePossessionWebAuthn` → `/auth/mfa/possession/webauthn/begin|finish`, UV requested, assertion + `operation` binding) or a current TOTP code (`possessionTOTPProof` → `/auth/mfa/possession/totp`); the password challenge (`beginMFAReauth(password, operation, targetRef?)` → `/auth/mfa/reauth`) appears only for the C2/C3 cohorts, and every issuance declares the §1.3 operation (plus `target_ref` iff `webauthn.revoke`). Passkey registration moved into `enrollPasskey(reauthToken?)` (grant rides the `X-MFA-Reauth` header on begin and the body member on finish; `reauth_required` surfaces as `ReauthRequiredError`). `setupTOTP` returns the setup-issued `enrollmentId`; `confirmTOTP(code, {reauthToken, enrollmentId})` presents it back. `fetchPasskeyCredentials` passes through the optional `uv_capable` member (absent ⇒ never offer the WebAuthn-UV proof). Auth-generation fencing: both settings pages drop pending ceremony/grant state and refuse late responses whenever `checkAuth` observes a changed account identity — a UX fence only; the server's tuple binding enforces.
- `session.ts`: `jmapSession` (writable, raw session response), `effectiveCaps` (derived — maps server `{apps,features}` payload to enabled apps plus non-app flags), `isGuestSession`, `firstEnabledApp`, `loadSessionStore()`. Guest policy maps `allowMeetCreate`, `allowMeetHost`, and G4 `allowDownload` only from explicit `=== true`; absent session/toggle/profile data fails closed. `guestInvite` remains the AND with `guestAccounts`, and guest `apps.drive` remains false because attachment preview is not a standalone Drive app. Types live in `$lib/types/jmap.ts`.
- `compose.ts`: `composeStore` (open/close/minimize/maximize/toggle) + `ComposeOpts` type.
- `calendar.ts`: calendars, events, selectedDate, selectedCalendarIds, viewMode, visibleCalendarIds, monotonic `loadCalendars`/`loadIdentities`, all CRUD + rsvp + findFreeSlots + `importEvents(calendarId, ics, strategy)` (ICS file import → `calendarEventImport`).
- `contacts.ts`: addressBooks, contacts, selectedAddressBookId, galResults, viewMode, searchText, isGAL, monotonic `loadAddressBooks` (latest-commit fence + optional `isActive` so concurrent callers see valid books without stale overwrites)/`loadContacts`/`searchGAL` (with `AbortSignal` write gating), all CRUD. **Duplicates:** `duplicates` + `duplicateContacts` (by-id map) writables; `findDuplicates()` (detect clusters → fetch involved contacts for the keep/drop UI) and `merge(keepId, dropId)` (client merge → reload selected book → re-detect). Tested in `contacts.test.ts`.
- `contactGroups.ts` (A4): `contactGroups` writable + monotonic `loadGroups` (query→get), `createGroup(name)`, `renameGroup(id,name)`, `deleteGroup(id)`, `setMembers(groupId, add, remove)`, `expandGroup(id)`, `resetGroups` — each delegating to the `ContactGroup/*` client helpers. Personal (per-mailbox) contact groups; consumed by `ContactsApp`/`ContactGroupModal` and the compose recipient autocomplete.
- `tasks.ts`: tasks, viewMode, searchText, statusFilter, side-effect-free `fetchTasks` (with optional `isCurrent` predicate), `fetchTaskOrder` for filtered personal drops and monotonic `loadTasks` (optional `signal`/`isCurrent` abort fence)/`reset`, all CRUD + groupByStatus + priorityLabel + priorityColor + statusLabel + formatDateShort + isOverdue.
- `directory.ts`: directoryTree, directoryMembers, directorySearch, setDirectoryAccountId. The current-account `-1` sentinel resolves client-side through `getAccountId()` before JMAP; the server deliberately rejects negative account IDs. Explicit address-book account IDs are preserved.
- `tagHelpers.ts`: `LOCATION_ROLES`, `stripLocationTags`, `userTags`, `buildTagTree`, `snoozePresets`.
- `inboxStore.svelte.ts`: `InboxStore` ($state runes class) — the inbox's reactive state owner (~23 vars + `$derived`counts/selectedRole/flatForView/effectiveViewMode/threadList +`loadEmails`/`selectView`/`selectTag`/`buildThreads`). Push wakeups are routed via `SyncCoordinator` + `createInboxSyncAdapter`. Instantiated once by `routes/inbox/+page.svelte`; the page keeps the JMAP mutations + DOM glue.
- `inboxModel.ts`: `computeListFilter`, `resolveViewMailbox`, `selectionFromUrl`, `computeCounts`, `replyAllRecipients`, `isMonoBody` (machine-mail detection: `Email.mono` flag or monitoring/CI/no-reply sender heuristic) — pure filter/semantics helpers consumed by `InboxStore`.
- `searchQuery.ts`: `parseSearch` — `tag:`/`from:`/bare-text search-operator parser.
- `scheduling.svelte.ts`: scheduling assistant reactive state.
- `reminders.svelte.ts` (A6): `RemindersStore` ($state runes class) — `load`/`dismiss`/`dismissAll`/`snooze` (optimistic) + `onPush` (re-fetch on a `reminder_fired`/`reminder_changed` push). `presetToISO(preset)` resolves a `5m`/`1h`/`tomorrow` snooze preset. Backed by `Reminder/{get,dismiss,snooze}` (`$lib/jmap/client` `reminderGet`/`reminderDismiss`/`reminderSnooze`).

**Navigation config (`src/lib/nav/navConfig.ts`):**

- [Suite catalog](src/lib/nav/suiteApps.ts) defines the ten 合集集 products in [ARCH-048 Scheme B](../docs/adr/ARCH-048-ten-app-suite-sidecar-engines-and-exchange-clean-room.md) order. All locales carry the formal and short Chinese names under `suite.app.*`. Shell destinations share the catalog icons and use localized `app.*` labels (two Hanzi in Chinese, including 流程 for `approvals`).
- `visibleSuiteApps` reads the raw effective app map and explicit slice flags for Word, Grid, Slide and Migrate. PdfSet requires `apps.pdf === true`. Keep PDF outside `AppId`, `APP_IDS` and the rail until discovery and a landing route support it. Catalog visibility grants no access.
- `AdminConsoleId` type (`mail | system | logs | auth | access`), `NavApp` and `NavAdmin` interfaces, `RAIL_APPS` and `RAIL_ADMIN` constant arrays. Single source of truth for all nav item definitions; imported by `AppRail.svelte` and `GlobalDrawer.svelte`. Extract here instead of duplicating in each component.

**Admin console model (`src/lib/admin/consoles.ts`):**

- `CONSOLES` defines the five consoles and their sidebar items. The Mail dashboard and Background Jobs share the same any-of read grants with the jobs page.

**Admin route guard (`src/lib/admin/guard.ts`):**

- `consoleForPath(pathname)` resolves sidebar entries, known detail routes and explicit deep links. Unknown paths return null. `adminNavigation(ids, permissions).allowedPath(pathname)` denies unknown paths and checks required consoles and page grants. Deep links outside the sidebar never become landing pages. The server enforces authorization.
- **JIT dormant-admin gate (D10)** sends an admin with zero live consoles to `/admin/my-roles`. Wait for capability discovery. Guests cannot enter. Without an Access console, a signed-in member can view only this self-service page and return to Apps. Do not mount administrative controls or the assistant there. Failed discovery offers recovery. The [layout tests](src/routes/admin/layout.test.ts) distinguish direct entry, redirects, limited consoles and account changes.

**Threat review model (`src/lib/admin/threatView.ts`, `threatReview.ts`):**

- `threatView.ts` owns the four per-view row unions, strict `{rows,total,limit,offset}` envelope parsing, CSV error codes and `formatThreatTime` (localeCode, date, 24h seconds and short zone). `threatReview.ts` owns view configs, server list/export query builders, the page-local risk/meaning table covering every real `auth_attempts.outcome` value, outcome badge variants, CSV header/cap validation and typed HTTP/data errors. The legacy `src/lib/admin/threat.ts` fixture helpers are retained only for `threat.test.ts`; the threats page does not import them.

**Trace model (`src/lib/admin/traceFormat.ts`):**

- Shared localized trace-event labels/variants and `formatTraceDateTime` (active `localeCode()`, local date, 24h seconds, short zone) consumed by `trace/+page.svelte` and `DeliveryTimelineDetail.svelte`; event options, badges, mobile row labels, timeline copy, the nested `OutboundTimeline` and shared `Pagination` all come from the en/de/zh catalog. Known outbound queue states pending/sending/delivered/bounced/deferred/uncertain map to localized labels and variants. Mark `uncertain` as a warning. Unknown values stay raw and neutral. Tests: `traceFormat.test.ts`, `trace.test.ts`, `DeliveryTimelineDetail.test.ts`, `OutboundTimeline.test.ts`, `Pagination.svelte.test.ts`, `pagination.test.ts`.

**Audit & alerts model (`src/lib/admin/auditReview.ts`, `audit.ts`):**

- `auditReview.ts` owns strict audit-list and CSV validation, inclusive-range verification evaluation (`intact | invalid | incomplete`), localized audit formatting, fixed-scope CSV header checks and admin error-status/authorization helpers. The audit page consumes these helpers and no longer uses `formatAuditTime`/`formatAuditTarget`. `audit.ts` retains `AuditEntry`/`AuditApiResponse`, `severityBadgeVariant`, `alertSeverity` (alerts page) and `auditActionChip`, with legacy formatters kept only for `audit.test.ts`.

**Authentication events panel (`src/lib/admin/AuthenticationEventsPanel.svelte`):**

- Shared by `/admin/logs` Auth tab and `/admin/auth-log`: provider/event option sets mirror the `auth_event_log` CHECK constraints in `sql/dbschema/V001__baseline.sql`; options, rows, Details controls and applied-scope copy are localized. It reads `/admin/auth-log` with exact provider/event/email/since/limit, keeps applied vs draft filters, fences request/identity/generation changes, explains unavailable/empty/error states distinctly and exposes a labelled scroll region plus ≥44px mobile Details controls. Cross-page transport coverage: `event-scope.test.ts` (audit/threat) and `availability.test.ts` (logs), alongside `auth-log.test.ts`, `logs-page.test.ts`, `audit.test.ts`, `threats.test.ts`, `threatReview.test.ts`, `trace.test.ts`, `traceFormat.test.ts`, `DeliveryTimelineDetail.test.ts`, `alerts.test.ts`, `background-jobs.test.ts`.

**Admin components (`src/lib/components/admin/`):**

- `DepartmentTreePicker.svelte` — Reusable OU-scope picker for RBAC grant dialogs and any future netdisk/mailbox-sharing UI. Used in both the single-assign dialog and the bulk-assign dialog (`RoleMembersPanel`). Contract: `<DepartmentTreePicker bind:value />` where `value = {scopeType:'ou', scopeId:number} | null` (null = whole domain). Two-tier radio (default "Whole domain" first). WAI-ARIA tree widget: `role=tree`/`treeitem`, roving tabindex, ↑↓→←/Enter/Space/Home/End keyboard nav, `aria-selected`/`aria-expanded`. Subtree affordance: selected node shows `+ all N sub-departments` badge (count from tree data) + `--accent-subtle` descendant tint + confirmation chip + Tooltip (focusable-button). Polite live region echoes selection for SR. Five states: loading (skeleton rows) / empty (warm message + directory-console link) / error ("Couldn't load departments" + Retry; value stays null) / deep-tree (search/filter box when >50 nodes) / selected (badge + tint + chip). Reuses `adminDeptTree()` from `$lib/admin/client`. Tested in `DepartmentTreePicker.test.ts` (18 tests).
- `IPRulesDialog.svelte` — Dialog over backend-wave2's `/admin/threat/ip-rules` CRUD. Lists IP rules (CIDR, action Badge, description, expires) in M1 Table; delete with inline confirm; add-rule form (mono Input CIDR, Select action, description Input, optional datetime-local expires). Opened from the threats page "Policies" button.
- `AppAccessEditor.svelte` — Shared seven-app presentation (Mail/Calendar/Contacts/Tasks/Chat/Drive/Meet). Member mode is the B8 Dialog over `/admin/users/{id}/app-access`: editable Switches bound to `user_app_entitlements`, global-toggle badges via `effectiveAccess()`/`GLOBAL_FEATURE_MAP`, and `PUT /admin/users/{id}/app-access/{app}` saves. Guest G2 mode is embedded in the guest detail sheet, takes server-derived entitlements plus the profile name, disables all seven Switches, and never fetches or writes the member endpoint.
- `AssistDrawer.svelte` — Ops copilot drawer per admin-kit §6 (UI only; consumes backend-wave2's `POST /assist/complete`). Header (Sparkles accent icon + title + close), transcript (User/assistant message bubbles with minimal `asRich` renderer: `**bold**`→strong, `` `code` ``→inline code chip), input form (text Input + Send Button), empty state with intro line + 3 suggested-question buttons. The Assist button sits in the console toolbar outside the scrolling page. The drawer asks for a reply in the interface language and announces a new answer or failure once. Escape returns focus to the opener. Caller passes conversation as `{messages}` array; handles 403/422/502/503 with user-facing error copy. No IndexedDB history in M7. See `src/lib/admin/assist.ts` (client + `asRich`).
- **`SignInTrace.svelte`** (CA-1, `src/lib/components/admin/SignInTrace.svelte`): CA sign-in log tab inside the admin conditional-access page. Renders the 6-outcome chip legend + a paginated sign-in log table (`GET /admin/conditional-access/signin-log`); rows expandable to per-policy trace with per-event chips; axis toggle (by user / by correlation); copyable correlation-ID; `aria-live` announcer for copy events. Consumes the outcome/decision maps from `signin-trace.ts` (same file). Tests: `signin-log.test.ts` (5 states: loading / empty / populated / error / expanded-row).
- **`signin-trace.ts`** (CA-1, `src/lib/components/admin/signin-trace.ts`): **the 6-outcome chip label map** — single source of truth for `OUTCOME_LEGEND`, `outcomeChip(o)`, and `decisionVariant(d)`. Each `OutcomeMeta` carries `{outcome, variant, icon, key, tip}` copied verbatim from `design-system-additions.md §1`; unknown outcomes get a neutral fallback chip (never crash, never mis-color). Consumed by `SignInTrace.svelte`, the CA-1 what-if simulator, and any future CA surface that renders outcome chips. Tested in `signin-trace.test.ts`.
- `ReasonPrompt.svelte` — Confirm dialog used before a sensitive audit-policy lowering (full→lean or removing a required-reason area). Renders a `<Dialog>` with a labeled text `<Input>` for the mandatory reason; the confirm Button is disabled until the input is non-empty. Emits `onconfirm(reason)` / `oncancel()`. Tested in `ReasonPrompt.test.ts` (confirm disabled when empty, enabled when non-empty, cancel fires, confirm fires with reason string).

#### Offline policies and pending approvals

[The system console](src/routes/admin/offline/+page.svelte) waits for the
signed-in member and current grants. It owns both reads, clears previous
rows on replacement, and never shows an empty state for an unverified list.
Only a fresh read can restore actions after a missing or unconfirmed result.

- [Policies](src/lib/admin/offline/OfflinePolicyEditor.svelte) use
  `mail.offline_policy` independently of the device grants. List every global
  row. Prevent removing or retargeting the final global. Confirm deletion
  against the full policy, scope and target identity. A matching create,
  update or delete receipt survives a failed refresh and says nothing about
  whether any particular device has applied the policy.
- [Edit lifetime](src/lib/admin/offline/policyOperations.ts) ends on tab
  exit, reload or authority change. The editor accepts a single outstanding
  mutation. [User search](src/lib/admin/offline/PolicyUserSearch.svelte)
  requires the existing directory permissions and an explicit lookup.
  Keep manual group and user IDs available under the policy grant.
- [Preview](src/lib/admin/offline/OfflinePolicyPreview.svelte) works from a
  verified web console even without a native cache. Only the server can
  resolve precedence for a specific user and device. Never infer an effective
  replacement policy from an unrelated row.
- [Pending devices](src/lib/admin/offline/DeviceApprovalQueue.svelte)
  require `mam.read` and use `mam.write` for actions. The live list contains
  pending devices only. An empty list does not prove first use or feature
  status. Approval and denial require a current target. The component's
  approved-device controls do not imply a history route.

**Log badge helpers (`src/lib/admin/logHelpers.ts`):**

- `logLevelBadgeVariant(level)` — maps log levels (error/warn/info/debug/trace) to M1 Badge variant names. `eventBadgeVariant(event)` — maps auth events (login/login_failed) to Badge variant names. Pure functions; tested in `logHelpers.test.ts`.

**Assist helpers (`src/lib/admin/assist.ts`):**

- `asRich(text)` — minimal rich-text renderer: `**bold**`→`<strong>`, `` `code` ``→inline code chip (`<code class="sj-code-chip">`). No headings, lists, links, tables. Pure function; tested in `assist.test.ts`.
- `assistComplete(req)` — calls backend-wave2's `POST /assist/complete` via `adminFetch`. Request: `{messages: AssistMessage[], context?, locale?}`; response: `{content: string}`. Throws on 403/422/502/503 with user-facing detail.

**App-access helpers (`src/lib/admin/appAccess.ts`):**

- `GLOBAL_FEATURE_MAP` — maps app names (calendar/contacts/tasks/chat/drive/meet) to their global feature toggle keys. `effectiveAccess(global, perUser)` — derives effective app access from global toggle state and per-user entitlement; returns `{effective, limitedGlobally}`. Pure functions; tested in `appAccess.test.ts`.

**User badge helpers (`src/lib/admin/userHelpers.ts`):**

- `roleBadgeVariant(role)` — maps admin role names (super_admin/user_admin/auditor/user) to M1 Badge variant names per admin-kit §4.5. `statusBadgeVariant(status)` — maps user status (active/locked/pending) to Badge variant. `statusBadgeLabel(status)` — human-readable status label. Pure functions; tested in `userHelpers.test.ts`.

**Admin client (`src/lib/admin/`):**

- `transport.ts` is the acyclic request leaf: `adminFetch` owns the `/api` prefix, JSON/FormData header behavior, caller-header merge, `cache:'no-store'`, `/login` redirect and generic admin-403 classification. Domain modules import it directly; it imports no admin domain.
- `office.ts` owns the narrow runtime decoders for the named Office/App wire contract, including provider readiness, installed revisions, operation recovery, and reducer-owned actions. Malformed or unknown shapes fail closed before reaching a page.
- `health.ts` owns the smallest extracted stable domain slice (`HealthCheck`, `HealthResponse`, `adminHealth`) and the admin dashboard imports it directly. `client.ts` narrowly re-exports those four established names for compatibility; their definitions must not return to the monolith. `transport.test.ts` pins the 417-name client surface, moved ownership map, source deletion, direct domain imports and cycle-free admin graph.
- `client.ts` retains the remaining typed functions for admin REST endpoints (users, domains, mailboxes, depts, quarantine, DLP, retention, features, deploy, MAM, SCIM, migration config, threat flows, IP rules, audit log, alerts); this is intentionally not a broad barrel migration. **Audit-hardening additions:** `VerifyChainRow{id, valid, occurredAt, action}` + `verifyAuditChain(fromId, toId)` → `{chain: VerifyChainRow[]}` (calls `GET /admin/audit/verify`); `AuditPolicy{level, reasonRequiredAreas}` + `getAuditPolicy()` / `putAuditPolicy({level, reasonRequiredAreas, reason})` (calls `GET/PUT /admin/audit/policy`).

**Validation (`src/lib/validation.ts`):**

- `validate`, `required`, `maxLength`, `minLength`, `isEmail`, `isNumber`, `normalize` — form validation helpers used across all forms.

**Error handling (`src/lib/errors.ts`):**

- `parseError` — normalizes errors to `{message, code}`; never exposes raw Go errors to UI.

**Sanitize (`src/lib/sanitize.ts`):**

- `sanitizeHTML(html, opts?, out?)` — DOMPurify wrapper; applied to all HTML email bodies before iframe injection, to the outbound compose HTML body in `buildMsg()` before persist/send, and to Assist output before it is written into the editor. A `uponSanitizeAttribute` hook (a) strips `url()`/`expression()` declarations from the `style` attribute (CSS-exfil/tracking defense-in-depth), and (b) **drops remote http(s)/protocol-relative `<img src>`/`srcset` unless `opts.allowRemoteImages` is set** — closing the tracking-pixel + IP/User-Agent leak on open (relative `/blobs/…`, `cid:`, and inline `data:` images are kept). `hasRemoteImages(html)` is the banner heuristic. `renderEmailBodyHTML(email, {allowRemoteImages}, out?)` (WAVE-5) is the shared render path for `MessageCard` and print. During sanitization, match the entire parsed `<img src>` against this message’s `inlineImages` using literal, ASCII case-insensitive comparison. Leave ambiguous IDs unresolved. Preserve URI escapes, other attributes and text. The inbox coordinator blocks remote images by default and exposes a per-message "Load images" banner in `ReadingPane` (`remoteImagesBlocked`/`onLoadRemoteImages`), resetting the opt-in on message change.
- **Tracker-image classification + load-but-strip (U3 Item A):** in the SAME sanitize pass, each remote `<img>` is classified tracker-vs-regular — a curated best-effort `TRACKER_DOMAINS` list (SendGrid/Mailchimp/Customer.io/HubSpot/Klaviyo/…, extend as new ESP pixels get reported) OR a zero-area heuristic (`isZeroArea`: `width`/`height` of 0/1(px), or a `display:none`/`visibility:hidden`/≤1px inline style) — catches self-hosted pixels regardless of domain. `allowRemoteImages: true` now loads REGULAR remote images but still strips tracker-classified ones (load-but-strip); `opts.loadEverything: true` is the per-message escape-hatch that also loads trackers (rare false positive). The per-call count rides the optional third `out: {trackersBlocked}` param (kept the string-returning signature for `sanitizeHTML`/`renderEmailBodyHTML` — no churn on existing string-comparison callers) — `MessageCard` combines `renderEmailBodyHTML` + `out` into one `$derived.by` and shows "N trackers blocked" + the escape-hatch link in the remote-image banner (`htmlMode && (remoteImagesBlocked || trackersBlocked > 0)`).
- **Link-wrapper flagging (U3 Item B):** each `<a>` is classified in the same pass (`classifyAndTagLink`) — resolves the REAL destination first (`/link-protect?token=…` → base64-decode the token's JSON payload's `.u` field, client-side, best-effort/try-catch, no signature verification needed since it only informs a tooltip; unrelated to the server-side `linkprotect` click-time threat-intel verdict, which this does not duplicate), then flags when the resolved host looks like a wrapper/tracker (`url\d+\.`/`click\.`/`links\.` subdomain prefix, or `TRACKER_DOMAINS`) OR the anchor's visible text itself parses as a URL whose host differs (phish/tracker signature). A flagged link gets `title="via <host>"` (native tooltip, works inside `sandbox=""` — no post-render JS) with the `href` left UNCHANGED — no auto-unwrap.

**Logger (`src/lib/logger.ts`):**

- `logger.log` / `logger.error` — structured console logger (no-op in production).

**i18n (`src/lib/i18n/`):**

- `index.ts`: `locale` store, `t()`, `setLocale`, `loadLocale`, `META` (locale metadata). `T.svelte`: reactive i18n component. `icu.ts`: ICU MessageFormat parser. `en.ts` / `de.ts` / `zh.ts`: translation bundles.

**Keyboard hooks (`src/lib/hooks/useKeyboard.svelte.ts`):**

- `registerShortcut` + `EMAIL_SHORTCUTS` map (c/r/a/f/e/#/s/z/i/u/j/k/slash/Ctrl+K).

**Offline network (`src/lib/offline/network.ts`):**

- Browser connectivity helpers: `isOnline`, `onNetworkChange` (legacy IndexedDB `action_queue` in `src/lib/db/offline.ts` deleted; offline mutations persist exclusively in native SQLCipher `action_queue`).

#### Offline note edits and reconnect conflicts (#1110)

The [pure Stage 0 model](src/lib/notes/offlineConflictRecovery.ts) and
[synthetic tests](src/lib/notes/offlineConflictRecovery.test.ts) are default-OFF.
Cold opens require an unexpired account, device and source grant. Check private
pages, shared copies and mail references separately. Recheck access before
showing either version or proposing a write. Compare the original revision,
local draft and current head before choosing merged text, a separate copy or
either version. A changed comparison invalidates the choice. Unknown receipts
pause replay. Confirmed retries propose no second write.

Live server authorization, atomic revision checks and durable receipts, recovery
UI, device cache invalidation and the approved isolated OneNote comparison
with two independent offline devices remain unverified.

#### Notes dual-endpoint reconciliation (#1115)

[The pure model](src/lib/notes/dualEndpointSync.ts) and [synthetic cases](src/lib/notes/dualEndpointSync.test.ts)
cover one item with contiguous Classic and Setjoin revisions. Grants match the
exact mailbox, item and surface (private original, shared copy or mail reference).
Revocation halts replay and hides all results. Concurrent edits and tombstones
remain available for review. Keep the input journal for rejected changes and
explicit retries. An outage retains the last imported vector. Neither an import
nor reconnection establishes continuous sync. Live server authorization, durable
replay, UI and device wiring, and isolated Outlook Classic comparison remain pending.

#### Outlook Classic send/receive and incremental sync (#1014)

The [pure contract](src/lib/mail/classicSyncContract.ts) and [tests](src/lib/mail/classicSyncContract.test.ts)
use synthetic mailbox epochs and contiguous watermarks. A failed delta stops
that mailbox at the last applied change. Moves preserve message and attachment
IDs, and tombstones prevent stale resurrection. An uncertain send requires
receipt reconciliation before retry. Server persistence, UI and device wiring
remain pending.

Direct Windows Outlook Classic verification awaits approval and isolated
reference and candidate environments. Record existing profiles and cache
redownloads separately. Compare identities, deltas and counts after reconnect
before classifying support, required admin action or unsupported behavior.
IMAP, standalone EWS and proxy results cannot establish direct compatibility.

#### ERP T42 purchase confirmation and partial receipts

The [Stage-0 pure synthetic TypeScript ERP boundary model](src/lib/erp/erpCardT42.ts)
and [fixtures](src/lib/erp/erpCardT42.test.ts) stay default OFF
(`enabled: false`, `g0Status: 'no-go'`, `liveVerification: 'pending'`).
`evaluateErpCardT42` replays one complete synthetic order. Confirmation checks
the buyer grant, T26 saved and reopened line order, revisions, units, conversion,
currency and price against the quotation and the T36 approved supplier relationship.
Quantities are whole order units and prices are integer minor units. Grant and
supplier validity include the start date and exclude the expiry date.

Each arrival or return requires a receiver grant and matching T40 stock receipt.
Versions advance per line. Returns consume unreserved units from the original
receipt and lot. Outstanding quantity equals ordered minus received plus returned.
Rejection exposes no movements or partial balances. Duplicate detection applies
within the supplied history only. No live server, UI, database, Odoo or migration
execution occurs. T26 forms and T44 supplier bills remain outside scope. Live
T26, T36 and T40 integration and purchase-to-stock verification remain pending.

#### First Core GA waves and Exchange qualification (#796)

The [pure Stage-0 matrix](src/lib/governance/gaWaveQualificationMatrix.ts) and
[synthetic tests](src/lib/governance/gaWaveQualificationMatrix.test.ts) are
default OFF. Recorded [wave decisions](../docs/agents/PROGRAM_STATUS.md#first-core-ga)
stay separate from the checklist. W0 still needs administrator review. W4's
signed V340 evidence cannot qualify the [W6 baseline and first patch](../docs/verification/2026-12-20-first-core-ga-w6.md).
Core GA remains on hold and is independent of Exchange qualification.

Each Exchange gate requires exactly one receipt marked `passed` with a
nonblank reference for the same customer estate and deployment. Windows
Outlook (#11) and the customer decision (#1) must match the scope's nonblank
`windowsBuild`. The Outlook for Mac sample (#14) and #1 must both match the
scope's nonblank `macBuild` and `macChannel` exactly. Legacy receipts without
a channel cannot satisfy either check. A stale Mac sample leaves #14 and #1
incomplete even if only the channel changed. Windows remains independent.
A mismatch on the decision alone affects only #1.

The decision also requires all prerequisite gates and matching AD setup,
migration and recovery plans. Live server, UI, E2E, native client and customer
lab verification remain pending. The checklist grants no sign-off or rollout
approval.

#### Standard client mail exchange (A14, #981)

The [pure TypeScript contract](src/lib/mail/standardClientMailExchange.ts) and
[synthetic tests](src/lib/mail/standardClientMailExchange.test.ts) are Stage 0,
default OFF. They compare supplied attachment fingerprints and separate SMTP
submission, receipt, bounce and Sent copies. IMAP and JMAP reconnect checks need
folder counts, subscription readback and flags. IMAP command acknowledgement
alone leaves persistence pending. POP retrieval and deletion are comparison
targets only, with no identified listener or admin switch and no two-way sync.

Live server, UI, standard client and second-device runs and isolated Outlook
Classic comparison await approval. No equivalence is established. Use independent
copies of the same synthetic sample and identical steps. Record sample ID and
digest, builds, role, language, region, configuration and redacted reference and
observed values per operation. Keep missing evidence pending and block unexplained
differences. Cite the approved decision for each intentional difference.

#### ERP posting and reversal (T43)

The [Stage-0 pure synthetic TypeScript ERP boundary model](src/lib/erp/erpCardT43.ts)
and [synthetic cases](src/lib/erp/erpCardT43.test.ts) stay default OFF
(`enabled: false`, `g0Status: 'no-go'`, `liveVerification: 'pending'`).
Each book models one original voucher and at most one linked reversal.
Use the returned frozen snapshot for the next action. Each action requires
current company, journal and partner access. Grants expire at the start of
the named day. Reversal requires separate permission.

Decimal strings must balance in safe integer minor units at the reference
journal's precision (0–6). Period bounds and lock dates are inclusive.
Only a soft lock admits a recorded exception. The model never shifts dates.
A matching committed receipt and audit ID advance the revision together.
Failure leaves the previous snapshot intact. Reversal swaps the original
lines' debit and credit and preserves the original number, date and source.

T07 account and writer checks, T08 receipts and audit, and T36 partner access
use fixtures only. Live integration and acceptance remain pending. No server,
UI, database, Odoo or migration runs occur. Invoicing (T44), historical
continuity (T105) and jurisdictional reporting are outside this model.

#### Collaboration acceptance evidence (#1122)

`src/lib/collab/evidenceLedger.ts` models SP-0 with pure TypeScript and synthetic
fixtures only. Frozen submissions, independent signed reviews and withdrawals
retain coded outcomes and digests. The latest submission per scenario, role and
locale supersedes earlier records. Changes to version, build, policy, flags,
artifact digest or expected outcome require a rerun. Expiry starts on the named
UTC day. Even a reviewed match leaves the product unverified and the pilot closed.
Live server authorization, signature and artifact verification, persistence,
UI integration and device checks remain pending.

#### Pre-GA zero-legacy cutover (#756)

The [pure TypeScript checklist](src/lib/governance/zeroLegacyCutoverChecklist.ts)
and [synthetic tests](src/lib/governance/zeroLegacyCutoverChecklist.test.ts)
cover four local Stage-0 waves. Each check requires one matching candidate
SHA-256. Wave 4 also requires the raw V001 SHA-256. Missing or pending checks
block readiness. The checklist compares supplied digests and performs no scans.
Cutover stays default-OFF even when every synthetic check passes. Live server,
UI and E2E verification remain pending.

#### Single runtime and sync verification (#772)

The [pure TypeScript contract](src/lib/governance/singleRuntimeSyncContract.ts)
and [synthetic tests](src/lib/governance/singleRuntimeSyncContract.test.ts)
check one socket-activated `setjoind` authority, named package metadata,
separate OCI candidate and runtime digests, and always-on `SyncCoordinator`
defaults with plain offline policy. Stage-0 rollout stays OFF by default.
A fixture match grants no upgrade authority. Historical Community V340
acceptance does not qualify V001 signed release media. That verification,
Enterprise certification and LTS, and live server, UI and E2E checks remain pending.

#### Personal sync issues and retries (#756)

Use [the current personal session](src/lib/offline/personalSession.ts) and
[the native queue](src/lib/offline/personalQueue.ts) for every issue view,
including Resolve in offline status. A current member, enrolled HTTPS gateway,
fresh personal primary, active device policy and unlocked managed mail store
must agree. A new login or a scope change invalidates earlier handles. A
lock pauses access. A stale completion cannot publish an earlier count,
subject, confirmation, live announcement or automatic retry. Drop issue
feedback on a lock or authority change even while the Inbox is unmounted.
Recheck the same view after a read or mutation. Navigating to a delegated
mailbox and back starts a new personal view.

These checks run in the renderer. The native transaction has no login
generation predicate. JavaScript cannot cancel IPC that has already been
submitted. The personal lease issuer waits for outstanding protected
operations to settle before admitting the next profile. An interrupted
commit needs reconciliation from trusted storage. Never infer rollback
from a missing response.

New protected operations carry `_sjOwner` only in SQLCipher. Version 1
binds a personal edit to the enrolled origin, user and primary mailbox.
Version 2 also binds a delegated edit to a distinct target mailbox.
Never send this metadata over JMAP. Neither the personal inspector nor
the old issue API exposes delegated failures. Keep historical null and
explicit overrides without an owner in place. Both scans withhold replay
handles, even if two users share access to the same target. A missing
`acct` key retains the existing quarantine path.

Plain browsers cannot queue changes. A browser-offline
result means no local write. A submitted message, a local draft, a queued
submission and a hold for approval require different feedback.

Work Offline pauses these mail writes and replay even on a connected link.
Turning it off does not create an extra replay request. The next authorized
reconnect can drain pending work. A new login clears the previous manual
choice. An online desktop without a mail database retains ordinary discovery
but cannot receive a personal lease. A fresh replay response that denies
the current mailbox withdraws its local authority immediately. An obsolete
response cannot revoke a successor's authority.

Credential renewal belongs to the initiating login and credential revision.
Ignore a late reply, including one still reading its body during logout.
Only a valid preflight interrupted before dispatch can replace a paired
capability request once. A malformed origin or changed bridge invalidates
authority even during credential rotation. A dispatched request needs a new
explicit refresh event. Check the exact enrolled HTTPS origin and `/jmap`
path without rewriting the port or normalizing path segments.

##### Delegated offline writes

[Queue the batch](src/lib/jmap/offline-client.ts) only under a current lease.
The verified pairing response supplies a snapshot of the initiating
member's rights. Recheck the same target in fresh discovery before
replay. `Email/set` requires writable full access. A submission needs
the submission capability and an explicit `send_as` or `send_on_behalf` grant.
The server checks authorization on each request. A missing grant leaves
the operation pending. Never use the personal mailbox as a fallback.

A submission needs an existing server draft ID. Temporary delegated edits
stay pending. Unscoped ID mappings protect the inbound cache across
logins, but cannot identify a delegated draft. Acknowledgement requires
the exact claimed operation, target and receipt. An uncertain outcome
stays in `awaiting_receipt`. Never retry it automatically or clear personal
dirty fields on a delegated acknowledgement. The hosted HTTPS transport
is still required. The packaged mail bridge remains read-only.

##### Shared mailbox offline policy (#1015)

The [pure evaluator](src/lib/mail/sharedMailboxOfflinePolicy.ts) and
[synthetic cases](src/lib/mail/sharedMailboxOfflinePolicy.test.ts) model
read eligibility per tenant, device, member, primary and shared mailbox,
and content class. Both opt-ins, separate offline approval and delegated
read access are required. The earlier of grant expiry and the last verified
time plus TTL bounds offline reads. Reconnect hides copies during revalidation.
Revocation, expiry and remote wipe request scoped eviction. The reported
count describes observed copies before cleanup. Pending actions always
need fresh authorization.

This enables no offline access. Live server grants, UI status, device cache
and wipe enforcement, replay integration and the isolated Outlook Classic
comparison remain pending.

##### Device cleanup and sign-in

[Device cleanup](src/lib/offline/wipe.ts) checks the app and canonical
device ID before retiring the login. Only an omitted ID means all devices.
Hold coordinator fences across native cleanup. Recheck the original bridge,
database, method and targeted device after waiting for hooks. A second
sign-out cannot cancel an already matched clear. A fresh login, including
the same member signing in again, retires the earlier cleanup rights. Do
not restore the old profile from an outstanding authentication probe.

Acknowledge only a confirmed clear on the matched device while the original
session can initiate the request. The signed keepalive can finish across
its own logout. Refusal cannot renew credentials, replay the request or
start a login challenge. Failed cleanup remains unacknowledged and the
server retains its denial. [Session tests](src/lib/offline/wipeSession.test.ts)
and [layout tests](src/routes/layout-mail-controls.test.ts) exercise these
transitions with synthetic accounts.

##### Draft and message ownership

[Write tracking](src/lib/stores/mailWrite.ts) associates the editor, original
draft, replacement and staged message with the same outstanding operation.
Keep only identifiers, status and the login check. Closing and reopening a
draft must not resubmit a queued or uncertain operation. A draft or pending
write stays in its original mailbox. An authorized alias in that mailbox
remains selectable. Changing the sender retires pending Undo callbacks.
Capture the updated editor revision once per subject edit before scheduling
autosave. Block writes while a draft ID is provisional. A shared draft
requires a lease for its original message, timestamp, holder and sender.
Renew only the same epoch and revision. Reacquisition requires a newer
epoch for the same session and revision. A confirmed replacement advances
the message ID and revision even if later edits remain dirty. See
[compose store tests](src/lib/stores/composeStore.svelte.test.ts).

Inline reply preparation belongs to the selected message. After submission,
settle the result under the original mailbox and grant. Selecting another
message in the same mailbox does not invalidate the accepted reply's Cancel
action. A changed mailbox, revoked grant or new login does. Show a pending
change once. Never show a success toast or offer Undo for a queued edit.

##### Online navigation before enrollment

An authenticated member in a full hosted desktop shell can use the ordinary
online app list before pairing. Only an unavailable initial context and a
fresh, same-origin, identity-matched server response allow this view.
It cannot grant offline policy, trigger replay or unlock personal records.
An invalid or foreign pairing, a request already attempted, a previously
paired login or a packaged file URL cannot use that path. A new authenticated
discovery with verified enrollment is required for personal access.

##### Metadata-only cache synchronization

[Metadata sync](src/lib/offline/metadataSync.ts) owns the existing primary
mailbox cursor on v2 shells that start with a mail database and no vault or
attachment interfaces. A fresh same-origin discovery must match the current
authenticated user, personal primary and approved retention and network
policy. The online profile may omit its account class for this limited
consumer. A guest, an impersonated session or an offline-only login cannot
use it. No personal grant, inspector, attachment or manual control follows
from this metadata registration. A failed full-shell pairing cannot enter it.

[Metadata discovery](src/lib/offline/metadataDiscovery.ts) validates the
policy and personal primary without issuing a lease. Retiring this policy
invalidates the old proof and listener synchronously. The authenticated
device and chat controls remain active for that login. A new admission
requires fresh discovery. Cleanup cannot probe a revoked store or replace
a completed checkpoint with a cancellation error. An outstanding lease is
reclaimed on expiry.

Only work on an already open store is eligible. Recheck authority at each
database and JMAP boundary. On revocation, credential change or a new caps
request, detach the previous adapter immediately. A failed reload cannot
reuse a retained UI session. Preserve coordinator-owned purge and the existing
retention window. The unchanged [browser cursor test](e2e/offline-policy.spec.ts)
uses a synthetic bridge. It does not establish device enrollment.

##### Personal queue receipts

A successful claim changes one exact pending row to `awaiting_receipt`
before dispatch. Only the claim winner can issue that operation. A
correlated reply can acknowledge it, charge a definite transient failure
or transfer it to one scoped issue. Preserve an uncertain claim across
restart and exclude it from automatic replay. Pending and claimed edits
protect the message during inbound sync, including a concurrent deletion
at page commit. Existing mandatory retention and wipe still apply.

Validate the method, call ID, mailbox and per-item outcomes before accepting
a receipt. Contradictory or partial results require reconciliation. A
method-level `serverPartialFail` can include applied changes. Setjoin may
also report `serverFail` when submission commit is uncertain. Neither
authorizes a repeated send or deletion of a staged draft. A definite
item-level refusal remains separate. Native inbound sync consumes each
validated temporary ID mapping once and guards ordinary deletions and
their checkpoint together.

Retry and confirmed Discard use a verified handle, the original payload
bytes and conditional DML in one bounded native transaction. Retry queues a
change. It does not trigger a network request. Unsupported, old, corrupt or
foreign issues stay out of the inspector. No claim of successful recovery
can be made from a failed list or interrupted commit.

[Webmail tests](src/lib/jmap/offline-client.test.ts) exercise the dispatcher
with synthetic authorization and a SQLite fixture. The
[registered SQLCipher tests](../clients/rust/offline-core/tests/personal_queue.rs)
verify the same statements against the managed mail store. Release still
requires real Electron enrollment, OS keyring, device admission and write
transport evidence, a live Inbox and SyncCoordinator journey, and a safe
client rollback policy for marked records. Keep the feature under its
existing controls. Never run an older unscoped reader on a marked queue.

**Offline mail store (`src/lib/offline/`)** (offline #1a Task 8):

- `work-contract.ts` defines durable job, bounded metadata page, checkpoint and status types. `src/lib/sync/core` owns scheduling and cancellation.
- `mailPagePersistence.ts` — CQ-DP1 mail page/checkpoint composition for the optional coordinator. Native message/tag/FTS/body effects and the matching checkpoint use one existing `transactionBatch`; every write repeats a stable account/job/generation/lease/state predicate, with lease time sampled once before the batch. Dirty fields, watermarks and pending local edits are rechecked at the SQL write. The final checkpoint always contributes one matched row on admission, so aggregate changes cannot mistake a page write for a stale checkpoint. No native API, schema or mail engine is added. For each prefix, `steps.ts` counts the exact serialized checkpoint against the 64-statement, 1 MiB SQL and JSON parameter limit. Each step remains bounded by 64 records, 2 MiB and five seconds. Tags use bounded 256-parameter chunks and FTS reads the current row; a single unadmittable record fails finitely with a nonretryable storage result. Window prefixes follow query order even if Email/get returns a different order. The memory/legacy adapter retains `stagedPage.ts` compensation, batch-less refusal and undo retention; real SQLite tests in `mailPagePersistence.test.ts` do not claim native shell or physical-device durability. Flags and rollout admission are unchanged.
- **Interrupted history.** [Window pages](src/lib/offline/steps.ts) retain
  the last available query state and total. Query and nested replay state
  tokens use 1–256 visible ASCII bytes. If a marker changes or first appears
  for a legacy offset, replay bounded `Email/changes` from the scan anchor
  before restarting at position zero. Do the same for an inconsistent page
  count or a mismatched `Email/get` state. Save outstanding IDs and deletions
  with each partial page. Reject malformed nested replay cursors.
  Resume at the last applied state with the original cutoff. Allow one
  automatic restart per dispatch, then back off. During full resync, replace
  an active replay only if its persisted cursor exactly matches the one
  rejected by `Email/changes`.
  [Cache progress](src/lib/offline/boot.ts) can advance per commit. Only
  final delta catch-up returns the cache to idle and refreshes personal mail.
  Position-only scans can miss shifts without comparable markers. Omission
  from a query never deletes a row. Earlier orphaned rows can remain, and
  continuous changes can delay completion.
- `store.ts` — `OfflineStore` interface; `isOfflineAvailable()` (true iff `window.setjoinNative?.db` exists); `getStore()` (returns the native store singleton, or null on plain browser); `StoredMessage`/`SyncIssue` types; `MAIL_APP_KEY='mail'`. The `OfflineStore` interface exposes `init`/`upsertMessage`/`getMessage`/`listByReceivedDesc`/`deleteOutOfWindow`/`deleteMessage`/`mergeServerDelta` (F1+F4 column-level LWW merge)/`restoreFieldsIfUnchanged` (E4-I r11 atomic per-field conditional restore: compare current values to staged expectations and write the restore values only where equal, in ONE synchronous store operation; used by the staged-page rollback)/`getVersion`/`bumpLocalVersion`/`clearDirty`/`enqueueOptimisticEdit` (F5 transactional outbox)/`searchBody`/`getMeta`/`setMeta`/`recordSyncIssue`/`listSyncIssues`/`clearSyncIssue`/`wipe`.
- `store-native.ts` — `makeNativeStore(db: OfflineDbBridge): OfflineStore` — native impl over the generic bridge. Bridge v2 requires `migrateStore('mail', 3)` and an exact acknowledgement. The shell applies its [managed mail schema](../clients/DOX.md) before exposing a connection. `migrations.ts` mirrors retained objects for compatibility checks. The renderer never initializes mail through SQL. A refused upgrade leaves encrypted legacy data protected for review. Never reset, export or re-ingest that data to make an upgrade succeed. Rolling back a database VM to an unsynchronized hypervisor snapshot is unsupported. Use verified `mailctl backup` recovery sets and coordinated PostgreSQL WAL/PITR for server recovery. Schema tables: `messages`, `message_tags`, `bodies`, `mailboxes`, `sync_issues`, `meta_mail`, `action_queue`, `messages_fts` (FTS5), plus E4-I `optional_jobs`/`attachment_transfers` and the private native attachment cache. `mergeServerDelta` does per-column targeted UPDATE (never whole-row overwrite) respecting per-field dirty sets (F1). `enqueueOptimisticEdit` wraps the edit + op in ONE transaction — `transactionBatch` when the shell advertises it, else the legacy BEGIN/COMMIT exec path until the native flip (F5 atomicity). Version watermark tracked in `messages.version`; dirty fields in `messages.dirty_fields` (JSON array).
- `OfflineStore` exposes the native encrypted mailbox cache. Admission requires the primary authenticated account, native transaction capabilities and the server’s effective offline grant.
- `caps.ts` parses offline capabilities. `cappedWindow` clamps a requested duration for comparison with the policy cap. Native sync reads the policy directly.
- Tests: `store.test.ts` (in-memory fakeDb mock, 5 tests covering availability, upsert/list/search, F1 column-level LWW merge, F4 stale-delta skipping, F5 transactional outbox rollback).
- `profile.ts` — **offline #3 Task A1** crypto-profile discovery. `CryptoProfile = 'standard' | 'SMx'`; `fetchCryptoProfile(): Promise<CryptoProfile>` — fetches `/.well-known/setjoin` (same-origin), reads `doc.crypto_profile`, returns `'SMx'` when the value is `'smx'` (case-folded), `'standard'` on any error or unknown value. Consumed by the native offline store key-derivation path (selects AES-256-CBC for standard, SM4 for SMx). Plain browser callers get `'standard'` (offline store is native-only). No tests needed beyond the type guard — pure mapping, no branching logic beyond the one toLowerCase comparison.
- `sync.ts` maps wire metadata and implements field-level merge rules. Explicit Resync goes through `refreshOfflineMail` and the registered mailbox coordinator. A user refresh honors the network ceiling even when automatic background work is disabled.
- `state.svelte.ts` — sync phase machine (Svelte 5 `$state`). `offline` singleton: `phase` (idle/provisioning/syncing/error), `progress`, `errorMessage`, `autoMergedCount`, `lockState`/`enrolled`/`needsUnlock`/`controlsActive`/`effectiveOffline`. Methods: `setSyncPhase`, `setSyncProgress`, `setSyncError`, `notifyAutoMerged`, `setLockState`, `setWorkOffline`, `announce`, `refreshIssueCount`. Consumed by `sync.ts` (dynamic import, keeps sync.ts runes-free), OfflineStatus, BiometricUnlock, SyncIssuesInspector.
- Tests: `sync.test.ts` (5 tests: window-cutoff metadata props, eviction, F2 write-barrier SKIP, autoMerged tally + aggregate notify, no-merge no-op); `state.svelte.test.ts`.
- `readpath.ts` provides `loadList` and `searchList` for local Inbox projections only. The native store joins message tags and intersects FTS matches before sorting and pagination. Lease checks fence the asynchronous reads. Tests use in-memory SQLite in `readpath.test.ts`.
- `biometric.ts` — vault unlock/lock/idle-relock (offline #1a Task 17c). `isBiometricEnrolled()`, `unlockMail()` → `'ok'|'failed'|'cancelled'` (dispatches `vault.unlockBiometric()` when enrolled, else OS-keystore `vault.open()`), `lockMail()`, `installIdleRelock(minutes, onRelock)` → disposer. All inert on plain browser (`isOfflineAvailable()` guard). Tests: `biometric.test.ts`.
- `window.ts` — single-sourced offline-window enum (#1a §7, consolidated in #1b): `OfflineWindow` (`7d|30d|90d|180d|365d|all`), `OFFLINE_WINDOWS`, `DEFAULT_OFFLINE_WINDOW` (`30d`), plus `windowDays`/`cutoffMillis`/`windowLabelKey`/`isOfflineWindow`. Used for saved preferences and storage estimates.
- `leader.ts`, `reconcile.ts`, `search.ts` — `withSyncOwnership` (Web Locks); conflict helpers (`newTempId`/`resolveId`/`recordSyncIssue`/`listSyncIssues`/`clearSyncIssue`); `searchOffline` (FTS5). Each has a colocated `*.test.ts`.
- `wipe.ts` handles [targeted cleanup](#device-cleanup-and-sign-in) and keeps the original device and session bound through acknowledgment and logout. The native-only caps listener closes admission during authenticated JMAP discovery on mount, `capsChanged` and reconnect, then publishes the refreshed `effectiveCapabilities.offline` for the same primary mailbox.
- **Storage-UI libs (offline #1b):**
  - `sizeFit.ts` — pure size helpers: `bytesForWindow(estimate, window)`, `fitWindowToSpace(estimate, freeBytes)` (largest window that fits), `formatBytes(n)`; `SizeBucket`/`SizeEstimate` types. Tested.
  - `storeFacade.ts` — the #1b → #1a coupling seam onto the offline-core `'mail'` store: re-exports `isOfflineAvailable` (from `store.ts`) + `getCacheSizeBytes`/`getFreeSpaceBytes`/`clearOfflineCache`/`syncNow`. On-disk + free bytes come FROM THE NATIVE BRIDGE (`db.sizeBytes('mail')`/`db.freeBytes()`), never `navigator.storage.estimate()` (the deleted IndexedDB-quota path). Plain browser → safe stubs (false/0/no-op); `syncNow` dynamic-imports `sync.ts` so #1b builds standalone before #1a merges.
  - `$lib/api/offline.ts` — REST client: `getOfflineSizeEstimate()` → `GET /offline/size-estimate`; `getOfflineWindow()`/`saveOfflineWindow(w)` read-modify-write the `offlineWindow` key over `GET/PUT /settings/view` (preserves sibling view-prefs).
- **Offline UI components** (`src/lib/components/`):
  - `OfflineStatus.svelte` — topbar Work-Offline toggle + sync-phase pill (provisioning/syncing/stale/error/idle); sync-issues badge that opens SyncIssuesInspector; lock indicator; quiet auto-merge toast via `showToast`. Mounted in `routes/inbox/+page.svelte` topbar. Tests: `OfflineStatus.test.ts`.
  - `BiometricUnlock.svelte` — locked-inbox gate (replaces mail pane body when `offline.needsUnlock`). Handles enrollment card (first-time), biometric / OS-keystore unlock arc, idle-relock reassurance copy, `failed`/`cancelled` states. Tests: `BiometricUnlock.test.ts`.
  - [SyncIssuesInspector](src/lib/components/SyncIssuesInspector.svelte) shows eligible personal conflicts. Only one action can own a row at a time. Discard requires explicit confirmation. See [component tests](src/lib/components/SyncIssuesInspector.test.ts).
  - **`WatermarkOverlay.svelte` (offline #2b)** — tiled text watermark overlay (user email × date). Mounted as an absolute overlay inside `ReadingPane`; gated on `isNative() && caps.offline.watermark`. `aria-hidden=true`, `pointer-events:none`, `user-select:none` — purely decorative, invisible to AT and screen-capture tools (DLP deterrent only; not a security control). Tests: `WatermarkOverlay.test.ts`.
- **Lock arc + idle-relock wiring** (`routes/inbox/+page.svelte`, offline #1a Task 19): `$effect` installs `installIdleRelock(15, ...)` when `offline.controlsActive`; onRelock calls `lockMail()` + `offline.setLockState('locked')` + `offline.announce('offline.live.relocked')`; disposer returned from `$effect` tears it down on destroy. `BiometricUnlock` is the gate — the full mail body (MailSidebar/MessageList/ReadingPane) renders only when `!offline.needsUnlock`. Gate is purely presentational; the JMAP client is unaffected.
- **Read-path wiring** (`src/lib/stores/inboxStore.svelte.ts`, offline #1a Task 19): `InboxStore.loadEmails()` routes through `loadList`/`searchList` (from `$lib/offline/readpath`) when disconnected or working offline and the view is inbox with no tag filter; maps `ListRow[]` to minimal `Email[]` for the list. This view projects only the ID, time, subject and sender, keeping the lease-bound Inbox ID separate for Archive. Opening a local row skips JMAP body and conversation requests. The scheduled/Snoozed views remain online-only in #1a. The online standard path is unchanged.
- **e2e** (`e2e/offline-mail.spec.ts`): two always-run browser assertions (no `work-offline-toggle`, no unlock gate on plain browser); full native-shell flow skipped unless `SETJOIN_NATIVE_E2E` env is set (requires the native-shell harness — follow-up for #2a). Both plain-browser assertions also depend on a live gateway (`baseURL: localhost:8080`) — flagged as a follow-up in TODOS.md.

**Mail helpers (`src/lib/mail/`):**

- `readReceipt.ts`: `resolveReceiptAction(policy, requested)` — pure Track A privacy decision helper. Returns `{send, prompt, consent?}`: `never`/non-receipt → `{send:false, prompt:false}`; `always` → `{send:true, prompt:false, consent:true}`; `ask` → `{send:false, prompt:true}`. `ReceiptPolicy` type (`'ask'|'always'|'never'`). The webmail's only client-side receipt logic; the reducer is the authoritative gate. Tested in `readReceipt.test.ts`.
- `searchSnippet.ts`: `sanitizeSnippet(html)` — strict XSS gate for `SearchSnippet/get` BM25 highlights. HTML-escapes everything (`&<>"`) then re-allows ONLY the two literal `<mark>`/`</mark>` tags by turning their escaped forms back into real tags — an injected `<script>` or `<mark onclick=…>` stays inert. `MailRow` `{@html}`s the sanitized `searchSubject`/`searchPreview` (falling back to the plain preview when absent; encrypted rows keep the Lock placeholder). Tested in `searchSnippet.test.ts`.
- [Message printing](src/lib/mail/printMessage.ts) and the calendar agenda
  use [openPrintWindow](src/lib/utils/printWindow.ts). Both use the active
  locale, a device viewport, one main region and a descriptive heading.
  The reading pane prints the escaped subject, sender and date once.
  Keep remote images blocked, use the existing sanitizer for HTML and
  escape the plain-text fallback. Neither preview needs a server export.

**Utils:**

- `src/lib/utils/printWindow.ts`: `escapeHtml(s)` — the shared 4-replace XSS-escaping primitive; `openPrintWindow(doc)` — opens a bare `window.open('','_blank')` (synchronous, popup-blocker-safe), `document.write`s `doc`, and opener-drives `win.print()` on load (avoids an inline `<script>` the CSP would block). Shared by `printMessage.ts` (mail) + `printAgenda.ts` (calendar); each caller builds its own HTML head/title/styles. Tested in `printWindow.test.ts`.
- `src/lib/utils/base64url.ts`: Shared base64url encoding and decoding for WebAuthn and DPoP. Malformed input raises `Base64UrlDecodeError`.
- `src/lib/utils/display.ts`: `initials`, `avatarSrc`, `formatBytes`.
- `src/lib/utils/contactRanking.ts`: `recordSend` — tracks send frequency for GAL autocomplete weighting.
- `src/lib/utils/directoryAddresses.ts` (ARCH-004): `normalizeAddresses(addresses, primaryFallback?)` — pure shaping of a directory/GAL person's `addresses` set into `{primary, secondary, hasMultiple}` (dedup case-insensitive, primary first, bare-`email` fallback for legacy payloads); `addressKindKey(type)` — maps `alias`/`upn` to its i18n label key. Consumed by `DirectoryMemberList` + the ContactsApp GAL card/detail. Tested in `directoryAddresses.test.ts`.
- `src/lib/utils/attachmentReminder.ts`: `mentionsAttachment(subject, body, locale)` (A1) — pure scan for attachment-keyword mentions (EN/ZH/DE; URLs stripped) used by the compose pre-send reminder. Tested in `attachmentReminder.test.ts`.

**Types (`src/lib/types/jmap.ts`):**

- All JMAP domain types: `Email` (incl. A2 `flagDueAt`/`flagReminderAt`), `Mailbox`, `Calendar`, `CalendarEvent` (incl. `valarm?: EventAlarm[]` reminder alerts), `EventAlarm` (`{trigger, action?}`), `AddressBook`, `ContactCard` (with ARCH-004 `addresses?: DirectoryAddress[]` for GAL/directory cards), `DirectoryAddress` (`{email, type, isPrimary}`), `Task`, `Identity`, `JmapSession`, `FreeSlot`, `QuickStep`/`QuickStepAction` (A2), etc. `JmapMethodName` includes `QuickStep/{get,set,apply}`.

#### ERP warehouse stock reconciliation (T40)

[`erpCardT40.ts`](src/lib/erp/erpCardT40.ts) and its
[synthetic tests](src/lib/erp/erpCardT40.test.ts) define a Stage-0 pure
synthetic TypeScript ERP boundary model. It stays default-OFF with
`enabled: false`, `g0Status: 'no-go'` and `liveVerification: 'pending'`.

Each read covers one company, product and warehouse. The synthetic warehouse
keeper needs a current grant for each requested location. Grants expire at
the start of the stated day. Quantities use safe whole counts of the T37
base unit. The model groups rows by location, lot and owner and omits cost.
A complete empty read yields zero totals. Invalid or unauthorized evidence
returns `null`. A second receipt must reproduce the same scope and rows.

Separate same-order and different-order fixtures bind two frozen movement
receipts to one interleaving and check an independent readback. The T10
observation of 5 on hand, 8 reserved and −3 available stays in frozen
evidence. Reconciliation reports the product rule separately. The reservation
preview blocks overbooking even while policy is undecided and never authorizes execution.
T10 and T37 integration and acceptance remain pending. T41 picking is outside
this model. There is no live server, UI, database, Odoo or migration execution.

#### Agent authorization and approval policy (W06, #896)

The [pure Stage-0 contract](src/lib/acceptance/webmail06ApprovalPolicy.ts)
and [synthetic tests](src/lib/acceptance/webmail06ApprovalPolicy.test.ts)
limit task recovery to preview and pair the 11 raw scopes with localized labels.
Independent review requires a current pending request, a distinct assigned
approver and scopes covered by the active grant, client and policy. Missing
evidence denies review. Live enforcement of this independent review model
remains pending. The separate Agent Access switch defaults on for new
installations per [ARCH-039](../docs/adr/ARCH-039-agent-access-door.md).
Its badge and switch reflect the current organization setting.

The existing [agent routes](src/routes/agent/) resume only a preview. A
mismatched action ID or expired request cannot be submitted. OAuth handoff
distinguishes approval, denial, cancelled verification and unknown results.
Users can cancel verification after dismissing a passkey prompt. Both decision
pages lock submissions after transport timeouts, HTTP 502 or 504, or an
explicit unknown-outcome 503, including the headerless OAuth response.
Confirmation compares the route UUID in lowercase with the canonical preview ID.
The decision receipt must match that preview ID and the submitted decision.
Approval accepts `executed`, `awaiting_org_approval` or `failed`. Rejection accepts
only `rejected`. Empty, malformed or mismatched 2xx replies keep both actions
locked until a fresh status read.
[Connected Agents](src/routes/settings/connected-agents/+page.svelte) identifies
the client and grant ID before revocation. [Sharing](src/routes/settings/sharing/+page.svelte)
identifies calendar IDs and group or department references. Both mailbox
entry points use [MailboxDelegates](src/lib/components/MailboxDelegates.svelte)
to list only primary mailbox permissions. One DELETE removes all permissions
for that user on the primary mailbox. Always confirm removal, even if the
overview shows one permission, since a concurrent grant can change the list.
Reload the overview after removal.

Isolated Chromium 151 component checks for #896 found no deletion on three
consecutive Enter presses. The dialog held focus and Escape returned it to
the row. At 320 CSS pixels all seven approval tabs were selectable. The
client, grant and audit regions each accepted Tab, showed keyboard focus,
scrolled to the last column with ArrowRight and allowed Tab to leave.
With 51 grants and 101 audit entries the second pages each showed one row.
Clicking each of the 11 policy and client labels toggled its checkbox once.
With text enlarged to 200% in English, Chinese and German, the confirmation
and consent cards wrapped long values and actions at 320, 390 and 1280 px.
Firefox, WebKit and live-stack verification remain outstanding.

#### Identity review

The [console](src/lib/components/admin/identity/IdentityModelConsole.svelte)
and the compact task selector share [section links](src/lib/components/admin/identity/sections.ts).
The bare root opens authentication methods. `?section=overview` opens the model.
A route change starts a fresh read even on return to the same ID. Conflict
opinions belong to that selection. A failed decision retains evidence and
blocks another decision until a successful recheck. Audit export uses the
loaded rows matching local filters under the applied server query.

Array reads follow empty pages until a row or end of results, failing on
loops or after ten continuations. Source edits invalidate the planned
document. Save requires matching source keys, the full planned JSON content (ignoring
object key order) and the update generation
when replacing a draft. Transition previews must match the person, mode
and target link. The browser handoff opens the sign-in form at `/`.
In isolated Chromium with a synthetic TOTP response, sign-in landed on
`/apps` and left the original dialog open. Return manually after MFA.
The server verifies the challenge. The console rechecks the live transition
and elevation before submission. Requests require both cached and live preview
expiries to be valid calendar timestamps in the future.
[Component tests](src/routes/admin/(identity)/identity/identity.test.ts)
exercise these flows with synthetic data.

#### Identity sources, people and conflicts (W20, #910)

[`webmail20IdentitySources.ts`](src/lib/acceptance/webmail20IdentitySources.ts)
and its [synthetic tests](src/lib/acceptance/webmail20IdentitySources.test.ts)
form a pure TypeScript Stage-0 contract. Fresh selection and input snapshots
bind details, failed-decision rechecks, source plans and transition handoffs.
The model blocks ambiguous UPN/email matches and requires explicit approval
for the reviewed link candidate. It also separates loaded audit rows from
pending queries and retirement from pause or resume. Identity flags stay
default-OFF. The [console](#identity-review) has separate UI coverage.
Live MFA and production rollout remain outside the synthetic checks.

#### Controlled acceptance requests by scenario (J06, #1056)

[`scenarioAcceptanceRequest.ts`](src/lib/acceptance/scenarioAcceptanceRequest.ts)
is a pure TypeScript model with [synthetic fixtures](src/lib/acceptance/scenarioAcceptanceRequest.test.ts).
Each named combination needs one run per layer with distinct raw results
valid through the review day. The synthetic, controlled-device and
representative-environment runs must all explicitly record `withdrawn: false`
and `retried: false`. A withdrawn or retried run, or a missing or nonboolean
flag, leaves the request pending with neither signature target available.

The owner signs the frozen scope and ordered evidence, including run status.
The independent reviewer signs that exact owner receipt. Require distinct
signers and receipts. The reviewer role must differ from both the owner's
role and the scenario role. Both receipts must explicitly record
`withdrawn: false`. Missing evidence, unexplained differences and stale
receipts keep the request pending.
Even `ready-to-request` leaves approval, switching and publishing OFF.
Live server authorization and receipt verification, UI integration, device
runs and representative comparisons remain unverified.

#### Migration exit drill and source retention (H14, #1199)

[`exitDrillRetentionManifest.ts`](src/lib/migration/exitDrillRetentionManifest.ts)
is a pure, default-OFF Stage 0 model with [synthetic tests](src/lib/migration/exitDrillRetentionManifest.test.ts).
Every source ID needs a verified export and exactly one disposition. Each
unmigrated object needs an approved read-only evidence path, unchanged access,
an owner and a renewal date valid through the review day. An exit request
also requires stop and recovery receipts within the rollback limit and a
historical permissions check. The rejected write from an old device must occur
strictly after the stop and before recovery, as in the
[offline evidence check](../scripts/qualify/migration_exit_drill.py).
Admin and member reviews can still record observation or rollback after a
failed drill. No outcome recommends retirement, authorizes writes or retires the source.

Live server enforcement, review UI, device replay and isolated OneDrive and
Teams comparisons remain pending. Obtain separate migration authorization
from mail tooling and retain redacted steps, reference and observed results,
differences, approved decisions and both reviewers' conclusions.

#### ERP T22 service quote confirmation (US022)

[`erpCardT22.ts`](src/lib/erp/erpCardT22.ts) is a Stage-0 pure synthetic
TypeScript ERP boundary model with [synthetic tests](src/lib/erp/erpCardT22.test.ts).
It stays default-OFF (`enabled: false`, `g0Status: 'no-go'`,
`liveVerification: 'pending'`). Execution remains on hold.

Each side supplies a synthetic `home(sale)` installation list, one company,
USD, en_US, no demo data and two services invoiced on ordered quantity.
Draft and sent quotes become sales orders ready to invoice. A new command
on the confirmed draft and a read-only attempt must each leave the quote
unchanged. Both sides must match the business key, revision, receipt,
invoice status, complete line set and USD 99.98 untaxed plus 10.00 tax
for a total of 109.98. A mismatch allows one correction within this slice.
A second failure pauses comparison.

No live server, UI, database, Odoo or migration runs occur. T38 and inventory
integration remain out of scope. Acceptance still requires T21, independent
G0 GO from the original owner, release of US022, approval of the G1 definition
and a live comparison using both actual installation lists and fixtures.

---

## 5. Work Guidance

- **Design system first**: use design token CSS variables exclusively. Never hard-code colors, shadows, or spacing. Do not introduce Liquid Glass (`backdrop-filter`, `blur`, aurora) patterns.
- **No business logic in the SPA**: mutations call JMAP methods or REST endpoints. All decisions (delivery, rules, quota, state) are in reducers.
- **Error states are required**: every async operation needs a loading state (disable buttons, show spinner/skeleton), error state (user-facing message — fact + next step, no jargon, no raw Go errors; `<ErrorFallback>` for boundary crashes and `AdminUnavailableState` for admin 404/503), and success feedback.
- **Loading states**: primary app and admin list/table views use `<ListSkeleton>` (`role="status"`, `aria-busy="true"`, localized `loading.*` copy); `<Spinner>` stays scoped to compact inline, button, and modal activity. Every async op disables buttons and prevents duplicate submissions.
- **Zero native popups & unsaved-changes guard (#698)**: `alert`/`confirm`/`prompt` (and `window.*`/`globalThis.*`) are banned in production code by `eslint.config.mjs` (pinned by `no-native-popups.rule.test.ts`); confirmations use `Dialog` / `ConfirmDestructive`, notifications use `showToast()`, and dirty Settings/Admin forms use `useUnsavedGuard` + `UnsavedGuardDialog` (`$lib/composables/unsaved-guard.svelte.ts`) over `beforeNavigate` + `beforeunload`.
- **Svelte safety ESLint guards (#1513 retro)**: `eslint.config.mjs` bans `svelte/reactivity/window` across `src/` (prevents eager `DevicePixelRatio` → `window.matchMedia()` crashes in jsdom/headless environments) and flags Svelte 5 runes (`$state`, `$derived`, `$effect`, `$props`, `$bindable`, `$inspect`) inside plain `.js/.mjs/.ts` files (pinned by `svelte-safety-guards.rule.test.ts`).
- **Form validation**: all fields need HTML5 attributes (`maxlength`, `required`, `type`) + JS validation via `$lib/validation.ts`. Limits documented with source (RFC, DB column, config).
- **Voice**: sentence case; verb-first buttons; act-then-undo toasts (not confirm dialogs) for reversible actions; dialogs only for irreversible admin actions with concrete consequence copy; no emoji in chrome; 24h clock.
- **Admin RBAC**: never rely on hiding a UI element as the security boundary. The gateway enforces permissions; the SPA merely avoids showing unauthorized options.
- **Keep `package-lock.json` consistent** with dependency changes; include it in a commit only when the user requests committing.

### Architecture review (2026-06-19) — decisions & deferred candidates

A `/improve-codebase-architecture` pass over `src/` produced two action plans and three deferral ADRs. Recorded here so future work + reviews don't re-derive them:

- **Push transport** uses the shared `lib/jmap/websocket.ts` hub. Member listeners can register immediately. The socket opens after a successful JMAP session, so Terms or risk remediation can finish without repeated connection attempts. Guest transport follows the guest identity. Logout clears subscriptions and pending retries. Phases 1-4 (D2) then wired the **Task** (full chain — `notify_task_state` push-only seam + `JMAPStateTokens.Task` + `classifyBatch` task branch + `TasksApp` consumer) and **Contact** (consumer-only — producer `notify_contact_state` was already live) reactivity end-to-end. Replaced the historic single-callback singleton (`if (ws) return` dropped the 2nd `connect()` callback); the inbox↔calendar drop it fixed was **latent**, not a live two-pane bug (the split-view dock is unwired — see CONTEXT.md → _Latent vs live defect_).
- **Quarantine preview containment.** Both pages share the client sanitization, empty sandbox and resource CSP in [Quarantine decisions](#quarantine-decisions). The admin source view renders original bytes as escaped text. Keep this separate from the reading pane’s opt-in image controls. See `CONTEXT.md` under Layered containment for untrusted HTML.
- **Deferred (ADRs, with triggers):** client JMAP **sync-ledger** → [ARCH-008](../docs/adr/ARCH-008-defer-client-jmap-sync-ledger.md) (full-reload-on-token is the sound baseline; revisit only after the hub + Task/Contact consumers create real debounce duplication). PIM **collection-store factory** → [ARCH-009](../docs/adr/ARCH-009-no-pim-collection-store-factory.md) (measured ~12 identical lines, not ~70% — per-app save/form is intrinsic divergence). **App registry** → [ARCH-010](../docs/adr/ARCH-010-defer-app-registry.md) (`navConfig.ts` already owns the nav seam; the dock dimension is unwired; `AppId` frozen at 4). ARCH-010 also banks one ready cleanup: delete the dead `labelEn`/`labelZh` from `navConfig.ts`.

---

## 6. Verification

```bash
# Verification catalog: select affected code lanes, preserving required CI/evidence.
# Pure documentation moves use content/link/budget checks, not this whole block.
cd webmail
npm run check    # 0 errors, 0 warnings
npm run lint     # ESLint flat config for TypeScript/Svelte; 0 warnings
npm run lint:css # Stylelint standard CSS + Svelte styles; 0 errors/warnings
npm run build    # clean build in build/
npm run test:coverage # Vitest unit tests + measured no-regression thresholds
```

The Svelte checker and ESLint each use a 6 GiB Node old-space limit for the
full project. Their watch and fix commands use the same limits.

ESLint uses `eslint.config.mjs` (with frozen baselines in `eslint-ratchets.mjs`)
with TypeScript and Svelte's recommended AST rules plus `#708` C1 quality gates:
`@typescript-eslint/no-unused-vars` (`^_` prefix allowed), `svelte/no-unused-svelte-ignore`,
exact-occurrence multiset ratchets (`setjoin-ratchet/require-each-key` and
`setjoin-ratchet/prefer-svelte-reactivity`, which also fail on missing/renamed
baselined files), and type-aware `@typescript-eslint/no-floating-promises` and
`@typescript-eslint/no-misused-promises` across `src/**/*.ts`, `e2e/**/*.ts`,
and `rehearsal/**/*.ts` (via `projectService`, `e2e/tsconfig.json`, and `rehearsal/tsconfig.json`). Custom
ESLint rules wrapping `context.report` must derive the child context via
`Object.create(context, { report: ... })` (ESLint 9+ freezes `context.report`
non-configurable, so `Proxy` throws `TypeError`), and virtual `lintText` filenames in
rule selftests must stay within `allowDefaultProject`'s 8-file cap. Intentional
`{@html}` must be fed by
the existing sanitizer/escaping boundary and carry a narrow explanation; do not globally disable the rule.

Stylelint uses `stylelint.config.mjs`, extends the standard CSS and Svelte HTML
configs, recognizes Svelte's `:global()` pseudo-class, rejects unscoped or stale
disable comments, uses content-based caching, and accepts zero warnings. Use
`npm run lint:css:fix` only for the tool's mechanical safe fixes, then inspect
the diff and run the affected CSS/UI checks plus any required integration gates.

Webmail loading performance has one root entry point:

```bash
bash scripts/ci/verify-webmail-performance.sh --doctor
bash scripts/ci/verify-webmail-performance.sh          # deterministic quick gate
bash scripts/ci/verify-webmail-performance.sh diagnostic
bash scripts/ci/verify-webmail-performance.sh ci       # 5 samples + 1 warmup
bash scripts/ci/verify-webmail-performance.sh release  # 20 samples + 2 warmups
bash scripts/ci/verify-webmail-performance.sh hosts    # read-only host eligibility
bash scripts/ci/verify-webmail-performance.sh release --dry-run  # resolved plan, writes nothing
bash scripts/ci/verify-webmail-performance.sh rehearsal --prior-artifact <retained prior bundle>
```

The deterministic gate owns the build-bound Brotli budgets, compressed
sidecars, system-first CJK/physical shards, active-locale closure, worker cache
boundary/generations, and production Rust responder. Browser lanes run through
the [Rust gateway](e2e/scripts/start-test-stack.sh) and fixed mailbox corpus, retain exact cold/warm
product marks plus CacheStorage/network/screenshots, and fail on missing,
duplicate, malformed, skipped, failed, or flaky evidence. Each attempt gets a
unique database and immutable run directory; only a complete timing pass advances
`test-results/webmail-performance/latest.json`. The `rehearsal` lane is a
SEPARATE command from the timing run: it drives one browser session from the
actual retained prior signed artifact (`asset-ledger.v1.json` + `web/` bundle),
flips the live gateway to the candidate mid-session, proves the prior
acknowledged generation stays recoverable, and writes only its own
`rehearsal-receipt.v1.json` (`kind: rehearsal`) — never `latest.json`, never a
timing receipt, and never passable as the 20-sample run (or vice versa: the
timing modes reject `--prior-artifact`). Full recipes and the boundary
between local timing evidence and deployment rehearsal are in
`docs/guides/WEBMAIL_PERFORMANCE_VERIFICATION.md`.

The coverage command also writes `test-results/vitest.json`, and
`scripts/ci/report-changed-coverage.mjs` writes the enforced
changed-line result to `test-results/changed-coverage.json`; the repository gate
enforces 90% for normal paths and 95% for configured critical paths. The
2026-07-23 measured Webmail baseline is 83.20% statements, 70.00% branches,
82.67% functions, and 84.80% lines; `vite.config.js` explicitly includes every
`src/**/*.{js,ts,svelte}` production file and enforces 80/70/80/82 floors
respectively. Lowering a floor or narrowing that denominator requires explicit review under
`docs/standards/AI_ASSISTED_TESTING.md`.
The explicit `scripts/verify-all.sh browser` release lane writes separate
Playwright JSON reports for the live suite and static CSP suite, rejects missing,
skipped, failed, ambiguous, or flaky required cases, records the mutable suite's
explicit `E2E_SERVER` origin separately from the CSP suite's isolated static-build
loopback origin in `test-results/playwright-evidence.json`, and retains the Guest
terminal-lifecycle screenshots under `test-results/guest-e2e-evidence/`. The same
live suite also release-gates the deterministic Chinese mobile Guest activation
baseline in `e2e/guest-invite-accept-ui.spec.ts`; its screenshot and interaction
assertions catch wrapping, overflow, disabled-state, policy-copy, and click-path
regressions before an intentional baseline update can be accepted.

Token smoke test: `src/lib/theme/tokens.test.ts` — asserts `[data-theme="dark"]` block and `--focus-ring` exist, **and guards M8 cleanup**: `compat.css` absent, legacy Inter/JetBrains-Mono font files absent, no `backdrop-filter`/`blur()` in theme CSS. It also now **resolves tokens through their `var()` chains and asserts WCAG AA contrast**: `--text-caption`/`--text-secondary`/`--link-visited` ≥4.5:1 on page+card (light + dark), and `--text-tertiary` _below_ AA (documenting why caption exists); plus a **per-theme tag-palette completeness** check — every `--tag-{hue}-{bg,fg,dot}` resolves in BOTH themes (regression guard for the dark-mode missing-dot bug).

Spacing-token contract: `src/lib/components/ui/spacing-lint.test.ts` enforces **zero** non-hairline raw-px spacing across all UI primitives (`src/lib/components/ui/*.svelte`) and widens an exact-occurrence multiset ratchet (`spacing-lint-baseline.json`) across all other `src/**/*.svelte` components (`±1px` hairlines, `var(--token)` refs, and non-px units allowed). Legacy raw HTML `title` attributes are frozen under `setjoin-ratchet/no-raw-title-attr` in `eslint-ratchets.mjs` (WCAG-required `<iframe title=...>` and semantic component `title` props remain allowed).

Permanent regression guards (run after any UI change — all must return **zero**):

```bash
# Zero emoji-as-icons (i18n bundles excluded — CJK/native strings legitimately contain them):
grep -rPn '[\x{1F300}-\x{1F9FF}\x{2600}-\x{27BF}]' src/ --include="*.svelte" --include="*.ts" | grep -v 'i18n/'
# Zero legacy glass classes in markup:
grep -rn 'glass-pane\|glass-toolbar\|glass-popover\|glass-modal\|glass-dock' src/ --include="*.svelte"
# compat.css must not exist:
test ! -f src/lib/theme/compat.css
# No legacy-token hex fallbacks: `var(--something, #hex)` / `var(--x, rgba(...))` means the
# named token no longer exists and the surface is silently rendering off-design (the M9 trap —
# bridge-dependent surfaces fell back to these when compat.css was deleted). Must be zero:
grep -rnE 'var\(--[a-z0-9-]+,\s*(#[0-9a-fA-F]{3,8}|rgba?\()' src/ --include="*.svelte"
```

Token-fallback rule: never write `var(--token, <literal>)`. Either the token exists (use it bare) or it does not (the literal is a bug — pick the right setjoin token). Defaults belong in `theme/`, not at call sites.

For new or changed UI primitives: add Vitest tests covering variants, a11y attributes, and keyboard behavior in the matching `.test.ts` file alongside the component.

Visual parity: check at 360/768/1024/1440px widths, light + dark theme, EN + 中文, before considering a surface done.

---

## 7. Child DOX Index

- [`src/lib/api/erp/shared-types.ts`](src/lib/api/erp/shared-types.ts) provides the default-OFF ERP capability gate, validates company and tenant IDs against the canonical positive signed 64-bit decimal format used by `CompanyTx`, and builds the `X-Company-Id` header. It also redacts `ProblemDetails` to `status`, `code`, and `retryable`, clamps pagination limits and offsets, validates idempotency keys, and sanitizes export filenames.
- [`src/lib/erp/`](src/lib/erp/) — default-OFF ERP Stage 0 preview models ([ARCH-049](../docs/adr/ARCH-049-single-db-native-erp-companytx-and-jurisdiction-packs.md), [Stage 0 models](#erp-custom-field-lifecycle-t09); zero Odoo/LGPL assets).
- [Notes pages and sharing](#notes-sharing) covers the editor, page hierarchy and live access changes.
- [PdfSet signature preview](src/lib/components/erp/pdfset-sign/DOX.md) covers company grants, signing order, PDF evidence and revocation.

- `DESIGN.md` — the **design contract** for this area: ratifies the M0–M9 decisions (flat-over-glass, indigo-only accent `#4A50D0`, the 4px grid, IBM Plex Sans plus system-first CJK and physically sharded self-hosted Noto fallback, the dot+colour+icon status convention, the AA `--text-caption` rule, the documented inline-style exceptions, and the token-only contract extended to spacing). The "why" behind `src/lib/theme/`.
- [Browser evidence](e2e/DOX.md#same-revision-candidate-review) separates repeatability on one candidate from scheduled stability.
- [Office history verification](e2e/DOX.md#live-stack-gated-specs) covers cross-editor lock exclusion and recovery.
- [Browser checks](e2e/DOX.md) cover [All Mail](e2e/DOX.md#all-mail-924), [inbox navigation and drafts](e2e/DOX.md#inbox-and-draft-checks-902), [team actions](e2e/DOX.md#team-actions-901), [continuation documents](e2e/DOX.md#continuation-document), [calendar import receipts](e2e/DOX.md#calendar-import-receipts), [migration receipts](e2e/DOX.md#migration-receipts), [assessment and mailbox operations](e2e/DOX.md#assessment-and-mailbox-operations), isolated user sessions, [recipient downloads and two-client read synchronization](e2e/DOX.md#recipient-mail-and-read-synchronization), the admin route catalog, [personal and admin rule previews](e2e/DOX.md#the-rules-that-keep-the-suite-deterministic), approval workflows, live worker phases, [source discovery, first attempts and report counts](e2e/DOX.md#stack), [stack cleanup and self-tests](e2e/DOX.md#local-stack-checks), [static asset failure diagnostics](e2e/DOX.md#fail-closed-browser-guard--eslint-rules), [single-attempt onboarding](e2e/DOX.md#first-boot-onboarding), [merge queue and matrix timing](e2e/DOX.md#ci-posture--graduation-criteria), [offline nightly review](e2e/DOX.md#offline-nightly-review), [service-worker warm reloads](e2e/DOX.md#the-rules-that-keep-the-suite-deterministic), and gated evidence.
- [UI primitives](src/lib/components/ui/DOX.md) define keyboard regions, focus behavior, [input descriptions](src/lib/components/ui/DOX.md#forms) and dialog contrast during entry. Mail rows keep their independent controls inside the gridcell.
- `src/lib/components/ui/AGENTS.md` — the setjoin UI primitive library (`src/lib/components/ui/`): Button, IconButton, Input, Select, Checkbox, Switch, Radio, Textarea, Tag, Badge, Avatar, Card, Tabs, SidebarItem, Menu, Tooltip, Resizer, SplitPane, Dialog, ConfirmDestructive, Toast/toast service, Spinner, ListSkeleton, Progress, EmptyState, Pagination, DateTimePicker, Table, Slider, plus helper modules (avatarHash, tag colors, table sort, pagination math, splitMath, datetime utils, tooltipPosition, toasts service). Token-only styling, scoped styles, Vitest tests.
- `src/lib/components/mail/` — M3 mail-kit presentational components: `MailRow` (3-line row + hover action cluster), `MailSidebar` (7 fixed views + tag tree), `MessageList` (threaded/flat list shell), `ReadingPane` (toolbar + body + inline reply), `MessageCard` (one collapsible conversation card; owns body render + attachment preview dialog), `SenderCard` (sender people-pane popover). Built on M1 primitives; emit intent via callbacks; receive all data via props.
