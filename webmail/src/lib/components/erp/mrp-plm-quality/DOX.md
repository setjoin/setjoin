# Production release preview (#1979)

`MrpPlmQualityPreview.svelte` renders only with `enabled={true}`. With no other
props it uses the synthetic order and context in `sample.ts`. The preview has
no route, persistence, or network access.

Pass immutable `context` and `order` snapshots together. The context requires
a nonblank `reviewerId` from the simulation. Replacing either snapshot starts
a fresh review even if the record IDs match. Changes to Webmail identity,
session generation or impersonation also discard decisions before the DOM
updates, even with unchanged props. These stores only invalidate local choices.
The preview never emits reviewer or session information. Changing the locale
preserves the choices.

All timestamps are epoch milliseconds displayed in UTC. A release preview
requires approval of the matching ECO, a passing quality check for that order
and BOM revision, operational equipment, and maintenance due strictly after
the planned start.
Reset starts a new simulation. The optional synchronous `onPreview` receives
only the reviewed references once per completed simulation.

`gate.ts` checks visibility before showing details. Invalid reviewer IDs,
revocation, tenant or company mismatches, and broken references yield one
opaque unavailable state.
The simulated outcomes confer no authority. Under ARCH-049 the server owns
the authenticated CompanyTx, native approvals and durable release decisions.

`gate.test.ts` covers the pure validator. `MrpPlmQualityPreview.test.ts` covers
the UI, live announcements, locale changes, reviewer and company switches,
session changes, access loss and network isolation.
