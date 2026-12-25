# ADR: ARCH-047 — Meet Semantic Recording, Reference Lab Matrix, and Qualification Boundaries

- **Status:** Accepted product architecture direction (default-OFF for all new optional workloads)
- **Date:** 2026-12-25
- **Authority:** Domain-modeling grill session (`Refs #948`); preserves [ARCH-041](ARCH-041-pre-ga-zero-legacy-and-admin-surface-switches.md), [ARCH-042](ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md), [ARCH-033](ARCH-033-durable-workqueue-wakeup-bells-and-blob-mark-sweep-gc.md), and [DES-011](DES-011-sfu-peripheral-reducers-are-authority.md)

## Context

Meet currently carries fragmented feature toggles in [`server/crates/schema/src/feature_registry.rs`](../../server/crates/schema/src/feature_registry.rs) (`feature.meet`, `feature.meet_breakouts`, `feature.meet_captions`, `feature.meet_document_presentation`, `feature.meet_local_recording`, `feature.meet_recording`, `feature.meet_semantic_recording`) alongside ongoing M3/M4/M5 work and B2 MP4 Egress. Meanwhile, engineering validation of Exchange interoperability cannot stay blocked indefinitely on external customer lab access, and Core GA stabilization must stay cleanly decoupled from default-OFF Nine-Apps execution (native Office, Notes, Meet extensions, and post-GA explorations).

## Decision

1. **Meet recording, low-bandwidth Document Presentation, switch consolidation, and shared `WorkQueue`.**
   - Retain M3 **Document Presentation** (bandwidth-saving page/annotation sync) and M4 `.sjrec` **Semantic Recording** alongside B2 MP4 Egress so document-presented meetings remain faithfully recordable.
   - Freeze further expansion of M5 client-side local-capture leases.
   - Collapse Meet's fragmented toggles into deployment-level switches (`feature.meet`, `feature.meet_recording`), keeping `meet.guest_access` as the separate security-boundary policy switch where needed.
   - New asynchronous side-effect queues across **all** domains converge on the durable `WorkQueue` (`public.work_items` and `public.work_dead_letters`, introduced in historical `V290`; [ARCH-033](ARCH-033-durable-workqueue-wakeup-bells-and-blob-mark-sweep-gc.md)) instead of inventing new per-domain `*_operations` or `*_outbox` tables.

2. **Lock an Exchange-first `Reference Lab Qualification` matrix.**
   - Validate interoperability against this exact controlled lab matrix instead of blocking engineering on external customer environments:
     - **Windows Server 2019**
     - **Exchange Server 2019**
     - **Outlook 2024 LTSC (Windows)**
     - **Outlook for Android**
     - **Outlook for iOS**
     - Plus one **non-blocking compatibility probe for Apple iOS Mail**
   - Label outcomes honestly as **Reference Lab Qualification**, never customer production sign-off. Customer gates ([`#1`](https://github.com/setjoin/setjoin/issues/1) / [`#2`](https://github.com/setjoin/setjoin/issues/2)) remain distinct requirements once real customer data exists.

3. **Separate Core GA from Nine-Apps execution boundaries.**
   - **Core GA** stays strictly decoupled from default-OFF Nine-Apps work: `V001` baseline re-collapse ([`#756`](https://github.com/setjoin/setjoin/issues/756) / [`#803`](https://github.com/setjoin/setjoin/issues/803)) follows [`#893`](https://github.com/setjoin/setjoin/issues/893)–[`#913`](https://github.com/setjoin/setjoin/issues/913), [`#768`](https://github.com/setjoin/setjoin/issues/768) / [`#770`](https://github.com/setjoin/setjoin/issues/770), and [ARCH-044](ARCH-044-unified-mailbox-primitive-and-orthogonal-policies.md) / [ARCH-045](ARCH-045-single-authority-tasks-notes-and-directory-groups.md) cleanup. Nightly CI gate [`#707`](https://github.com/setjoin/setjoin/issues/707) retains its 7-night zero-flake, ≤35 min requirement.
   - **Native Office first-wave scope** (default OFF):
     - **Excel (`O1`):** execute all 38 first-wave tickets (`C03`–`C09` + `X01`–`X29`) using pure-Rust math and the existing `num-complex` dependency (zero third-party formula engine crates; strict mathematical verification).
     - **PowerPoint (`O2`):** complete all transitions and animations.
     - **Word (`O3`):** complete layout/PDF (`B03` / `B05`–`B08`), then mail-merge approval/delivery (`B10`–`B12`).
   - **Priority:** `P02` native Office handoff is prioritized ahead of or in parallel with `E01` Notes (zero-DDL if Drive branch/lock tables suffice per [ARCH-046](ARCH-046-drive-office-branches-and-post-ga-git-spaces.md)).
   - **Held / deferred / pre-triaged items:** Teams `G02` ([`#1043`](https://github.com/setjoin/setjoin/issues/1043)) remains Stage-0 held; Access ([`#953`](https://github.com/setjoin/setjoin/issues/953) / [`#970`](https://github.com/setjoin/setjoin/issues/970)) remains deferred; `J01`–`J03` ([`#1010`](https://github.com/setjoin/setjoin/issues/1010)–[`#1012`](https://github.com/setjoin/setjoin/issues/1012)) are pre-triaged before owner sign-off.

4. **No supersession of Core GA or switch-default policy.**
   - This ADR supersedes **neither** [ARCH-042](ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md)'s Core GA boundary **nor** [ARCH-041](ARCH-041-pre-ga-zero-legacy-and-admin-surface-switches.md)'s default-OFF switch policy. Every newly implemented Office, Meet, or Notes capability stays default `OFF` pending a separate rollout approval.

## Relationship to prior ADRs

- **[ARCH-033](ARCH-033-durable-workqueue-wakeup-bells-and-blob-mark-sweep-gc.md):** Note exact schema naming — the durable `WorkQueue` concept is implemented as `public.work_items` and `public.work_dead_letters` (there is no `work_queue` table).
- **[ARCH-041](ARCH-041-pre-ga-zero-legacy-and-admin-surface-switches.md) / [ARCH-042](ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md):** Fully preserved; Core GA release scope, default-OFF optional workloads, and release-maturity honesty rules ([`release-maturity-and-first-ga-boundary.md`](../design/release-maturity-and-first-ga-boundary.md)) remain binding.
- **[DES-011](DES-011-sfu-peripheral-reducers-are-authority.md):** Preserved; reducers remain sole authority for recording consent, state transitions, and eviction regardless of whether capture uses MP4 Egress or `.sjrec` Semantic Recording.

## Consequences

- Meet engineering avoids maintaining fragmented sub-feature toggles and stops expanding fragile client-side local-capture leases.
- New async work across Mail, Drive, Office, Meet, and Notes shares one DLQ, retry, and `mailctl` operational model (`work_items` / `work_dead_letters`).
- Interoperability progress is no longer blocked waiting for external customer lab provisioning, while marketing and release claims keep Reference Lab evidence sharply separated from customer Exchange Replacement sign-off.
