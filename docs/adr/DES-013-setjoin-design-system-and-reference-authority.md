# ADR: DES-013 — Setjoin Design System and Domain-Scoped Reference Authority

**Status:** Accepted
**Date:** 2026-12-03
**Scope:** `webmail/` (the single shared UI across web and Electron desktop; native mobile shells deferred pre-GA per ARCH-042 / #336)

## Context

Setjoin has already delivered the M0–M9 flat/indigo design contract ([`webmail/DESIGN.md`](../../webmail/DESIGN.md)) and an M1 primitive library (`webmail/src/lib/components/ui/`) covering ~28 tested Svelte 5 runes primitives across 317 `.svelte` components, backed by 535 unit/component tests and 69 Playwright E2E specs. The existing foundation includes automated WCAG AA contrast guards (`tokens.test.ts`), a spacing-token ratchet (`spacing-lint.test.ts`), and zero-CDN self-hosted IBM Plex Sans/Mono + physically sharded CJK fallback typography.

As Setjoin closes mid-level workplace pattern gaps (enterprise data tables and batch actions, shared drawers, command bars, `forced-colors` high contrast, density rhythm, and clean token separation ahead of future third-party plugin UI contributions per [`docs/product-positioning.md`](../product-positioning.md)), the team evaluated whether to adopt an external design system wholesale (`Microsoft Fluent 2`, `Material 3`, `IBM Carbon`, `GitHub Primer`, or `Atlassian Design System`) or retain Setjoin's own system and formalize external specs strictly as references.

## Decision

1. **Retain Setjoin's flat/indigo language and Svelte 5 primitive library.** Setjoin keeps its flat, border-first, single indigo accent (`#4A50D0`), zero-blur aesthetic (`webmail/DESIGN.md`) and native Svelte 5 runes primitives (`webmail/src/lib/components/ui/`). External UI component libraries or visual themes are **not** adopted.
2. **Adopt a non-overlapping 3-system Reference spec map.** Curated, license-attributed extracts live under `docs/ref/design-systems/` (`docs/ref/design-systems/MANIFEST.md`), scoped strictly by domain:
   - **GitHub Primer** (MIT) — semantic token layering, accessibility/ARIA specs, filter/token-search bars, settings & permissions IA.
   - **Microsoft Fluent 2** (MIT) — workplace ergonomics (3-pane responsive collapse, command bars & split buttons, `Drawer` anatomy, `Local presence`, OS `forced-colors` high-contrast).
   - **IBM Carbon** (Apache-2.0) — Admin Console & data-heavy patterns (`DataTable`, contextual batch-action toolbars, filter drawers, dense enterprise forms).
   - **Atlassian Design System** — optional/secondary URL-cited reference only (UX writing & inline editing; no vendored HTML).
   - **Material 3** — explicitly excluded.
3. **Design contract always wins conflicts.** Setjoin's **Design contract** (`webmail/DESIGN.md` and `webmail/DESIGN_PATTERNS.md`) is the sole binding authority. External files under `docs/ref/design-systems/` are informative **Reference specs** only and never override Setjoin's visual, token, contrast, or federation contracts.
4. **Enforce 2-tier token layering with a base-token ratchet.** Base scales (`--gray-*`, `--indigo-*`) are private to `webmail/src/lib/theme/`; components consume Semantic tokens (`--surface-*`, `--text-*`, `--border-*`, `--accent*`, `--state-*`) only, with rare geometry-only component tokens (such as `--switch-*`). The 108 existing direct base-token references in `webmail/src/` are governed by a frozen ratchet so no new base-token leakage enters while keeping the semantic layer clean for future additive plugin UI exposure.
5. **Enforce intra-org federation safety on `Local presence`.** Presence patterns adapted from Fluent 2 apply strictly to same-organization users (`available`, `busy`, `dnd`, `away`, `offline`, always pairing color with shape/glyph) and must be structurally omitted (never rendered as "offline" or "unknown") on Federated DMs, Federated rooms, and external email identities (`CONTEXT.md`).

## Consequences

- Engineers and AI agents must consult `webmail/DESIGN.md` and `webmail/DESIGN_PATTERNS.md` first and treat `docs/ref/design-systems/` solely as pattern/a11y reference material.
- Any future proposal to relax `DESIGN.md` §1 (e.g., adopting Mica/blur or Fluent-style layered card elevation shadows) or to introduce an external JS/CSS component runtime requires an explicit superseding ADR and updates to `tokens.test.ts`.
- Pattern contracts codified in `webmail/DESIGN_PATTERNS.md` (base-token ratchet, global `forced-colors`, `DataTable` batch toolbar + page-scoped select-all, shared `Drawer`, `CommandBar`/`SplitButton`, `Local presence`, expanded `compact` density) are implemented incrementally via scoped follow-up PRs without reopening visual identity.

## Alternatives rejected

- **Microsoft Fluent 2 wholesale:** React-first (`@fluentui/react-components` v9); `@fluentui/web-components` lags behind, leaving 317 Svelte files to rewrite without gaining Microsoft's maintained library. Its 400+ verbose tokens, Segoe UI Variable / Mica assumptions, and unmistakable Microsoft branding conflict with Setjoin's self-hosted, provider-neutral workplace identity.
- **GitHub Primer wholesale:** React-first (`@primer/react`) and carries a developer-tool identity if copied verbatim, though its flat/border-first token architecture aligns closely with Setjoin and serves as our primary token/a11y reference.
- **IBM Carbon wholesale:** Sharp 0px brutalist aesthetic feels overly stark for daily Mail, Chat, Calendar, and Meet surfaces, and Svelte community wrappers lag native Svelte 5 runes — though its data-table and enterprise form ergonomics remain our primary Admin reference.
- **Atlassian Design System wholesale:** Heavy, React-coupled (`@atlaskit/*`), and strongly branded around Jira/Confluence conventions.
- **Material 3 wholesale:** Spacious, pill-heavy, touch-first tonal elevation sacrifices scanability in dense 3-pane desktop mail and enterprise tables.
