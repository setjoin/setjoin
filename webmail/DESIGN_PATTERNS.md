# setjoin webmail — interaction & pattern contracts (DESIGN_PATTERNS.md)

This document is the binding sibling to [`DESIGN.md`](DESIGN.md) for mid-level UI patterns under `webmail/`. Together, `DESIGN.md` and `DESIGN_PATTERNS.md` form Setjoin's **Design contract** across web, Electron desktop, Tauri mobile, and HarmonyOS ArkWeb ([ADR DES-013](../docs/adr/DES-013-setjoin-design-system-and-reference-authority.md)).

When any external **Reference spec** under [`docs/ref/design-systems/`](../docs/ref/design-systems/MANIFEST.md) conflicts with `DESIGN.md`, `DESIGN_PATTERNS.md`, or [`CONTEXT.md`](../CONTEXT.md), **Setjoin's contract always wins**.

---

## Domain Reference Map

| Domain | Primary Reference | Curated Local Specs |
|---|---|---|
| Token layering, contrast, focus & ARIA, filter chips, settings IA | **GitHub Primer** | [`primer/DESIGN_TOKENS_GUIDE.md`](../docs/ref/design-systems/primer/DESIGN_TOKENS_GUIDE.md), [`primer/bgColor.json5`](../docs/ref/design-systems/primer/bgColor.json5), [`primer/fgColor.json5`](../docs/ref/design-systems/primer/fgColor.json5), [`primer/borderColor.json5`](../docs/ref/design-systems/primer/borderColor.json5), [`primer/control.json5`](../docs/ref/design-systems/primer/control.json5), [`primer/focus-management.mdx`](../docs/ref/design-systems/primer/focus-management.mdx), [`primer/color-considerations.mdx`](../docs/ref/design-systems/primer/color-considerations.mdx), [`primer/accessibility-guidelines.mdx`](../docs/ref/design-systems/primer/accessibility-guidelines.mdx) |
| Workplace ergonomics: 3-pane collapse, `CommandBar`/`SplitButton`, `Drawer`, `Local presence`, `forced-colors` | **Microsoft Fluent 2** | [`fluent2/token-types.ts`](../docs/ref/design-systems/fluent2/token-types.ts), [`fluent2/highContrastColor.ts`](../docs/ref/design-systems/fluent2/highContrastColor.ts), [`fluent2/toolbar-spec.md`](../docs/ref/design-systems/fluent2/toolbar-spec.md), [`fluent2/drawer-spec.md`](../docs/ref/design-systems/fluent2/drawer-spec.md), [`fluent2/persona-spec.md`](../docs/ref/design-systems/fluent2/persona-spec.md), [`fluent2/badge-presence-spec.md`](../docs/ref/design-systems/fluent2/badge-presence-spec.md), [`fluent2/button-splitbutton-spec.md`](../docs/ref/design-systems/fluent2/button-splitbutton-spec.md) |
| Enterprise `DataTable`, batch-action toolbar, filter drawers, dense forms | **IBM Carbon** | [`carbon/data-table-usage.mdx`](../docs/ref/design-systems/carbon/data-table-usage.mdx), [`carbon/data-table-accessibility.mdx`](../docs/ref/design-systems/carbon/data-table-accessibility.mdx), [`carbon/filtering-pattern.mdx`](../docs/ref/design-systems/carbon/filtering-pattern.mdx), [`carbon/forms-pattern.mdx`](../docs/ref/design-systems/carbon/forms-pattern.mdx), [`carbon/dialog-pattern.mdx`](../docs/ref/design-systems/carbon/dialog-pattern.mdx) |
| UX writing & inline edit (optional/secondary) | **Atlassian Design System** | URL-cited only in [`docs/ref/design-systems/MANIFEST.md`](../docs/ref/design-systems/MANIFEST.md) |

---

## UI Vocabulary

| Term | Meaning in `webmail/` | Rule |
|---|---|---|
| **Base token** | Raw palette or scale step (`--gray-0 … --gray-950`, `--indigo-50 … --indigo-950`) | Private to `src/lib/theme/`; never read directly by components |
| **Semantic token** | Intent-named CSS custom property (`--surface-*`, `--text-*`, `--border-*`, `--accent*`, `--state-*`) | Public contract consumed by all `.svelte` files (and future additive plugin UI slots) |
| **Component token** | Property scoped to a single primitive's non-trivial geometry (e.g., `--switch-*`) | Allowed only when semantic tokens cannot express the geometry cleanly |
| **UI primitive** | Low-level Svelte 5 building block in `src/lib/components/ui/` exported via `$lib/components/ui` | Single source of truth; no feature route re-implements a primitive |
| **UI pattern** | Cross-app interaction & layout composition built from primitives (tables, drawers, command bars, 3-pane collapse) | Governed by this document |
| **Density** | Scan-spacing mode (`comfortable` default vs. `compact` via `[data-density="compact"]`) | Never overrides `≥44px` touch targets on coarse pointers or `≤767px` viewports |

---

## 1. Token Layering, State Matrix & `forced-colors` High-Contrast

*References: Primer `DESIGN_TOKENS_GUIDE.md`, `control.json5`, `color-considerations.mdx`; Fluent 2 `token-types.ts`, `highContrastColor.ts`.*

### 1.1 Two-tier token architecture & base-token ratchet
- **Base tokens (`--gray-*`, `--indigo-*`) are private to `src/lib/theme/`.** Components and routes must consume **Semantic tokens** only.
- **Frozen ratchet:** Existing direct reads of `--gray-*` / `--indigo-*` in `webmail/src/` (108 occurrences at contract adoption) must be frozen under a dedicated Vitest ratchet mirroring [`spacing-lint.test.ts`](src/lib/components/ui/spacing-lint.test.ts). Any *new* direct base-token reference outside `src/lib/theme/` must fail verification; baselines may only move downward as legacy callsites migrate to semantic tokens.
- **Plugin readiness:** Keeping the semantic layer strict allows Setjoin to expose a stable, versioned subset of semantic CSS custom properties additively when third-party UI contributions are admitted ([`docs/product-positioning.md`](../docs/product-positioning.md)).

### 1.2 Interactive state matrix
Every interactive primitive must define explicit tokens/behavior across all six states without introducing `transform: scale()` or blur:

| State | Surface / Border / Foreground Rule | Contrast / Focus Contract |
|---|---|---|
| **Rest** | `--surface-card` or transparent ghost; `--border-default` where bordered; `--text-primary` | Body/labels ≥ 4.5:1; UI borders/icons ≥ 3:1 |
| **Hover** | `--surface-hover` (or `--accent-hover` on primary solid, `--accent-subtle-hover` on subtle accent) | Transition `var(--duration-fast) var(--ease-out)` |
| **Pressed / Active** | Distinct pressed semantic tone (`--accent-active` on primary, darkened neutral/selected tint on secondary/ghost) | Color-state only — **no** press-scale transform (`DESIGN.md` §1) |
| **Selected** | `--surface-selected` (`--accent-subtle`) + `--accent-fg-on-subtle` + `--border-accent` or 2px `--accent` indicator | Must remain distinguishable without color alone where applicable (check, dot, indicator bar, `aria-selected`/`aria-current`) |
| **Focus** | `outline: none; box-shadow: var(--focus-ring)` | Outer ring ≥ 3:1 against surrounding surface (`DESIGN.md` §3); replaced by system `outline` in `forced-colors` |
| **Disabled** | Desaturated / `--text-disabled` / `--border-subtle`; `cursor: not-allowed` | Must apply the disabled-click/change guard pattern (`ui/AGENTS.md`); exempt from 4.5:1 only when genuinely inert |

### 1.3 OS `@media (forced-colors: active)` contract
Windows High Contrast / forced-colors strips custom `background-color` and `box-shadow` (including `--focus-ring`). Theme CSS and all UI primitives must preserve structure using CSS system color keywords (`Canvas`, `CanvasText`, `Highlight`, `HighlightText`, `ButtonFace`, `ButtonText`, `ButtonBorder`, `LinkText`, `GrayText`):

- **Focus rings:** Because `box-shadow` is suppressed in forced colors, `:focus-visible` must declare `@media (forced-colors: active) { outline: 2px solid Highlight; outline-offset: 2px; }` (or `CanvasText` where appropriate).
- **Borders & containers:** Cards, inputs, dialogs, drawers, menus, and toolbars must keep at least a `1px solid ButtonBorder` (or `CanvasText`) boundary so surfaces do not vanish when `background-color` collapses to `Canvas`.
- **Selected / checked states:** Use `Highlight` / `HighlightText` (with `forced-color-adjust: none` only where a tiny structural indicator like a slider thumb or dot needs explicit `Highlight` fill).
- **Disabled controls:** Map to `GrayText` for text and border.

---

## 2. Enterprise `DataTable`, Batch-Action Toolbar & Filter Bar/Drawer

*References: Carbon `data-table-usage.mdx`, `data-table-accessibility.mdx`, `filtering-pattern.mdx`, `forms-pattern.mdx`; Primer `accessibility-guidelines.mdx`, `focus-management.mdx`.*

### 2.1 Contextual batch-action toolbar replacement
- When `0` rows are selected, the table top bar renders utility controls (search/filter trigger, display/density options, primary action).
- When `≥ 1` row is selected, the top utility bar **swaps in place at identical height** (zero layout shift) into a contextual `--accent-subtle` batch-action bar:
  - Left: localized `"N selected"` counter (`aria-live="polite"`).
  - Right: contextual batch actions + explicit `Cancel` (clear selection) button.
- Pressing `Escape` inside the batch toolbar or clicking `Cancel` clears the selection and returns focus cleanly to the table header or originating checkbox.

### 2.2 Page-scoped select-all safety law
- Clicking the table header **select-all** checkbox selects **only the currently rendered/page rows** (setting `indeterminate = true` when partially selected).
- **Silent cross-page selection is banned.** Selecting across server pages or full query results requires an explicit secondary opt-in banner rendered directly beneath the batch bar (e.g., `"All 50 items on this page are selected. [Select all 1,283 matching items]"`).
- Destructive batch actions (`Delete`, `Revoke`, `Quarantine`, `Wipe`) must route through `Dialog` or `ConfirmDestructive` stating exact scope (page count vs. total matched count).

### 2.3 Structured filter bar & filter drawer
- **Inline filter bar:** Use dismissible Primer-style `Tag` filter chips (`key: value`) with an accessible remove button (`×`) and a `Clear all` action. Removing a chip must move focus to the next remaining chip, `Clear all`, or the filter input (never dropping focus to `<body>`, per `primer/focus-management.mdx`).
- **Multi-facet filter drawer:** Complex multi-category filters (Admin audit logs, Drive search, eDiscovery, Compliance) open in a right-anchored `Drawer` (Section 3.2) using Carbon's batch-filter pattern (`Apply filters` + `Reset`), showing an active filter count badge on the trigger button.
- **Live feedback:** Announce updated result counts politely via `aria-live="polite"`; initial/re-query loading uses `<ListSkeleton variant="table">`.

### 2.4 Keyboard & ARIA invariants
- Sortable headers remain native `<button>` elements with `aria-sort="ascending" | "descending" | "none"` (`Table.svelte` / `table.ts`).
- Every row selection checkbox carries a unique accessible name referencing the row's primary identifier (`aria-label`).
- Horizontally scrollable table wrappers with overflow must remain keyboard-scrollable (`tabindex="0"` + `role="region"` + `aria-label`).

---

## 3. Workplace Shell, 3-Pane Collapse, `CommandBar`/`SplitButton`, `Drawer` vs. `Dialog`, and `Local presence`

*References: Fluent 2 `toolbar-spec.md`, `drawer-spec.md`, `persona-spec.md`, `badge-presence-spec.md`, `button-splitbutton-spec.md`; Carbon `dialog-pattern.mdx`; Primer `focus-management.mdx`.*

### 3.1 Three-tier responsive viewport contract
Applies uniformly across web, Electron desktop, Tauri mobile, and HarmonyOS ArkWeb:

| Tier | Width | Shell & Pane Behavior | `Drawer` Behavior | Touch Floor |
|---|---|---|---|---|
| **Wide** | `≥ 1280px` | Persistent app rail + persistent folder/channel sidebar + list/main + reading/detail pane (`SplitPane`) | Right-anchored inline (pushes main) or overlay (`360px` / `480px`) | Desktop density (`--row-height`) unless `pointer: coarse` |
| **Medium** | `768px–1279px` | Persistent app rail + collapsible overlay sidebar + main/split pane | Always overlays from right edge with focus/Escape handling | Desktop density unless `pointer: coarse` |
| **Compact / Mobile** | `≤ 767px` | Single-pane push navigation + compact top/bottom chrome | Full-width / full-sheet modal overlay (`100vw`) | Mandatory `≥ 44px` interactive targets (`global.css`) |

### 3.2 `Drawer` vs. `Dialog` hard boundary
Feature apps must not build ad-hoc slide-over panels (existing `VersionDrawer.svelte` and `BranchPanel.svelte` are queued for migration to the shared `Drawer` primitive):

- **Use `Drawer` (`360px` compact / `480px` wide; full-sheet `≤ 767px`, right-anchored)** for:
  - Contextual item inspection, metadata/properties, file version history, branch details, thread info, and multi-facet filter builders where retaining visual context with the underlying list or canvas helps the user.
  - Supports `inline` (non-blocking push on Wide tier) and `overlay` (light-dismiss or modal scrim on Medium/Compact).
- **Use `Dialog` / `ConfirmDestructive`** strictly for:
  - Modal interruptions requiring explicit completion or cancellation before returning to the parent task (destructive confirmations, typed-confirm operations, break-glass prompts, short focused creation forms).
- **Shared stack ownership:** Every overlay `Drawer`, `Dialog`, and `Menu` registers with one focus-stack manager so `Escape` closes only the topmost layer and focus restores to the opening trigger on close.

### 3.3 `CommandBar` & `SplitButton` anatomy
- **`CommandBar` (`role="toolbar"`):** Single `Tab` stop into the toolbar; `ArrowLeft`/`ArrowRight` (with optional `Home`/`End`) rove focus across items (`Button`, `IconButton`, `SplitButton`, dividers). On narrower panes, lower-priority commands collapse deterministically into a trailing `...` overflow `Menu`. Maximum **one** `variant="primary"` button per visible view (`ui/AGENTS.md`).
- **`SplitButton`:** Combines a primary action `<button>` and an attached chevron menu trigger `<button>` sharing `--control-height*`, seamless internal `1px` divider, and independent `--focus-ring` / `aria-expanded` / `aria-haspopup="menu"` semantics (used for Reply/Reply All, Send/Schedule Send, New/Templates, Save/Export).

### 3.4 `Local presence` contract & federation boundary
- **Five states (intra-org only):**
  1. `available` — `--success-solid` + solid check/circle glyph
  2. `busy` — `--danger-solid` + solid filled circle / horizontal bar
  3. `dnd` (Do Not Disturb) — `--danger-solid` + minus bar glyph
  4. `away` — `--warning-solid` + clock/diagonal notch glyph
  5. `offline` — `--border-strong` / neutral + hollow ring glyph
- **Never color alone (`DESIGN.md` §6):** Every presence badge pairs semantic color with a distinct geometric shape/glyph plus a localized screen-reader status description on the parent persona/avatar control (the badge element itself is `aria-hidden="true"` and non-focusable, per `fluent2/badge-presence-spec.md`).
- **Hard federation-safety invariant (`CONTEXT.md`):** `Local presence` applies **strictly** to same-organization users on intra-org Directory, local Chat, and Meet surfaces. On **Federated DMs**, **Federated rooms**, and **external email identities**, presence badges must be **structurally omitted** — never rendered as `offline` or `unknown`. Cross-org room activity remains non-attributed **federated typing** only.

---

## 4. Expanded Density Rhythm (`comfortable` / `compact` / coarse-pointer)

*References: [`global.css`](src/lib/theme/global.css), [`apply.ts`](src/lib/theme/apply.ts), Fluent 2 density sizing.*

- **`comfortable` (default):** `--row-height: 36px`, `SidebarItem` height `30px`, standard card/table cell padding.
- **`compact` (`[data-density="compact"]`):** Scoped to dense scanning surfaces on fine-pointer desktop:
  - `--row-height: 30px` (list rows, mail message rows, file rows, table rows)
  - Desktop `SidebarItem` height: `30px → 26px`
  - Tightened table cell vertical padding and list-item vertical rhythm
- **Form-control floor:** `Button`, `Input`, `Select`, and `Textarea` remain at `--control-height: 32px` default (and `lg = 40px` for hero/login forms) so compact scan density never cramps form editing.
- **Coarse-pointer & mobile override:** `@media (pointer: coarse)` and `@media (max-width: 767px)` **always** override compact density to guarantee the `≥ 44px` interactive hit-target floor (`global.css`).

---

## 5. Implementation Status

All contracts defined in this document are implemented under Spec `#732` (`#733`–`#740`):

1. **Completed (`#733`):** Base-token Vitest ratchet (`base-token-ratchet.test.ts`) over legacy `--gray-*`/`--indigo-*` sites + complete semantic interactive state tokens (`colors.css`, `tokens.test.ts`).
2. **Completed (`#734`):** Global `@media (forced-colors: active)` rules (`forced-colors.css`, `forced-colors.test.ts`) and per-primitive forced-colors rules across all UI primitives plus Playwright forced-colors axe-core checks (`a11y.spec.ts`, `design-system-patterns.spec.ts`).
3. **Completed (`#735`):** Expanded `[data-density="compact"]` tokens/rules (`spacing.css`, `global.css`, `SidebarItem`, `Table`, `FileList`) preserving `32px` form controls and `>=44px` mobile/coarse-pointer touch targets.
4. **Completed (`#736`):** Shared `Drawer` primitive (`src/lib/components/ui/Drawer.svelte`), 3-tier shell breakpoints (`1280px` / `768–1279px` / `<=767px`), and migration of Drive's `VersionDrawer.svelte` and `BranchPanel.svelte`.
5. **Completed (`#737`, `#738`):** `Table` multi-select, zero-shift contextual batch-action toolbar, page-scoped select-all safety with opt-in cross-page banner (`admin/(access)/user-risk`), plus `FilterBar` chips and multi-facet `FilterDrawer` (`admin/(logs)/threats`).
6. **Completed (`#739`):** `CommandBar` and `SplitButton` primitives in `src/lib/components/ui/`, adopted in `ReadingPane.svelte` and `MessageCard.svelte`.
7. **Completed (`#740`):** Intra-org `Local presence` badge (`PresenceBadge.svelte`, `presence.ts`) on `Avatar` and Directory/Chat/Meet surfaces with fail-closed structural federation/external omission guards.
