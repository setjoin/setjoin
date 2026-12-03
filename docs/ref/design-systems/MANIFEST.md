# Design Systems Reference Manifest

> Curated, license-attributed external reference specs for Setjoin's UI layer.
> **Authority rule:** Every file under `docs/ref/design-systems/` is an informative **Reference spec** only. Setjoin's **Design contract** ([`webmail/DESIGN.md`](../../../webmail/DESIGN.md) and [`webmail/DESIGN_PATTERNS.md`](../../../webmail/DESIGN_PATTERNS.md)) always wins conflicts, per [ADR DES-013](../../adr/DES-013-setjoin-design-system-and-reference-authority.md).

---

## Domain Ownership Map

| System | Assigned Setjoin Reference Domain | Included Here |
|---|---|---|
| **GitHub Primer** | Semantic token layering, accessibility/ARIA specs, filter/token-search bars, settings & permissions IA | Curated MIT extracts (`primer/`) |
| **Microsoft Fluent 2** | Workplace ergonomics: 3-pane collapse, command bars & split buttons, `Drawer` anatomy, `Local presence`, OS `forced-colors` high-contrast | Curated MIT extracts (`fluent2/`) |
| **IBM Carbon** | Admin Console & data-heavy patterns: `DataTable`, contextual batch-action toolbars, filter drawers, dense enterprise forms | Curated Apache-2.0 extracts (`carbon/`) |
| **Atlassian Design System** | Optional/secondary UX writing & inline-edit reference only | URL-cited only (no scraped HTML): `https://atlassian.design/content/writing-guidelines`, `https://atlassian.design/components/inline-edit/usage` |
| **Material 3** | Excluded — mobile-first pill/tonal geometry is a poor fit for dense desktop workplace surfaces | Not included |

---

## Vendored File Inventory

Fetched: `2026-12-03`

| Local Path | Upstream Repo | Pinned Commit SHA | Upstream Path | License | Lines |
|---|---|---|---|---|---|
| `primer/DESIGN_TOKENS_GUIDE.md` | `primer/primitives` | `47736486bf67b2a14ba1ada61fa0f57af29bb875` | `DESIGN_TOKENS_GUIDE.md` | MIT | 217 |
| `primer/bgColor.json5` | `primer/primitives` | `47736486bf67b2a14ba1ada61fa0f57af29bb875` | `src/tokens/functional/color/bgColor.json5` | MIT | 935 |
| `primer/fgColor.json5` | `primer/primitives` | `47736486bf67b2a14ba1ada61fa0f57af29bb875` | `src/tokens/functional/color/fgColor.json5` | MIT | 523 |
| `primer/borderColor.json5` | `primer/primitives` | `47736486bf67b2a14ba1ada61fa0f57af29bb875` | `src/tokens/functional/color/borderColor.json5` | MIT | 1115 |
| `primer/control.json5` | `primer/primitives` | `47736486bf67b2a14ba1ada61fa0f57af29bb875` | `src/tokens/functional/color/control.json5` | MIT | 1500 |
| `primer/focus-management.mdx` | `primer/design` | `87f799f202ec95df15c99f473c9c0c803da8e6b3` | `content/guides/accessibility/focus-management.mdx` | MIT | 81 |
| `primer/color-considerations.mdx` | `primer/design` | `87f799f202ec95df15c99f473c9c0c803da8e6b3` | `content/guides/accessibility/color-considerations.mdx` | MIT | 332 |
| `primer/accessibility-guidelines.mdx` | `primer/design` | `87f799f202ec95df15c99f473c9c0c803da8e6b3` | `content/guides/accessibility/guidelines.mdx` | MIT | 189 |
| `fluent2/token-types.ts` | `microsoft/fluentui` | `ed14e31223dbc72bc0daba1a84bd8afbdf472134` | `packages/tokens/src/types.ts` | MIT | 817 |
| `fluent2/highContrastColor.ts` | `microsoft/fluentui` | `ed14e31223dbc72bc0daba1a84bd8afbdf472134` | `packages/tokens/src/alias/highContrastColor.ts` | MIT | 202 |
| `fluent2/toolbar-spec.md` | `microsoft/fluentui` | `ed14e31223dbc72bc0daba1a84bd8afbdf472134` | `packages/react-components/react-toolbar/library/docs/Spec.md` | MIT | 140 |
| `fluent2/drawer-spec.md` | `microsoft/fluentui` | `ed14e31223dbc72bc0daba1a84bd8afbdf472134` | `packages/react-components/react-drawer/library/docs/Spec.md` | MIT | 289 |
| `fluent2/persona-spec.md` | `microsoft/fluentui` | `ed14e31223dbc72bc0daba1a84bd8afbdf472134` | `packages/react-components/react-persona/library/docs/Spec.md` | MIT | 155 |
| `fluent2/badge-presence-spec.md` | `microsoft/fluentui` | `ed14e31223dbc72bc0daba1a84bd8afbdf472134` | `packages/react-components/react-badge/library/docs/Spec.md` | MIT | 94 |
| `fluent2/button-splitbutton-spec.md` | `microsoft/fluentui` | `ed14e31223dbc72bc0daba1a84bd8afbdf472134` | `packages/react-components/react-button/library/docs/SPEC.md` | MIT | 179 |
| `carbon/data-table-usage.mdx` | `carbon-design-system/carbon-website` | `5e9cd1da43c32d3d3b991dc947b427f674da61a8` | `src/pages/components/data-table/usage.mdx` | Apache-2.0 | 761 |
| `carbon/data-table-accessibility.mdx` | `carbon-design-system/carbon-website` | `5e9cd1da43c32d3d3b991dc947b427f674da61a8` | `src/pages/components/data-table/accessibility.mdx` | Apache-2.0 | 110 |
| `carbon/filtering-pattern.mdx` | `carbon-design-system/carbon-website` | `5e9cd1da43c32d3d3b991dc947b427f674da61a8` | `src/pages/patterns/filtering/index.mdx` | Apache-2.0 | 233 |
| `carbon/forms-pattern.mdx` | `carbon-design-system/carbon-website` | `5e9cd1da43c32d3d3b991dc947b427f674da61a8` | `src/pages/patterns/forms-pattern/index.mdx` | Apache-2.0 | 964 |
| `carbon/dialog-pattern.mdx` | `carbon-design-system/carbon-website` | `5e9cd1da43c32d3d3b991dc947b427f674da61a8` | `src/pages/patterns/dialog-pattern/index.mdx` | Apache-2.0 | 594 |
