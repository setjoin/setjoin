/// <reference types="node" />
import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync, existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join, relative } from 'node:path';

/**
 * Base-token contract lint ratchet (DESIGN_PATTERNS.md §1.1).
 *
 * Base palette tokens (`--gray-*`, `--indigo-*`) are private to `src/lib/theme/`.
 * All components, routes, styles, and runtime TypeScript modules outside the
 * theme layer must consume semantic tokens (`--surface-*`, `--text-*`,
 * `--border-*`, `--accent*`, `--danger-*`, `--control-track*`, etc.).
 *
 * Scope:
 * - Scans all `.svelte`, `.css`, and non-test `.ts` files under `src/`,
 *   excluding `src/lib/theme/` (the definition layer) and `*.test.ts` /
 *   `*.spec.ts` files (which contain negative assertions like `not.toContain`
 *   and unit tests asserting legacy defaults).
 * - Matches `var(--gray-*)` and `var(--indigo-*)` references.
 *
 * Ratchet semantics (mirrors `src/lib/components/ui/spacing-lint.test.ts`):
 * - Every file absent from `BASELINE` must have `0` base-token references.
 * - No file may exceed its recorded `BASELINE` count.
 * - If a legacy callsite reduces its count, `BASELINE` must be lowered to match
 *   (or the entry removed once it reaches 0) so baselines never drift upward.
 */

const themeDir = dirname(fileURLToPath(import.meta.url)); // src/lib/theme
const srcDir = join(themeDir, '../..'); // src

const BASE_TOKEN_RE = /var\(\s*--(gray|indigo)-[\w-]+/g;

function collectFiles(dir: string): string[] {
	const out: string[] = [];
	for (const ent of readdirSync(dir, { withFileTypes: true })) {
		const full = join(dir, ent.name);
		const rel = relative(srcDir, full).replace(/\\/g, '/');
		if (ent.isDirectory()) {
			if (rel === 'lib/theme') continue;
			out.push(...collectFiles(full));
		} else if (
			(ent.name.endsWith('.svelte') || ent.name.endsWith('.css') || ent.name.endsWith('.ts')) &&
			!ent.name.endsWith('.test.ts') &&
			!ent.name.endsWith('.spec.ts')
		) {
			out.push(rel);
		}
	}
	return out.sort();
}

function countBaseTokens(rel: string): number {
	const content = readFileSync(join(srcDir, rel), 'utf-8');
	const matches = content.match(BASE_TOKEN_RE);
	return matches ? matches.length : 0;
}

// Frozen legacy baseline outside src/lib/theme/.
// Entries may only move DOWN (or be deleted at 0), never up.
const BASELINE: Record<string, number> = {
	'app.css': 1,
	'lib/components/PimShell.svelte': 1,
	'lib/components/TasksApp.svelte': 1,
	'lib/components/admin/BreakGlassBanner.svelte': 3,
	'lib/components/admin/BreakGlassImpactCard.svelte': 4,
	'lib/components/admin/SignInTrace.svelte': 3,
	'lib/components/admin/identity/IdentityModelConsole.svelte': 4,
	'lib/components/ca/ImpactCard.svelte': 5,
	'lib/components/ca/PolicyTraceRow.svelte': 1,
	'lib/components/drive/BranchPanel.svelte': 1,
	'lib/components/drive/FileList.svelte': 1,
	'lib/components/drive/VersionDrawer.svelte': 1,
	'lib/components/mail/MailRow.svelte': 1,
	'lib/components/mail/MailSidebar.svelte': 1,
	'lib/components/mail/delivery/InboundTimeline.svelte': 3,
	'lib/components/meet/ParticipantTile.svelte': 1,
	'lib/components/ui/Avatar.svelte': 1,
	'lib/components/ui/Badge.svelte': 3,
	'lib/components/ui/Dialog.svelte': 1,
	'lib/components/ui/Pagination.svelte': 1,
	'lib/components/ui/Progress.svelte': 1,
	'lib/components/ui/Toast.svelte': 2,
	'lib/components/ui/avatarHash.ts': 1,
	'routes/admin/(access)/approvals/+page.svelte': 1,
	'routes/admin/(access)/chat-compliance/EDiscoveryPanel.svelte': 2,
	'routes/admin/(identity)/conditional-access/+page.svelte': 3,
	'routes/admin/(identity)/conditional-access/auth-strengths/+page.svelte': 3,
	'routes/admin/(identity)/conditional-access/coverage/+page.svelte': 4,
	'routes/admin/(identity)/conditional-access/named-locations/+page.svelte': 3,
	'routes/admin/(identity)/conditional-access/simulate/+page.svelte': 3,
	'routes/admin/(identity)/conditional-access/templates/+page.svelte': 3,
	'routes/admin/(identity)/conditional-access/why/+page.svelte': 3,
	'routes/admin/(identity)/device-lockdown/+page.svelte': 1,
	'routes/admin/(mail)/dmarc/+page.svelte': 1,
	'routes/admin/mam/devices/+page.svelte': 3,
	'routes/admin/mam/devices/[id]/+page.svelte': 6
};

const files = collectFiles(srcDir);

describe('base-token ratchet (no direct --gray-*/--indigo-* outside src/lib/theme/)', () => {
	it('discovers source files outside src/lib/theme/', () => {
		expect(files.length).toBeGreaterThan(50);
	});

	it('enforces frozen per-file baselines with zero new base-token reads', () => {
		const violations: string[] = [];
		for (const rel of files) {
			const count = countBaseTokens(rel);
			const baseline = BASELINE[rel] ?? 0;
			if (count > baseline) {
				violations.push(
					`${rel}: found ${count} base-token ref(s) > baseline ${baseline} — use semantic tokens from colors.css`
				);
			} else if (count < baseline) {
				violations.push(
					`${rel}: reduced base-token refs to ${count} (< baseline ${baseline}) — lower/remove its BASELINE entry to lock in the win`
				);
			}
		}
		expect(violations).toEqual([]);
	});

	it('every baseline entry maps to a real file on disk (no stale baselines)', () => {
		for (const rel of Object.keys(BASELINE)) {
			expect(existsSync(join(srcDir, rel)), `stale BASELINE entry: ${rel}`).toBe(true);
			expect(files, `BASELINE entry outside scanned scope: ${rel}`).toContain(rel);
		}
	});
});
