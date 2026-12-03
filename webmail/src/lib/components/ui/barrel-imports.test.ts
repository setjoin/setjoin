/// <reference types="node" />
import { describe, it, expect } from 'vitest';
import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const uiDir = dirname(fileURLToPath(import.meta.url));
const srcDir = join(uiDir, '..', '..', '..');

function walk(dir: string): string[] {
	const out: string[] = [];
	for (const entry of readdirSync(dir, { withFileTypes: true })) {
		const full = join(dir, entry.name);
		if (entry.isDirectory()) {
			out.push(...walk(full));
		} else if (/\.(svelte|ts)$/.test(entry.name)) {
			out.push(full);
		}
	}
	return out;
}

const DIRECT_UI_IMPORT = /\bfrom\s+['"]\$lib\/components\/ui\/[^'"]+['"]/g;

// Downward-only baseline of legacy production direct imports into $lib/components/ui/*.
// New production code must import from the `$lib/components/ui` barrel (`index.ts`).
const LEGACY_DIRECT_IMPORT_BASELINE: Record<string, number> = {
	'lib/admin/adminUsers.ts': 1,
	'lib/components/BiometricUnlock.svelte': 4,
	'lib/components/OfflineStatus.svelte': 4,
	'lib/components/SyncIssuesInspector.svelte': 6,
	'lib/components/TasksApp.svelte': 1,
	'lib/components/admin/sodClass.ts': 1,
	'lib/components/mail/MailRow.svelte': 1,
	'lib/components/mail/delivery/AuthResults.svelte': 1,
	'lib/components/mail/delivery/DeliveryPanel.svelte': 5,
	'lib/components/mail/delivery/HeaderExplorer.svelte': 3,
	'routes/admin/(logs)/audit/+page.svelte': 1,
	'routes/admin/(system)/logs/+page.svelte': 1,
};

function countDirectUiImports(): Record<string, number> {
	const counts: Record<string, number> = {};
	for (const full of walk(srcDir)) {
		const rel = relative(srcDir, full).replace(/\\/g, '/');
		if (rel.startsWith('lib/components/ui/')) continue;
		if (/\.test\.(?:ts|js)$|\.spec\.(?:ts|js)$/.test(rel)) continue;
		const src = readFileSync(full, 'utf-8');
		const matches = src.match(DIRECT_UI_IMPORT) ?? [];
		if (matches.length > 0) {
			counts[rel] = matches.length;
		}
	}
	return counts;
}

describe('UI barrel import contract', () => {
	let cachedObserved: Record<string, number> | null = null;
	const getObserved = () => (cachedObserved ??= countDirectUiImports());

	it('allows zero new production direct imports bypassing $lib/components/ui barrel', () => {
		const observed = getObserved();
		for (const [rel, count] of Object.entries(observed)) {
			const max = LEGACY_DIRECT_IMPORT_BASELINE[rel] ?? 0;
			expect(
				count,
				`${rel} has ${count} direct $lib/components/ui/* import(s) (baseline ${max}); import from '$lib/components/ui' instead`,
			).toBeLessThanOrEqual(max);
		}
	}, 15_000);

	it('keeps cleaned Spec #732 consumer files free of direct UI submodule imports', () => {
		const observed = getObserved();
		for (const cleaned of [
			'lib/components/chat/ChannelList.svelte',
			'lib/components/mail/MessageCard.svelte',
			'lib/components/mail/ReadingPane.svelte',
		]) {
			expect(observed[cleaned] ?? 0, `${cleaned} must use the $lib/components/ui barrel`).toBe(0);
		}
	}, 15_000);
});
