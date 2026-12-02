/// <reference types="node" />
import { describe, it, expect } from 'vitest';
import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const libDir = dirname(fileURLToPath(import.meta.url));
const srcDir = join(libDir, '..');

function walkSvelte(dir: string): string[] {
	const out: string[] = [];
	for (const entry of readdirSync(dir, { withFileTypes: true })) {
		const full = join(dir, entry.name);
		if (entry.isDirectory()) {
			out.push(...walkSvelte(full));
		} else if (entry.name.endsWith('.svelte')) {
			out.push(full);
		}
	}
	return out;
}

// Legacy files with bare `svelte-ignore` directives that pre-date the rationale rule.
// Downward-only: new `svelte-ignore` directives must explain why (inline `--`, `—`, `:`, or preceding comment).
const LEGACY_BARE_IGNORE_BASELINE: Record<string, number> = {
	'lib/components/AvailabilityGrid.svelte': 1,
	'lib/components/BiometricUnlock.svelte': 1,
	'lib/components/ComposeScreen.svelte': 1,
	'lib/components/FollowUpPicker.svelte': 1,
	'lib/components/SnoozePicker.svelte': 1,
	'lib/components/admin/AssistDrawer.svelte': 1,
	'lib/components/admin/DepartmentTreePicker.svelte': 2,
	'lib/components/admin/PrincipalPicker.svelte': 3,
	'lib/components/admin/RoleMembersPanel.svelte': 1,
	'lib/components/chat/ChatApp.svelte': 1,
	'lib/components/chat/Composer.svelte': 1,
	'lib/components/chat/MessageAttachments.svelte': 1,
	'lib/components/chat/MessageList.svelte': 2,
	'lib/components/mail/MailRow.svelte': 1,
	'lib/components/mail/MessageList.svelte': 1,
	'lib/components/meet/ParticipantTile.svelte': 2,
	'lib/components/meet/PreJoin.svelte': 1,
	'lib/components/meet/PresentationStage.svelte': 3,
	'lib/components/meet/RecordingsList.svelte': 1,
	'lib/components/ui/Resizer.svelte': 2,
	'lib/components/ui/Tooltip.svelte': 1,
	'routes/admin/(logs)/audit/+page.svelte': 7,
	'routes/admin/(mail)/users/+page.svelte': 2,
	'routes/admin/+layout.svelte': 1,
};

function hasInlineRationale(body: string): boolean {
	if (/(--|—|:)/.test(body)) return true;
	const tokens = body.trim().split(/\s+/);
	return tokens.some((tok) => !/^[a-z0-9_]+(?:,)?$/i.test(tok));
}

function hasPrecedingRationale(lines: readonly string[], lineIndex: number): boolean {
	for (let k = lineIndex - 1; k >= 0 && k >= lineIndex - 3; k--) {
		const trimmed = lines[k].trim();
		if (!trimmed) continue;
		if (/^<!--\s*svelte-ignore\b/.test(trimmed)) continue;
		if (
			trimmed.endsWith('-->') ||
			trimmed.startsWith('<!--') ||
			trimmed.startsWith('//') ||
			trimmed.startsWith('*')
		) {
			return true;
		}
		break;
	}
	return false;
}

describe('svelte-ignore rationale guard', () => {
	it('requires every new HTML svelte-ignore directive to state an explicit rationale', () => {
		const bareCounts: Record<string, number> = {};
		const regex = /<!--\s*svelte-ignore\s+([\s\S]*?)-->/g;

		for (const full of walkSvelte(srcDir)) {
			const rel = relative(srcDir, full).replace(/\\/g, '/');
			const src = readFileSync(full, 'utf-8');
			const lines = src.split(/\r?\n/);

			let m: RegExpExecArray | null;
			regex.lastIndex = 0;
			while ((m = regex.exec(src)) !== null) {
				const body = m[1];
				const lineIndex = src.slice(0, m.index).split(/\r?\n/).length - 1;
				if (!hasInlineRationale(body) && !hasPrecedingRationale(lines, lineIndex)) {
					bareCounts[rel] = (bareCounts[rel] ?? 0) + 1;
				}
			}
		}

		for (const [rel, count] of Object.entries(bareCounts)) {
			const max = LEGACY_BARE_IGNORE_BASELINE[rel] ?? 0;
			expect(
				count,
				`${rel} has ${count} bare svelte-ignore directive(s) without rationale (baseline ${max}); add an explanation after -- or —`,
			).toBeLessThanOrEqual(max);
		}
	});
});
