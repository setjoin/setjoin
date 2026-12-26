import { afterEach, describe, expect, it } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import DriveGitReflogPanel, { type DriveGitReflogEntry } from './DriveGitReflogPanel.svelte';
import source from './DriveGitReflogPanel.svelte?raw';

const update = {
	sequence: 3,
	atUnixSecs: 86_401,
	actorRole: 'editor',
	protectedBranch: true,
	refDigest: '01234567' + 'a'.repeat(56),
	oldOid: 'abcde123' + 'b'.repeat(56),
	newOid: '123abcde' + 'c'.repeat(56),
	decision: 'fastForward',
} satisfies DriveGitReflogEntry;
const blocked = {
	...update, sequence: 7, atUnixSecs: 0, actorRole: 'manager', decision: 'nonFastForward',
} satisfies DriveGitReflogEntry;
const deletion = {
	...update, sequence: 8, newOid: null, decision: 'protectedDeletion',
} satisfies DriveGitReflogEntry;

afterEach(() => setLocale('en'));

describe('DriveGitReflogPanel', () => {
	it('distinguishes unavailable, empty and revoked snapshots without retaining evidence', async () => {
		const { container, rerender } = render(DriveGitReflogPanel, { entries: null });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('Git reflog unavailable.');
		expect(screen.queryByRole('list')).toBeNull();
		const filter = screen.getByRole('button');
		expect(filter).toHaveAttribute('aria-disabled', 'true');
		await fireEvent.click(filter);
		expect(filter).toHaveAttribute('aria-pressed', 'false');
		await rerender({ entries: [] });
		expect(status).toHaveTextContent('No Git events yet.');
		await rerender({ entries: [update] });
		expect(screen.getByRole('listitem')).toHaveTextContent('Fast-forward');
		filter.focus();
		await rerender({ entries: null });
		expect(filter).toHaveFocus();
		expect(status).toHaveTextContent('Git reflog unavailable.');
		expect(screen.queryByRole('list')).toBeNull();
		expect(container.innerHTML).not.toMatch(/Editor|01234567|abcde123|123abcde|1970/);
	});

	it('preserves sequence gaps and append order despite clock skew, using explicit UTC times', async () => {
		const { rerender } = render(DriveGitReflogPanel, { entries: Object.freeze([update]) });
		const first = screen.getByRole('listitem');
		expect(first).toHaveTextContent('#3');
		expect(first).toHaveTextContent('Approved');
		expect(first).toHaveTextContent('Protected branch');
		expect(within(first).getByText('1970-01-02 00:00:01 UTC'))
			.toHaveAttribute('datetime', '1970-01-02T00:00:01.000Z');
		await rerender({ entries: Object.freeze([update, blocked, deletion]) });
		const list = screen.getByRole('list', { name: 'Git reflog' });
		const rows = within(list).getAllByRole('listitem');
		expect(rows).toHaveLength(3);
		expect(rows[0]).toBe(first);
		expect(rows[1]).toHaveTextContent('#7');
		expect(rows[1]).toHaveTextContent('1970-01-01 00:00:00 UTC');
		expect(rows[1]).toHaveTextContent('Non-fast-forward push');
		expect(rows[2]).toHaveTextContent('#8');
		expect(rows[2]).toHaveTextContent('Branch deletion');
		expect(within(rows[2]).queryByText('Proposed OID')).toBeNull();
		for (const row of rows.slice(1)) {
			expect(within(row).getByText('Refused by branch protection')).toHaveClass('badge');
			expect(row).not.toHaveTextContent('Approved');
		}
	});

	it('isolates sanitized roles and masked IDs, excluding private fields even from attributes', () => {
		const entry = {
			...update, actorRole: 'e\u202ed\u2066i\u0000t\u0085o\u2029r',
			actorName: 'private-actor', refName: 'private-ref', message: '<img src="private-message">',
		};
		const { container } = render(DriveGitReflogPanel, { entries: [entry] });
		expect(Array.from(container.querySelectorAll('bdi[dir="auto"]'), node => node.textContent))
			.toEqual(['Editor', '01234567…', 'abcde123…', '123abcde…']);
		expect(container.innerHTML).not.toMatch(/private-|<img|[\p{Cf}\u0085\u2029]/u);
		for (const id of [update.refDigest, update.oldOid, update.newOid]) {
			expect(container.innerHTML).not.toContain(id.slice(0, 9));
			expect(container.innerHTML).not.toContain(id.slice(-9));
		}
	});

	it('distinguishes approved branch and tag requests without inventing missing OIDs', () => {
		render(DriveGitReflogPanel, { entries: [
			{ ...update, sequence: 1, decision: 'createBranch', oldOid: null },
			{ ...update, sequence: 2, decision: 'forcePush', protectedBranch: false },
			{ ...update, sequence: 3, decision: 'deleteBranch', protectedBranch: false, newOid: null },
			{ ...update, sequence: 4, decision: 'createSignedTag', protectedBranch: null, oldOid: null },
		] });
		const rows = screen.getAllByRole('listitem');
		expect(screen.getAllByText('Approved')).toHaveLength(4);
		expect(rows[0]).toHaveTextContent('Create branch');
		expect(rows[0]).not.toHaveTextContent('Previous OID');
		expect(rows[1]).toHaveTextContent('Force push');
		expect(rows[2]).toHaveTextContent('Delete branch');
		expect(rows[2]).not.toHaveTextContent('Proposed OID');
		expect(rows[3]).toHaveTextContent('Create signed tag');
		expect(rows[3]).not.toHaveTextContent(/Previous OID|Protected branch/);
	});

	it('renders only recorded evidence and never attributes a generic refusal to branch protection', async () => {
		const refused = { ...update, decision: 'refused' } satisfies DriveGitReflogEntry;
		const { rerender } = render(DriveGitReflogPanel, { entries: [refused] });
		expect(screen.getByText('Refused')).toBeVisible();
		const filter = screen.getByRole('button', { name: 'Protected branch refusals only' });
		filter.focus();
		await fireEvent.click(filter);
		expect(filter).toHaveAttribute('aria-pressed', 'true');
		expect(screen.getByRole('status')).toHaveTextContent('No protected branch refusals.');
		expect(screen.queryByRole('list')).toBeNull();
		await rerender({ entries: [refused, blocked, deletion] });
		expect(filter).toHaveFocus();
		expect(screen.getByRole('status')).toHaveTextContent('Events shown · 2');
		expect(screen.getAllByRole('listitem')).toHaveLength(2);
		expect(screen.queryByText('#3')).toBeNull();
		await fireEvent.click(filter);
		expect(screen.getAllByRole('listitem')).toHaveLength(3);
		await rerender({ entries: [{ ...refused, protectedBranch: null, oldOid: null, newOid: null, refDigest: null }] });
		expect(screen.getByText('Refused')).toBeVisible();
		expect(screen.getByRole('listitem')).not.toHaveTextContent(/OID|digest|Protected|Approved/);
	});

	it('formats the visible event count in the active locale', async () => {
		const entries = Array.from({ length: 1000 }, (_, i) => ({
			...update, sequence: i + 1, decision: 'refused' as const, protectedBranch: null,
			refDigest: null, oldOid: null, newOid: null,
		}));
		render(DriveGitReflogPanel, { entries });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('Events shown · 1,000');
		setLocale('de');
		await tick();
		expect(status).toHaveTextContent('Angezeigte Ereignisse · 1.000');
	});

	it('keeps the filter focused across live language changes and translates the decision and role', async () => {
		render(DriveGitReflogPanel, { entries: [update, blocked] });
		const filter = screen.getByRole('button');
		filter.focus();
		await fireEvent.click(filter);
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region', { name: 'Git 引用日志' })).toHaveAttribute('lang', 'zh');
		expect(screen.getByText(/您可以/)).toBeVisible();
		expect(filter).toHaveFocus();
		expect(filter).toHaveAccessibleName('仅显示因分支保护而被拒绝的操作');
		expect(screen.getByRole('listitem')).toHaveTextContent('管理者');
		expect(screen.getByText('因分支保护而被拒绝')).toBeVisible();
		setLocale('de');
		await tick();
		expect(screen.getByRole('region', { name: 'Git-Reflog' })).toHaveAttribute('lang', 'de');
		expect(screen.getByText(/sehen Sie/)).toBeVisible();
		expect(filter).toHaveFocus();
		expect(filter).toHaveAccessibleName('Nur Ablehnungen durch den Branch-Schutz');
		expect(screen.getByRole('listitem')).toHaveTextContent('Verwalter');
		expect(screen.getByText('Durch Branch-Schutz abgelehnt')).toBeVisible();
		expect(screen.getByText('1970-01-01 00:00:00 UTC')).toBeVisible();
	});

	it.each([
		{ reason: 'non-array', entries: { length: 0 } },
		{ reason: 'missing row', entries: [update, null] },
		{ reason: 'over capacity', entries: Array.from({ length: 4097 }, (_, i) => ({ ...update, sequence: i + 1 })) },
		{ reason: 'duplicate sequence', entries: [update, update] },
		{ reason: 'out of order', entries: [blocked, update] },
		{ reason: 'unsafe sequence', entries: [{ ...update, sequence: 2 ** 53 }] },
		{ reason: 'invalid time', entries: [{ ...update, atUnixSecs: Number.NaN }] },
		{ reason: 'millisecond time', entries: [{ ...update, atUnixSecs: 1_700_000_000_000 }] },
		{ reason: 'unknown decision', entries: [{ ...update, decision: 'private-value' }] },
		{ reason: 'unknown role', entries: [{ ...update, actorRole: '<b>private-value</b>' }] },
		{ reason: 'invalid digest', entries: [{ ...update, refDigest: 'private-value' }] },
		{ reason: 'short OID', entries: [{ ...update, oldOid: 'abcde123' }] },
		{ reason: 'zero OID', entries: [{ ...update, newOid: '0'.repeat(64) }] },
		{ reason: 'uppercase OID', entries: [{ ...update, newOid: update.newOid.toUpperCase() }] },
		{ reason: 'ambiguous protection', entries: [{ ...blocked, protectedBranch: 'false' }] },
		{ reason: 'inconsistent refusal', entries: [update, { ...deletion, protectedBranch: false }] },
		{ reason: 'protected force push', entries: [{ ...update, decision: 'forcePush' }] },
	])('withdraws the entire ledger for $reason', ({ entries }) => {
		const { container } = render(DriveGitReflogPanel, { entries: entries as unknown as DriveGitReflogEntry[] });
		expect(screen.getByRole('status')).toHaveTextContent('Git reflog unavailable.');
		expect(screen.queryByRole('list')).toBeNull();
		expect(container.innerHTML).not.toMatch(/private-value|abcde123|123abcde|Approved/);
	});

	it('allows wrapped controls and badges with touch targets and visible system focus', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
		const rules = Array.from(sheet.cssRules);
		for (const selector of ['.badge', '.sj-btn']) {
			const rule = rules.find((item): item is CSSStyleRule =>
				item instanceof CSSStyleRule && item.selectorText.includes(selector));
			expect(rule?.style.height).toBe('auto');
			expect(rule?.style.whiteSpace).toBe('normal');
			expect(rule?.style.overflowWrap).toBe('anywhere');
		}
		function media(query: string) {
			return rules.find(rule => rule instanceof CSSMediaRule && rule.conditionText === query)?.cssText;
		}
		const touch = media('(pointer: coarse), (max-width: 767px)');
		expect(touch).toContain('min-width: var(--touch-target-min)');
		expect(touch).toContain('min-height: var(--touch-target-min)');
		expect(media('(forced-colors: none)')).toMatch(/:focus-visible[^}]*var\(--focus-ring\)/);
		const forced = media('(forced-colors: active)');
		expect(forced).toMatch(/ButtonBorder/i);
		expect(forced).toMatch(/aria-pressed="true"[^}]*forced-color-adjust: none;[^}]*background: Highlight;[^}]*color: HighlightText/i);
		expect(forced).toMatch(/aria-disabled="true"[^}]*background: Canvas;[^}]*color: GrayText;[^}]*border-color: GrayText/i);
		expect(forced).toMatch(/:focus-visible[^}]*outline: 2px solid CanvasText;[^}]*box-shadow: none/i);
	});
});
