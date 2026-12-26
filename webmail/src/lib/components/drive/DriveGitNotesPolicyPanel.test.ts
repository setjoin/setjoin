import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import DriveGitNotesPolicyPanel, { type DriveGitNotesPolicyStatus } from './DriveGitNotesPolicyPanel.svelte';
import source from './DriveGitNotesPolicyPanel.svelte?raw';

const status: DriveGitNotesPolicyStatus = {
	allowedNamespaces: ['refs/notes/commits', 'refs/notes/review/مراجعة'],
	auditNotesLocked: true,
	usedObjects: 1234,
	objectQuota: 2000,
};

function expectQuota(text: string) {
	const quota = screen.getAllByRole('definition')[1].querySelector('span');
	expect(quota).toBeVisible();
	expect(quota?.textContent).toBe(text);
}

afterEach(() => {
	vi.restoreAllMocks();
	setLocale('en');
});

describe('DriveGitNotesPolicyPanel', () => {
	it('shows only isolated names, audit protection and object counts', () => {
		const snapshot = { ...status, body: 'private-content', token: 'private-token' };
		const { container } = render(DriveGitNotesPolicyPanel, { status: snapshot });
		expect(screen.getByRole('region', { name: 'Git notes policy' })).toHaveAttribute('lang', 'en');
		const list = screen.getByRole('list', { name: 'Allowed namespaces' });
		expect(within(list).getAllByRole('listitem').map(item => item.querySelector('bdi[dir="auto"]')?.textContent))
			.toEqual(status.allowedNamespaces);
		const [audit, quota] = screen.getAllByRole('definition');
		expect(audit).toHaveTextContent('Locked');
		expect(quota).toHaveTextContent('1,234 of 2,000');
		expect(screen.queryByRole('button')).toBeNull();
		expect(container.innerHTML).not.toContain('private-');
	});

	it('isolates both quota counts and removes controls, format characters and separators', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		const format = new Intl.NumberFormat('en').format;
		vi.spyOn(prototype, 'format', 'get')
			.mockReturnValue((n: number) => '\u2066\u0000' + format(n) + '\u0085\u2028\u2029\u2069');
		render(DriveGitNotesPolicyPanel, { status });
		const quota = screen.getAllByRole('definition')[1];
		expect(Array.from(quota.querySelectorAll('bdi[dir="auto"]'), node => node.textContent))
			.toEqual(['1,234', '2,000']);
		expectQuota('1,234 of 2,000');
	});

	it('normalizes negative zero in both object counts', () => {
		render(DriveGitNotesPolicyPanel, { status: { ...status, usedObjects: -0, objectQuota: -0 } });
		expectQuota('0 of 0');
		expect(screen.getByText('Quota reached')).toBeVisible();
	});

	it.each([true, false])('uses numeric SVG dimensions when auditNotesLocked is %s', auditNotesLocked => {
		render(DriveGitNotesPolicyPanel, { status: { ...status, auditNotesLocked } });
		const [audit] = screen.getAllByRole('definition');
		const icon = audit.querySelector('svg');
		expect(icon).toHaveAttribute('aria-hidden', 'true');
		expect(icon).toHaveAttribute('width', '16');
		expect(icon).toHaveAttribute('height', '16');
	});

	it('distinguishes an empty allowlist, a zero quota, and usage above a reduced quota', async () => {
		const empty = { allowedNamespaces: [], auditNotesLocked: false, usedObjects: 0, objectQuota: 0 };
		const { rerender } = render(DriveGitNotesPolicyPanel, { status: empty });
		expect(screen.getByText('No namespaces are allowed.')).toBeVisible();
		expect(screen.getByText('Unlocked')).toBeVisible();
		expectQuota('0 of 0');
		expect(screen.getByText('Quota reached')).toBeVisible();
		await rerender({ status: { ...status, objectQuota: 1000 } });
		expectQuota('1,234 of 1,000');
		expect(screen.getByText('Quota exceeded')).toBeVisible();
		expect(screen.queryByText('Quota reached')).toBeNull();
	});

	it('renders markup-like ref names as text and leaves focus in a neighboring panel', async () => {
		const ref = 'refs/notes/<img>';
		const { rerender } = render(DriveGitNotesPolicyPanel, {
			status: { ...status, allowedNamespaces: [ref] }, onRefresh: vi.fn(),
		});
		const item = screen.getByRole('listitem');
		expect(item).toHaveTextContent(ref);
		expect(item.querySelector('img')).toBeNull();
		render(DriveGitNotesPolicyPanel, { status, onRefresh: vi.fn() });
		const [, neighbor] = screen.getAllByRole('button');
		neighbor.focus();
		await rerender({ status: null });
		expect(neighbor).toHaveFocus();
		expect(screen.getAllByRole('button')).toEqual([neighbor]);
	});

	it.each([
		['wrong prefix', 'refs/heads/audit'], ['empty', 'refs/notes/'], ['wildcard', 'refs/notes/*'],
		['empty segment', 'refs/notes/a//b'], ['hidden segment', 'refs/notes/.hidden'],
		['lock suffix', 'refs/notes/a.lock/b'], ['traversal', 'refs/notes/../audit'],
		['reflog selector', 'refs/notes/a@{1}'], ['option', 'refs/notes/-a'],
		['trailing dot', 'refs/notes/a.'], ['duplicate', 'refs/notes/commits'],
		['bidi', 'refs/notes/\u202eaudit\u2069'], ['control', 'refs/notes/a\u0000udit'],
		['line separator', 'refs/notes/a\u2028udit'], ['paragraph separator', 'refs/notes/a\u2029udit'],
		['oversize UTF-8', 'refs/notes/' + '分'.repeat(1400)],
	])('withholds the whole allowlist for a ref with %s', (_, ref) => {
		const { container } = render(DriveGitNotesPolicyPanel, {
			status: { ...status, allowedNamespaces: [...status.allowedNamespaces, ref] },
			onRefresh: vi.fn(),
		});
		expect(screen.getByRole('status')).toHaveTextContent('Git notes policy is unavailable.');
		expect(screen.queryByRole('button')).toBeNull();
		expect(container.innerHTML).not.toMatch(/refs\/|Locked|1,234|[\p{Bidi_Control}\p{Zl}\p{Zp}]/u);
	});

	it.each(Object.keys(status))('withholds the policy when %s is inherited', field => {
		const inherited = { ...status };
		Object.setPrototypeOf(inherited, status);
		Reflect.deleteProperty(inherited, field);
		render(DriveGitNotesPolicyPanel, { status: inherited, onRefresh: vi.fn() });
		expect(screen.getByRole('status')).toHaveTextContent('unavailable');
		expect(screen.queryByRole('list')).toBeNull();
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('rejects an inherited namespace in a sparse allowlist', () => {
		const allowedNamespaces = [...status.allowedNamespaces];
		Object.setPrototypeOf(allowedNamespaces, status.allowedNamespaces);
		Reflect.deleteProperty(allowedNamespaces, 1);
		render(DriveGitNotesPolicyPanel, { status: { ...status, allowedNamespaces } });
		expect(screen.getByRole('status')).toHaveTextContent('unavailable');
		expect(screen.queryByRole('list')).toBeNull();
	});

	it.each([
		{ allowedNamespaces: null }, { allowedNamespaces: [null] },
		{ allowedNamespaces: Array.from({ length: 257 }, (_, i) => 'refs/notes/' + i) },
		{ auditNotesLocked: 'false' }, { usedObjects: -1 }, { usedObjects: 1.5 },
		{ objectQuota: Number.NaN }, { objectQuota: Number.MAX_SAFE_INTEGER + 1 },
	])('withdraws stale details on invalid metadata (case %#)', async invalid => {
		const { rerender } = render(DriveGitNotesPolicyPanel, { status });
		await rerender({ status: { ...status, ...invalid } as DriveGitNotesPolicyStatus });
		expect(screen.getByRole('status')).toHaveTextContent('unavailable');
		expect(screen.queryByRole('list')).toBeNull();
		expect(screen.queryAllByRole('definition')).toHaveLength(0);
	});

	it('keeps the live region and moves focus before access or the callback disappears', async () => {
		const onRefresh = vi.fn();
		const { rerender } = render(DriveGitNotesPolicyPanel, { status: null, onRefresh });
		const live = screen.getByRole('status');
		const heading = screen.getByRole('heading');
		expect(live).toHaveTextContent('unavailable');
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ status });
		expect(screen.getByRole('status')).toBe(live);
		expect(live).toBeEmptyDOMElement();
		screen.getByRole('button').focus();
		await rerender({ onRefresh: undefined });
		expect(heading).toHaveFocus();
		await rerender({ onRefresh });
		screen.getByRole('button').focus();
		await rerender({ status: null });
		expect(heading).toHaveFocus();
		expect(live).toHaveTextContent('unavailable');
		expect(screen.queryByRole('list')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it('moves focus before disabling, suppresses duplicate refreshes and ignores stale errors', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn(() => pending.promise);
		const { rerender } = render(DriveGitNotesPolicyPanel, { status, onRefresh });
		const button = screen.getByRole('button', { name: 'Refresh policy' });
		button.focus();
		await fireEvent.click(button);
		expect(screen.getByRole('heading', { name: 'Git notes policy' })).toHaveFocus();
		expect(button).toBeDisabled();
		expect(screen.getByRole('status')).toHaveTextContent('Refreshing policy');
		await fireEvent.click(button);
		expect(onRefresh.mock.calls).toEqual([[]]);
		await rerender({ status: { ...status, usedObjects: 12 } });
		pending.reject(new Error('old failure'));
		await tick();
		expect(button).toBeEnabled();
		expect(screen.getByRole('status')).toBeEmptyDOMElement();
		expectQuota('12 of 2,000');
	});

	it('localizes retry feedback and counts without disclosing callback errors', async () => {
		const onRefresh = vi.fn<() => Promise<void>>().mockRejectedValueOnce(new Error('private-detail'))
			.mockResolvedValueOnce(undefined);
		const { container } = render(DriveGitNotesPolicyPanel, { status, onRefresh });
		await fireEvent.click(screen.getByRole('button'));
		const live = screen.getByRole('status');
		expect(live).toHaveTextContent('Please try again.');
		expect(container.innerHTML).not.toContain('private-detail');
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region', { name: 'Git 注释策略' })).toHaveAttribute('lang', 'zh');
		expect(screen.getByText('已锁定')).toBeVisible();
		expect(live).toHaveTextContent('请您重试');
		setLocale('de');
		await tick();
		expect(screen.getByRole('region', { name: 'Richtlinie für Git-Notizen' })).toHaveAttribute('lang', 'de');
		expectQuota('1.234 von 2.000');
		expect(live).toHaveTextContent('Versuchen Sie es erneut.');
		await fireEvent.click(screen.getByRole('button', { name: 'Richtlinie aktualisieren' }));
		expect(live).toBeEmptyDOMElement();
		expect(onRefresh).toHaveBeenCalledTimes(2);
	});

	it('wraps the action and preserves touch, focus and forced-color indicators', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
		const rules = Array.from(sheet.cssRules);
		const button = rules.find((rule): rule is CSSStyleRule =>
			rule instanceof CSSStyleRule && rule.selectorText.includes('.sj-btn'));
		expect(button?.style.height).toBe('auto');
		expect(button?.style.whiteSpace).toBe('normal');
		expect(button?.style.overflowWrap).toBe('anywhere');
		expect(button?.style.paddingBlock).toBe('var(--space-1)');
		function media(query: string) {
			return rules.find(rule => rule instanceof CSSMediaRule && rule.conditionText === query)?.cssText;
		}
		const touch = media('(pointer: coarse), (max-width: 767px)');
		expect(touch).toContain('min-width: var(--touch-target-min)');
		expect(touch).toContain('min-height: var(--touch-target-min)');
		expect(media('(forced-colors: none)')).toMatch(/h2:focus[^}]*:focus-visible[^}]*outline: none;[^}]*box-shadow: var\(--focus-ring\)/);
		const forced = media('(forced-colors: active)');
		expect(forced).toMatch(/border-color: ButtonBorder/i);
		expect(forced).toMatch(/::before[^}]*border: 1px solid CanvasText/i);
		expect(forced).toMatch(/:disabled[^}]*color: GrayText;[^}]*border-color: GrayText/i);
		expect(forced?.match(/GrayText/gi)).toHaveLength(2);
		expect(forced).toMatch(/h2:focus[^}]*:focus-visible[^}]*solid Highlight;[^}]*box-shadow: none/i);
	});
});
