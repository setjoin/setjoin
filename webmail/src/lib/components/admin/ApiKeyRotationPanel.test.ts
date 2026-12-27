import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type ApiKeyRotationSummary } from './ApiKeyRotationPanel.svelte';
import source from './ApiKeyRotationPanel.svelte?raw';

const start = Date.UTC(2026, 4, 6, 8);
const early = { startsAtMs: start, endsAtMs: start + 60_000, count: 12 };
const late = { startsAtMs: start - 60_000, endsAtMs: start + 120_000, count: 3456 };
const summary: ApiKeyRotationSummary = {
	overlapWindows: [late, early], scopeEscalationDenials: 7, expiringKeys: 1234, revokedKeys: 5
};
const empty: ApiKeyRotationSummary = {
	overlapWindows: [], scopeEscalationDenials: -0, expiringKeys: 0, revokedKeys: -0
};

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('API key rotation', () => {
	it('orders grouped windows by deadline and shows only isolated, localized aggregates', () => {
		const readSecret = vi.fn(() => { throw new Error('private'); });
		const extra = { prefix: 'private-prefix', hash: 'private-hash', ownerEmail: 'private@example.invalid' };
		const data = Object.defineProperty({
			...summary, ...extra, overlapWindows: [late, { ...early, ...extra, key: 'private-key' }]
		}, 'apiKey', { enumerable: true, get: readSecret });
		const { container } = render(Panel, { props: { summary: data } });
		const region = screen.getByRole('region', { name: 'API key rotation' });
		expect(region).toHaveAttribute('lang', 'en');
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('Revoked keys remain blocked even during an overlap window.');
		expect(status).toHaveTextContent('Review requests for broader permissions.');
		expect(status).toHaveTextContent('Rotate keys that expire soon.');
		expect(screen.getAllByRole('term').map(term => term.textContent)).toEqual([
			'Expiring keys', 'Scope escalations denied', 'Permanently revoked keys'
		]);
		expect(screen.getAllByRole('definition').map(dd => dd.querySelector('bdi[dir="auto"]')?.textContent))
			.toEqual(['1,234', '7', '5']);
		const list = screen.getByRole('list', { name: 'Overlap windows (UTC)' });
		const rows = within(list).getAllByRole('listitem');
		expect(rows).toHaveLength(2);
		expect(rows[0]).toHaveTextContent(/May 6, 2026.*08:00:00.*08:01:00.*Rotations · 12/);
		expect(rows[1]).toHaveTextContent(/07:59:00.*08:02:00.*Rotations · 3,456/);
		expect(list.querySelectorAll('bdi[dir="auto"]')).toHaveLength(4);
		expect(status).not.toContainElement(list);
		expect(screen.queryByRole('button')).toBeNull();
		expect(readSecret).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toMatch(/private|@/);
	});

	it('distinguishes absence from zero and preserves revoked counts across window changes', async () => {
		const { rerender } = render(Panel, { props: { summary: null, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('unavailable');
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ summary: empty });
		expect(status).toHaveTextContent(/^No overlap windows reported\.$/);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0']);
		expect(screen.queryByRole('list')).toBeNull();
		const revoked = { ...empty, revokedKeys: Number.MAX_SAFE_INTEGER };
		await rerender({ summary: { ...revoked, overlapWindows: [{ startsAtMs: 0, endsAtMs: 1, count: 1 }] } });
		expect(screen.getByRole('listitem')).toHaveTextContent(/00:00:00\.000.*00:00:00\.001/);
		expect(status).toHaveTextContent('Revoked keys remain blocked');
		await rerender({ summary: revoked });
		expect(screen.getByText('Permanently revoked keys').nextElementSibling).toHaveTextContent('9,007,199,254,740,991');
		expect(status).toHaveTextContent('Revoked keys remain blocked');
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByRole('button')).toHaveAttribute('aria-describedby', status.id);
	});

	it('strips controls, format characters, separators and grapheme joiners from numbers and ranges', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		const hidden = '\u034f\u0000\u0085\u202e\u061c\u2066\u2028\u200b\u2029\u2069\ufeff\u034f';
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(() => hidden + '1' + hidden);
		vi.spyOn(Intl.DateTimeFormat.prototype, 'formatRange').mockReturnValue('A' + hidden + 'B');
		const { container } = render(Panel, { props: { summary } });
		expect(Array.from(container.querySelectorAll('bdi'), bdi => bdi.textContent))
			.toEqual(['1', '1', '1', 'AB', '1', 'AB', '1']);
	});

	it.each([
		{ expiringKeys: -1 }, { revokedKeys: Number.MAX_SAFE_INTEGER + 1 }, { scopeEscalationDenials: 1.5 },
		{ expiringKeys: NaN }, { revokedKeys: Infinity }, { scopeEscalationDenials: 'private' },
		{ expiringKeys: false }, { revokedKeys: undefined }, { overlapWindows: {} },
		{ overlapWindows: Array<unknown>(1) },
		{ overlapWindows: Array.from({ length: 257 }, (_, i) => ({ ...early, startsAtMs: start + i })) },
		{ overlapWindows: [early, { ...early }] }, { overlapWindows: [null] },
		{ overlapWindows: [Object.create(early)] }, { overlapWindows: [Object.assign([], early)] },
		{ overlapWindows: [{ ...early, startsAtMs: -1 }] }, { overlapWindows: [{ ...early, startsAtMs: 0.5 }] },
		{ overlapWindows: [{ ...early, endsAtMs: start }] }, { overlapWindows: [{ ...early, endsAtMs: start - 1 }] },
		{ overlapWindows: [{ ...early, endsAtMs: 8.64e15 + 1 }] }, { overlapWindows: [{ ...early, count: 0 }] },
		{ overlapWindows: [early, { ...late, count: 'private' }] }
	])('withdraws the entire view and refresh action for invalid data %#', async change => {
		const { rerender } = render(Panel, { props: { summary, onRefresh: vi.fn() } });
		await rerender({ summary: { ...summary, ...change } as unknown as ApiKeyRotationSummary });
		expect(screen.getByRole('status')).toHaveTextContent('unavailable');
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('list')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('rejects inherited or array summaries and contains throwing getters on allowed fields', async () => {
		const get = vi.fn(() => { throw new Error('private'); });
		const { container, rerender } = render(Panel, { props: { summary, onRefresh: vi.fn() } });
		for (const invalid of [
			Object.create(summary), Object.assign([], summary),
			Object.defineProperty({ ...summary }, 'revokedKeys', { get }),
			{ ...summary, overlapWindows: [Object.defineProperty({ ...early }, 'endsAtMs', { get })] }
		]) {
			await rerender({ summary: invalid });
			expect(screen.getByRole('status')).toHaveTextContent('unavailable');
			expect(container.querySelector('button, dl, ul')).toBeNull();
			expect(container.innerHTML).not.toContain('private');
		}
		expect(get).toHaveBeenCalledTimes(2);
	});

	it('rejects prototype fallback when an earlier getter deletes a later own property', async () => {
		const topProto = { revokedKeys: 999 };
		const mutatingTop = Object.assign(Object.create(topProto), summary);
		Object.defineProperty(mutatingTop, 'overlapWindows', {
			enumerable: true,
			configurable: true,
			get() {
				delete mutatingTop.revokedKeys;
				return [];
			}
		});
		const rowProto = { count: 777 };
		const mutatingRow = Object.assign(Object.create(rowProto), early);
		Object.defineProperty(mutatingRow, 'startsAtMs', {
			enumerable: true,
			configurable: true,
			get() {
				delete mutatingRow.count;
				return start;
			}
		});
		const { container, rerender } = render(Panel, { props: { summary, onRefresh: vi.fn() } });
		for (const invalid of [mutatingTop, { ...summary, overlapWindows: [mutatingRow] }]) {
			await rerender({ summary: invalid as ApiKeyRotationSummary });
			expect(screen.getByRole('status')).toHaveTextContent('unavailable');
			expect(container.querySelector('button, dl, ul')).toBeNull();
		}
	});

	it('keeps revocation feedback and focus through duplicate refreshes, redacted failure and retry', async () => {
		const request = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => Promise<void>>().mockReturnValueOnce(request.promise).mockResolvedValue(undefined);
		const { container } = render(Panel, { props: { summary, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button', { name: 'Refresh status' });
		button.focus();
		button.click();
		button.click();
		await tick();
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(button).toHaveFocus();
		expect(button).toBeEnabled();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAccessibleDescription(/Revoked keys remain blocked.*Refreshing status/);
		expect(button.querySelector('.refresh-spinner[aria-hidden="true"] .sj-spinner--16')).toBeInTheDocument();
		expect(screen.getByRole('status')).toBe(status);
		request.reject(new Error('private@example.invalid'));
		await waitFor(() => expect(button).toHaveAttribute('aria-busy', 'false'));
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(status).toHaveTextContent(/Revoked keys remain blocked.*Please try again/);
		expect(container.innerHTML).not.toMatch(/private|@/);
		await fireEvent.click(button);
		await waitFor(() => expect(status).toHaveTextContent('Refresh requested.'));
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(button).toHaveFocus();
	});

	it.each(['callback', 'summary', 'withdrawal'])('ignores late refresh results after %s changes', async change => {
		const old = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(old.promise).mockReturnValueOnce(next.promise);
		const { rerender } = render(Panel, { props: { summary, onRefresh } });
		await fireEvent.click(screen.getByRole('button'));
		if (change === 'withdrawal') await rerender({ summary: null });
		if (change === 'callback') await rerender({ onRefresh: () => next.promise });
		else await rerender({ summary: { ...summary } });
		const button = screen.getByRole('button');
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		if (change === 'callback') old.resolve();
		else old.reject(new Error('obsolete'));
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(screen.getByRole('status')).toHaveTextContent('Refreshing status');
		next.resolve();
		await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('Refresh requested.'));
	});

	it.each(['summary', 'callback'])('hands off focus before %s withdrawal within its own panel', async change => {
		const props = { summary, onRefresh: vi.fn() };
		const first = render(Panel, { props });
		const second = render(Panel, { props });
		const own = within(first.container);
		const other = within(second.container);
		const button = own.getByRole('button');
		const outside = other.getByRole('button');
		expect(own.getByRole('status').id).not.toBe(other.getByRole('status').id);
		expect(outside).toHaveAttribute('aria-describedby', other.getByRole('status').id);
		const connectedAtBlur: boolean[] = [];
		button.addEventListener('blur', () => connectedAtBlur.push(button.isConnected));
		button.focus();
		if (change === 'summary') await first.rerender({ summary: null });
		else await first.rerender({ onRefresh: undefined });
		expect(connectedAtBlur).toEqual([true]);
		expect(button).not.toBeInTheDocument();
		expect(own.getByRole('heading', { level: 2 })).toHaveFocus();
		outside.focus();
		await first.rerender(props);
		await first.rerender({ summary: null });
		expect(outside).toHaveFocus();
	});

	it('localizes in place with formal guidance after a synchronous error', async () => {
		const onRefresh = () => { throw new Error('private'); };
		const { container } = render(Panel, { props: { summary, onRefresh } });
		const region = screen.getByRole('region');
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(status.textContent).toContain('um. Der Status konnte nicht aktualisiert werden. Versuchen Sie es erneut.');
		expect(button).toHaveAccessibleName('Status aktualisieren');
		expect(screen.getByText('Bald ablaufende Schlüssel').nextElementSibling).toHaveTextContent('1.234');
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(status.textContent).toContain('新密钥。无法刷新状态。请您重试。');
		expect(button).toHaveAccessibleName('刷新状态');
		expect(screen.getByText('即将过期的密钥数').nextElementSibling).toHaveTextContent('1,234');
		expect(container.innerHTML).not.toContain('private');
		expect(button).toHaveFocus();
	});
});

describe('API key rotation styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.api-key-rotation :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('allows labels to wrap, aligns the spinner and enforces the mobile touch target', () => {
		expect(style('.api-key-rotation')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style(button)).toMatchObject({ height: 'auto', maxWidth: '100%', whiteSpace: 'normal' });
		expect(style('.refresh-spinner')?.display).toBe('inline-flex');
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minHeight: 'var(--touch-target-min)', minWidth: 'var(--touch-target-min)'
		});
	});

	it('uses a focus ring or a system outline for both focus destinations', () => {
		for (const selector of ['h2:focus', '.api-key-rotation :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.api-key-rotation', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		}
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});

	it('maintains the busy border at rest, on hover and on press without fading the control', () => {
		const disabled = '.api-key-rotation :global(button.sj-btn[aria-disabled="true"]';
		expect(style(disabled + ')')?.cursor).toBe('wait');
		for (const suffix of ['', ':hover', ':active']) {
			const selector = disabled + suffix + ')';
			expect(style(selector, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)',
				color: 'var(--text-secondary)', opacity: ''
			});
			expect(style(selector, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(selector, forced)?.opacity).toBe('1');
			expect(style(selector, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(selector, forced)?.borderColor).toMatch(/^GrayText$/i);
		}
		const hover = '.api-key-rotation :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
	});
});
