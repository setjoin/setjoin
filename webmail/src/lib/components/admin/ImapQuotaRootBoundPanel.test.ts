import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type ImapQuotaRootBoundReport } from './ImapQuotaRootBoundPanel.svelte';
import source from './ImapQuotaRootBoundPanel.svelte?raw';

const report: ImapQuotaRootBoundReport = {
	allowedUpdates: 1234, overflowDenials: 52, crossTenantBlocks: 8, revokedSessionLatches: 3
};
const zero: ImapQuotaRootBoundReport = {
	allowedUpdates: 0, overflowDenials: 0, crossTenantBlocks: 0, revokedSessionLatches: 0
};
const unavailable = 'QUOTAROOT counts are unavailable. Please try again later.';
const empty = 'No QUOTAROOT activity reported.';
const quiet = 'No denials, blocks or session locks reported.';
const overflow = 'The server denied updates that would cause an overflow.';
const crossTenant = 'The server blocked updates across tenant boundaries.';
const revoked = 'Revoked sessions remain locked.';
const combined = [overflow, crossTenant, revoked].join(' ');

function expectStatus(message: string, warning: boolean) {
	const status = screen.getByRole('status');
	expect(status.textContent).toBe(message);
	expect(status.classList.contains('warning')).toBe(warning);
	expect(status.querySelector('.status-dot')).toHaveAttribute('aria-hidden', 'true');
}

function counts() {
	return screen.getAllByRole('definition').map(dd => dd.querySelector('bdi[dir="auto"]')?.textContent);
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('IMAP QUOTAROOT limits', () => {
	it('reads each aggregate once and never inspects or exposes mailbox data', () => {
		const read = vi.fn();
		const metadata = vi.fn((value: string) => value);
		const data = {
			...report,
			get mailbox() { return metadata('private-mailbox'); },
			get quotaRoot() { return metadata('private-root'); },
			get email() { return metadata('private-user@example.invalid'); }
		};
		for (const [key, value] of Object.entries(report)) {
			Object.defineProperty(data, key, { get() { read(key); return value; } });
		}
		Object.defineProperty(data, 'details', { enumerable: true, get() { throw new Error('private-detail'); } });
		const { container } = render(Panel, { props: { report: data } });
		const region = screen.getByRole('region', { name: 'IMAP QUOTAROOT limits' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.getAllByRole('term').map(dt => dt.textContent)).toEqual([
			'Allowed updates', 'Updates denied due to overflow', 'Cross-tenant updates blocked',
			'Locks retained after session revocation'
		]);
		expect(counts()).toEqual(['1,234', '52', '8', '3']);
		expect(read.mock.calls).toEqual(Object.keys(report).map(key => [key]));
		expect(metadata).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private-');
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('announces each warning independently and together in the same live region', async () => {
		const { rerender } = render(Panel, { props: { report: null, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expectStatus(unavailable, true);
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ report: zero });
		expectStatus(empty, false);
		expect(counts()).toEqual(['0', '0', '0', '0']);
		expect(status.querySelector('dl')).toBeNull();
		for (const [key, message] of Object.entries({
			allowedUpdates: quiet, overflowDenials: overflow, crossTenantBlocks: crossTenant, revokedSessionLatches: revoked
		})) {
			await rerender({ report: { ...zero, [key]: Number.MAX_SAFE_INTEGER } });
			expectStatus(message, key !== 'allowedUpdates');
			expect(counts()).toContain('9,007,199,254,740,991');
		}
		for (const [key, message] of Object.entries({
			overflowDenials: crossTenant + ' ' + revoked,
			crossTenantBlocks: overflow + ' ' + revoked,
			revokedSessionLatches: overflow + ' ' + crossTenant
		})) {
			await rerender({ report: { ...report, [key]: 0 } });
			expectStatus(message, true);
		}
		await rerender({ report });
		expect(screen.getByRole('status')).toBe(status);
		expectStatus(combined, true);
	});

	it('normalizes negative zero before formatting', () => {
		render(Panel, { props: { report: { ...zero, overflowDenials: -0 } } });
		expect(counts()).toEqual(['0', '0', '0', '0']);
		expectStatus(empty, false);
	});

	it.each([
		['controls and bidi marks', '\u0000\u000c\u0085\u061c\u202e\u2069'],
		['line and paragraph separators', '\u2028\u2029'],
		['combining grapheme joiners', '\u034f\u034f'],
		['Hangul fillers', '\u115f\u1160\u3164\uffa0'],
		['variation selectors', '\u180b\ufe00\ufe0f\u{e0100}\u{e01ef}'],
		['space separators (Zs)', ' \u00a0\u1680\u2003\u2007\u202f\u205f\u3000']
	])('strips %s from formatted counts without removing punctuation', (_, marks) => {
		const original = new Intl.NumberFormat('en').format;
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue((n: number) =>
			marks + original(n).replace(',', marks + ',') + marks);
		render(Panel, { props: { report } });
		expect(counts()).toEqual(['1,234', '52', '8', '3']);
	});

	it('withdraws the entire report for missing, inherited, unsafe or throwing counters', async () => {
		const onRefresh = vi.fn();
		const { container, rerender } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [
			null, undefined, {}, Object.assign([], report), Object.assign(() => {}, report),
			new Proxy(report, { getOwnPropertyDescriptor() { throw new Error('private-descriptor'); } })
		];
		for (const key of Object.keys(report)) {
			const missing = { ...report };
			Reflect.deleteProperty(missing, key);
			invalid.push(missing, Object.setPrototypeOf({ ...missing }, report),
				Object.defineProperty({ ...report }, key, { get() { throw new Error('private-detail'); } }));
			for (const value of [-1, 0.1, Infinity, NaN, Number.MAX_SAFE_INTEGER + 1, '0', 'private-value', null, false, 1n]) {
				invalid.push({ ...report, [key]: value });
			}
		}
		for (const value of invalid) {
			await rerender({ report: value as ImapQuotaRootBoundReport | null });
			expect(screen.getByRole('status')).toBe(status);
			expectStatus(unavailable, true);
			expect(container.querySelector('dl, bdi, button')).toBeNull();
			expect(container.innerHTML).not.toContain('private-');
		}
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it('rejects prototype fallback when an earlier getter deletes a later own counter', () => {
		const inherited = vi.fn(() => 42);
		const data = { ...report };
		Object.setPrototypeOf(data, { get revokedSessionLatches() { return inherited(); } });
		Object.defineProperty(data, 'allowedUpdates', {
			get() {
				Reflect.deleteProperty(data, 'revokedSessionLatches');
				return 1;
			}
		});
		expect(Object.hasOwn(data, 'revokedSessionLatches')).toBe(true);
		const { container } = render(Panel, { props: { report: data, onRefresh: vi.fn() } });
		expect(Object.hasOwn(data, 'revokedSessionLatches')).toBe(false);
		expect(inherited).not.toHaveBeenCalled();
		expectStatus(unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
	});

	it('localizes warnings and formal retry guidance in place after a synchronous failure', async () => {
		const onRefresh = () => { throw new Error('private-detail'); };
		const { container } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expectStatus(combined + ' Could not refresh the counts. Please try again.', true);
		expect(container.innerHTML).not.toContain('private-detail');
		setLocale('de');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'de');
		expect(counts()[0]).toBe('1.234');
		expect(button).toHaveAccessibleName('Zahlen aktualisieren');
		expectStatus('Der Server hat Aktualisierungen abgelehnt, die einen Überlauf verursacht hätten. '
			+ 'Der Server hat mandantenübergreifende Aktualisierungen blockiert. '
			+ 'Widerrufene Sitzungen bleiben gesperrt. '
			+ 'Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.', true);
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region', { name: 'IMAP QUOTAROOT 限制' })).toHaveAttribute('lang', 'zh');
		expect(counts()[0]).toBe('1,234');
		expect(button).toHaveAccessibleName('刷新统计');
		expectStatus('服务器已拒绝会导致溢出的更新。服务器已拦截跨租户更新。'
			+ '已撤销的会话仍处于锁定状态。无法刷新统计信息。请您重试。', true);
		expect(button).toHaveFocus();
	});
});

describe('Refresh counts', () => {
	it('keeps focus, blocks duplicate requests, hides errors and allows retry', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => Promise<void>>().mockReturnValueOnce(task.promise).mockResolvedValue(undefined);
		const { container } = render(Panel, { props: { report: zero, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		const status = screen.getByRole('status');
		expect(button).toHaveAttribute('type', 'button');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		button.focus();
		button.click();
		button.click();
		await tick();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(onRefresh.mock.contexts).toEqual([undefined]);
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveFocus();
		expect(button.querySelector('.refresh-spinner[aria-hidden="true"] .sj-spinner--16')).toBeInTheDocument();
		expect(screen.getByRole('status')).toBe(status);
		expectStatus(empty + ' Refreshing counts…', false);
		task.reject(new Error('private-detail'));
		await Promise.allSettled([task.promise]);
		await tick();
		expectStatus(empty + ' Could not refresh the counts. Please try again.', true);
		expect(container.innerHTML).not.toMatch(/private-detail/);
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(button).toHaveFocus();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expectStatus(empty + ' Refresh requested.', false);
	});

	it.each(['report', 'callback'])('ignores late results after replacing the %s', async change => {
		const first = Promise.withResolvers<void>();
		const second = Promise.withResolvers<void>();
		const run = vi.fn<() => Promise<void>>().mockReturnValueOnce(first.promise).mockReturnValue(second.promise);
		const handler = fromStore(writable<() => Promise<void>>(run));
		const { rerender } = render(Panel, { props: { report, get onRefresh() { return handler.current; } } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		await fireEvent.click(button);
		if (change === 'report') await rerender({ report: { ...report } });
		else {
			handler.current = () => second.promise;
			await tick();
		}
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		if (change === 'report') first.resolve();
		else first.reject(new Error('stale'));
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(screen.getByRole('status')).toBe(status);
		expectStatus(combined + ' Refreshing counts…', true);
		second.resolve();
		await second.promise;
		await tick();
		expectStatus(combined + ' Refresh requested.', true);
	});

	it.each(['report', 'callback'])('blurs the connected button before %s withdrawal in its own panel', async change => {
		const task = Promise.withResolvers<void>();
		const onRefresh = () => task.promise;
		const first = render(Panel, { props: { report, onRefresh } });
		const second = render(Panel, { props: { report, onRefresh } });
		const own = within(first.container);
		const other = within(second.container);
		const button = own.getByRole('button');
		const outside = other.getByRole('button');
		const status = own.getByRole('status');
		expect(status.id).not.toBe(other.getByRole('status').id);
		expect(outside).toHaveAttribute('aria-describedby', other.getByRole('status').id);
		const connected: boolean[] = [];
		button.addEventListener('blur', () => connected.push(button.isConnected));
		button.focus();
		await fireEvent.click(button);
		await first.rerender(change === 'report' ? { report: null } : { onRefresh: undefined });
		expect(connected).toEqual([true]);
		expect(own.queryByRole('button')).toBeNull();
		expect(own.getByRole('heading', { level: 2 })).toHaveFocus();
		outside.focus();
		await first.rerender({ report, onRefresh });
		task.reject(new Error('stale'));
		await tick();
		expect(own.getByRole('status')).toBe(status);
		expect(status.textContent).toBe(combined);
		await first.rerender({ report: null });
		expect(outside).toHaveFocus();
	});
});

describe('IMAP QUOTAROOT panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const panel = '.imap-quota-root-bound';
	const button = panel + ' :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps long labels, aligns the spinner and keeps touch targets at least 44 by 44', () => {
		expect(style(panel)?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style('.refresh-spinner')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({ height: 'auto', minHeight: 'var(--control-height)', whiteSpace: 'normal' });
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		const hover = panel + ' :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(button)?.borderColor).toBe('var(--border-active)');
		expect(style(hover)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
	});

	it('preserves focus visibility and system borders in forced colors', () => {
		for (const selector of ['h2:focus', panel + ' :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of [panel, button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});

	it('maintains full contrast while busy, including hover and active states', () => {
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = panel + ' :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
			if (!suffix) expect(style(disabled)?.cursor).toBe('wait');
			else expect(style(disabled)).toBeUndefined();
			expect(style(disabled)?.opacity).toBeFalsy();
			expect(style(disabled, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)',
				color: 'var(--text-secondary)', opacity: '1'
			});
			expect(style(disabled, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(disabled, forced)?.opacity).toBe('1');
			expect(style(disabled, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(disabled, forced)?.borderColor).toMatch(/^GrayText$/i);
		}
	});
});
