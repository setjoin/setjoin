import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type AlpnProtocolAllowReport } from './AlpnProtocolAllowPanel.svelte';
import source from './AlpnProtocolAllowPanel.svelte?raw';

const report: AlpnProtocolAllowReport = {
	crossProtocolRefusals: 1234, missingOfferDenials: 2, duplicateTokenBlocks: 3,
	oversizedTokenBlocks: 4, downgradeRejections: 5
};
const empty: AlpnProtocolAllowReport = {
	crossProtocolRefusals: -0, missingOfferDenials: 0, duplicateTokenBlocks: 0,
	oversizedTokenBlocks: -0, downgradeRejections: 0
};

function count(label: string) {
	return screen.getByText(label, { selector: 'dt' }).nextElementSibling;
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('TLS listener ALPN allowlist', () => {
	it('reads only the five counters, without enumerating or rendering handshake metadata', () => {
		const readCount = vi.fn(() => report.duplicateTokenBlocks);
		const readDetails = vi.fn(() => 'private-details');
		const data = {
			...report, hostname: 'private-host', ip: 'private-address',
			clientTokens: ['private-token'], certificateSubject: 'private-subject'
		};
		Object.defineProperty(data, 'duplicateTokenBlocks', { get: readCount });
		Object.defineProperty(data, 'handshake', { enumerable: true, get: readDetails });
		const { container } = render(Panel, { props: { report: data } });
		expect(screen.getByRole('region', { name: 'TLS listener ALPN allowlist' })).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		expect(readCount).toHaveBeenCalledTimes(1);
		expect(readDetails).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private-');
		expect(container.querySelectorAll('dd > bdi[dir="auto"]')).toHaveLength(5);
		expect(count('Cross-protocol requests refused')).toHaveTextContent(/^1,234$/);
		expect(count('Handshakes denied without an ALPN offer')).toHaveTextContent(/^2$/);
		expect(count('Duplicate ALPN tokens blocked')).toHaveTextContent(/^3$/);
		expect(count('Oversized ALPN tokens blocked')).toHaveTextContent(/^4$/);
		expect(count('Protocol downgrades rejected')).toHaveTextContent(/^5$/);
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent(/^The listener rejected TLS handshakes\.$/);
		expect(status.querySelector('dl')).toBeNull();
	});

	it('normalizes negative zero and flags any individual denial without adding the counts', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent(/^No ALPN denials reported\.$/);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0', '0']);
		for (const key of Object.keys(report)) {
			await rerender({ report: { ...empty, [key]: Number.MAX_SAFE_INTEGER } });
			expect(status).toHaveTextContent(/^The listener rejected TLS handshakes\.$/);
			expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		}
	});

	it('withdraws the entire report if an allowed getter throws after four valid counts', async () => {
		const onRefresh = vi.fn();
		const { container, rerender } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const unreadable = Object.defineProperty({ ...report }, 'downgradeRejections', {
			get() { throw new Error('private-subject'); }
		});
		await rerender({ report: unreadable });
		expect(status).toHaveTextContent('ALPN counts are unavailable.');
		expect(container.querySelector('dl, bdi, button')).toBeNull();
		expect(container.innerHTML).not.toContain('private-subject');
		expect(onRefresh).not.toHaveBeenCalled();
		await rerender({ report: empty });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('No ALPN denials reported.');
		expect(screen.getByRole('button')).toBeVisible();
	});

	it('rejects cross-field TOCTOU when an earlier getter deletes a later own property', () => {
		const onRefresh = vi.fn();
		const mutated = Object.assign(Object.create(report), report);
		Object.defineProperty(mutated, 'crossProtocolRefusals', {
			enumerable: true,
			configurable: true,
			get() {
				Reflect.deleteProperty(this, 'downgradeRejections');
				return 1;
			}
		});
		const { container } = render(Panel, { props: { report: mutated as AlpnProtocolAllowReport, onRefresh } });
		expect(screen.getByRole('status')).toHaveTextContent('ALPN counts are unavailable.');
		expect(container.querySelector('dl, bdi, button')).toBeNull();
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it('requires every counter to be an own nonnegative safe integer', async () => {
		const onRefresh = vi.fn();
		const { container, rerender } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [null, {}, Object.assign([], report), Object.assign(() => {}, report)];
		for (const key of Object.keys(report)) {
			const missing = { ...report };
			Reflect.deleteProperty(missing, key);
			invalid.push(missing, Object.setPrototypeOf({ ...missing }, report));
			for (const value of [-1, 1.5, '0', 'private-token', false, null, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1]) {
				invalid.push({ ...report, [key]: value });
			}
		}
		for (const value of invalid) {
			await rerender({ report: value as AlpnProtocolAllowReport | null });
			expect(screen.getByRole('status')).toBe(status);
			expect(status).toHaveTextContent('ALPN counts are unavailable. Please try again later.');
			expect(container.querySelector('dl, bdi, button')).toBeNull();
			expect(container.innerHTML).not.toContain('private-token');
		}
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it('strips control, format, line and paragraph separators and combining grapheme joiners', () => {
		const original = new Intl.NumberFormat('en').format;
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u0000\u0085\u061c\u034f\u202e' + original(n) + '\u2028\u2029\ufeff\u034f'
		);
		render(Panel, { props: { report } });
		expect(count('Cross-protocol requests refused')?.textContent).toBe('1,234');
	});

	it('localizes numbers, formal retry guidance and sentence spacing without losing focus', async () => {
		const onRefresh = () => { throw new Error('private-detail'); };
		render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		expect(document.body.innerHTML).not.toContain('private-detail');
		setLocale('de');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'de');
		expect(count('Abgewiesene protokollübergreifende Anfragen')).toHaveTextContent('1.234');
		expect(button).toHaveAccessibleName('Zahlen aktualisieren');
		expect(status).toHaveTextContent('abgelehnt. Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.');
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'zh');
		expect(count('拒绝跨协议请求的次数')).toHaveTextContent('1,234');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(status).toHaveTextContent('监听器拒绝了部分 TLS 握手。无法刷新统计信息。请您重试。');
		expect(button).toHaveFocus();
	});
});

describe('Refresh counts', () => {
	it('blocks duplicate activation, hides spinner announcements and recovers from a redacted failure', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(task.promise);
		render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		button.focus();
		button.click();
		button.click();
		await tick();
		await fireEvent.click(button);
		expect(onRefresh.mock.calls).toEqual([[]]);
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button.querySelector('.alpn-spinner[aria-hidden="true"] .sj-spinner--16')).toBeVisible();
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Refreshing counts…');
		task.reject(new Error('private-detail'));
		await expect(task.promise).rejects.toThrow('private-detail');
		await tick();
		expect(status).toHaveTextContent('Could not refresh the counts. Please try again.');
		expect(document.body.innerHTML).not.toContain('private-detail');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(button).toHaveFocus();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(status).toHaveTextContent('The listener rejected TLS handshakes. Refresh requested.');
		expect(status).not.toHaveTextContent('Could not refresh');
	});

	it.each(['report', 'callback'])('ignores stale results after replacing the %s', async change => {
		const old = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const run = vi.fn().mockReturnValueOnce(old.promise).mockReturnValueOnce(next.promise);
		const callback = fromStore(writable<() => Promise<void>>(run));
		const { rerender } = render(Panel, { props: { report, get onRefresh() { return callback.current; } } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		await fireEvent.click(button);
		if (change === 'report') await rerender({ report: { ...report } });
		else {
			callback.current = () => next.promise;
			await tick();
		}
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		if (change === 'report') old.resolve();
		else old.reject(new Error('private-detail'));
		await Promise.allSettled([old.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(status).toHaveTextContent('Refreshing counts…');
		next.resolve();
		await next.promise;
		await tick();
		expect(status).toHaveTextContent('Refresh requested.');
	});

	it.each(['report', 'callback'])('moves focus before %s withdrawal only in the affected panel', async change => {
		const onRefresh = vi.fn();
		const first = render(Panel, { props: { report, onRefresh } });
		const second = render(Panel, { props: { report, onRefresh } });
		const own = within(first.container);
		const other = within(second.container);
		const button = own.getByRole('button');
		const outside = other.getByRole('button');
		expect(own.getByRole('status').id).not.toBe(other.getByRole('status').id);
		expect(outside).toHaveAttribute('aria-describedby', other.getByRole('status').id);
		const connected: boolean[] = [];
		button.addEventListener('blur', () => connected.push(button.isConnected));
		button.focus();
		await first.rerender(change === 'report' ? { report: null } : { onRefresh: true as unknown as () => void });
		expect(connected).toEqual([true]);
		expect(own.queryByRole('button')).toBeNull();
		expect(own.getByRole('heading', { level: 2 })).toHaveFocus();
		outside.focus();
		await first.rerender({ report, onRefresh });
		await first.rerender({ report: null });
		expect(outside).toHaveFocus();
	});
});

describe('ALPN panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.alpn-panel :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels, aligns the spinner and uses the 44px touch target in both dimensions', () => {
		expect(style('.alpn-panel')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style('.alpn-spinner')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({ height: 'auto', whiteSpace: 'normal', maxWidth: '100%' });
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
	});

	it('preserves heading and button focus and system borders in forced colors', () => {
		for (const selector of ['h2:focus', '.alpn-panel :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.alpn-panel', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		}
		expect(style('.alpn-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});

	it('keeps busy text and borders legible at rest, on hover and while pressed', () => {
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.alpn-panel :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
			if (!suffix) expect(style(disabled)?.cursor).toBe('wait');
			expect(style(disabled)?.opacity || '1').toBe('1');
			expect(style(disabled, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)', color: 'var(--text-secondary)', opacity: '1'
			});
			expect(style(disabled, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(disabled, forced)?.opacity).toBe('1');
			expect(style(disabled, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(disabled, forced)?.borderColor).toMatch(/^GrayText$/i);
		}
	});
});
