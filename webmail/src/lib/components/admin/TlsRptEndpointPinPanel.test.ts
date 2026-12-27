import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import Panel, { type TlsRptEndpointPinReport } from './TlsRptEndpointPinPanel.svelte';
import source from './TlsRptEndpointPinPanel.svelte?raw';

const report: TlsRptEndpointPinReport = {
	verifiedEndpoints: 1234, ssrfBlockDenials: 7, sizeCapRefusals: 3, disabledDomainLatches: 2
};
const quiet: TlsRptEndpointPinReport = {
	verifiedEndpoints: 1234, ssrfBlockDenials: 0, sizeCapRefusals: 0, disabledDomainLatches: 0
};
const clear = 'No SSRF blocks, size refusals or domain lockouts reported.';
const blocked = 'SSRF protection blocked endpoint requests.';
const oversize = 'Reports exceeded the size limit and were refused.';
const disabled = 'Reporting was locked out for disabled domains.';
const allWarnings = [blocked, oversize, disabled].join(' ');

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

function expectStatus(message: string, warning: boolean) {
	const status = screen.getByRole('status');
	expect(status.textContent?.trim()).toBe(message);
	const dot = status.querySelector('.tls-rpt-dot');
	expect(dot).toHaveAttribute('aria-hidden', 'true');
	expect(dot?.classList.contains('warning')).toBe(warning);
}

function expectUnavailable() {
	expectStatus('TLS-RPT endpoint counts are unavailable. Please try again later.', true);
	expect(screen.queryByRole('definition')).toBeNull();
	expect(screen.queryByRole('button')).toBeNull();
}

describe('RFC 8460 TLS-RPT endpoint pins', () => {
	it('pairs each aggregate with its label and keeps the live region separate', async () => {
		const { rerender } = render(Panel, { props: { report } });
		const panel = screen.getByRole('region', { name: 'SMTP TLS-RPT endpoint pinning (RFC 8460)' });
		expect(panel).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		const status = within(panel).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('dl')).toBeNull();
		expect(within(panel).getAllByRole('term').map(node => node.textContent)).toEqual([
			'Verified endpoints', 'Requests blocked by SSRF protection', 'Reports refused for exceeding the size limit',
			'Disabled-domain lockouts'
		]);
		const counts = () => within(panel).getAllByRole('definition').map(node => node.textContent);
		expect(counts()).toEqual(['1,234', '7', '3', '2']);
		expectStatus(allWarnings, true);
		await rerender({ report: {
			verifiedEndpoints: Number.MAX_SAFE_INTEGER, ssrfBlockDenials: -0,
			sizeCapRefusals: -0, disabledDomainLatches: -0
		} });
		expect(counts()).toEqual(['9,007,199,254,740,991', '0', '0', '0']);
		expectStatus(clear, false);
	});

	it.each([
		{ counts: { ssrfBlockDenials: 1 }, message: blocked },
		{ counts: { sizeCapRefusals: 1 }, message: oversize },
		{ counts: { disabledDomainLatches: 1 }, message: disabled },
		{ counts: { ssrfBlockDenials: 1, sizeCapRefusals: 1 }, message: blocked + ' ' + oversize },
		{ counts: { ssrfBlockDenials: 1, disabledDomainLatches: 1 }, message: blocked + ' ' + disabled },
		{ counts: { sizeCapRefusals: 1, disabledDomainLatches: 1 }, message: oversize + ' ' + disabled }
	])('announces only the active warnings for $counts', ({ counts, message }) => {
		render(Panel, { props: { report: { ...quiet, verifiedEndpoints: 0, ...counts } } });
		expectStatus(message, true);
	});

	it('distinguishes all-zero counts from missing data', () => {
		render(Panel, { props: { report: { ...quiet, verifiedEndpoints: -0 }, onRefresh: vi.fn() } });
		expectStatus('No TLS-RPT endpoint activity reported.', false);
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['0', '0', '0', '0']);
		expect(screen.getByRole('button')).toHaveAttribute('aria-disabled', 'false');
	});

	it('isolates each localized count and strips controls, separators and invisible marks', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue((n: number) =>
			'\u2066\u0000\u000c\u0085\u00a0\u202f\u034f\u115f\u1160\u3164\uffa0' + n +
			'\u2028\u2029\u202e\u034f\ufe00\ufe0f\u{e0100}\u{e01ef}');
		const { container } = render(Panel, { props: { report } });
		const numbers = container.querySelectorAll('dd bdi[dir="auto"]');
		expect(Array.from(numbers, node => node.textContent)).toEqual(['1234', '7', '3', '2']);
	});

	it('withdraws all counts and refresh on invalid input, then recovers in place', async () => {
		const onRefresh = vi.fn();
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [null, undefined, {}, 'private', Object.assign([], report), Object.assign(() => {}, report)];
		for (const key of Object.keys(report)) {
			const missing = { ...report };
			Reflect.deleteProperty(missing, key);
			invalid.push(missing, Object.setPrototypeOf({ ...missing }, report));
			for (const value of [-1, 0.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, '1', true, null]) {
				invalid.push({ ...report, [key]: value });
			}
		}
		for (const value of invalid) {
			await rerender({ report: value as TlsRptEndpointPinReport | null });
			expectUnavailable();
			expect(screen.getByRole('status')).toBe(status);
		}
		await rerender({ report });
		expect(screen.getByRole('status')).toBe(status);
		expectStatus(allWarnings, true);
		expect(screen.getByRole('button')).toBeVisible();
		expect(screen.getByText('1,234')).toBeVisible();
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it('rejects a throwing ownership check without reading any counter', () => {
		const read = vi.fn();
		const input = new Proxy(report, {
			getOwnPropertyDescriptor() { throw new Error('private-descriptor'); },
			get: read
		});
		render(Panel, { props: { report: input, onRefresh: vi.fn() } });
		expectUnavailable();
		for (const key of Object.keys(report)) expect(read.mock.calls.some(([, k]) => k === key)).toBe(false);
	});

	it.each(Object.keys(report))('fails closed when the %s getter throws', field => {
		const input = Object.defineProperty({ ...report }, field, {
			get() { throw new Error('private-getter'); }
		});
		const { container } = render(Panel, { props: { report: input, onRefresh: vi.fn() } });
		expectUnavailable();
		expect(container.innerHTML).not.toContain('private-getter');
	});

	it.each([
		['verifiedEndpoints', 'ssrfBlockDenials'],
		['verifiedEndpoints', 'sizeCapRefusals'],
		['verifiedEndpoints', 'disabledDomainLatches'],
		['ssrfBlockDenials', 'disabledDomainLatches'],
		['ssrfBlockDenials', 'sizeCapRefusals'],
		['sizeCapRefusals', 'disabledDomainLatches']
	])('rejects prototype fallback if reading %s removes %s', (earlier, later) => {
		const inherited = vi.fn(() => 88);
		const changing = { ...report };
		Object.setPrototypeOf(changing, Object.defineProperty({}, later, { get: inherited }));
		Object.defineProperty(changing, earlier, {
			get() {
				Reflect.deleteProperty(changing, later);
				return 1;
			}
		});
		render(Panel, { props: { report: changing, onRefresh: vi.fn() } });
		expect(Object.hasOwn(changing, later)).toBe(false);
		expect(inherited).not.toHaveBeenCalled();
		expectUnavailable();
	});

	it('localizes simultaneous warnings and synchronous errors without losing focus', async () => {
		const onRefresh = () => { throw new Error('private'); };
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const panel = screen.getByRole('region');
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expectStatus(allWarnings + ' Could not refresh the counts. Please try again.', true);
		setLocale('de');
		await tick();
		expect(panel).toHaveAttribute('lang', 'de');
		expect(panel).toHaveTextContent('Wegen ihrer Größe abgelehnte Berichte');
		expect(panel).toHaveTextContent('1.234');
		expect(button).toHaveAccessibleName('Zahlen aktualisieren');
		expectStatus('Der SSRF-Schutz hat Anfragen an Endpunkte blockiert. ' +
			'Zu große Berichte wurden abgelehnt. ' +
			'Für deaktivierte Domains wurde der Berichtsversand gesperrt. ' +
			'Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.', true);
		setLocale('zh');
		await tick();
		expect(panel).toHaveAttribute('lang', 'zh');
		expect(panel).toHaveTextContent('因超出大小限制而拒绝的报告数');
		expect(panel).toHaveTextContent('1,234');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(button).toHaveFocus();
		expectStatus('SSRF 防护已拦截端点请求。部分报告因超出大小限制而被拒绝。已锁定停用域的报告发送功能。无法刷新统计信息。请您重试。', true);
		await rerender({ report: null });
		expectStatus('暂时无法获取 TLS-RPT 端点统计信息。请您稍后再试。', true);
		setLocale('de');
		await tick();
		expectStatus('Die Zahlen zu TLS-RPT-Endpunkten sind nicht verfügbar. Versuchen Sie es später erneut.', true);
	});
});

describe('Scoped refresh', () => {
	it('reads each count once, ignores endpoint and report data and never forwards or renders refresh details', async () => {
		const privateData = {
			domain: 'private-domain', uri: 'private-uri', email: 'private-email', json: 'private-report'
		};
		const metadata = vi.fn(() => { throw new Error('private-metadata'); });
		const input = { ...quiet, ...privateData };
		for (const key of Object.keys(privateData)) Object.defineProperty(input, key, { get: metadata });
		const reads = Object.entries(quiet).map(([key, value]) => {
			const read = vi.fn(() => value);
			Object.defineProperty(input, key, { get: read });
			return read;
		});
		const onRefresh = vi.fn().mockRejectedValueOnce(new Error(privateData.uri)).mockResolvedValueOnce(privateData);
		const { container } = render(Panel, { props: { report: input, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		expect(button).toHaveAttribute('type', 'button');
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		expect(container.innerHTML).not.toContain('private');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(onRefresh.mock.contexts[0]).toBeUndefined();
		expectStatus(clear + ' Could not refresh the counts. Please try again.', true);
		expect(container.innerHTML).not.toContain('private');
		await fireEvent.click(button);
		expectStatus(clear + ' Refresh requested.', false);
		expect(container.innerHTML).not.toContain('private');
		expect(metadata).not.toHaveBeenCalled();
		for (const read of reads) expect(read).toHaveBeenCalledTimes(1);
	});

	it('blocks duplicate clicks and retires a pending failure on report replacement', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn(() => pending.promise);
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		button.click();
		button.click();
		await tick();
		expect(onRefresh).toHaveBeenCalledTimes(1);
		expect(button).toHaveFocus();
		expect(button).toHaveAccessibleName('Refresh counts');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(button).toHaveAccessibleDescription(allWarnings + ' Refreshing counts…');
		expect(button.querySelector('.sj-spinner--16')?.parentElement).toHaveAttribute('aria-hidden', 'true');
		expect(screen.getByRole('status')).toBe(status);
		expectStatus(allWarnings + ' Refreshing counts…', true);
		await rerender({ report: quiet });
		pending.reject(new Error('late'));
		await expect(pending.promise).rejects.toThrow('late');
		await tick();
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expectStatus(clear, false);
	});

	it.each(['resolve', 'reject'] as const)('ignores a stale %s after restoring a handler', async settle => {
		const stale = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(stale.promise).mockReturnValueOnce(next.promise);
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		await rerender({ onRefresh: vi.fn() });
		expect(button).toHaveAttribute('aria-busy', 'false');
		await rerender({ onRefresh });
		await fireEvent.click(button);
		stale[settle]();
		await Promise.allSettled([stale.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expectStatus(allWarnings + ' Refreshing counts…', true);
		next.resolve();
		await next.promise;
		await tick();
		expectStatus(allWarnings + ' Refresh requested.', true);
	});

	it.each(['report', 'callback'])('moves focus before disconnect only in the panel losing its %s', async change => {
		const props = { report, onRefresh: vi.fn() };
		const first = render(Panel, { props });
		const second = render(Panel, { props: { ...props } });
		const panel = within(first.container);
		const button = panel.getByRole('button');
		const heading = panel.getByRole('heading', { level: 2 });
		const status = panel.getByRole('status');
		const other = within(second.container).getByRole('button');
		const otherStatus = within(second.container).getByRole('status');
		expect(otherStatus.id).not.toBe(status.id);
		expect(other).toHaveAttribute('aria-describedby', otherStatus.id);
		expect(button).toHaveAttribute('aria-describedby', status.id);
		const blur = vi.fn(() => button.isConnected);
		button.addEventListener('blur', blur);
		button.focus();
		await first.rerender(change === 'report' ? { report: null } : { onRefresh: undefined });
		expect(blur).toHaveBeenCalledTimes(1);
		expect(blur).toHaveReturnedWith(true);
		expect(heading).toHaveFocus();
		expect(heading).toHaveAttribute('tabindex', '-1');
		expect(button).not.toBeInTheDocument();
		other.focus();
		await first.rerender(props);
		await first.rerender({ report: null });
		expect(other).toHaveFocus();
		expect(panel.getByRole('status')).toBe(status);
	});
});

describe('Panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const button = '.tls-rpt-pin :global(button.sj-btn)';
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule).find(rule => {
			const selectors = rule.selectorText.replaceAll("'", '"');
			return selectors === selector || selectors.split(/,\s*/).includes(selector);
		})?.style;
	}

	it('wraps long labels, preserves the touch target and aligns the spinner', () => {
		expect(style(button)).toMatchObject({
			height: 'auto', maxWidth: '100%', whiteSpace: 'normal',
			minWidth: 'var(--control-height)', minHeight: 'var(--control-height)'
		});
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		expect(style('.tls-rpt-spinner')?.display).toBe('inline-flex');
	});

	it('maintains disabled contrast at rest, on hover and while pressed', () => {
		const hover = '.tls-rpt-pin :global(button.sj-btn:hover:not(:disabled, [aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--text-caption)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.tls-rpt-pin :global(button.sj-btn[aria-disabled="true"])')?.cursor).toBe('wait');
		for (const state of ['', ':hover', ':active']) {
			const selector = '.tls-rpt-pin :global(button.sj-btn[aria-disabled="true"]' + state + ')';
			expect(style(selector, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)',
				color: 'var(--text-secondary)', opacity: '1'
			});
			expect(style(selector, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(selector, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(selector, forced)?.borderColor).toMatch(/^GrayText$/i);
			expect(style(selector, forced)?.opacity).toBe('1');
		}
	});

	it('keeps focus visible on both the button and its fallback heading', () => {
		for (const selector of ['h2:focus', '.tls-rpt-pin :global(button.sj-btn:focus-visible)']) {
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)).toMatchObject({
				outline: 'var(--space-0-5) solid Highlight', outlineOffset: 'var(--space-0-5)', boxShadow: 'none'
			});
		}
		expect(style('.tls-rpt-pin', forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		expect(style(button, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
	});
});
