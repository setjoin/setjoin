import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type OcspMustStapleReport } from './OcspMustStaplePanel.svelte';
import source from './OcspMustStaplePanel.svelte?raw';

const report: OcspMustStapleReport = {
	missingStapleRefusals: 1234, staleResponseBlocks: 7, clockSkewDenials: 3, latchedRevokedCertificates: 2
};
const empty: OcspMustStapleReport = {
	missingStapleRefusals: -0, staleResponseBlocks: 0, clockSkewDenials: -0, latchedRevokedCertificates: 0
};
const warning = 'Revoked certificates remain blocked even if a later OCSP response reports a good status.';

function expectUnavailable() {
	expect(screen.getByRole('status')).toHaveTextContent(/^The OCSP report is unavailable\. Please try again later\.$/);
	expect(screen.queryByRole('definition')).toBeNull();
	expect(screen.queryByRole('button')).toBeNull();
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('OCSP Must-Staple', () => {
	it('distinguishes refusal events from the current revocation count without exposing metadata', () => {
		const read = vi.fn();
		const data = { ...report };
		for (const field of ['hostname', 'serial', 'issuer', 'url', 'subject']) {
			Object.defineProperty(data, field, { enumerable: true, get: read });
		}
		render(Panel, { props: { report: data } });
		const panel = screen.getByRole('region', { name: 'OCSP Must-Staple (RFC 7633)' });
		expect(panel).toHaveAttribute('lang', 'en');
		expect(read).not.toHaveBeenCalled();
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getAllByRole('term').map(term => term.textContent)).toEqual([
			'Refusals for missing OCSP staples', 'Blocks for stale responses',
			'Denials for clock skew', 'Revoked certificates still blocked'
		]);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['1,234', '7', '3', '2']);
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent(warning);
		expect(status.querySelector('dl')).toBeNull();
	});

	it('distinguishes all-zero counts, each refusal alone and revocation alone', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('No refusals or revoked certificates reported.');
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0']);
		for (const field of Object.keys(report)) {
			await rerender({ report: { ...empty, [field]: Number.MAX_SAFE_INTEGER } });
			expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
			expect(status).toHaveTextContent(field === 'latchedRevokedCertificates'
				? warning : 'OCSP checks blocked some attempts.');
		}
	});

	it('isolates numbers and strips controls, bidi marks, line separators and grapheme joiners', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u0000\u0085\u2066\u034f' + n + '\u202e\u2028\u2029\u034f\u2069'
		);
		render(Panel, { props: { report } });
		const values = screen.getByRole('region').querySelectorAll('dd > bdi[dir="auto"]');
		expect(Array.from(values, node => node.textContent)).toEqual(['1234', '7', '3', '2']);
	});

	it('withdraws the complete report and action for invalid, missing or inherited counts', async () => {
		const { rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [null, {}, Object.assign([], report), Object.assign(() => {}, report)];
		for (const key of Object.keys(report)) {
			const missing = { ...report };
			Reflect.deleteProperty(missing, key);
			invalid.push(missing, Object.setPrototypeOf({ ...missing }, report));
			for (const value of [-1, 0.25, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, '0', false]) {
				invalid.push({ ...report, [key]: value });
			}
		}
		for (const value of invalid) {
			await rerender({ report: value as OcspMustStapleReport | null });
			expectUnavailable();
			expect(screen.getByRole('status')).toBe(status);
		}
		await rerender({ report });
		expect(status).toHaveTextContent(warning);
		expect(screen.getByRole('button')).toBeVisible();
	});

	it('fails closed when an allowed getter throws and never renders its error', () => {
		const data = { ...report, get clockSkewDenials(): number { throw new Error('private-detail'); } };
		const { container } = render(Panel, { props: { report: data, onRefresh: vi.fn() } });
		expectUnavailable();
		expect(container.innerHTML).not.toContain('private-detail');
	});

	it('checks ownership at each read when a getter deletes a later field (TOCTOU)', () => {
		const inherited = vi.fn(() => 0);
		const data = { ...report };
		Object.setPrototypeOf(data, { get latchedRevokedCertificates() { return inherited(); } });
		const first = vi.fn(() => {
			Reflect.deleteProperty(data, 'latchedRevokedCertificates');
			return report.missingStapleRefusals;
		});
		Object.defineProperty(data, 'missingStapleRefusals', { get: first });
		render(Panel, { props: { report: data, onRefresh: vi.fn() } });
		expect(first).toHaveBeenCalledTimes(1);
		expect(inherited).not.toHaveBeenCalled();
		expectUnavailable();
	});

	it('localizes counts and formal retry guidance in place after a synchronous failure', async () => {
		const onRefresh = () => { throw new Error('private-detail'); };
		const { container, rerender } = render(Panel, { props: { report, onRefresh } });
		const panel = screen.getByRole('region');
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		expect(container.innerHTML).not.toContain('private-detail');
		setLocale('de');
		await tick();
		expect(panel).toHaveAttribute('lang', 'de');
		expect(panel).toHaveTextContent('Ablehnungen wegen Zeitabweichungen');
		expect(panel).toHaveTextContent('1.234');
		expect(button).toHaveAccessibleName('Bericht aktualisieren');
		expect(status).toHaveTextContent('Der Bericht konnte nicht aktualisiert werden. Versuchen Sie es erneut.');
		setLocale('zh');
		await tick();
		expect(panel).toHaveAttribute('lang', 'zh');
		expect(panel).toHaveTextContent('因响应过期而拦截的次数');
		expect(panel).toHaveTextContent('1,234');
		expect(button).toHaveAccessibleName('刷新报告');
		expect(button).toHaveFocus();
		expect(status).toHaveTextContent('已吊销的证书仍不可使用。无法刷新报告。请您重试。');
		await rerender({ report: null });
		expect(status).toHaveTextContent('OCSP 报告暂不可用。请您稍后再试。');
	});
});

describe('Refresh', () => {
	it('calls without arguments or a receiver, ignores return data and supports retry after rejection', async () => {
		const metadata = {
			hostname: 'private-host', serial: 'private-serial', issuer: 'private-issuer',
			url: 'private-url', subject: 'private-subject'
		};
		const onRefresh = vi.fn().mockRejectedValueOnce(new Error(metadata.subject)).mockResolvedValueOnce(metadata);
		const { container } = render(Panel, { props: { report: { ...report, ...metadata }, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh report' });
		const status = screen.getByRole('status');
		expect(button).toHaveAttribute('type', 'button');
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(onRefresh.mock.contexts[0]).toBeUndefined();
		expect(status).toHaveTextContent(warning + ' Could not refresh the report. Please try again.');
		expect(container.innerHTML).not.toContain('private-');
		await fireEvent.click(button);
		expect(status).toHaveTextContent(warning + ' Refresh requested.');
		expect(container.innerHTML).not.toContain('private-');
	});

	it('keeps focus and revocation feedback while busy, blocks double clicks and retires stale reports', async () => {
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
		expect(button).toHaveAccessibleName('Refresh report');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(button.querySelector('.sj-spinner--16')?.parentElement).toHaveAttribute('aria-hidden', 'true');
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent(warning + ' Refreshing report…');
		await rerender({ report: { ...report } });
		pending.reject(new Error('late failure'));
		await Promise.allSettled([pending.promise]);
		await tick();
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(status.textContent?.trim()).toBe(warning);
	});

	it.each(['resolve', 'reject'] as const)('ignores stale %s after restoring a callback', async settle => {
		const stale = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const original = vi.fn().mockReturnValueOnce(stale.promise).mockReturnValueOnce(next.promise);
		const handler = fromStore(writable<() => Promise<void>>(original));
		render(Panel, { props: { report, get onRefresh() { return handler.current; } } });
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		handler.current = () => Promise.resolve();
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'false');
		handler.current = original;
		await tick();
		await fireEvent.click(button);
		stale[settle]();
		await Promise.allSettled([stale.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		next.resolve();
		await next.promise;
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent(warning + ' Refresh requested.');
	});

	it.each(['report', 'callback'])('moves focus before disconnect when withdrawing the %s', async change => {
		const props = { report, onRefresh: vi.fn() };
		const first = render(Panel, { props });
		const second = render(Panel, { props });
		const panel = within(first.container);
		const button = panel.getByRole('button');
		const status = panel.getByRole('status');
		const other = within(second.container).getByRole('button');
		expect(other).not.toHaveAttribute('aria-describedby', status.id);
		const blur = vi.fn(() => button.isConnected);
		button.addEventListener('blur', blur);
		button.focus();
		await first.rerender(change === 'report' ? { report: null } : { onRefresh: undefined });
		expect(blur).toHaveReturnedWith(true);
		expect(panel.getByRole('heading', { level: 2 })).toHaveFocus();
		expect(button).not.toBeInTheDocument();
		other.focus();
		await first.rerender(props);
		await first.rerender({ report: null });
		expect(other).toHaveFocus();
		expect(panel.getByRole('status')).toBe(status);
	});
});

describe('OCSP panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.ocsp-panel :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule).find(rule =>
			rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector)
		)?.style;
	}

	it('wraps long labels, preserves the touch target and aligns the spinner', () => {
		expect(style('.ocsp-panel')).toMatchObject({ gridTemplateColumns: 'minmax(0, 1fr)', overflowWrap: 'anywhere' });
		expect(style(button)).toMatchObject({
			height: 'auto', maxWidth: '100%', whiteSpace: 'normal',
			minHeight: 'var(--touch-target-min)', minWidth: 'var(--touch-target-min)'
		});
		expect(style('.ocsp-spinner')?.display).toBe('inline-flex');
	});

	it('keeps disabled borders and text at full opacity even on hover and press', () => {
		const hover = '.ocsp-panel :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--text-caption)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.ocsp-panel :global(button.sj-btn[aria-disabled="true"])')?.cursor).toBe('wait');
		for (const state of ['', ':hover', ':active']) {
			const selector = `.ocsp-panel :global(button.sj-btn[aria-disabled="true"]${state})`;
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

	it('shows keyboard focus on both the button and fallback heading in both color modes', () => {
		for (const selector of ['h2:focus', '.ocsp-panel :global(button.sj-btn:focus-visible)']) {
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)).toMatchObject({
				outline: 'var(--space-0-5) solid Highlight', outlineOffset: 'var(--space-0-5)', boxShadow: 'none'
			});
		}
		for (const selector of ['.ocsp-panel', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		}
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.ocsp-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});
