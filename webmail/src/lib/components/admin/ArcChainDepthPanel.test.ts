import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import Panel, { type ArcChainDepthReport } from './ArcChainDepthPanel.svelte';
import source from './ArcChainDepthPanel.svelte?raw';

const report: ArcChainDepthReport = {
	verifiedChains: 1234, brokenCvDenials: 24, depthCapRefusals: 7, revokedSignerBlocks: 3
};
const empty: ArcChainDepthReport = {
	verifiedChains: -0, brokenCvDenials: 0, depthCapRefusals: -0, revokedSignerBlocks: 0
};
const brokenCv = 'Some chains failed the cv check.';
const depth = 'Some chains exceeded the depth limit.';
const revoked = 'Revoked signers were blocked.';
const warnings = [brokenCv, depth, revoked].join(' ');
const unavailable = 'ARC counts are unavailable. Please try again later.';

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

function checkStatus(text: string, warning: boolean) {
	const status = screen.getByRole('status');
	expect(status.textContent).toBe(text);
	const dot = status.querySelector('.arc-dot');
	expect(dot).toHaveAttribute('aria-hidden', 'true');
	expect(dot?.classList.contains('arc-warning')).toBe(warning);
	return status;
}

function checkUnavailable() {
	checkStatus(unavailable, true);
	expect(screen.queryByRole('definition')).toBeNull();
	expect(screen.queryByRole('button')).toBeNull();
}

describe('ARC chain depth', () => {
	it('shows all four totals and warnings without reading message or signer metadata', () => {
		const metadata = vi.fn(() => 'private');
		const extra = {
			...report,
			get domain() { return metadata(); },
			get selector() { return metadata(); },
			get sender() { return metadata(); },
			get headers() { return metadata(); }
		};
		const { container } = render(Panel, { props: { report: extra } });
		const panel = screen.getByRole('region', { name: 'ARC chain depth (RFC 8617)' });
		expect(panel).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getAllByRole('term').map(term => term.textContent)).toEqual([
			'Verified chains',
			'Denials for failed chain validation (cv)',
			'Chains refused for exceeding the depth limit',
			'Blocks for revoked signers'
		]);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['1,234', '24', '7', '3']);
		const status = checkStatus(warnings, true);
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('dl')).toBeNull();
		expect(metadata).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private');
	});

	it('distinguishes zero activity, verified chains and every individual warning in the same live region', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = checkStatus('No ARC activity reported.', false);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0']);
		await rerender({ report: { ...empty, verifiedChains: Number.MAX_SAFE_INTEGER } });
		expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		expect(checkStatus('Chains verified. No denials or blocks reported.', false)).toBe(status);
		await rerender({ report: { ...empty, brokenCvDenials: 1 } });
		expect(checkStatus(brokenCv, true)).toBe(status);
		await rerender({ report: { ...empty, depthCapRefusals: 1 } });
		expect(checkStatus(depth, true)).toBe(status);
		await rerender({ report: { ...empty, revokedSignerBlocks: 1 } });
		expect(checkStatus(revoked, true)).toBe(status);
	});

	it('isolates formatted counts and strips controls, bidi marks, separators and grapheme joiners', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u0000\u0085\u2066\u034f' + n + '\u202e\u2028\u2029\u2069\u034f'
		);
		render(Panel, { props: { report } });
		const values = screen.getByRole('region').querySelectorAll('dd bdi[dir="auto"]');
		expect(Array.from(values, node => node.textContent)).toEqual(['1234', '24', '7', '3']);
	});

	it.each(Object.keys(report))('refuses an inherited %s', key => {
		const inherited = { ...report };
		Reflect.deleteProperty(inherited, key);
		Object.setPrototypeOf(inherited, report);
		render(Panel, { props: { report: inherited, onRefresh: vi.fn() } });
		checkUnavailable();
	});

	it.each(['brokenCvDenials', 'depthCapRefusals', 'revokedSignerBlocks'])(
		'rejects prototype fallback when reading verifiedChains removes %s',
		key => {
			const fallback = vi.fn(() => 0);
			const changing = {
				...report,
				get verifiedChains() {
					Reflect.deleteProperty(this, key);
					return 1;
				}
			};
			Object.setPrototypeOf(changing, { get [key]() { return fallback(); } });
			expect(Object.hasOwn(changing, key)).toBe(true);
			render(Panel, { props: { report: changing, onRefresh: vi.fn() } });
			expect(Object.hasOwn(changing, key)).toBe(false);
			expect(fallback).not.toHaveBeenCalled();
			checkUnavailable();
		}
	);

	it('handles a throwing counter getter without leaking details or showing partial counts', () => {
		const broken = { ...report, get depthCapRefusals(): number { throw new Error('private'); } };
		const { container } = render(Panel, { props: { report: broken, onRefresh: vi.fn() } });
		checkUnavailable();
		expect(container.innerHTML).not.toContain('private');
	});

	it('reads each counter once across refresh and locale changes', async () => {
		const read = vi.fn((key: keyof ArcChainDepthReport) => report[key]);
		const once = {
			get verifiedChains() { return read('verifiedChains'); },
			get brokenCvDenials() { return read('brokenCvDenials'); },
			get depthCapRefusals() { return read('depthCapRefusals'); },
			get revokedSignerBlocks() { return read('revokedSignerBlocks'); }
		};
		render(Panel, { props: { report: once, onRefresh: vi.fn() } });
		await fireEvent.click(screen.getByRole('button'));
		setLocale('de');
		await tick();
		expect(read.mock.calls.flat()).toEqual(Object.keys(report));
		expect(screen.getByText('1.234')).toBeVisible();
	});

	it.each([
		null, {}, Object.assign([], report), { ...report, verifiedChains: '1' },
		{ ...report, brokenCvDenials: NaN }, { ...report, depthCapRefusals: Infinity },
		{ ...report, revokedSignerBlocks: -1 }, { ...report, verifiedChains: 0.5 },
		{ ...report, brokenCvDenials: Number.MAX_SAFE_INTEGER + 1 },
		{ ...report, depthCapRefusals: null }, { ...report, revokedSignerBlocks: true }
	].map(value => ({ value })))('withdraws all counts and refresh for invalid report %# and recovers', async ({ value }) => {
		const { rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = checkStatus(warnings, true);
		await rerender({ report: value as ArcChainDepthReport | null });
		expect(screen.getByRole('status')).toBe(status);
		checkUnavailable();
		await rerender({ report });
		expect(checkStatus(warnings, true)).toBe(status);
		expect(screen.getByRole('button')).toBeVisible();
		expect(screen.getByText('1,234')).toBeVisible();
	});
});

describe('ARC count refresh', () => {
	it('calls refresh without a receiver, prevents duplicate requests and keeps focus and findings through retry', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(pending.promise).mockResolvedValueOnce(undefined);
		const { container } = render(Panel, { props: { report, onRefresh } });
		const status = checkStatus(warnings, true);
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		expect(button).toHaveAttribute('type', 'button');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		const icon = button.querySelector('svg');
		expect(icon).toHaveAttribute('aria-hidden', 'true');
		expect(icon).toHaveAttribute('width', '16');
		expect(icon).toHaveAttribute('height', '16');
		button.focus();
		button.click();
		button.click();
		await tick();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(onRefresh.mock.contexts).toEqual([undefined]);
		expect(button).toHaveFocus();
		expect(button).not.toBeDisabled();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button.querySelector('.arc-spinner[aria-hidden="true"] .sj-spinner--16')).toBeVisible();
		expect(checkStatus(warnings + ' Refreshing ARC counts…', true)).toBe(status);
		pending.reject(new Error('private'));
		await waitFor(() => checkStatus(warnings + ' Could not refresh ARC counts. Please try again.', true));
		expect(container.innerHTML).not.toContain('private');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		await waitFor(() => checkStatus(warnings + ' Refresh requested.', true));
		expect(button).toHaveFocus();
	});

	it('announces refresh failure even without chain warnings and updates formal guidance in place', async () => {
		const onRefresh = () => { throw new Error('private'); };
		const { container, rerender } = render(Panel, { props: { report: empty, onRefresh } });
		const region = screen.getByRole('region');
		const button = screen.getByRole('button');
		const status = checkStatus('No ARC activity reported.', false);
		button.focus();
		await fireEvent.click(button);
		checkStatus('No ARC activity reported. Could not refresh ARC counts. Please try again.', true);
		await rerender({ report });
		await fireEvent.click(button);
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveTextContent('1.234');
		expect(button).toHaveAccessibleName('Zahlen aktualisieren');
		expect(checkStatus('Einige Ketten haben die cv-Prüfung nicht bestanden. ' +
			'Einige Ketten haben die maximale Tiefe überschritten. Signierer mit widerrufener Berechtigung wurden blockiert. ' +
			'Die ARC-Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.', true)).toBe(status);
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveTextContent('1,234');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(button).toHaveFocus();
		expect(checkStatus('部分链未通过 cv 检查。部分链超过了深度上限。' +
			'已拦截资格被撤销的签名者。无法刷新 ARC 统计数据。请您重试。', true)).toBe(status);
		expect(container.innerHTML).not.toContain('private');
	});

	it.each(['report', 'callback'])('ignores late results after replacing the %s', async change => {
		const stale = Promise.withResolvers<void>();
		const current = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(stale.promise).mockReturnValueOnce(current.promise);
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		if (change === 'report') await rerender({ report: { ...report } });
		else await rerender({ onRefresh: () => current.promise });
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		if (change === 'report') stale.reject(new Error('private'));
		else stale.resolve();
		await Promise.allSettled([stale.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		checkStatus(warnings + ' Refreshing ARC counts…', true);
		current.resolve();
		await waitFor(() => checkStatus(warnings + ' Refresh requested.', true));
	});

	it('retires a pending refresh even if the same report returns after withdrawal', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn(() => pending.promise);
		const { rerender } = render(Panel, { props: { report: empty, onRefresh } });
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		const status = checkStatus('No ARC activity reported. Refreshing ARC counts…', false);
		await rerender({ report: null });
		checkUnavailable();
		expect(screen.getByRole('heading')).toHaveFocus();
		await rerender({ report: empty });
		pending.reject(new Error('private'));
		await Promise.allSettled([pending.promise]);
		await tick();
		expect(checkStatus('No ARC activity reported.', false)).toBe(status);
		expect(screen.getByRole('button')).toHaveAttribute('aria-busy', 'false');
	});

	it.each(['report', 'callback'])('moves focus before disconnect on %s withdrawal only in its own panel', async change => {
		const props = { report, onRefresh: vi.fn() };
		const first = render(Panel, { props });
		const second = render(Panel, { props });
		const panel = within(first.container);
		const button = panel.getByRole('button');
		const status = panel.getByRole('status');
		const other = within(second.container).getByRole('button');
		expect(other).not.toHaveAttribute('aria-describedby', status.id);
		const connectedAtBlur: boolean[] = [];
		button.addEventListener('blur', () => connectedAtBlur.push(button.isConnected));
		button.focus();
		await first.rerender(change === 'report' ? { report: null } : { onRefresh: undefined });
		expect(connectedAtBlur).toEqual([true]);
		expect(panel.getByRole('heading', { level: 2 })).toHaveFocus();
		expect(button).not.toBeInTheDocument();
		other.focus();
		await first.rerender(props);
		await first.rerender({ report: null });
		expect(other).toHaveFocus();
		expect(panel.getByRole('status')).toBe(status);
	});
});

describe('ARC chain depth panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const button = '.arc-chain-depth :global(button.sj-btn)';
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels, aligns the spinner and uses 44 by 44 touch targets', () => {
		expect(style('.arc-spinner')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({ height: 'auto', minHeight: 'var(--control-height)', maxWidth: '100%', whiteSpace: 'normal' });
		const spacing = readFileSync(join(dirname(fileURLToPath(import.meta.url)), '../../theme/spacing.css'), 'utf8');
		expect(spacing).toMatch(/--touch-target-min:\s*44px;/);
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
	});

	it('keeps the disabled border opaque at rest, on hover and while pressed', () => {
		const disabled = '.arc-chain-depth :global(button.sj-btn[aria-disabled="true"]';
		expect(style(disabled + ')')?.cursor).toBe('wait');
		expect(style(button, normal)?.borderColor).toBe('var(--text-caption)');
		for (const state of ['', ':hover', ':active']) {
			const selector = disabled + state + ')';
			expect(style(selector, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)',
				color: 'var(--text-secondary)', opacity: '1'
			});
			expect(style(selector, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(selector, forced)?.opacity).toBe('1');
			expect(style(selector, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(selector, forced)?.borderColor).toMatch(/^GrayText$/i);
		}
	});

	it('provides visible keyboard and programmatic focus in both color modes', () => {
		for (const selector of ['h2:focus', '.arc-chain-depth :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.arc-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});
