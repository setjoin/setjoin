import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import Panel, { type X509KeyUsageStrictReport } from './X509KeyUsageStrictPanel.svelte';
import source from './X509KeyUsageStrictPanel.svelte?raw';

const report: X509KeyUsageStrictReport = {
	verifiedCerts: 1234, caMismatchDenials: 7, nonCriticalBlocks: 3, compromisedAnchorLatches: 2
};
const quiet: X509KeyUsageStrictReport = {
	verifiedCerts: 1234, caMismatchDenials: 0, nonCriticalBlocks: 0, compromisedAnchorLatches: 0
};
const clear = 'No denials, blocks or compromised trust anchors reported.';
const mismatch = 'Certificates were denied because KeyUsage did not match the CA flag.';
const nonCritical = 'Certificates were blocked because KeyUsage was not marked critical.';
const compromised = 'Compromised trust anchors remain blocked.';
const allWarnings = [mismatch, nonCritical, compromised].join(' ');

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

function expectStatus(message: string, warning: boolean) {
	const status = screen.getByRole('status');
	expect(status.textContent?.trim()).toBe(message);
	const dot = status.querySelector('.status-dot');
	expect(dot).toHaveAttribute('aria-hidden', 'true');
	expect(dot?.classList.contains('warning')).toBe(warning);
}

function expectUnavailable() {
	expectStatus('KeyUsage counts are unavailable. Please try again later.', true);
	expect(screen.queryByRole('definition')).toBeNull();
	expect(screen.queryByRole('button')).toBeNull();
}

describe('X.509 strict KeyUsage checks', () => {
	it('pairs each aggregate with its label and keeps the live region separate', async () => {
		const { rerender } = render(Panel, { props: { report } });
		const panel = screen.getByRole('region', { name: 'X.509 strict KeyUsage checks' });
		expect(panel).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		const status = within(panel).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('dl')).toBeNull();
		expect(within(panel).getAllByRole('term').map(node => node.textContent)).toEqual([
			'Verified certificates', 'CA mismatch denials',
			'Blocks for non-critical KeyUsage', 'Compromised trust anchors still blocked'
		]);
		const counts = () => within(panel).getAllByRole('definition').map(node => node.textContent);
		expect(counts()).toEqual(['1,234', '7', '3', '2']);
		expectStatus(allWarnings, true);
		await rerender({ report: {
			verifiedCerts: Number.MAX_SAFE_INTEGER, caMismatchDenials: -0,
			nonCriticalBlocks: -0, compromisedAnchorLatches: -0
		} });
		expect(counts()).toEqual(['9,007,199,254,740,991', '0', '0', '0']);
		expectStatus(clear, false);
	});

	it.each([
		{ field: 'caMismatchDenials', message: mismatch },
		{ field: 'nonCriticalBlocks', message: nonCritical },
		{ field: 'compromisedAnchorLatches', message: compromised }
	])('explains the warning for $field even in isolation', ({ field, message }) => {
		render(Panel, { props: { report: { ...quiet, [field]: 1 } } });
		expectStatus(message, true);
	});

	it('distinguishes zero activity from unavailable counts and verified certificates', async () => {
		const { rerender } = render(Panel, { props: { report: null } });
		expectUnavailable();
		await rerender({ report: { ...quiet, verifiedCerts: -0 } });
		expectStatus('No certificate activity reported.', false);
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['0', '0', '0', '0']);
		await rerender({ report: quiet });
		expectStatus(clear, false);
	});

	it('keeps a compromised trust anchor warning visible when no certificates were verified', async () => {
		const { rerender } = render(Panel, { props: { report: { ...report, verifiedCerts: 0 } } });
		expectStatus(allWarnings, true);
		await rerender({ report: { ...report, verifiedCerts: 0, nonCriticalBlocks: 0 } });
		expectStatus(mismatch + ' ' + compromised, true);
		await rerender({ report: { ...quiet, verifiedCerts: 0, compromisedAnchorLatches: 1 } });
		expectStatus(compromised, true);
	});

	it.each([
		['controls, bidi marks, line separators and combining grapheme joiners', '\u0000\u000c\u0085\u2066\u202e\u2028\u2029\u034f'],
		['Hangul fillers', '\u115f\u1160\u3164\uffa0'],
		['variation selectors including supplementary and Mongolian forms', '\u180b\u180f\ufe00\ufe0f\u{e0100}\u{e01ef}'],
		['Zs space separators', ' \u00a0\u1680\u2003\u2007\u202f\u205f\u3000']
	])('strips %s from every isolated number', (_, marks) => {
		const format = new Intl.NumberFormat('en').format;
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue((n: number) =>
			marks + format(n).split('').join(marks) + marks);
		const { container } = render(Panel, { props: { report } });
		const numbers = container.querySelectorAll('dd bdi[dir="auto"]');
		expect(Array.from(numbers, node => node.textContent)).toEqual(['1,234', '7', '3', '2']);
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
			for (const value of [-1, 0.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, '1', 1n, true, null, [1]]) {
				invalid.push({ ...report, [key]: value });
			}
		}
		for (const value of invalid) {
			await rerender({ report: value as X509KeyUsageStrictReport | null });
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

	it.each(Object.keys(report))('fails closed when the %s getter throws', field => {
		const input = Object.defineProperty({ ...report }, field, {
			get() { throw new Error('private-getter'); }
		});
		const { container } = render(Panel, { props: { report: input, onRefresh: vi.fn() } });
		expectUnavailable();
		expect(container.innerHTML).not.toContain('private-getter');
	});

	it.each([
		['verifiedCerts', 'caMismatchDenials'],
		['verifiedCerts', 'nonCriticalBlocks'],
		['verifiedCerts', 'compromisedAnchorLatches'],
		['caMismatchDenials', 'compromisedAnchorLatches'],
		['caMismatchDenials', 'nonCriticalBlocks'],
		['nonCriticalBlocks', 'compromisedAnchorLatches']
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

	it('rejects a report when the ownership check itself throws', () => {
		const input = new Proxy(report, {
			getOwnPropertyDescriptor() { throw new Error('private-descriptor'); }
		});
		const { container } = render(Panel, { props: { report: input, onRefresh: vi.fn() } });
		expectUnavailable();
		expect(container.innerHTML).not.toContain('private-descriptor');
	});

	it('withdraws the action and all counts when the report proxy is revoked', () => {
		const { proxy, revoke } = Proxy.revocable(report, {});
		revoke();
		render(Panel, { props: { report: proxy, onRefresh: vi.fn() } });
		expectUnavailable();
	});

	it('localizes simultaneous warnings and synchronous errors without losing focus', async () => {
		const onRefresh = () => { throw new Error('private'); };
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const panel = screen.getByRole('region');
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expectStatus(allWarnings + ' Could not refresh counts. Please try again.', true);
		setLocale('de');
		await tick();
		expect(panel).toHaveAttribute('lang', 'de');
		expect(panel).toHaveTextContent('Ablehnungen wegen abweichender CA-Kennzeichnung');
		expect(panel).toHaveTextContent('1.234');
		expect(button).toHaveAccessibleName('Statistik aktualisieren');
		expectStatus('Zertifikate wurden abgelehnt, weil KeyUsage nicht zur CA-Kennzeichnung passte. ' +
			'Zertifikate wurden gesperrt, weil KeyUsage nicht als kritisch markiert war. ' +
			'Kompromittierte Vertrauensanker bleiben gesperrt. ' +
			'Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.', true);
		setLocale('zh');
		await tick();
		expect(panel).toHaveAttribute('lang', 'zh');
		expect(panel).toHaveTextContent('因 KeyUsage 未标记为关键扩展而阻止的次数');
		expect(panel).toHaveTextContent('1,234');
		expect(button).toHaveAccessibleName('刷新统计数据');
		expect(button).toHaveFocus();
		expectStatus('部分证书的 KeyUsage 与 CA 标志不一致，已被拒绝。已阻止未将 KeyUsage 标记为关键扩展的证书。已失陷的信任锚仍被阻止。无法刷新统计数据。请您重试。', true);
		await rerender({ report: null });
		expectStatus('暂时无法获取 KeyUsage 统计数据。请您稍后再试。', true);
		setLocale('de');
		await tick();
		expectStatus('Die Statistik zur KeyUsage-Prüfung ist nicht verfügbar. Versuchen Sie es später erneut.', true);
	});

	it('reads only the four counts once, even across locale changes', async () => {
		const metadata = vi.fn(() => 'private-detail');
		const input = {
			...report,
			get dn() { return metadata(); },
			get serial() { return metadata(); },
			get subjectDn() { return metadata(); },
			get issuerDn() { return metadata(); },
			get spki() { return metadata(); }
		};
		const reads: string[] = [];
		const guarded = new Proxy(input, {
			ownKeys() { throw new Error('private-detail'); },
			getOwnPropertyDescriptor(target, key) {
				if (typeof key === 'string') reads.push('check ' + key);
				return Reflect.getOwnPropertyDescriptor(target, key);
			},
			get(target, key, receiver) {
				if (typeof key === 'string') reads.push('read ' + key);
				return Reflect.get(target, key, receiver);
			}
		});
		const { container } = render(Panel, { props: { report: guarded } });
		expectStatus(allWarnings, true);
		setLocale('de');
		await tick();
		expect(screen.getByText('1.234')).toBeVisible();
		expect(reads).toEqual(Object.keys(report).flatMap(key => ['check ' + key, 'read ' + key]));
		expect(metadata).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private-detail');
	});
});

describe('Scoped refresh', () => {
	it('passes no arguments or receiver, hides refresh details and allows retry', async () => {
		const onRefresh = vi.fn()
			.mockRejectedValueOnce(new Error('private-error'))
			.mockResolvedValueOnce({ spki: 'private-result' });
		const { container } = render(Panel, { props: { report: quiet, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		expectStatus(clear, false);
		expect(button).toHaveAttribute('type', 'button');
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		expect(container.innerHTML).not.toContain('private');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(onRefresh.mock.contexts[0]).toBeUndefined();
		expectStatus(clear + ' Could not refresh counts. Please try again.', true);
		expect(container.innerHTML).not.toContain('private');
		await fireEvent.click(button);
		expectStatus(clear + ' Refresh requested.', false);
		expect(container.innerHTML).not.toContain('private');
		expect(onRefresh).toHaveBeenCalledTimes(2);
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
		expect(button).not.toBeDisabled();
		expect(button).toHaveAccessibleName('Refresh counts');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(button.querySelector('.sj-spinner--16')?.parentElement).toHaveAttribute('aria-hidden', 'true');
		expect(screen.getByRole('status')).toBe(status);
		expectStatus(allWarnings + ' Refreshing counts…', true);
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(1);
		await rerender({ report: { ...report } });
		pending.reject(new Error('late'));
		await expect(pending.promise).rejects.toThrow('late');
		await tick();
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expectStatus(allWarnings, true);
	});

	it('discards a pending refresh when the same report is withdrawn and restored', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn(() => pending.promise);
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expect(button).toHaveAttribute('aria-busy', 'true');
		await rerender({ report: null });
		expectUnavailable();
		const heading = screen.getByRole('heading', { level: 2 });
		expect(heading).toHaveFocus();
		await rerender({ report });
		pending.resolve();
		await pending.promise;
		await tick();
		expect(screen.getByRole('status')).toBe(status);
		expectStatus(allWarnings, true);
		expect(screen.getByRole('button')).toHaveAttribute('aria-busy', 'false');
		expect(heading).toHaveFocus();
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
		expect(other).toHaveAttribute('aria-describedby', within(second.container).getByRole('status').id);
		expect(other).not.toHaveAttribute('aria-describedby', status.id);
		const blur = vi.fn(() => button.isConnected);
		button.addEventListener('blur', blur);
		button.focus();
		await first.rerender(change === 'report' ? { report: null } : { onRefresh: undefined });
		expect(blur).toHaveBeenCalledTimes(1);
		expect(blur).toHaveReturnedWith(true);
		expect(heading).toHaveFocus();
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
	const button = '.x509-key-usage-strict :global(button.sj-btn)';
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
		const spacing = readFileSync(join(dirname(fileURLToPath(import.meta.url)), '../../theme/spacing.css'), 'utf8');
		expect(spacing).toMatch(/--touch-target-min:\s*44px;/);
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		expect(style('.refresh-spinner')?.display).toBe('inline-flex');
	});

	it('maintains disabled contrast at rest, on hover and while pressed', () => {
		const hover = '.x509-key-usage-strict :global(button.sj-btn:hover:not(:disabled, [aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--text-caption)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.x509-key-usage-strict :global(button.sj-btn[aria-disabled="true"])')?.cursor).toBe('wait');
		for (const state of ['', ':hover', ':active']) {
			const selector = '.x509-key-usage-strict :global(button.sj-btn[aria-disabled="true"]' + state + ')';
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
		for (const selector of ['h2:focus', '.x509-key-usage-strict :global(button.sj-btn:focus-visible)']) {
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)).toMatchObject({
				outline: 'var(--space-0-5) solid Highlight', outlineOffset: 'var(--space-0-5)', boxShadow: 'none'
			});
		}
		expect(style('.x509-key-usage-strict', forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		expect(style(button, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
	});
});
