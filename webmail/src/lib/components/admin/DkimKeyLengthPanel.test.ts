import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import Panel, { type DkimKeyLengthReport } from './DkimKeyLengthPanel.svelte';
import source from './DkimKeyLengthPanel.svelte?raw';

const report: DkimKeyLengthReport = {
	totalSelectors: 15, compliantRsa: 5, compliantEd25519: 4, weakKeyRefusals: 3,
	testFlagDenials: 2, emptyPRevocations: 1, minRsaBits: 2048, ed25519Bits: 256
};
const empty: DkimKeyLengthReport = {
	...report, totalSelectors: -0, compliantRsa: -0, compliantEd25519: -0,
	weakKeyRefusals: -0, testFlagDenials: -0, emptyPRevocations: -0
};

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

function values() {
	return screen.getAllByRole('definition').map(dd => dd.textContent);
}

function expectUnavailable() {
	expect(screen.getByRole('status')).toHaveTextContent(/^DKIM key status is unavailable\. Please try again later\.$/);
	expect(screen.queryByRole('term')).toBeNull();
	expect(screen.queryByRole('definition')).toBeNull();
	expect(screen.queryByRole('button')).toBeNull();
}

describe('DKIM key strength', () => {
	it('shows separate compliant algorithms, denial reasons and permanent revocations', () => {
		render(Panel, { props: { report } });
		const panel = screen.getByRole('region', { name: 'DKIM key strength' });
		expect(panel).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getAllByRole('term').map(term => term.textContent)).toEqual([
			'Total selectors', 'Compliant RSA selectors', 'Compliant Ed25519 selectors',
			'Weak keys refused', 'Test flag denials (t=y)', 'Permanent revocations (empty p=)',
			'Minimum RSA key size (bits)', 'Ed25519 key size (bits)'
		]);
		expect(values()).toEqual(['15', '5', '4', '3', '2', '1', '2,048', '256']);
		expect(screen.getByRole('status')).toHaveTextContent(
			'Please replace weak keys. Selectors in test mode cannot sign mail. ' +
			'An empty p= permanently revokes the selector. Please use a new selector.'
		);
	});

	it('distinguishes empty from compliant, normalizes negative zero and honors a stricter RSA minimum', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('No selectors recorded.');
		expect(values()).toEqual(['0', '0', '0', '0', '0', '0', '2,048', '256']);
		await rerender({ report: { ...empty, totalSelectors: 64, compliantRsa: 63, compliantEd25519: 1, minRsaBits: 8192 } });
		expect(status).toHaveTextContent('All reported selectors meet the key requirements.');
		expect(values()).toEqual(['64', '63', '1', '0', '0', '0', '8,192', '256']);
	});

	it.each([
		['weakKeyRefusals', 'Please replace weak keys.'],
		['testFlagDenials', 'Selectors in test mode cannot sign mail.'],
		['emptyPRevocations', 'An empty p= permanently revokes the selector. Please use a new selector.']
	])('reports %s independently', (field, warning) => {
		render(Panel, { props: { report: { ...empty, totalSelectors: 1, [field]: 1 } } });
		expect(screen.getByRole('status').textContent?.trim()).toBe(warning);
	});

	it('isolates formatted values and strips controls, bidi marks, separators and grapheme joiners', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u034f\u0000\u0085\u202e' + n + '\u2028\u2029\u2069\u034f'
		);
		render(Panel, { props: { report } });
		const numbers = screen.getByRole('region').querySelectorAll('bdi[dir="auto"]');
		expect(Array.from(numbers, node => node.textContent)).toEqual(['15', '5', '4', '3', '2', '1', '2048', '256']);
	});
});

describe('Report validation', () => {
	it.each(Object.keys(report))('requires an own %s value', field => {
		const inherited = { ...report };
		Object.setPrototypeOf(inherited, report);
		Reflect.deleteProperty(inherited, field);
		render(Panel, { props: { report: inherited, onRefresh: vi.fn() } });
		expectUnavailable();
	});

	it('rejects a prototype fallback when an earlier getter deletes a later field', () => {
		const fallback = vi.fn(() => report.emptyPRevocations);
		const input = { ...report };
		Object.setPrototypeOf(input, { get emptyPRevocations() { return fallback(); } });
		const read = vi.fn(() => {
			Reflect.deleteProperty(input, 'emptyPRevocations');
			return report.totalSelectors;
		});
		Object.defineProperty(input, 'totalSelectors', { get: read });
		render(Panel, { props: { report: input, onRefresh: vi.fn() } });
		expect(read).toHaveBeenCalledOnce();
		expect(fallback).not.toHaveBeenCalled();
		expectUnavailable();
	});

	it('clears the previous snapshot when a required getter throws', async () => {
		const { rerender, container } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const unreadable = Object.defineProperty({ ...report }, 'minRsaBits', {
			get() { throw new Error('private-error'); }
		});
		await rerender({ report: unreadable });
		expectUnavailable();
		expect(container.innerHTML).not.toContain('private-error');
	});

	it.each([
		null, {}, Object.assign([], report), { ...report, minRsaBits: 2047 }, { ...report, minRsaBits: 8193 },
		{ ...report, minRsaBits: 2048.5 }, { ...report, ed25519Bits: 255 }, { ...report, ed25519Bits: 257 },
		{ ...empty, totalSelectors: 65, compliantRsa: 65 }, { ...report, totalSelectors: 14 },
		{ ...report, totalSelectors: 16 }, { ...report, compliantRsa: -1, compliantEd25519: 10 },
		{ ...report, compliantRsa: 8.5, compliantEd25519: 0.5 },
		{ ...report, weakKeyRefusals: Number.MAX_SAFE_INTEGER + 1 }, { ...report, testFlagDenials: NaN },
		{ ...report, emptyPRevocations: Infinity }, { ...report, emptyPRevocations: '1' },
		{ ...report, minRsaBits: '2048' }, { ...report, weakKeyRefusals: 3n }
	].map(value => ({ value })))('withdraws data and actions for malformed report %#', async ({ value }) => {
		const { rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		await rerender({ report: value as DkimKeyLengthReport | null });
		expect(screen.getByRole('status')).toBe(status);
		expectUnavailable();
		await rerender({ report });
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByText('2,048')).toBeVisible();
	});
});

describe('Scoped refresh', () => {
	it('reads only aggregate numbers once, invokes refresh without a receiver or data and hides errors', async () => {
		const sensitive = vi.fn(() => 'private-data');
		const read = vi.fn(() => report.compliantRsa);
		const input = {
			...report, get compliantRsa() { return read(); },
			get domain() { return sensitive(); }, get selector() { return sensitive(); },
			get publicKey() { return sensitive(); }, get dnsRecord() { return sensitive(); }
		};
		const onRefresh = vi.fn().mockRejectedValueOnce(new Error('private-error')).mockResolvedValueOnce(undefined);
		const { container } = render(Panel, { props: { report: input, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh status' });
		expect(button).toHaveAttribute('type', 'button');
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(onRefresh.mock.contexts[0]).toBeUndefined();
		expect(screen.getByRole('status')).toHaveTextContent('Could not refresh the status. Please try again.');
		expect(container.innerHTML).not.toContain('private-');
		await fireEvent.click(button);
		expect(screen.getByRole('status')).toHaveTextContent('Refresh requested. Please replace weak keys.');
		expect(screen.getByRole('status')).toHaveTextContent('permanently revokes');
		expect(sensitive).not.toHaveBeenCalled();
		expect(read).toHaveBeenCalledOnce();
	});

	it('switches language, number formatting and formal guidance without remounting', async () => {
		const onRefresh = () => { throw new Error('hidden'); };
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const panel = screen.getByRole('region');
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		setLocale('de');
		await tick();
		expect(panel).toHaveAttribute('lang', 'de');
		expect(panel).toHaveTextContent('2.048');
		expect(button).toHaveAccessibleName('Status aktualisieren');
		expect(status).toHaveTextContent('Versuchen Sie es erneut. Ersetzen Sie schwache Schlüssel.');
		setLocale('zh');
		await tick();
		expect(panel).toHaveAttribute('lang', 'zh');
		expect(panel).toHaveTextContent('2,048');
		expect(button).toHaveAccessibleName('刷新状态');
		expect(button).toHaveFocus();
		expect(status).toHaveTextContent('无法刷新状态。请您重试。请您更换强度不足的密钥。');
		await rerender({ report: null });
		expect(status).toHaveTextContent('DKIM 密钥状态暂不可用。请您稍后再试。');
	});

	it('preserves focus, rejects repeat clicks and ignores a late failure after report replacement', async () => {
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
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button.querySelector('[aria-hidden="true"] .sj-spinner--16')).toBeInTheDocument();
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Refreshing status…');
		await rerender({ report: { ...report, totalSelectors: 22, compliantRsa: 12 } });
		pending.reject(new Error('stale'));
		await Promise.allSettled([pending.promise]);
		await tick();
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(status).not.toHaveTextContent(/refresh/i);
		expect(screen.getByText('12')).toBeVisible();
	});

	it('ignores an earlier completion after the same callback is reinstated', async () => {
		const stale = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(stale.promise).mockReturnValueOnce(next.promise);
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		await fireEvent.click(screen.getByRole('button'));
		await rerender({ onRefresh: undefined });
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ onRefresh });
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		stale.resolve();
		await stale.promise;
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(screen.getByRole('status')).toHaveTextContent('Refreshing status…');
		next.resolve();
		await next.promise;
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent('Refresh requested.');
	});

	it.each(['report', 'callback'])('moves focus before disconnect on %s withdrawal only in the owning panel', async change => {
		const props = { report, onRefresh: vi.fn() };
		const first = render(Panel, { props });
		const second = render(Panel, { props });
		const panel = within(first.container);
		const button = panel.getByRole('button');
		const heading = panel.getByRole('heading', { level: 2 });
		const status = panel.getByRole('status');
		const other = within(second.container).getByRole('button');
		expect(other).not.toHaveAttribute('aria-describedby', status.id);
		const blur = vi.fn(() => button.isConnected);
		button.addEventListener('blur', blur);
		button.focus();
		await first.rerender(change === 'report' ? { report: null } : { onRefresh: undefined });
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

describe('DKIM key strength styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const button = '.dkim-key-length :global(button.sj-btn)';
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps long labels and keeps the spinner inline and touch targets at least 44 by 44', () => {
		expect(style('.dkim-key-length')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style('.refresh-icon')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({ height: 'auto', maxWidth: '100%', whiteSpace: 'normal' });
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
	});

	it('preserves disabled contrast on hover and press in both color modes', () => {
		const hover = '.dkim-key-length :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.dkim-key-length :global(button.sj-btn[aria-disabled="true"])')?.cursor).toBe('wait');
		for (const state of ['', ':hover', ':active']) {
			const selector = `.dkim-key-length :global(button.sj-btn[aria-disabled="true"]${state})`;
			expect(style(selector, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)', color: 'var(--text-secondary)'
			});
			expect(style(selector, normal)?.opacity).toBe('1');
			expect(style(selector, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(selector, forced)?.opacity).toBe('1');
			expect(style(selector, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(selector, forced)?.borderColor).toMatch(/^GrayText$/i);
		}
	});

	it('keeps keyboard and programmatic focus visible with system colors', () => {
		for (const selector of ['h2:focus', '.dkim-key-length :global(button.sj-btn:focus-visible)']) {
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)).toMatchObject({
				outline: 'var(--space-0-5) solid Highlight', outlineOffset: 'var(--space-0-5)', boxShadow: 'none'
			});
		}
		expect(style(button, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		expect(style('.dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});
