import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { setLocale } from '$lib/i18n';
import Panel, { type BimiVmcVerifyReport } from './BimiVmcVerifyPanel.svelte';
import source from './BimiVmcVerifyPanel.svelte?raw';

const report: BimiVmcVerifyReport = {
	dmarcPasses: 1234, expiredVmcRejections: 12, ssrfBlocks: 7, nonHttpsBlocks: 8, activeSvgRefusals: 3
};

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('BIMI logo verification', () => {
	it('separates the prerequisite from certificate, transport and active content refusals', async () => {
		const { rerender } = render(Panel, { props: { report } });
		const panel = screen.getByRole('region', { name: 'BIMI logo verification' });
		expect(panel).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('Passing DMARC is a prerequisite.');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('dl')).toBeNull();
		expect(screen.getAllByRole('term').map(term => term.textContent)).toEqual([
			'DMARC prerequisite passed', 'Expired VMCs rejected',
			'Indicator URLs blocked by SSRF protection', 'Non-HTTPS indicator URLs blocked',
			'SVG Tiny PS files refused for active content'
		]);
		const values = () => screen.getAllByRole('definition').map(dd => dd.textContent);
		expect(values()).toEqual(['1,234', '12', '7', '8', '3']);
		await rerender({ report: {
			dmarcPasses: -0, expiredVmcRejections: 0, ssrfBlocks: -0, nonHttpsBlocks: 0, activeSvgRefusals: -0
		} });
		expect(values()).toEqual(['0', '0', '0', '0', '0']);
		await rerender({ report: { ...report, dmarcPasses: Number.MAX_SAFE_INTEGER } });
		expect(values()[0]).toBe('9,007,199,254,740,991');
	});

	it('never reads extra fields or renders identifiers, diagnostics or remote resources', async () => {
		const read = vi.fn(() => 'private-indicator');
		const extra = {
			...report, get domain() { return read(); }, get url() { return read(); },
			svg: '<script>private-content</script>', certificate: 'private-certificate'
		};
		const onRefresh = vi.fn().mockRejectedValueOnce(new Error('private-diagnostic')).mockResolvedValueOnce(undefined);
		const { container } = render(Panel, { props: { report: extra, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		expect(button).toHaveAttribute('type', 'button');
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(screen.getByRole('status')).toHaveTextContent('Could not refresh BIMI counts. Please try again.');
		expect(read).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private-');
		expect(container.querySelector('a, img, [src], [href], script, object, iframe')).toBeNull();
		await fireEvent.click(button);
		expect(screen.getByRole('status')).toHaveTextContent('Refresh requested.');
		expect(screen.getByText('1,234')).toBeVisible();
	});

	it('isolates all counts and removes controls, direction overrides and combining grapheme joiners', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u2066\u0000\u034f\u0085\u202e' + n + '\u2028\u2029\u2069\u034f'
		);
		render(Panel, { props: { report } });
		const numbers = screen.getByRole('region').querySelectorAll('dd bdi[dir="auto"]');
		expect(Array.from(numbers, node => node.textContent)).toEqual(['1234', '12', '7', '8', '3']);
	});

	it.each(Object.keys(report))('rejects an inherited %s on initial render', key => {
		const inherited = { ...report };
		Object.setPrototypeOf(inherited, report);
		Reflect.deleteProperty(inherited, key);
		render(Panel, { props: { report: inherited, onRefresh: vi.fn() } });
		expect(screen.getByRole('status')).toHaveTextContent('BIMI verification counts are unavailable.');
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it.each([
		null, Object.assign([], report), {}, { ...report, dmarcPasses: '1' },
		{ ...report, expiredVmcRejections: -1 }, { ...report, ssrfBlocks: NaN },
		{ ...report, nonHttpsBlocks: Infinity }, { ...report, activeSvgRefusals: 0.5 },
		{ ...report, dmarcPasses: Number.MAX_SAFE_INTEGER + 1 }, { ...report, ssrfBlocks: true }
	].map(value => ({ value })))('withdraws all counts and controls on invalid report %#', async ({ value }) => {
		const { rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		await rerender({ report: value as BimiVmcVerifyReport | null });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent(/^BIMI verification counts are unavailable\. Please try again later\.$/);
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ report });
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByText('1,234')).toBeVisible();
	});

	it('switches language, grouping and formal recovery guidance without losing focus', async () => {
		const onRefresh = () => { throw new Error('private'); };
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const panel = screen.getByRole('region');
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		setLocale('de');
		await tick();
		expect(panel).toHaveAttribute('lang', 'de');
		expect(panel).toHaveAccessibleName('BIMI-Logoprüfung');
		expect(panel).toHaveTextContent('Blockierte Indikator-URLs ohne HTTPS');
		expect(panel).toHaveTextContent('1.234');
		expect(button).toHaveAccessibleName('Zahlen aktualisieren');
		expect(status).toHaveTextContent('Die BIMI-Prüfzahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.');
		setLocale('zh');
		await tick();
		expect(panel).toHaveAttribute('lang', 'zh');
		expect(panel).toHaveAccessibleName('BIMI 标志验证');
		expect(panel).toHaveTextContent('因 VMC 过期而拒绝的次数');
		expect(panel).toHaveTextContent('1,234');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(button).toHaveFocus();
		expect(status).toHaveTextContent('无法刷新 BIMI 统计。请您重试。');
		await rerender({ report: null });
		expect(status).toHaveTextContent('暂时无法获取 BIMI 验证统计。请您稍后再试。');
		setLocale('de');
		await tick();
		expect(status).toHaveTextContent('Die BIMI-Prüfzahlen sind nicht verfügbar. Versuchen Sie es später erneut.');
	});
});

describe('Refresh', () => {
	it('keeps focus during refresh, guards duplicate clicks and retires late failures on replacement', async () => {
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
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(status).toHaveTextContent('Refreshing BIMI counts…');
		await rerender({ report: { ...report, ssrfBlocks: 42 } });
		pending.reject(new Error('late'));
		await expect(pending.promise).rejects.toThrow('late');
		await tick();
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(status).toHaveTextContent('Passing DMARC');
		expect(screen.getByText('42')).toBeVisible();
	});

	it.each(['resolve', 'reject'] as const)('fences stale callback results even after reinstatement (%s)', async settle => {
		const stale = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const original = vi.fn().mockReturnValueOnce(stale.promise).mockReturnValueOnce(next.promise);
		const handler = fromStore(writable<() => Promise<void>>(original));
		render(Panel, { props: { report, get onRefresh() { return handler.current; } } });
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		handler.current = () => Promise.resolve();
		await tick();
		expect(button).toHaveAttribute('aria-disabled', 'false');
		handler.current = original;
		await tick();
		await fireEvent.click(button);
		stale[settle]();
		await Promise.allSettled([stale.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(screen.getByRole('status')).toHaveTextContent('Refreshing BIMI counts…');
		next.resolve();
		await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('Refresh requested.'));
	});

	it.each(['report', 'callback'])('moves focus before disconnect on %s withdrawal, scoped to one panel', async change => {
		const props = { report, onRefresh: vi.fn() };
		const first = render(Panel, { props });
		const second = render(Panel, { props });
		const panel = within(first.container);
		const button = panel.getByRole('button');
		const heading = panel.getByRole('heading', { level: 2 });
		const status = panel.getByRole('status');
		const other = within(second.container).getByRole('button');
		expect(other).not.toHaveAttribute('aria-describedby', status.id);
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(heading.id).not.toBe(within(second.container).getByRole('heading').id);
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

describe('Panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const button = '.bimi-verify :global(button.sj-btn)';
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule).find(rule => {
			const selectors = rule.selectorText.replaceAll("'", '"');
			return selectors === selector || selectors.split(/,\s*/).includes(selector);
		})?.style;
	}

	it('wraps labels and preserves touch targets', () => {
		expect(style('.bimi-verify')?.minWidth).toMatch(/^0(?:px)?$/);
		expect(style('.bimi-verify')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style(button)).toMatchObject({
			paddingBlock: 'var(--space-1)', height: 'auto', maxWidth: '100%', whiteSpace: 'normal'
		});
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minHeight: 'var(--touch-target-min)', minWidth: 'var(--touch-target-min)'
		});
	});

	it('distinguishes enabled hover and overrides disabled hover and active states', () => {
		const hover = '.bimi-verify :global(button.sj-btn:hover:not(:disabled, [aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--text-caption)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.bimi-verify :global(button.sj-btn[aria-disabled="true"])')?.cursor).toBe('wait');
		for (const state of ['', ':hover', ':active']) {
			const selector = `.bimi-verify :global(button.sj-btn[aria-disabled="true"]${state})`;
			expect(style(selector, normal)).toMatchObject({
				opacity: '', background: 'var(--surface-disabled)', borderColor: 'var(--border-active)', color: 'var(--text-secondary)'
			});
			expect(style(selector, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(selector, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(selector, forced)?.borderColor).toMatch(/^GrayText$/i);
			expect(style(selector, forced)?.opacity).toBe('1');
		}
	});

	it('keeps programmatic heading focus, keyboard focus and status visible in forced colors', () => {
		for (const selector of ['h2:focus', '.bimi-verify :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)).toMatchObject({
				outline: 'var(--space-0-5) solid Highlight', outlineOffset: 'var(--space-0-5)', boxShadow: 'none'
			});
		}
		for (const selector of ['.bimi-verify', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.bimi-verify-dot')?.verticalAlign).toBe('middle');
		expect(style('.bimi-verify-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});
