import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { setLocale } from '$lib/i18n';
import Panel, { type SamlAssertionWindowReport } from './SamlAssertionWindowPanel.svelte';
import source from './SamlAssertionWindowPanel.svelte?raw';

const report: SamlAssertionWindowReport = {
	cacheEntries: 12, cacheCapacity: 2000, replayHits: 1234,
	notBeforeRefusals: 5, notOnOrAfterRefusals: 6, weakSignatureRejections: 7
};

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('SAML 2.0 assertion checks', () => {
	it('distinguishes historical refusals from current saturation, including an empty cache', async () => {
		const { rerender } = render(Panel, { props: { report } });
		const panel = screen.getByRole('region', { name: 'SAML 2.0 assertion checks' });
		expect(panel).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('The replay cache has space.');
		expect(status.querySelector('dl')).toBeNull();
		expect(screen.getByRole('heading', { level: 3 })).toHaveTextContent('Rejected assertions');
		expect(within(panel).getAllByRole('term').map(node => node.textContent)).toEqual([
			'Replay cache entries', 'Cache capacity', 'Assertion ID replays',
			'Too early after clock skew allowance (NotBefore)',
			'Expired after clock skew allowance (NotOnOrAfter)', 'Weak signatures'
		]);
		const values = () => within(panel).getAllByRole('definition').map(node => node.textContent);
		expect(values()).toEqual(['12', '2,000', '1,234', '5', '6', '7']);
		await rerender({ report: { ...report, cacheEntries: 2000 } });
		expect(status).toHaveTextContent('The replay cache is full.');
		expect(values()[0]).toBe('2,000');
		await rerender({ report: {
			cacheEntries: -0, cacheCapacity: Number.MAX_SAFE_INTEGER, replayHits: -0,
			notBeforeRefusals: -0, notOnOrAfterRefusals: -0, weakSignatureRejections: -0
		} });
		expect(status).toHaveTextContent('The replay cache has space.');
		expect(values()).toEqual(['0', '9,007,199,254,740,991', '0', '0', '0', '0']);
	});

	it('isolates every number and removes controls, bidi marks, separators and combining grapheme joiners', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => `\u2066\u0000\u0085\u202e\u034f${n}\u2028\u2029\u2069\u034f`
		);
		render(Panel, { props: { report } });
		const numbers = screen.getByRole('region').querySelectorAll('dd bdi[dir="auto"]');
		expect(Array.from(numbers, node => node.textContent)).toEqual(['12', '2000', '1234', '5', '6', '7']);
	});

	it.each(Object.keys(report))('requires an own %s count', field => {
		const inherited = { ...report };
		Object.setPrototypeOf(inherited, report);
		Reflect.deleteProperty(inherited, field);
		render(Panel, { props: { report: inherited, onRefresh: vi.fn() } });
		expect(screen.getByRole('status')).toHaveTextContent('The assertion report is unavailable.');
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it.each([
		null, {}, Object.assign([], report), { ...report, cacheCapacity: 0, cacheEntries: 0 },
		{ ...report, cacheEntries: 2001 }, { ...report, cacheEntries: -1 },
		{ ...report, cacheCapacity: Number.MAX_SAFE_INTEGER + 1 }, { ...report, replayHits: '1' },
		{ ...report, notBeforeRefusals: 0.25 }, { ...report, notOnOrAfterRefusals: NaN },
		{ ...report, weakSignatureRejections: Infinity }, { ...report, weakSignatureRejections: -1 }
	].map(value => ({ value })))('withdraws all counts and the action for invalid report %#', async ({ value }) => {
		const { rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		await rerender({ report: value as SamlAssertionWindowReport | null });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent(/^The assertion report is unavailable\. Please try again later\.$/);
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ report });
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByText('1,234')).toBeVisible();
	});

	it('switches locale in place with localized counts and formal errors, including synchronous failures', async () => {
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
		expect(panel).toHaveTextContent('Schwache Signaturen');
		expect(panel).toHaveTextContent('1.234');
		expect(button).toHaveAccessibleName('Bericht aktualisieren');
		expect(status).toHaveTextContent('Der Bericht konnte nicht aktualisiert werden. Versuchen Sie es erneut.');
		setLocale('zh');
		await tick();
		expect(panel).toHaveAttribute('lang', 'zh');
		expect(panel).toHaveTextContent('断言 ID 重放');
		expect(panel).toHaveTextContent('1,234');
		expect(button).toHaveAccessibleName('刷新报告');
		expect(button).toHaveFocus();
		expect(status.textContent?.trim()).toBe('重放缓存仍有空间。无法刷新报告。请您重试。');
		await rerender({ report: null });
		expect(status).toHaveTextContent('断言报告暂不可用。请您稍后再试。');
		setLocale('de');
		await tick();
		expect(status).toHaveTextContent('Der Prüfbericht ist nicht verfügbar. Versuchen Sie es später erneut.');
	});
});

describe('Refresh', () => {
	it('never forwards or displays metadata, callback errors or return values and permits retry', async () => {
		const extra = {
			assertionId: 'private-assertion', idpUrl: 'https://private.invalid', subject: 'private-subject'
		};
		const extraTrap = { ...report, get assertionMeta() { throw new Error('private-meta'); } };
		const allowedTrap = { ...report, get replayHits() { throw new Error('private-assertion'); } };
		const { container: trapContainer } = render(Panel, { props: { report: allowedTrap as unknown as SamlAssertionWindowReport } });
		expect(trapContainer.textContent).not.toContain('private-assertion');
		expect(within(trapContainer).getByRole('status')).toHaveTextContent(/^The assertion report is unavailable\. Please try again later\.$/);
		trapContainer.remove();
		const { container: metaContainer } = render(Panel, { props: { report: extraTrap as unknown as SamlAssertionWindowReport } });
		expect(metaContainer.textContent).not.toContain('private-meta');
		metaContainer.remove();
		const onRefresh = vi.fn().mockRejectedValueOnce(new Error(extra.subject)).mockResolvedValueOnce(extra);
		const { container } = render(Panel, { props: { report: { ...report, ...extra }, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh report' });
		expect(button).toHaveAttribute('type', 'button');
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(screen.getByRole('status')).toHaveTextContent('Could not refresh the report. Please try again.');
		for (const value of Object.values(extra)) expect(container.innerHTML).not.toContain(value);
		await fireEvent.click(button);
		expect(screen.getByRole('status')).toHaveTextContent('Refresh requested.');
		for (const value of Object.values(extra)) expect(container.innerHTML).not.toContain(value);
	});

	it('keeps the full warning and focus, blocks duplicate clicks and retires stale report failures', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn(() => pending.promise);
		const { rerender } = render(Panel, { props: { report: { ...report, cacheEntries: 2000 }, onRefresh } });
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
		expect(status).toHaveTextContent('The replay cache is full. Refreshing report…');
		await rerender({ report });
		pending.reject(new Error('late'));
		await expect(pending.promise).rejects.toThrow('late');
		await tick();
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(status).toHaveTextContent(/^The replay cache has space\.$/);
	});

	it.each(['resolve', 'reject'] as const)('ignores stale %s after reinstating a handler', async settle => {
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
		expect(screen.getByRole('status')).toHaveTextContent('Refreshing report…');
		next.resolve();
		await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('Refresh requested.'));
	});

	it.each(['report', 'callback'])('moves focus before disconnect on %s withdrawal only in the affected panel', async change => {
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

describe('Panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const button = '.saml-window :global(button.sj-btn)';
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule).find(rule => {
			const selectors = rule.selectorText.replaceAll("'", '"');
			return selectors === selector || selectors.split(/,\s*/).includes(selector);
		})?.style;
	}

	it('wraps labels, reserves the touch target and aligns the spinner', () => {
		expect(style('.saml-window')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style(button)).toMatchObject({
			height: 'auto', maxWidth: '100%', whiteSpace: 'normal',
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		expect(style('.saml-spinner')?.display).toBe('inline-flex');
	});

	it('preserves disabled contrast while idle, hovered and pressed', () => {
		const hover = '.saml-window :global(button.sj-btn:hover:not(:disabled, [aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--text-caption)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.saml-window :global(button.sj-btn[aria-disabled="true"])')?.cursor).toBe('wait');
		for (const state of ['', ':hover', ':active']) {
			const selector = `.saml-window :global(button.sj-btn[aria-disabled="true"]${state})`;
			expect(style(selector, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)',
				color: 'var(--text-secondary)', opacity: ''
			});
			expect(style(selector, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(selector, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(selector, forced)?.borderColor).toMatch(/^GrayText$/i);
			expect(style(selector, forced)?.opacity).toBe('1');
		}
	});

	it('keeps heading and button focus visible in both color modes', () => {
		for (const selector of ['h2:focus', '.saml-window :global(button.sj-btn:focus-visible)']) {
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)).toMatchObject({
				outline: 'var(--space-0-5) solid Highlight', outlineOffset: 'var(--space-0-5)', boxShadow: 'none'
			});
		}
		for (const selector of ['.saml-window', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		}
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.saml-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});
