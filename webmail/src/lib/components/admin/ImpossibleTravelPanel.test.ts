import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { setLocale } from '$lib/i18n';
import Panel, { type ImpossibleTravelReport } from './ImpossibleTravelPanel.svelte';
import source from './ImpossibleTravelPanel.svelte?raw';

const report: ImpossibleTravelReport = {
	velocityStepUps: 1234, clockSkewDenials: 3, trustedEgressExemptions: 8, latchedSessionRevocations: 2
};
const revoked = 'Revoked sessions remain blocked even on trusted networks.';

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

function expectUnavailable() {
	expect(screen.getByRole('status')).toHaveTextContent(
		/^The impossible travel report is unavailable\. Please try again later\.$/
	);
	expect(screen.queryByRole('definition')).toBeNull();
	expect(screen.queryByRole('button')).toBeNull();
}

describe('Impossible travel', () => {
	it('distinguishes velocity challenges, clock skew blocks, exemptions and persistent revocations', async () => {
		const { rerender } = render(Panel, { props: { report } });
		const panel = screen.getByRole('region', { name: 'Impossible travel' });
		expect(panel).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent(revoked);
		expect(status.querySelector('dl')).toBeNull();
		expect(within(panel).getAllByRole('term').map(node => node.textContent)).toEqual([
			'Step-up challenges for excessive travel speed', 'Sign-ins blocked for clock skew',
			'Trusted egress exemptions', 'Latched session revocations'
		]);
		const values = () => within(panel).getAllByRole('definition').map(node => node.textContent);
		expect(values()).toEqual(['1,234', '3', '8', '2']);
		await rerender({ report: {
			velocityStepUps: -0, clockSkewDenials: -0,
			trustedEgressExemptions: Number.MAX_SAFE_INTEGER, latchedSessionRevocations: 2
		} });
		expect(values()).toEqual(['0', '0', '9,007,199,254,740,991', '2']);
		expect(status).toHaveTextContent(revoked);
		await rerender({ report: { ...report, latchedSessionRevocations: -0 } });
		expect(values()).toEqual(['1,234', '3', '8', '0']);
		expect(status).toHaveTextContent(/^Some sign-ins were blocked for clock skew\. No latched session revocations\.$/);
		await rerender({ report: { ...report, clockSkewDenials: 0, latchedSessionRevocations: 0 } });
		expect(status).toHaveTextContent(/^No latched session revocations\.$/);
	});

	it('isolates every number and removes controls, bidi marks, separators and combining grapheme joiners', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => `\u2066\u0000\u0085\u202e\u034f${n}\u2028\u2029\u2069\u034f`
		);
		render(Panel, { props: { report } });
		const numbers = screen.getByRole('region').querySelectorAll('dd bdi[dir="auto"]');
		expect(Array.from(numbers, node => node.textContent)).toEqual(['1234', '3', '8', '2']);
	});

	it('withdraws the entire report and refresh action for missing, inherited or invalid counts', async () => {
		const { rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [null, {}, Object.assign([], report)];
		for (const field of Object.keys(report)) {
			const missing = { ...report };
			Reflect.deleteProperty(missing, field);
			invalid.push(missing, Object.setPrototypeOf({ ...missing }, report));
			for (const value of [-1, 0.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, '1', true, null]) {
				invalid.push({ ...report, [field]: value });
			}
		}
		for (const value of invalid) {
			await rerender({ report: value as ImpossibleTravelReport | null });
			expectUnavailable();
			expect(screen.getByRole('status')).toBe(status);
		}
		await rerender({ report });
		expect(status).toHaveTextContent(revoked);
		expect(screen.getByRole('button')).toBeEnabled();
	});

	it.each(Object.keys(report))('fails closed when the %s getter throws', field => {
		const input = Object.defineProperty({ ...report }, field, {
			get() { throw new Error('private-getter'); }
		});
		const { container } = render(Panel, { props: { report: input, onRefresh: vi.fn() } });
		expectUnavailable();
		expect(container.innerHTML).not.toContain('private-getter');
	});

	it('checks ownership immediately before each read even if an earlier getter deletes a field', () => {
		const inherited = vi.fn(() => 42);
		const input = { ...report };
		Object.setPrototypeOf(input, { get latchedSessionRevocations() { return inherited(); } });
		const read = vi.fn(() => {
			Reflect.deleteProperty(input, 'latchedSessionRevocations');
			return 1;
		});
		Object.defineProperty(input, 'velocityStepUps', { get: read });
		render(Panel, { props: { report: input, onRefresh: vi.fn() } });
		expectUnavailable();
		expect(read).toHaveBeenCalledTimes(1);
		expect(inherited).not.toHaveBeenCalled();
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
		expect(panel).toHaveTextContent('Wegen Zeitabweichung blockierte Anmeldungen');
		expect(panel).toHaveTextContent('1.234');
		expect(button).toHaveAccessibleName('Bericht aktualisieren');
		expect(status).toHaveTextContent('Der Bericht konnte nicht aktualisiert werden. Versuchen Sie es erneut.');
		setLocale('zh');
		await tick();
		expect(panel).toHaveAttribute('lang', 'zh');
		expect(panel).toHaveTextContent('因时钟偏差而被阻止的登录次数');
		expect(panel).toHaveTextContent('1,234');
		expect(button).toHaveAccessibleName('刷新报告');
		expect(button).toHaveFocus();
		expect(status.textContent?.trim()).toBe('部分登录因时钟偏差被阻止。即使使用受信任的网络，已撤销的会话仍无法访问。无法刷新报告。请您重试。');
		await rerender({ report: null });
		expect(status).toHaveTextContent('暂时无法获取不可能旅行报告。请您稍后再试。');
		setLocale('de');
		await tick();
		expect(status).toHaveTextContent('Der Bericht zu unmöglichen Reisen ist nicht verfügbar. Versuchen Sie es später erneut.');
	});
});

describe('Refresh', () => {
	it('only reads allowed counters and never exposes metadata, errors or callback results', async () => {
		const extra = {
			ip: 'private-address', coordinates: 'private-point', city: 'private-city', country: 'private-country',
			email: 'private-account', sessionId: 'private-session'
		};
		const metadata = vi.fn(() => { throw new Error('private-metadata'); });
		const input = Object.defineProperty({ ...report, ...extra }, 'location', { get: metadata, enumerable: true });
		const onRefresh = vi.fn().mockRejectedValueOnce(new Error(extra.sessionId)).mockResolvedValueOnce(extra);
		const { container } = render(Panel, { props: { report: input, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh report' });
		expect(button).toHaveAttribute('type', 'button');
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(onRefresh.mock.contexts[0]).toBeUndefined();
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent(revoked + ' Could not refresh the report. Please try again.');
		expect(container.innerHTML).not.toContain('private-');
		await fireEvent.click(button);
		expect(status).toHaveTextContent(revoked + ' Refresh requested.');
		expect(container.innerHTML).not.toContain('private-');
		expect(metadata).not.toHaveBeenCalled();
	});

	it('preserves the revocation warning and focus, blocks duplicate clicks and retires stale report failures', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn(() => pending.promise);
		const { rerender } = render(Panel, { props: { report: { ...report, latchedSessionRevocations: 1 }, onRefresh } });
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
		expect(status).toHaveTextContent(revoked + ' Refreshing report…');
		await rerender({ report });
		pending.reject(new Error('late'));
		await expect(pending.promise).rejects.toThrow('late');
		await tick();
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(status.textContent?.trim()).toBe('Some sign-ins were blocked for clock skew. ' + revoked);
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
	const button = '.impossible-travel :global(button.sj-btn)';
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
		expect(style('.impossible-travel')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style(button)).toMatchObject({
			height: 'auto', maxWidth: '100%', whiteSpace: 'normal',
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		expect(style('.travel-spinner')?.display).toBe('inline-flex');
	});

	it('preserves disabled contrast while idle, hovered and pressed', () => {
		const hover = '.impossible-travel :global(button.sj-btn:hover:not(:disabled, [aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--text-caption)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.impossible-travel :global(button.sj-btn[aria-disabled="true"])')?.cursor).toBe('wait');
		for (const state of ['', ':hover', ':active']) {
			const selector = `.impossible-travel :global(button.sj-btn[aria-disabled="true"]${state})`;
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

	it('keeps heading and button focus visible in both color modes', () => {
		for (const selector of ['h2:focus', '.impossible-travel :global(button.sj-btn:focus-visible)']) {
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)).toMatchObject({
				outline: 'var(--space-0-5) solid Highlight', outlineOffset: 'var(--space-0-5)', boxShadow: 'none'
			});
		}
		for (const selector of ['.impossible-travel', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		}
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.travel-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});
