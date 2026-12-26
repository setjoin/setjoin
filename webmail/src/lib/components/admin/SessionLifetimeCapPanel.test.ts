import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type SessionLifetimeCapSummary } from './SessionLifetimeCapPanel.svelte';
import source from './SessionLifetimeCapPanel.svelte?raw';

const summary: SessionLifetimeCapSummary = {
	idleTimeoutTerminations: 1234, absoluteLifetimeExpiries: 27, deviceChangeRevocations: 8, latchedSignOutFences: 3
};
const empty: SessionLifetimeCapSummary = {
	idleTimeoutTerminations: -0, absoluteLifetimeExpiries: 0, deviceChangeRevocations: 0, latchedSignOutFences: -0
};

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('Conditional Access session limits', () => {
	it('reads only the four aggregates and gives latched sign-outs priority', () => {
		const readToken = vi.fn(() => { throw new Error('private-token'); });
		const extra = Object.defineProperty({
			...summary, sessionId: 'private-session', email: 'private@example.invalid', deviceId: 'private-device'
		}, 'token', { get: readToken, enumerable: true });
		const { container } = render(Panel, { props: { summary: extra } });
		const region = screen.getByRole('region', { name: 'Conditional Access session limits' });
		expect(region).toHaveAttribute('lang', 'en');
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('Signed-out sessions remain blocked.');
		expect(within(status).queryByRole('definition')).toBeNull();
		expect(screen.getAllByRole('term').map(el => el.textContent)).toEqual([
			'Sessions ended for inactivity', 'Sessions expired at the absolute lifetime limit',
			'Sessions revoked after a device change', 'Sessions blocked after sign-out'
		]);
		expect(screen.getAllByRole('definition').map(el => el.querySelector('bdi[dir="auto"]')?.textContent))
			.toEqual(['1,234', '27', '8', '3']);
		expect(readToken).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toMatch(/private|@/);
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('distinguishes unavailable, zero, expiry, revocation and independent fence counts in one live region', async () => {
		const { rerender } = render(Panel, { props: { summary: null, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('Session counts are unavailable.');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('definition')).toBeNull();
		await rerender({ summary: empty });
		expect(status).toHaveTextContent('No session terminations or sign-out blocks were reported.');
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0']);
		for (const change of [{ idleTimeoutTerminations: 1 }, { absoluteLifetimeExpiries: 1 }]) {
			await rerender({ summary: { ...empty, ...change } });
			expect(status).toHaveTextContent('idle timeout or the absolute lifetime limit');
		}
		await rerender({ summary: { ...summary, latchedSignOutFences: 0 } });
		expect(status).toHaveTextContent('A device change revoked access.');
		await rerender({ summary: { ...empty, latchedSignOutFences: Number.MAX_SAFE_INTEGER } });
		expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Signed-out sessions remain blocked.');
		expect(screen.getByRole('button')).toHaveAttribute('aria-describedby', status.id);
	});

	it.each([
		{ ...summary, idleTimeoutTerminations: -1 }, { ...summary, absoluteLifetimeExpiries: 1.5 },
		{ ...summary, deviceChangeRevocations: NaN }, { ...summary, latchedSignOutFences: Infinity },
		{ ...summary, idleTimeoutTerminations: Number.MAX_SAFE_INTEGER + 1 },
		{ ...summary, absoluteLifetimeExpiries: 'private-session' }, { ...summary, deviceChangeRevocations: false },
		{ ...summary, latchedSignOutFences: null }, { ...summary, idleTimeoutTerminations: undefined },
		{ idleTimeoutTerminations: 1, absoluteLifetimeExpiries: 0, deviceChangeRevocations: 0 },
		Object.create(summary) as SessionLifetimeCapSummary, Object.assign([], summary)
	])('withdraws all counts and refresh for malformed input %#', async invalid => {
		const { rerender, container } = render(Panel, { props: { summary, onRefresh: vi.fn() } });
		await rerender({ summary: invalid as unknown as SessionLifetimeCapSummary });
		expect(screen.getByRole('status')).toHaveTextContent('unavailable');
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(container.innerHTML).not.toContain('private');
	});

	it('fails closed on a throwing getter for an allowed key without disclosing its error', () => {
		const get = vi.fn(() => { throw new Error('private-device'); });
		const broken = Object.defineProperty({ ...summary }, 'latchedSignOutFences', { get });
		const { container } = render(Panel, { props: { summary: broken, onRefresh: vi.fn() } });
		expect(get).toHaveBeenCalledTimes(1);
		expect(screen.getByRole('status')).toHaveTextContent('unavailable');
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(container.innerHTML).not.toContain('private');
	});

	it('uses the validated value even if a second read would expose private data', async () => {
		const get = vi.fn().mockReturnValueOnce(1234).mockReturnValue('private-session');
		const changing = Object.defineProperty({ ...summary }, 'idleTimeoutTerminations', { get });
		const { container } = render(Panel, { props: { summary: changing } });
		expect(screen.getByText('1,234')).toBeVisible();
		setLocale('de');
		await tick();
		expect(screen.getByText('1.234')).toBeVisible();
		expect(get).toHaveBeenCalledTimes(1);
		expect(container.innerHTML).not.toContain('private');
	});

	it('removes controls, format characters, separators and grapheme joiners from formatted counts', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			() => '\u034f\u0000\u0085\u202e1\u2028,\u200b23\u20294\u2069\ufeff\u034f'
		);
		render(Panel, { props: { summary } });
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(Array<string>(4).fill('1,234'));
	});

	it('keeps focus and the fence warning through duplicate clicks, a redacted failure and retry', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => Promise<void>>().mockReturnValueOnce(pending.promise).mockResolvedValue(undefined);
		const { container } = render(Panel, { props: { summary, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		button.focus();
		button.click();
		button.click();
		await tick();
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(button).toHaveFocus();
		expect(button).toBeEnabled();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button.querySelector('.spinner[aria-hidden="true"] .sj-spinner--16')).toBeInTheDocument();
		expect(screen.getByRole('status')).toBe(status);
		expect(button).toHaveAccessibleDescription(/remain blocked\..*new session\. Refreshing counts/);
		pending.reject(new Error('private-session private@example.invalid'));
		await waitFor(() => expect(button).toHaveAttribute('aria-busy', 'false'));
		expect(status).toHaveTextContent(/remain blocked\..*Please try again\./);
		expect(container.innerHTML).not.toMatch(/private|@/);
		expect(button).toHaveAttribute('aria-disabled', 'false');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		await waitFor(() => expect(status).toHaveTextContent(/remain blocked\..*Refresh requested\./));
		expect(button).toHaveFocus();
	});

	it.each(['callback', 'summary', 'withdrawal'])('ignores late refresh results after %s changes', async change => {
		const old = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(old.promise).mockReturnValueOnce(next.promise);
		const { rerender } = render(Panel, { props: { summary, onRefresh } });
		await fireEvent.click(screen.getByRole('button'));
		if (change === 'withdrawal') await rerender({ summary: null });
		if (change === 'callback') await rerender({ onRefresh: () => next.promise });
		else await rerender({ summary: { ...summary } });
		const button = screen.getByRole('button');
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		if (change === 'callback') old.resolve();
		else old.reject(new Error('obsolete'));
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(screen.getByRole('status')).toHaveTextContent('Refreshing counts');
		next.resolve();
		await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('Refresh requested.'));
	});

	it.each(['summary', 'callback', 'invalid callback'])('moves focus before disconnect on %s withdrawal', async change => {
		const props = { summary, onRefresh: vi.fn() };
		const first = render(Panel, { props });
		const second = render(Panel, { props });
		const own = within(first.container);
		const other = within(second.container);
		const button = own.getByRole('button');
		const outside = other.getByRole('button');
		expect(own.getByRole('status').id).not.toBe(other.getByRole('status').id);
		expect(outside).toHaveAttribute('aria-describedby', other.getByRole('status').id);
		const connectedAtBlur: boolean[] = [];
		button.addEventListener('blur', () => connectedAtBlur.push(button.isConnected));
		button.focus();
		if (change === 'summary') await first.rerender({ summary: null });
		else await first.rerender({ onRefresh: change === 'callback' ? undefined : true as unknown as () => void });
		expect(connectedAtBlur).toEqual([true]);
		expect(button).not.toBeInTheDocument();
		expect(own.getByRole('heading', { level: 2 })).toHaveFocus();
		outside.focus();
		await first.rerender(props);
		await first.rerender({ summary: null });
		expect(outside).toHaveFocus();
	});

	it('localizes counts and formal recovery guidance in place after a synchronous failure', async () => {
		const onRefresh = () => { throw new Error('private-token'); };
		const { container } = render(Panel, { props: { summary, onRefresh } });
		const region = screen.getByRole('region');
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expect(container.innerHTML).not.toContain('private');
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(status.textContent).toContain('erforderlich. Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.');
		expect(button).toHaveAccessibleName('Zahlen aktualisieren');
		expect(screen.getByText('Wegen Inaktivität beendete Sitzungen').nextElementSibling).toHaveTextContent('1.234');
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(status.textContent).toContain('新会话。无法刷新统计信息。请您重试。');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(screen.getByText('因空闲超时而终止的会话数').nextElementSibling).toHaveTextContent('1,234');
		expect(button).toHaveFocus();
	});
});

describe('Session limit panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.session-lifetime :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels, centers the spinner and preserves the 44px touch target', () => {
		expect(style('.session-lifetime')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style('.spinner')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({
			height: 'auto', maxWidth: '100%', whiteSpace: 'normal', paddingBlock: 'var(--space-1)'
		});
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minHeight: 'var(--touch-target-min)', minWidth: 'var(--touch-target-min)'
		});
		const hover = '.session-lifetime :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(hover)?.borderColor).toBe('var(--border-active)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
	});

	it('keeps the focus indicator and boundaries visible in both color modes', () => {
		for (const selector of ['h2:focus', '.session-lifetime :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.session-lifetime', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		}
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});

	it('keeps busy controls opaque with a wait cursor and distinct borders through hover and press', () => {
		expect(style('.session-lifetime :global(button.sj-btn[aria-disabled="true"])')?.cursor).toBe('wait');
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.session-lifetime :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
			expect(style(disabled)?.opacity || '1').toBe('1');
			expect(style(disabled, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)', color: 'var(--text-secondary)'
			});
			expect(style(disabled, normal)?.opacity || '1').toBe('1');
			expect(style(disabled, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(disabled, forced)?.opacity).toBe('1');
			expect(style(disabled, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(disabled, forced)?.borderColor).toMatch(/^GrayText$/i);
		}
	});
});
