import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type EasPolicyAckSummary } from './EasPolicyAckPanel.svelte';
import source from './EasPolicyAckPanel.svelte?raw';

const summary: EasPolicyAckSummary = {
	acknowledged: 1234, expiredRefusals: 17, replayBlocks: 5, wipeFencedDevices: 2
};
const empty: EasPolicyAckSummary = {
	acknowledged: -0, expiredRefusals: 0, replayBlocks: -0, wipeFencedDevices: 0
};

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('ActiveSync Provision', () => {
	it('shows only localized aggregates and gives a terminal wipe precedence over acknowledgments', () => {
		const extra = {
			...summary, deviceId: 'private-device', email: 'private@example.invalid',
			policyKey: 'private-key', challenge: 'private-challenge'
		};
		const { container } = render(Panel, { props: { summary: extra } });
		const region = screen.getByRole('region', { name: 'ActiveSync Provision' });
		expect(region).toHaveAttribute('lang', 'en');
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('permanently blocks the affected enrollments');
		expect(status).toHaveTextContent('A new PolicyKey cannot restore access.');
		expect(status.querySelector('dl')).toBeNull();
		expect(screen.getAllByRole('term').map(term => term.textContent)).toEqual([
			'PolicyKey acknowledgments', 'Expired challenges refused', 'Replays blocked', 'Devices blocked by remote wipe'
		]);
		expect(screen.getAllByRole('definition').map(dd => dd.querySelector('bdi[dir="auto"]')?.textContent))
			.toEqual(['1,234', '17', '5', '2']);
		expect(container.innerHTML).not.toMatch(/private|@/);
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('keeps one status across unavailable, zero, acknowledgment and refusal states', async () => {
		const { rerender } = render(Panel, { props: { summary: null, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('Provision status is unavailable.');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('definition')).toBeNull();
		await rerender({ summary: empty });
		expect(status).toHaveTextContent('No acknowledgments');
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0']);
		await rerender({ summary: { ...empty, acknowledged: Number.MAX_SAFE_INTEGER } });
		expect(status).toHaveTextContent('alone does not grant access');
		expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		for (const change of [{ expiredRefusals: 1 }, { replayBlocks: 1 }]) {
			await rerender({ summary: { ...empty, acknowledged: 1, ...change } });
			expect(status).toHaveTextContent('fresh challenge');
		}
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByRole('button')).toHaveAttribute('aria-describedby', status.id);
	});

	it('strips control, format, separator and combining grapheme joiner characters from formatted counts', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			() => '\u034f\u0000\u0085\u202e\u061c\u20661\u2028,\u200b23\u20294\u2069\ufeff\u034f'
		);
		render(Panel, { props: { summary } });
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(Array<string>(4).fill('1,234'));
	});

	it.each([
		{ ...summary, acknowledged: -1 }, { ...summary, expiredRefusals: 1.5 },
		{ ...summary, replayBlocks: NaN }, { ...summary, wipeFencedDevices: Infinity },
		{ ...summary, acknowledged: Number.MAX_SAFE_INTEGER + 1 }, { ...summary, expiredRefusals: '2' },
		{ ...summary, replayBlocks: false }, { ...summary, wipeFencedDevices: null },
		{ ...summary, acknowledged: undefined }, { acknowledged: 1, expiredRefusals: 0, replayBlocks: 0 },
		Object.create(summary) as EasPolicyAckSummary, Object.assign([], summary)
	])('withdraws the entire snapshot and refresh on malformed data %#', async invalid => {
		const { rerender } = render(Panel, { props: { summary, onRefresh: vi.fn() } });
		await rerender({ summary: invalid as unknown as EasPolicyAckSummary });
		expect(screen.getByRole('status')).toHaveTextContent('unavailable');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('definition')).toBeNull();
	});

	it('retains focus and the wipe warning through duplicate clicks, a redacted failure and retry', async () => {
		const request = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => Promise<void>>().mockReturnValueOnce(request.promise).mockResolvedValue(undefined);
		const { container } = render(Panel, { props: { summary, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button', { name: 'Refresh status' });
		button.focus();
		button.click();
		button.click();
		await tick();
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(button).toHaveFocus();
		expect(button).toBeEnabled();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAccessibleDescription(/cannot restore access\. Refreshing status/);
		request.reject(new Error('private-device private@example.invalid'));
		await waitFor(() => expect(button).toHaveAttribute('aria-busy', 'false'));
		expect(status).toHaveTextContent('cannot restore access. Could not refresh the status. Please try again.');
		expect(container.innerHTML).not.toMatch(/private|@/);
		expect(button).toHaveAttribute('aria-disabled', 'false');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		await waitFor(() => expect(status).toHaveTextContent('cannot restore access. Refresh requested.'));
		expect(button).toHaveFocus();
	});

	it.each(['callback', 'snapshot', 'withdrawal'])('ignores stale refresh results after %s changes', async change => {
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
		if (change === 'callback') {
			old.resolve();
			await old.promise;
		} else {
			old.reject(new Error('obsolete'));
			await expect(old.promise).rejects.toThrow('obsolete');
		}
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(screen.getByRole('status')).toHaveTextContent('Refreshing status');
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

	it('localizes counts and formal recovery guidance in place after a synchronous error', async () => {
		const onRefresh = () => { throw new Error('private detail'); };
		render(Panel, { props: { summary, onRefresh } });
		const region = screen.getByRole('region');
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(status.textContent).toContain('wiederherstellen. Der Status konnte nicht aktualisiert werden. Versuchen Sie es erneut.');
		expect(button).toHaveAccessibleName('Status aktualisieren');
		expect(screen.getByText('PolicyKey-Bestätigungen').nextElementSibling).toHaveTextContent('1.234');
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(status.textContent).toContain('恢复访问权限。无法刷新状态。请您重试。');
		expect(button).toHaveAccessibleName('刷新状态');
		expect(screen.getByText('PolicyKey 确认次数').nextElementSibling).toHaveTextContent('1,234');
		expect(button).toHaveFocus();
	});
});

describe('Provision panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.eas-ack :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps long labels, lifts mobile touch targets and strengthens the enabled hover border', () => {
		expect(style('.eas-ack')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style(button)).toMatchObject({
			height: 'auto', maxWidth: '100%', whiteSpace: 'normal', paddingBlock: 'var(--space-1)',
			borderColor: 'var(--border-hover)'
		});
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minHeight: 'var(--touch-target-min)', minWidth: 'var(--touch-target-min)'
		});
		const hover = '.eas-ack :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(hover)?.borderColor).toBe('var(--border-active)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
	});

	it('provides visible focus and preserves system boundaries and status dots', () => {
		for (const selector of ['h2:focus', '.eas-ack :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.eas-ack', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('.eas-dot')?.verticalAlign).toBe('middle');
		expect(style('.eas-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});

	it('keeps the wait cursor across color modes and preserves busy styles on hover and press', () => {
		expect(style('.eas-ack :global(button.sj-btn[aria-disabled="true"])')?.cursor).toBe('wait');
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.eas-ack :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
			expect(style(disabled, normal)).toMatchObject({
				opacity: '0.5', background: 'var(--surface-card)', borderColor: 'var(--border-default)'
			});
			expect(style(disabled, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(disabled, forced)?.opacity).toBe('1');
			expect(style(disabled, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(disabled, forced)?.borderColor).toMatch(/^GrayText$/i);
		}
		for (const rule of Array.from(media.find(rule => rule.conditionText === forced)?.cssRules ?? [])) {
			if (rule instanceof CSSStyleRule && /GrayText/i.test(rule.style.cssText)) {
				for (const selector of rule.selectorText.split(',')) expect(selector).toContain('aria-disabled');
			}
		}
	});
});
