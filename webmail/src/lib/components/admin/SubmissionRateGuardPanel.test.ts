import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import Panel, { type SubmissionRateGuardReport } from './SubmissionRateGuardPanel.svelte';
import source from './SubmissionRateGuardPanel.svelte?raw';

const report: SubmissionRateGuardReport = {
	recipientFanoutCap: 250, senderIdentityMismatchRefusals: 1234, futureSendTtlBlocks: 7, velocityThrottleHits: 42
};
const quiet = {
	recipientFanoutCap: 1, senderIdentityMismatchRefusals: 0, futureSendTtlBlocks: 0, velocityThrottleHits: 0
};

function values() {
	return screen.getAllByRole('definition').map(dd => dd.querySelector('bdi[dir="auto"]')?.textContent);
}

function expectUnavailable() {
	expect(screen.getByRole('status')).toHaveTextContent('Submission limits are unavailable. Please try again later.');
	expect(screen.queryByRole('definition')).toBeNull();
	expect(screen.queryByRole('button')).toBeNull();
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('JMAP EmailSubmission/set limits', () => {
	it('projects only the cap and three counts without reading message or account metadata', () => {
		const readPrivate = vi.fn(() => { throw new Error('private field'); });
		const extra = { ...report };
		for (const key of ['sender', 'recipients', 'subject', 'messageId', 'accountId']) {
			Object.defineProperty(extra, key, { enumerable: true, get: readPrivate });
		}
		const { container } = render(Panel, { props: { report: extra } });
		const panel = screen.getByRole('region', { name: 'JMAP EmailSubmission/set limits' });
		expect(panel).toHaveAttribute('lang', 'en');
		expect(within(panel).getAllByRole('term').map(term => term.textContent)).toEqual([
			'Maximum recipients per message', 'Refusals due to a sender identity mismatch',
			'Scheduled sends blocked for exceeding the time limit (TTL)', 'Sending rate limit hits'
		]);
		expect(values()).toEqual(['250', '1,234', '7', '42']);
		expect(readPrivate).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toMatch(/private field|messageId|accountId|subject|@/);
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('distinguishes the cap from events and preserves one scoped status across withdrawal and recovery', async () => {
		const { rerender } = render(Panel, { props: { report: null, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expectUnavailable();
		expect(status).toHaveAttribute('aria-atomic', 'true');
		await rerender({ report: quiet });
		expect(status).toHaveTextContent('No refusals or throttling reported.');
		expect(values()).toEqual(['1', '0', '0', '0']);
		expect(status.querySelector('dl')).toBeNull();
		expect(screen.getByRole('button')).toHaveAttribute('aria-describedby', status.id);
		const refused = 'Some submissions were refused.';
		const throttled = 'The sending rate limit was reached.';
		for (const key of ['senderIdentityMismatchRefusals', 'futureSendTtlBlocks']) {
			await rerender({ report: { ...quiet, [key]: 1 } });
			expect(status.textContent).toBe(refused);
		}
		await rerender({ report: { ...quiet, velocityThrottleHits: 1 } });
		expect(status.textContent).toBe(throttled);
		await rerender({ report });
		expect(status.textContent).toBe(refused + ' ' + throttled);
		await rerender({ report: null });
		expect(screen.getByRole('status')).toBe(status);
		expectUnavailable();
	});

	it('normalizes signed zero and strips controls, direction marks, separators and combining grapheme joiners', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue((n: number) =>
			'\u034f\u0000\u0085\u061c\u202e' + (Object.is(n, -0) ? '-0' : String(n)) + '\u2028\u2029\u2069\u034f');
		render(Panel, { props: { report: { ...quiet, velocityThrottleHits: -0 } } });
		expect(values()).toEqual(['1', '0', '0', '0']);
	});

	it.each(Object.keys(report))('rejects an inherited %s', key => {
		const inherited = { ...report };
		Object.setPrototypeOf(inherited, report);
		Reflect.deleteProperty(inherited, key);
		render(Panel, { props: { report: inherited, onRefresh: vi.fn() } });
		expectUnavailable();
	});

	it.each(Object.keys(report))('fails closed when the allowed getter for %s throws', async key => {
		const { rerender, container } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const get = vi.fn(() => { throw new Error('private detail'); });
		const broken = Object.defineProperty({ ...report }, key, { get });
		await rerender({ report: broken });
		expect(get).toHaveBeenCalled();
		expectUnavailable();
		expect(container.innerHTML).not.toContain('private detail');
	});

	it('does not fall back to an inherited counter when a getter removes a later field', () => {
		const changing = { ...report };
		Object.setPrototypeOf(changing, report);
		Object.defineProperty(changing, 'recipientFanoutCap', {
			get() {
				Reflect.deleteProperty(changing, 'velocityThrottleHits');
				return report.recipientFanoutCap;
			}
		});
		render(Panel, { props: { report: changing, onRefresh: vi.fn() } });
		expectUnavailable();
	});

	it.each([
		{}, Object.assign([], report), { ...report, recipientFanoutCap: 0 },
		{ ...report, recipientFanoutCap: 0.5 }, { ...report, recipientFanoutCap: Infinity },
		{ ...report, senderIdentityMismatchRefusals: -1 }, { ...report, senderIdentityMismatchRefusals: NaN },
		{ ...report, futureSendTtlBlocks: Number.MAX_SAFE_INTEGER + 1 }, { ...report, futureSendTtlBlocks: false },
		{ ...report, velocityThrottleHits: '1' }, { ...report, velocityThrottleHits: null }
	].map(invalid => ({ invalid })))('withdraws all values and actions for malformed report %#', async ({ invalid }) => {
		const { rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		await rerender({ report: invalid as SubmissionRateGuardReport });
		expectUnavailable();
	});

	it('keeps the focused button and warning during refresh, rejects duplicate clicks and allows a safe retry', async () => {
		const request = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => Promise<void>>().mockReturnValueOnce(request.promise).mockResolvedValue(undefined);
		const { container } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button', { name: 'Refresh report' });
		expect(button).toHaveAttribute('type', 'button');
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		button.focus();
		button.click();
		button.click();
		await tick();
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAccessibleDescription(/limit was reached\. Refreshing the report…/);
		expect(button.querySelector('.refresh-spinner .sj-spinner--16')).toBeInTheDocument();
		expect(screen.getByRole('status')).toBe(status);
		request.reject(new Error('private detail'));
		await Promise.allSettled([request.promise]);
		await tick();
		expect(status).toHaveTextContent('Could not refresh the report. Please try again.');
		expect(container.innerHTML).not.toContain('private detail');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button.querySelector('.refresh-spinner')).toBeNull();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(status).toHaveTextContent('The sending rate limit was reached. Refresh requested.');
		expect(button).toHaveFocus();
	});

	it.each(['report', 'callback', 'invalid callback'])('blurs before disconnect on %s withdrawal in its own panel', async change => {
		const props = { report, onRefresh: vi.fn() };
		const first = render(Panel, { props });
		const second = render(Panel, { props });
		const here = within(first.container);
		const button = here.getByRole('button');
		const other = within(second.container).getByRole('button');
		expect(other).not.toHaveAttribute('aria-describedby', here.getByRole('status').id);
		const connected: boolean[] = [];
		button.addEventListener('blur', () => connected.push(button.isConnected));
		button.focus();
		if (change === 'report') await first.rerender({ report: null });
		else await first.rerender({ onRefresh: change === 'callback' ? undefined : true as unknown as () => void });
		expect(connected).toEqual([true]);
		expect(here.getByRole('heading', { level: 2 })).toHaveFocus();
		expect(button).not.toBeInTheDocument();
		other.focus();
		await first.rerender(props);
		await first.rerender({ report: null });
		expect(other).toHaveFocus();
	});

	it.each(['report', 'callback', 'withdrawal'])('ignores stale refresh results after %s changes', async change => {
		const old = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(old.promise).mockReturnValueOnce(next.promise);
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		await fireEvent.click(screen.getByRole('button'));
		if (change === 'withdrawal') await rerender({ report: null });
		if (change === 'callback') await rerender({ onRefresh: () => next.promise });
		else await rerender({ report: { ...report } });
		const button = screen.getByRole('button');
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		if (change === 'callback') old.resolve();
		else old.reject(new Error('stale'));
		await Promise.allSettled([old.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(screen.getByRole('status')).toHaveTextContent('Refreshing the report…');
		next.resolve();
		await next.promise;
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent('Refresh requested.');
	});

	it('localizes labels, grouping and formal retry guidance in place after a synchronous failure', async () => {
		render(Panel, { props: { report, onRefresh: () => { throw new Error('private detail'); } } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		setLocale('de');
		await tick();
		expect(screen.getByRole('region', { name: 'Grenzwerte für JMAP EmailSubmission/set' })).toHaveAttribute('lang', 'de');
		expect(button).toHaveAccessibleName('Bericht aktualisieren');
		expect(status.textContent).toContain('erreicht. Der Bericht konnte nicht aktualisiert werden. Versuchen Sie es erneut.');
		expect(values()).toEqual(['250', '1.234', '7', '42']);
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region', { name: 'JMAP EmailSubmission/set 提交限制' })).toHaveAttribute('lang', 'zh');
		expect(button).toHaveAccessibleName('刷新报告');
		expect(status.textContent).toBe('部分提交已被拒绝。已触发发送速率限制。无法刷新报告。请您重试。');
		expect(values()).toEqual(['250', '1,234', '7', '42']);
		expect(button).toHaveFocus();
	});
});

describe('Submission rate panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.submission-rate :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels, aligns the spinner and preserves mobile and coarse pointer targets', () => {
		expect(style('.refresh-spinner')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({
			height: 'auto', whiteSpace: 'normal', paddingBlock: 'var(--space-1)', maxWidth: '100%'
		});
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
	});

	it('preserves visible focus and forced-color boundaries', () => {
		for (const selector of ['h2:focus', '.submission-rate :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.submission-rate', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		}
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});

	it('keeps disabled borders and foreground opaque at rest, on hover and on press', () => {
		const hover = '.submission-rate :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.submission-rate :global(button.sj-btn[aria-disabled="true"])')?.cursor).toBe('wait');
		for (const state of ['', ':hover', ':active']) {
			const selector = '.submission-rate :global(button.sj-btn[aria-disabled="true"]' + state + ')';
			expect(style(selector, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)', color: 'var(--text-secondary)'
			});
			expect(style(selector, normal)?.opacity).toBe('');
			expect(style(selector, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(selector, forced)?.opacity).toBe('1');
			expect(style(selector, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(selector, forced)?.borderColor).toMatch(/^GrayText$/i);
		}
	});
});
