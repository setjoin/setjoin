import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type StepUpAmrFloorReport } from './StepUpAmrFloorPanel.svelte';
import source from './StepUpAmrFloorPanel.svelte?raw';

const report: StepUpAmrFloorReport = {
	phishingResistantCompletions: 1234, weakAmrRefusals: 7, staleAuthAgeDenials: 3, latchedSessionRevocations: 2
};
const empty: StepUpAmrFloorReport = {
	phishingResistantCompletions: -0, weakAmrRefusals: 0, staleAuthAgeDenials: -0, latchedSessionRevocations: 0
};

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('Phishing-resistant step-up', () => {
	it('reads only four aggregates once, explains the AMR/ACR checks and prioritizes revocations', async () => {
		const readPrivate = vi.fn(() => 'private-session');
		const readCount = vi.fn(() => report.weakAmrRefusals);
		const data = {
			...report, get weakAmrRefusals() { return readCount(); },
			get sessionId() { return readPrivate(); },
			token: 'private-token', email: 'private@example.invalid', operationDigest: 'private-digest'
		};
		const { container } = render(Panel, { props: { report: data } });
		const region = screen.getByRole('region', { name: 'Phishing-resistant step-up' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(region).toHaveTextContent(/sign-in method \(AMR\).*assurance level \(ACR\)/);
		expect(region).toHaveTextContent('One-time codes sent by SMS or email are blocked.');
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('Revoked sessions stay blocked even after a new authentication attempt.');
		expect(status.querySelector('dl')).toBeNull();
		expect(screen.getAllByRole('term').map(term => term.textContent)).toEqual([
			'Completed step-ups', 'Refusals for weak methods', 'Denials for stale authentication',
			'Permanently revoked sessions'
		]);
		expect(screen.getAllByRole('definition').map(dd => dd.querySelector('bdi[dir="auto"]')?.textContent))
			.toEqual(['1,234', '7', '3', '2']);
		expect(screen.queryByRole('button')).toBeNull();
		setLocale('de');
		await tick();
		expect(readCount).toHaveBeenCalledTimes(1);
		expect(readPrivate).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toMatch(/private|@/);
	});

	it('distinguishes zero activity, completions and both kinds of denial in one live region', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('No step-up activity reported.');
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0']);
		await rerender({ report: { ...empty, phishingResistantCompletions: Number.MAX_SAFE_INTEGER } });
		expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		expect(status).toHaveTextContent('No denials or session revocations reported.');
		for (const denial of [{ weakAmrRefusals: 1 }, { staleAuthAgeDenials: 1 }]) {
			await rerender({ report: { ...empty, ...denial } });
			expect(status).toHaveTextContent('Some sign-ins were too old or used a weak method.');
		}
		expect(screen.getByRole('status')).toBe(status);
	});

	it('removes controls, bidi marks, line separators and grapheme joiners from formatted counts', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			() => '\u034f\u0000\u0085\u20661\u2028,\u200b23\u20294\u2069\ufeff\u034f'
		);
		render(Panel, { props: { report } });
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(Array<string>(4).fill('1,234'));
	});

	it('withdraws counts and refresh together on incomplete or invalid data and recovers on replacement', async () => {
		const onRefresh = vi.fn();
		const { rerender, container } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		for (const invalid of [
			null, undefined, {}, Object.assign([], report), Object.assign(() => {}, report),
			{ ...report, phishingResistantCompletions: -1 }, { ...report, weakAmrRefusals: 1.25 },
			{ ...report, staleAuthAgeDenials: Infinity }, { ...report, latchedSessionRevocations: NaN },
			{ ...report, weakAmrRefusals: Number.MAX_SAFE_INTEGER + 1 }, { ...report, staleAuthAgeDenials: '0' },
			{ ...report, latchedSessionRevocations: false }, { ...report, phishingResistantCompletions: 'private-value' }
		]) {
			await rerender({ report: invalid as StepUpAmrFloorReport | null });
			expect(status).toHaveTextContent('Step-up counts are unavailable.');
			expect(screen.queryByRole('definition')).toBeNull();
			expect(screen.queryByRole('button')).toBeNull();
			expect(container.innerHTML).not.toContain('private-value');
		}
		await rerender({ report });
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByRole('button')).toHaveAttribute('aria-describedby', status.id);
		expect(screen.getByText('1,234')).toBeVisible();
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it.each(Object.keys(report))('fails closed for inherited or throwing %s', async field => {
		const inherited = { ...report };
		Object.setPrototypeOf(inherited, report);
		Reflect.deleteProperty(inherited, field);
		const { rerender, container } = render(Panel, { props: { report: inherited, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('Step-up counts are unavailable.');
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ report });
		const throwing = Object.defineProperty({ ...report }, field, {
			get() { throw new Error('private-value'); }
		});
		await rerender({ report: throwing });
		expect(status).toHaveTextContent('Step-up counts are unavailable.');
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(container.innerHTML).not.toContain('private-value');
	});

	it('never falls back to a prototype when an earlier getter deletes a later count', () => {
		const fallback = vi.fn(() => 99);
		const data = {
			...report,
			get phishingResistantCompletions() {
				Reflect.deleteProperty(this, 'latchedSessionRevocations');
				return 1;
			}
		};
		Object.setPrototypeOf(data, { get latchedSessionRevocations() { return fallback(); } });
		render(Panel, { props: { report: data, onRefresh: vi.fn() } });
		expect(Object.hasOwn(data, 'latchedSessionRevocations')).toBe(false);
		expect(fallback).not.toHaveBeenCalled();
		expect(screen.getByRole('status')).toHaveTextContent('Step-up counts are unavailable.');
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});
});

describe('Refresh counts', () => {
	it('keeps the revocation warning and focus, blocks repeat clicks, redacts errors and allows retry', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(task.promise).mockResolvedValueOnce('private-result');
		const { container } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		button.focus();
		button.click();
		button.click();
		await tick();
		await fireEvent.click(button);
		expect(onRefresh.mock.calls).toEqual([[]]);
		expect(onRefresh.mock.contexts).toEqual([undefined]);
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAccessibleDescription(/authentication attempt\. Refreshing counts…/);
		expect(button.querySelector('.sj-spinner--16')?.parentElement).toHaveAttribute('aria-hidden', 'true');
		expect(screen.getByRole('status')).toBe(status);
		task.reject(new Error('private-value'));
		await waitFor(() => expect(button).toHaveAttribute('aria-busy', 'false'));
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(status).toHaveTextContent('authentication attempt. Could not refresh the counts.');
		expect(container.innerHTML).not.toContain('private-value');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(status).toHaveTextContent('authentication attempt. Refresh requested.');
		expect(container.innerHTML).not.toContain('private-result');
		expect(button).toHaveFocus();
	});

	it.each(['callback', 'snapshot', 'withdrawal'])('ignores a stale result after %s changes', async change => {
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
		if (change === 'callback') {
			old.resolve();
			await old.promise;
		} else {
			old.reject(new Error('obsolete'));
			await expect(old.promise).rejects.toThrow('obsolete');
		}
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(screen.getByRole('status')).toHaveTextContent('Refreshing counts…');
		next.resolve();
		await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('Refresh requested.'));
	});

	it.each(['report', 'callback', 'invalid callback'])('moves focus before disconnect on %s withdrawal', async change => {
		const props = { report, onRefresh: vi.fn() };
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
		if (change === 'report') await first.rerender({ report: null });
		else await first.rerender({ onRefresh: change === 'callback' ? undefined : true as unknown as () => void });
		expect(connectedAtBlur).toEqual([true]);
		expect(own.queryByRole('button')).toBeNull();
		expect(own.getByRole('heading', { level: 2 })).toHaveFocus();
		outside.focus();
		await first.rerender(props);
		await first.rerender({ report: null });
		expect(outside).toHaveFocus();
	});

	it('keeps pending work across locale changes and uses formal, localized recovery guidance', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => void | Promise<void>>(() => { throw new Error('private-value'); })
			.mockReturnValueOnce(task.promise);
		const { container } = render(Panel, { props: { report, onRefresh } });
		const region = screen.getByRole('region');
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveTextContent('Einmalcodes per SMS oder E-Mail sind gesperrt.');
		expect(button).toHaveAccessibleName('Statistik aktualisieren');
		expect(status.textContent).toContain('Anmeldung gesperrt. Statistik wird aktualisiert…');
		expect(screen.getByText('1.234')).toBeVisible();
		task.resolve();
		await waitFor(() => expect(button).toHaveAttribute('aria-busy', 'false'));
		await fireEvent.click(button);
		expect(status).toHaveTextContent('Versuchen Sie es erneut.');
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveTextContent('系统会拒绝通过短信或电子邮件发送的一次性验证码。');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(status.textContent).toContain('也无法恢复。无法刷新统计数据。请您重试。');
		expect(screen.getByText('1,234')).toBeVisible();
		expect(container.innerHTML).not.toContain('private-value');
		expect(button).toHaveFocus();
	});
});

describe('Step-up panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.step-up :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels, aligns the spinner, and preserves both touch dimensions and enabled hover', () => {
		expect(style('.spinner')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({
			height: 'auto', whiteSpace: 'normal', maxWidth: '100%', borderColor: 'var(--text-caption)',
			minHeight: 'var(--touch-target-min)', minWidth: 'var(--touch-target-min)'
		});
		const hover = '.step-up :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(hover)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
	});

	it('preserves visible focus on the heading and action, including in forced colors', () => {
		for (const selector of ['h2:focus', '.step-up :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.step-up', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('.dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});

	it('preserves the wait cursor and disabled contrast at rest, on hover and on press', () => {
		expect(style('.step-up :global(button.sj-btn[aria-disabled="true"])')?.cursor).toBe('wait');
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.step-up :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
			expect(style(disabled, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)',
				color: 'var(--text-secondary)', opacity: '1'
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
