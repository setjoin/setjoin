import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import Panel, { type SamlSloLogoutReport } from './SamlSloLogoutPanel.svelte';
import source from './SamlSloLogoutPanel.svelte?raw';

const report: SamlSloLogoutReport = {
	completedLogouts: 1234, replayDenials: 9, clockSkewRejections: 3, terminatedSessions: 42
};

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('SAML Single Logout', () => {
	it('distinguishes message outcomes from sessions that remain terminated', async () => {
		const { rerender } = render(Panel, { props: { report } });
		const panel = screen.getByRole('region', { name: 'SAML Single Logout (SLO)' });
		expect(panel).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		expect(within(panel).getAllByRole('term').map(node => node.textContent)).toEqual([
			'Completed logouts', 'Replayed messages denied', 'Messages rejected for clock skew', 'Terminated sessions'
		]);
		const counts = () => within(panel).getAllByRole('definition').map(node => node.textContent);
		expect(counts()).toEqual(['1,234', '9', '3', '42']);
		const status = within(panel).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('dl')).toBeNull();
		expect(status).toHaveTextContent('Terminated sessions cannot be reactivated by replaying a message.');
		await rerender({ report: {
			completedLogouts: -0, replayDenials: -0, clockSkewRejections: -0, terminatedSessions: Number.MAX_SAFE_INTEGER
		} });
		expect(counts()).toEqual(['0', '0', '0', '9,007,199,254,740,991']);
		expect(status).toHaveTextContent('Terminated sessions cannot be reactivated');
		await rerender({ report: { ...report, terminatedSessions: -0 } });
		expect(counts()).toEqual(['1,234', '9', '3', '0']);
		expect(status).toHaveTextContent('No terminated sessions.');
	});

	it('isolates each localized number and strips control characters, separators and invisible marks', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue((n: number) =>
			'\u2066\u0000\u0085\u034f\u115f\u1160\u3164\uffa0' + n + '\u2028\u2029\u202e\u034f\ufe0f\u{e0100}\u{e0fff}');
		const { container } = render(Panel, { props: { report } });
		const numbers = container.querySelectorAll('dd bdi[dir="auto"]');
		expect(Array.from(numbers, node => node.textContent)).toEqual(['1234', '9', '3', '42']);
	});

	it('withdraws all data and refresh on invalid input, then recovers in the same live region', async () => {
		const onRefresh = vi.fn();
		const { container, rerender } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [
			null, undefined, {}, 'private', Object.assign([], report), Object.assign(() => {}, report),
			{ ...report, completedLogouts: Number.MAX_SAFE_INTEGER + 1 }, { ...report, replayDenials: '1' },
			{ ...report, clockSkewRejections: 0.25 }, { ...report, terminatedSessions: Infinity },
			{ ...report, replayDenials: NaN }, { ...report, clockSkewRejections: false }
		];
		for (const key of Object.keys(report)) {
			const inherited = { ...report };
			Object.setPrototypeOf(inherited, report);
			Reflect.deleteProperty(inherited, key);
			invalid.push(inherited, { ...report, [key]: -1 });
		}
		for (const value of invalid) {
			await rerender({ report: value as SamlSloLogoutReport | null });
			expect(screen.getByRole('status')).toBe(status);
			expect(status).toHaveTextContent(/^The logout report is unavailable\. Please try again later\.$/);
			expect(container.querySelector('dl, button')).toBeNull();
			expect(container.innerHTML).not.toContain('private');
		}
		await rerender({ report });
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByRole('button')).toBeVisible();
		expect(screen.getByText('1,234')).toBeVisible();
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it('fails closed on a throwing count getter without exposing its error', () => {
		const broken = {
			...report,
			get clockSkewRejections(): number { throw new Error('private-detail'); }
		};
		const { container } = render(Panel, { props: { report: broken, onRefresh: vi.fn() } });
		expect(screen.getByRole('status')).toHaveTextContent('The logout report is unavailable.');
		expect(container.querySelector('dl, button')).toBeNull();
		expect(container.innerHTML).not.toContain('private-detail');
	});

	it('rejects prototype fallback when an earlier getter deletes a later own count', () => {
		const inherited = vi.fn(() => 88);
		const changing = {
			...report,
			get completedLogouts() {
				Reflect.deleteProperty(changing, 'terminatedSessions');
				return report.completedLogouts;
			}
		};
		Object.setPrototypeOf(changing, Object.defineProperty({}, 'terminatedSessions', { get: inherited }));
		const { container } = render(Panel, { props: { report: changing, onRefresh: vi.fn() } });
		expect(Object.hasOwn(changing, 'terminatedSessions')).toBe(false);
		expect(inherited).not.toHaveBeenCalled();
		expect(screen.getByRole('status')).toHaveTextContent('The logout report is unavailable.');
		expect(container.querySelector('dl, button')).toBeNull();
	});

	it('changes language in place and keeps localized feedback and focus after a synchronous error', async () => {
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
		expect(panel).toHaveTextContent('Beendete Sitzungen');
		expect(panel).toHaveTextContent('1.234');
		expect(button).toHaveAccessibleName('Bericht aktualisieren');
		expect(status).toHaveTextContent('reaktivieren. Der Bericht konnte nicht aktualisiert werden. Versuchen Sie es erneut.');
		setLocale('zh');
		await tick();
		expect(panel).toHaveAttribute('lang', 'zh');
		expect(panel).toHaveTextContent('因时钟偏差被拒绝的消息数');
		expect(panel).toHaveTextContent('1,234');
		expect(button).toHaveAccessibleName('刷新报告');
		expect(button).toHaveFocus();
		expect(status.textContent?.trim()).toBe('重放消息无法重新激活已终止的会话。无法刷新报告。请您重试。');
		await rerender({ report: null });
		expect(status).toHaveTextContent('登出报告暂不可用。请您稍后再试。');
		setLocale('de');
		await tick();
		expect(status).toHaveTextContent('Der Abmeldebericht ist nicht verfügbar. Versuchen Sie es später erneut.');
	});
});

describe('Scoped refresh', () => {
	it('reads each count once, ignores identity data and never forwards or renders refresh details', async () => {
		const privateData = {
			nameId: 'private-name', email: 'private-mail', idpUrl: 'private-provider', sessionIndex: 'private-index'
		};
		const metadata = vi.fn(() => { throw new Error('private-metadata'); });
		const input = { ...report, ...privateData, get metadata() { return metadata(); } };
		const reads = Object.entries(report).map(([key, value]) => {
			const read = vi.fn(() => value);
			Object.defineProperty(input, key, { get: read });
			return read;
		});
		const onRefresh = vi.fn().mockRejectedValueOnce(new Error(privateData.nameId)).mockResolvedValueOnce(privateData);
		const { container } = render(Panel, { props: { report: input, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh report' });
		expect(button).toHaveAttribute('type', 'button');
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		expect(container.innerHTML).not.toContain('private');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(onRefresh.mock.contexts[0]).toBeUndefined();
		expect(screen.getByRole('status')).toHaveTextContent('Could not refresh the report. Please try again.');
		expect(container.innerHTML).not.toContain('private');
		await fireEvent.click(button);
		expect(screen.getByRole('status')).toHaveTextContent('Refresh requested.');
		expect(container.innerHTML).not.toContain('private');
		expect(metadata).not.toHaveBeenCalled();
		for (const read of reads) expect(read).toHaveBeenCalledTimes(1);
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
		expect(button).toHaveAccessibleName('Refresh report');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(button.querySelector('.sj-spinner--16')?.parentElement).toHaveAttribute('aria-hidden', 'true');
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Terminated sessions cannot be reactivated by replaying a message. Refreshing report…');
		await rerender({ report: { ...report, terminatedSessions: 0 } });
		pending.reject(new Error('late'));
		await expect(pending.promise).rejects.toThrow('late');
		await tick();
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(status).toHaveTextContent(/^No terminated sessions\.$/);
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
		expect(screen.getByRole('status')).toHaveTextContent('Refreshing report…');
		next.resolve();
		await next.promise;
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent('Refresh requested.');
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
	const button = '.saml-slo :global(button.sj-btn)';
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
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		expect(style('.slo-spinner')?.display).toBe('inline-flex');
	});

	it('maintains disabled contrast at rest, on hover and while pressed', () => {
		const hover = '.saml-slo :global(button.sj-btn:hover:not(:disabled, [aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--text-caption)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.saml-slo :global(button.sj-btn[aria-disabled="true"])')?.cursor).toBe('wait');
		for (const state of ['', ':hover', ':active']) {
			const selector = '.saml-slo :global(button.sj-btn[aria-disabled="true"]' + state + ')';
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
		for (const selector of ['h2:focus', '.saml-slo :global(button.sj-btn:focus-visible)']) {
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)).toMatchObject({
				outline: 'var(--space-0-5) solid Highlight', outlineOffset: 'var(--space-0-5)', boxShadow: 'none'
			});
		}
		expect(style('.saml-slo', forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		expect(style(button, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
	});
});
