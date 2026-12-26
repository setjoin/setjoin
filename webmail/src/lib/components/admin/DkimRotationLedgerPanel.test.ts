import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type DkimRotationReport, type DkimRotationSelector } from './DkimRotationLedgerPanel.svelte';
import source from './DkimRotationLedgerPanel.svelte?raw';

const now = Date.UTC(2026, 0, 1);
const retiring: DkimRotationSelector = { selector: 'prior.eu', state: 'retiring', signUntilMs: now + 2500 };
const report: DkimRotationReport = {
	domain: 'example.test',
	keyStrengthRefusals: 1234,
	selectors: [
		{ selector: 'lost', state: 'revoked' }, retiring,
		{ selector: 'next', state: 'staged' }, { selector: 'old', state: 'retired' },
		{ selector: '01', state: 'active' }
	]
};

function startClock() {
	vi.useFakeTimers({ toFake: ['Date', 'setTimeout', 'clearTimeout'] });
	vi.setSystemTime(now);
}

afterEach(() => {
	cleanup();
	vi.useRealTimers();
	setLocale('en');
});

describe('DKIM rotation ledger', () => {
	it('pairs selectors with ordered states and keeps rejected attempts separate', () => {
		startClock();
		render(Panel, { props: { report } });
		const panel = screen.getByRole('region', { name: 'DKIM selector rotation' });
		expect(panel).toHaveAttribute('lang', 'en');
		expect(screen.getByRole('heading', { level: 3 })).toHaveTextContent(report.domain);
		expect(screen.getAllByRole('term').map(term => [
			term.textContent, term.nextElementSibling?.textContent
		])).toEqual([
			['next', 'Staged'], ['01', 'Active'], ['prior.eu', 'Retiring'], ['old', 'Retired'], ['lost', 'Revoked']
		]);
		expect(panel).toHaveTextContent('Key-strength refusals · 1,234');
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('Please check the strength of the rejected keys.');
		expect(status.querySelector('dl')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('isolates cleaned display values and ignores extra fields at both levels', () => {
		startClock();
		const extra = { privateKey: 'hidden-key', dnsRecord: 'hidden-record', error: '<img src=x>' };
		const data = {
			...report, ...extra, domain: 'exam\u0000ple.\u202etest\u2028',
			selectors: [{ ...retiring, ...extra, selector: '\u2066pri\u200bor.\u0085eu\u2069\u2029\ufeff\u034f' }]
		};
		const { container } = render(Panel, { props: { report: data } });
		for (const text of ['example.test', 'prior.eu', '1,234', '00:00:03']) {
			expect(screen.getByText(text, { selector: 'bdi[dir="auto"]' })).toBeVisible();
		}
		expect(container.innerHTML).not.toMatch(/hidden-key|hidden-record|<img|[\p{Cf}\p{Zl}\p{Zp}\u034f]/u);
	});

	it('uses absolute deadlines, updates on fractional seconds and never promotes a state on expiry', async () => {
		startClock();
		const older = { ...retiring, selector: 'older', signUntilMs: now - 1000 };
		const data = { ...report, selectors: [...report.selectors, older], keyStrengthRefusals: -0 };
		const view = render(Panel, { props: { report: data } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('Selectors · 6');
		expect(screen.getByText('0', { selector: 'bdi' })).toBeVisible();
		const timer = screen.getByRole('timer', { name: 'prior.eu Dual-signing time left' });
		expect(timer).toHaveAttribute('aria-live', 'off');
		expect(status).not.toContainElement(timer);
		expect(screen.getByText('Dual-signing window ended')).toBeVisible();
		expect(vi.getTimerCount()).toBe(1);
		await vi.advanceTimersByTimeAsync(499);
		expect(timer).toHaveTextContent('00:00:03');
		await vi.advanceTimersByTimeAsync(1);
		expect(timer).toHaveTextContent('00:00:02');
		await view.rerender({ report: { ...data } });
		await vi.advanceTimersByTimeAsync(1999);
		expect(timer).toHaveTextContent('00:00:01');
		await vi.advanceTimersByTimeAsync(1);
		expect(screen.queryByRole('timer')).toBeNull();
		expect(screen.getAllByText('Dual-signing window ended')).toHaveLength(2);
		expect(screen.getAllByText('Retiring')).toHaveLength(2);
		expect(vi.getTimerCount()).toBe(0);
		expect(status).toHaveTextContent('Selectors · 6');
		await view.rerender({ report: { ...report, selectors: [{ ...retiring, signUntilMs: Date.now() + 90061000 }] } });
		expect(screen.getByRole('timer')).toHaveTextContent('1 d 01:01:01');
		view.unmount();
		expect(vi.getTimerCount()).toBe(0);
	});

	it('withdraws the entire snapshot on null or malformed input and distinguishes an empty ledger', async () => {
		startClock();
		const view = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		const inherited = { selector: 'inherited', state: 'retiring' };
		Object.setPrototypeOf(inherited, retiring);
		const inheritedReport = { selectors: report.selectors, domain: report.domain };
		Object.setPrototypeOf(inheritedReport, report);
		const invalid = [
			null, inheritedReport, Object.assign([], report), { ...report, selectors: {} },
			...['', 'bad domain.test', '0x7f.0.0.1', 'xn--a.test', 'a'.repeat(254)].map(domain => ({ ...report, domain })),
			...[-1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, '0'].map(keyStrengthRefusals =>
				({ ...report, keyStrengthRefusals })),
			...[
				[null], Array(1), [inherited], [Object.assign([], retiring)],
				[{ selector: 'missing', state: 'retiring' }], [{ ...retiring, state: 'active' }],
				[{ selector: 'bad', state: 'constructor' }], [{ selector: 'bad', state: 'act\u202eive' }],
				[{ selector: 'two', state: 'active' }, { selector: 'three', state: 'active' }],
				[retiring, { ...retiring, selector: 'PR\u2028IOR.eu' }],
				Array.from({ length: 65 }, (_, i) => ({ selector: String(i), state: 'retired' })),
				...['\u202e\u0000', 'a'.repeat(64), 'a..b', '<b>', 'a=b', 'xn--a'].map(selector => [{ ...retiring, selector }]),
				...[0, -1, NaN, 1.5, Infinity, 8.64e15 + 1].map(signUntilMs => [{ ...retiring, signUntilMs }])
			].map(selectors => ({ ...report, selectors }))
		];
		for (const value of invalid) {
			await view.rerender({ report: value as DkimRotationReport | null });
			expect(screen.getByRole('status')).toBe(status);
			expect(status).toHaveTextContent('unavailable');
			expect(screen.queryByRole('button')).toBeNull();
			expect(screen.queryByRole('term')).toBeNull();
			expect(screen.queryByText(report.domain)).toBeNull();
			expect(vi.getTimerCount()).toBe(0);
		}
		await view.rerender({ report: { ...report, selectors: [], keyStrengthRefusals: 0 } });
		expect(status).toHaveTextContent('No selectors recorded.');
		expect(screen.getByRole('button')).toBeEnabled();
	});

	it('switches languages, localized numbers and sentence spacing without remounting', async () => {
		startClock();
		const pending = Promise.withResolvers<void>();
		render(Panel, { props: { report, onRefresh: () => pending.promise } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		expect(status).toHaveTextContent('keys. Refreshing status…');
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region', { name: 'DKIM 选择器轮换' })).toHaveAttribute('lang', 'zh');
		expect(status).toHaveTextContent('请您检查被拒绝的密钥的强度。正在刷新状态…');
		expect(button).toHaveAccessibleName('刷新状态');
		expect(screen.getByRole('timer')).toHaveAccessibleName('prior.eu 双签名剩余时间');
		setLocale('de');
		await tick();
		expect(screen.getByRole('region', { name: 'DKIM-Selektorrotation' })).toHaveAttribute('lang', 'de');
		expect(status).toHaveTextContent('Prüfen Sie die Stärke der abgelehnten Schlüssel. Status wird aktualisiert…');
		expect(screen.getByText('1.234')).toBeVisible();
		expect(button).toHaveAccessibleName('Status aktualisieren');
		expect(button).toHaveFocus();
		pending.resolve();
		await pending.promise;
		await tick();
		expect(status).toHaveTextContent('Aktualisierung abgeschlossen.');
	});
});

describe('Scoped refresh', () => {
	it('keeps focus while busy, suppresses duplicates and redacts errors before retry', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => Promise<void>>().mockReturnValueOnce(task.promise).mockResolvedValue(undefined);
		render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh status' });
		const status = screen.getByRole('status');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		button.focus();
		button.click();
		button.click();
		await tick();
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAccessibleDescription(/Refreshing status/);
		await fireEvent.click(button);
		expect(onRefresh.mock.calls).toEqual([[]]);
		task.reject(new Error('private detail'));
		await expect(task.promise).rejects.toThrow('private detail');
		await tick();
		expect(document.body.innerHTML).not.toContain('private detail');
		expect(status).toHaveTextContent('Please try again.');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(status).toHaveTextContent('Refresh complete.');
		expect(button).toHaveFocus();
	});

	it.each(['callback', 'report', 'withdrawal'])('fences a stale request after %s changes', async change => {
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
		old.reject(new Error('obsolete'));
		await expect(old.promise).rejects.toThrow('obsolete');
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(screen.getByRole('status')).toHaveTextContent('Refreshing status…');
		next.resolve();
		await next.promise;
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(screen.getByRole('status')).toHaveTextContent('Refresh complete.');
	});

	it.each(['report', 'callback'])('moves focus before disconnect on %s loss and respects other panels', async loss => {
		const props = { report, onRefresh: vi.fn() };
		const view = render(Panel, { props });
		const panel = within(view.container);
		const heading = panel.getByRole('heading', { level: 2 });
		const button = panel.getByRole('button');
		const connected: boolean[] = [];
		button.addEventListener('blur', () => connected.push(button.isConnected));
		button.focus();
		await view.rerender(loss === 'report' ? { report: null } : { onRefresh: undefined });
		expect(connected).toEqual([true]);
		expect(button.isConnected).toBe(false);
		expect(heading).toHaveFocus();
		await view.rerender(props);
		const other = within(render(Panel, { props }).container);
		const outside = other.getByRole('button');
		outside.focus();
		await view.rerender({ report: null });
		expect(outside).toHaveFocus();
		expect(outside).toHaveAttribute('aria-describedby', other.getByRole('status').id);
		expect(other.getByRole('status').id).not.toBe(panel.getByRole('status').id);
	});
});

describe('DKIM panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.dkim-rotation :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps the shared button, preserves touch targets and strengthens enabled hover', () => {
		expect(style('.dkim-rotation')).toMatchObject({ minWidth: '0px', gridTemplateColumns: 'minmax(0, 1fr)' });
		expect(style(button)).toMatchObject({
			height: 'auto', paddingBlock: 'var(--space-1)', whiteSpace: 'normal', borderColor: 'var(--border-hover)'
		});
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		const hover = '.dkim-rotation :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
	});

	it('preserves boundaries, focus rings and disabled states in both color modes', () => {
		for (const selector of ['h2:focus', '.dkim-rotation :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)).toMatchObject({
				outline: 'var(--space-0-5) solid Highlight', outlineOffset: 'var(--space-0-5)', boxShadow: 'none'
			});
		}
		for (const selector of ['.dkim-rotation', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('.dkim-state::before')?.verticalAlign).toBe('middle');
		expect(style('.dkim-state::before', forced)?.border).toMatch(/^1px solid CanvasText$/i);
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.dkim-rotation :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
			if (suffix === '') expect(style(disabled)?.cursor).toBe('wait');
			expect(style(disabled, normal)?.background).toBe('var(--surface-disabled)');
			expect(style(disabled, normal)?.borderColor).toBe('var(--border-active)');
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
