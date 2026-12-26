import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import Panel, { type MtaStsCacheEntry } from './MtaStsCacheStatusPanel.svelte';
import source from './MtaStsCacheStatusPanel.svelte?raw';

const now = Date.UTC(2026, 1, 1);
const entry: MtaStsCacheEntry = {
	domain: 'mail.example', mode: 'enforce', expiresAtMs: now + 2000, blockedDowngrades: 0
};

beforeEach(() => {
	vi.useFakeTimers({ toFake: ['Date', 'setTimeout', 'clearTimeout'] });
	vi.setSystemTime(now);
});

afterEach(() => {
	cleanup();
	vi.useRealTimers();
	setLocale('en');
});

describe('MTA-STS cache snapshots', () => {
	it('associates each domain with the reported mode, remaining time and actual blocked count', async () => {
		const entries: MtaStsCacheEntry[] = [
			entry,
			{ ...entry, domain: 'test.example', mode: 'testing', expiresAtMs: now + 90061000 },
			{ ...entry, domain: 'old.example', mode: 'none', expiresAtMs: now, blockedDowngrades: 1234 }
		];
		const view = render(Panel, { props: { entries } });
		const table = screen.getByRole('table', { name: 'MTA-STS policy cache' });
		expect(within(table).getAllByRole('columnheader').map(cell => cell.textContent)).toEqual([
			'Domain', 'Policy mode', 'Time left (TTL)', 'Blocked downgrades'
		]);
		expect(within(table).getByRole('row', { name: 'mail.example enforce 00:00:02 0' })).toBeVisible();
		expect(within(table).getByRole('row', { name: 'test.example testing 1 d 01:01:01 0' })).toBeVisible();
		expect(within(table).getByRole('row', { name: 'old.example none Expired 1,234' })).toBeVisible();
		expect(screen.getByRole('alert')).toHaveTextContent('TLS downgrade attempts were blocked');
		expect(screen.queryByRole('button')).toBeNull();

		await view.rerender({ entries: [entry] });
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('Cached domains · 1');
	});

	it('uses wall time across rerenders, expires at zero and stops the shared timer', async () => {
		const second = { ...entry, domain: 'second.example', expiresAtMs: now + 2500 };
		const view = render(Panel, { props: { entries: [entry, second] } });
		const status = screen.getByRole('status');
		expect(vi.getTimerCount()).toBe(1);
		await vi.advanceTimersByTimeAsync(1000);
		await view.rerender({ entries: [{ ...entry }, second] });
		expect(screen.getByText('00:00:01')).toBeVisible();
		expect(screen.getByText('00:00:02')).toBeVisible();
		await vi.advanceTimersByTimeAsync(1000);
		expect(screen.getByText('Expired')).toBeVisible();
		expect(screen.getByText('00:00:01')).toBeVisible();
		await vi.advanceTimersByTimeAsync(500);
		expect(screen.getAllByText('Expired')).toHaveLength(2);
		expect(vi.getTimerCount()).toBe(0);
		expect(status).toHaveTextContent('Cached domains · 2');
		await view.rerender({ entries: [{ ...entry, expiresAtMs: now + 5000 }] });
		expect(vi.getTimerCount()).toBe(1);
		view.unmount();
		expect(vi.getTimerCount()).toBe(0);
	});

	it('withdraws stale rows, alerts and controls on null and distinguishes an empty cache', async () => {
		const view = render(Panel, { props: { entries: [{ ...entry, blockedDowngrades: 1 }], onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		screen.getByRole('button').focus();
		await view.rerender({ entries: null });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveFocus();
		expect(status).toHaveTextContent('Policy cache unavailable');
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.queryByRole('table')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByText(entry.domain)).toBeNull();
		// Flush jsdom's zero-delay selectionchange events from moving focus.
		await vi.advanceTimersByTimeAsync(0);
		expect(vi.getTimerCount()).toBe(0);
		await view.rerender({ entries: [] });
		expect(status).toHaveTextContent('No cached policies');
		expect(screen.getByRole('button')).toBeEnabled();
	});

	it('isolates the displayed domain and strips control and direction overrides', () => {
		const domain = '\u202E例\u0000子.\u2066exam\u0085ple\u2069\u200F';
		render(Panel, { props: { entries: [{ ...entry, domain }] } });
		const name = screen.getByText('例子.example');
		expect(name.tagName).toBe('BDI');
		expect(name).toHaveAttribute('dir', 'auto');
		expect(name.textContent).toBe('例子.example');
	});

	it.each([
		{ mode: 'unknown' }, { domain: '\u202E\u0000' }, { domain: 'MAIL.\u200Eexample' },
		{ domain: 'a'.repeat(254) }, { expiresAtMs: -1 }, { expiresAtMs: Number.NaN },
		{ blockedDowngrades: -1 }, { blockedDowngrades: 0.5 }, { blockedDowngrades: Number.MAX_SAFE_INTEGER + 1 }
	])('fails closed on incomplete or ambiguous evidence %o', (invalid) => {
		const other = { ...entry, domain: 'other.example', ...invalid } as MtaStsCacheEntry;
		render(Panel, { props: { entries: [entry, other], onRefresh: vi.fn() } });
		expect(screen.getByRole('status')).toHaveTextContent('unavailable');
		expect(screen.queryByRole('table')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('switches copy and number formatting in place, keeping RFC mode names stable', async () => {
		render(Panel, { props: { entries: [{ ...entry, blockedDowngrades: 1234 }], onRefresh: vi.fn() } });
		const button = screen.getByRole('button');
		button.focus();
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region', { name: 'MTA-STS 策略缓存' })).toHaveAttribute('lang', 'zh');
		const scroll = screen.getByRole('region', { name: '已缓存的域名' });
		expect(scroll).toContainElement(screen.getByRole('table'));
		expect(screen.getByRole('status')).toHaveTextContent('已缓存的域名数 · 1');
		expect(button).toHaveAccessibleName('刷新状态');
		expect(screen.getByRole('alert')).toHaveTextContent('请您');
		expect(screen.getByRole('columnheader', { name: '剩余时间（TTL）' })).toBeVisible();
		setLocale('de');
		await tick();
		expect(scroll).toHaveAccessibleName('Gespeicherte Domänen');
		expect(button).toHaveAccessibleName('Status aktualisieren');
		expect(button).toHaveFocus();
		expect(screen.getByRole('alert')).toHaveTextContent('Prüfen Sie');
		expect(screen.getByText('1.234')).toBeVisible();
		expect(screen.getByText('enforce')).toBeVisible();
	});
});

describe('Cache refresh', () => {
	it('outlines the blocked count dot and highlights keyboard focus in forced colors', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
		const forced = Array.from(sheet.cssRules).find((rule): rule is CSSMediaRule =>
			rule instanceof CSSMediaRule && rule.conditionText === '(forced-colors: active)');
		const rules = Array.from(forced?.cssRules ?? []).filter(rule => rule instanceof CSSStyleRule);
		const style = (selector: string) => rules.find(rule => rule.selectorText.split(', ').includes(selector))?.style;
		expect(style('.sts-blocked::before')?.border).toBe('1px solid canvastext');
		for (const selector of ['p:focus', '.sts-scroll:focus-visible', '.sts-cache header :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toMatchObject({ outline: '2px solid Highlight', boxShadow: 'none' });
		}
	});

	it('overrides shared Button sizing and focus styles for the refresh action', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
		const selector = '.sts-cache header :global(button.sj-btn)';
		const rule = Array.from(sheet.cssRules).find((rule): rule is CSSStyleRule =>
			rule instanceof CSSStyleRule && rule.selectorText === selector);
		expect(rule?.style.height).toBe('auto');
		expect(rule?.style.paddingBlock).toBe('var(--space-1)');
		expect(rule?.style.whiteSpace).toBe('normal');
		expect(source.match(/\.sts-cache header :global\(button\.sj-btn:focus-visible\)/g)).toHaveLength(2);
		expect(source).toContain('.sts-cache header :global(button.sj-btn:disabled)');
	});

	it('focuses the persistent status before disabling, blocks duplicate requests and permits retry', async () => {
		const deferred = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => Promise<void>>().mockReturnValueOnce(deferred.promise).mockResolvedValue(undefined);
		render(Panel, { props: { entries: [entry], onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh status' });
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		expect(status).toHaveFocus();
		expect(status).toHaveTextContent('Refreshing');
		expect(button).toBeDisabled();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(1);
		deferred.reject(new Error('private server detail'));
		await vi.advanceTimersByTimeAsync(0);
		expect(status).toHaveTextContent('Could not refresh');
		expect(document.body).not.toHaveTextContent('private server detail');
		expect(button).toBeEnabled();
		await fireEvent.click(button);
		await vi.advanceTimersByTimeAsync(0);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(status).toHaveTextContent('Cached domains · 1');
	});

	it('ignores a late failure after the parent replaces the snapshot', async () => {
		const deferred = Promise.withResolvers<void>();
		const view = render(Panel, { props: { entries: [entry], onRefresh: () => deferred.promise } });
		await fireEvent.click(screen.getByRole('button'));
		await view.rerender({ entries: [] });
		deferred.reject(new Error('obsolete'));
		await vi.advanceTimersByTimeAsync(0);
		expect(screen.getByRole('status')).toHaveTextContent('No cached policies');
		expect(screen.getByRole('button')).toBeEnabled();
	});

	it('retains focus when the callback or the scrollable table disappears without stealing outside focus', async () => {
		const view = render(Panel, { props: { entries: [entry], onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		screen.getByRole('button').focus();
		await view.rerender({ onRefresh: undefined });
		expect(status).toHaveFocus();
		const scroll = screen.getByRole('region', { name: 'Cached domains' });
		expect(scroll).toContainElement(screen.getByRole('table'));
		expect(scroll).toHaveAttribute('tabindex', '0');
		scroll.focus();
		await view.rerender({ entries: [] });
		expect(status).toHaveFocus();
		await view.rerender({ entries: [entry], onRefresh: vi.fn() });
		render(Panel, { props: { entries: [], onRefresh: vi.fn() } });
		const outside = screen.getAllByRole('button')[1];
		outside.focus();
		await view.rerender({ entries: null });
		expect(outside).toHaveFocus();
	});
});
