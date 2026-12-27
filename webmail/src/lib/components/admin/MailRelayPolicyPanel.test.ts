import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type MailRelayPolicyReport } from './MailRelayPolicyPanel.svelte';
import source from './MailRelayPolicyPanel.svelte?raw';

const report: MailRelayPolicyReport = {
	openRelayDenials: 1234, unacceptedDomainRefusals: 52, partnerTlsDowngrades: 8, sourceRoutingBlocks: 3
};
const quiet: MailRelayPolicyReport = {
	openRelayDenials: 0, unacceptedDomainRefusals: 0, partnerTlsDowngrades: 0, sourceRoutingBlocks: 0
};

function counts() {
	return screen.getAllByRole('definition').map(dd => dd.querySelector('bdi[dir="auto"]')?.textContent);
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('SMTP relay policy', () => {
	it('reads only the four counters once and keeps connection details out of the DOM', async () => {
		const read = vi.fn(() => 'private-detail');
		const count = vi.fn(() => report.openRelayDenials);
		const data = {
			...report,
			get openRelayDenials() { return count(); },
			get domain() { return read(); },
			get ip() { return read(); },
			get hostname() { return read(); },
			get email() { return read(); },
			get connectorName() { return read(); }
		};
		const { container } = render(Panel, { props: { report: data } });
		const region = screen.getByRole('region', { name: 'SMTP relay policy' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.getAllByRole('term').map(term => term.textContent)).toEqual([
			'Open relay attempts denied', 'Refusals for unaccepted domains',
			'TLS downgrades on partner connections', 'Source routing attempts blocked'
		]);
		expect(counts()).toEqual(['1,234', '52', '8', '3']);
		expect(screen.queryByRole('button')).toBeNull();
		setLocale('de');
		await tick();
		expect(counts()).toEqual(['1.234', '52', '8', '3']);
		expect(count).toHaveBeenCalledTimes(1);
		expect(read).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private-detail');
	});

	it('distinguishes refusals, TLS downgrades and zero activity in one persistent status', async () => {
		const { rerender } = render(Panel, { props: { report: quiet } });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('dl')).toBeNull();
		expect(counts()).toEqual(['0', '0', '0', '0']);
		expect(status.textContent).toBe('No relay refusals or TLS downgrades reported.');
		const blocked = 'SMTP relay attempts were blocked.';
		const tls = 'Check the TLS requirements for partner connections.';
		for (const field of ['openRelayDenials', 'unacceptedDomainRefusals', 'sourceRoutingBlocks']) {
			await rerender({ report: { ...quiet, [field]: Number.MAX_SAFE_INTEGER } });
			expect(counts()).toContain('9,007,199,254,740,991');
			expect(status.textContent).toBe(blocked);
		}
		await rerender({ report: { ...quiet, partnerTlsDowngrades: 1 } });
		expect(status.textContent).toBe(tls);
		await rerender({ report });
		expect(screen.getByRole('status')).toBe(status);
		expect(status.textContent).toBe(blocked + ' ' + tls);
	});

	it('normalizes negative zero and strips controls, bidi marks, separators and grapheme joiners', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue((n: number) =>
			'\u034f\u0000\u0085\u202e' + (Object.is(n, -0) ? '-0' : String(n)) + '\u2028\u2029\u2066\u034f');
		render(Panel, { props: { report: { ...report, partnerTlsDowngrades: -0 } } });
		expect(counts()).toEqual(['1234', '52', '0', '3']);
	});

	it('withdraws all counts and actions on malformed, missing or inherited data and recovers in place', async () => {
		const onRefresh = vi.fn();
		const { container, rerender } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [
			null, undefined, {}, 'private', Object.assign([], report), Object.assign(() => {}, report)
		];
		for (const key of Object.keys(report)) {
			const missing = { ...report };
			Reflect.deleteProperty(missing, key);
			invalid.push(missing, Object.setPrototypeOf({ ...missing }, report));
			for (const value of [-1, 0.1, Infinity, NaN, Number.MAX_SAFE_INTEGER + 1, '0', 'private', false, null]) {
				invalid.push({ ...report, [key]: value });
			}
		}
		for (const value of invalid) {
			await rerender({ report: value as MailRelayPolicyReport | null });
			expect(status.textContent).toBe('Relay policy status is unavailable. Please try again later.');
			expect(container.querySelector('dl, bdi, button')).toBeNull();
			expect(container.innerHTML).not.toContain('private');
		}
		await rerender({ report });
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByRole('button')).toBeVisible();
		expect(counts()).toEqual(['1,234', '52', '8', '3']);
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it('fails closed without exposing a throwing getter or a partial report', () => {
		const data = { ...report, get sourceRoutingBlocks(): number { throw new Error('private-detail'); } };
		const { container } = render(Panel, { props: { report: data, onRefresh: vi.fn() } });
		expect(screen.getByRole('status')).toHaveTextContent('Relay policy status is unavailable.');
		expect(container.querySelector('dl, button')).toBeNull();
		expect(container.innerHTML).not.toContain('private-detail');
	});

	it.each(['unacceptedDomainRefusals', 'partnerTlsDowngrades', 'sourceRoutingBlocks'])(
		'prevents TOCTOU prototype fallback when an earlier getter removes %s', field => {
			const fallback = vi.fn(() => 99);
			const data = {
				...report,
				get openRelayDenials() {
					Reflect.deleteProperty(this, field);
					return 1;
				}
			};
			Object.setPrototypeOf(data, Object.defineProperty({}, field, { get: fallback }));
			const { container } = render(Panel, { props: { report: data, onRefresh: vi.fn() } });
			expect(Object.hasOwn(data, field)).toBe(false);
			expect(fallback).not.toHaveBeenCalled();
			expect(screen.getByRole('status')).toHaveTextContent('Relay policy status is unavailable.');
			expect(container.querySelector('dl, button')).toBeNull();
		}
	);

	it('localizes formal guidance in place and redacts synchronous refresh failures', async () => {
		const onRefresh = () => { throw new Error('private-detail'); };
		const { container } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		expect(container.innerHTML).not.toContain('private-detail');
		setLocale('de');
		await tick();
		expect(screen.getByRole('region', { name: 'SMTP-Relay-Richtlinie' })).toHaveAttribute('lang', 'de');
		expect(button).toHaveAccessibleName('Status aktualisieren');
		expect(status).toHaveTextContent('Prüfen Sie die TLS-Anforderungen für Partnerverbindungen. Aktualisierung fehlgeschlagen. Versuchen Sie es erneut.');
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region', { name: 'SMTP 中继策略' })).toHaveAttribute('lang', 'zh');
		expect(counts()[0]).toBe('1,234');
		expect(button).toHaveAccessibleName('刷新状态');
		expect(button).toHaveFocus();
		expect(status).toHaveTextContent('已阻止 SMTP 中继请求。请您检查合作伙伴连接的 TLS 要求。刷新失败。请您重试。');
	});
});

describe('Refresh status', () => {
	it('keeps focus, blocks duplicate requests, hides errors and allows retry', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => Promise<void>>().mockReturnValueOnce(task.promise).mockResolvedValue(undefined);
		const { container } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh status' });
		const status = screen.getByRole('status');
		expect(button).toHaveAttribute('type', 'button');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		button.focus();
		button.click();
		button.click();
		await tick();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(onRefresh.mock.contexts).toEqual([undefined]);
		expect(button).not.toBeDisabled();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveFocus();
		expect(button.querySelector('.refresh-icon[aria-hidden="true"] .sj-spinner--16')).toBeInTheDocument();
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Check the TLS requirements for partner connections. Refreshing status…');
		task.reject(new Error('private-detail'));
		await Promise.allSettled([task.promise]);
		await tick();
		expect(status).toHaveTextContent('Refresh failed. Please try again.');
		expect(container.innerHTML).not.toMatch(/private-detail/);
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(button).toHaveFocus();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(status).toHaveTextContent('Check the TLS requirements for partner connections. Refresh requested.');
		expect(status).not.toHaveTextContent('Refresh failed');
	});

	it.each(['report', 'callback'])('ignores late results after replacing the %s', async change => {
		const first = Promise.withResolvers<void>();
		const second = Promise.withResolvers<void>();
		const run = vi.fn<() => Promise<void>>().mockReturnValueOnce(first.promise).mockReturnValue(second.promise);
		const handler = fromStore(writable<() => Promise<void>>(run));
		const { rerender } = render(Panel, { props: { report, get onRefresh() { return handler.current; } } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		await fireEvent.click(button);
		if (change === 'report') await rerender({ report: { ...report } });
		else {
			handler.current = () => second.promise;
			await tick();
		}
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		if (change === 'report') first.resolve();
		else first.reject(new Error('stale'));
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(status).toHaveTextContent('Refreshing status…');
		second.resolve();
		await second.promise;
		await tick();
		expect(status).toHaveTextContent('Refresh requested.');
	});

	it.each(['report', 'callback'])('blurs the connected button before %s withdrawal in its own panel', async change => {
		const task = Promise.withResolvers<void>();
		const onRefresh = () => task.promise;
		const first = render(Panel, { props: { report, onRefresh } });
		const second = render(Panel, { props: { report, onRefresh } });
		const own = within(first.container);
		const other = within(second.container);
		const button = own.getByRole('button');
		const outside = other.getByRole('button');
		const status = own.getByRole('status');
		expect(status.id).not.toBe(other.getByRole('status').id);
		expect(outside).toHaveAttribute('aria-describedby', other.getByRole('status').id);
		const connected: boolean[] = [];
		button.addEventListener('blur', () => connected.push(button.isConnected));
		button.focus();
		await fireEvent.click(button);
		await first.rerender(change === 'report' ? { report: null } : { onRefresh: undefined });
		expect(connected).toEqual([true]);
		expect(own.queryByRole('button')).toBeNull();
		expect(own.getByRole('heading', { level: 2 })).toHaveFocus();
		outside.focus();
		await first.rerender({ report, onRefresh });
		task.reject(new Error('stale'));
		await tick();
		expect(own.getByRole('status')).toBe(status);
		expect(status).not.toHaveTextContent(/refresh/i);
		await first.rerender({ report: null });
		expect(outside).toHaveFocus();
	});
});

describe('SMTP relay policy styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const button = '.mail-relay :global(button.sj-btn)';
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels and provides a 44 by 44 target on coarse pointers and narrow screens', () => {
		expect(style('.mail-relay')?.minWidth).toMatch(/^0(?:px)?$/);
		expect(style('.mail-relay')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style('.refresh-icon')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({
			paddingBlock: 'var(--space-1)', height: 'auto', maxWidth: '100%', whiteSpace: 'normal'
		});

		const spacing = readFileSync(join(dirname(fileURLToPath(import.meta.url)), '../../theme/spacing.css'), 'utf8');
		expect(spacing).toMatch(/--touch-target-min:\s*44px;/);
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
	});

	it('preserves the disabled border at rest, on hover and while pressed in both color modes', () => {
		const hover = '.mail-relay :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--border-active)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		for (const state of ['', ':hover', ':active']) {
			const selector = '.mail-relay :global(button.sj-btn[aria-disabled="true"]' + state + ')';
			if (!state) expect(style(selector)?.cssText).toBe('cursor: wait;');
			else expect(style(selector)).toBeUndefined();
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

	it('shows keyboard and programmatic focus and preserves status contrast in forced colors', () => {
		for (const selector of ['h2:focus', '.mail-relay :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.mail-relay', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});
