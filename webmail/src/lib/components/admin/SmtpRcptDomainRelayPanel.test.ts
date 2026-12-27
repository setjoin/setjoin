import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { setLocale } from '$lib/i18n';
import Panel, { type SmtpRcptDomainRelayReport } from './SmtpRcptDomainRelayPanel.svelte';
import source from './SmtpRcptDomainRelayPanel.svelte?raw';

const report: SmtpRcptDomainRelayReport = {
	acceptedRelays: 1234,
	openRelayBlocks: 17,
	sourceRouteDenials: 9,
	revokedListenerLatches: 3
};
const quiet: SmtpRcptDomainRelayReport = {
	acceptedRelays: -0,
	openRelayBlocks: 0,
	sourceRouteDenials: -0,
	revokedListenerLatches: 0
};
const clear = 'No relay blocks, source-route denials or listener locks reported.';
const unavailable = 'The SMTP RCPT TO relay report is unavailable. Please try again later.';
const blocked = 'The server blocked open relay attempts.';
const denied = 'The server rejected recipient addresses with source routes.';
const latched = 'The server locked revoked listeners.';
const findings = [blocked, denied, latched].join(' ');

function checkStatus(status: HTMLElement, text: string, warning: boolean) {
	expect(status.textContent?.trim()).toBe(text);
	const dot = status.querySelector('.status-dot');
	expect(dot).toHaveAttribute('aria-hidden', 'true');
	expect(dot?.classList.contains('warning')).toBe(warning);
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('SMTP RCPT TO relay protection counters', () => {
	it('reads only the four aggregates once, even across locale changes', async () => {
		const metadata = vi.fn(() => 'sensitive');
		const extra = {
			...report,
			get recipientEmail() { return metadata(); },
			get recipientDomain() { return metadata(); },
			get senderEmail() { return metadata(); },
			get clientIp() { return metadata(); },
			get sourceRoute() { return metadata(); },
			get listenerId() { return metadata(); },
			get payload() { return metadata(); }
		};
		const reads: string[] = [];
		const guarded = new Proxy(extra, {
			ownKeys() { throw new Error('sensitive'); },
			get(target, key, receiver) {
				if (typeof key === 'string') reads.push(key);
				return Reflect.get(target, key, receiver);
			}
		});
		const { container } = render(Panel, { props: { report: guarded } });
		const region = screen.getByRole('region', { name: 'SMTP RCPT TO relay protection' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getAllByRole('term').map(node => node.textContent)).toEqual([
			'Accepted relays', 'Open relay attempts blocked',
			'Source-route denials', 'Locks triggered by listener revocation'
		]);
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['1,234', '17', '9', '3']);
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('dl')).toBeNull();
		checkStatus(status, findings, true);
		setLocale('de');
		await tick();
		expect(screen.getByText('1.234')).toBeVisible();
		expect(reads).toEqual(Object.keys(report));
		expect(metadata).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('sensitive');
	});

	it('treats accepted relays alone as informational', () => {
		render(Panel, { props: { report: { ...quiet, acceptedRelays: Number.MAX_SAFE_INTEGER } } });
		expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		checkStatus(screen.getByRole('status'), clear, false);
	});

	it('keeps the quiet status scoped to relay outcomes when switching languages', async () => {
		render(Panel, { props: { report: quiet } });
		const status = screen.getByRole('status');
		setLocale('de');
		await tick();
		checkStatus(status, 'Keine blockierten Relay-Anfragen, abgelehnten Quellrouten oder Listener-Sperren gemeldet.', false);
		setLocale('zh');
		await tick();
		checkStatus(status, '暂无中继请求被拦截、源路由被拒或监听器被锁定的记录。', false);
	});

	it.each([
		[1, 0, 0, blocked],
		[0, 1, 0, denied],
		[0, 0, 1, latched],
		[1, 1, 0, blocked + ' ' + denied],
		[1, 0, 1, blocked + ' ' + latched],
		[0, 1, 1, denied + ' ' + latched],
		[1, 1, 1, findings],
	] as const)('announces exactly the active warnings for counts %i, %i, %i', async (blocks, denials, latches, text) => {
		const { rerender } = render(Panel, { props: { report: quiet } });
		const status = screen.getByRole('status');
		await rerender({ report: {
			acceptedRelays: 0, openRelayBlocks: blocks, sourceRouteDenials: denials, revokedListenerLatches: latches
		} });
		checkStatus(status, text, true);
		await rerender({ report: quiet });
		expect(screen.getByRole('status')).toBe(status);
		checkStatus(status, clear, false);
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['0', '0', '0', '0']);
	});

	it.each([
		['controls, bidi marks and line separators', '\u0000\u000c\u0085\u2066\u202e\u2028\u2029\u2069'],
		['combining grapheme joiners', '\u034f\u034f'],
		['Hangul fillers', '\u115f\u1160\u3164\uffa0'],
		['variation selectors', '\u180b\u180f\ufe00\ufe0f\u{e0100}\u{e01ef}'],
		['Zs space separators', ' \u00a0\u2007\u2009\u202f\u3000']
	])('strips %s inside and around each isolated number', (_, noise) => {
		const format = new Intl.NumberFormat('en').format;
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => noise + format(n).split('').join(noise) + noise
		);
		render(Panel, { props: { report } });
		const counts = screen.getByRole('region').querySelectorAll('dd > bdi[dir="auto"]');
		expect(Array.from(counts, node => node.textContent)).toEqual(['1,234', '17', '9', '3']);
		for (const node of counts) {
			expect(node.textContent).not.toMatch(/[\u115f\u1160\u3164\uffa0]/u);
			expect(node.textContent).not.toMatch(/\p{Variation_Selector}/u);
			expect(node.textContent).not.toMatch(/\p{Zs}/u);
		}
	});

	const keys = Object.keys(report) as (keyof SmtpRcptDomainRelayReport)[];
	it.each(keys)('fails closed for inherited properties and throwing getters on %s', async key => {
		const inherited = { ...report };
		Object.setPrototypeOf(inherited, report);
		Reflect.deleteProperty(inherited, key);
		const { container, rerender } = render(Panel, { props: { report: inherited, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		checkStatus(status, unavailable, true);
		expect(container.querySelector('dl, bdi, button')).toBeNull();

		await rerender({ report });
		expect(screen.getByRole('button')).toBeVisible();
		const get = vi.fn(() => { throw new Error('sensitive'); });
		await rerender({ report: Object.defineProperty({ ...report }, key, { get }) });
		expect(get).toHaveBeenCalledTimes(1);
		checkStatus(status, unavailable, true);
		expect(container.querySelector('dl, bdi, button')).toBeNull();
		expect(container.innerHTML).not.toContain('sensitive');
	});

	it('fails closed if a proxy throws during an own-property check', () => {
		const guarded = new Proxy(report, {
			getOwnPropertyDescriptor() { throw new Error('sensitive'); }
		});
		const { container } = render(Panel, { props: { report: guarded, onRefresh: vi.fn() } });
		checkStatus(screen.getByRole('status'), unavailable, true);
		expect(container.querySelector('dl, bdi, button')).toBeNull();
		expect(container.innerHTML).not.toContain('sensitive');
	});

	const pairs = keys.flatMap((earlier, index) =>
		keys.slice(index + 1).map(later => ({ earlier, later }))
	);
	it.each(pairs)('rejects prototype fallback when $earlier deletes $later', ({ earlier, later }) => {
		const fallback = vi.fn(() => 17);
		const mutated = { ...report };
		Object.setPrototypeOf(mutated, Object.defineProperty({}, later, { get: fallback }));
		Object.defineProperty(mutated, earlier, {
			get() {
				Reflect.deleteProperty(mutated, later);
				return report[earlier];
			}
		});
		const { container } = render(Panel, { props: { report: mutated, onRefresh: vi.fn() } });
		checkStatus(screen.getByRole('status'), unavailable, true);
		expect(Object.hasOwn(mutated, later)).toBe(false);
		expect(fallback).not.toHaveBeenCalled();
		expect(container.querySelector('dl, bdi, button')).toBeNull();
	});

	it.each([
		null, {}, 'sensitive', Object.assign([], report), { ...report, acceptedRelays: '1' },
		{ ...report, openRelayBlocks: NaN }, { ...report, sourceRouteDenials: Infinity },
		{ ...report, revokedListenerLatches: -1 }, { ...report, acceptedRelays: 0.5 },
		{ ...report, openRelayBlocks: Number.MAX_SAFE_INTEGER + 1 },
		{ ...report, sourceRouteDenials: null }, { ...report, revokedListenerLatches: false }
	].map(value => ({ value })))('withdraws counts and actions for invalid snapshot %#', async ({ value }) => {
		const { container, rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		await rerender({ report: value as SmtpRcptDomainRelayReport | null });
		expect(screen.getByRole('status')).toBe(status);
		checkStatus(status, unavailable, true);
		expect(container.querySelector('dl, bdi, button')).toBeNull();
		await rerender({ report });
		checkStatus(status, findings, true);
		expect(screen.getByRole('button')).toBeVisible();
		expect(screen.getByText('1,234')).toBeVisible();
	});

	it('localizes totals, findings and formal recovery guidance without losing focus', async () => {
		const onRefresh = () => { throw new Error('sensitive'); };
		const { container, rerender } = render(Panel, { props: { report, onRefresh } });
		const region = screen.getByRole('region');
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		checkStatus(status, findings + ' Could not refresh the report. Please try again later.', true);
		expect(container.innerHTML).not.toContain('sensitive');
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveTextContent('Sperren nach Widerruf eines Listeners');
		expect(region).toHaveTextContent('1.234');
		expect(button).toHaveAccessibleName('Bericht aktualisieren');
		checkStatus(status, 'Der Server hat Open-Relay-Versuche blockiert. ' +
			'Der Server hat Empfängeradressen mit Quellrouten abgelehnt. Der Server hat widerrufene Listener gesperrt. ' +
			'Der Bericht konnte nicht aktualisiert werden. Versuchen Sie es später erneut.', true);
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveTextContent('拦截开放中继请求的次数');
		expect(region).toHaveTextContent('1,234');
		expect(button).toHaveAccessibleName('刷新报告');
		expect(button).toHaveFocus();
		checkStatus(status, '服务器已拦截开放中继请求。服务器已拒绝带有源路由的收件人地址。服务器已锁定被吊销的监听器。无法刷新报告。请您稍后再试。', true);
		await rerender({ report: null });
		checkStatus(status, '暂时无法获取 SMTP RCPT TO 中继报告。请您稍后再试。', true);
	});
});

describe('SMTP RCPT TO relay report refresh', () => {
	it('prevents duplicate requests without dropping focus or hiding warnings, redacts failures and allows retry', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(pending.promise).mockResolvedValueOnce(undefined);
		const { container } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh report' });
		const status = screen.getByRole('status');
		expect(button).toHaveAttribute('type', 'button');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		checkStatus(status, findings, true);
		const icon = button.querySelector('svg');
		expect(icon).toHaveAttribute('width', '16');
		expect(icon).toHaveAttribute('height', '16');
		expect(icon?.parentElement).toHaveAttribute('aria-hidden', 'true');
		button.focus();
		button.click();
		button.click();
		await tick();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(onRefresh.mock.contexts).toEqual([undefined]);
		expect(button).toHaveFocus();
		expect(button).not.toBeDisabled();
		expect(button.querySelector('.refresh-icon[aria-hidden="true"] .sj-spinner--16')).toBeInTheDocument();
		expect(screen.getByRole('status')).toBe(status);
		expect(button).toHaveAccessibleName('Refresh report');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		checkStatus(status, findings + ' Refreshing the report…', true);
		pending.reject(new Error('private'));
		await waitFor(() => checkStatus(status, findings + ' Could not refresh the report. Please try again later.', true));
		expect(container.innerHTML).not.toContain('private');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		checkStatus(status, findings + ' Refresh requested.', true);
		expect(button).toHaveFocus();
	});

	it('warns on a failed refresh even when all counts are zero', async () => {
		const onRefresh = vi.fn().mockRejectedValueOnce(new Error()).mockResolvedValueOnce(undefined);
		render(Panel, { props: { report: quiet, onRefresh } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		await fireEvent.click(button);
		checkStatus(status, clear + ' Could not refresh the report. Please try again later.', true);
		await fireEvent.click(button);
		checkStatus(status, clear + ' Refresh requested.', false);
	});

	it('retires pending feedback when the parent replaces the report', async () => {
		const pending = Promise.withResolvers<void>();
		const { rerender } = render(Panel, { props: { report, onRefresh: () => pending.promise } });
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		await rerender({ report: quiet });
		pending.reject(new Error('stale'));
		await expect(pending.promise).rejects.toThrow('stale');
		await tick();
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-busy', 'false');
		checkStatus(screen.getByRole('status'), clear, false);
	});

	it.each(['resolve', 'reject'] as const)('ignores a stale %s after the original callback returns', async settle => {
		const stale = Promise.withResolvers<void>();
		const current = Promise.withResolvers<void>();
		const original = vi.fn().mockReturnValueOnce(stale.promise).mockReturnValueOnce(current.promise);
		const callback = fromStore(writable<() => Promise<void>>(original));
		render(Panel, { props: { report, get onRefresh() { return callback.current; } } });
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		callback.current = () => Promise.resolve();
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'false');
		callback.current = original;
		await tick();
		await fireEvent.click(button);
		stale[settle]();
		await Promise.allSettled([stale.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		checkStatus(screen.getByRole('status'), findings + ' Refreshing the report…', true);
		current.resolve();
		await waitFor(() => checkStatus(screen.getByRole('status'), findings + ' Refresh requested.', true));
	});

	it.each(['report', 'callback'])('moves focus before disconnect on %s withdrawal only in the focused panel', async change => {
		const props = { report, onRefresh: vi.fn() };
		const first = render(Panel, { props });
		const second = render(Panel, { props });
		const panel = within(first.container);
		const button = panel.getByRole('button');
		const heading = panel.getByRole('heading', { level: 2 });
		const status = panel.getByRole('status');
		const otherPanel = within(second.container);
		const other = otherPanel.getByRole('button');
		expect(other).toHaveAttribute('aria-describedby', otherPanel.getByRole('status').id);
		expect(panel.getByRole('region')).toHaveAttribute('aria-labelledby', heading.id);
		expect(otherPanel.getByRole('heading').id).not.toBe(heading.id);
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

describe('SMTP RCPT TO relay report panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const panel = '.smtp-rcpt-domain-relay';
	const button = (state = '') => `${panel} :global(button.sj-btn${state})`;
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels and provides a 44 by 44 target on coarse pointers and narrow screens', () => {
		expect(style('.refresh-icon')?.display).toBe('inline-flex');
		expect(style(panel)?.minWidth).toMatch(/^0(?:px)?$/);
		expect(style(panel)?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style(button())).toMatchObject({
			minHeight: 'var(--control-height)', height: 'auto', maxWidth: '100%', whiteSpace: 'normal'
		});
		const spacing = readFileSync(join(dirname(fileURLToPath(import.meta.url)), '../../theme/spacing.css'), 'utf8');
		expect(spacing).toMatch(/--touch-target-min:\s*44px;/);
		expect(style(button(), '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
	});

	it('preserves the disabled border at rest, on hover and while pressed in both color modes', () => {
		const hover = button(':hover:not([aria-disabled="true"])');
		expect(style(button(), normal)?.borderColor).toBe('var(--text-caption)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style(button('[aria-disabled="true"]'))).toMatchObject({ cursor: 'wait' });
		for (const state of ['', ':hover', ':active']) {
			const selector = button('[aria-disabled="true"]' + state);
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
		for (const selector of ['h2:focus', button(':focus-visible')]) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of [panel, button()]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});
