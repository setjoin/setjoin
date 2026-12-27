import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type MailboxDelegateAuditPinReport } from './MailboxDelegateAuditPinPanel.svelte';
import source from './MailboxDelegateAuditPinPanel.svelte?raw';

const report: MailboxDelegateAuditPinReport = {
	admittedGrants: 1234, crossTenantDenials: 7, expiredGrantBlocks: 5, legalHoldLatches: 3
};
const empty: MailboxDelegateAuditPinReport = {
	admittedGrants: -0, crossTenantDenials: 0, expiredGrantBlocks: 0, legalHoldLatches: -0
};
const clear = 'No denials, blocks or legal hold latches reported.';
const crossTenant = 'Cross-tenant delegation requests were denied.';
const expired = 'Expired grants blocked access.';
const hold = 'Legal hold restrictions took effect.';
const allWarnings = [crossTenant, expired, hold].join(' ');
const unavailable = 'Delegation audit counts are unavailable. Please try again later.';

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

function expectStatus(status: HTMLElement, text: string, warning: boolean) {
	expect(screen.getByRole('status')).toBe(status);
	expect(status.textContent).toBe(text);
	expect(status.classList.contains('warning')).toBe(warning);
}

describe('Mailbox delegation audit', () => {
	it('renders only the four authorized counts and leaves identifying fields unread', () => {
		const data = { ...report };
		const read = vi.fn(() => 'private-value');
		for (const key of ['mailbox', 'mailboxId', 'delegate', 'delegateId', 'actor', 'actorId', 'email']) {
			Object.defineProperty(data, key, { enumerable: true, get: read });
		}
		const { container } = render(Panel, { props: { report: data } });
		expect(screen.getByRole('region', { name: 'Mailbox delegation audit' }))
			.toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		expect(read).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private-value');
		expect(screen.getAllByRole('term').map(term => term.textContent)).toEqual([
			'Admitted grants', 'Cross-tenant denials',
			'Expired-grant blocks', 'Legal hold latches'
		]);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['1,234', '7', '5', '3']);
		expect(container.querySelectorAll('dd > bdi[dir="auto"]')).toHaveLength(4);
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('dl, button')).toBeNull();
		expect(status.querySelector('.status-dot')).toHaveAttribute('aria-hidden', 'true');
		expectStatus(status, allWarnings, true);
	});

	it('normalizes signed zero and names exactly the restrictions indicated by the dot', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0']);
		expectStatus(status, clear, false);
		await rerender({ report: { ...empty, admittedGrants: Number.MAX_SAFE_INTEGER } });
		expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		expectStatus(status, clear, false);
		for (const [crossTenantDenials, expiredGrantBlocks, legalHoldLatches, expected] of [
			[1, 0, 0, crossTenant], [0, 1, 0, expired], [0, 0, 1, hold],
			[1, 1, 0, crossTenant + ' ' + expired], [1, 0, 1, crossTenant + ' ' + hold],
			[0, 1, 1, expired + ' ' + hold], [1, 1, 1, allWarnings]
		] as const) {
			await rerender({ report: { ...empty, crossTenantDenials, expiredGrantBlocks, legalHoldLatches } });
			expectStatus(status, expected, true);
		}
	});

	it('reads each approved value once even across locale changes', async () => {
		const data = { ...report };
		const reads = Object.entries(report).map(([key, value]) => {
			const get = vi.fn().mockReturnValueOnce(value).mockReturnValue('private-value');
			Object.defineProperty(data, key, { get });
			return get;
		});
		const { container } = render(Panel, { props: { report: data } });
		setLocale('de');
		await tick();
		expect(screen.getByText('1.234')).toBeVisible();
		for (const read of reads) expect(read).toHaveBeenCalledTimes(1);
		expect(container.innerHTML).not.toContain('private-value');
	});

	it.each(['crossTenantDenials', 'expiredGrantBlocks', 'legalHoldLatches'])(
		'rejects prototype fallback when the first getter deletes %s',
		key => {
			const inherited = vi.fn(() => 0);
			const data = { ...report };
			Object.setPrototypeOf(data, Object.defineProperty({}, key, { get: inherited }));
			const first = vi.fn(() => {
				Reflect.deleteProperty(data, key);
				return report.admittedGrants;
			});
			Object.defineProperty(data, 'admittedGrants', { get: first });
			const { container } = render(Panel, { props: { report: data, onRefresh: vi.fn() } });
			expect(first).toHaveBeenCalledTimes(1);
			expect(Object.hasOwn(data, key)).toBe(false);
			expect(inherited).not.toHaveBeenCalled();
			expect(container.querySelector('dl, button')).toBeNull();
			expectStatus(screen.getByRole('status'), unavailable, true);
		}
	);

	it('withdraws a previous report and action if a later getter throws', async () => {
		const { rerender, container } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		const get = vi.fn(() => { throw new Error('private-value'); });
		await rerender({ report: Object.defineProperty({ ...report }, 'legalHoldLatches', { get }) });
		expect(get).toHaveBeenCalledTimes(1);
		expectStatus(status, unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
		expect(container.innerHTML).not.toContain('private-value');
		await rerender({ report });
		expectStatus(status, allWarnings, true);
		expect(screen.getByRole('button')).toBeVisible();
	});

	it('withholds every count and action for missing, inherited or malformed input', async () => {
		const onRefresh = vi.fn();
		const { rerender, container } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [
			null, undefined, {}, 'private', Object.assign([], report), Object.assign(() => {}, report),
			{ ...report, admittedGrants: Number.MAX_SAFE_INTEGER + 1 }, { ...report, crossTenantDenials: NaN },
			{ ...report, expiredGrantBlocks: false }, { ...report, crossTenantDenials: 'private' },
			{ ...report, legalHoldLatches: 0.1 }, { ...report, expiredGrantBlocks: Infinity }
		];
		for (const key of Object.keys(report)) {
			const missing = { ...report };
			Reflect.deleteProperty(missing, key);
			invalid.push(missing, Object.setPrototypeOf({ ...missing }, report), { ...report, [key]: -1 });
		}
		for (const value of invalid) {
			await rerender({ report: value as MailboxDelegateAuditPinReport | null });
			expectStatus(status, unavailable, true);
			expect(container.querySelector('dl, button')).toBeNull();
			expect(container.innerHTML).not.toContain('private');
		}
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it.each([
		['control and format characters', '\u0000\u000c\u0085\u061c\u202e\u2069\u{e0020}'],
		['line and paragraph separators', '\u2028\u2029'],
		['combining grapheme joiners', '\u034f'],
		['Hangul fillers', '\u115f\u1160\u3164\uffa0'],
		['variation selectors', '\u180b\u180f\ufe00\ufe0f\u{e0100}\u{e01ef}'],
		['space separators (Zs)', '\u0020\u00a0\u1680\u2000\u2007\u200a\u202f\u205f\u3000']
	])('strips %s from every formatted count', (_, characters) => {
		const original = new Intl.NumberFormat('en').format;
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue((n: number) =>
			characters + original(n).split('').join(characters) + characters);
		render(Panel, { props: { report } });
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['1,234', '7', '5', '3']);
	});

	it('updates language and formatting in place, including warnings and retry guidance', async () => {
		const onRefresh = () => { throw new Error('private'); };
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const region = screen.getByRole('region');
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expectStatus(status, allWarnings + ' Refresh failed. Please try again.', true);
		expect(region.innerHTML).not.toContain('private');
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveAccessibleName('Überwachung von Postfachdelegierungen');
		expect(screen.getByText('Genehmigte Delegierungen').nextElementSibling).toHaveTextContent('1.234');
		expect(button).toHaveAccessibleName('Zahlen aktualisieren');
		expectStatus(status, 'Mandantenübergreifende Delegierungen wurden abgelehnt. ' +
			'Abgelaufene Berechtigungen haben Zugriffe blockiert. ' +
			'Rechtliche Aufbewahrungspflichten haben Sperren ausgelöst. ' +
			'Aktualisierung fehlgeschlagen. Versuchen Sie es erneut.', true);
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveAccessibleName('邮箱委托授权审计');
		expect(screen.getByText('已批准的授权请求数').nextElementSibling).toHaveTextContent('1,234');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(button).toHaveFocus();
		expectStatus(status, '已拒绝跨租户委托请求。部分访问请求因授权过期而被拦截。' +
			'法律保留限制已生效。刷新失败。请您重试。', true);
		await rerender({ report: null });
		expectStatus(status, '暂时无法获取委托授权审计统计。请您稍后再试。', true);
	});
});

describe('Refresh counts', () => {
	it('warns on a failed refresh even when no policy guard fired', async () => {
		const onRefresh = vi.fn().mockRejectedValueOnce(new Error('private')).mockResolvedValueOnce(undefined);
		render(Panel, { props: { report: empty, onRefresh } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		await fireEvent.click(button);
		expectStatus(status, clear + ' Refresh failed. Please try again.', true);
		await fireEvent.click(button);
		expectStatus(status, clear + ' Refresh requested.', false);
	});

	it('keeps focus and warnings during a single refresh, hides rejection details and allows retry', async () => {
		const request = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(request.promise).mockResolvedValueOnce(undefined);
		const { container } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		const status = screen.getByRole('status');
		expect(button).toHaveAttribute('type', 'button');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		button.focus();
		button.click();
		button.click();
		await tick();
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(onRefresh.mock.contexts).toEqual([undefined]);
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button.querySelector('.refresh-icon[aria-hidden="true"] .sj-spinner--16')).toBeInTheDocument();
		expectStatus(status, allWarnings + ' Refreshing counts…', true);
		request.reject(new Error('private failure'));
		await expect(request.promise).rejects.toThrow('private failure');
		await tick();
		expectStatus(status, allWarnings + ' Refresh failed. Please try again.', true);
		expect(container.innerHTML).not.toContain('private failure');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button).toHaveFocus();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expectStatus(status, allWarnings + ' Refresh requested.', true);
	});

	it.each(['report', 'callback'])('ignores a late result after replacing the %s', async change => {
		const old = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(old.promise).mockReturnValueOnce(next.promise);
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		await rerender(change === 'report' ? { report: { ...report, admittedGrants: 5 } } : { onRefresh: () => next.promise });
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		if (change === 'report') old.reject(new Error('late'));
		else old.resolve();
		await Promise.allSettled([old.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expectStatus(status, allWarnings + ' Refreshing counts…', true);
		next.resolve();
		await next.promise;
		await tick();
		expectStatus(status, allWarnings + ' Refresh requested.', true);
	});

	it.each(['report', 'callback'])('moves focus before disconnect on %s withdrawal only in the active panel', async change => {
		const pending = Promise.withResolvers<void>();
		const props = { report, onRefresh: () => pending.promise };
		const first = render(Panel, { props });
		const second = render(Panel, { props });
		const panel = within(first.container);
		const button = panel.getByRole('button');
		const heading = panel.getByRole('heading', { level: 2 });
		const status = panel.getByRole('status');
		const other = within(second.container).getByRole('button');
		const otherStatus = within(second.container).getByRole('status');
		expect(otherStatus.id).not.toBe(status.id);
		expect(other).toHaveAttribute('aria-describedby', otherStatus.id);
		const blur = vi.fn(() => button.isConnected);
		button.addEventListener('blur', blur);
		button.focus();
		await fireEvent.click(button);
		expect(status.textContent).toBe(allWarnings + ' Refreshing counts…');
		expect(otherStatus.textContent).toBe(allWarnings);
		await first.rerender(change === 'report' ? { report: null } : { onRefresh: undefined });
		expect(blur).toHaveReturnedWith(true);
		expect(status.textContent).toBe(change === 'report' ? unavailable : allWarnings);
		expect(heading).toHaveFocus();
		expect(button).not.toBeInTheDocument();
		other.focus();
		await first.rerender(props);
		pending.resolve();
		await pending.promise;
		await tick();
		expect(status.textContent).toBe(allWarnings);
		await first.rerender({ report: null });
		expect(other).toHaveFocus();
		expect(panel.getByRole('status')).toBe(status);
	});
});

describe('Panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const panel = '.mailbox-delegate-audit-pin';
	const button = panel + ' :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels, aligns the spinner and preserves touch targets', () => {
		expect(style(panel)?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style('.refresh-icon')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({
			height: 'auto', minHeight: 'var(--control-height)', maxWidth: '100%', whiteSpace: 'normal'
		});
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minHeight: 'var(--touch-target-min)', minWidth: 'var(--touch-target-min)'
		});
	});

	it('preserves the busy button border and foreground at rest, on hover and on press', () => {
		const hover = panel + ' :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--border-active)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style(panel + ' :global(button.sj-btn[aria-disabled="true"])')?.cursor).toBe('wait');
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = panel + ' :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
			expect(style(disabled)?.opacity).toBeFalsy();
			expect(style(disabled, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)', color: 'var(--text-secondary)'
			});
			expect(style(disabled, normal)?.opacity).toBe('1');
			expect(style(disabled, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(disabled, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(disabled, forced)?.borderColor).toMatch(/^GrayText$/i);
			expect(style(disabled, forced)?.opacity).toBe('1');
		}
	});

	it('keeps the heading and button focus visible with and without forced colors', () => {
		for (const selector of ['h2:focus', panel + ' :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of [panel, button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});
