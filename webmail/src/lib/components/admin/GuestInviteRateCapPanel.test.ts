import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import Panel, { type GuestInviteRateCapReport } from './GuestInviteRateCapPanel.svelte';
import source from './GuestInviteRateCapPanel.svelte?raw';

const quiet: GuestInviteRateCapReport = {
	issuedInvites: 0, rateCapDenials: 0, domainBlockRefusals: 0, revokedGuestLatches: 0
};
const report: GuestInviteRateCapReport = {
	issuedInvites: 1234, rateCapDenials: 17, domainBlockRefusals: 8, revokedGuestLatches: 3
};
const clear = 'No invitation denials or guest blocks reported.';
const limited = 'The invitation rate limit was reached.';
const blocked = 'Invitations to blocked domains were refused.';
const revoked = 'Guests with revoked access remain blocked.';
const combined = [limited, blocked, revoked].join(' ');
const failed = 'Could not refresh counts. Please try again.';

function values() {
	return screen.getAllByRole('definition').map(dd => dd.querySelector('bdi[dir="auto"]')?.textContent);
}

function expectStatus(message: string, warning: boolean) {
	const status = screen.getByRole('status');
	expect(status.textContent).toBe(message);
	const dot = status.querySelector('.status-dot');
	expect(dot).toHaveAttribute('aria-hidden', 'true');
	expect(dot?.classList.contains('warning')).toBe(warning);
}

function expectUnavailable() {
	expectStatus('Guest invitation counts are unavailable. Please try again later.', true);
	expect(screen.queryByRole('definition')).toBeNull();
	expect(screen.queryByRole('button')).toBeNull();
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('B2B guest invitation limits', () => {
	it('reads only the four authorized counters once and isolates the formatted numbers', () => {
		const extra = { ...report };
		const reads = Object.entries(report).map(([key, value]) => {
			const get = vi.fn(() => value);
			Object.defineProperty(extra, key, { get });
			return get;
		});
		const privateField = vi.fn(() => { throw new Error('private detail'); });
		for (const key of ['guestEmail', 'inviterId', 'tenantName', 'token']) {
			Object.defineProperty(extra, key, { enumerable: true, get: privateField });
		}
		const { container } = render(Panel, { props: { report: extra } });
		const panel = screen.getByRole('region', { name: 'B2B guest invitation limits' });
		expect(panel).toHaveAttribute('lang', 'en');
		expect(within(panel).getAllByRole('term').map(term => term.textContent)).toEqual([
			'Invitations issued', 'Invitations denied by the rate limit',
			'Invitations refused for blocked domains', 'Guests still blocked after revocation'
		]);
		expect(values()).toEqual(['1,234', '17', '8', '3']);
		for (const read of reads) expect(read).toHaveBeenCalledTimes(1);
		expect(privateField).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toMatch(/private detail|guestEmail|inviterId|tenantName|token|@/);
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('names each warning independently and together in one persistent status', async () => {
		const { rerender } = render(Panel, { props: { report: null, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expectUnavailable();
		expect(status).toHaveAttribute('aria-atomic', 'true');
		await rerender({ report: quiet });
		expectStatus(clear, false);
		expect(values()).toEqual(['0', '0', '0', '0']);
		expect(status.querySelector('dl')).toBeNull();
		expect(screen.getByRole('button')).toHaveAttribute('aria-describedby', status.id);
		await rerender({ report: { ...quiet, issuedInvites: Number.MAX_SAFE_INTEGER } });
		expectStatus(clear, false);
		expect(values()[0]).toBe('9,007,199,254,740,991');
		await rerender({ report: { ...quiet, rateCapDenials: 1 } });
		expectStatus(limited, true);
		await rerender({ report: { ...quiet, domainBlockRefusals: 1 } });
		expectStatus(blocked, true);
		await rerender({ report: { ...quiet, revokedGuestLatches: 1 } });
		expectStatus(revoked, true);
		await rerender({ report });
		expectStatus(combined, true);
		await rerender({ report: null });
		expect(screen.getByRole('status')).toBe(status);
		expectUnavailable();
	});

	it('normalizes signed zero and strips controls, direction marks, separators and combining grapheme joiners', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue((n: number) =>
			'\u034f\u0000\u0085\u061c\u202e' + (Object.is(n, -0) ? '-0' : String(n)) + '\u2028\u2029\u2069\u034f');
		render(Panel, { props: { report: { ...quiet, revokedGuestLatches: -0 } } });
		expect(values()).toEqual(['0', '0', '0', '0']);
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

	it('checks ownership again when an earlier getter deletes a later field', () => {
		const changing = { ...report };
		const inherited = vi.fn(() => 9);
		Object.setPrototypeOf(changing, Object.defineProperty({}, 'domainBlockRefusals', { get: inherited }));
		Object.defineProperty(changing, 'issuedInvites', {
			get() {
				Reflect.deleteProperty(changing, 'domainBlockRefusals');
				return report.issuedInvites;
			}
		});
		render(Panel, { props: { report: changing, onRefresh: vi.fn() } });
		expectUnavailable();
		expect(inherited).not.toHaveBeenCalled();
	});

	it.each([
		{}, Object.assign([], report), { ...report, issuedInvites: -1 }, { ...report, issuedInvites: Infinity },
		{ ...report, rateCapDenials: NaN }, { ...report, rateCapDenials: 0.5 },
		{ ...report, domainBlockRefusals: Number.MAX_SAFE_INTEGER + 1 }, { ...report, domainBlockRefusals: false },
		{ ...report, revokedGuestLatches: '1' }, { ...report, revokedGuestLatches: null }
	].map(invalid => ({ invalid })))('withdraws the entire report for malformed input %#', async ({ invalid }) => {
		const { rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		await rerender({ report: invalid as GuestInviteRateCapReport });
		expectUnavailable();
	});

	it('keeps the focused button and warning during refresh, rejects duplicate clicks and allows a safe retry', async () => {
		const request = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => Promise<void>>().mockReturnValueOnce(request.promise).mockResolvedValue(undefined);
		const { container } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		expect(button).toHaveAttribute('type', 'button');
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		button.focus();
		button.click();
		button.click();
		await tick();
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(onRefresh.mock.contexts[0]).toBeUndefined();
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expectStatus(combined + ' Refreshing counts…', true);
		expect(button).toHaveAccessibleDescription(status.textContent);
		expect(button.querySelector('.refresh-spinner .sj-spinner--16')).toBeInTheDocument();
		expect(screen.getByRole('status')).toBe(status);
		request.reject(new Error('private detail'));
		await Promise.allSettled([request.promise]);
		await tick();
		expectStatus(combined + ' ' + failed, true);
		expect(container.innerHTML).not.toContain('private detail');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button.querySelector('.refresh-spinner')).toBeNull();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expectStatus(combined + ' Refresh requested.', true);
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
		expectStatus(combined + ' Refreshing counts…', true);
		next.resolve();
		await next.promise;
		await tick();
		expectStatus(combined + ' Refresh requested.', true);
	});

	it('warns on a synchronous failure even with zero denials and clears the warning on retry', async () => {
		const onRefresh = vi.fn().mockImplementationOnce(() => { throw new Error('private detail'); });
		render(Panel, { props: { report: quiet, onRefresh } });
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		expectStatus(clear + ' ' + failed, true);
		await fireEvent.click(button);
		expectStatus(clear + ' Refresh requested.', false);
	});

	it('changes language, grouping and formal recovery guidance without losing focus', async () => {
		render(Panel, { props: { report, onRefresh: () => { throw new Error('private detail'); } } });
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		setLocale('de');
		await tick();
		expect(screen.getByRole('region', { name: 'Limits für B2B-Gasteinladungen' })).toHaveAttribute('lang', 'de');
		expect(button).toHaveAccessibleName('Zahlen aktualisieren');
		expectStatus('Das Ratenlimit für Einladungen wurde erreicht. Einladungen an gesperrte Domains wurden abgelehnt. ' +
			'Gäste mit entzogenem Zugriff bleiben gesperrt. Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.', true);
		expect(values()).toEqual(['1.234', '17', '8', '3']);
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region', { name: 'B2B 访客邀请限制' })).toHaveAttribute('lang', 'zh');
		expect(button).toHaveAccessibleName('刷新统计数据');
		expectStatus('已达到邀请速率上限。发往已封锁域名的邀请已被拒绝。访问权限已撤销的访客仍被阻止。无法刷新统计数据。请您重试。', true);
		expect(values()).toEqual(['1,234', '17', '8', '3']);
		expect(button).toHaveFocus();
	});
});

describe('Guest invitation panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.guest-invite-rate :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels, aligns the spinner and preserves mobile and coarse pointer targets', () => {
		expect(style('.refresh-spinner')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({
			height: 'auto', minHeight: 'var(--control-height)', whiteSpace: 'normal', paddingBlock: 'var(--space-1)', maxWidth: '100%'
		});
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
	});

	it('preserves visible focus and forced-color boundaries', () => {
		for (const selector of ['h2:focus', '.guest-invite-rate :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.guest-invite-rate', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		}
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});

	it('keeps disabled borders and foreground opaque at rest, on hover and on press', () => {
		const hover = '.guest-invite-rate :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.guest-invite-rate :global(button.sj-btn[aria-disabled="true"])')?.cursor).toBe('wait');
		for (const state of ['', ':hover', ':active']) {
			const selector = '.guest-invite-rate :global(button.sj-btn[aria-disabled="true"]' + state + ')';
			expect(style(selector, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)', color: 'var(--text-secondary)'
			});
			expect(style(selector, normal)?.opacity).toBe('1');
			expect(style(selector, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(selector, forced)?.opacity).toBe('1');
			expect(style(selector, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(selector, forced)?.borderColor).toMatch(/^GrayText$/i);
		}
	});
});
