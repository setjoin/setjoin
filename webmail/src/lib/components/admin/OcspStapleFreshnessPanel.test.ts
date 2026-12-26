import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type OcspStapleFreshnessReport } from './OcspStapleFreshnessPanel.svelte';
import source from './OcspStapleFreshnessPanel.svelte?raw';

const report: OcspStapleFreshnessReport = {
	freshStaples: 1234, expiredStaples: 37, futureThisUpdateRefusals: 19,
	missingMustStapleBlocks: 5, latchedRevocations: 2
};
const empty: OcspStapleFreshnessReport = {
	freshStaples: -0, expiredStaples: 0, futureThisUpdateRefusals: -0,
	missingMustStapleBlocks: 0, latchedRevocations: -0
};

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('OCSP staple freshness', () => {
	it('explains both window boundaries and projects only the five authorized totals', () => {
		const readPrivate = vi.fn(() => 'private-responder');
		const extra = Object.defineProperty({
			...report, hostname: 'private-host', serial: 'private-serial', hash: 'private-hash'
		}, 'responderUrl', { enumerable: true, get: readPrivate });
		const { container } = render(Panel, { props: { report: extra } });
		const panel = screen.getByRole('region', { name: 'OCSP staple freshness' });
		expect(panel).toHaveAttribute('lang', 'en');
		expect(panel).toHaveTextContent('The freshness window starts at thisUpdate. The staple expires at nextUpdate.');
		const status = within(panel).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('Revoked certificates stay blocked even after a fresh response.');
		expect(within(status).queryByRole('definition')).toBeNull();
		expect(within(panel).getAllByRole('term').map(term => term.textContent)).toEqual([
			'Fresh staples', 'Expired staples', 'Staples refused because thisUpdate is in the future',
			'Connections blocked by Must-Staple because the staple was missing', 'Revoked certificates still blocked'
		]);
		expect(within(panel).getAllByRole('definition').map(dd => dd.querySelector('bdi[dir="auto"]')?.textContent))
			.toEqual(['1,234', '37', '19', '5', '2']);
		expect(readPrivate).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private-');
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('distinguishes unavailable, zero, fresh and blocked reports in a persistent status', async () => {
		const { rerender } = render(Panel, { props: { report: null, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('OCSP status is unavailable.');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('definition')).toBeNull();
		await rerender({ report: empty });
		expect(status).toHaveTextContent('No OCSP activity reported.');
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0', '0']);
		const fresh = { ...empty, freshStaples: Number.MAX_SAFE_INTEGER };
		await rerender({ report: fresh });
		expect(status).toHaveTextContent('Freshness alone does not establish certificate validity.');
		expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		await rerender({ report: { ...fresh, expiredStaples: 1 } });
		expect(status).toHaveTextContent('renew expired staples');
		await rerender({ report: { ...fresh, futureThisUpdateRefusals: 1 } });
		expect(status).toHaveTextContent('check the clock');
		await rerender({ report: { ...fresh, missingMustStapleBlocks: 1 } });
		expect(status).toHaveTextContent('Must-Staple requires a stapled response');
		await rerender({ report: { ...empty, latchedRevocations: 1 } });
		expect(status).toHaveTextContent('Revoked certificates stay blocked');
		expect(screen.getByRole('status')).toBe(status);
	});

	it.each([
		{ ...report, freshStaples: -1 }, { ...report, expiredStaples: 0.5 },
		{ ...report, futureThisUpdateRefusals: Infinity }, { ...report, missingMustStapleBlocks: NaN },
		{ ...report, latchedRevocations: Number.MAX_SAFE_INTEGER + 1 }, { ...report, expiredStaples: '1' },
		{ ...report, futureThisUpdateRefusals: null }, { ...report, missingMustStapleBlocks: false },
		{ ...report, latchedRevocations: undefined }, { freshStaples: 1 }, Object.assign([], report),
		Object.create(report) as OcspStapleFreshnessReport,
		Object.defineProperty({ ...report }, 'expiredStaples', { get() { throw new Error('private-error'); } })
	])('withdraws the entire report and action on invalid input %#', async invalid => {
		const { container, rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		await rerender({ report: invalid as unknown as OcspStapleFreshnessReport });
		expect(screen.getByRole('status')).toHaveTextContent('unavailable');
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(container.innerHTML).not.toContain('private-error');
	});

	it('strips controls, formatting marks, separators and grapheme joiners from formatted counts', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			() => '\u034f\u0000\u0085\u202e\u061c\u20661\u2028,\u200b23\u20294\u2069\ufeff\u034f'
		);
		render(Panel, { props: { report } });
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(Array<string>(5).fill('1,234'));
	});

	it('preserves the revocation warning and focus through duplicate refreshes, failure and retry', async () => {
		const request = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => Promise<void>>().mockReturnValueOnce(request.promise).mockResolvedValue(undefined);
		const { container } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button', { name: 'Refresh status' });
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		button.focus();
		button.click();
		button.click();
		await tick();
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(button).toHaveFocus();
		expect(button).toBeEnabled();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAccessibleDescription(/stay blocked even after a fresh response\. Refreshing status/);
		expect(button.querySelector('.ocsp-spinner[aria-hidden="true"] .sj-spinner--16')).not.toBeNull();
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByText('Revoked certificates still blocked').nextElementSibling).toHaveTextContent('2');
		request.reject(new Error('private-responder private-serial'));
		await waitFor(() => expect(button).toHaveAttribute('aria-busy', 'false'));
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(status).toHaveTextContent('fresh response. Could not refresh the status. Please try again later.');
		expect(container.innerHTML).not.toContain('private-');
		await fireEvent.click(button);
		await waitFor(() => expect(status).toHaveTextContent('fresh response. Refresh requested.'));
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(button).toHaveFocus();
	});

	it.each(['callback', 'report', 'withdrawal'])('ignores obsolete completions after %s changes', async change => {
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
		else old.reject(new Error('obsolete'));
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(screen.getByRole('status')).toHaveTextContent('Refreshing status');
		next.resolve();
		await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('Refresh requested.'));
	});

	it.each(['report', 'callback', 'malformed'])('moves focus before disconnect on %s withdrawal in its own panel', async change => {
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
		expect(button).not.toBeInTheDocument();
		expect(own.getByRole('heading', { level: 2 })).toHaveFocus();
		outside.focus();
		await first.rerender(props);
		await first.rerender({ report: null });
		expect(outside).toHaveFocus();
	});

	it('localizes numbers and formal recovery guidance in place after a synchronous failure', async () => {
		const onRefresh = () => { throw new Error('private-detail'); };
		render(Panel, { props: { report, onRefresh } });
		const region = screen.getByRole('region');
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(status.textContent).toContain('gesperrt. Der Status konnte nicht aktualisiert werden. Versuchen Sie es später erneut.');
		expect(button).toHaveAccessibleName('Status aktualisieren');
		expect(screen.getByText('Aktuelle OCSP-Staples').nextElementSibling).toHaveTextContent('1.234');
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(status.textContent).toContain('继续被阻止。无法刷新状态。请您稍后再试。');
		expect(button).toHaveAccessibleName('刷新状态');
		expect(screen.getByText('时效窗口内的装订响应数').nextElementSibling).toHaveTextContent('1,234');
		expect(button).toHaveFocus();
	});
});

describe('OCSP panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.ocsp-staple :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels, aligns the spinner and preserves mobile touch targets', () => {
		expect(style(button)).toMatchObject({ height: 'auto', maxWidth: '100%', whiteSpace: 'normal' });
		expect(style('.ocsp-spinner')?.display).toBe('inline-flex');
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minHeight: 'var(--touch-target-min)', minWidth: 'var(--touch-target-min)'
		});
	});

	it('provides visible focus for the action and the fallback heading in both color modes', () => {
		for (const selector of ['h2:focus', '.ocsp-staple :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style(button, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		expect(style('.ocsp-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});

	it('keeps busy borders and text at full contrast during hover and press', () => {
		const busy = '.ocsp-staple :global(button.sj-btn[aria-disabled="true"]';
		expect(style(busy + ')')?.cursor).toBe('wait');
		for (const suffix of [')', ':hover)', ':active)']) {
			const selector = busy + suffix;
			expect(style(selector, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)', color: 'var(--text-secondary)'
			});
			expect(style(selector, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(selector, forced)?.opacity).toBe('1');
			expect(style(selector, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(selector, forced)?.borderColor).toMatch(/^GrayText$/i);
		}
		expect(source).not.toMatch(/opacity:\s*0?\.5/);
	});
});
