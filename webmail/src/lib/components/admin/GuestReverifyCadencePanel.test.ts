import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type GuestReverifyCadenceReport } from './GuestReverifyCadencePanel.svelte';
import source from './GuestReverifyCadencePanel.svelte?raw';

const report: GuestReverifyCadenceReport = {
	dueForReverification: 1234, overdueSuspensions: 2, inactiveSponsorSuspensions: 3,
	selfAttestationDenials: 8, latchedRevocations: 5
};
const empty: GuestReverifyCadenceReport = {
	dueForReverification: -0, overdueSuspensions: 0, inactiveSponsorSuspensions: -0,
	selfAttestationDenials: 0, latchedRevocations: -0
};

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('Guest re-verification', () => {
	it('reads only the five counts and keeps identities out of the entire panel', () => {
		const readPrivate = vi.fn(() => 'private-name');
		const readDue = vi.fn(() => report.dueForReverification);
		const data = {
			...report, get dueForReverification() { return readDue(); },
			guestEmail: 'private-guest@example.invalid', sponsorEmail: 'private-sponsor@example.invalid',
			get guestDisplayName() { return readPrivate(); },
			get sponsorDisplayName() { return readPrivate(); },
			inviteId: 'private-invite'
		};
		const { container } = render(Panel, { props: { report: data } });
		const panel = screen.getByRole('region', { name: 'Guest re-verification' });
		expect(panel).toHaveAttribute('lang', 'en');
		const status = within(panel).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('Re-verification cannot restore revoked access.');
		expect(status.querySelector('dl')).toBeNull();
		expect(within(panel).getAllByRole('term').map(node => node.textContent)).toEqual([
			'Guest accounts due for re-verification', 'Suspended for overdue re-verification',
			'Suspended because the sponsor is inactive', 'Self-attestation attempts denied',
			'Accounts with permanently revoked access'
		]);
		expect(within(panel).getAllByRole('definition').map(node => node.querySelector('bdi[dir="auto"]')?.textContent))
			.toEqual(['1,234', '2', '3', '8', '5']);
		expect(readDue).toHaveBeenCalledTimes(1);
		expect(readPrivate).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toMatch(/private-|@example/);
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('distinguishes zero activity, due reviews, both suspensions, denied attempts and revocations', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('No guest reviews are due.');
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['0', '0', '0', '0', '0']);
		for (const [field, message] of [
			['dueForReverification', 'Ask sponsors to confirm'],
			['overdueSuspensions', 'suspended after the review deadline'],
			['inactiveSponsorSuspensions', 'suspended accounts with inactive sponsors'],
			['selfAttestationDenials', 'Guests cannot confirm their own access.'],
			['latchedRevocations', 'Re-verification cannot restore revoked access.']
		] as const) {
			await rerender({ report: { ...empty, [field]: Number.MAX_SAFE_INTEGER } });
			expect(screen.getByRole('status')).toBe(status);
			expect(status).toHaveTextContent(message);
			expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		}
	});

	it('strips controls, format marks, separators and combining grapheme joiners from formatted counts', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u034f\u0000\u0085\u2066\u202e' + n + '\u2028\u2029\u2069\u034f'
		);
		render(Panel, { props: { report } });
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['1234', '2', '3', '8', '5']);
	});
});

describe('Report validation', () => {
	function expectUnavailable() {
		expect(screen.getByRole('status')).toHaveTextContent('Guest re-verification counts are unavailable.');
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	}

	it('withdraws the whole snapshot and refresh action until a valid replacement arrives', async () => {
		const { rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		for (const invalid of [
			null, undefined, {}, Object.assign([], report), Object.assign(() => {}, report),
			{ ...report, dueForReverification: '1' }, { ...report, overdueSuspensions: -1 },
			{ ...report, inactiveSponsorSuspensions: 0.25 }, { ...report, selfAttestationDenials: NaN },
			{ ...report, latchedRevocations: Number.MAX_SAFE_INTEGER + 1 },
			{ ...report, latchedRevocations: Infinity }, { ...report, overdueSuspensions: false }
		]) {
			await rerender({ report: invalid as GuestReverifyCadenceReport | null });
			expectUnavailable();
			expect(screen.getByRole('status')).toBe(status);
		}
		await rerender({ report });
		expect(screen.getByRole('button')).toHaveAttribute('aria-describedby', status.id);
		expect(screen.getAllByRole('definition')).toHaveLength(5);
	});

	it.each(Object.keys(report))('refuses an inherited %s', field => {
		const data = { ...report };
		Object.setPrototypeOf(data, report);
		Reflect.deleteProperty(data, field);
		render(Panel, { props: { report: data, onRefresh: vi.fn() } });
		expectUnavailable();
	});

	it('contains a throwing getter without exposing the error or partial data', () => {
		const data = {
			...report,
			get latchedRevocations(): number { throw new Error('private-invite'); }
		};
		const { container } = render(Panel, { props: { report: data, onRefresh: vi.fn() } });
		expectUnavailable();
		expect(container.innerHTML).not.toContain('private-invite');
	});

	it('prevents cross-field prototype fallback when a getter deletes a later count', () => {
		const inherited = vi.fn(() => 0);
		const data = {
			...report,
			get dueForReverification() {
				Reflect.deleteProperty(this, 'latchedRevocations');
				return 1;
			}
		};
		Object.setPrototypeOf(data, { get latchedRevocations() { return inherited(); } });
		render(Panel, { props: { report: data, onRefresh: vi.fn() } });
		expect(Object.hasOwn(data, 'latchedRevocations')).toBe(false);
		expect(inherited).not.toHaveBeenCalled();
		expectUnavailable();
	});
});

describe('Refresh counts', () => {
	it('preserves the warning and focus, suppresses duplicates and redacts failures and results', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(task.promise).mockResolvedValueOnce('private-result');
		const { container } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		expect(button).toHaveAttribute('type', 'button');
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		button.focus();
		button.click();
		button.click();
		await tick();
		await fireEvent.click(button);
		expect(onRefresh.mock.calls).toEqual([[]]);
		expect(onRefresh.mock.contexts).toEqual([undefined]);
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAccessibleDescription(/cannot restore revoked access\. Refreshing counts…/);
		expect(button.querySelector('.sj-spinner--16')?.parentElement).toHaveAttribute('aria-hidden', 'true');
		expect(screen.getByRole('status')).toBe(status);
		task.reject(new Error('private-error'));
		await waitFor(() => expect(button).toHaveAttribute('aria-busy', 'false'));
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(status).toHaveTextContent('Could not refresh the counts. Please try again.');
		expect(container.innerHTML).not.toContain('private-error');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(status).toHaveTextContent('cannot restore revoked access. Refresh requested.');
		expect(container.innerHTML).not.toContain('private-result');
		expect(button).toHaveFocus();
	});

	it.each(['report', 'callback', 'withdrawal'])('ignores stale completions after %s changes', async change => {
		const stale = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(stale.promise).mockReturnValueOnce(next.promise);
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		await fireEvent.click(screen.getByRole('button'));
		if (change === 'withdrawal') await rerender({ report: null });
		if (change === 'callback') await rerender({ onRefresh: () => next.promise });
		else await rerender({ report: { ...report } });
		const button = screen.getByRole('button');
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		if (change === 'callback') stale.resolve();
		else stale.reject(new Error('obsolete'));
		await Promise.allSettled([stale.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(screen.getByRole('status')).toHaveTextContent('Refreshing counts…');
		next.resolve();
		await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('Refresh requested.'));
	});

	it.each(['report', 'callback', 'invalid callback'])('moves focus before disconnect on %s withdrawal only in its own panel', async change => {
		const props = { report, onRefresh: vi.fn() };
		const first = render(Panel, { props });
		const second = render(Panel, { props });
		const panel = within(first.container);
		const other = within(second.container);
		const button = panel.getByRole('button');
		const outside = other.getByRole('button');
		const status = panel.getByRole('status');
		expect(status.id).not.toBe(other.getByRole('status').id);
		expect(outside).toHaveAttribute('aria-describedby', other.getByRole('status').id);
		const connectedAtBlur: boolean[] = [];
		button.addEventListener('blur', () => connectedAtBlur.push(button.isConnected));
		button.focus();
		if (change === 'report') await first.rerender({ report: null });
		else await first.rerender({ onRefresh: change === 'callback' ? undefined : true as unknown as () => void });
		expect(connectedAtBlur).toEqual([true]);
		expect(button).not.toBeInTheDocument();
		expect(panel.getByRole('heading', { level: 2 })).toHaveFocus();
		expect(panel.getByRole('status')).toBe(status);
		outside.focus();
		await first.rerender(props);
		await first.rerender({ report: null });
		expect(outside).toHaveFocus();
	});

	it('switches locale while busy and localizes synchronous failures without moving focus', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => void | Promise<void>>(() => { throw new Error('private-error'); })
			.mockReturnValueOnce(task.promise);
		const { container } = render(Panel, { props: { report, onRefresh } });
		const panel = screen.getByRole('region');
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		setLocale('de');
		await tick();
		expect(panel).toHaveAttribute('lang', 'de');
		expect(button).toHaveAccessibleName('Statistik aktualisieren');
		expect(status.textContent).toContain('nicht wiederherstellen. Statistik wird aktualisiert…');
		expect(screen.getByText('1.234')).toBeVisible();
		task.resolve();
		await waitFor(() => expect(button).toHaveAttribute('aria-busy', 'false'));
		await fireEvent.click(button);
		expect(status).toHaveTextContent('Versuchen Sie es erneut.');
		setLocale('zh');
		await tick();
		expect(panel).toHaveAttribute('lang', 'zh');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(status.textContent).toContain('复核无法恢复已撤销的访问权限。无法刷新统计数据。请您重试。');
		expect(screen.getByText('1,234')).toBeVisible();
		expect(container.innerHTML).not.toContain('private-error');
		expect(button).toHaveFocus();
	});
});

describe('Guest re-verification panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.guest-reverify :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps long labels, aligns the spinner and preserves both touch dimensions', () => {
		expect(style('.guest-reverify')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style('.spinner')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({
			height: 'auto', maxWidth: '100%', whiteSpace: 'normal',
			minHeight: 'var(--touch-target-min)', minWidth: 'var(--touch-target-min)'
		});
	});

	it('keeps the wait cursor and full disabled contrast at rest, on hover and on press', () => {
		const hover = '.guest-reverify :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--text-caption)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.guest-reverify :global(button.sj-btn[aria-disabled="true"])')?.cursor).toBe('wait');
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.guest-reverify :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
			expect(style(disabled, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)',
				color: 'var(--text-secondary)', opacity: '1'
			});
			expect(style(disabled, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(disabled, forced)?.opacity).toBe('1');
			expect(style(disabled, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(disabled, forced)?.borderColor).toMatch(/^GrayText$/i);
		}
	});

	it('preserves panel boundaries and visibly focuses the heading and action in both color modes', () => {
		for (const selector of ['h2:focus', '.guest-reverify :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.guest-reverify', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		}
		expect(style('.dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
	});
});
