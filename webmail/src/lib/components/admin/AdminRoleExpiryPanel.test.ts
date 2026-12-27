import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import Panel, { type AdminRoleExpiryReport } from './AdminRoleExpiryPanel.svelte';
import source from './AdminRoleExpiryPanel.svelte?raw';

const empty: AdminRoleExpiryReport = {
	activeElevations: -0, pendingDualApprovals: 0, selfApprovalDenials: 0, expiredGrants: 0, revokedGrants: 0
};
const report: AdminRoleExpiryReport = {
	activeElevations: 1234, pendingDualApprovals: 2, selfApprovalDenials: 3, expiredGrants: 4, revokedGrants: 5
};

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

function expectUnavailable() {
	expect(screen.getByRole('status')).toHaveTextContent(
		/^Temporary admin access status is unavailable\. Please try again later\.$/
	);
	expect(screen.queryByRole('term')).toBeNull();
	expect(screen.queryByRole('definition')).toBeNull();
	expect(screen.queryByRole('button')).toBeNull();
}

describe('Temporary admin access', () => {
	it('shows only aggregate counts and never reads private metadata', () => {
		const privateField = vi.fn(() => 'sensitive detail');
		const input = {
			...report,
			get adminEmail() { return privateField(); },
			get ticket() { return privateField(); },
			get reason() { return privateField(); },
			get roleAssignmentId() { return privateField(); }
		};
		const { container } = render(Panel, { props: { report: input } });
		const region = screen.getByRole('region', { name: 'Temporary admin access' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getAllByRole('term').map(term => term.textContent)).toEqual([
			'Active temporary elevations', 'Requests awaiting dual approval', 'Self-approval attempts denied',
			'Expired grants', 'Revoked grants'
		]);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['1,234', '2', '3', '4', '5']);
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('dl')).toBeNull();
		expect(status).toHaveTextContent('Temporary admin access is active. Two different administrators must approve each pending request.');
		expect(status).toHaveTextContent('You cannot approve your own request. Expired and revoked grants cannot be reactivated.');
		expect(privateField).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('sensitive detail');
	});

	it('distinguishes zero activity from each independent state without counting denials or terminal grants as active', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent(/^No temporary admin activity reported\.$/);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(Array(5).fill('0'));
		const notices = {
			activeElevations: 'Temporary admin access is active.',
			pendingDualApprovals: 'Two different administrators must approve each pending request.',
			selfApprovalDenials: 'You cannot approve your own request.',
			expiredGrants: 'Expired and revoked grants cannot be reactivated.',
			revokedGrants: 'Expired and revoked grants cannot be reactivated.'
		};
		for (const [field, notice] of Object.entries(notices)) {
			await rerender({ report: { ...empty, [field]: 1 } });
			expect(status.textContent).toBe(notice);
			expect(screen.getByText('Active temporary elevations').nextElementSibling?.textContent)
				.toBe(field === 'activeElevations' ? '1' : '0');
		}
	});

	it('reads an approved getter once even when the locale changes', async () => {
		const read = vi.fn(() => Number.MAX_SAFE_INTEGER);
		const input = { ...report, get activeElevations() { return read(); } };
		render(Panel, { props: { report: input } });
		expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		setLocale('de');
		await tick();
		expect(screen.getByText('9.007.199.254.740.991')).toBeVisible();
		expect(read).toHaveBeenCalledTimes(1);
	});

	it('isolates localized counts and removes controls, bidi marks, line separators and combining joiners', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u0000\u0085\u2066\u034f' + n + '\u202e\u2028\u2029\u2069\u034f'
		);
		render(Panel, { props: { report } });
		const numbers = screen.getByRole('region').querySelectorAll('dd bdi[dir="auto"]');
		expect(Array.from(numbers, node => node.textContent)).toEqual(['1234', '2', '3', '4', '5']);
	});

	it.each(Object.keys(report))('rejects inherited %s', field => {
		const input = { ...report };
		Object.setPrototypeOf(input, report);
		Reflect.deleteProperty(input, field);
		render(Panel, { props: { report: input, onRefresh: vi.fn() } });
		expectUnavailable();
	});

	it('never falls back to a prototype when an earlier getter deletes a later counter', () => {
		const fallback = vi.fn(() => 7);
		const input = {
			...report,
			get activeElevations() {
				Reflect.deleteProperty(this, 'revokedGrants');
				return 1;
			}
		};
		Object.setPrototypeOf(input, { get revokedGrants() { return fallback(); } });
		render(Panel, { props: { report: input, onRefresh: vi.fn() } });
		expect(Object.hasOwn(input, 'revokedGrants')).toBe(false);
		expect(fallback).not.toHaveBeenCalled();
		expectUnavailable();
	});

	it('withdraws stale counts and refresh when a getter throws, then recovers in place', async () => {
		const { container, rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		const input = Object.defineProperty({ ...report }, 'expiredGrants', {
			get() { throw new Error('sensitive detail'); }
		});
		await rerender({ report: input });
		expectUnavailable();
		expect(container.innerHTML).not.toContain('sensitive detail');
		expect(screen.getByRole('status')).toBe(status);
		await rerender({ report });
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByRole('button')).toBeVisible();
		expect(screen.getByText('1,234')).toBeVisible();
	});

	it.each([
		null, {}, Object.assign([], report), { ...report, activeElevations: '1' },
		{ ...report, pendingDualApprovals: NaN }, { ...report, selfApprovalDenials: Infinity },
		{ ...report, expiredGrants: 0.5 }, { ...report, revokedGrants: -1 },
		{ ...report, selfApprovalDenials: false }, { ...report, activeElevations: Number.MAX_SAFE_INTEGER + 1 }
	].map(value => ({ value })))('fails closed on malformed report %#', ({ value }) => {
		render(Panel, { props: { report: value as AdminRoleExpiryReport | null, onRefresh: vi.fn() } });
		expectUnavailable();
	});
});

describe('Temporary admin access status refresh', () => {
	it('blocks duplicate clicks, preserves warnings and focus, and supports retry after a redacted failure', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(pending.promise).mockResolvedValueOnce(undefined);
		const { container } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh status' });
		const status = screen.getByRole('status');
		expect(button).toHaveAttribute('type', 'button');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		const icon = button.querySelector('svg');
		expect(icon).toHaveAttribute('width', '16');
		expect(icon).toHaveAttribute('height', '16');
		expect(icon).toHaveAttribute('aria-hidden', 'true');
		button.focus();
		button.click();
		button.click();
		await tick();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(onRefresh.mock.contexts).toEqual([undefined]);
		expect(button).toHaveFocus();
		expect(button).not.toBeDisabled();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button.querySelector('.spinner .sj-spinner--16')?.parentElement).toHaveAttribute('aria-hidden', 'true');
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('You cannot approve your own request.');
		expect(status).toHaveTextContent('Refreshing status…');
		pending.reject(new Error('sensitive detail'));
		await waitFor(() => expect(status).toHaveTextContent('Could not refresh the status. Please try again.'));
		expect(container.innerHTML).not.toContain('sensitive detail');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button.querySelector('.spinner')).toBeNull();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(status).toHaveTextContent('Refresh requested.');
		expect(status).toHaveTextContent('Expired and revoked grants cannot be reactivated.');
		expect(button).toHaveFocus();
	});

	it('updates localized numbers and formal guidance in place after a synchronous failure', async () => {
		const onRefresh = () => { throw new Error('sensitive detail'); };
		const { container } = render(Panel, { props: { report: { ...empty, selfApprovalDenials: 1234 }, onRefresh } });
		const region = screen.getByRole('region');
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		expect(container.innerHTML).not.toContain('sensitive detail');
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveAccessibleName('Befristete Administratorrechte');
		expect(screen.getByText('Abgewiesene Selbstgenehmigungen').nextElementSibling).toHaveTextContent('1.234');
		expect(status.textContent).toBe('Sie können Ihren eigenen Antrag nicht genehmigen. Der Status konnte nicht aktualisiert werden. Versuchen Sie es erneut.');
		expect(button).toHaveAccessibleName('Status aktualisieren');
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveAccessibleName('临时管理员权限');
		expect(screen.getByText('自行审批被拒次数').nextElementSibling).toHaveTextContent('1,234');
		expect(status.textContent).toBe('您不能批准自己的申请。无法刷新状态。请您重试。');
		expect(button).toHaveAccessibleName('刷新状态');
		expect(button).toHaveFocus();
	});

	it.each(['report', 'callback'])('ignores stale feedback after replacing the %s', async change => {
		const stale = Promise.withResolvers<void>();
		const current = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(stale.promise).mockReturnValueOnce(current.promise);
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		await fireEvent.click(button);
		await rerender(change === 'report' ? { report: empty } : { onRefresh: () => current.promise });
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		if (change === 'report') stale.reject(new Error('private failure'));
		else stale.resolve();
		await Promise.allSettled([stale.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(status).toHaveTextContent(/Refreshing status…$/);
		current.resolve();
		await waitFor(() => expect(status).toHaveTextContent('Refresh requested.'));
	});

	it.each(['report', 'callback'])('moves focus before disconnect on %s withdrawal only in the focused panel', async change => {
		const pending = Promise.withResolvers<void>();
		const props = { report, onRefresh: () => pending.promise };
		const first = render(Panel, { props });
		const second = render(Panel, { props });
		const panel = within(first.container);
		const button = panel.getByRole('button');
		const heading = panel.getByRole('heading', { level: 2 });
		const status = panel.getByRole('status');
		const other = within(second.container).getByRole('button');
		expect(other).not.toHaveAttribute('aria-describedby', status.id);
		const blur = vi.fn(() => button.isConnected);
		button.addEventListener('blur', blur);
		button.focus();
		await fireEvent.click(button);
		await first.rerender(change === 'report' ? { report: null } : { onRefresh: undefined });
		expect(blur).toHaveReturnedWith(true);
		expect(heading).toHaveFocus();
		expect(button).not.toBeInTheDocument();
		other.focus();
		await first.rerender(props);
		pending.resolve();
		await tick();
		expect(status).not.toHaveTextContent('Refresh requested.');
		await first.rerender({ report: null });
		expect(other).toHaveFocus();
		expect(panel.getByRole('status')).toBe(status);
	});
});

describe('Temporary admin access panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const button = '.role-expiry :global(button.sj-btn)';
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels and provides a 44 by 44 target on coarse pointers and narrow screens', () => {
		expect(style('.spinner')?.display).toBe('inline-flex');
		expect(style('.role-expiry')?.minWidth).toMatch(/^0(?:px)?$/);
		expect(style('.role-expiry')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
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
		const hover = '.role-expiry :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--text-caption)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.role-expiry :global(button.sj-btn[aria-disabled="true"])')).toMatchObject({ cursor: 'wait' });
		for (const state of ['', ':hover', ':active']) {
			const selector = '.role-expiry :global(button.sj-btn[aria-disabled="true"]' + state + ')';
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
		for (const selector of ['h2:focus', '.role-expiry :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.role-expiry', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});
