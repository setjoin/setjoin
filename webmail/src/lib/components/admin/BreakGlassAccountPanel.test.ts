import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import Panel, { type BreakGlassAccountReport } from './BreakGlassAccountPanel.svelte';
import source from './BreakGlassAccountPanel.svelte?raw';

const empty: BreakGlassAccountReport = {
	awaitingFirstApproval: -0, awaitingSecondApproval: 0, dualApproved: 0,
	active: 0, expired: 0, revoked: 0, selfApprovalDenials: 0, lockouts: 0
};
const report: BreakGlassAccountReport = {
	awaitingFirstApproval: 1234, awaitingSecondApproval: 2, dualApproved: 3,
	active: 4, expired: 5, revoked: 6, selfApprovalDenials: 7, lockouts: 8
};

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('Break-glass requests and security events', () => {
	it('shows aggregate approval progress and access states without reading private fields', () => {
		const privateField = vi.fn(() => 'sensitive detail');
		const extra = {
			...report,
			get incidentTicket() { return privateField(); },
			get adminEmail() { return privateField(); },
			get accountId() { return privateField(); },
			get reason() { return privateField(); }
		};
		const { container } = render(Panel, { props: { report: extra } });
		const region = screen.getByRole('region', { name: 'Break-glass access' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getAllByRole('term').map(node => node.textContent)).toEqual([
			'Emergency activation requests', 'Awaiting first approval (0 of 2)',
			'Awaiting second approval (1 of 2)', 'Awaiting activation (2 of 2 approvals)',
			'Active', 'Expired', 'Revoked', 'Self-approval attempts denied', 'Account lockouts'
		]);
		expect(screen.getAllByRole('definition').map(node => node.textContent))
			.toEqual(['1,254', '1,234', '2', '3', '4', '5', '6', '7', '8']);
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('dl')).toBeNull();
		expect(status).toHaveTextContent('Please review the account lockouts. You cannot approve your own request.');
		expect(status).toHaveTextContent('Emergency access is active. Expired and revoked requests cannot be reactivated.');
		expect(status).toHaveTextContent('Two different administrators must approve each request.');
		expect(privateField).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('sensitive detail');
	});

	it('distinguishes an empty report, pending approvals, activation and each terminal state', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent(/^No emergency access activity reported\.$/);
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(Array(9).fill('0'));
		for (const key of ['awaitingFirstApproval', 'awaitingSecondApproval']) {
			await rerender({ report: { ...empty, [key]: 1 } });
			expect(status).toHaveTextContent(/^Two different administrators must approve each request\.$/);
		}
		await rerender({ report: { ...empty, dualApproved: 1 } });
		expect(status).toHaveTextContent(/^Some requests have both approvals and still await activation\.$/);
		expect(screen.getByText('Active').nextElementSibling).toHaveTextContent('0');
		await rerender({ report: { ...empty, active: 1 } });
		expect(status).toHaveTextContent(/^Emergency access is active\.$/);
		for (const key of ['expired', 'revoked']) {
			await rerender({ report: { ...empty, [key]: 1 } });
			expect(status).toHaveTextContent(/^Expired and revoked requests cannot be reactivated\.$/);
			expect(screen.getByText('Active').nextElementSibling).toHaveTextContent('0');
		}
		await rerender({ report: { ...empty, selfApprovalDenials: 1 } });
		expect(status).toHaveTextContent(/^You cannot approve your own request\.$/);
		await rerender({ report: { ...empty, lockouts: 1 } });
		expect(status).toHaveTextContent(/^Please review the account lockouts\.$/);
		expect(screen.getByText('Emergency activation requests').nextElementSibling).toHaveTextContent('0');
	});

	it('reads an allowed getter once and keeps event counts independent at the safe integer boundary', () => {
		const read = vi.fn(() => Number.MAX_SAFE_INTEGER);
		const input = { ...empty, get active() { return read(); }, lockouts: Number.MAX_SAFE_INTEGER };
		render(Panel, { props: { report: input } });
		expect(read).toHaveBeenCalledTimes(1);
		expect(screen.getAllByText('9,007,199,254,740,991')).toHaveLength(3);
	});

	it('isolates numbers and strips control, bidi, line separator and combining joiner characters', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u0000\u0085\u2066\u034f' + n + '\u202e\u2028\u2029\u2069\u034f'
		);
		render(Panel, { props: { report } });
		const numbers = screen.getByRole('region').querySelectorAll('dd bdi[dir="auto"]');
		expect(Array.from(numbers, node => node.textContent)).toEqual(['1254', '1234', '2', '3', '4', '5', '6', '7', '8']);
	});

	it.each(Object.keys(report))('rejects an inherited %s counter', key => {
		const input = { ...report };
		Object.setPrototypeOf(input, report);
		Reflect.deleteProperty(input, key);
		render(Panel, { props: { report: input, onRefresh: vi.fn() } });
		expect(screen.getByRole('status')).toHaveTextContent('Break-glass status is unavailable.');
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it.each([
		null, {}, Object.assign([], report), { ...report, active: '1' },
		{ ...report, awaitingFirstApproval: NaN }, { ...report, awaitingSecondApproval: Infinity },
		{ ...report, dualApproved: 0.5 }, { ...report, expired: -1 }, { ...report, revoked: false },
		{ ...report, selfApprovalDenials: null }, { ...report, lockouts: Number.MAX_SAFE_INTEGER + 1 },
		{ ...empty, active: Number.MAX_SAFE_INTEGER, revoked: 1 },
		{ ...report, get revoked() { throw new Error('sensitive detail'); } }
	].map(value => ({ value })))('withdraws data and refresh for malformed snapshot %#', async ({ value }) => {
		const { container, rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		await rerender({ report: value as BreakGlassAccountReport | null });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent(/^Break-glass status is unavailable\. Please try again later\.$/);
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(container.innerHTML).not.toContain('sensitive detail');
		await rerender({ report });
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByRole('button')).toBeVisible();
		expect(screen.getByText('1,254')).toBeVisible();
	});
});

describe('Break-glass status refresh', () => {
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
		expect(status).toHaveTextContent('Expired and revoked requests cannot be reactivated.');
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
		expect(region).toHaveAccessibleName('Notfallzugriff');
		expect(screen.getByText('Abgelehnte Selbstgenehmigungen').nextElementSibling).toHaveTextContent('1.234');
		expect(status.textContent).toBe('Sie können Ihren eigenen Antrag nicht genehmigen. Der Status konnte nicht aktualisiert werden. Versuchen Sie es erneut.');
		expect(button).toHaveAccessibleName('Status aktualisieren');
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveAccessibleName('应急访问');
		expect(screen.getByText('自行审批被拒绝的次数').nextElementSibling).toHaveTextContent('1,234');
		expect(status.textContent).toBe('您不能批准自己的申请。无法刷新状态。请您重试。');
		expect(button).toHaveAccessibleName('刷新状态');
		expect(button).toHaveFocus();
	});

	it.each(['resolve', 'reject'] as const)('ignores a stale %s after a report is replaced', async settle => {
		const stale = Promise.withResolvers<void>();
		const current = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(stale.promise).mockReturnValueOnce(current.promise);
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		await fireEvent.click(button);
		await rerender({ report: empty });
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		stale[settle]();
		await Promise.allSettled([stale.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(status).toHaveTextContent(/^No emergency access activity reported\. Refreshing status…$/);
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

describe('Break-glass panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const button = '.break-glass :global(button.sj-btn)';
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels and provides a 44 by 44 target on coarse pointers and narrow screens', () => {
		expect(style('.spinner')?.display).toBe('inline-flex');
		expect(style('.break-glass')?.minWidth).toMatch(/^0(?:px)?$/);
		expect(style('.break-glass')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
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
		const hover = '.break-glass :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--text-caption)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.break-glass :global(button.sj-btn[aria-disabled="true"])')).toMatchObject({ cursor: 'wait' });
		for (const state of ['', ':hover', ':active']) {
			const selector = '.break-glass :global(button.sj-btn[aria-disabled="true"]' + state + ')';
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
		for (const selector of ['h2:focus', '.break-glass :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.break-glass', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});
