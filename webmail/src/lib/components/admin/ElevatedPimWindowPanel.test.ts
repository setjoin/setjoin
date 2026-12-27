import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import Panel, { type ElevatedPimWindowReport } from './ElevatedPimWindowPanel.svelte';
import source from './ElevatedPimWindowPanel.svelte?raw';

const empty: ElevatedPimWindowReport = {
	activeWindows: -0, stepUpOrQuorumDenials: 0, sodConflictRefusals: 0, revokedActivationLatches: 0
};
const report: ElevatedPimWindowReport = {
	activeWindows: 1234, stepUpOrQuorumDenials: 2, sodConflictRefusals: 3, revokedActivationLatches: 5
};

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

const emptyStatus = 'No role elevation activity reported.';
const notices = {
	activeWindows: 'Temporary role access is active.',
	stepUpOrQuorumDenials: 'Some requests lacked step-up verification or enough approvals.',
	sodConflictRefusals: 'Conflicting duties blocked role activation.',
	revokedActivationLatches: 'Revoked activations remain blocked.'
} satisfies Record<keyof ElevatedPimWindowReport, string>;
const allNotices = Object.values(notices).join(' ');

function expectStatus(message: string, warning: boolean) {
	const status = screen.getByRole('status');
	expect(status.textContent).toBe(message);
	const dot = status.querySelector('.dot');
	expect(dot).toHaveAttribute('aria-hidden', 'true');
	expect(dot?.classList.contains('warning')).toBe(warning);
}

function expectUnavailable() {
	expectStatus('Role elevation counts are unavailable. Please try again later.', true);
	expect(screen.queryByRole('term')).toBeNull();
	expect(screen.queryByRole('definition')).toBeNull();
	expect(screen.queryByRole('button')).toBeNull();
}

describe('PIM role elevation', () => {
	it('shows only aggregate counts and never reads private metadata', () => {
		const privateField = vi.fn(() => 'sensitive detail');
		const input = {
			...report,
			get actorEmail() { return privateField(); },
			get ticketId() { return privateField(); },
			get justification() { return privateField(); },
			get token() { return privateField(); }
		};
		const { container } = render(Panel, { props: { report: input } });
		const region = screen.getByRole('region', { name: 'Just-in-time role elevation (PIM)' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getAllByRole('term').map(term => term.textContent)).toEqual([
			'Active elevation windows', 'Step-up or approval quorum denials',
			'Separation of duties (SoD) refusals', 'Permanently revoked activations'
		]);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['1,234', '2', '3', '5']);
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('dl')).toBeNull();
		expectStatus(allNotices, true);
		expect(privateField).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('sensitive detail');
	});

	it('names each warning independently in the same live region and normalizes negative zero', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expectStatus(emptyStatus, false);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0']);
		for (const [field, notice] of Object.entries(notices)) {
			await rerender({ report: { ...empty, [field]: 1 } });
			expect(screen.getByRole('status')).toBe(status);
			expectStatus(notice, field !== 'activeWindows');
			expect(screen.getByText('Active elevation windows').nextElementSibling?.textContent)
				.toBe(field === 'activeWindows' ? '1' : '0');
		}
	});

	it('reads an approved getter once even when the locale changes', async () => {
		const read = vi.fn(() => Number.MAX_SAFE_INTEGER);
		const input = { ...report, get activeWindows() { return read(); } };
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
		expect(Array.from(numbers, node => node.textContent)).toEqual(['1234', '2', '3', '5']);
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
			get activeWindows() {
				Reflect.deleteProperty(this, 'revokedActivationLatches');
				return 1;
			}
		};
		Object.setPrototypeOf(input, { get revokedActivationLatches() { return fallback(); } });
		render(Panel, { props: { report: input, onRefresh: vi.fn() } });
		expect(Object.hasOwn(input, 'revokedActivationLatches')).toBe(false);
		expect(fallback).not.toHaveBeenCalled();
		expectUnavailable();
	});

	it.each(Object.keys(report))('withdraws stale counts if %s throws and recovers in place', async field => {
		const { container, rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		const input = Object.defineProperty({ ...report }, field, {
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
		null, undefined, {}, Object.assign([], report), Object.assign(() => {}, report), { ...report, activeWindows: '1' },
		{ ...report, stepUpOrQuorumDenials: NaN }, { ...report, sodConflictRefusals: Infinity },
		{ ...report, revokedActivationLatches: 0.5 }, { ...report, revokedActivationLatches: -1 },
		{ ...report, sodConflictRefusals: false }, { ...report, activeWindows: Number.MAX_SAFE_INTEGER + 1 }
	].map(value => ({ value })))('fails closed on malformed report %#', ({ value }) => {
		render(Panel, { props: { report: value as ElevatedPimWindowReport | null, onRefresh: vi.fn() } });
		expectUnavailable();
	});
});

describe('PIM role elevation status refresh', () => {
	it('blocks duplicate clicks, preserves warnings and focus, and supports retry after a redacted failure', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(pending.promise).mockResolvedValueOnce('private result');
		const { container } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh counts' });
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
		expectStatus(allNotices + ' Refreshing counts…', true);
		expect(button).toHaveAccessibleDescription(allNotices + ' Refreshing counts…');
		pending.reject(new Error('sensitive detail'));
		await waitFor(() => expectStatus(allNotices + ' Could not refresh the counts. Please try again.', true));
		expect(container.innerHTML).not.toContain('sensitive detail');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button.querySelector('.spinner')).toBeNull();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expectStatus(allNotices + ' Refresh requested.', true);
		expect(container.innerHTML).not.toContain('private result');
		expect(button).toHaveFocus();
	});

	it('updates localized numbers and formal guidance in place after a synchronous failure', async () => {
		const onRefresh = () => { throw new Error('sensitive detail'); };
		const { container } = render(Panel, { props: { report: { ...empty, activeWindows: 1234 }, onRefresh } });
		const region = screen.getByRole('region');
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		expect(container.innerHTML).not.toContain('sensitive detail');
		expectStatus(notices.activeWindows + ' Could not refresh the counts. Please try again.', true);
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveAccessibleName('Befristete Rollenaktivierung (PIM)');
		expect(screen.getByText('Aktive Zeitfenster für erhöhte Rechte').nextElementSibling).toHaveTextContent('1.234');
		expect(status.textContent).toBe('Befristete Rollenrechte sind aktiv. Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.');
		expect(button).toHaveAccessibleName('Statistik aktualisieren');
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveAccessibleName('角色即时提权（PIM）');
		expect(screen.getByText('生效中的提权窗口数').nextElementSibling).toHaveTextContent('1,234');
		expect(status.textContent).toBe('临时角色权限已生效。无法刷新统计数据。请您重试。');
		expect(button).toHaveAccessibleName('刷新统计');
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
		expectStatus((change === 'report' ? emptyStatus : allNotices) + ' Refreshing counts…', change !== 'report');
		current.resolve();
		await waitFor(() => expect(status).toHaveTextContent('Refresh requested.'));
	});

	it.each(['report', 'callback', 'invalid callback'])('moves focus before disconnect on %s withdrawal only in the focused panel', async change => {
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
		if (change === 'report') await first.rerender({ report: null });
		else await first.rerender({ onRefresh: change === 'callback' ? undefined : true as unknown as () => void });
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

describe('PIM role elevation panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const button = '.pim-window :global(button.sj-btn)';
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels and provides a 44 by 44 target on coarse pointers and narrow screens', () => {
		expect(style('.spinner')?.display).toBe('inline-flex');
		expect(style('.pim-window')?.minWidth).toMatch(/^0(?:px)?$/);
		expect(style('.pim-window')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style(button)).toMatchObject({
			minHeight: 'var(--control-height)', paddingBlock: 'var(--space-1)',
			height: 'auto', maxWidth: '100%', whiteSpace: 'normal'
		});
		const spacing = readFileSync(join(dirname(fileURLToPath(import.meta.url)), '../../theme/spacing.css'), 'utf8');
		expect(spacing).toMatch(/--touch-target-min:\s*44px;/);
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
	});

	it('preserves the disabled border at rest, on hover and while pressed in both color modes', () => {
		const hover = '.pim-window :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--text-caption)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.pim-window :global(button.sj-btn[aria-disabled="true"])')).toMatchObject({ cursor: 'wait' });
		for (const state of ['', ':hover', ':active']) {
			const selector = '.pim-window :global(button.sj-btn[aria-disabled="true"]' + state + ')';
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
		for (const selector of ['h2:focus', '.pim-window :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.pim-window', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});
