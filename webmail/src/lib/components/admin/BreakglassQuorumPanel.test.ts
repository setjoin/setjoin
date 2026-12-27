import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import Panel, { type BreakglassQuorumReport } from './BreakglassQuorumPanel.svelte';
import source from './BreakglassQuorumPanel.svelte?raw';

const empty: BreakglassQuorumReport = {
	activeElevations: -0, quorumDenials: 0, cooldownBlocks: 0, revokedLatches: 0
};
const report: BreakglassQuorumReport = {
	activeElevations: 1, quorumDenials: 1234, cooldownBlocks: 3, revokedLatches: 4
};
const warnings = {
	activeElevations: 'Elevated emergency access is active.',
	quorumDenials: 'Requests were denied because they lacked approval from two different people.',
	cooldownBlocks: 'The cooldown period blocked requests.',
	revokedLatches: 'Revoked access remains blocked.'
} satisfies Record<keyof BreakglassQuorumReport, string>;
const quiet = 'No active elevations, quorum denials, cooldown blocks or standing revocations.';
const unavailable = 'Break-glass approval counts are unavailable. Please try again later.';
const failure = 'Could not refresh the counts. Please try again.';

function expectStatus(status: HTMLElement, message: string, warning: boolean) {
	expect(status.textContent).toBe(message);
	const dot = status.querySelector('.dot');
	expect(dot).toHaveAttribute('aria-hidden', 'true');
	expect(dot?.classList.contains('warning')).toBe(warning);
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('Break-glass approval counts', () => {
	it('shows only the allowed aggregates and announces all concurrent warnings', () => {
		const privateField = vi.fn(() => 'private detail');
		const data = {
			...report,
			get actorEmail() { return privateField(); },
			get reason() { return privateField(); },
			get sessionId() { return privateField(); },
			get roleName() { return privateField(); }
		};
		const { container } = render(Panel, { props: { report: data } });
		const panel = screen.getByRole('region', { name: 'Two-person approval for break-glass access' });
		expect(panel).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getAllByRole('term').map(node => node.textContent)).toEqual([
			'Active emergency elevations', 'Quorum denials',
			'Requests blocked during cooldown', 'Revocations still in effect'
		]);
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['1', '1,234', '3', '4']);
		const status = within(panel).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expectStatus(status, Object.values(warnings).join(' '), true);
		expect(privateField).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private detail');
	});

	it('names each warning independently in the same live region and normalizes negative zero', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expectStatus(status, quiet, false);
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(Array(4).fill('0'));
		for (const [key, notice] of Object.entries(warnings)) {
			await rerender({ report: { ...empty, [key]: 1 } });
			expect(screen.getByRole('status')).toBe(status);
			expectStatus(status, notice, true);
		}
	});

	it('reads each counter once and never sums unrelated counts', async () => {
		const data = { ...empty };
		const reads = Object.keys(data).map(key => {
			const read = vi.fn(() => Number.MAX_SAFE_INTEGER);
			Object.defineProperty(data, key, { get: read });
			return read;
		});
		render(Panel, { props: { report: data } });
		expect(screen.getAllByText('9,007,199,254,740,991')).toHaveLength(4);
		setLocale('de');
		await tick();
		expect(screen.getAllByText('9.007.199.254.740.991')).toHaveLength(4);
		for (const read of reads) expect(read).toHaveBeenCalledOnce();
	});

	it('isolates each formatted count and removes controls, bidi marks, separators and combining joiners', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u000c\u0085\u2066\u034f' + n + '\u202e\u2028\u2029\u2069\u034f'
		);
		const { container } = render(Panel, { props: { report } });
		const numbers = container.querySelectorAll('dd bdi[dir="auto"]');
		expect(Array.from(numbers, node => node.textContent)).toEqual(['1', '1234', '3', '4']);
	});

	it('withdraws the snapshot and action on malformed data and recovers in place', async () => {
		const invalid: unknown[] = [
			null, {}, Object.assign([], report), { ...report, activeElevations: '1' },
			{ ...report, quorumDenials: NaN }, { ...report, cooldownBlocks: Infinity },
			{ ...report, revokedLatches: 0.5 }, { ...report, revokedLatches: Number.MAX_SAFE_INTEGER + 1 }
		];
		for (const key of Object.keys(report)) {
			const inherited = { ...report };
			Object.setPrototypeOf(inherited, report);
			Reflect.deleteProperty(inherited, key);
			invalid.push(inherited, { ...report, [key]: -1 });
		}
		const { container, rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		for (const value of invalid) {
			await rerender({ report: value as BreakglassQuorumReport | null });
			expect(screen.getByRole('status')).toBe(status);
			expectStatus(status, unavailable, true);
			expect(container.querySelector('dl, button')).toBeNull();
		}
		await rerender({ report });
		expectStatus(status, Object.values(warnings).join(' '), true);
		expect(screen.getByRole('button')).toBeVisible();
	});

	it('contains a throwing getter without exposing its error or any partial counts', () => {
		const data = { ...report, get cooldownBlocks(): number { throw new Error('private detail'); } };
		const { container } = render(Panel, { props: { report: data, onRefresh: vi.fn() } });
		expectStatus(screen.getByRole('status'), unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
		expect(container.innerHTML).not.toContain('private detail');
	});

	it.each([
		['activeElevations', 'quorumDenials'],
		['quorumDenials', 'cooldownBlocks'],
		['cooldownBlocks', 'revokedLatches']
	])('rejects a prototype fallback when the %s getter deletes %s', (earlier, later) => {
		const data = { ...report };
		const fallback = vi.fn(() => 0);
		Object.setPrototypeOf(data, { get [later]() { return fallback(); } });
		const first = vi.fn(() => {
			Reflect.deleteProperty(data, later);
			return 1;
		});
		Object.defineProperty(data, earlier, { get: first });
		const { container } = render(Panel, { props: { report: data, onRefresh: vi.fn() } });
		expect(first).toHaveBeenCalledOnce();
		expect(fallback).not.toHaveBeenCalled();
		expectStatus(screen.getByRole('status'), unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
	});
});

describe('Break-glass approval refresh', () => {
	it('invokes a bare callback once, retains focus and warnings while busy, and allows a retry', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(pending.promise).mockResolvedValueOnce(undefined);
		const { container } = render(Panel, { props: { report: { ...empty, revokedLatches: 2 }, onRefresh } });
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
		expect(onRefresh.mock.contexts[0]).toBeUndefined();
		expect(button).toHaveFocus();
		expect(button).not.toBeDisabled();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button.querySelector('.spinner .sj-spinner--16')?.parentElement).toHaveAttribute('aria-hidden', 'true');
		expect(screen.getByRole('status')).toBe(status);
		expectStatus(status, warnings.revokedLatches + ' Refreshing counts…', true);
		pending.reject(new Error('private detail'));
		await waitFor(() => expectStatus(status, warnings.revokedLatches + ' ' + failure, true));
		expect(container.innerHTML).not.toContain('private detail');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button.querySelector('.spinner')).toBeNull();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expectStatus(status, warnings.revokedLatches + ' Refresh requested.', true);
		expect(button).toHaveFocus();
	});

	it('announces a refresh error even with zero counts and clears it on handler replacement', async () => {
		const onRefresh = () => { throw new Error('private detail'); };
		const { container, rerender } = render(Panel, { props: { report: empty, onRefresh } });
		const status = screen.getByRole('status');
		await fireEvent.click(screen.getByRole('button'));
		expectStatus(status, quiet + ' ' + failure, true);
		expect(container.innerHTML).not.toContain('private detail');
		await rerender({ onRefresh: vi.fn() });
		expectStatus(status, quiet, false);
	});

	it('switches language and number formatting in place with formal localized guidance', async () => {
		const onRefresh = () => { throw new Error(); };
		render(Panel, { props: { report, onRefresh } });
		const region = screen.getByRole('region');
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveAccessibleName('Vier-Augen-Prinzip beim Notfallzugriff');
		expect(screen.getByText('Ablehnungen wegen fehlender Zweitfreigabe').nextElementSibling).toHaveTextContent('1.234');
		expectStatus(status, [
			'Erweiterte Notfallrechte sind aktiv.',
			'Anträge wurden abgelehnt, weil die Zustimmung zweier Personen fehlte.',
			'Während der Wartezeit wurden Anträge blockiert.',
			'Widerrufene Zugriffe bleiben gesperrt.',
			'Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		].join(' '), true);
		expect(button).toHaveAccessibleName('Statistik aktualisieren');
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveAccessibleName('应急提权双人审批');
		expect(screen.getByText('未获双人批准而被拒的申请数').nextElementSibling).toHaveTextContent('1,234');
		expectStatus(status, '当前有应急提权生效。部分申请因未获两人批准而被拒绝。部分申请在冷却期内被拦截。已撤销的权限仍无法使用。无法刷新统计。请您重试。', true);
		expect(button).toHaveAccessibleName('刷新统计');
		expect(button).toHaveFocus();
	});

	it.each(['resolve', 'reject'] as const)('ignores a stale %s while the replacement report refreshes', async settle => {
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
		expectStatus(status, quiet + ' Refreshing counts…', false);
		current.resolve();
		await waitFor(() => expectStatus(status, quiet + ' Refresh requested.', false));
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
		expectStatus(status, Object.values(warnings).join(' '), true);
		await first.rerender({ report: null });
		expect(other).toHaveFocus();
		expect(panel.getByRole('status')).toBe(status);
	});
});

describe('Break-glass panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const button = '.breakglass-quorum :global(button.sj-btn)';
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels and provides a 44 by 44 target on coarse pointers and narrow screens', () => {
		expect(style('.spinner')?.display).toBe('inline-flex');
		expect(style('.breakglass-quorum')?.minWidth).toMatch(/^0(?:px)?$/);
		expect(style('.breakglass-quorum')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style(button)).toMatchObject({
			minHeight: 'var(--control-height)', paddingBlock: 'var(--space-1)', height: 'auto', maxWidth: '100%', whiteSpace: 'normal'
		});
		const spacing = readFileSync(join(dirname(fileURLToPath(import.meta.url)), '../../theme/spacing.css'), 'utf8');
		expect(spacing).toMatch(/--touch-target-min:\s*44px;/);
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
	});

	it('preserves the disabled border at rest, on hover and while pressed in both color modes', () => {
		const hover = '.breakglass-quorum :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--text-caption)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.breakglass-quorum :global(button.sj-btn[aria-disabled="true"])')).toMatchObject({ cursor: 'wait' });
		for (const state of ['', ':hover', ':active']) {
			const selector = '.breakglass-quorum :global(button.sj-btn[aria-disabled="true"]' + state + ')';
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
		for (const selector of ['h2:focus', '.breakglass-quorum :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.breakglass-quorum', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});
