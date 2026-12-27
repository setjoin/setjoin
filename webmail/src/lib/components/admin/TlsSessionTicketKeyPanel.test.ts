import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import Panel, { type TlsSessionTicketKeyReport } from './TlsSessionTicketKeyPanel.svelte';
import source from './TlsSessionTicketKeyPanel.svelte?raw';

const report: TlsSessionTicketKeyReport = {
	activeEpochs: 2, overlapCapDenials: 1234, weakOrZeroKeyRefusals: 7, latchedRetiredEpochs: 38
};
const empty: TlsSessionTicketKeyReport = {
	activeEpochs: -0, overlapCapDenials: 0, weakOrZeroKeyRefusals: -0, latchedRetiredEpochs: 0
};

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('TLS session ticket keys', () => {
	it('reads each aggregate once and never reads or renders ticket or host metadata', () => {
		const extra = vi.fn(() => 'private-metadata');
		const active = vi.fn(() => 2);
		const data = {
			...report,
			get activeEpochs() { return active(); },
			get key() { return extra(); },
			get digest() { return extra(); },
			get epochSecret() { return extra(); },
			get hostname() { return extra(); }
		};
		const { container } = render(Panel, { props: { report: data } });
		const region = screen.getByRole('region', { name: 'TLS session ticket keys' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getAllByRole('term').map(node => node.textContent)).toEqual([
			'Active key epochs',
			'Rotations denied by the epoch overlap limit',
			'Weak or all-zero keys refused',
			'Retired epochs permanently blocked'
		]);
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['2', '1,234', '7', '38']);
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('Check the rotation schedule for overlapping epochs.');
		expect(status).toHaveTextContent('Check how new ticket keys are generated.');
		expect(status).toHaveTextContent('Retired epochs cannot be reactivated.');
		expect(active).toHaveBeenCalledOnce();
		expect(extra).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private-metadata');
	});

	it('distinguishes absent activity from refusals and independent retirement latches', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['0', '0', '0', '0']);
		expect(status).toHaveTextContent(/^No active key epochs reported\.$/);
		await rerender({ report: { ...empty, latchedRetiredEpochs: Number.MAX_SAFE_INTEGER } });
		expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		expect(status).toHaveTextContent('No active key epochs reported. Retired epochs cannot be reactivated.');
		const active = { ...empty, activeEpochs: 1 };
		await rerender({ report: active });
		expect(status).toHaveTextContent(/^No rotation denials or key refusals reported\.$/);
		await rerender({ report: { ...active, weakOrZeroKeyRefusals: 1 } });
		expect(status).toHaveTextContent(/^Check how new ticket keys are generated\.$/);
		await rerender({ report: { ...active, overlapCapDenials: 1 } });
		expect(status).toHaveTextContent(/^Check the rotation schedule for overlapping epochs\.$/);
	});

	it('isolates numbers and strips controls, bidi marks, separators and grapheme joiners', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u0000\u0085\u2066\u034f' + n + '\u202e\u2028\u2029\u2069\u034f'
		);
		render(Panel, { props: { report } });
		const counts = screen.getByRole('region').querySelectorAll('dd bdi[dir="auto"]');
		expect(Array.from(counts, node => node.textContent)).toEqual(['2', '1234', '7', '38']);
	});

	it('updates grouping and formal guidance in place, including after a synchronous error', async () => {
		const onRefresh = () => { throw new Error('private-detail'); };
		const { rerender, container } = render(Panel, { props: { report, onRefresh } });
		const region = screen.getByRole('region');
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expect(container.innerHTML).not.toContain('private-detail');
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveAccessibleName('Schlüssel für TLS-Sitzungstickets');
		expect(region).toHaveTextContent('1.234');
		expect(button).toHaveAccessibleName('Statistik aktualisieren');
		expect(status).toHaveTextContent('Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es später erneut.');
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveAccessibleName('TLS 会话票据密钥');
		expect(region).toHaveTextContent('1,234');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(button).toHaveFocus();
		expect(status).toHaveTextContent('无法重新启用。无法刷新统计。请您稍后再试。');
		await rerender({ report: null });
		expect(status).toHaveTextContent('暂时无法获取 TLS 会话票据统计。请您稍后再试。');
	});
});

describe('Report validation', () => {
	function expectUnavailable() {
		expect(screen.getByRole('status')).toHaveTextContent(/^TLS session ticket counts are unavailable\. Please try again later\.$/);
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	}

	it.each(Object.keys(report))('rejects an inherited %s', key => {
		const inherited = { ...report };
		Object.setPrototypeOf(inherited, report);
		Reflect.deleteProperty(inherited, key);
		render(Panel, { props: { report: inherited, onRefresh: vi.fn() } });
		expectUnavailable();
	});

	it('does not read an inherited counter if a previous getter deletes the own field', () => {
		const fallback = vi.fn(() => 38);
		const data = {
			...report,
			get activeEpochs() {
				Reflect.deleteProperty(this, 'latchedRetiredEpochs');
				return 2;
			}
		};
		Object.setPrototypeOf(data, { get latchedRetiredEpochs() { return fallback(); } });
		render(Panel, { props: { report: data, onRefresh: vi.fn() } });
		expect(Object.hasOwn(data, 'latchedRetiredEpochs')).toBe(false);
		expect(fallback).not.toHaveBeenCalled();
		expectUnavailable();
	});

	it('withdraws the entire report and hides the exception when a counter getter throws', () => {
		const read = vi.fn(() => { throw new Error('private-detail'); });
		const broken = { ...report, get weakOrZeroKeyRefusals() { return read(); } };
		const { container } = render(Panel, { props: { report: broken, onRefresh: vi.fn() } });
		expect(read).toHaveBeenCalledOnce();
		expectUnavailable();
		expect(container.innerHTML).not.toContain('private-detail');
	});

	it.each([
		null, {}, Object.assign([], report), { ...report, activeEpochs: '1' },
		{ ...report, overlapCapDenials: NaN }, { ...report, weakOrZeroKeyRefusals: Infinity },
		{ ...report, latchedRetiredEpochs: -1 }, { ...report, activeEpochs: 0.5 },
		{ ...report, overlapCapDenials: Number.MAX_SAFE_INTEGER + 1 },
		{ ...report, weakOrZeroKeyRefusals: null }, { ...report, latchedRetiredEpochs: false }
	].map(value => ({ value })))('withdraws and restores the counts and action for invalid report %#', async ({ value }) => {
		const { rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		await rerender({ report: value as TlsSessionTicketKeyReport | null });
		expect(screen.getByRole('status')).toBe(status);
		expectUnavailable();
		await rerender({ report });
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByRole('button')).toBeVisible();
		expect(screen.getByText('1,234')).toBeVisible();
	});
});

describe('Ticket key refresh', () => {
	it('keeps focus and retirement guidance, blocks duplicate clicks, redacts errors and allows retry', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(pending.promise).mockResolvedValueOnce(undefined);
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
		expect(onRefresh.mock.contexts[0]).toBeUndefined();
		expect(button).toHaveFocus();
		expect(button).not.toBeDisabled();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button.querySelector('.refresh-spinner[aria-hidden="true"] .sj-spinner--16')).toBeInTheDocument();
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('cannot be reactivated. Refreshing counts…');
		pending.reject(new Error('private'));
		await waitFor(() => expect(status).toHaveTextContent('Could not refresh counts. Please try again later.'));
		expect(container.innerHTML).not.toContain('private');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(status).toHaveTextContent('cannot be reactivated. Refresh requested.');
		expect(button).toHaveFocus();
	});

	it.each(['report', 'callback'])('ignores stale completions after replacing the %s', async change => {
		const stale = Promise.withResolvers<void>();
		const current = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(stale.promise).mockReturnValueOnce(current.promise);
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		await rerender(change === 'report' ? { report: { ...report } } : { onRefresh: () => current.promise });
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		if (change === 'report') stale.reject(new Error('stale'));
		else stale.resolve();
		await Promise.allSettled([stale.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(screen.getByRole('status')).toHaveTextContent('Refreshing counts…');
		current.resolve();
		await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('Refresh requested.'));
	});

	it.each(['report', 'callback'])('moves focus before disconnect on %s withdrawal only in the focused panel', async change => {
		const props = { report, onRefresh: vi.fn() };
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

describe('Ticket key panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const button = '.tls-session-ticket :global(button.sj-btn)';
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels and provides a 44 by 44 target on coarse pointers and narrow screens', () => {
		expect(style('.refresh-spinner')?.display).toBe('inline-flex');
		expect(style('.tls-session-ticket')?.minWidth).toMatch(/^0(?:px)?$/);
		expect(style('.tls-session-ticket')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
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
		const hover = '.tls-session-ticket :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--text-caption)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.tls-session-ticket :global(button.sj-btn[aria-disabled="true"])')).toMatchObject({ cursor: 'wait' });
		for (const state of ['', ':hover', ':active']) {
			const selector = '.tls-session-ticket :global(button.sj-btn[aria-disabled="true"]' + state + ')';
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
		for (const selector of ['h2:focus', '.tls-session-ticket :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.tls-session-ticket', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});
