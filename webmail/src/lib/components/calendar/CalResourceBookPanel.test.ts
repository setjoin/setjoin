import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type CalResourceBookReport, type ResourceBookingLimits } from './CalResourceBookPanel.svelte';
import source from './CalResourceBookPanel.svelte?raw';

const room: ResourceBookingLimits = {
	resourceName: 'Cedar', horizonDays: 180, maxDurationMinutes: 90,
	setupMinutes: 10, teardownMinutes: 5, refusedOverrides: 1234
};
const report: CalResourceBookReport = { resources: [room] };

afterEach(() => {
	vi.restoreAllMocks();
	cleanup();
	setLocale('en');
});

describe('Resource booking limits', () => {
	it('pairs each resource with its limits, full turnover gap and refusal count', () => {
		const projector = {
			resourceName: 'Projector', horizonDays: -0, maxDurationMinutes: 1,
			setupMinutes: -0, teardownMinutes: -0, refusedOverrides: -0
		};
		render(Panel, { report: { resources: [room, projector] } });
		const panel = screen.getByRole('region', { name: 'Room and resource booking limits' });
		expect(panel).toHaveAttribute('lang', 'en');
		expect(panel.querySelector('h2 svg')).toHaveAttribute('width', '16');
		expect(screen.queryByRole('button')).toBeNull();
		const [first, second] = screen.getAllByRole('listitem');
		expect(within(first).getByRole('heading', { level: 3 })).toHaveTextContent('Cedar');
		expect(within(first).getAllByRole('term').map(node => node.textContent)).toEqual([
			'Maximum advance booking', 'Maximum duration', 'Minimum gap between bookings', 'Denied requests to override booking limits'
		]);
		const limits = within(first).getAllByRole('definition');
		expect(limits[0]).toHaveTextContent(/^180 days$/);
		expect(limits[1]).toHaveTextContent(/^90 min$/);
		expect(limits[2]).toHaveTextContent(/15 min\s*Cleanup 5 min · Setup 10 min/);
		expect(limits[3]).toHaveTextContent(/^1,234$/);
		expect(Array.from(second.querySelectorAll('bdi[dir="auto"]'), node => node.textContent))
			.toEqual(['Projector', '0 days', '1 min', '0 min', '0 min', '0 min', '0']);
	});

	it('strips controls and separators from formatted days, minutes and refusal counts', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		const format = new Intl.NumberFormat('en').format;
		vi.spyOn(prototype, 'format', 'get')
			.mockReturnValue((n: number) => '\u2066\u0000' + format(n) + '\u0085\u2028\u2029\u2069');
		const { container } = render(Panel, { report });
		expect(Array.from(container.querySelectorAll('dd bdi[dir="auto"]'), node => node.textContent))
			.toEqual(['180', '90', '15', '5', '10', '1,234']);
	});

	it('isolates resource labels and never renders event metadata, identifiers or markup', () => {
		const sensitive = { title: 'Private meeting', attendeeEmail: 'guest@example.org', id: 'secret-id' };
		const resourceName = ' \u0000\u0085\u200e\u202eشرق\u2066\u2028\u2029\u200b\ufeff\u034f\u{e0061} <em>A</em> ';
		const data = { ...sensitive, resources: [{ ...room, ...sensitive, resourceName }] };
		const { container } = render(Panel, { report: data });
		expect(container.querySelector('h3 bdi[dir="auto"]')?.textContent).toBe('شرق <em>A</em>');
		expect(container.querySelector('em')).toBeNull();
		expect(container.innerHTML).not.toMatch(/Private meeting|guest@|secret-id|\p{Cf}|\p{Zl}|\p{Zp}/u);
	});

	it('keeps a single scoped live region through unavailable, empty and populated states', async () => {
		const onRefresh = vi.fn();
		const { rerender } = render(Panel, { props: { report: null, onRefresh } });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('Booking limits are unavailable.');
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ report: { resources: [] } });
		expect(status).toHaveTextContent('No resources to display.');
		expect(screen.queryByRole('list')).toBeNull();
		await rerender({ report: { resources: [{ ...room, setupMinutes: 0, teardownMinutes: 0 }] } });
		expect(status).toHaveTextContent('No gap is required between bookings.');
		await rerender({ report: { resources: [{
			...room, horizonDays: 1080, maxDurationMinutes: 2_147_483_647, setupMinutes: 1440, teardownMinutes: 1440
		}] } });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Please allow time');
		expect(status.querySelector('dl')).toBeNull();
		expect(screen.getByText('1,080 days')).toBeVisible();
		expect(screen.getByText('2,147,483,647 min')).toBeVisible();
		expect(screen.getByText('2,880 min')).toBeVisible();
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it('withdraws the entire report and action for malformed, inherited, sparse or oversized inputs', async () => {
		const { rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		const malformed: unknown[] = [
			null, {}, [], Object.create(report), { resources: null }, { resources: { 0: room, length: 1 } },
			{ resources: Array(2) }, { resources: Array(257).fill(room) },
			...[null, [], Object.create(room), { resourceName: 'East' },
				...['', '\u2066\u0000\u2028', 'x'.repeat(513), 'guest@example.org', 1].map(resourceName => ({ ...room, resourceName })),
				{ ...room, horizonDays: 1081 }, { ...room, horizonDays: -1 },
				{ ...room, maxDurationMinutes: 0 }, { ...room, maxDurationMinutes: 2_147_483_648 },
				{ ...room, setupMinutes: 1441 }, { ...room, teardownMinutes: 1441 },
				{ ...room, setupMinutes: 0.5 }, { ...room, teardownMinutes: NaN },
				...[-1, 1.5, Infinity, '0', null, Number.MAX_SAFE_INTEGER + 1].map(refusedOverrides => ({ ...room, refusedOverrides }))
			].map(invalid => ({ resources: [room, invalid] }))
		];
		for (const invalid of malformed) {
			await rerender({ report: invalid as CalResourceBookReport | null });
			expect(screen.getByRole('status')).toBe(status);
			expect(status).toHaveTextContent(/^Booking limits are unavailable\.$/);
			expect(screen.queryByRole('list')).toBeNull();
			expect(screen.queryByRole('button')).toBeNull();
			expect(screen.queryByText('Cedar')).toBeNull();
		}
	});

	it('switches formal copy, units and number grouping without losing focus', async () => {
		render(Panel, { report, onRefresh: vi.fn() });
		const button = screen.getByRole('button');
		button.focus();
		setLocale('de');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'de');
		expect(screen.getByRole('status')).toHaveTextContent('planen Sie');
		expect(screen.getByText('180 Tage')).toBeVisible();
		expect(screen.getByText('1.234')).toBeVisible();
		expect(button).toHaveAccessibleName('Buchungsgrenzen aktualisieren');
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'zh');
		expect(screen.getByRole('status')).toHaveTextContent('请您');
		expect(screen.getByText('15分钟')).toBeVisible();
		expect(screen.getByText('1,234')).toBeVisible();
		expect(button).toHaveAccessibleName('刷新预订限制');
		expect(button).toHaveFocus();
	});
});

describe('Refresh action', () => {
	it('keeps focus and blocks duplicate activations, redacts failures and permits retry', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(task.promise);
		const { rerender } = render(Panel, { report, onRefresh });
		const button = screen.getByRole('button', { name: 'Refresh limits' });
		const status = screen.getByRole('status');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		button.focus();
		button.click();
		button.click();
		await tick();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveFocus();
		expect(status).toHaveTextContent('Refreshing booking limits…');
		await rerender({ onRefresh });
		expect(button).toHaveAttribute('aria-busy', 'true');
		await fireEvent.click(button);
		expect(onRefresh.mock.calls).toEqual([[]]);
		task.reject(new Error('guest@example.org'));
		await Promise.allSettled([task.promise]);
		await tick();
		expect(status).toHaveTextContent('Refresh failed. Please try again.');
		expect(document.body.innerHTML).not.toContain('guest@example.org');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveFocus();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(status).not.toHaveTextContent('failed');
	});

	it.each(['callback', 'report', 'withdrawal'])('fences old requests on %s changes', async change => {
		const old = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const refresh = fromStore(writable(vi.fn().mockReturnValueOnce(old.promise).mockReturnValueOnce(next.promise)));
		const { rerender } = render(Panel, { props: { report, get onRefresh() { return refresh.current; } } });
		await fireEvent.click(screen.getByRole('button'));
		if (change === 'callback') {
			refresh.current = vi.fn(() => next.promise);
			await tick();
		} else if (change === 'withdrawal') {
			await rerender({ report: null });
			await rerender({ report });
		} else {
			await rerender({ report: { resources: [{ ...room, horizonDays: 1 }] } });
			expect(screen.getByText('1 day')).toBeVisible();
		}
		const button = screen.getByRole('button');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		await fireEvent.click(button);
		old.reject(new Error('stale'));
		await Promise.allSettled([old.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(screen.getByRole('status')).toHaveTextContent('Refreshing booking limits…');
		next.resolve();
		await next.promise;
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(screen.getByRole('status')).not.toHaveTextContent('failed');
	});

	it('focuses the heading before a focused action disappears and respects other instances', async () => {
		const onRefresh = vi.fn();
		const first = render(Panel, { props: { report, onRefresh } });
		const heading = screen.getByRole('heading', { level: 2 });
		const button = screen.getByRole('button');
		const connected: boolean[] = [];
		button.addEventListener('blur', () => connected.push(button.isConnected));
		button.focus();
		await first.rerender({ onRefresh: undefined });
		expect(connected).toEqual([true]);
		expect(heading).toHaveFocus();
		await first.rerender({ onRefresh });
		screen.getByRole('button').focus();
		await first.rerender({ report: null });
		expect(heading).toHaveFocus();
		const second = render(Panel, { props: { report, onRefresh } });
		const outside = within(second.container).getByRole('button');
		outside.focus();
		await first.rerender({ report });
		await first.rerender({ report: null });
		expect(outside).toHaveFocus();
		expect(outside).toHaveAccessibleDescription(/Please allow time/);
	});
});

describe('Resource booking panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.resource-book :global(button.sj-btn)';
	const hover = '.resource-book :global(button.sj-btn:not([aria-disabled="true"]):hover)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps long labels and keeps both dimensions of the mobile and coarse pointer target', () => {
		expect(style('.resource-book')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style(button)).toMatchObject({
			height: 'auto', maxWidth: '100%', whiteSpace: 'normal', paddingBlock: 'var(--space-1)'
		});
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
	});

	it('distinguishes enabled hover from disabled and keeps system colors in high contrast', () => {
		expect(style(button, normal)?.borderColor).toBe('var(--text-caption)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		for (const state of ['', ':hover', ':active']) {
			const disabled = '.resource-book :global(button.sj-btn[aria-disabled="true"]' + state + ')';
			expect(style(disabled, normal)).toMatchObject({
				opacity: '0.5', background: 'var(--surface-card)', borderColor: 'var(--border-default)'
			});
			expect(style(disabled, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(disabled, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(disabled, forced)?.borderColor).toMatch(/^GrayText$/i);
		}
		for (const selector of ['.resource-book', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['p::before', '.booking-refused::before']) {
			expect(style(selector)?.verticalAlign).toBe('middle');
			expect(style(selector, forced)?.border).toMatch(/^1px solid CanvasText$/i);
		}
	});

	it('shows visible focus on the button and the programmatically focused heading', () => {
		for (const selector of ['h2:focus', '.resource-book :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)).toMatchObject({
				outline: 'var(--space-0-5) solid Highlight', outlineOffset: 'var(--space-0-5)', boxShadow: 'none'
			});
		}
	});
});
