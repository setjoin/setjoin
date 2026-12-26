import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type IpGeoFenceReport } from './IpGeoFenceStatusPanel.svelte';
import source from './IpGeoFenceStatusPanel.svelte?raw';

const report: IpGeoFenceReport = {
	cidrDenyHits: 1234, proxyBlocks: 23, torBlocks: 17, impossibleTravelAlerts: 4,
	rulesUsed: 5, ruleCap: 8
};

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('IP and location access counts', () => {
	it('projects only aggregate counts and keeps alerts separate from denials', () => {
		const data = {
			...report, ip: 'private-ip', cidr: 'private-range', location: 'private-place',
			email: 'private-user', tenantId: 873629,
			get details() { throw new Error('Unexpected detail lookup'); }
		};
		const { container } = render(Panel, { props: { report: data } });
		const region = screen.getByRole('region', { name: 'Conditional access by IP and location' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(region).toHaveAttribute('aria-labelledby', screen.getByRole('heading', { level: 2 }).id);
		expect(screen.getAllByRole('term').map(el => el.textContent)).toEqual([
			'Explicit CIDR deny hits', 'Proxy blocks', 'Tor blocks', 'Impossible travel alerts', 'Rules used / limit'
		]);
		expect(screen.getAllByRole('definition').map(el => el.textContent)).toEqual([
			'1,234', '23', '17', '4', '5 / 8', '62.5%'
		]);
		expect(container.querySelectorAll('bdi[dir="auto"]')).toHaveLength(7);
		expect(container.innerHTML).not.toMatch(/private|873,?629|@/);
		expect(screen.queryByRole('button')).toBeNull();
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent(/^Review the impossible travel alerts\.$/);
		expect(status.querySelector('dl, bdi')).toBeNull();
	});

	it('distinguishes zero, very low usage, one remaining slot and a full cap', async () => {
		const zero = {
			cidrDenyHits: -0, proxyBlocks: -0, torBlocks: -0, impossibleTravelAlerts: -0,
			rulesUsed: -0, ruleCap: 1
		};
		const { rerender } = render(Panel, { props: { report: zero } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent(/^No impossible travel alerts\.$/);
		expect(screen.getAllByRole('definition').map(el => el.textContent)).toEqual([
			'0', '0', '0', '0', '0 / 1', '0%'
		]);
		const ruleCap = Number.MAX_SAFE_INTEGER;
		await rerender({ report: { ...report, rulesUsed: 1, ruleCap } });
		expect(screen.getByText('<0.1%')).toBeVisible();
		await rerender({ report: { ...report, rulesUsed: ruleCap - 1, ruleCap } });
		expect(screen.getByText('99.9%')).toBeVisible();
		expect(status).not.toHaveTextContent('Rule limit reached.');
		await rerender({ report: { ...report, rulesUsed: ruleCap, ruleCap } });
		expect(screen.getByText('100%')).toBeVisible();
		expect(status).toHaveTextContent('Review the impossible travel alerts. Rule limit reached.');
		expect(screen.getByRole('status')).toBe(status);
	});

	it('withdraws the entire snapshot and action for missing, inherited or invalid fields', async () => {
		const onRefresh = vi.fn();
		const { container, rerender } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [
			null, {}, Object.assign([], report), Object.create(report), 'private',
			{ ...report, rulesUsed: 0, ruleCap: 0 }, { ...report, rulesUsed: 9 },
			{ ...report, get cidrDenyHits() { throw new Error('private'); } }
		];
		for (const key of Object.keys(report)) {
			const inherited = { ...report };
			Reflect.deleteProperty(inherited, key);
			Object.setPrototypeOf(inherited, report);
			invalid.push(inherited);
			for (const bad of [null, undefined, false, '1', 'private', -1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1]) {
				invalid.push({ ...report, [key]: bad });
			}
		}
		for (const value of invalid) {
			await rerender({ report: value as IpGeoFenceReport | null });
			expect(screen.getByRole('status')).toBe(status);
			expect(status).toHaveTextContent(/^Conditional access counts are unavailable\.$/);
			expect(container.querySelector('button, dl, bdi')).toBeNull();
			expect(container.innerHTML).not.toContain('private');
		}
		await rerender({ report, onRefresh: true as unknown as () => void });
		expect(screen.getByText('1,234')).toBeVisible();
		expect(screen.queryByRole('button')).toBeNull();
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it('strips control, formatting, separator and grapheme joiner characters from all numbers', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			() => '\u0000\u0085\u202e1\u034f2\u2028\u2029\u2069\ufeff\u200b\u034f'
		);
		const { container } = render(Panel, { props: { report } });
		expect(Array.from(container.querySelectorAll('bdi[dir="auto"]'), el => el.textContent)).toEqual(Array(7).fill('12'));
	});

	it('updates numbers and formal guidance in place, including after a synchronous error', async () => {
		const onRefresh = () => { throw new Error('private'); };
		const { container } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expect(status).toHaveTextContent('alerts. Could not refresh the status. Please try again.');
		expect(container.innerHTML).not.toContain('private');
		setLocale('de');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'de');
		expect(screen.getByText('1.234')).toBeVisible();
		expect(screen.getByText('62,5 %')).toBeVisible();
		expect(status).toHaveTextContent('Prüfen Sie die Warnungen vor unmöglichen Reisen. Der Status');
		expect(status).toHaveTextContent('Versuchen Sie es erneut.');
		expect(button).toHaveAccessibleName('Status aktualisieren');
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'zh');
		expect(screen.getByText('1,234')).toBeVisible();
		expect(status).toHaveTextContent('请您查看不可能的行程警报。无法刷新状态。请您重试。');
		expect(screen.getByRole('status')).toBe(status);
		expect(button).toHaveAccessibleName('刷新状态');
		expect(button).toHaveFocus();
	});
});

describe('Refresh status', () => {
	it('guards duplicate activation, announces progress once, redacts failures and permits retry', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => Promise<void>>().mockReturnValueOnce(task.promise).mockResolvedValue(undefined);
		const { container } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button', { name: 'Refresh status' });
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		button.focus();
		button.click();
		button.click();
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveFocus();
		expect(button.querySelector('.sj-spinner--16')?.parentElement).toHaveAttribute('aria-hidden', 'true');
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('alerts. Refreshing status…');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		task.reject(new Error('private'));
		await expect(task.promise).rejects.toThrow('private');
		await tick();
		expect(status).toHaveTextContent('Please try again.');
		expect(container.innerHTML).not.toContain('private');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(status).toHaveTextContent('alerts. Refresh complete.');
		expect(button).toHaveFocus();
	});

	it.each(['report', 'callback', 'withdrawal'])('ignores stale completion after %s changes', async change => {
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
		if (change === 'callback') {
			old.resolve();
			await old.promise;
		} else {
			old.reject(new Error('obsolete'));
			await expect(old.promise).rejects.toThrow('obsolete');
		}
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(screen.getByRole('status')).toHaveTextContent('Refreshing status…');
		next.resolve();
		await next.promise;
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent('Refresh complete.');
	});

	it.each(['report', 'callback'])('blurs while connected on %s loss and only moves local focus', async loss => {
		const props = { report, onRefresh: vi.fn() };
		const first = render(Panel, { props });
		const panel = within(first.container);
		const other = within(render(Panel, { props }).container);
		const button = panel.getByRole('button');
		const heading = panel.getByRole('heading');
		const connected: boolean[] = [];
		button.addEventListener('blur', () => connected.push(button.isConnected));
		button.focus();
		await first.rerender(loss === 'report' ? { report: null } : { onRefresh: undefined });
		expect(connected).toEqual([true]);
		expect(button.isConnected).toBe(false);
		expect(heading).toHaveFocus();
		await first.rerender(props);
		const outside = other.getByRole('button');
		outside.focus();
		await first.rerender({ report: null });
		expect(outside).toHaveFocus();
		expect(outside).toHaveAttribute('aria-describedby', other.getByRole('status').id);
		expect(panel.getByRole('status').id).not.toBe(other.getByRole('status').id);
	});
});

describe('IP and location panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.ip-geo-fence :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps narrow content and preserves touch targets and inline spinner alignment', () => {
		expect(style('.ip-geo-fence')).toMatchObject({ minWidth: '0px', gridTemplateColumns: 'minmax(0, 1fr)' });
		expect(style('.refresh-spinner')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({ height: 'auto', whiteSpace: 'normal', maxWidth: '100%' });
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		const hover = '.ip-geo-fence :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
	});

	it('preserves focus and boundaries in both color modes', () => {
		for (const selector of ['h2:focus', '.ip-geo-fence :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)).toMatchObject({
				outline: 'var(--space-0-5) solid Highlight', outlineOffset: 'var(--space-0-5)', boxShadow: 'none'
			});
		}
		for (const selector of ['.ip-geo-fence', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		}
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});

	it('keeps a wait cursor and a contrasting disabled border through hover and active states', () => {
		expect(style('.ip-geo-fence :global(button.sj-btn[aria-disabled="true"])')?.cursor).toBe('wait');
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.ip-geo-fence :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
			expect(style(disabled, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)',
				color: 'var(--text-secondary)', opacity: ''
			});
			expect(style(disabled, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(disabled, forced)?.opacity).toBe('1');
			expect(style(disabled, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(disabled, forced)?.borderColor).toMatch(/^GrayText$/i);
		}
	});
});
