import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import Panel, { type DkimSelectorExpiryReport } from './DkimSelectorExpiryPanel.svelte';
import source from './DkimSelectorExpiryPanel.svelte?raw';

const report: DkimSelectorExpiryReport = {
	totalSelectors: 8, expiringSelectors: 3, revokedSelectors: 2, dnsMismatches: 1,
	expiryWindowDays: 30, minRsaBits: 2048, ed25519Bits: 256, ttlSeconds: 3600, overlapSeconds: 604800
};

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('DKIM selector expiry', () => {
	it('pairs aggregate counts with the reported horizon and exact signing policy', async () => {
		const { rerender } = render(Panel, { props: { report } });
		const panel = screen.getByRole('region', { name: 'DKIM selector expiry' });
		expect(panel).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getByRole('heading', { level: 3 })).toHaveTextContent('Key sizes and rotation');
		expect(screen.getAllByRole('term').map(term => term.textContent?.trim())).toEqual([
			'Total selectors', 'Expiring within 30 days', 'Revoked selectors', 'DNS mismatches',
			'Minimum RSA key size (bits)', 'Ed25519 key size (bits)', 'DNS record TTL', 'Rotation overlap'
		]);
		const values = () => screen.getAllByRole('definition').map(dd => dd.textContent);
		expect(values()).toEqual(['8', '3', '2', '1', '2,048', '256', '1 hr', '7 days']);
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('Please review the DNS mismatches. Please rotate expiring selectors.');
		expect(status).toHaveTextContent('Revoked selectors cannot sign mail.');
		await rerender({ report: {
			...report, totalSelectors: 64, expiringSelectors: 63, revokedSelectors: 1, dnsMismatches: 64,
			minRsaBits: 8192, ttlSeconds: 60, overlapSeconds: 61, expiryWindowDays: 1
		} });
		expect(panel).toHaveTextContent('Expiring within 1 day');
		expect(values()).toEqual(['64', '63', '1', '64', '8,192', '256', '1 min', '61 sec']);
		await rerender({ report: { ...report, ttlSeconds: 0x7fff_ffff, overlapSeconds: 0xffff_ffff } });
		expect(values().slice(-2)).toEqual(['2,147,483,647 sec', '4,294,967,295 sec']);
	});

	it('distinguishes empty and clear reports, normalizes negative zero and accepts one TTL of overlap', async () => {
		const empty = {
			...report, totalSelectors: -0, expiringSelectors: -0, revokedSelectors: -0, dnsMismatches: -0,
			ttlSeconds: 1, overlapSeconds: 1
		};
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('No selectors recorded.');
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual([
			'0', '0', '0', '0', '2,048', '256', '1 sec', '1 sec'
		]);
		await rerender({ report: { ...empty, totalSelectors: 1 } });
		expect(status).toHaveTextContent('No upcoming expirations, revocations or DNS mismatches reported.');
	});

	it('isolates numbers and strips controls, bidi marks, line separators and combining grapheme joiners', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => `\u034f\u0000\u0085\u202e${n}\u2028\u2029\u2069\u034f`
		);
		render(Panel, { props: { report } });
		const numbers = screen.getByRole('region').querySelectorAll('bdi[dir="auto"]');
		expect(Array.from(numbers, node => node.textContent)).toEqual([
			'8', '30', '3', '2', '1', '2048', '256', '1', '7'
		]);
	});

	it.each(Object.keys(report))('requires %s to be an own property', field => {
		const inherited = { ...report };
		Object.setPrototypeOf(inherited, report);
		Reflect.deleteProperty(inherited, field);
		render(Panel, { props: { report: inherited, onRefresh: vi.fn() } });
		expect(screen.getByRole('status')).toHaveTextContent('DKIM selector status is unavailable.');
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('withdraws the previous snapshot if a required value cannot be read', async () => {
		const { rerender, container } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const unreadable = Object.defineProperty({ ...report }, 'dnsMismatches', {
			get() { throw new Error('private-error'); }
		});
		await rerender({ report: unreadable });
		expect(screen.getByRole('status')).toHaveTextContent('DKIM selector status is unavailable.');
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(container.innerHTML).not.toContain('private-error');
	});

	it.each([
		null, {}, Object.assign([], report), { ...report, minRsaBits: 2047 }, { ...report, minRsaBits: 8193 },
		{ ...report, ed25519Bits: 255 }, { ...report, ttlSeconds: 0 },
		{ ...report, ttlSeconds: 0x8000_0000, overlapSeconds: 0xffff_ffff },
		{ ...report, overlapSeconds: 3599 }, { ...report, overlapSeconds: 0x1_0000_0000 },
		{ ...report, expiryWindowDays: 0 }, { ...report, expiryWindowDays: Number.MAX_SAFE_INTEGER + 1 },
		{ ...report, totalSelectors: 65 }, { ...report, totalSelectors: 4 }, { ...report, revokedSelectors: 9 },
		{ ...report, dnsMismatches: 9 }, { ...report, expiringSelectors: -1 }, { ...report, revokedSelectors: 0.5 },
		{ ...report, revokedSelectors: NaN }, { ...report, ttlSeconds: Infinity }, { ...report, dnsMismatches: '1' }
	].map(value => ({ value })))('withdraws all data and actions for invalid report %#', async ({ value }) => {
		const { rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		await rerender({ report: value as DkimSelectorExpiryReport | null });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent(/^DKIM selector status is unavailable\. Please try again later\.$/);
		expect(screen.queryByRole('term')).toBeNull();
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ report });
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByText('2,048')).toBeVisible();
	});
});

describe('Scoped refresh', () => {
	it('never reads private metadata, passes no arguments and conceals errors across retries', async () => {
		const readKey = vi.fn(() => 'private-key-marker');
		const extra = Object.defineProperty({
			...report, domain: 'private-domain.invalid', selector: 'private-selector'
		}, 'privateKey', { enumerable: true, get: readKey });
		const onRefresh = vi.fn().mockRejectedValueOnce(new Error('private-failure')).mockResolvedValueOnce(undefined);
		const { container } = render(Panel, { props: { report: extra, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh status' });
		expect(button).toHaveAttribute('type', 'button');
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		expect(container.innerHTML).not.toContain('private-');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(screen.getByRole('status')).toHaveTextContent('Could not refresh the status. Please try again.');
		expect(container.innerHTML).not.toContain('private-');
		await fireEvent.click(button);
		expect(screen.getByRole('status')).toHaveTextContent('Refresh requested.');
		expect(screen.getByRole('status')).toHaveTextContent('Please review the DNS mismatches.');
		expect(readKey).not.toHaveBeenCalled();
	});

	it('translates numbers, units and formal recovery guidance without remounting', async () => {
		const onRefresh = () => { throw new Error('hidden'); };
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const panel = screen.getByRole('region');
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		setLocale('de');
		await tick();
		expect(panel).toHaveAttribute('lang', 'de');
		expect(panel).toHaveTextContent('2.048');
		expect(panel).toHaveTextContent('1 Std.');
		expect(button).toHaveAccessibleName('Status aktualisieren');
		expect(status).toHaveTextContent('Der Status konnte nicht aktualisiert werden. Versuchen Sie es erneut.');
		setLocale('zh');
		await tick();
		expect(panel).toHaveAttribute('lang', 'zh');
		expect(panel).toHaveTextContent('即将到期的选择器（30天内）');
		expect(panel).toHaveTextContent('2,048');
		expect(panel).toHaveTextContent('7天');
		expect(button).toHaveAccessibleName('刷新状态');
		expect(button).toHaveFocus();
		expect(status).toHaveTextContent('无法刷新状态。请您重试。请您检查不匹配的 DNS 记录。');
		await rerender({ report: null });
		expect(status).toHaveTextContent('DKIM 选择器状态暂不可用。请您稍后再试。');
	});

	it('preserves focus, rejects repeat clicks and ignores a late failure after report replacement', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn(() => pending.promise);
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		button.click();
		button.click();
		await tick();
		expect(onRefresh).toHaveBeenCalledTimes(1);
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button.querySelector('[aria-hidden="true"] .sj-spinner--16')).toBeInTheDocument();
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Refreshing status…');
		await rerender({ report: { ...report, totalSelectors: 12 } });
		pending.reject(new Error('stale'));
		await Promise.allSettled([pending.promise]);
		await tick();
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(status).not.toHaveTextContent(/refresh/i);
		expect(screen.getByText('12')).toBeVisible();
	});

	it('ignores an earlier completion after the same callback is reinstated', async () => {
		const stale = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(stale.promise).mockReturnValueOnce(next.promise);
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		await fireEvent.click(screen.getByRole('button'));
		await rerender({ onRefresh: undefined });
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ onRefresh });
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		stale.resolve();
		await stale.promise;
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(screen.getByRole('status')).toHaveTextContent('Refreshing status…');
		next.resolve();
		await next.promise;
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent('Refresh requested.');
	});

	it.each(['report', 'callback'])('moves focus before disconnect on %s withdrawal only in the owning panel', async change => {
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

describe('DKIM panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const button = '.dkim-expiry :global(button.sj-btn)';
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps long labels and keeps the spinner inline and touch targets at least 44 by 44', () => {
		expect(style('.dkim-expiry')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style('.refresh-icon')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({ height: 'auto', maxWidth: '100%', whiteSpace: 'normal' });
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
	});

	it('preserves disabled contrast on hover and press in both color modes', () => {
		const hover = '.dkim-expiry :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.dkim-expiry :global(button.sj-btn[aria-disabled="true"])')?.cursor).toBe('wait');
		for (const state of ['', ':hover', ':active']) {
			const selector = `.dkim-expiry :global(button.sj-btn[aria-disabled="true"]${state})`;
			expect(style(selector, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)', color: 'var(--text-secondary)'
			});
			expect(style(selector, normal)?.opacity).toBe('');
			expect(style(selector, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(selector, forced)?.opacity).toBe('1');
			expect(style(selector, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(selector, forced)?.borderColor).toMatch(/^GrayText$/i);
		}
	});

	it('keeps keyboard and programmatic focus visible with system colors', () => {
		for (const selector of ['h2:focus', '.dkim-expiry :global(button.sj-btn:focus-visible)']) {
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)).toMatchObject({
				outline: 'var(--space-0-5) solid Highlight', outlineOffset: 'var(--space-0-5)', boxShadow: 'none'
			});
		}
		expect(style(button, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		expect(style('.dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});
