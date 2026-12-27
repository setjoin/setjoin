import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { setLocale } from '$lib/i18n';
import Panel, { type AdminApiIpAllowReport } from './AdminApiIpAllowPanel.svelte';
import source from './AdminApiIpAllowPanel.svelte?raw';

const report: AdminApiIpAllowReport = {
	admittedCalls: 1234, nonCanonicalDenials: 17, broadCidrRefusals: 9, selfLockoutShields: 3
};
const quiet: AdminApiIpAllowReport = {
	admittedCalls: 0, nonCanonicalDenials: 0, broadCidrRefusals: 0, selfLockoutShields: 0
};
const nonCanonical = 'The allowlist rejected non-canonical entries.';
const broad = 'The allowlist rejected CIDR ranges that were too broad.';
const lockout = 'The guard prevented administrators from locking themselves out.';
const allWarnings = [nonCanonical, broad, lockout].join(' ');
const noWarnings = 'No rejections or self-lockout risks reported.';
const unavailable = 'Allowlist counts are unavailable. Please try again later.';

function expectStatus(status: HTMLElement, text: string, warning: boolean) {
	expect(screen.getByRole('status')).toBe(status);
	expect(status.textContent).toBe(text);
	const dot = status.querySelector('.status-dot');
	expect(dot).toHaveAttribute('aria-hidden', 'true');
	expect(dot?.classList.contains('warning')).toBe(warning);
}

function expectUnavailable(status: HTMLElement) {
	expectStatus(status, unavailable, true);
	expect(screen.queryByRole('definition')).toBeNull();
	expect(screen.queryByRole('button')).toBeNull();
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('Admin API CIDR allowlist', () => {
	it('reads only the four counters once without enumerating network, policy or actor data', () => {
		const readPrivate = vi.fn(() => { throw new Error('private detail'); });
		const input = { ...report };
		for (const key of ['ip', 'cidr', 'policyId', 'actorEmail']) {
			Object.defineProperty(input, key, { enumerable: true, get: readPrivate });
		}
		const reads: string[] = [];
		const guarded = new Proxy(input, {
			ownKeys() { throw new Error('private detail'); },
			get(target, key, receiver) {
				if (typeof key === 'string' && Object.hasOwn(report, key)) reads.push(key);
				return Reflect.get(target, key, receiver);
			}
		});
		const { container } = render(Panel, { props: { report: guarded } });
		const region = screen.getByRole('region', { name: 'Admin API CIDR allowlist' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getAllByRole('term').map(node => node.textContent)).toEqual([
			'Admitted calls', 'Non-canonical entries denied',
			'Overly broad CIDR ranges refused', 'Self-lockouts prevented'
		]);
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['1,234', '17', '9', '3']);
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('dl')).toBeNull();
		expectStatus(status, allWarnings, true);
		expect(reads).toEqual(Object.keys(report));
		expect(readPrivate).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toMatch(/private detail|actorEmail|policyId|cidr/);
	});

	it('names each combination of denials, refusals and shields without warning on admitted calls', async () => {
		const { rerender } = render(Panel, { props: { report: quiet } });
		const status = screen.getByRole('status');
		expectStatus(status, noWarnings, false);
		const cases = [
			[0, 0, 0, noWarnings],
			[1, 0, 0, nonCanonical],
			[0, 1, 0, broad],
			[0, 0, 1, lockout],
			[1, 1, 0, nonCanonical + ' ' + broad],
			[1, 0, 1, nonCanonical + ' ' + lockout],
			[0, 1, 1, broad + ' ' + lockout],
			[1, 1, 1, allWarnings]
		] as const;
		for (const [nonCanonicalDenials, broadCidrRefusals, selfLockoutShields, text] of cases) {
			await rerender({ report: { ...report, nonCanonicalDenials, broadCidrRefusals, selfLockoutShields } });
			expectStatus(status, text, text !== noWarnings);
		}
		await rerender({ report: { ...quiet, admittedCalls: Number.MAX_SAFE_INTEGER } });
		expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		expectStatus(status, noWarnings, false);
	});

	it('isolates formatted counts, normalizes signed zero and removes controls, bidi marks, separators and joiners', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue((n: number) =>
			'\u0000\u0085\u2066\u034f' + (Object.is(n, -0) ? '-0' : String(n)) + '\u202e\u2028\u2029\u2069\u034f');
		render(Panel, { props: { report: { ...report, admittedCalls: -0 } } });
		const counts = screen.getByRole('region').querySelectorAll('dd bdi[dir="auto"]');
		expect(Array.from(counts, node => node.textContent)).toEqual(['0', '17', '9', '3']);
	});

	it.each(Object.keys(report))('rejects inherited or unreadable %s without rendering partial counts', async key => {
		const inherited = { ...report };
		Object.setPrototypeOf(inherited, report);
		Reflect.deleteProperty(inherited, key);
		const { container, rerender } = render(Panel, { props: { report: inherited, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expectUnavailable(status);

		await rerender({ report });
		expect(screen.getByRole('button')).toBeVisible();
		const get = vi.fn(() => { throw new Error('private'); });
		await rerender({ report: Object.defineProperty({ ...report }, key, { get }) });
		expect(get).toHaveBeenCalledTimes(1);
		expectUnavailable(status);
		expect(container.innerHTML).not.toContain('private');
	});

	it.each(Object.keys(report).slice(1))('blocks prototype fallback when the preceding getter deletes %s', key => {
		const inherited = vi.fn(() => 42);
		const keys = Object.keys(report);
		const preceding = keys[keys.indexOf(key) - 1];
		const changing = { ...report };
		Object.defineProperty(changing, preceding, {
			get() {
				Reflect.deleteProperty(changing, key);
				return 1;
			}
		});
		Object.setPrototypeOf(changing, Object.defineProperty({}, key, { get: inherited }));
		render(Panel, { props: { report: changing, onRefresh: vi.fn() } });
		expectUnavailable(screen.getByRole('status'));
		expect(Object.hasOwn(changing, key)).toBe(false);
		expect(inherited).not.toHaveBeenCalled();
	});

	it.each([
		null, {}, Object.assign([], report), { ...report, admittedCalls: '1' },
		new Proxy(report, { getOwnPropertyDescriptor() { throw new Error('private detail'); } }),
		{ ...report, nonCanonicalDenials: NaN }, { ...report, broadCidrRefusals: Infinity },
		{ ...report, selfLockoutShields: -1 }, { ...report, admittedCalls: 0.5 },
		{ ...report, nonCanonicalDenials: Number.MAX_SAFE_INTEGER + 1 },
		{ ...report, broadCidrRefusals: null }, { ...report, selfLockoutShields: false }
	].map(value => ({ value })))('withdraws all counts and actions for invalid snapshot %#', async ({ value }) => {
		const { rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		await rerender({ report: value as AdminApiIpAllowReport | null });
		expectUnavailable(status);
		await rerender({ report });
		expectStatus(status, allWarnings, true);
		expect(screen.getByRole('button')).toBeVisible();
		expect(screen.getByText('1,234')).toBeVisible();
	});

	it('switches grouping, warnings and formal retry guidance in place after synchronous failure', async () => {
		const onRefresh = () => { throw new Error('private detail'); };
		const { container, rerender } = render(Panel, { props: { report, onRefresh } });
		const region = screen.getByRole('region');
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expect(container.innerHTML).not.toContain('private detail');
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveAccessibleName('CIDR-Zulassungsliste für die Admin-API');
		expect(region).toHaveTextContent('1.234');
		expect(button).toHaveAccessibleName('Statistik aktualisieren');
		expectStatus(status, 'Die Zulassungsliste hat nicht kanonische Einträge abgelehnt. ' +
			'Die Zulassungsliste hat zu große CIDR-Bereiche abgelehnt. ' +
			'Der Schutz hat verhindert, dass sich Administratoren selbst aussperren. ' +
			'Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.', true);
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveAccessibleName('管理 API 的 CIDR 允许列表');
		expect(region).toHaveTextContent('1,234');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(button).toHaveFocus();
		expectStatus(status, '允许列表已拒绝格式不规范的条目。允许列表已拒绝范围过大的 CIDR 网段。' +
			'系统已阻止会导致管理员失去自身访问权限的更改。无法刷新统计数据。请您重试。', true);
		await rerender({ report: null });
		expectStatus(status, '暂时无法获取允许列表统计数据。请您稍后再试。', true);
	});
});

describe('Admin API allowlist refresh', () => {
	it('prevents duplicate requests without dropping focus or hiding warnings, redacts failures and allows retry', async () => {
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
		expect(icon?.parentElement).toHaveAttribute('aria-hidden', 'true');
		button.focus();
		button.click();
		button.click();
		await tick();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(onRefresh.mock.contexts).toEqual([undefined]);
		expect(button).toHaveFocus();
		expect(button).not.toBeDisabled();
		expect(button.querySelector('.refresh-icon[aria-hidden="true"] .sj-spinner--16')).toBeInTheDocument();
		expect(screen.getByRole('status')).toBe(status);
		expect(button).toHaveAccessibleName('Refresh counts');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expectStatus(status, allWarnings + ' Refreshing counts…', true);
		pending.reject(new Error('private'));
		await waitFor(() => expectStatus(status, allWarnings + ' Could not refresh the counts. Please try again.', true));
		expect(container.innerHTML).not.toContain('private');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expectStatus(status, allWarnings + ' Refresh requested.', true);
		expect(button).toHaveFocus();
	});

	it('announces a refresh failure even without any guard events and clears it on retry', async () => {
		const onRefresh = vi.fn().mockRejectedValueOnce(new Error('private')).mockResolvedValueOnce(undefined);
		render(Panel, { props: { report: quiet, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		expectStatus(status, noWarnings + ' Could not refresh the counts. Please try again.', true);
		await fireEvent.click(button);
		expectStatus(status, noWarnings + ' Refresh requested.', false);
	});

	it('retires pending feedback when the parent replaces the report', async () => {
		const pending = Promise.withResolvers<void>();
		const { rerender } = render(Panel, { props: { report, onRefresh: () => pending.promise } });
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		await rerender({ report: quiet });
		pending.reject(new Error('stale'));
		await expect(pending.promise).rejects.toThrow('stale');
		await tick();
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-busy', 'false');
		expectStatus(screen.getByRole('status'), noWarnings, false);
	});

	it('withdraws a pending action when a counter becomes unreadable and ignores late success', async () => {
		const pending = Promise.withResolvers<void>();
		const { rerender } = render(Panel, { props: { report: quiet, onRefresh: () => pending.promise } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expectStatus(status, noWarnings + ' Refreshing counts…', false);

		await rerender({ report: {
			...quiet,
			get selfLockoutShields(): number { throw new Error('private detail'); }
		} });
		expectUnavailable(status);
		expect(screen.getByRole('heading', { level: 2 })).toHaveFocus();
		pending.resolve();
		await pending.promise;
		await tick();
		expectUnavailable(status);
		await rerender({ report });
		expectStatus(status, allWarnings, true);
		expect(screen.getByRole('button')).toHaveAttribute('aria-busy', 'false');
	});

	it.each(['resolve', 'reject'] as const)('ignores a stale %s after the original callback returns', async settle => {
		const stale = Promise.withResolvers<void>();
		const current = Promise.withResolvers<void>();
		const original = vi.fn().mockReturnValueOnce(stale.promise).mockReturnValueOnce(current.promise);
		const callback = fromStore(writable<() => Promise<void>>(original));
		render(Panel, { props: { report, get onRefresh() { return callback.current; } } });
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		callback.current = () => Promise.resolve();
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'false');
		callback.current = original;
		await tick();
		await fireEvent.click(button);
		stale[settle]();
		await Promise.allSettled([stale.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expectStatus(screen.getByRole('status'), allWarnings + ' Refreshing counts…', true);
		current.resolve();
		await waitFor(() => expectStatus(screen.getByRole('status'), allWarnings + ' Refresh requested.', true));
	});

	it.each(['report', 'callback', 'invalid callback'])('moves focus before disconnect on %s withdrawal only in the focused panel', async change => {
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
		if (change === 'report') await first.rerender({ report: null });
		else if (change === 'callback') await first.rerender({ onRefresh: undefined });
		else await first.rerender({ onRefresh: true as unknown as () => void });
		expect(blur).toHaveReturnedWith(true);
		expect(heading).toHaveFocus();
		expect(button).not.toBeInTheDocument();
		expect(status.textContent).toBe(change === 'report' ? unavailable : allWarnings);
		expect(other).toHaveAttribute('aria-describedby', within(second.container).getByRole('status').id);
		other.focus();
		await first.rerender(props);
		await first.rerender({ report: null });
		expect(other).toHaveFocus();
		expect(panel.getByRole('status')).toBe(status);
	});
});

describe('Admin API allowlist panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const button = '.admin-api-ip-allow :global(button.sj-btn)';
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels and provides a 44 by 44 target on coarse pointers and narrow screens', () => {
		expect(style('.refresh-icon')?.display).toBe('inline-flex');
		expect(style('.admin-api-ip-allow')?.minWidth).toMatch(/^0(?:px)?$/);
		expect(style('.admin-api-ip-allow')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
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
		const hover = '.admin-api-ip-allow :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--text-caption)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.admin-api-ip-allow :global(button.sj-btn[aria-disabled="true"])')).toMatchObject({ cursor: 'wait' });
		for (const state of ['', ':hover', ':active']) {
			const selector = '.admin-api-ip-allow :global(button.sj-btn[aria-disabled="true"]' + state + ')';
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
		for (const selector of ['h2:focus', '.admin-api-ip-allow :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.admin-api-ip-allow', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});
