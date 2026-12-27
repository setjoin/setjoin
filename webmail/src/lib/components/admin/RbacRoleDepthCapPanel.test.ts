import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type RbacRoleDepthCapReport } from './RbacRoleDepthCapPanel.svelte';
import source from './RbacRoleDepthCapPanel.svelte?raw';

const report: RbacRoleDepthCapReport = {
	admittedResolutions: 1234, depthCapDenials: 17, cycleRefusals: 9, sodMixBlocks: 2
};
const empty: RbacRoleDepthCapReport = {
	admittedResolutions: -0, depthCapDenials: 0, cycleRefusals: -0, sodMixBlocks: 0
};
const quiet = 'No blocked role resolutions reported.';
const unavailable = 'Role resolution counts are unavailable. Please try again later.';
const warnings = {
	depthCapDenials: 'Some role hierarchies exceeded the depth limit.',
	cycleRefusals: 'Role resolution stopped at a cycle.',
	sodMixBlocks: 'Separation of duties blocked conflicting role combinations.'
};
const allWarnings = Object.values(warnings).join(' ');

function expectStatus(status: HTMLElement, message: string, warning: boolean) {
	expect(status.textContent?.trim()).toBe(message);
	const dot = status.querySelector('.status-dot');
	expect(dot).toHaveAttribute('aria-hidden', 'true');
	expect(dot?.classList.contains('warning')).toBe(warning);
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('RBAC role hierarchy', () => {
	it('reads only aggregate counts, once each, and never reads role or directory details', () => {
		const sensitive = vi.fn(() => 'private');
		const reads = Object.entries(report).map(([key, n]) => ({ key, get: vi.fn(() => n) }));
		const data = {
			...report,
			get roleName() { return sensitive(); },
			get dn() { return sensitive(); },
			get groupId() { return sensitive(); },
			get email() { return sensitive(); }
		};
		for (const { key, get } of reads) Object.defineProperty(data, key, { get });
		const { container } = render(Panel, { props: { report: data } });
		expect(screen.getByRole('region', { name: 'RBAC role hierarchy' })).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getAllByRole('term').map(node => node.textContent)).toEqual([
			'Successful role resolutions', 'Denials for exceeding the depth limit',
			'Refusals due to role cycles', 'Blocks due to separation of duties'
		]);
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['1,234', '17', '9', '2']);
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expectStatus(status, allWarnings, true);
		for (const { get } of reads) expect(get).toHaveBeenCalledTimes(1);
		expect(sensitive).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private');
	});

	it('normalizes signed zero and describes each warning independently in the live region', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['0', '0', '0', '0']);
		expectStatus(status, quiet, false);
		await rerender({ report: { ...empty, admittedResolutions: 42 } });
		expect(screen.getByText('42')).toBeVisible();
		expectStatus(status, quiet, false);
		for (const [key, message] of Object.entries(warnings)) {
			await rerender({ report: { ...empty, [key]: Number.MAX_SAFE_INTEGER } });
			expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
			expectStatus(status, message, true);
		}
	});

	it('isolates formatted counts and removes controls, bidi marks, line separators and grapheme joiners', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue((n: number) =>
			'\u0000\u0085\u034f\u2066' + n + '\u202e\u2028\u2029\u2069\u034f\u{e0020}');
		const { container } = render(Panel, { props: { report } });
		const counts = container.querySelectorAll('dd > bdi[dir="auto"]');
		expect(Array.from(counts, node => node.textContent)).toEqual(['1234', '17', '9', '2']);
	});

	it('withdraws all counts and refresh for malformed reports and restores them in place', async () => {
		const { rerender, container } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [
			null, undefined, {}, 'private', Object.assign([], report), Object.assign(() => {}, report),
			{ ...report, admittedResolutions: Number.MAX_SAFE_INTEGER + 1 },
			{ ...report, depthCapDenials: '1' }, { ...report, cycleRefusals: Infinity },
			{ ...report, sodMixBlocks: false }, { ...report, admittedResolutions: NaN },
			{ ...report, depthCapDenials: 0.5 }, { ...report, cycleRefusals: null }
		];
		for (const key of Object.keys(report)) {
			const inherited = { ...report };
			Reflect.deleteProperty(inherited, key);
			Object.setPrototypeOf(inherited, report);
			invalid.push(inherited, { ...report, [key]: -1 });
		}
		for (const value of invalid) {
			await rerender({ report: value as RbacRoleDepthCapReport | null });
			expect(screen.getByRole('status')).toBe(status);
			expectStatus(status, unavailable, true);
			expect(container.querySelector('dl, button')).toBeNull();
			expect(container.innerHTML).not.toContain('private');
		}
		await rerender({ report });
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByRole('button')).toBeVisible();
		expect(screen.getByText('1,234')).toBeVisible();
	});

	it.each(Object.keys(report))('fails closed for a throwing %s getter without disclosing the error', key => {
		const get = vi.fn(() => { throw new Error('private'); });
		const throwing = Object.defineProperty({ ...report }, key, { get });
		const { container } = render(Panel, { props: { report: throwing, onRefresh: vi.fn() } });
		expect(get).toHaveBeenCalledTimes(1);
		expectStatus(screen.getByRole('status'), unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
		expect(container.innerHTML).not.toContain('private');
	});

	it.each(Object.keys(report).slice(1))('prevents prototype fallback when an earlier getter deletes %s', key => {
		const fallback = vi.fn(() => 0);
		const data = { ...report };
		Object.setPrototypeOf(data, Object.defineProperty({}, key, { get: fallback }));
		Object.defineProperty(data, 'admittedResolutions', {
			get() {
				Reflect.deleteProperty(data, key);
				return 1;
			}
		});
		const { container } = render(Panel, { props: { report: data, onRefresh: vi.fn() } });
		expect(Object.hasOwn(data, key)).toBe(false);
		expect(fallback).not.toHaveBeenCalled();
		expectStatus(screen.getByRole('status'), unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
	});
});

describe('Refreshing role resolution counts', () => {
	it('announces a refresh failure even when every counter is zero and clears it on retry', async () => {
		const onRefresh = vi.fn().mockRejectedValueOnce(new Error('private')).mockResolvedValueOnce(undefined);
		render(Panel, { props: { report: empty, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		expectStatus(status, quiet, false);
		await fireEvent.click(button);
		expectStatus(status, quiet + ' Could not refresh counts. Please try again.', true);
		await fireEvent.click(button);
		expectStatus(status, quiet + ' Refresh requested.', false);
	});

	it('retains warnings and focus, suppresses duplicate clicks and retries after a private failure', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(pending.promise).mockResolvedValueOnce(undefined);
		const { container } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		const status = screen.getByRole('status');
		expect(button).toHaveAttribute('type', 'button');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		button.focus();
		button.click();
		button.click();
		await tick();
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(onRefresh.mock.contexts[0]).toBeUndefined();
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button.querySelector('.refresh-icon[aria-hidden="true"] .sj-spinner--16')).toBeInTheDocument();
		expect(screen.getByRole('status')).toBe(status);
		expectStatus(status, allWarnings + ' Refreshing counts…', true);
		pending.reject(new Error('private failure'));
		await expect(pending.promise).rejects.toThrow('private failure');
		await tick();
		expectStatus(status, allWarnings + ' Could not refresh counts. Please try again.', true);
		expect(container.innerHTML).not.toContain('private');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button).toHaveFocus();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expectStatus(status, allWarnings + ' Refresh requested.', true);
	});

	it('localizes the same panel, numbers and formal retry guidance after a synchronous throw', async () => {
		const onRefresh = () => { throw new Error('private'); };
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const region = screen.getByRole('region');
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expect(region.innerHTML).not.toContain('private');
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveAccessibleName('RBAC-Rollenhierarchie');
		expect(screen.getByText('Erfolgreiche Rollenauflösungen').nextElementSibling).toHaveTextContent('1.234');
		expect(button).toHaveAccessibleName('Zahlen aktualisieren');
		expectStatus(status, 'Einige Rollenhierarchien überschritten die zulässige Tiefe. ' +
			'Ein Zyklus hat die Rollenauflösung gestoppt. ' +
			'Die Funktionstrennung hat unvereinbare Rollenkombinationen blockiert. ' +
			'Die Aktualisierung ist fehlgeschlagen. Versuchen Sie es erneut.', true);
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveAccessibleName('RBAC 角色层级');
		expect(screen.getByText('角色解析成功次数').nextElementSibling).toHaveTextContent('1,234');
		expect(button).toHaveAccessibleName('刷新统计数据');
		expect(button).toHaveFocus();
		expectStatus(status, '部分角色层级超出了深度上限。检测到循环继承，角色解析已停止。' +
			'职责分离规则已拦截冲突的角色组合。无法刷新统计数据。请您重试。', true);
		await rerender({ report: null });
		expectStatus(status, '暂时无法获取角色解析统计数据。请您稍后再试。', true);
	});

	it.each(['report', 'callback'])('ignores a late response after replacing the %s', async change => {
		const old = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(old.promise).mockReturnValueOnce(next.promise);
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		await rerender(change === 'report' ? { report: empty } : { onRefresh: () => next.promise });
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		if (change === 'report') old.reject(new Error('late'));
		else old.resolve();
		await Promise.allSettled([old.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		const summary = change === 'report' ? quiet : allWarnings;
		expectStatus(status, summary + ' Refreshing counts…', change !== 'report');
		next.resolve();
		await next.promise;
		await tick();
		expectStatus(status, summary + ' Refresh requested.', change !== 'report');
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
		expect(other).toHaveAttribute('aria-describedby', within(second.container).getByRole('status').id);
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

describe('Panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.rbac-role-depth-cap :global(button.sj-btn)';
	const disabled = '.rbac-role-depth-cap :global(button.sj-btn[aria-disabled="true"]';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('allows wrapping, aligns the spinner and preserves mobile and coarse pointer targets', () => {
		expect(style('.rbac-role-depth-cap')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style('.refresh-icon')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({
			height: 'auto', minHeight: 'var(--control-height)', maxWidth: '100%', whiteSpace: 'normal'
		});
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minHeight: 'var(--touch-target-min)', minWidth: 'var(--touch-target-min)'
		});
	});

	it('keeps busy controls opaque and distinct from enabled hover in both color modes', () => {
		const hover = '.rbac-role-depth-cap :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--border-active)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style(disabled + ')')?.cursor).toBe('wait');
		for (const suffix of ['', ':hover', ':active']) {
			const selector = disabled + suffix + ')';
			expect(style(selector, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)',
				color: 'var(--text-secondary)', opacity: '1'
			});
			const system = style(selector, forced);
			expect(system?.background).toMatch(/^ButtonFace$/i);
			expect(system?.color).toMatch(/^GrayText$/i);
			expect(system?.borderColor).toMatch(/^GrayText$/i);
			expect(system?.opacity).toBe('1');
		}
	});

	it('keeps the heading, refresh focus and structural boundaries visible in forced colors', () => {
		for (const selector of ['h2:focus', '.rbac-role-depth-cap :global(button.sj-btn:focus-visible)']) {
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.rbac-role-depth-cap', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});
