import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type AuthzPermWildcardBanReport } from './AuthzPermWildcardBanPanel.svelte';
import source from './AuthzPermWildcardBanPanel.svelte?raw';

const report: AuthzPermWildcardBanReport = {
	catalogGrantsAdmitted: 1234, wildcardDenials: 7, unknownKeyBlocks: 3, compromisedRoleLatches: 2
};
const empty: AuthzPermWildcardBanReport = {
	catalogGrantsAdmitted: -0, wildcardDenials: 0, unknownKeyBlocks: -0, compromisedRoleLatches: 0
};

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

const wildcard = 'Grants with wildcard permissions were denied.';
const unknownKey = 'Unknown permission keys blocked some grants.';
const compromised = 'Compromised roles remain locked.';
const combined = [wildcard, unknownKey, compromised].join(' ');
const unavailable = 'Permission counts are unavailable. Please try again later.';
const clear = 'No denials, blocks or role locks reported.';
const failed = 'Could not refresh the counts. Please try again.';

describe('Wildcard ban for RBAC permissions', () => {
	it('reads just the four counters once and never exposes private fields', async () => {
		const privateField = vi.fn(() => 'private-value');
		const read = vi.fn((key: keyof AuthzPermWildcardBanReport) => report[key]);
		const data = {
			get catalogGrantsAdmitted() { return read('catalogGrantsAdmitted'); },
			get wildcardDenials() { return read('wildcardDenials'); },
			get unknownKeyBlocks() { return read('unknownKeyBlocks'); },
			get compromisedRoleLatches() { return read('compromisedRoleLatches'); },
			get roleName() { return privateField(); },
			get user() { return privateField(); },
			get permissionKey() { return privateField(); },
			get roleId() { return privateField(); }
		};
		const { container } = render(Panel, { props: { report: data } });
		const region = screen.getByRole('region', { name: 'Wildcard ban for RBAC permissions' });
		expect(region).toHaveAttribute('lang', 'en');
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('.dot')).toHaveAttribute('aria-hidden', 'true');
		expect(status.textContent?.trim()).toBe(combined);
		expect(status).toHaveClass('critical');
		expect(status.querySelector('dl')).toBeNull();
		expect(status.querySelector('bdi')).toBeNull();
		expect(screen.getAllByRole('term').map(term => term.textContent)).toEqual([
			'Catalog grants admitted', 'Wildcard denials', 'Blocks for unknown permission keys', 'Locks on compromised roles'
		]);
		expect(screen.getAllByRole('definition').map(dd => dd.querySelector('bdi[dir="auto"]')?.textContent))
			.toEqual(['1,234', '7', '3', '2']);
		expect(screen.queryByRole('button')).toBeNull();
		setLocale('de');
		await tick();
		expect(read.mock.calls).toEqual(Object.keys(report).map(key => [key]));
		expect(privateField).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private-value');
	});

	it('names each denial, block and lock alone and in combination in the same live region', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expect(status.textContent?.trim()).toBe('No permission grants or restrictions reported.');
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0']);
		const admitted = { ...empty, catalogGrantsAdmitted: Number.MAX_SAFE_INTEGER };
		await rerender({ report: admitted });
		expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		expect(status.textContent?.trim()).toBe(clear);
		expect(status).not.toHaveClass('warning');
		expect(status).not.toHaveClass('critical');
		for (const [data, tone, message] of [
			[{ ...admitted, wildcardDenials: 1 }, 'warning', wildcard],
			[{ ...admitted, unknownKeyBlocks: 1 }, 'warning', unknownKey],
			[{ ...empty, compromisedRoleLatches: 1 }, 'critical', compromised],
			[{ ...empty, wildcardDenials: 1, unknownKeyBlocks: 1 }, 'warning', wildcard + ' ' + unknownKey],
			[{ ...empty, wildcardDenials: 1, compromisedRoleLatches: 1 }, 'critical', wildcard + ' ' + compromised],
			[{ ...empty, unknownKeyBlocks: 1, compromisedRoleLatches: 1 }, 'critical', unknownKey + ' ' + compromised],
			[report, 'critical', combined]
		] as const) {
			await rerender({ report: data });
			expect(screen.getByRole('status')).toBe(status);
			expect(status).toHaveClass(tone);
			expect(status).not.toHaveClass(tone === 'critical' ? 'warning' : 'critical');
			expect(status.textContent?.trim()).toBe(message);
		}
	});

	it.each([
		['controls, bidi marks and line separators', '\u0000\u000c\u0085\u2066\u200b\u2028\u2029\u2069\ufeff'],
		['combining grapheme joiners', '\u034f'],
		['Hangul fillers', '\u115f\u1160\u3164\uffa0'],
		['variation selectors', '\u180b\u180d\u180f\ufe00\ufe0f\u{e0100}\u{e01ef}'],
		['Zs space separators', ' \u00a0\u1680\u2000\u2007\u200a\u202f\u205f\u3000']
	])('strips %s without changing digits or punctuation', (_, marks) => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			() => marks + '1,' + marks + '234' + marks
		);
		render(Panel, { props: { report } });
		for (const value of screen.getAllByRole('definition')) {
			expect(value.textContent).toBe('1,234');
		}
	});

	it('withdraws counts and refresh together on incomplete or invalid data and recovers on replacement', async () => {
		const onRefresh = vi.fn();
		const { rerender, container } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		for (const invalid of [
			null, undefined, {}, Object.assign([], report), Object.assign(() => {}, report),
			{ ...report, catalogGrantsAdmitted: -1 }, { ...report, wildcardDenials: 1.25 },
			{ ...report, unknownKeyBlocks: Infinity }, { ...report, compromisedRoleLatches: NaN },
			{ ...report, wildcardDenials: Number.MAX_SAFE_INTEGER + 1 }, { ...report, unknownKeyBlocks: '0' },
			{ ...report, compromisedRoleLatches: false }, { ...report, catalogGrantsAdmitted: 'private-value' }
		]) {
			await rerender({ report: invalid as AuthzPermWildcardBanReport | null });
			expect(status).toHaveClass('warning');
			expect(status.textContent?.trim()).toBe(unavailable);
			expect(screen.queryByRole('definition')).toBeNull();
			expect(screen.queryByRole('button')).toBeNull();
			expect(container.innerHTML).not.toContain('private-value');
		}
		await rerender({ report });
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByRole('button')).toHaveAttribute('aria-describedby', status.id);
		expect(screen.getByText('1,234')).toBeVisible();
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it.each(Object.keys(report))('fails closed for inherited or throwing %s', async field => {
		const inherited = { ...report };
		Object.setPrototypeOf(inherited, report);
		Reflect.deleteProperty(inherited, field);
		const { rerender, container } = render(Panel, { props: { report: inherited, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expect(status.textContent?.trim()).toBe(unavailable);
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ report });
		const throwing = Object.defineProperty({ ...report }, field, {
			get() { throw new Error('private-value'); }
		});
		await rerender({ report: throwing });
		expect(status.textContent?.trim()).toBe(unavailable);
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(container.innerHTML).not.toContain('private-value');
	});

	it('withdraws the report if the ownership check throws', () => {
		const input = new Proxy(report, {
			getOwnPropertyDescriptor() { throw new Error('private-descriptor'); }
		});
		const { container } = render(Panel, { props: { report: input, onRefresh: vi.fn() } });
		expect(screen.getByRole('status').textContent?.trim()).toBe(unavailable);
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(container.innerHTML).not.toContain('private-descriptor');
	});

	const fields = Object.keys(report);
	const pairs = fields.flatMap((earlier, index) =>
		fields.slice(index + 1).map(later => ({ earlier, later }))
	);
	it.each(pairs)('never reads the prototype when $earlier deletes $later', ({ earlier, later }) => {
		const fallback = vi.fn(() => 99);
		const data = { ...report };
		Object.setPrototypeOf(data, Object.defineProperty({}, later, { get: fallback }));
		Object.defineProperty(data, earlier, {
			get() {
				Reflect.deleteProperty(data, later);
				return 1;
			}
		});
		render(Panel, { props: { report: data, onRefresh: vi.fn() } });
		expect(Object.hasOwn(data, later)).toBe(false);
		expect(fallback).not.toHaveBeenCalled();
		expect(screen.getByRole('status').textContent?.trim()).toBe(unavailable);
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});
});

describe('Refresh counts', () => {
	it('keeps all three warnings and focus, blocks repeat clicks, redacts errors and allows retry', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(task.promise).mockResolvedValueOnce('private-result');
		const { container } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		button.focus();
		button.click();
		button.click();
		await tick();
		await fireEvent.click(button);
		expect(onRefresh.mock.calls).toEqual([[]]);
		expect(onRefresh.mock.contexts).toEqual([undefined]);
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAccessibleDescription(combined + ' Refreshing counts…');
		expect(status.textContent?.trim()).toBe(combined + ' Refreshing counts…');
		expect(button.querySelector('.sj-spinner--16')?.parentElement).toHaveAttribute('aria-hidden', 'true');
		expect(screen.getByRole('status')).toBe(status);
		task.reject(new Error('private-value'));
		await waitFor(() => expect(button).toHaveAttribute('aria-busy', 'false'));
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(status.textContent?.trim()).toBe(combined + ' ' + failed);
		expect(container.innerHTML).not.toContain('private-value');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(status.textContent?.trim()).toBe(combined + ' Refresh requested.');
		expect(container.innerHTML).not.toContain('private-result');
		expect(button).toHaveFocus();
	});

	it('announces a refresh failure even when the counts alone would show no warning', async () => {
		const onRefresh = vi.fn(() => { throw new Error('private-value'); });
		render(Panel, { props: { report: { ...empty, catalogGrantsAdmitted: 1 }, onRefresh } });
		const status = screen.getByRole('status');
		await fireEvent.click(screen.getByRole('button'));
		expect(status).toHaveClass('warning');
		expect(status.textContent?.trim()).toBe(clear + ' ' + failed);
	});

	it.each(['callback', 'snapshot', 'withdrawal'])('ignores a stale refresh result after %s changes', async change => {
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
		expect(screen.getByRole('status').textContent?.trim()).toBe(combined + ' Refreshing counts…');
		next.resolve();
		await waitFor(() => expect(screen.getByRole('status').textContent?.trim()).toBe(combined + ' Refresh requested.'));
	});

	it('withdraws a pending refresh when the replacement report fails validation', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn(() => task.promise);
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		expect(button).toHaveAttribute('aria-busy', 'true');
		await rerender({ report: { ...report, unknownKeyBlocks: -1 } });
		expect(screen.getByRole('heading', { level: 2 })).toHaveFocus();
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('definition')).toBeNull();
		task.resolve();
		await task.promise;
		await tick();
		expect(screen.getByRole('status')).toBe(status);
		expect(status.textContent?.trim()).toBe(unavailable);
		expect(onRefresh).toHaveBeenCalledTimes(1);
	});

	it.each(['report', 'callback', 'invalid callback'])('moves focus before disconnect on %s withdrawal', async change => {
		const props = { report, onRefresh: vi.fn() };
		const first = render(Panel, { props });
		const second = render(Panel, { props });
		const own = within(first.container);
		const other = within(second.container);
		const button = own.getByRole('button');
		const outside = other.getByRole('button');
		expect(own.getByRole('status').id).not.toBe(other.getByRole('status').id);
		expect(outside).toHaveAttribute('aria-describedby', other.getByRole('status').id);
		const connectedAtBlur: boolean[] = [];
		button.addEventListener('blur', () => connectedAtBlur.push(button.isConnected));
		button.focus();
		if (change === 'report') await first.rerender({ report: null });
		else await first.rerender({ onRefresh: change === 'callback' ? undefined : true as unknown as () => void });
		expect(connectedAtBlur).toEqual([true]);
		expect(own.queryByRole('button')).toBeNull();
		expect(own.getByRole('heading', { level: 2 })).toHaveFocus();
		outside.focus();
		await first.rerender(props);
		await first.rerender({ report: null });
		expect(outside).toHaveFocus();
	});

	it('keeps pending work across locale changes and uses formal, localized recovery guidance', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => void | Promise<void>>(() => { throw new Error('private-value'); })
			.mockReturnValueOnce(task.promise);
		const { container } = render(Panel, { props: { report, onRefresh } });
		const region = screen.getByRole('region');
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(button).toHaveAccessibleName('Statistik aktualisieren');
		const german = 'Berechtigungsanträge mit Platzhaltern wurden abgelehnt. '
			+ 'Unbekannte Berechtigungsschlüssel haben einige Anträge blockiert. '
			+ 'Kompromittierte Rollen bleiben gesperrt.';
		expect(status.textContent?.trim()).toBe(german + ' Statistik wird aktualisiert…');
		expect(screen.getByText('1.234')).toBeVisible();
		task.resolve();
		await waitFor(() => expect(button).toHaveAttribute('aria-busy', 'false'));
		await fireEvent.click(button);
		expect(status.textContent?.trim()).toBe(german + ' Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.');
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(status.textContent?.trim()).toBe(
			'已拒绝授予含通配符的权限。部分授权请求因权限键未知而被拦截。受损角色仍处于锁定状态。无法刷新统计数据。请您重试。'
		);
		expect(screen.getByText('1,234')).toBeVisible();
		expect(container.innerHTML).not.toContain('private-value');
		expect(button).toHaveFocus();
	});
});

describe('Wildcard ban for RBAC permissions styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.perm-wildcard-ban :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels, aligns the spinner, and preserves both touch dimensions and enabled hover', () => {
		expect(style('.spinner')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({
			height: 'auto', whiteSpace: 'normal', maxWidth: '100%', borderColor: 'var(--text-caption)',
			minHeight: 'var(--control-height)', minWidth: 'var(--control-height)'
		});
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minHeight: 'var(--touch-target-min)', minWidth: 'var(--touch-target-min)'
		});
		const hover = '.perm-wildcard-ban :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(hover)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
	});

	it('preserves visible focus on the heading and action, including in forced colors', () => {
		for (const selector of ['h2:focus', '.perm-wildcard-ban :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.perm-wildcard-ban', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('.dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});

	it('preserves the wait cursor and disabled contrast at rest, on hover and on press', () => {
		expect(style('.perm-wildcard-ban :global(button.sj-btn[aria-disabled="true"])')?.cursor).toBe('wait');
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.perm-wildcard-ban :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
			expect(style(disabled, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)',
				color: 'var(--text-secondary)', opacity: '1'
			});
			expect(style(disabled, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(disabled, forced)?.opacity).toBe('1');
			expect(style(disabled, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(disabled, forced)?.borderColor).toMatch(/^GrayText$/i);
		}
		for (const rule of Array.from(media.find(rule => rule.conditionText === forced)?.cssRules ?? [])) {
			if (rule instanceof CSSStyleRule && /GrayText/i.test(rule.style.cssText)) {
				for (const selector of rule.selectorText.split(',')) expect(selector).toContain('aria-disabled');
			}
		}
	});
});
