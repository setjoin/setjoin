import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type LdapBindDnSyntaxReport } from './LdapBindDnSyntaxPanel.svelte';
import source from './LdapBindDnSyntaxPanel.svelte?raw';

const report: LdapBindDnSyntaxReport = {
	admittedBinds: 1234, anonymousBindDenials: 5, escapeInjectionRefusals: 6, revokedConnectionLatches: 7
};
const empty: LdapBindDnSyntaxReport = {
	admittedBinds: -0, anonymousBindDenials: 0, escapeInjectionRefusals: -0, revokedConnectionLatches: 0
};

const clear = 'No bind denials, injection attempts or revoked connections reported.';
const anonymous = 'Anonymous binds were denied.';
const injection = 'DN escape injection attempts were blocked.';
const latched = 'Revoked connections remain blocked.';
const warnings = [anonymous, injection, latched].join(' ');
const unavailable = 'Bind counts are unavailable. Please try again later.';

function expectStatus(status: HTMLElement, message: string, warning: boolean) {
	expect(status.textContent).toBe(message);
	const dot = status.querySelector('.status-dot');
	expect(dot).toHaveAttribute('aria-hidden', 'true');
	expect(dot?.classList.contains('warning')).toBe(warning);
}

function count(label: string) {
	return screen.getByText(label, { selector: 'dt' }).nextElementSibling;
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('LDAP bind DN syntax (RFC 4514)', () => {
	it('reads only the four authorized counts once and never renders per-bind data', () => {
		const data = { ...report };
		const reads = Object.entries(report).map(([key, value]) => {
			const get = vi.fn(() => value);
			Object.defineProperty(data, key, { get });
			return get;
		});
		const forbidden = vi.fn(() => { throw new Error('sensitive-detail'); });
		for (const key of ['dn', 'bindDn', 'username', 'password', 'ip']) {
			Object.defineProperty(data, key, { enumerable: true, get: forbidden });
		}
		const guarded = new Proxy(data, { ownKeys: forbidden });
		const { container } = render(Panel, { props: { report: guarded } });
		expect(screen.getByRole('region', { name: 'LDAP bind DN syntax (RFC 4514)' })).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		for (const read of reads) expect(read).toHaveBeenCalledTimes(1);
		expect(forbidden).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('sensitive-');
		expect(container.querySelectorAll('dd > bdi[dir="auto"]')).toHaveLength(4);
		expect(count('Admitted binds')?.textContent).toBe('1,234');
		expect(count('Anonymous binds denied')?.textContent).toBe('5');
		expect(count('Escape injection attempts refused')?.textContent).toBe('6');
		expect(count('Revoked connections still blocked')?.textContent).toBe('7');
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expectStatus(status, warnings, true);
		expect(status.querySelector('dl')).toBeNull();
	});

	it('keeps admitted binds neutral and names every active warning in the same live region', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expectStatus(status, clear, false);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0']);
		for (const [key, message] of Object.entries({
			admittedBinds: clear, anonymousBindDenials: anonymous,
			escapeInjectionRefusals: injection, revokedConnectionLatches: latched
		})) {
			await rerender({ report: { ...empty, [key]: Number.MAX_SAFE_INTEGER } });
			expect(screen.getByRole('status')).toBe(status);
			expectStatus(status, message, key !== 'admittedBinds');
			expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		}
		await rerender({ report: { ...report, revokedConnectionLatches: 0 } });
		expectStatus(status, anonymous + ' ' + injection, true);
		await rerender({ report: { ...report, escapeInjectionRefusals: 0 } });
		expectStatus(status, anonymous + ' ' + latched, true);
		await rerender({ report: { ...report, anonymousBindDenials: 0 } });
		expectStatus(status, injection + ' ' + latched, true);
		await rerender({ report });
		expectStatus(status, warnings, true);
	});

	it.each(Object.keys(report))('discards all counts and exception details when %s throws', key => {
		const get = vi.fn(() => { throw new Error('sensitive-detail'); });
		const unreadable = Object.defineProperty({ ...report }, key, { get });
		const { container } = render(Panel, { props: { report: unreadable, onRefresh: vi.fn() } });
		expect(get).toHaveBeenCalledTimes(1);
		expectStatus(screen.getByRole('status'), unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
		expect(container.innerHTML).not.toContain('sensitive-detail');
	});

	it.each(['anonymousBindDenials', 'escapeInjectionRefusals', 'revokedConnectionLatches'])(
		'prevents cross-field TOCTOU when an earlier getter exposes a prototype fallback for %s', key => {
			const fallback = vi.fn(() => 0);
			const prototype = Object.defineProperty({}, key, { get: fallback });
			const mutating = {
				...report,
				get admittedBinds() {
					Reflect.deleteProperty(this, key);
					return 1;
				}
			};
			Object.setPrototypeOf(mutating, prototype);
			const { container } = render(Panel, { props: { report: mutating, onRefresh: vi.fn() } });
			expect(Object.hasOwn(mutating, key)).toBe(false);
			expect(fallback).not.toHaveBeenCalled();
			expectStatus(screen.getByRole('status'), unavailable, true);
			expect(container.querySelector('dl, bdi, button')).toBeNull();
		}
	);

	it('withdraws all counts and actions for missing, inherited or unsafe values', async () => {
		const onRefresh = vi.fn();
		const { container, rerender } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [null, {}, Object.assign([], report), Object.assign(() => {}, report)];
		for (const key of Object.keys(report)) {
			const missing = { ...report };
			Reflect.deleteProperty(missing, key);
			invalid.push(missing, Object.setPrototypeOf({ ...missing }, report));
			for (const value of [-1, 1.5, '0', 'sensitive-detail', false, null, Infinity, NaN, Number.MAX_SAFE_INTEGER + 1]) {
				invalid.push({ ...report, [key]: value });
			}
		}
		for (const value of invalid) {
			await rerender({ report: value as LdapBindDnSyntaxReport | null });
			expect(screen.getByRole('status')).toBe(status);
			expectStatus(status, unavailable, true);
			expect(container.querySelector('dl, bdi, button')).toBeNull();
			expect(container.innerHTML).not.toContain('sensitive-detail');
		}
		expect(onRefresh).not.toHaveBeenCalled();
		await rerender({ report });
		expectStatus(status, warnings, true);
		expect(screen.getByRole('button')).toBeVisible();
		expect(screen.getAllByRole('definition')).toHaveLength(4);
	});

	it('strips controls, formatting marks, separators and combining grapheme joiners from formatted counts', () => {
		const original = new Intl.NumberFormat('en').format;
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u0000\u0085\u061c\u034f\u202e' + original(n) + '\u2028\u2029\ufeff\u034f'
		);
		render(Panel, { props: { report } });
		expect(count('Admitted binds')?.textContent).toBe('1,234');
	});

	it('localizes counts and formal retry guidance without losing focus or leaking synchronous errors', async () => {
		const onRefresh = () => { throw new Error('sensitive-detail'); };
		render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		expect(document.body.innerHTML).not.toContain('sensitive-detail');
		expectStatus(status, warnings + ' Could not refresh the counts. Please try again.', true);
		setLocale('de');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'de');
		expect(count('Zugelassene Bindungen')?.textContent).toBe('1.234');
		expect(button).toHaveAccessibleName('Statistik aktualisieren');
		expectStatus(status, 'Anonyme Bindungen wurden abgelehnt. Injektionsversuche über DN-Escape-Sequenzen wurden blockiert. ' +
			'Widerrufene Verbindungen bleiben gesperrt. ' +
			'Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.', true);
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'zh');
		expect(count('已接受的绑定次数')?.textContent).toBe('1,234');
		expect(button).toHaveAccessibleName('刷新统计');
		expectStatus(status, '已拒绝匿名绑定。已阻止 DN 转义注入尝试。已撤销的连接仍被阻止。无法刷新统计信息。请您重试。', true);
		expect(button).toHaveFocus();
	});
});

describe('Refresh counts', () => {
	it('blocks duplicate activation, hides spinner announcements and recovers from a redacted failure', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(task.promise);
		render(Panel, { props: { report: empty, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		expect(button).toHaveAttribute('type', 'button');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		button.focus();
		button.click();
		button.click();
		await tick();
		await fireEvent.click(button);
		expect(onRefresh.mock.calls).toEqual([[]]);
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(onRefresh.mock.contexts).toEqual([undefined]);
		expect(button).not.toBeDisabled();
		expect(button).toHaveAccessibleName('Refresh counts');
		expect(button.querySelector('.refresh-icon[aria-hidden="true"] .sj-spinner--16')).toBeVisible();
		expect(screen.getByRole('status')).toBe(status);
		expectStatus(status, clear + ' Refreshing counts…', false);
		task.reject(new Error('private-detail'));
		await expect(task.promise).rejects.toThrow('private-detail');
		await tick();
		expectStatus(status, clear + ' Could not refresh the counts. Please try again.', true);
		expect(document.body.innerHTML).not.toContain('private-detail');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(button).toHaveFocus();
		expect(count('Admitted binds')?.textContent).toBe('0');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expectStatus(status, clear + ' Refresh requested.', false);
	});

	it.each(['report', 'callback'])('ignores stale results after replacing the %s', async change => {
		const old = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const run = vi.fn().mockReturnValueOnce(old.promise).mockReturnValueOnce(next.promise);
		const callback = fromStore(writable<() => Promise<void>>(run));
		const { rerender } = render(Panel, { props: { report, get onRefresh() { return callback.current; } } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		await fireEvent.click(button);
		if (change === 'report') await rerender({ report: { ...report } });
		else {
			callback.current = () => next.promise;
			await tick();
		}
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		if (change === 'report') old.resolve();
		else old.reject(new Error('private-detail'));
		await Promise.allSettled([old.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expectStatus(status, warnings + ' Refreshing counts…', true);
		next.resolve();
		await next.promise;
		await tick();
		expectStatus(status, warnings + ' Refresh requested.', true);
	});

	it.each(['report', 'callback'])('moves focus before %s withdrawal only in the affected panel', async change => {
		const onRefresh = vi.fn();
		const first = render(Panel, { props: { report, onRefresh } });
		const second = render(Panel, { props: { report, onRefresh } });
		const own = within(first.container);
		const other = within(second.container);
		const button = own.getByRole('button');
		const outside = other.getByRole('button');
		expect(own.getByRole('status').id).not.toBe(other.getByRole('status').id);
		expect(outside).toHaveAttribute('aria-describedby', other.getByRole('status').id);
		const connected: boolean[] = [];
		button.addEventListener('blur', () => connected.push(button.isConnected));
		button.focus();
		await first.rerender(change === 'report' ? { report: null } : { onRefresh: undefined });
		expect(connected).toEqual([true]);
		expect(own.queryByRole('button')).toBeNull();
		expect(own.getByRole('heading', { level: 2 })).toHaveFocus();
		outside.focus();
		await first.rerender({ report, onRefresh });
		await first.rerender({ report: null });
		expect(outside).toHaveFocus();
	});
});

describe('LDAP bind DN panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.ldap-bind-dn :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels, aligns the spinner and uses the 44px touch target in both dimensions', () => {
		expect(style('.ldap-bind-dn')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style('.refresh-icon')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({ height: 'auto', minHeight: 'var(--control-height)', whiteSpace: 'normal', maxWidth: '100%' });
		const spacing = readFileSync(join(dirname(fileURLToPath(import.meta.url)), '../../theme/spacing.css'), 'utf8');
		expect(spacing).toMatch(/--touch-target-min:\s*44px;/);
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
	});

	it('preserves heading and button focus and system borders in forced colors', () => {
		for (const selector of ['h2:focus', '.ldap-bind-dn :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.ldap-bind-dn', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		}
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});

	it('keeps busy text and borders legible at rest, on hover and while pressed', () => {
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.ldap-bind-dn :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
			if (!suffix) expect(style(disabled)?.cursor).toBe('wait');
			expect(style(disabled)?.opacity || '').toBe('');
			expect(style(disabled, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)', color: 'var(--text-secondary)'
			});
			expect(style(disabled, normal)?.opacity).toBe('1');
			expect(style(disabled, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(disabled, forced)?.opacity).toBe('1');
			expect(style(disabled, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(disabled, forced)?.borderColor).toMatch(/^GrayText$/i);
		}
	});
});
