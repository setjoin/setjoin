import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type AuthzServicePrincipalPinReport } from './AuthzServicePrincipalPinPanel.svelte';
import source from './AuthzServicePrincipalPinPanel.svelte?raw';

const report: AuthzServicePrincipalPinReport = {
	verifiedWorkloads: 1234, secretBanDenials: 7, scopeMismatchBlocks: 3, compromisedPrincipalLatches: 2
};
const empty: AuthzServicePrincipalPinReport = {
	verifiedWorkloads: -0, secretBanDenials: 0, scopeMismatchBlocks: -0, compromisedPrincipalLatches: 0
};

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

const secretBan = 'Requests were denied because client secrets are prohibited.';
const mismatch = 'Requests were blocked because their scopes did not match.';
const compromised = 'Compromised service principals remain locked.';
const combined = [secretBan, mismatch, compromised].join(' ');
const unavailable = 'Certificate pinning counts are unavailable. Please try again later.';
const clear = 'Workloads were verified. No denials, blocks or locks were reported.';
const failed = 'Could not refresh the counts. Please try again.';

describe('Service principal certificate pinning', () => {
	it('reads just the four counters once and never exposes private fields', async () => {
		const reads: PropertyKey[] = [];
		const data = new Proxy({
			...report, spId: 'private-principal', key: 'private-key', actor: 'private-actor'
		}, {
			get(target, field) {
				reads.push(field);
				return Reflect.get(target, field);
			},
			ownKeys() { throw new Error('Unexpected enumeration'); }
		});
		const { container } = render(Panel, { props: { report: data } });
		const region = screen.getByRole('region', { name: 'Service principal certificate pinning' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.getByRole('heading', { level: 2 })).toHaveAttribute('id', region.getAttribute('aria-labelledby'));
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('.dot')).toHaveAttribute('aria-hidden', 'true');
		expect(status.textContent).toBe(combined);
		expect(status).toHaveClass('critical');
		expect(status.querySelector('dl')).toBeNull();
		expect(status.querySelector('bdi')).toBeNull();
		expect(screen.getAllByRole('term').map(term => term.textContent)).toEqual([
			'Verified workloads', 'Denials for banned client secrets', 'Blocks for scope mismatches', 'Locks on compromised service principals'
		]);
		expect(screen.getAllByRole('definition').map(dd => dd.querySelector('bdi[dir="auto"]')?.textContent))
			.toEqual(['1,234', '7', '3', '2']);
		expect(screen.queryByRole('button')).toBeNull();
		setLocale('de');
		await tick();
		expect(reads).toEqual(Object.keys(report));
		expect(container.innerHTML).not.toContain('private-');
	});

	it('names each denial, block and lock alone and in combination in the same live region', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expect(status.textContent).toBe('No workload verification or enforcement activity reported.');
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0']);
		const verified = { ...empty, verifiedWorkloads: Number.MAX_SAFE_INTEGER };
		await rerender({ report: verified });
		expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		expect(status.textContent).toBe(clear);
		expect(status).not.toHaveClass('warning');
		expect(status).not.toHaveClass('critical');
		for (const [data, tone, message] of [
			[{ ...verified, secretBanDenials: 1 }, 'warning', secretBan],
			[{ ...verified, scopeMismatchBlocks: 1 }, 'warning', mismatch],
			[{ ...empty, compromisedPrincipalLatches: 1 }, 'critical', compromised],
			[{ ...empty, secretBanDenials: 1, scopeMismatchBlocks: 1 }, 'warning', secretBan + ' ' + mismatch],
			[{ ...empty, secretBanDenials: 1, compromisedPrincipalLatches: 1 }, 'critical', secretBan + ' ' + compromised],
			[{ ...empty, scopeMismatchBlocks: 1, compromisedPrincipalLatches: 1 }, 'critical', mismatch + ' ' + compromised],
			[report, 'critical', combined]
		] as const) {
			await rerender({ report: data });
			expect(screen.getByRole('status')).toBe(status);
			expect(status).toHaveClass(tone);
			expect(status).not.toHaveClass(tone === 'critical' ? 'warning' : 'critical');
			expect(status.textContent).toBe(message);
		}
	});

	it.each([
		['controls, bidi marks and line separators', '\u0000\u000c\u0085\u2066\u200b\u2028\u2029\u2069\ufeff'],
		['combining grapheme joiners', '\u034f'],
		['Hangul fillers', '\u115f\u1160\u3164\uffa0'],
		['variation selectors', '\u180b\u180d\u180f\ufe00\ufe0f\u{e0100}\u{e01ef}'],
		['Zs space separators', ' \u00a0\u1680\u2000\u2007\u200a\u202f\u205f\u3000']
	])('strips %s without changing digits or punctuation', (_, marks) => {
		const format = new Intl.NumberFormat('en').format;
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => marks + format(n).split('').join(marks) + marks
		);
		render(Panel, { props: { report } });
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['1,234', '7', '3', '2']);
	});

	it('withdraws counts and refresh together on incomplete or invalid data and recovers on replacement', async () => {
		const onRefresh = vi.fn();
		const { rerender, container } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const revoked = Proxy.revocable(report, {});
		revoked.revoke();
		for (const invalid of [
			null, undefined, {}, revoked.proxy, Object.assign([], report), Object.assign(() => {}, report),
			{ ...report, verifiedWorkloads: -1 }, { ...report, secretBanDenials: 1.25 },
			{ ...report, scopeMismatchBlocks: Infinity }, { ...report, compromisedPrincipalLatches: NaN },
			{ ...report, secretBanDenials: Number.MAX_SAFE_INTEGER + 1 }, { ...report, scopeMismatchBlocks: '0' },
			{ ...report, compromisedPrincipalLatches: false }, { ...report, verifiedWorkloads: 'private-value' }
		]) {
			await rerender({ report: invalid as AuthzServicePrincipalPinReport | null });
			expect(status).toHaveClass('warning');
			expect(status.textContent).toBe(unavailable);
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
		expect(status.textContent).toBe(unavailable);
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ report });
		const throwing = Object.defineProperty({ ...report }, field, {
			get() { throw new Error('private-value'); }
		});
		await rerender({ report: throwing });
		expect(status.textContent).toBe(unavailable);
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(container.innerHTML).not.toContain('private-value');
	});

	it('withdraws the report if the ownership check throws', () => {
		const input = new Proxy(report, {
			getOwnPropertyDescriptor() { throw new Error('private-descriptor'); }
		});
		const { container } = render(Panel, { props: { report: input, onRefresh: vi.fn() } });
		expect(screen.getByRole('status').textContent).toBe(unavailable);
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
		expect(screen.getByRole('status').textContent).toBe(unavailable);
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
		expect(button).toHaveAttribute('type', 'button');
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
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
		expect(status.textContent).toBe(combined + ' Refreshing counts…');
		expect(button.querySelector('.sj-spinner--16')?.parentElement).toHaveAttribute('aria-hidden', 'true');
		expect(screen.getByRole('status')).toBe(status);
		task.reject(new Error('private-value'));
		await waitFor(() => expect(button).toHaveAttribute('aria-busy', 'false'));
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(status.textContent).toBe(combined + ' ' + failed);
		expect(container.innerHTML).not.toContain('private-value');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(status.textContent).toBe(combined + ' Refresh requested.');
		expect(container.innerHTML).not.toContain('private-result');
		expect(button).toHaveFocus();
	});

	it('announces a refresh failure even when the counts alone would show no warning', async () => {
		const onRefresh = vi.fn(() => { throw new Error('private-value'); });
		render(Panel, { props: { report: { ...empty, verifiedWorkloads: 1 }, onRefresh } });
		const status = screen.getByRole('status');
		await fireEvent.click(screen.getByRole('button'));
		expect(status).toHaveClass('warning');
		expect(status.textContent).toBe(clear + ' ' + failed);
	});

	it('keeps counts and feedback withdrawn when a pending refresh completes', async () => {
		const task = Promise.withResolvers<void>();
		const { rerender } = render(Panel, { props: { report, onRefresh: () => task.promise } });
		const status = screen.getByRole('status');
		await fireEvent.click(screen.getByRole('button'));
		await rerender({ report: null });
		task.resolve();
		await task.promise;
		await tick();
		expect(screen.getByRole('status')).toBe(status);
		expect(status.textContent).toBe(unavailable);
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ report });
		expect(status.textContent).toBe(combined);
	});

	it.each(['callback', 'report'])('ignores a stale refresh result after %s changes', async change => {
		const old = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(old.promise).mockReturnValueOnce(next.promise);
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		await fireEvent.click(screen.getByRole('button'));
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
		expect(screen.getByRole('status').textContent).toBe(combined + ' Refreshing counts…');
		next.resolve();
		await waitFor(() => expect(screen.getByRole('status').textContent).toBe(combined + ' Refresh requested.'));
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
		expect(button).toHaveAttribute('aria-describedby', own.getByRole('status').id);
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
		expect(region).toHaveAccessibleName('Zertifikatbindung für Dienstprinzipale');
		expect(button).toHaveAccessibleName('Statistik aktualisieren');
		const german = 'Anfragen wurden abgelehnt, weil Clientgeheimnisse verboten sind. '
			+ 'Anfragen wurden wegen abweichender Berechtigungsbereiche blockiert. '
			+ 'Kompromittierte Dienstprinzipale bleiben gesperrt.';
		expect(status.textContent).toBe(german + ' Statistik wird aktualisiert…');
		expect(screen.getByText('1.234')).toBeVisible();
		task.resolve();
		await waitFor(() => expect(button).toHaveAttribute('aria-busy', 'false'));
		await fireEvent.click(button);
		expect(status.textContent).toBe(german + ' Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.');
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveAccessibleName('服务主体证书固定');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(status.textContent).toBe(
			'已禁用客户端密码，相关请求已被拒绝。已拦截授权范围不匹配的请求。受损的服务主体仍处于锁定状态。无法刷新统计数据。请您重试。'
		);
		expect(screen.getByText('1,234')).toBeVisible();
		expect(container.innerHTML).not.toContain('private-value');
		expect(button).toHaveFocus();
	});
});

describe('Service principal certificate pinning styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.authz-service-principal-pin :global(button.sj-btn)';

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
		const hover = '.authz-service-principal-pin :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(hover)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
	});

	it('preserves visible focus on the heading and action, including in forced colors', () => {
		for (const selector of ['h2:focus', '.authz-service-principal-pin :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.authz-service-principal-pin', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('.dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});

	it('preserves the wait cursor and disabled contrast at rest, on hover and on press', () => {
		expect(style('.authz-service-principal-pin :global(button.sj-btn[aria-disabled="true"])')?.cursor).toBe('wait');
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.authz-service-principal-pin :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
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
