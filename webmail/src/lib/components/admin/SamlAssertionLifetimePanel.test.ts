import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type SamlAssertionLifetimeReport } from './SamlAssertionLifetimePanel.svelte';
import source from './SamlAssertionLifetimePanel.svelte?raw';

const empty: SamlAssertionLifetimeReport = {
	verifiedAssertions: 0, skewDenials: 0, replayBlocks: 0, revokedSpLatches: 0
};
const report: SamlAssertionLifetimeReport = {
	verifiedAssertions: 1234, skewDenials: 2, replayBlocks: 3, revokedSpLatches: 4
};
const warnings = {
	skewDenials: 'Assertions were denied for excessive clock skew.',
	replayBlocks: 'Assertion replays were blocked.',
	revokedSpLatches: 'Revoked service providers remain blocked.'
};
const allWarnings = Object.values(warnings).join(' ');
const unavailable = 'Assertion lifetime counts are unavailable. Please try again later.';
const quiet = 'No assertion activity was reported.';
const clear = 'No denials or blocks were reported.';

function expectStatus(status: HTMLElement, text: string, warning: boolean) {
	expect(screen.getByRole('status')).toBe(status);
	expect(status.textContent).toBe(text);
	expect(status.classList.contains('warning')).toBe(warning);
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('SAML 2.0 assertion lifetime', () => {
	it('reads each count once, ignores sensitive metadata and reports simultaneous incidents', () => {
		const reads: PropertyKey[] = [];
		const data = new Proxy({
			...report, assertionId: 'private-assertion', nameId: 'private-subject', spId: 'private-provider'
		}, {
			get(target, key) {
				reads.push(key);
				return Reflect.get(target, key);
			},
			ownKeys() { throw new Error('Unexpected enumeration'); }
		});
		const { container } = render(Panel, { props: { report: data } });
		const region = screen.getByRole('region', { name: 'SAML 2.0 assertion lifetime' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.getByRole('heading', { level: 2 })).toHaveAttribute('id', region.getAttribute('aria-labelledby'));
		expect(screen.getAllByRole('term').map(dt => [dt.textContent, dt.nextElementSibling?.textContent])).toEqual([
			['Verified assertions', '1,234'],
			['Clock skew denials', '2'],
			['Replay attempts blocked', '3'],
			['Revoked service providers still blocked', '4']
		]);
		expect(reads).toEqual(Object.keys(report));
		expect(container.innerHTML).not.toContain('private-');
		expect(screen.queryByRole('button')).toBeNull();
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('.status-dot')).toHaveAttribute('aria-hidden', 'true');
		expectStatus(status, allWarnings, true);
	});

	it.each(Object.entries(warnings))('explains %s even when it is the only warning', (key, message) => {
		render(Panel, { props: { report: { ...empty, [key]: 1 } } });
		expectStatus(screen.getByRole('status'), message, true);
	});

	it('distinguishes unavailable, zero and verified assertions and normalizes signed zero', async () => {
		const { rerender } = render(Panel, { props: { report: null } });
		const status = screen.getByRole('status');
		expectStatus(status, unavailable, true);
		await rerender({ report: { ...empty, verifiedAssertions: -0, revokedSpLatches: -0 } });
		expectStatus(status, quiet, false);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0']);
		await rerender({ report: { ...empty, verifiedAssertions: Number.MAX_SAFE_INTEGER } });
		expectStatus(status, clear, false);
		expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
	});

	it('withdraws all counts and refresh on missing, inherited or malformed inputs', async () => {
		const onRefresh = vi.fn();
		const { container, rerender } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [
			null, undefined, {}, 'private-value', Object.assign([], report), Object.assign(() => {}, report),
			{ ...report, verifiedAssertions: Number.MAX_SAFE_INTEGER + 1 }, { ...report, skewDenials: NaN },
			{ ...report, replayBlocks: 0.5 }, { ...report, revokedSpLatches: Infinity },
			{ ...report, verifiedAssertions: 'private-value' }, { ...report, skewDenials: false }
		];
		for (const key of Object.keys(report)) {
			const incomplete = { ...report };
			Reflect.deleteProperty(incomplete, key);
			invalid.push(incomplete, Object.assign(Object.create(report), incomplete), { ...report, [key]: -1 });
		}
		for (const value of invalid) {
			await rerender({ report: value as SamlAssertionLifetimeReport | null });
			expectStatus(status, unavailable, true);
			expect(container.querySelector('dl, bdi, button')).toBeNull();
			expect(container.innerHTML).not.toContain('private-value');
		}
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it.each(Object.keys(report))('redacts a throwing %s getter and recovers on replacement', async key => {
		const unreadable = Object.defineProperty({ ...report }, key, {
			get() { throw new Error('private-detail'); }
		});
		const { container, rerender } = render(Panel, { props: { report: unreadable, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expectStatus(status, unavailable, true);
		expect(container.innerHTML).not.toContain('private-detail');
		expect(container.querySelector('dl, button')).toBeNull();
		await rerender({ report });
		expectStatus(status, allWarnings, true);
		expect(screen.getByRole('button')).toBeVisible();
	});

	it.each([
		['verifiedAssertions', 'skewDenials'],
		['skewDenials', 'replayBlocks'],
		['replayBlocks', 'revokedSpLatches']
	])('rejects prototype fallback when reading %s removes %s', (earlier, later) => {
		const inherited = vi.fn(() => 0);
		const data = { ...report };
		Object.setPrototypeOf(data, Object.defineProperty({}, later, { get: inherited }));
		Object.defineProperty(data, earlier, {
			get() {
				Reflect.deleteProperty(data, later);
				return 1;
			}
		});
		const { container } = render(Panel, { props: { report: data, onRefresh: vi.fn() } });
		expect(Object.hasOwn(data, later)).toBe(false);
		expect(inherited).not.toHaveBeenCalled();
		expectStatus(screen.getByRole('status'), unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
	});

	it.each([
		['controls and line separators', '\u000c\u0085\u202e\u2066\u2028\u2029'],
		['combining grapheme joiners', '\u034f'],
		['Hangul fillers', '\u115f\u1160\u3164\uffa0'],
		['variation selectors', '\u180b\u180f\ufe00\ufe0f\u{e0100}\u{e01ef}'],
		['space separators (Zs)', ' \u00a0\u1680\u2007\u202f\u205f\u3000']
	])('strips %s from every isolated number', (_, characters) => {
		const format = new Intl.NumberFormat('en').format;
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => characters + format(n) + characters
		);
		const { container } = render(Panel, { props: { report } });
		const values = container.querySelectorAll('dd > bdi[dir="auto"]');
		expect(Array.from(values, value => value.textContent)).toEqual(['1,234', '2', '3', '4']);
	});
});

describe('Refresh counts', () => {
	it('retains focus and warnings through duplicate clicks, redacted rejection and retry', async () => {
		const request = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => Promise<void>>().mockReturnValueOnce(request.promise).mockResolvedValue(undefined);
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
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(onRefresh.mock.contexts[0]).toBeUndefined();
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button.querySelector('.refresh-spinner[aria-hidden="true"] .sj-spinner--16')).toBeVisible();
		expectStatus(status, allWarnings + ' Refreshing counts…', true);
		request.reject(new Error('private-error'));
		await expect(request.promise).rejects.toThrow('private-error');
		await tick();
		expectStatus(status, allWarnings + ' Could not refresh the counts. Please try again.', true);
		expect(container.innerHTML).not.toContain('private-error');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expectStatus(status, allWarnings + ' Refresh requested.', true);
		expect(button).toHaveFocus();
	});

	it('keeps the status and focus through a synchronous failure and locale changes', async () => {
		const onRefresh = () => { throw new Error('private-error'); };
		const { rerender } = render(Panel, { props: { report: { ...empty, verifiedAssertions: 1234 }, onRefresh } });
		const region = screen.getByRole('region');
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expectStatus(status, clear + ' Could not refresh the counts. Please try again.', true);
		expect(region.innerHTML).not.toContain('private-error');
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveAccessibleName('Gültigkeitsdauer von SAML-2.0-Assertions');
		expect(button).toHaveAccessibleName('Statistik aktualisieren');
		expect(screen.getByText('Verifizierte Assertions').nextElementSibling?.textContent).toBe('1.234');
		expectStatus(status, 'Keine Ablehnungen oder Sperren gemeldet. '
			+ 'Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.', true);
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveAccessibleName('SAML 2.0 断言有效期');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(screen.getByText('已验证的断言数').nextElementSibling?.textContent).toBe('1,234');
		expectStatus(status, '未报告拒绝或拦截事件。无法刷新统计。请您重试。', true);
		expect(button).toHaveFocus();
		await rerender({ report });
		expectStatus(status, '部分断言因时钟偏差超出允许范围而被拒绝。已拦截断言重放。'
			+ '已撤销的服务提供商仍被阻止。', true);
		await rerender({ report: null });
		expectStatus(status, '暂时无法获取断言有效期统计。请您稍后再试。', true);
	});

	it('withdraws a pending refresh if an ownership check throws and ignores late completion', async () => {
		const request = Promise.withResolvers<void>();
		const { container, rerender } = render(Panel, { props: { report, onRefresh: () => request.promise } });
		const status = screen.getByRole('status');
		await fireEvent.click(screen.getByRole('button'));
		expectStatus(status, allWarnings + ' Refreshing counts…', true);

		const unreadable = new Proxy(report, {
			getOwnPropertyDescriptor() { throw new Error('private-detail'); }
		});
		await rerender({ report: unreadable });
		expectStatus(status, unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
		expect(container.innerHTML).not.toContain('private-detail');
		request.resolve();
		await request.promise;
		await tick();
		expectStatus(status, unavailable, true);
		await rerender({ report });
		expectStatus(status, allWarnings, true);
		expect(screen.getByRole('button')).toHaveAttribute('aria-busy', 'false');
	});

	it.each(['report', 'callback'])('ignores an obsolete refresh after replacing the %s', async change => {
		const old = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const run = vi.fn().mockReturnValueOnce(old.promise).mockReturnValueOnce(next.promise);
		const callback = fromStore(writable<() => Promise<void>>(run));
		const { rerender } = render(Panel, { props: { report: empty, get onRefresh() { return callback.current; } } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		await fireEvent.click(button);
		if (change === 'report') await rerender({ report: { ...empty } });
		else {
			callback.current = () => next.promise;
			await tick();
		}
		expectStatus(status, quiet, false);
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		if (change === 'report') {
			old.reject(new Error('obsolete'));
			await expect(old.promise).rejects.toThrow('obsolete');
		} else {
			old.resolve();
			await old.promise;
		}
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expectStatus(status, quiet + ' Refreshing counts…', false);
		next.resolve();
		await next.promise;
		await tick();
		expectStatus(status, quiet + ' Refresh requested.', false);
	});

	it.each(['report', 'callback'])('blurs before disconnect on %s loss only in the focused panel', async change => {
		const onRefresh = vi.fn();
		const first = render(Panel, { props: { report, onRefresh } });
		const own = within(first.container);
		const other = within(render(Panel, { props: { report, onRefresh } }).container);
		const button = own.getByRole('button');
		const outside = other.getByRole('button');
		expect(own.getByRole('status').id).not.toBe(other.getByRole('status').id);
		expect(outside).toHaveAttribute('aria-describedby', other.getByRole('status').id);
		const connected: boolean[] = [];
		button.addEventListener('blur', () => connected.push(button.isConnected));
		button.focus();
		await first.rerender(change === 'report' ? { report: null } : { onRefresh: undefined });
		expect(connected).toEqual([true]);
		expect(button).not.toBeInTheDocument();
		expect(own.getByRole('heading', { level: 2 })).toHaveFocus();
		outside.focus();
		await first.rerender({ report, onRefresh });
		await first.rerender({ report: null });
		expect(outside).toHaveFocus();
	});
});

describe('SAML 2.0 assertion lifetime styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.saml-assertion-lifetime :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels, aligns the spinner and preserves desktop and touch targets', () => {
		expect(style(button)).toMatchObject({
			height: 'auto', minHeight: 'var(--control-height)', whiteSpace: 'normal', maxWidth: '100%'
		});
		expect(style(button)?.borderColor).toBe('var(--text-caption)');
		expect(style('.refresh-spinner')?.display).toBe('inline-flex');
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		const hover = '.saml-assertion-lifetime :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(hover, normal)?.borderColor).toBe('var(--border-active)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
	});

	it('preserves focus and system boundaries in forced colors', () => {
		for (const selector of ['h2:focus', '.saml-assertion-lifetime :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.saml-assertion-lifetime', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		}
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});

	it('keeps the wait cursor and full-contrast busy border at rest, on hover and while pressed', () => {
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.saml-assertion-lifetime :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
			if (!suffix) expect(style(disabled)?.cssText).toBe('cursor: wait;');
			else expect(style(disabled)).toBeUndefined();
			expect(style(disabled, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)',
				color: 'var(--text-secondary)', opacity: '1'
			});
			expect(style(disabled, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(disabled, forced)?.opacity).toBe('1');
			expect(style(disabled, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(disabled, forced)?.borderColor).toMatch(/^GrayText$/i);
		}
	});
});
