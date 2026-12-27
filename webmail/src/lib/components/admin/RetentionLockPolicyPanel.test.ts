import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type RetentionLockPolicyReport } from './RetentionLockPolicyPanel.svelte';
import source from './RetentionLockPolicyPanel.svelte?raw';

const report: RetentionLockPolicyReport = {
	activeLockedPolicies: 1234, monotonicExtensions: 57, blockedShortenAttempts: 9,
	blockedUnlockAttempts: 8, blockedDeleteAttempts: 7, sodAuthorizationDenials: 6
};
const empty: RetentionLockPolicyReport = {
	activeLockedPolicies: -0, monotonicExtensions: 0, blockedShortenAttempts: 0,
	blockedUnlockAttempts: 0, blockedDeleteAttempts: 0, sodAuthorizationDenials: -0
};
const active = 'Locked retention periods can only be extended.';
const inactive = 'No policies are currently locked.';
const unavailable = 'Retention lock counts are unavailable. Please try again later.';
const warnings = [
	['blockedShortenAttempts', 'Attempts to shorten retention were blocked.'],
	['blockedUnlockAttempts', 'Unlock attempts were blocked.'],
	['blockedDeleteAttempts', 'Deletion attempts were blocked.'],
	['sodAuthorizationDenials', 'Separation of duties rules denied authorization.']
] as const;
const allWarnings = [active, ...warnings.map(([, message]) => message)].join(' ');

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

describe('WORM retention locks', () => {
	it('projects only six counters, reading each once without inspecting private metadata', () => {
		const metadata = vi.fn(() => 'private-note');
		const data = {
			...report, mailboxName: 'private-mailbox', policyName: 'private-policy',
			query: 'private-query', reason: 'private-reason', get notes() { return metadata(); }
		};
		const reads = Object.entries(report).map(([key, value]) => {
			const get = vi.fn(() => value);
			Object.defineProperty(data, key, { get });
			return get;
		});
		const { container } = render(Panel, { props: { report: data } });
		const region = screen.getByRole('region', { name: 'WORM retention locks' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.getByRole('heading', { level: 2 })).toHaveAttribute('id', region.getAttribute('aria-labelledby'));
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('.status-dot')).toHaveAttribute('aria-hidden', 'true');
		expect(status.querySelector('dl')).toBeNull();
		expectStatus(status, allWarnings, true);
		expect(screen.getAllByRole('term').map(dt => dt.textContent)).toEqual([
			'Active locked policies', 'Retention period extensions', 'Blocked attempts to shorten retention',
			'Blocked unlock attempts', 'Blocked deletion attempts', 'Separation of duties (SoD) denials'
		]);
		expect(screen.getAllByRole('definition').map(dd => dd.querySelector('bdi[dir="auto"]')?.textContent))
			.toEqual(['1,234', '57', '9', '8', '7', '6']);
		for (const read of reads) expect(read).toHaveBeenCalledTimes(1);
		expect(metadata).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private-');
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('keeps historical extensions independent of active locks and normalizes signed zero', async () => {
		const { rerender } = render(Panel, { props: { report: null } });
		const status = screen.getByRole('status');
		expectStatus(status, unavailable, true);
		await rerender({ report: empty });
		expectStatus(status, inactive, false);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(Array(6).fill('0'));
		await rerender({ report: { ...empty, monotonicExtensions: Number.MAX_SAFE_INTEGER } });
		expectStatus(status, inactive, false);
		expect(screen.getByText('Retention period extensions').nextElementSibling?.textContent).toBe('9,007,199,254,740,991');
		await rerender({ report: { ...empty, activeLockedPolicies: 1 } });
		expectStatus(status, active, false);
	});

	it.each(warnings)('names %s in the live status even with no active locks', (field, message) => {
		render(Panel, { props: { report: { ...empty, [field]: 1 } } });
		expectStatus(screen.getByRole('status'), inactive + ' ' + message, true);
	});

	it('withdraws every count and the action on malformed, missing or inherited input', async () => {
		const onRefresh = vi.fn();
		const { container, rerender } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [
			null, undefined, {}, 'private', Object.assign([], report), Object.assign(() => {}, report),
			{ ...report, activeLockedPolicies: Number.MAX_SAFE_INTEGER + 1 },
			{ ...report, monotonicExtensions: 1.5 }, { ...report, blockedShortenAttempts: '0' },
			{ ...report, blockedUnlockAttempts: false }, { ...report, blockedDeleteAttempts: NaN },
			{ ...report, sodAuthorizationDenials: Infinity }
		];
		for (const field of Object.keys(report)) {
			const missing = { ...report };
			Reflect.deleteProperty(missing, field);
			invalid.push(missing, Object.setPrototypeOf({ ...missing }, report), { ...report, [field]: -1 });
		}
		for (const value of invalid) {
			await rerender({ report: value as RetentionLockPolicyReport | null });
			expectStatus(status, unavailable, true);
			expect(container.querySelector('dl, bdi, button')).toBeNull();
			expect(container.innerHTML).not.toContain('private');
		}
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it('redacts a throwing counter getter and recovers only with a complete replacement', async () => {
		const unreadable = {
			...report, get blockedDeleteAttempts(): number { throw new Error('private-detail'); }
		};
		const { container, rerender } = render(Panel, { props: { report: unreadable, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expectStatus(status, unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
		expect(container.innerHTML).not.toContain('private-detail');
		await rerender({ report });
		expectStatus(status, allWarnings, true);
		expect(screen.getByRole('button')).toBeVisible();
	});

	it('rejects a prototype fallback when an earlier getter deletes a later own counter', () => {
		const inherited = vi.fn(() => 0);
		const data = { ...report };
		Object.setPrototypeOf(data, { get sodAuthorizationDenials() { return inherited(); } });
		Object.defineProperty(data, 'activeLockedPolicies', {
			get() {
				Reflect.deleteProperty(data, 'sodAuthorizationDenials');
				return 1;
			}
		});
		const { container } = render(Panel, { props: { report: data, onRefresh: vi.fn() } });
		expect(Object.hasOwn(data, 'sodAuthorizationDenials')).toBe(false);
		expect(inherited).not.toHaveBeenCalled();
		expectStatus(screen.getByRole('status'), unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
	});

	it('strips controls, bidi marks, separators, joiners, fillers and variation selectors from numbers', () => {
		const original = new Intl.NumberFormat('en').format;
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue((n: number) =>
			'\u0000\u0085\u034f\u202e\u115f\u1160\u3164\uffa0' + original(n)
			+ '\u2028\u2029\u2069\u034f\ufe00\ufe0f\u{e0100}\u{e0fff}');
		render(Panel, { props: { report } });
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['1,234', '57', '9', '8', '7', '6']);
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

	it('announces a synchronous failure even with no denials and switches language in place', async () => {
		const onRefresh = () => { throw new Error('private-error'); };
		const { rerender } = render(Panel, { props: { report: { ...empty, activeLockedPolicies: 1234 }, onRefresh } });
		const region = screen.getByRole('region');
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expectStatus(status, active + ' Could not refresh the counts. Please try again.', true);
		expect(region.innerHTML).not.toContain('private-error');
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveAccessibleName('WORM-Aufbewahrungssperren');
		expect(button).toHaveAccessibleName('Zahlen aktualisieren');
		expect(screen.getByText('Aktive gesperrte Richtlinien').nextElementSibling?.textContent).toBe('1.234');
		expectStatus(status, 'Gesperrte Aufbewahrungsfristen können nur verlängert werden. '
			+ 'Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.', true);
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveAccessibleName('WORM 保留锁定');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(screen.getByText('当前已锁定的策略数').nextElementSibling?.textContent).toBe('1,234');
		expectStatus(status, '锁定后，保留期只能延长。无法刷新统计。请您重试。', true);
		expect(button).toHaveFocus();
		await rerender({ report: null });
		expectStatus(status, '暂时无法获取保留锁定统计。请您稍后再试。', true);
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
		expectStatus(status, inactive, false);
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
		expectStatus(status, inactive + ' Refreshing counts…', false);
		next.resolve();
		await next.promise;
		await tick();
		expectStatus(status, inactive + ' Refresh requested.', false);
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

describe('Retention lock panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.retention-lock :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels, aligns the spinner and preserves desktop and touch targets', () => {
		expect(style(button)).toMatchObject({
			height: 'auto', minHeight: 'var(--control-height)', whiteSpace: 'normal', maxWidth: '100%'
		});
		expect(style('.refresh-spinner')?.display).toBe('inline-flex');
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		const hover = '.retention-lock :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(hover, normal)?.borderColor).toBe('var(--border-active)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
	});

	it('preserves focus and system boundaries in forced colors', () => {
		for (const selector of ['h2:focus', '.retention-lock :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.retention-lock', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		}
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});

	it('keeps the wait cursor and full-contrast busy border at rest, on hover and while pressed', () => {
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.retention-lock :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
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
