import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type PasswordPolicyFloorReport } from './PasswordPolicyFloorPanel.svelte';
import source from './PasswordPolicyFloorPanel.svelte?raw';

const report: PasswordPolicyFloorReport = {
	compliantPolicies: 1234, belowFloorPolicies: 7, breachCheckGaps: 3,
	rejectedWeakenAttempts: 16, lockoutDisableDenials: 2
};

function count(label: string) {
	return screen.getByText(label, { selector: 'dt' }).nextElementSibling;
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('Password policy minimums', () => {
	it('separates current compliance from rejected changes and reads only approved counts', () => {
		const details = vi.fn(() => { throw new Error('Unexpected detail access'); });
		const data = {
			...report, policyNotes: 'private-notes', adminEmail: 'hidden@example.invalid', tenantId: 'private-id',
			get password() { return details(); }
		};
		const { container } = render(Panel, { props: { report: data } });
		const region = screen.getByRole('region', { name: 'Password policy minimums' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.getByRole('heading', { level: 2 })).toHaveAttribute('id', region.getAttribute('aria-labelledby'));
		expect(screen.getByRole('heading', { name: 'Current policies', level: 3 })).toBeVisible();
		expect(screen.getByRole('heading', { name: 'Blocked changes', level: 3 })).toBeVisible();
		expect(count('Meet the minimum requirements')).toHaveTextContent(/^1,234$/);
		expect(count('Below the minimum requirements')).toHaveTextContent(/^7$/);
		expect(count('Missing breached password checks')).toHaveTextContent(/^3$/);
		expect(count('Attempts to weaken password requirements')).toHaveTextContent(/^16$/);
		expect(count('Attempts to disable account lockout')).toHaveTextContent(/^2$/);
		expect(region.querySelectorAll('dd > bdi[dir="auto"]')).toHaveLength(5);
		expect(details).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toMatch(/hidden@|private-/);
		expect(screen.queryByRole('button')).toBeNull();
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('dl')).toBeNull();
		expect(status).toHaveTextContent('Some policies fall below the minimum requirements. Some policies do not enforce checks for breached passwords.');
	});

	it('keeps breach gaps visible independently of the floor and past denials', async () => {
		const assessed = { ...report, belowFloorPolicies: 0 };
		const { rerender } = render(Panel, { props: { report: assessed } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent(/^Some policies do not enforce checks for breached passwords\.$/);
		await rerender({ report: { ...assessed, breachCheckGaps: 0 } });
		expect(status).toHaveTextContent(/^All assessed policies meet the minimum requirements\.$/);
		expect(count('Attempts to disable account lockout')).toHaveTextContent(/^2$/);
		await rerender({ report: { ...report, breachCheckGaps: 0 } });
		expect(status).toHaveTextContent(/^Some policies fall below the minimum requirements\.$/);
	});

	it('distinguishes an empty assessment from compliance and normalizes negative zero', () => {
		render(Panel, { props: { report: {
			compliantPolicies: -0, belowFloorPolicies: -0, breachCheckGaps: -0,
			rejectedWeakenAttempts: -0, lockoutDisableDenials: -0
		} } });
		expect(screen.getByRole('status')).toHaveTextContent(/^No policies were assessed\.$/);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0', '0']);
	});

	it('withdraws every count and the action for malformed, incomplete or inconsistent data', async () => {
		const onRefresh = vi.fn();
		const { container, rerender } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [
			null, {}, Object.assign([], report), Object.assign(() => {}, report),
			{ ...report, compliantPolicies: 'hidden@example.invalid' }, { ...report, belowFloorPolicies: '0' },
			{ ...report, breachCheckGaps: NaN }, { ...report, rejectedWeakenAttempts: Infinity },
			{ ...report, lockoutDisableDenials: 1.5 }, { ...report, rejectedWeakenAttempts: Number.MAX_SAFE_INTEGER + 1 },
			{ ...report, compliantPolicies: Number.MAX_SAFE_INTEGER }, { ...report, breachCheckGaps: 1242 }
		];
		for (const key of Object.keys(report)) {
			const incomplete = { ...report };
			Reflect.deleteProperty(incomplete, key);
			invalid.push(incomplete, Object.assign(Object.create(report), incomplete), { ...report, [key]: -1 });
		}
		for (const value of invalid) {
			await rerender({ report: value as PasswordPolicyFloorReport | null });
			expect(screen.getByRole('status')).toBe(status);
			expect(status).toHaveTextContent('The password policy report is unavailable. Please try again later.');
			expect(container.querySelector('button, h3, dl, bdi')).toBeNull();
			expect(container.innerHTML).not.toContain('hidden@');
		}
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it('catches a throwing getter without exposing the exception or partial counts', () => {
		const data = { ...report, get lockoutDisableDenials(): number { throw new Error('private-notes'); } };
		const { container } = render(Panel, { props: { report: data, onRefresh: vi.fn() } });
		expect(screen.getByRole('status')).toHaveTextContent('report is unavailable');
		expect(container.querySelector('button, dl')).toBeNull();
		expect(container.innerHTML).not.toContain('private-notes');
	});

	it('checks ownership at each read when a getter exposes a prototype fallback', () => {
		const inherited = vi.fn(() => 0);
		const data = { ...report };
		Object.setPrototypeOf(data, { get lockoutDisableDenials() { return inherited(); } });
		Object.defineProperty(data, 'rejectedWeakenAttempts', {
			get() {
				Reflect.deleteProperty(data, 'lockoutDisableDenials');
				return report.rejectedWeakenAttempts;
			}
		});
		const { container } = render(Panel, { props: { report: data, onRefresh: vi.fn() } });
		expect(Object.hasOwn(data, 'lockoutDisableDenials')).toBe(false);
		expect(inherited).not.toHaveBeenCalled();
		expect(screen.getByRole('status')).toHaveTextContent('report is unavailable');
		expect(container.querySelector('button, dl')).toBeNull();
	});

	it('reads counts once and strips controls, bidi marks, separators and grapheme joiners', () => {
		const read = vi.fn(() => 1234);
		const data = { ...report, get compliantPolicies() { return read(); } };
		const original = new Intl.NumberFormat('en').format;
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u034f\u0000\u0085\u202e' + original(n) + '\u2028\u2029\u2066\u034f'
		);
		render(Panel, { props: { report: data } });
		expect(count('Meet the minimum requirements')?.textContent).toBe('1,234');
		expect(read).toHaveBeenCalledTimes(1);
	});

	it('switches languages in place and keeps formal retry instructions free of exception text', async () => {
		const onRefresh = () => { throw new Error('private-error'); };
		render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		expect(document.body.innerHTML).not.toContain('private-error');
		setLocale('de');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'de');
		expect(count('Erfüllen die Mindestanforderungen')).toHaveTextContent(/^1\.234$/);
		expect(status).toHaveTextContent('Der Bericht konnte nicht aktualisiert werden. Versuchen Sie es erneut.');
		expect(button).toHaveAccessibleName('Bericht aktualisieren');
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'zh');
		expect(count('符合最低要求的策略数')).toHaveTextContent(/^1,234$/);
		expect(status).toHaveTextContent('部分策略低于最低要求。部分策略未强制检查密码是否泄露。无法刷新报告。请您重试。');
		expect(button).toHaveAccessibleName('刷新报告');
		expect(button).toHaveFocus();
	});
});

describe('Refresh report', () => {
	it('prevents duplicate requests, preserves focus and supports retry after a redacted failure', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(task.promise);
		render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh report' });
		const status = screen.getByRole('status');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		button.focus();
		button.click();
		button.click();
		await tick();
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button.querySelector('.floor-spinner[aria-hidden="true"] .sj-spinner--16')).toBeInTheDocument();
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Refreshing report…');
		await fireEvent.click(button);
		expect(onRefresh.mock.calls).toEqual([[]]);
		expect(onRefresh.mock.contexts).toEqual([undefined]);
		task.reject(new Error('private-details'));
		await expect(task.promise).rejects.toThrow('private-details');
		await tick();
		expect(status).toHaveTextContent('Could not refresh the report. Please try again.');
		expect(document.body.innerHTML).not.toContain('private-details');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(button).toHaveFocus();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(status).toHaveTextContent('Refresh requested.');
		expect(status).not.toHaveTextContent('Could not refresh');
		expect(status).toHaveTextContent('Some policies fall below');
	});

	it.each(['report', 'callback'])('retires pending work when the %s changes', async change => {
		const old = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const original = vi.fn().mockReturnValueOnce(old.promise).mockReturnValueOnce(next.promise);
		const callback = fromStore(writable<() => Promise<void>>(original));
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
		if (change === 'report') old.reject(new Error('stale'));
		else old.resolve();
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(status).toHaveTextContent('Refreshing report…');
		next.resolve();
		await next.promise;
		await tick();
		expect(status).toHaveTextContent('Refresh requested.');
	});

	it.each(['report', 'callback'])('moves focus before disconnect on %s withdrawal only within its own panel', async change => {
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

describe('Password policy panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.password-floor :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps long labels, aligns the spinner and preserves touch targets', () => {
		expect(style(button)).toMatchObject({ height: 'auto', whiteSpace: 'normal', maxWidth: '100%' });
		expect(style('.floor-spinner')?.display).toBe('inline-flex');
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		const hover = '.password-floor :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(hover, normal)?.borderColor).toBe('var(--border-active)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
	});

	it('keeps heading and button focus visible with system outlines in forced colors', () => {
		for (const selector of ['h2:focus', '.password-floor :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.password-floor', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		}
	});

	it('keeps the busy border legible at rest, on hover and while pressed', () => {
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.password-floor :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
			if (!suffix) expect(style(disabled)?.cssText).toBe('cursor: wait;');
			else expect(style(disabled)).toBeUndefined();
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
