import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type ImpersonationGrantReport } from './ImpersonationGrantPanel.svelte';
import source from './ImpersonationGrantPanel.svelte?raw';

const report: ImpersonationGrantReport = {
	activeGrants: 3, activeGrantCap: 10, expiredGrants: 21, latchedRevocations: 2,
	nestedDenials: 1234, selfDenials: 7, adminTargetDenials: 5
};

function count(label: string) {
	return screen.getByText(label, { selector: 'dt' }).nextElementSibling;
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('Impersonation grants', () => {
	it('separates grant states from denied attempts without reading or exposing individual records', () => {
		const read = vi.fn(() => report.activeGrants);
		const data = {
			...report, get activeGrants() { return read(); },
			adminEmail: 'admin@example.invalid', targetEmail: 'target@example.invalid',
			ticketId: 'private-ticket', reason: 'private-reason', sessionToken: 'private-session',
			get details() { throw new Error('Unexpected record access'); }
		};
		const { container } = render(Panel, { props: { report: data } });
		const region = screen.getByRole('region', { name: 'Impersonation grants' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.getByRole('heading', { level: 2 })).toHaveAttribute('id', region.getAttribute('aria-labelledby'));
		expect(screen.getByRole('heading', { level: 3, name: 'Grant status' })).toBeVisible();
		expect(screen.getByRole('heading', { level: 3, name: 'Denied attempts' })).toBeVisible();
		expect(count('Active grants')).toHaveTextContent(/^3$/);
		expect(count('Active grant limit')).toHaveTextContent(/^10$/);
		expect(count('Expired grants')).toHaveTextContent(/^21$/);
		expect(count('Revoked grants')).toHaveTextContent(/^2$/);
		expect(count('Nested impersonation')).toHaveTextContent(/^1,234$/);
		expect(count('Self-impersonation')).toHaveTextContent(/^7$/);
		expect(count('Impersonation of an administrator')).toHaveTextContent(/^5$/);
		expect(read).toHaveBeenCalledTimes(1);
		expect(container.innerHTML).not.toMatch(/@example\.invalid|private-/);
		expect(screen.queryByRole('button')).toBeNull();
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('dl')).toBeNull();
		expect(status).toHaveTextContent('Impersonation grants are active. Revoked grants stay blocked.');
	});

	it('counts only active grants against the limit and keeps revocations distinct after expiry', async () => {
		const { rerender } = render(Panel, { props: { report: { ...report, activeGrants: report.activeGrantCap } } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('The active grant limit has been reached. Revoked grants stay blocked.');
		await rerender({ report: { ...report, activeGrants: 0, expiredGrants: 31 } });
		expect(status).toHaveTextContent(/^No active impersonation grants\. Revoked grants stay blocked\.$/);
		expect(count('Expired grants')).toHaveTextContent(/^31$/);
		expect(count('Revoked grants')).toHaveTextContent(/^2$/);
		expect(count('Nested impersonation')).toHaveTextContent(/^1,234$/);
		await rerender({ report: {
			activeGrants: -0, activeGrantCap: Number.MAX_SAFE_INTEGER, expiredGrants: -0, latchedRevocations: -0,
			nestedDenials: -0, selfDenials: -0, adminTargetDenials: -0
		} });
		expect(status).toHaveTextContent(/^No active impersonation grants\.$/);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual([
			'0', '9,007,199,254,740,991', '0', '0', '0', '0', '0'
		]);
	});

	it('withdraws all counts and refresh for incomplete, inherited or invalid snapshots', async () => {
		const onRefresh = vi.fn();
		const { container, rerender } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [
			null, {}, Object.assign([], report), Object.assign(() => {}, report),
			{ ...report, activeGrants: 0, activeGrantCap: 0 }, { ...report, activeGrants: 11 },
			{ ...report, activeGrantCap: Number.MAX_SAFE_INTEGER + 1 }, { ...report, expiredGrants: 1.5 },
			{ ...report, nestedDenials: NaN }, { ...report, selfDenials: Infinity },
			{ ...report, adminTargetDenials: '0' }, { ...report, latchedRevocations: 'private-value' }
		];
		for (const key of Object.keys(report)) {
			const incomplete = { ...report };
			Reflect.deleteProperty(incomplete, key);
			invalid.push(incomplete, Object.assign(Object.create(report), incomplete), { ...report, [key]: -1 });
		}
		for (const value of invalid) {
			await rerender({ report: value as ImpersonationGrantReport | null });
			expect(screen.getByRole('status')).toBe(status);
			expect(status).toHaveTextContent('Grant status is unavailable. Please try again later.');
			expect(container.querySelector('button, h3, dl, bdi')).toBeNull();
			expect(container.innerHTML).not.toContain('private-value');
		}
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it('redacts exceptions from an allowed getter and recovers only on a complete report', async () => {
		const unreadable = {
			...report, get latchedRevocations(): number { throw new Error('private-error'); }
		};
		const { container, rerender } = render(Panel, { props: { report: unreadable, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('Grant status is unavailable.');
		expect(container.innerHTML).not.toContain('private-error');
		expect(container.querySelector('button, dl')).toBeNull();
		await rerender({ report });
		expect(status).toHaveTextContent('Revoked grants stay blocked.');
		expect(screen.getByRole('button')).toBeVisible();
	});

	it('isolates every count and removes control, bidi, separator and invisible characters', () => {
		const original = new Intl.NumberFormat('en').format;
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u034f\u0000\u0085\u202e\u115f\u1160\u3164\uffa0' + original(n)
				+ '\u2028\u2029\u2066\u034f\ufe00\ufe0f\u{e0100}\u{e0fff}'
		);
		render(Panel, { props: { report } });
		const values = screen.getByRole('region').querySelectorAll('dd > bdi[dir="auto"]');
		expect(Array.from(values, node => node.textContent)).toEqual(['3', '10', '21', '2', '1,234', '7', '5']);
	});

	it('switches languages in place with formal recovery instructions after a synchronous failure', async () => {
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
		expect(count('Verschachtelte Identitätsübernahme')).toHaveTextContent(/^1\.234$/);
		expect(status).toHaveTextContent('Widerrufene Berechtigungen bleiben gesperrt. Der Status');
		expect(status).toHaveTextContent('Versuchen Sie es erneut.');
		expect(button).toHaveAccessibleName('Status aktualisieren');
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'zh');
		expect(count('嵌套模拟身份')).toHaveTextContent(/^1,234$/);
		expect(status).toHaveTextContent('当前有生效中的身份模拟授权。已撤销的授权无法再次使用。无法刷新状态。请您重试。');
		expect(button).toHaveAccessibleName('刷新状态');
		expect(button).toHaveFocus();
	});
});

describe('Refresh status', () => {
	it('prevents duplicate requests, preserves focus and supports retry after a redacted failure', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(task.promise);
		render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh status' });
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
		expect(button.querySelector('.grant-spinner[aria-hidden="true"] .sj-spinner--16')).toBeInTheDocument();
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Refreshing status…');
		await fireEvent.click(button);
		expect(onRefresh.mock.calls).toEqual([[]]);
		task.reject(new Error('private-details'));
		await expect(task.promise).rejects.toThrow('private-details');
		await tick();
		expect(status).toHaveTextContent('Could not refresh the status. Please try again.');
		expect(document.body.innerHTML).not.toContain('private-details');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(button).toHaveFocus();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(status).toHaveTextContent('Refresh requested.');
		expect(status).not.toHaveTextContent('Could not refresh');
		expect(status).toHaveTextContent('Revoked grants stay blocked');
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
		expect(status).toHaveTextContent('Refreshing status…');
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

describe('Impersonation grant panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.impersonation-grants :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps long labels, aligns the spinner and preserves touch targets', () => {
		expect(style(button)).toMatchObject({ height: 'auto', whiteSpace: 'normal', maxWidth: '100%' });
		expect(style('.grant-spinner')?.display).toBe('inline-flex');
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		const hover = '.impersonation-grants :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(hover, normal)?.borderColor).toBe('var(--border-active)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
	});

	it('keeps heading and button focus visible with system outlines in forced colors', () => {
		for (const selector of ['h2:focus', '.impersonation-grants :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.impersonation-grants', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		}
	});

	it('keeps the busy border legible at rest, on hover and while pressed', () => {
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.impersonation-grants :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
			if (!suffix) expect(style(disabled)?.cssText).toBe('cursor: wait;');
			else expect(style(disabled)).toBeUndefined();
			expect(style(disabled, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)', color: 'var(--text-secondary)'
			});
			expect(style(disabled, normal)?.opacity).toBe('');
			expect(style(disabled, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(disabled, forced)?.opacity).toBe('1');
			expect(style(disabled, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(disabled, forced)?.borderColor).toMatch(/^GrayText$/i);
		}
	});
});
