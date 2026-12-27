import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type PasskeyAaguidAllowSummary } from './PasskeyAaguidAllowPanel.svelte';
import source from './PasskeyAaguidAllowPanel.svelte?raw';

const summary: PasskeyAaguidAllowSummary = {
	allowedEnrollments: 1234, blockedEnrollments: 89, uvMissingDenials: 32,
	attestationRejections: 15, cloneLatches: 7, revocationLatches: 2
};
const empty: PasskeyAaguidAllowSummary = {
	allowedEnrollments: -0, blockedEnrollments: 0, uvMissingDenials: 0,
	attestationRejections: -0, cloneLatches: 0, revocationLatches: -0
};

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('Passkey AAGUID policy', () => {
	it('separates enrollment outcomes, denials and permanent blocks without reading private fields', () => {
		const privateRead = vi.fn(() => 'private');
		const data = {
			...summary, get aaguid() { return privateRead(); }, get credentialId() { return privateRead(); },
			get email() { return privateRead(); }, get deviceSerial() { return privateRead(); }
		};
		const { container } = render(Panel, { props: { summary: data } });
		const region = screen.getByRole('region', { name: 'Passkey policy (WebAuthn)' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.getAllByRole('heading', { level: 3 }).map(h => h.textContent)).toEqual([
			'Enrollments by authenticator model (AAGUID)', 'Other policy denials', 'Permanently blocked passkeys'
		]);
		expect(screen.getAllByRole('term').map(term => term.textContent)).toEqual([
			'Allowed by the AAGUID list', 'Blocked by the AAGUID list', 'Missing user verification (UV)',
			'Attestation below the required level', 'Suspected cloning', 'Revoked'
		]);
		expect(screen.getAllByRole('definition').map(dd => dd.querySelector('bdi[dir="auto"]')?.textContent))
			.toEqual(['1,234', '89', '32', '15', '7', '2']);
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('remain permanently blocked. Revoked passkeys cannot be used again.');
		expect(status.querySelector('dl')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(privateRead).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private');
	});

	it('distinguishes no activity, allowed enrollments, individual denials and independent permanent blocks', async () => {
		const { rerender } = render(Panel, { props: { summary: empty } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('No enrollments, denials or blocked passkeys reported.');
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(Array(6).fill('0'));
		await rerender({ summary: { ...empty, allowedEnrollments: Number.MAX_SAFE_INTEGER } });
		expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		expect(status).toHaveTextContent('No denials or permanently blocked passkeys reported.');
		for (const field of ['blockedEnrollments', 'uvMissingDenials', 'attestationRejections']) {
			await rerender({ summary: { ...empty, [field]: 1 } });
			expect(status).toHaveTextContent(/^The policy blocked some attempts\.$/);
		}
		await rerender({ summary: { ...empty, cloneLatches: 1 } });
		expect(status).toHaveTextContent(/^Passkeys suspected of cloning remain permanently blocked\.$/);
		await rerender({ summary: { ...empty, revocationLatches: 1 } });
		expect(status).toHaveTextContent(/^Revoked passkeys cannot be used again\.$/);
		expect(screen.getByRole('status')).toBe(status);
	});

	it('withdraws the entire view and action for incomplete, inherited and invalid counts', async () => {
		const onRefresh = vi.fn();
		const { container, rerender } = render(Panel, { props: { summary, onRefresh } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [
			undefined, null, {}, 'private', Object.assign([], summary), Object.assign(() => {}, summary),
			{ ...summary, allowedEnrollments: Number.MAX_SAFE_INTEGER + 1 }, { ...summary, blockedEnrollments: false },
			{ ...summary, uvMissingDenials: '1' }, { ...summary, attestationRejections: NaN },
			{ ...summary, cloneLatches: Infinity }, { ...summary, revocationLatches: 0.1 }
		];
		for (const field of Object.keys(summary)) {
			const inherited = { ...summary };
			Object.setPrototypeOf(inherited, summary);
			Reflect.deleteProperty(inherited, field);
			invalid.push(inherited, { ...summary, [field]: -1 });
		}
		for (const value of invalid) {
			await rerender({ summary: value as PasskeyAaguidAllowSummary | null });
			expect(screen.getByRole('status')).toBe(status);
			expect(status).toHaveTextContent('Passkey counts are unavailable.');
			expect(container.querySelector('h3, dl, button')).toBeNull();
			expect(container.innerHTML).not.toContain('private');
		}
		expect(onRefresh).not.toHaveBeenCalled();
		await rerender({ summary });
		expect(screen.getByRole('button')).toHaveAttribute('aria-describedby', status.id);
	});

	it('contains a throwing count getter without disclosing its error or a partial snapshot', () => {
		const data = { ...summary, get cloneLatches(): number { throw new Error('private-error'); } };
		const { container } = render(Panel, { props: { summary: data, onRefresh: vi.fn() } });
		expect(screen.getByRole('status')).toHaveTextContent('Passkey counts are unavailable.');
		expect(container.querySelector('dl, button')).toBeNull();
		expect(container.innerHTML).not.toContain('private-error');
	});

	it('rechecks ownership after a getter deletes a later count with a valid prototype fallback', () => {
		const fallback = vi.fn(() => 0);
		const data = { ...summary };
		Object.setPrototypeOf(data, { get revocationLatches() { return fallback(); } });
		const first = vi.fn(() => {
			Reflect.deleteProperty(data, 'revocationLatches');
			return 1;
		});
		Object.defineProperty(data, 'allowedEnrollments', { get: first });
		const { container } = render(Panel, { props: { summary: data, onRefresh: vi.fn() } });
		expect(first).toHaveBeenCalledOnce();
		expect(fallback).not.toHaveBeenCalled();
		expect(screen.getByRole('status')).toHaveTextContent('Passkey counts are unavailable.');
		expect(container.querySelector('dl, button')).toBeNull();
	});

	it('reads each aggregate once across locale changes and strips invisible formatting from numbers', async () => {
		const read = vi.fn(() => 1234);
		const data = { ...summary, get allowedEnrollments() { return read(); } };
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			() => '\u034f\u0000\u0085\u202e\u061c\u20661\u2028,\u200b23\u20294\u2069\ufeff\u034f'
		);
		render(Panel, { props: { summary: data } });
		setLocale('zh');
		await tick();
		expect(read).toHaveBeenCalledOnce();
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(Array(6).fill('1,234'));
	});
});

describe('Refresh counts', () => {
	it('invokes a bare callback once, preserves warnings and focus, redacts errors and allows retry', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(task.promise).mockResolvedValueOnce('private-result');
		const { container } = render(Panel, { props: { summary, onRefresh } });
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
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAccessibleDescription(/permanently blocked.*Revoked passkeys.*Refreshing counts…/);
		expect(button.querySelector('.sj-spinner--16')?.parentElement).toHaveAttribute('aria-hidden', 'true');
		expect(screen.getByRole('status')).toBe(status);
		task.reject(new Error('private-failure'));
		await expect(task.promise).rejects.toThrow('private-failure');
		await tick();
		expect(status).toHaveTextContent(/permanently blocked.*Could not refresh the counts. Please try again./);
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(container.innerHTML).not.toContain('private');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(status).toHaveTextContent(/Revoked passkeys.*Refresh requested\.$/);
		expect(container.innerHTML).not.toContain('private');
		expect(button).toHaveFocus();
	});

	it.each(['summary', 'callback', 'withdrawal'])('ignores obsolete feedback after %s changes', async change => {
		const old = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(old.promise).mockReturnValueOnce(next.promise);
		const { rerender } = render(Panel, { props: { summary, onRefresh } });
		const status = screen.getByRole('status');
		await fireEvent.click(screen.getByRole('button'));
		if (change === 'withdrawal') {
			await rerender({ summary: null });
			expect(status).toHaveTextContent(/^Passkey counts are unavailable\. Please try again later\.$/);
			await rerender({ summary });
		} else if (change === 'callback') {
			await rerender({ onRefresh: () => next.promise });
		} else {
			await rerender({ summary: { ...summary } });
		}
		const button = screen.getByRole('button');
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		if (change === 'callback') old.resolve();
		else old.reject(new Error('obsolete'));
		await Promise.allSettled([old.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(status).toHaveTextContent('Refreshing counts…');
		next.resolve();
		await next.promise;
		await tick();
		expect(status).toHaveTextContent('Refresh requested.');
	});

	it.each(['summary', 'callback', 'invalid callback'])('moves focus before disconnect on %s withdrawal', async change => {
		const props = { summary, onRefresh: vi.fn() };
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
		if (change === 'summary') await first.rerender({ summary: null });
		else await first.rerender({ onRefresh: change === 'callback' ? undefined : true as unknown as () => void });
		expect(connectedAtBlur).toEqual([true]);
		expect(own.queryByRole('button')).toBeNull();
		expect(own.getByRole('heading', { level: 2 })).toHaveFocus();
		outside.focus();
		await first.rerender(props);
		await first.rerender({ summary: null });
		expect(outside).toHaveFocus();
	});

	it('localizes pending work and synchronous failures in place with formal retry guidance', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => void | Promise<void>>(() => { throw new Error('private'); })
			.mockReturnValueOnce(task.promise);
		const { rerender } = render(Panel, { props: { summary, onRefresh } });
		const region = screen.getByRole('region');
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveAccessibleName('Passkey-Richtlinie (WebAuthn)');
		expect(button).toHaveAccessibleName('Statistik aktualisieren');
		expect(status.textContent).toContain('blockiert. Statistik wird aktualisiert…');
		expect(screen.getByText('1.234')).toBeVisible();
		task.resolve();
		await task.promise;
		await tick();
		await fireEvent.click(button);
		expect(status).toHaveTextContent('Versuchen Sie es erneut.');
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(status.textContent).toContain('已永久停用。已撤销的通行密钥无法再次使用。');
		expect(status.textContent).toContain('部分请求。无法刷新统计数据。请您重试。');
		expect(screen.getByText('1,234')).toBeVisible();
		expect(region.innerHTML).not.toContain('private');
		expect(button).toHaveFocus();
		await rerender({ summary: null });
		expect(status).toHaveTextContent('暂时无法获取通行密钥统计数据。请您稍后再试。');
	});
});

describe('Passkey policy panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.passkey-panel :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels, aligns the spinner and preserves both touch dimensions', () => {
		expect(style('.spinner')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({
			height: 'auto', whiteSpace: 'normal', maxWidth: '100%',
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		const hover = '.passkey-panel :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
	});

	it('keeps the busy button opaque with a visible border at rest, on hover and on press', () => {
		expect(style('.passkey-panel :global(button.sj-btn[aria-disabled="true"])')?.cursor).toBe('wait');
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.passkey-panel :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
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

	it('preserves the panel boundary and visible focus on the heading and refresh button', () => {
		for (const selector of ['.passkey-panel', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('.dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
		for (const selector of ['h2:focus', '.passkey-panel :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
	});
});
