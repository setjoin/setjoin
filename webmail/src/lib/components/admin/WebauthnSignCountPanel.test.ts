import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type WebauthnSignCountSummary } from './WebauthnSignCountPanel.svelte';
import source from './WebauthnSignCountPanel.svelte?raw';

const summary: WebauthnSignCountSummary = {
	cloneLatches: 2, rpIdMismatches: 3, originMismatches: 7, uvRequiredBlocks: 1234, expiredChallenges: 9
};
const empty: WebauthnSignCountSummary = {
	cloneLatches: 0, rpIdMismatches: -0, originMismatches: 0, uvRequiredBlocks: -0, expiredChallenges: 0
};

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('WebAuthn passkey security', () => {
	it('prioritizes a permanent clone block and projects only the five aggregates', () => {
		const readPrivate = vi.fn(() => 'private-value');
		const data = {
			...summary, credentialId: 'private-id', publicKey: 'private-key', challenge: 'private-challenge',
			email: 'private@example.invalid', get credentials() { return readPrivate(); }
		};
		const { container } = render(Panel, { props: { summary: data } });
		const region = screen.getByRole('region', { name: 'Passkey security (WebAuthn)' });
		expect(region).toHaveAttribute('lang', 'en');
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent(/signCount.*possible cloning.*permanently blocked/);
		expect(status.querySelector('dl')).toBeNull();
		expect(screen.getAllByRole('term').map(term => term.textContent)).toEqual([
			'Passkeys blocked for suspected cloning', 'RP ID mismatches', 'Origin mismatches',
			'Required user verification (UV) missing', 'Expired challenges rejected'
		]);
		expect(screen.getAllByRole('definition').map(dd => dd.querySelector('bdi[dir="auto"]')?.textContent))
			.toEqual(['2', '3', '7', '1,234', '9']);
		expect(readPrivate).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toMatch(/private|@/);
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('distinguishes unavailable, zero and each refusal in one persistent status', async () => {
		const { rerender } = render(Panel, { props: { summary: null, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('Passkey counts are unavailable');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('definition')).toBeNull();
		await rerender({ summary: empty });
		expect(status).toHaveTextContent('No clone alerts or rejected sign-ins reported.');
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0', '0']);
		for (const change of [{ rpIdMismatches: 1 }, { originMismatches: 1 }]) {
			await rerender({ summary: { ...empty, ...change } });
			expect(status).toHaveTextContent('RP ID or origin did not match');
		}
		await rerender({ summary: { ...empty, uvRequiredBlocks: Number.MAX_SAFE_INTEGER } });
		expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		expect(status).toHaveTextContent('authenticator did not verify the user');
		await rerender({ summary: { ...empty, expiredChallenges: 1 } });
		expect(status).toHaveTextContent('Sign-ins were rejected because the challenges had expired.');
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByRole('button')).toHaveAttribute('aria-describedby', status.id);
	});

	it('withdraws all counts and the action on malformed, inherited or unreadable fields', async () => {
		const onRefresh = vi.fn();
		const { rerender, container } = render(Panel, { props: { summary, onRefresh } });
		const status = screen.getByRole('status');
		const inherited = Object.assign(Object.create({ cloneLatches: 1 }) as object, {
			rpIdMismatches: 0, originMismatches: 0, uvRequiredBlocks: 0, expiredChallenges: 0
		});
		for (const invalid of [
			undefined, {}, Object.assign([], summary), Object.assign(() => {}, summary), inherited,
			{ ...summary, cloneLatches: -1 }, { ...summary, rpIdMismatches: 1.5 },
			{ ...summary, originMismatches: Infinity }, { ...summary, uvRequiredBlocks: NaN },
			{ ...summary, expiredChallenges: Number.MAX_SAFE_INTEGER + 1 },
			{ ...summary, cloneLatches: '0' }, { ...summary, uvRequiredBlocks: false },
			{ ...summary, expiredChallenges: null }, { ...summary, originMismatches: 'private-value' },
			{ ...summary, get rpIdMismatches() { throw new Error('private-value'); } }
		]) {
			await rerender({ summary: invalid as WebauthnSignCountSummary });
			expect(status).toHaveTextContent('Passkey counts are unavailable');
			expect(screen.queryByRole('definition')).toBeNull();
			expect(screen.queryByRole('button')).toBeNull();
			expect(container.innerHTML).not.toContain('private-value');
		}
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it('strips controls, format marks, separators and grapheme joiners from formatted numbers', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			() => '\u034f\u0000\u0085\u202e\u061c\u20661\u2028,\u200b23\u20294\u2069\ufeff\u034f'
		);
		render(Panel, { props: { summary } });
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(Array<string>(5).fill('1,234'));
	});
});

describe('Refresh counts', () => {
	it('keeps the clone warning and focus, blocks repeat clicks, redacts errors and allows retry', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(task.promise);
		const { container } = render(Panel, { props: { summary, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		button.focus();
		button.click();
		button.click();
		await tick();
		await fireEvent.click(button);
		expect(onRefresh.mock.calls).toEqual([[]]);
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAccessibleDescription(/permanently blocked\. Refreshing counts…/);
		expect(button.querySelector('.sj-spinner--16')?.parentElement).toHaveAttribute('aria-hidden', 'true');
		expect(screen.getByRole('status')).toBe(status);
		task.reject(new Error('private-value'));
		await waitFor(() => expect(button).toHaveAttribute('aria-busy', 'false'));
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(status).toHaveTextContent('permanently blocked. Could not refresh the counts.');
		expect(container.innerHTML).not.toContain('private-value');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(status).toHaveTextContent('permanently blocked. Refresh requested.');
		expect(button).toHaveFocus();
	});

	it.each(['callback', 'snapshot', 'withdrawal'])('ignores a stale result after %s changes', async change => {
		const old = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(old.promise).mockReturnValueOnce(next.promise);
		const { rerender } = render(Panel, { props: { summary, onRefresh } });
		await fireEvent.click(screen.getByRole('button'));
		if (change === 'withdrawal') await rerender({ summary: null });
		if (change === 'callback') await rerender({ onRefresh: () => next.promise });
		else await rerender({ summary: { ...summary } });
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
		expect(screen.getByRole('status')).toHaveTextContent('Refreshing counts…');
		next.resolve();
		await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('Refresh requested.'));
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

	it('keeps pending work across locale changes and uses formal, localized recovery guidance', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => void | Promise<void>>(() => { throw new Error('private-value'); })
			.mockReturnValueOnce(task.promise);
		const { container } = render(Panel, { props: { summary, onRefresh } });
		const region = screen.getByRole('region');
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(button).toHaveAccessibleName('Statistik aktualisieren');
		expect(status.textContent).toContain('dauerhaft gesperrt. Statistik wird aktualisiert…');
		expect(screen.getByText('1.234')).toBeVisible();
		task.resolve();
		await waitFor(() => expect(button).toHaveAttribute('aria-busy', 'false'));
		await fireEvent.click(button);
		expect(status).toHaveTextContent('Versuchen Sie es erneut.');
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(status.textContent).toContain('已永久停用。无法刷新统计数据。请您重试。');
		expect(screen.getByText('1,234')).toBeVisible();
		expect(container.innerHTML).not.toContain('private-value');
		expect(button).toHaveFocus();
	});
});

describe('Passkey panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.webauthn-panel :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels, aligns the spinner, and preserves both touch dimensions and enabled hover', () => {
		expect(style('.spinner')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({
			height: 'auto', whiteSpace: 'normal', maxWidth: '100%', borderColor: 'var(--border-hover)'
		});
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minHeight: 'var(--touch-target-min)', minWidth: 'var(--touch-target-min)'
		});
		const hover = '.webauthn-panel :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(hover)?.borderColor).toBe('var(--border-active)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
	});

	it('preserves visible focus on the heading and action, including in forced colors', () => {
		for (const selector of ['h2:focus', '.webauthn-panel :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.webauthn-panel', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('.dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});

	it('preserves the wait cursor and disabled contrast at rest, on hover and on press', () => {
		expect(style('.webauthn-panel :global(button.sj-btn[aria-disabled="true"])')?.cursor).toBe('wait');
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.webauthn-panel :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
			expect(style(disabled, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)',
				color: 'var(--text-secondary)', opacity: ''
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
