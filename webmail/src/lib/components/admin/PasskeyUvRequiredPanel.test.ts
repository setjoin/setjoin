import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type PasskeyUvRequiredSummary } from './PasskeyUvRequiredPanel.svelte';
import source from './PasskeyUvRequiredPanel.svelte?raw';

const summary: PasskeyUvRequiredSummary = {
	verifiedAssertions: 1234, uvMissingDenials: 17, syncedKeyBlocks: 9, compromisedUserLatches: 3
};
const empty: PasskeyUvRequiredSummary = {
	verifiedAssertions: -0, uvMissingDenials: 0, syncedKeyBlocks: -0, compromisedUserLatches: 0
};
const clear = 'No denials, blocked sign-ins or compromised accounts reported.';
const missingUv = 'Some assertions lacked user verification and were denied.';
const synced = 'Sign-ins with synced passkeys were blocked.';
const compromised = 'Passkey sign-in remains blocked for compromised accounts.';
const allWarnings = [compromised, missingUv, synced].join(' ');
const failed = 'Could not refresh the counts. Please try again.';

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

function expectStatus(message: string, severity: 'info' | 'warning' | 'critical') {
	const status = screen.getByRole('status');
	expect(status.textContent).toBe(message);
	const dot = status.querySelector('.status-dot');
	expect(dot).toHaveAttribute('aria-hidden', 'true');
	expect(dot?.classList.contains('warning')).toBe(severity === 'warning');
	expect(dot?.classList.contains('critical')).toBe(severity === 'critical');
}

function expectUnavailable() {
	expectStatus('Passkey counts are unavailable. Please try again later.', 'warning');
	expect(screen.queryByRole('definition')).toBeNull();
	expect(screen.queryByRole('button')).toBeNull();
}

describe('Passkey user presence and verification', () => {
	it('pairs each count with its label and never reads credential or identity fields', async () => {
		const privateRead = vi.fn(() => 'private-data');
		const input = {
			...summary,
			get credentialId() { return privateRead(); },
			get rpId() { return privateRead(); },
			get rpIdHash() { return privateRead(); },
			get userId() { return privateRead(); },
			get users() { return privateRead(); }
		};
		const reads = Object.entries(summary).map(([key, value]) => {
			const read = vi.fn(() => value);
			Object.defineProperty(input, key, { get: read });
			return read;
		});
		const { container } = render(Panel, { props: { summary: input } });
		const panel = screen.getByRole('region', { name: 'Passkey checks (UP/UV)' });
		expect(panel).toHaveAttribute('lang', 'en');
		const status = within(panel).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('dl')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getAllByRole('term').map(term => term.textContent)).toEqual([
			'Verified assertions with user presence (UP) and user verification (UV)',
			'Assertions denied for missing UV',
			'Blocked sign-ins with synced passkeys', 'Accounts flagged as compromised'
		]);
		expect(screen.getAllByRole('definition').map(dd => dd.querySelector('bdi[dir="auto"]')?.textContent))
			.toEqual(['1,234', '17', '9', '3']);
		expectStatus(allWarnings, 'critical');
		setLocale('de');
		await tick();
		expect(screen.getByText('1.234')).toBeVisible();
		for (const read of reads) expect(read).toHaveBeenCalledOnce();
		expect(privateRead).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private-data');
	});

	it('distinguishes no activity from verified assertions and normalizes negative zero', async () => {
		const { rerender } = render(Panel, { props: { summary: empty } });
		expectStatus('No passkey activity or compromised accounts reported.', 'info');
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0']);
		await rerender({ summary: { ...empty, verifiedAssertions: Number.MAX_SAFE_INTEGER } });
		expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		expectStatus(clear, 'info');
	});

	it.each([
		[1, 0, 0, missingUv],
		[0, 1, 0, synced],
		[0, 0, 1, compromised],
		[1, 1, 0, missingUv + ' ' + synced],
		[1, 0, 1, compromised + ' ' + missingUv],
		[0, 1, 1, compromised + ' ' + synced],
		[1, 1, 1, allWarnings]
	] as const)('announces UV denials=%i, sync blocks=%i and compromised accounts=%i without verified assertions',
		(uvMissingDenials, syncedKeyBlocks, compromisedUserLatches, message) => {
			const input = { verifiedAssertions: 0, uvMissingDenials, syncedKeyBlocks, compromisedUserLatches };
			render(Panel, { props: { summary: input } });
			expectStatus(message, compromisedUserLatches ? 'critical' : 'warning');
		}
	);

	it.each([
		['controls, bidi marks and line separators', '\u0000\u000c\u0085\u2066\u202e\u2028\u2029\u034f'],
		['Hangul fillers', '\u115f\u1160\u3164\uffa0'],
		['variation selectors', '\u180b\u180f\ufe00\ufe0f\u{e0100}\u{e01ef}'],
		['Zs space separators', ' \u00a0\u1680\u2000\u2007\u200a\u202f\u205f\u3000']
	])('removes %s throughout each formatted count', (_, hidden) => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue((n: number) =>
			hidden + String(n).split('').join(hidden) + hidden);
		render(Panel, { props: { summary } });
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['1234', '17', '9', '3']);
	});

	it('withdraws all counts and refresh on invalid input, then recovers in place', async () => {
		const onRefresh = vi.fn();
		const { rerender } = render(Panel, { props: { summary, onRefresh } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [null, undefined, {}, 'private', Object.assign([], summary), Object.assign(() => {}, summary)];
		for (const key of Object.keys(summary)) {
			const missing = { ...summary };
			Reflect.deleteProperty(missing, key);
			invalid.push(missing, Object.setPrototypeOf({ ...missing }, summary));
			for (const value of [-1, 0.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, '1', true, null, 1n, [1]]) {
				invalid.push({ ...summary, [key]: value });
			}
		}
		for (const value of invalid) {
			await rerender({ summary: value as PasskeyUvRequiredSummary | null });
			expectUnavailable();
			expect(screen.getByRole('status')).toBe(status);
		}
		await rerender({ summary });
		expect(screen.getByRole('status')).toBe(status);
		expectStatus(allWarnings, 'critical');
		expect(screen.getByRole('button')).toBeVisible();
		expect(screen.getByText('1,234')).toBeVisible();
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it.each(Object.keys(summary))('fails closed when the %s getter throws', field => {
		const input = Object.defineProperty({ ...summary }, field, {
			get() { throw new Error('private-getter'); }
		});
		const { container } = render(Panel, { props: { summary: input, onRefresh: vi.fn() } });
		expectUnavailable();
		expect(container.innerHTML).not.toContain('private-getter');
	});

	it('withdraws the summary if the ownership check itself throws', () => {
		const input = new Proxy(summary, {
			getOwnPropertyDescriptor() { throw new Error('private-descriptor'); }
		});
		const { container } = render(Panel, { props: { summary: input, onRefresh: vi.fn() } });
		expectUnavailable();
		expect(container.innerHTML).not.toContain('private-descriptor');
	});

	it.each([
		['verifiedAssertions', 'uvMissingDenials'],
		['uvMissingDenials', 'syncedKeyBlocks'],
		['syncedKeyBlocks', 'compromisedUserLatches']
	])('rejects prototype fallback if reading %s removes %s', (earlier, later) => {
		const inherited = vi.fn(() => 88);
		const changing = { ...summary };
		Object.setPrototypeOf(changing, Object.defineProperty({}, later, { get: inherited }));
		Object.defineProperty(changing, earlier, {
			get() {
				Reflect.deleteProperty(changing, later);
				return 1;
			}
		});
		render(Panel, { props: { summary: changing, onRefresh: vi.fn() } });
		expect(Object.hasOwn(changing, later)).toBe(false);
		expect(inherited).not.toHaveBeenCalled();
		expectUnavailable();
	});
});

describe('Refresh counts', () => {
	it('keeps focus, prevents duplicate requests and reports failure and retry without exposing details', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(pending.promise).mockResolvedValueOnce('private-result');
		const { container } = render(Panel, { props: { summary: { ...empty, verifiedAssertions: 1 }, onRefresh } });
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
		expect(onRefresh.mock.contexts).toEqual([undefined]);
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button.querySelector('.sj-spinner--16')?.parentElement).toHaveAttribute('aria-hidden', 'true');
		expectStatus(clear + ' Refreshing counts…', 'info');
		pending.reject(new Error('private-error'));
		await expect(pending.promise).rejects.toThrow('private-error');
		await tick();
		expectStatus(clear + ' ' + failed, 'warning');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(container.innerHTML).not.toContain('private');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expectStatus(clear + ' Refresh requested.', 'info');
		expect(screen.getByRole('status')).toBe(status);
		expect(container.innerHTML).not.toContain('private');
		expect(button).toHaveFocus();
	});

	it('keeps all warnings alongside a synchronous failure across live locale changes', async () => {
		const onRefresh = () => { throw new Error('private'); };
		const { rerender } = render(Panel, { props: { summary, onRefresh } });
		const panel = screen.getByRole('region');
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		expectStatus(allWarnings + ' ' + failed, 'critical');
		expect(panel.innerHTML).not.toContain('private');
		setLocale('de');
		await tick();
		expect(panel).toHaveAttribute('lang', 'de');
		expect(panel).toHaveAccessibleName('Passkey-Prüfungen (UP/UV)');
		expect(button).toHaveAccessibleName('Statistik aktualisieren');
		expectStatus('Für kompromittierte Konten bleibt die Anmeldung mit Passkeys gesperrt. ' +
			'Einige Assertions wurden wegen fehlender Benutzerverifizierung abgelehnt. ' +
			'Anmeldungen mit synchronisierten Passkeys wurden blockiert. ' +
			'Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.', 'critical');
		setLocale('zh');
		await tick();
		expect(panel).toHaveAttribute('lang', 'zh');
		expect(panel).toHaveAccessibleName('通行密钥检查（UP/UV）');
		expect(screen.getByText('1,234')).toBeVisible();
		expect(button).toHaveAccessibleName('刷新统计');
		expect(button).toHaveFocus();
		expectStatus('已失陷的账户仍无法使用通行密钥登录。部分断言因缺少用户验证而被拒绝。' +
			'使用同步通行密钥的登录请求已被拦截。无法刷新统计数据。请您重试。', 'critical');
		await rerender({ summary: null });
		expectStatus('暂时无法获取通行密钥统计数据。请您稍后再试。', 'warning');
		setLocale('de');
		await tick();
		expectStatus('Die Passkey-Statistik ist nicht verfügbar. Versuchen Sie es später erneut.', 'warning');
		expect(screen.getByRole('status')).toBe(status);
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
			expectUnavailable();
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
		expectStatus(allWarnings + ' Refreshing counts…', 'critical');
		next.resolve();
		await next.promise;
		await tick();
		expectStatus(allWarnings + ' Refresh requested.', 'critical');
		expect(screen.getByRole('status')).toBe(status);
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
});

describe('Passkey checks panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const button = '.passkey-uv-required :global(button.sj-btn)';
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels and provides a 44 by 44 target on coarse pointers and narrow screens', () => {
		expect(style('.refresh-icon')?.display).toBe('inline-flex');
		expect(style('.passkey-uv-required')?.minWidth).toMatch(/^0(?:px)?$/);
		expect(style('.passkey-uv-required')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style(button)).toMatchObject({
			minHeight: 'var(--control-height)', paddingBlock: 'var(--space-1)', height: 'auto', maxWidth: '100%', whiteSpace: 'normal'
		});
		const spacing = readFileSync(join(dirname(fileURLToPath(import.meta.url)), '../../theme/spacing.css'), 'utf8');
		expect(spacing).toMatch(/--touch-target-min:\s*44px;/);
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
	});

	it('preserves the disabled border at rest, on hover and while pressed in both color modes', () => {
		const hover = '.passkey-uv-required :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--text-caption)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.passkey-uv-required :global(button.sj-btn[aria-disabled="true"])')).toMatchObject({ cursor: 'wait' });
		for (const state of ['', ':hover', ':active']) {
			const selector = '.passkey-uv-required :global(button.sj-btn[aria-disabled="true"]' + state + ')';
			expect(style(selector, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)',
				color: 'var(--text-secondary)', opacity: '1'
			});
			expect(style(selector, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(selector, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(selector, forced)?.borderColor).toMatch(/^GrayText$/i);
			expect(style(selector, forced)?.opacity).toBe('1');
		}
	});

	it('shows keyboard and programmatic focus and preserves status contrast in forced colors', () => {
		for (const selector of ['h2:focus', '.passkey-uv-required :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.passkey-uv-required', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});
