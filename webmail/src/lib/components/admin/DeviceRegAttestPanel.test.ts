import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type DeviceRegAttestReport } from './DeviceRegAttestPanel.svelte';
import source from './DeviceRegAttestPanel.svelte?raw';

const report: DeviceRegAttestReport = {
	attestedDevices: 1234, keyFloorRefusals: 12, nonceReplayBlocks: 5, wipeFencedLatches: 2
};
const empty: DeviceRegAttestReport = {
	attestedDevices: -0, keyFloorRefusals: 0, nonceReplayBlocks: -0, wipeFencedLatches: 0
};
const unavailable = 'Attestation counts are unavailable. Please try again later.';
const quiet = 'No registration refusals or blocks reported.';
const failed = 'Could not refresh counts. Please try again.';
const warnings = {
	keyFloorRefusals: 'Registrations were refused because the keys were too weak.',
	nonceReplayBlocks: 'Attempts to reuse a nonce were blocked.',
	wipeFencedLatches: 'Registration remains blocked for devices flagged for a wipe.'
} satisfies Record<Exclude<keyof DeviceRegAttestReport, 'attestedDevices'>, string>;
const allWarnings = Object.values(warnings).join(' ');

function expectStatus(status: HTMLElement, text: string, warning: boolean) {
	expect(screen.getByRole('status')).toBe(status);
	expect(status.textContent).toBe(text);
	expect(status.querySelector('.dot')).toHaveAttribute('aria-hidden', 'true');
	expect(status.classList.contains('warning')).toBe(warning);
}

function expectUnavailable(status: HTMLElement) {
	expectStatus(status, unavailable, true);
	expect(screen.queryByRole('definition')).toBeNull();
	expect(screen.queryByRole('button')).toBeNull();
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('Device registration attestation', () => {
	it('reads only aggregate counts and keeps registration evidence out of the DOM', () => {
		const read = vi.fn((target: DeviceRegAttestReport, key: keyof DeviceRegAttestReport) => target[key]);
		const enumerate = vi.fn(() => { throw new Error('private'); });
		const extra = {
			...report, deviceId: 'private-device', nonce: 'private-nonce', spki: 'private-key', email: 'private-email'
		};
		const input = new Proxy(extra, { get: read, ownKeys: enumerate });
		const { container } = render(Panel, { props: { report: input } });
		const region = screen.getByRole('region', { name: 'Device registration attestation' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getAllByRole('term').map(node => node.textContent)).toEqual([
			'Attested devices', 'Refusals for insufficient key strength',
			'Blocked nonce replays', 'Persistent registration blocks after a wipe request'
		]);
		expect(screen.getAllByRole('definition').map(dd => dd.querySelector('bdi[dir="auto"]')?.textContent))
			.toEqual(['1,234', '12', '5', '2']);
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('dl')).toBeNull();
		expectStatus(status, allWarnings, true);
		expect(read.mock.calls.map(([, key]) => key)).toEqual(Object.keys(report));
		expect(enumerate).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private');
	});

	it('names each warning independently and never treats attested devices as a warning', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['0', '0', '0', '0']);
		expectStatus(status, quiet, false);
		await rerender({ report: { ...empty, attestedDevices: Number.MAX_SAFE_INTEGER } });
		expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		expectStatus(status, quiet, false);
		for (const [key, message] of Object.entries(warnings)) {
			await rerender({ report: { ...empty, [key]: 1 } });
			expectStatus(status, message, true);
		}
	});

	it('isolates numbers and strips controls, bidi marks, line separators and grapheme joiners', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u0000\u0085\u2066\u034f' + n + '\u202e\u2028\u2029\u2069\u034f'
		);
		render(Panel, { props: { report } });
		const counts = screen.getByRole('region').querySelectorAll('dd bdi[dir="auto"]');
		expect(Array.from(counts, node => node.textContent)).toEqual(['1234', '12', '5', '2']);
	});

	it.each(Object.keys(report))('rejects an inherited or throwing %s without disclosing the error', async key => {
		const inherited = { ...report };
		Object.setPrototypeOf(inherited, report);
		Reflect.deleteProperty(inherited, key);
		const { rerender, container } = render(Panel, { props: { report: inherited, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expectUnavailable(status);

		const read = vi.fn(() => { throw new Error('private'); });
		const throwing = Object.defineProperty({ ...report }, key, { get: read });
		await rerender({ report });
		expect(screen.getByRole('button')).toBeVisible();
		await rerender({ report: throwing });
		expect(read).toHaveBeenCalledTimes(1);
		expectUnavailable(status);
		expect(container.innerHTML).not.toContain('private');
	});

	it.each(Object.keys(warnings))(
		'never falls back to the prototype if an earlier getter removes %s', key => {
			const fallback = vi.fn(() => 17);
			const input = { ...report };
			Object.setPrototypeOf(input, Object.defineProperty({}, key, { get: fallback }));
			const remove = vi.fn(() => {
				Reflect.deleteProperty(input, key);
				return 1;
			});
			Object.defineProperty(input, 'attestedDevices', { get: remove });
			render(Panel, { props: { report: input, onRefresh: vi.fn() } });
			expect(remove).toHaveBeenCalledTimes(1);
			expect(fallback).not.toHaveBeenCalled();
			expectUnavailable(screen.getByRole('status'));
		}
	);

	it('withdraws the entire report and refresh action on invalid data and recovers in place', async () => {
		const onRefresh = vi.fn();
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [
			null, undefined, {}, 'private', Object.assign([], report), Object.assign(() => {}, report),
			{ ...report, attestedDevices: Number.MAX_SAFE_INTEGER + 1 }, { ...report, keyFloorRefusals: 0.5 },
			{ ...report, nonceReplayBlocks: NaN }, { ...report, wipeFencedLatches: Infinity },
			{ ...report, attestedDevices: false }, { ...report, keyFloorRefusals: '1' },
			{ ...report, nonceReplayBlocks: -1 }, { ...report, wipeFencedLatches: null }
		];
		for (const value of invalid) {
			await rerender({ report: value as DeviceRegAttestReport | null });
			expectUnavailable(status);
			await rerender({ report });
			expectStatus(status, allWarnings, true);
			expect(screen.getByRole('button')).toHaveAttribute('aria-describedby', status.id);
		}
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it('localizes warnings and formal retry guidance without rereading counts or losing focus', async () => {
		const read = vi.fn(() => report.attestedDevices);
		const input = { ...report, get attestedDevices() { return read(); } };
		const onRefresh = () => { throw new Error('private'); };
		const { rerender } = render(Panel, { props: { report: input, onRefresh } });
		const region = screen.getByRole('region');
		const status = within(region).getByRole('status');
		const button = within(region).getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expectStatus(status, allWarnings + ' ' + failed, true);
		expect(region.innerHTML).not.toContain('private');
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveAccessibleName('Attestierung bei der Geräteregistrierung');
		expect(screen.getByText('1.234')).toBeVisible();
		expect(button).toHaveAccessibleName('Statistik aktualisieren');
		expectStatus(status, 'Registrierungen wurden abgelehnt, weil die Schlüssel zu schwach waren. ' +
			'Registrierungsversuche mit wiederverwendeter Nonce wurden blockiert. ' +
			'Geräte mit Löschanforderung bleiben für die Registrierung gesperrt. ' +
			'Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.', true);
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveAccessibleName('设备注册证明');
		expect(screen.getByText('1,234')).toBeVisible();
		expect(button).toHaveAccessibleName('刷新统计');
		expectStatus(status, '部分密钥未达到注册所需的最低强度，相关注册请求已被拒绝。已拦截重复使用随机数的注册请求。已标记为待擦除的设备仍无法注册。' +
			'无法刷新统计数据。请您重试。', true);
		expect(button).toHaveFocus();
		expect(read).toHaveBeenCalledOnce();
		await rerender({ report: null });
		expectStatus(status, '暂时无法获取设备证明统计数据。请您稍后再试。', true);
	});
});

describe('Refresh counts', () => {
	it('announces a refresh failure even when all counts are zero', async () => {
		const onRefresh = vi.fn().mockRejectedValueOnce(new Error('private')).mockResolvedValueOnce('private');
		const { container } = render(Panel, { props: { report: empty, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		expectStatus(status, quiet + ' ' + failed, true);
		expect(onRefresh.mock.contexts[0]).toBeUndefined();
		expect(container.innerHTML).not.toContain('private');
		await fireEvent.click(button);
		expectStatus(status, quiet + ' Refresh requested.', false);
		expect(container.innerHTML).not.toContain('private');
	});

	it('prevents duplicate requests without dropping focus or hiding warnings, redacts failures and allows retry', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(pending.promise).mockResolvedValueOnce(undefined);
		const { container } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		const status = screen.getByRole('status');
		expect(button).toHaveAttribute('type', 'button');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		const icon = button.querySelector('svg');
		expect(icon).toHaveAttribute('width', '16');
		expect(icon).toHaveAttribute('height', '16');
		expect(icon).toHaveAttribute('aria-hidden', 'true');
		button.focus();
		button.click();
		button.click();
		await tick();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(button).toHaveFocus();
		expect(button).not.toBeDisabled();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expectStatus(status, allWarnings + ' Refreshing counts…', true);
		expect(button).toHaveAccessibleDescription(allWarnings + ' Refreshing counts…');
		const spinner = button.querySelector('.sj-spinner--16');
		expect(spinner?.parentElement).toHaveAttribute('aria-hidden', 'true');
		expect(spinner).toHaveAttribute('aria-label', 'Refreshing counts…');
		expect(button).toHaveAccessibleName('Refresh counts');
		pending.reject(new Error('private'));
		await waitFor(() => expectStatus(status, allWarnings + ' ' + failed, true));
		expect(container.innerHTML).not.toContain('private');
		expect(button.querySelector('.sj-spinner--16')).toBeNull();
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expectStatus(status, allWarnings + ' Refresh requested.', true);
		expect(button).toHaveFocus();
	});

	it.each(['report', 'callback', 'withdrawal'])('ignores obsolete feedback after %s changes', async change => {
		const old = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(old.promise).mockReturnValueOnce(next.promise);
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		await fireEvent.click(screen.getByRole('button'));
		if (change === 'withdrawal') {
			await rerender({ report: null });
			expectUnavailable(status);
			await rerender({ report });
		} else if (change === 'callback') {
			await rerender({ onRefresh: () => next.promise });
		} else {
			await rerender({ report: { ...report } });
		}
		const button = screen.getByRole('button');
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		if (change === 'callback') old.resolve();
		else old.reject(new Error('obsolete'));
		await Promise.allSettled([old.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expectStatus(status, allWarnings + ' Refreshing counts…', true);
		next.resolve();
		await next.promise;
		await tick();
		expectStatus(status, allWarnings + ' Refresh requested.', true);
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
});

describe('Device registration attestation panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.device-reg-attest :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels, aligns the spinner and preserves both touch dimensions', () => {
		expect(style('.spinner')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({
			height: 'auto', whiteSpace: 'normal', maxWidth: '100%', minHeight: 'var(--control-height)'
		});
		const spacing = readFileSync(join(dirname(fileURLToPath(import.meta.url)), '../../theme/spacing.css'), 'utf8');
		expect(spacing).toMatch(/--touch-target-min:\s*44px;/);
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		const hover = '.device-reg-attest :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(hover)?.borderColor).toBe('var(--border-active)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
	});

	it('keeps the busy button opaque with a visible border at rest, on hover and on press', () => {
		expect(style('.device-reg-attest :global(button.sj-btn[aria-disabled="true"])')?.cursor).toBe('wait');
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.device-reg-attest :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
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
		for (const selector of ['.device-reg-attest', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('.dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
		for (const selector of ['h2:focus', '.device-reg-attest :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
	});
});
