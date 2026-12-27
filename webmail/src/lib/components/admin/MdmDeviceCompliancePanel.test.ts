import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { mount, tick, unmount } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import panelSource from './MdmDeviceCompliancePanel.svelte?raw';
import Panel, { type MdmDeviceCompliance } from './MdmDeviceCompliancePanel.svelte';

const device: MdmDeviceCompliance = {
	id: 42, name: 'Field tablet', posture: 'compliant',
	jailbrokenOrRooted: false, encryptionEnabled: true, pinSet: true, wipeStatus: 'none'
};

function grace(ms: number): MdmDeviceCompliance {
	return { ...device, posture: 'grace', graceExpiresAtMs: Date.now() + ms };
}

function valueOf(label: string) {
	return screen.getByText(label, { selector: 'dt' }).nextElementSibling;
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	vi.useRealTimers();
	setLocale('en');
});

describe('Mobile device compliance', () => {
	it('keeps wrapped actions padded and preserves focus and status dots in forced colors', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(panelSource.split('<style>')[1].split('</style>')[0]);
		const rules = Array.from(sheet.cssRules);
		const button = rules.find((rule): rule is CSSStyleRule =>
			rule instanceof CSSStyleRule && rule.selectorText === '.mdm-actions :global(button.sj-btn)');
		expect(button?.style).toMatchObject({
			height: 'auto', whiteSpace: 'normal', paddingBlock: 'var(--space-1)'
		});
		const forced = rules.find((rule): rule is CSSMediaRule =>
			rule instanceof CSSMediaRule && rule.conditionText === '(forced-colors: active)');
		const styles = Array.from(forced?.cssRules ?? []).filter(rule => rule instanceof CSSStyleRule);
		expect(styles.find(rule => rule.selectorText === '.mdm-posture::before')?.style.border)
			.toBe('1px solid canvastext');
		for (const selector of ['h2:focus', '.mdm-actions :global(button.sj-btn:focus-visible)']) {
			const focus = styles.find(rule => rule.selectorText.split(', ').includes(selector));
			expect(focus?.style).toMatchObject({ outline: 'var(--space-0-5) solid Highlight', boxShadow: 'none' });
		}
	});

	it('shows the reported posture and each security check without requiring an action', async () => {
		const { rerender } = render(Panel, { props: { device } });
		expect(screen.getByRole('region', { name: 'Mobile device compliance' })).toBeVisible();
		expect(screen.getByRole('status')).toHaveTextContent('Compliant');
		expect(valueOf('Jailbreak or root access')).toHaveTextContent('Not detected');
		expect(valueOf('Device encryption')).toHaveTextContent('Enabled');
		expect(valueOf('Screen lock PIN')).toHaveTextContent('Set');
		expect(valueOf('Remote wipe')).toHaveTextContent('Not requested');
		expect(screen.queryByRole('button')).toBeNull();

		await rerender({ device: {
			...device, posture: 'quarantined', jailbrokenOrRooted: true, encryptionEnabled: false,
			pinSet: false, graceExpiresAtMs: Date.now() + 60000
		} });
		expect(screen.getByRole('status')).toHaveTextContent('Quarantined');
		expect(valueOf('Jailbreak or root access')).toHaveTextContent('Detected');
		expect(valueOf('Device encryption')).toHaveTextContent('Disabled');
		expect(valueOf('Screen lock PIN')).toHaveTextContent('Not set');
		expect(screen.queryByRole('timer')).toBeNull();
	});

	it('distinguishes a wipe receipt from execution and never clears revocation', async () => {
		const { rerender } = render(Panel, { props: { device } });
		for (const [wipeStatus, label] of [
			['issued', 'Command issued'], ['pending', 'Pending'],
			['acked', 'Receipt acknowledged. Execution unconfirmed.'],
			['wiped', 'Wipe confirmed'], ['cancelled', 'Cancelled'], [null, 'Unknown']
		] as const) {
			await rerender({ device: { ...device, posture: 'revoked', wipeStatus } });
			expect(screen.getByRole('status')).toHaveTextContent('Access revoked');
			expect(valueOf('Remote wipe')).toHaveTextContent(label);
			expect(screen.queryByRole('button')).toBeNull();
		}
	});

	it('does not turn missing or malformed evidence into a passing check or a wipe receipt', () => {
		const incomplete = {
			...device, posture: 'quarantined', jailbrokenOrRooted: null, encryptionEnabled: 'false',
			pinSet: null, wipeStatus: 'constructor'
		} as unknown as MdmDeviceCompliance;
		render(Panel, { props: { device: incomplete } });
		expect(screen.getAllByText('Unknown', { selector: 'dd' })).toHaveLength(4);
	});

	it.each([
		null, { ...device, id: 0 }, { ...device, id: Number.MAX_SAFE_INTEGER + 1 },
		{ ...device, name: '\u202e\u0000 ' }, { ...device, name: 'a'.repeat(513) },
		{ ...device, posture: 'constructor' }
	])('withdraws details and actions for an unavailable or invalid snapshot %#', async (invalid) => {
		const { rerender } = render(Panel, { props: { device, onRefresh: vi.fn() } });
		await rerender({ device: invalid as MdmDeviceCompliance | null });
		expect(screen.getByRole('status')).toHaveTextContent('Device compliance information is unavailable.');
		expect(screen.queryByText(device.name)).toBeNull();
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('isolates device text, strips bidi and control characters and renders markup literally', () => {
		const name = '\u061cهاتف\u202e\u2066\u0000\n\u0085\u200b\u2028<img>\u2069';
		const { container } = render(Panel, { props: { device: { ...device, name } } });
		expect(container.querySelector('bdi[dir="auto"]')?.textContent).toBe('هاتف<img>');
		expect(container.querySelector('img')).toBeNull();
	});

	it('renders the countdown before mount effects run', async () => {
		vi.useFakeTimers();
		const target = document.createElement('div');
		const panel = mount(Panel, { target, props: { device: grace(1500) } });
		try {
			expect(target.querySelector('[role="timer"]')).toHaveTextContent('2 sec');
		} finally {
			await unmount(panel);
		}
	});

	it('updates immediately when switching from expired to active to unknown grace deadlines', async () => {
		vi.useFakeTimers();
		const { rerender } = render(Panel, { props: { device: grace(0) } });
		expect(screen.getByRole('status')).toHaveTextContent('Grace period expired');

		// rerender flushes effects too. Sample the first render as the timer effect runs,
		// before any state writes in that effect could trigger a second render.
		const { setTimeout, clearTimeout } = globalThis;
		const firstRenders: (string | undefined)[] = [];
		function recordRemaining() {
			const label = screen.queryByText('Grace period remaining', { selector: 'dt' });
			firstRenders.push(label?.nextElementSibling?.textContent?.trim());
		}
		vi.spyOn(globalThis, 'setTimeout').mockImplementationOnce((...args) => {
			recordRemaining();
			return setTimeout(...args);
		});
		vi.advanceTimersByTime(60000);
		await rerender({ device: { ...grace(3000), id: 7, name: 'New phone' } });
		expect(screen.getByRole('status')).toHaveTextContent(/^Grace period$/);
		expect(screen.getByRole('timer')).toHaveTextContent(/^3 sec$/);

		vi.spyOn(globalThis, 'clearTimeout').mockImplementationOnce((id) => {
			recordRemaining();
			clearTimeout(id);
		});
		await rerender({ device: { ...device, posture: 'grace', graceExpiresAtMs: null } });
		expect(firstRenders).toEqual(['3 sec', 'Unknown']);
		expect(screen.queryByRole('timer')).toBeNull();
		expect(valueOf('Grace period remaining')).toHaveTextContent('Unknown');
		expect(vi.getTimerCount()).toBe(0);
	});

	it('rearms the last millisecond when the clock has not advanced', async () => {
		vi.useFakeTimers();
		const start = Date.now();
		const clock = vi.spyOn(Date, 'now').mockReturnValue(start);
		render(Panel, { props: { device: grace(1) } });
		await vi.advanceTimersByTimeAsync(1);
		expect(screen.getByRole('timer')).toHaveTextContent('1 sec');
		expect(vi.getTimerCount()).toBe(1);
		clock.mockReturnValue(start + 1);
		await vi.advanceTimersByTimeAsync(1);
		expect(screen.queryByRole('timer')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('Grace period expired');
		expect(vi.getTimerCount()).toBe(0);
	});

	it('counts down to the exact deadline without live announcements on every tick', async () => {
		vi.useFakeTimers();
		const onRefresh = vi.fn();
		const snapshot = grace(61050);
		const { rerender } = render(Panel, { props: { device: snapshot, onRefresh } });
		const timer = screen.getByRole('timer', { name: 'Grace period remaining' });
		expect(timer).toHaveAttribute('aria-live', 'off');
		expect(timer).toHaveTextContent('1 min 2 sec');
		expect(screen.getByRole('status')).toHaveTextContent('Grace period');
		await vi.advanceTimersByTimeAsync(60000);
		await rerender({ device: { ...snapshot } });
		expect(timer).toHaveTextContent('2 sec');
		await vi.advanceTimersByTimeAsync(1049);
		expect(timer).toHaveTextContent('1 sec');
		await vi.advanceTimersByTimeAsync(1);
		expect(screen.queryByRole('timer')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('Grace period expired');
		expect(screen.queryByText('Quarantined')).toBeNull();
		expect(onRefresh).not.toHaveBeenCalled();
		expect(vi.getTimerCount()).toBe(0);
	});

	it('replaces the timer on a new deadline and clears it on withdrawal or unmount', async () => {
		vi.useFakeTimers();
		const { rerender, unmount } = render(Panel, { props: { device: grace(1000) } });
		// The full interval exceeds the signed 32-bit timeout limit.
		await rerender({ device: grace(30 * 86400000 + 91000000) });
		vi.advanceTimersByTime(1000);
		await tick();
		expect(screen.getByRole('timer')).toHaveTextContent('31 days 1 hr 16 min 39 sec');
		expect(vi.getTimerCount()).toBe(1);
		await rerender({ device: null });
		expect(vi.getTimerCount()).toBe(0);
		await rerender({ device: grace(2000) });
		unmount();
		expect(vi.getTimerCount()).toBe(0);
	});

	it.each([null, undefined, -1, Number.NaN, Infinity, 1.5, Number.MAX_SAFE_INTEGER])(
		'never invents remaining time for an invalid deadline %#', (graceExpiresAtMs) => {
			vi.useFakeTimers();
			render(Panel, { props: { device: { ...device, posture: 'grace', graceExpiresAtMs } } });
			expect(valueOf('Grace period remaining')).toHaveTextContent('Unknown');
			expect(screen.queryByRole('timer')).toBeNull();
			expect(vi.getTimerCount()).toBe(0);
		}
	);

	it('only requests refresh for the current device and retains focus before disabling the action', async () => {
		const onRefresh = vi.fn();
		const { rerender } = render(Panel, { props: { device, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh status' });
		expect(button).toHaveAccessibleDescription(device.name);
		await rerender({ device: { ...device, id: 7, name: 'New phone' } });
		button.focus();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith(7);
		await rerender({ refreshing: true });
		expect(screen.getByRole('heading')).toHaveFocus();
		expect(button).toBeDisabled();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(1);
	});

	it('restores focus before removing a refresh callback replaced by a truthy non-function', async () => {
		const { rerender } = render(Panel, { props: { device, onRefresh: vi.fn() } });
		const button = screen.getByRole('button');
		const heading = screen.getByRole('heading');
		let connectedAtFocus = false;
		heading.addEventListener('focus', () => { connectedAtFocus = button.isConnected; }, { once: true });
		button.focus();
		await rerender({ onRefresh: true as unknown as (id: number) => void });
		expect(connectedAtFocus).toBe(true);
		expect(heading).toHaveFocus();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('returns focus when the action disappears without taking focus from another panel', async () => {
		const { rerender } = render(Panel, { props: { device, onRefresh: vi.fn() } });
		const heading = screen.getByRole('heading');
		screen.getByRole('button').focus();
		await rerender({ onRefresh: undefined });
		expect(heading).toHaveFocus();
		await rerender({ onRefresh: vi.fn() });
		const button = screen.getByRole('button');
		button.focus();
		const other = render(Panel, { props: { device, onRefresh: vi.fn() } });
		await other.rerender({ device: null });
		expect(button).toHaveFocus();
		await rerender({ device: null });
		expect(heading).toHaveFocus();
	});

	it('switches the labels, timer units and formal expiry message in place', async () => {
		vi.useFakeTimers();
		const { rerender } = render(Panel, { props: { device: grace(2000), onRefresh: vi.fn() } });
		const region = screen.getByRole('region');
		expect(region).toHaveAttribute('lang', 'en');
		const button = screen.getByRole('button');
		button.focus();
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(button).toHaveFocus();
		expect(button).toHaveAccessibleName('Status aktualisieren');
		expect(screen.getByRole('timer')).toHaveTextContent('2 Sek.');
		expect(valueOf('Fernlöschung')).toHaveTextContent('Nicht angefordert');
		await vi.advanceTimersByTimeAsync(2000);
		expect(screen.getByRole('status')).toHaveTextContent('Prüfen Sie');
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(screen.getByRole('status')).toHaveTextContent('请您');
		expect(button).toHaveAccessibleName('刷新状态');
		expect(valueOf('设备加密')).toHaveTextContent('已启用');
		await rerender({ device: grace(2000) });
		expect(screen.getByRole('timer')).toHaveTextContent('2秒');
	});
});
