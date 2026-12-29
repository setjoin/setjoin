import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import ExchangeMobileDeviceAbqPanel, { type ExchangeMobileDevice } from './ExchangeMobileDeviceAbqPanel.svelte';

const phone: ExchangeMobileDevice = {
	deviceId: 'private-phone-A123',
	clientVersion: '16.1',
	lastSyncUtc: '2028-02-29T14:05:00.123456Z',
	state: 'Quarantined'
};

function mountPanel(devices: readonly ExchangeMobileDevice[] | null = [phone]) {
	const command = () => vi.fn<(id: string) => Promise<void>>().mockResolvedValue(undefined);
	const props = { devices, onAllow: command(), onBlock: command(), onQuarantine: command(), onWipe: command() };
	return { ...render(ExchangeMobileDeviceAbqPanel, props), props };
}

const button = (name: string) => screen.getByRole('button', { name });
const wipe = () => button('Remote wipe');

afterEach(() => {
	cleanup();
	setLocale('en');
});

describe('ExchangeMobileDeviceAbqPanel', () => {
	it('isolates sanitized device details, masks short IDs and renders UTC and never-synced times', () => {
		const { container } = mountPanel([
			{ ...phone, clientVersion: 'م\u202eail\u2066\u0000\u0085\u200f 16.1\u2029' },
			{ ...phone, deviceId: 'Q97', lastSyncUtc: null }
		]);
		expect(screen.getByRole('region', { name: 'ActiveSync devices' })).toBeVisible();
		expect(screen.getByText('••••A123').matches('bdi[dir="auto"]')).toBe(true);
		expect(screen.getByText('••••')).toBeVisible();
		expect(screen.getByText('مail 16.1').matches('bdi[dir="auto"]')).toBe(true);
		expect(container.innerHTML).not.toMatch(/private-phone|Q97|[\p{Cf}\u0085\u2029]/u);
		const time = container.querySelector('time');
		expect(time).toHaveAttribute('datetime', phone.lastSyncUtc);
		expect(time).toHaveTextContent(/2028.*14:05/);
		expect(screen.getByText('Never')).toBeVisible();
	});

	it('fully masks an ID of exactly four characters', () => {
		const { container } = mountPanel([{ ...phone, deviceId: 'ABCD' }]);
		expect(screen.getByRole('heading', { level: 3, name: 'Device 1 ••••' })).toBeVisible();
		expect(container.innerHTML).not.toContain('ABCD');
	});

	it('hides Quarantine when only onQuarantine is omitted', () => {
		render(ExchangeMobileDeviceAbqPanel, {
			devices: [{ ...phone, state: 'Allowed' }], onAllow: vi.fn(), onBlock: vi.fn(), onWipe: vi.fn()
		});
		expect(button('Block')).toBeEnabled();
		expect(screen.queryByRole('button', { name: 'Quarantine' })).toBeNull();
	});

	it('distinguishes unavailable from empty and disables commands without handlers', async () => {
		const { rerender } = render(ExchangeMobileDeviceAbqPanel, { devices: null });
		expect(screen.getByRole('alert')).toHaveTextContent('unavailable');
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ devices: [] });
		expect(screen.getByRole('status')).toHaveTextContent('No ActiveSync devices');
		await rerender({ devices: [phone] });
		expect(button('Allow')).toBeDisabled();
		expect(button('Block')).toBeDisabled();
		expect(wipe()).toBeDisabled();
		await fireEvent.click(wipe());
		expect(screen.queryByRole('dialog')).toBeNull();
	});

	it.each([
		['duplicate ID', [phone, { ...phone, state: 'Blocked' }]],
		['unknown state', [phone, { ...phone, deviceId: 'other', state: 'toString' }]],
		['missing ID', [{ ...phone, deviceId: '' }]],
		['129-character ID', [{ ...phone, deviceId: 'A'.repeat(129) }]],
		['ambiguous ID', [{ ...phone, deviceId: 'phone\u202eA123' }]],
		['control-only version', [{ ...phone, clientVersion: '\u0001\u2069' }]],
		['oversized version', [{ ...phone, clientVersion: 'v'.repeat(129) }]],
		['invalid timestamp', [{ ...phone, lastSyncUtc: '2027-02-29T00:00:00Z' }]],
		['year zero', [{ ...phone, lastSyncUtc: '0000-01-01T00:00:00Z' }]],
		['undefined timestamp', [{ ...phone, lastSyncUtc: undefined }]],
		['missing row', [phone, null]],
		['non-array payload', {}],
		['oversized list', Array.from({ length: 501 }, (_, i) => ({ ...phone, deviceId: 'device-' + i }))]
	] as const)('rejects the entire snapshot for %s', (_, input) => {
		mountPanel(input as unknown as ExchangeMobileDevice[]);
		expect(screen.getByRole('alert')).toHaveTextContent('unavailable');
		expect(screen.queryByRole('list')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it.each([
		['Allowed', 'Block', 'onBlock', 'Allow'],
		['Blocked', 'Quarantine', 'onQuarantine', 'Block'],
		['Quarantined', 'Allow', 'onAllow', 'Quarantine']
	] as const)('dispatches only a changed decision for an %s device with a colliding suffix', async (state, action, callback, current) => {
		const other = { ...phone, state, deviceId: 'other-A123' };
		const { props } = mountPanel([phone, other]);
		const group = within(screen.getByRole('group', { name: 'Device 2 ••••A123' }));
		expect(screen.getAllByText(state).length).toBeGreaterThan(0);
		const unchanged = group.getByRole('button', { name: current });
		expect(unchanged).toBeDisabled();
		await fireEvent.click(unchanged);
		await fireEvent.click(group.getByRole('button', { name: action }));
		expect(props[callback]).toHaveBeenCalledExactlyOnceWith(other.deviceId);
		for (const handler of [props.onAllow, props.onBlock, props.onQuarantine, props.onWipe]) {
			if (handler !== props[callback]) expect(handler).not.toHaveBeenCalled();
		}
		expect(screen.getByRole('status')).toHaveTextContent('Request sent');
		expect(group.getByRole('button', { name: 'Remote wipe' })).toBeDisabled();
	});

	it.each([
		['Allow', 'Blocked', 'onAllow'],
		['Block', 'Allowed', 'onBlock'],
		['Quarantine', 'Allowed', 'onQuarantine']
	] as const)('moves focus to the device heading while %s is pending', async (action, state, callback) => {
		const { props } = mountPanel([{ ...phone, state }]);
		const pending = Promise.withResolvers<void>();
		props[callback].mockReturnValueOnce(pending.promise);
		const trigger = button(action);
		trigger.focus();
		expect(trigger).toHaveFocus();
		await fireEvent.click(trigger);
		expect(trigger).toBeDisabled();
		expect(screen.getByRole('group')).toHaveAttribute('aria-busy', 'true');
		expect(screen.getByRole('heading', { level: 3 })).toHaveFocus();
		pending.resolve();
		await tick();
	});

	it('leaves focus in another row when an unfocused action is invoked', async () => {
		mountPanel([phone, { ...phone, deviceId: 'other-A123' }]);
		const [first, second] = screen.getAllByRole('button', { name: 'Allow' });
		first.focus();
		await fireEvent.click(second);
		expect(first).toHaveFocus();
	});

	it.each([['WipePending', 'Wipe pending'], ['Wiped', 'Wiped']] as const)(
		'locks every command for %s', async (state, label) => {
			const { props } = mountPanel([{ ...phone, state }]);
			expect(screen.getByText(label)).toBeVisible();
			for (const action of ['Allow', 'Block', 'Quarantine', 'Remote wipe']) {
				expect(button(action)).toBeDisabled();
				await fireEvent.click(button(action));
			}
			expect(screen.queryByRole('dialog')).toBeNull();
			for (const handler of [props.onAllow, props.onBlock, props.onQuarantine, props.onWipe]) {
				expect(handler).not.toHaveBeenCalled();
			}
		}
	);

	it('requires explicit wipe confirmation, restores focus and waits for a fresh device state', async () => {
		const { props, rerender } = mountPanel();
		const trigger = wipe();
		trigger.focus();
		await fireEvent.click(trigger);
		const dialog = screen.getByRole('dialog', { name: 'Wipe this device?' });
		expect(dialog).toHaveFocus();
		expect(dialog).toHaveTextContent('Device 1 ••••A123');
		expect(dialog.innerHTML).not.toContain(phone.deviceId);
		expect(dialog).toHaveTextContent('You cannot undo this action');
		await fireEvent.keyDown(dialog, { key: 'Escape' });
		expect(trigger).toHaveFocus();
		await fireEvent.click(trigger);
		await fireEvent.click(button('Cancel'));
		expect(props.onWipe).not.toHaveBeenCalled();
		await fireEvent.click(trigger);
		await fireEvent.click(button('Wipe device'));
		expect(props.onWipe).toHaveBeenCalledExactlyOnceWith(phone.deviceId);
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.getByRole('heading', { level: 3 })).toHaveFocus();
		expect(screen.getByText('Quarantined')).toBeVisible();
		expect(button('Allow')).toBeDisabled();
		expect(trigger).toBeDisabled();
		await rerender({ ...props, devices: [{ ...phone, state: 'WipePending' }] });
		expect(screen.getByText('Wipe pending')).toBeVisible();
		expect(button('Block')).toBeDisabled();
	});

	it.each([
		['device removal', { devices: [] }, 'ActiveSync devices'],
		['device replacement', { devices: [{ ...phone, deviceId: 'other-A123' }] }, 'ActiveSync devices'],
		['data loss', { devices: null }, 'ActiveSync devices'],
		['callback revocation', { onWipe: undefined }, 'Device 1 ••••A123'],
		['device reorder', { devices: [{ ...phone, deviceId: 'other-A123' }, phone] }, 'Device 2 ••••A123']
	] as const)('discards wipe confirmation and restores focus on %s', async (_, update, heading) => {
		const { props, rerender } = mountPanel();
		wipe().focus();
		await fireEvent.click(wipe());
		expect(screen.getByRole('dialog')).toHaveFocus();
		button('Cancel').focus();
		await rerender({ ...props, ...update });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.getByRole('heading', { name: heading })).toHaveFocus();
		await rerender(props);
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(props.onWipe).not.toHaveBeenCalled();
	});

	it.each([
		{ ...phone, state: 'WipePending' },
		{ ...phone, deviceId: 'replacement-A123' }
	] as const)('rechecks the device at wipe confirmation after an in-place change to %j', async replacement => {
		const devices = [phone];
		const { props } = mountPanel(devices);
		await fireEvent.click(wipe());
		const confirm = button('Wipe device');
		devices[0] = replacement;
		await fireEvent.click(confirm);
		expect(props.onWipe).not.toHaveBeenCalled();
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.getByRole('alert')).toHaveTextContent('Could not confirm');
	});

	it('prevents duplicate commands and hides callback failure details', async () => {
		const { props } = mountPanel();
		const pending = Promise.withResolvers<void>();
		props.onWipe.mockReturnValueOnce(pending.promise);
		await fireEvent.click(wipe());
		await fireEvent.click(button('Wipe device'));
		expect(screen.getByRole('group')).toHaveAttribute('aria-busy', 'true');
		expect(screen.getByRole('status')).toHaveTextContent('Sending request');
		expect(button('Block')).toBeDisabled();
		await fireEvent.click(button('Block'));
		await fireEvent.click(wipe());
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(props.onBlock).not.toHaveBeenCalled();
		pending.reject(new Error(phone.deviceId));
		await expect(pending.promise).rejects.toThrow(phone.deviceId);
		await tick();
		expect(screen.getByRole('alert')).toHaveTextContent('Could not confirm');
		expect(document.body.innerHTML).not.toContain(phone.deviceId);
		expect(wipe()).toBeEnabled();
		await fireEvent.click(wipe());
		expect(screen.getByRole('dialog')).toBeVisible();
		expect(props.onWipe).toHaveBeenCalledOnce();
	});

	it('keeps a wipe locked until a new device snapshot even if other callbacks change', async () => {
		const { props, rerender } = mountPanel();
		const pending = Promise.withResolvers<void>();
		props.onWipe.mockReturnValueOnce(pending.promise);
		await fireEvent.click(wipe());
		await fireEvent.click(button('Wipe device'));
		await rerender({ onAllow: vi.fn() });
		expect(wipe()).toBeDisabled();
		pending.resolve();
		await pending.promise;
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent('Request sent');
		await rerender({ onBlock: vi.fn() });
		expect(button('Block')).toBeDisabled();
		expect(wipe()).toBeDisabled();
		await fireEvent.click(wipe());
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(props.onWipe).toHaveBeenCalledOnce();
		await rerender({ devices: [{ ...phone, state: 'Wiped' }] });
		expect(screen.getByText('Wiped')).toBeVisible();
		expect(screen.queryByRole('status')).toBeNull();
	});

	it('keeps an in-flight device locked across refresh and ignores stale errors', async () => {
		const { props, rerender } = mountPanel();
		const pending = Promise.withResolvers<void>();
		props.onAllow.mockReturnValueOnce(pending.promise);
		await fireEvent.click(button('Allow'));
		await rerender({ ...props, devices: [{ ...phone, state: 'Blocked' }] });
		expect(button('Allow')).toBeDisabled();
		pending.reject(new Error('Stale request'));
		await expect(pending.promise).rejects.toThrow('Stale request');
		await tick();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(button('Allow')).toBeEnabled();
	});

	it('switches language with the confirmation open', async () => {
		mountPanel();
		await fireEvent.click(wipe());
		for (const [language, title, status, confirmation, action, cancel] of [
			['zh', 'ActiveSync 设备', '已隔离', '擦除此设备？', '擦除设备', '取消'],
			['de', 'ActiveSync-Geräte', 'In Quarantäne', 'Dieses Gerät löschen?', 'Gerät löschen', 'Abbrechen']
		] as const) {
			setLocale(language);
			await tick();
			expect(screen.getByRole('heading', { level: 2, name: title })).toBeVisible();
			expect(screen.getByText(status)).toBeVisible();
			expect(screen.getByRole('dialog', { name: confirmation })).toBeVisible();
			expect(button(action)).toBeEnabled();
			expect(button(cancel)).toBeEnabled();
		}
	});

	it('uses formal German when a device command fails', async () => {
		setLocale('de');
		const { props } = mountPanel();
		props.onAllow.mockRejectedValueOnce(new Error('Request failed'));
		await fireEvent.click(button('Zulassen'));
		expect(await screen.findByRole('alert')).toHaveTextContent(
			'Anfrage nicht bestätigt. Prüfen Sie vor einem erneuten Versuch den Gerätestatus.'
		);
	});
});
