import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { mount, tick, unmount } from 'svelte';
import { fromStore, get, writable } from 'svelte/store';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import EasDevicesPanel from './EasDevicesPanel.svelte';
import { resetWipeSession, type EasDevice, type RequestWipe, type WipeResult } from './partnership';

const phone: EasDevice = {
	deviceId: 'Phone-7', enrollmentId: 'enrollment-1', partnership: 'active',
	policyKey: 'current', previouslyActive: true, revoked: false, canWipe: true
};
const tablet: EasDevice = { ...phone, deviceId: 'Tablet', enrollmentId: 'enrollment-2' };
const network = vi.fn();

beforeEach(() => {
	network.mockClear();
	vi.stubGlobal('fetch', network);
});

afterEach(() => {
	cleanup();
	resetWipeSession();
	setLocale('en');
	vi.unstubAllGlobals();
	expect(network).not.toHaveBeenCalled();
});

function pendingRequest() {
	let resolve!: (value: WipeResult) => void;
	const pending = new Promise<WipeResult>(done => { resolve = done; });
	return { onRequestWipe: vi.fn<RequestWipe>(() => pending), resolve };
}

async function openReview() {
	await fireEvent.click(screen.getByRole('button', { name: 'Review remote wipe Phone-7' }));
	return within(screen.getByRole('dialog', { name: 'Erase this device?' }));
}

async function requestWipe() {
	const dialog = await openReview();
	await fireEvent.input(dialog.getByRole('textbox'), { target: { value: 'WIPE Phone-7' } });
	await fireEvent.click(dialog.getByRole('button', { name: 'Request wipe' }));
}

describe('ActiveSync device settings', () => {
	it('distinguishes unavailable, empty and read-only snapshots without leaking metadata', async () => {
		const { rerender, container } = render(EasDevicesPanel, { props: { devices: null } });
		expect(screen.getByRole('status')).toHaveTextContent('Device status is unavailable');
		await rerender({ devices: [] });
		expect(screen.getByRole('status')).toHaveTextContent('You have no devices');
		const device = { ...phone, policyKey: 'stale' as const, extra: 'unrelated metadata' };
		await rerender({ devices: [device] });
		const status = screen.getByRole('status', { name: 'Phone-7' });
		expect(status).toHaveTextContent('Out of date');
		expect(status).toHaveTextContent('Remote wipe is unavailable');
		expect(container.innerHTML).not.toContain('unrelated metadata');
		expect(container.innerHTML).not.toContain(phone.enrollmentId);
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ devices: [phone, phone], onRequestWipe: vi.fn<RequestWipe>() });
		expect(screen.getByRole('status')).toHaveTextContent('Device status is unavailable');
		expect(screen.queryByText(phone.deviceId)).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('requires exact device-specific text, clears it on Escape and restores focus', async () => {
		const onRequestWipe = vi.fn<RequestWipe>();
		render(EasDevicesPanel, { props: { devices: [phone], onRequestWipe } });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('Compliant');
		const opener = screen.getByRole('button');
		const dialog = await openReview();
		expect(status).toHaveTextContent('Waiting for your confirmation');
		const field = dialog.getByRole('textbox', { name: /WIPE Phone-7/ });
		expect(field).toHaveAccessibleDescription(/permanently erase all data on Phone-7/);
		const submit = dialog.getByRole('button', { name: 'Request wipe' });
		expect(submit).toBeDisabled();
		for (const value of ['WIPE Tablet', 'wipe Phone-7', 'WIPE Phone-7 ']) {
			await fireEvent.input(field, { target: { value } });
			expect(submit).toBeDisabled();
			await fireEvent.click(submit);
		}
		await fireEvent.input(field, { target: { value: 'WIPE Phone-7' } });
		expect(submit).toBeEnabled();
		await fireEvent.keyDown(field, { key: 'Escape' });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(opener).toHaveFocus();
		expect(status).toHaveTextContent('You cancelled');
		const reopened = await openReview();
		expect(reopened.getByRole('textbox')).toHaveValue('');
		await fireEvent.click(reopened.getByRole('button', { name: 'Cancel' }));
		expect(onRequestWipe).not.toHaveBeenCalled();
	});

	it('rechecks the visible confirmation when the field changes without an input event', async () => {
		const onRequestWipe = vi.fn<RequestWipe>().mockResolvedValue('accepted');
		render(EasDevicesPanel, { props: { devices: [phone], onRequestWipe } });
		const dialog = await openReview();
		const field = dialog.getByRole('textbox') as HTMLInputElement;
		const submit = dialog.getByRole('button', { name: 'Request wipe' });
		await fireEvent.input(field, { target: { value: 'WIPE Phone-7' } });
		expect(submit).toBeEnabled();

		field.value = '';
		await fireEvent.click(submit);
		expect(onRequestWipe).not.toHaveBeenCalled();
		expect(submit).toBeDisabled();
		expect(field).toHaveValue('');

		await fireEvent.input(field, { target: { value: 'WIPE Phone-7' } });
		await fireEvent.click(submit);
		expect(onRequestWipe).toHaveBeenCalledTimes(1);
		expect(screen.queryByRole('dialog')).toBeNull();
	});

	it('announces receipt separately from completion and isolates the selected enrollment', async () => {
		const { onRequestWipe, resolve } = pendingRequest();
		const { rerender } = render(EasDevicesPanel, { props: { devices: [tablet, phone], onRequestWipe } });
		const status = screen.getByRole('status', { name: 'Phone-7' });
		const other = screen.getByRole('button', { name: /Tablet/ });
		await requestWipe();
		expect(onRequestWipe).toHaveBeenCalledTimes(1);
		expect(onRequestWipe.mock.calls[0][0]).toEqual({ enrollmentId: 'enrollment-1', deviceId: 'Phone-7' });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(status).toHaveTextContent('Requesting a remote wipe');
		expect(other).toBeDisabled();
		resolve('accepted');
		await waitFor(() => expect(status).toHaveTextContent('Request accepted'));
		expect(other).toBeEnabled();
		expect(screen.queryByRole('button', { name: /Phone-7/ })).toBeNull();
		for (const [partnership, label] of [
			['wipePending', 'Wipe pending'],
			['wipeAcknowledged', 'Erasure has not yet been verified'],
			['wiped', 'Wipe completed'],
			['active', 'Wipe completed']
		] as const) {
			await rerender({ devices: [{ ...phone, partnership }, tablet], onRequestWipe });
			expect(status).toHaveTextContent(label);
			expect(status).toHaveTextContent('remains blocked');
			expect(status).not.toHaveTextContent('Compliant');
			expect(screen.getByRole('status', { name: 'Tablet' })).toHaveTextContent('Compliant');
		}
	});

	it('keeps the confirmation and pending request when another device changes', async () => {
		const { onRequestWipe, resolve } = pendingRequest();
		const { rerender } = render(EasDevicesPanel, { props: { devices: [phone, tablet], onRequestWipe } });
		const dialog = await openReview();
		await fireEvent.input(dialog.getByRole('textbox'), { target: { value: 'WIPE Phone-7' } });
		await rerender({ devices: [{ ...tablet, canWipe: false }, { ...phone }], onRequestWipe });
		expect(screen.getByRole('textbox')).toHaveValue('WIPE Phone-7');
		await fireEvent.click(screen.getByRole('button', { name: 'Request wipe' }));
		expect(onRequestWipe).toHaveBeenCalledTimes(1);
		expect(onRequestWipe.mock.calls[0][0]).toEqual({ enrollmentId: phone.enrollmentId, deviceId: phone.deviceId });
		expect(screen.queryByRole('button', { name: /Tablet/ })).toBeNull();

		await rerender({ devices: [{ ...phone }, tablet], onRequestWipe });
		expect(onRequestWipe.mock.calls[0][1].aborted).toBe(false);
		expect(screen.getByRole('button', { name: /Tablet/ })).toBeDisabled();
		const status = screen.getByRole('status', { name: 'Phone-7' });
		expect(status).toHaveTextContent('Requesting a remote wipe');
		resolve('accepted');
		await waitFor(() => expect(status).toHaveTextContent('Request accepted'));
		expect(screen.getByRole('button', { name: /Tablet/ })).toBeEnabled();
	});

	it('keeps wipe feedback across unrelated refreshes and clears it when the grant changes', async () => {
		const onRequestWipe = vi.fn<RequestWipe>().mockResolvedValue('rejected');
		const { rerender } = render(EasDevicesPanel, { props: { devices: [phone], onRequestWipe } });
		await requestWipe();
		const status = screen.getByRole('status', { name: 'Phone-7' });
		await waitFor(() => expect(status).toHaveTextContent('server declined'));

		await rerender({ devices: [tablet, { ...phone }] });
		expect(status).toHaveTextContent('server declined');
		expect(screen.getByRole('status', { name: 'Tablet' })).not.toHaveTextContent('server declined');
		const dialog = await openReview();
		expect(dialog.getByRole('textbox')).toHaveValue('');
		await fireEvent.click(dialog.getByRole('button', { name: 'Cancel' }));
		await rerender({ devices: [phone] });
		expect(status).toHaveTextContent('You cancelled');

		await rerender({ devices: [{ ...phone, canWipe: false }] });
		expect(status).not.toHaveTextContent('You cancelled');
		expect(status).toHaveTextContent('Remote wipe is unavailable');
		expect(onRequestWipe).toHaveBeenCalledTimes(1);
	});

	it('retires the typed draft when the same device ID is enrolled again', async () => {
		const onRequestWipe = vi.fn<RequestWipe>();
		const { rerender } = render(EasDevicesPanel, { props: { devices: [phone], onRequestWipe } });
		const dialog = await openReview();
		await fireEvent.input(dialog.getByRole('textbox'), { target: { value: 'WIPE Phone-7' } });
		await rerender({ devices: [{ ...phone, enrollmentId: 'new-enrollment' }], onRequestWipe });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect((await openReview()).getByRole('textbox')).toHaveValue('');
		expect(onRequestWipe).not.toHaveBeenCalled();
	});

	it('retires the typed draft on handler replacement or grant withdrawal', async () => {
		const original = vi.fn<RequestWipe>();
		const replacement = vi.fn<RequestWipe>();
		const devices = [phone];
		const { rerender } = render(EasDevicesPanel, { props: { devices, onRequestWipe: original } });
		const dialog = await openReview();
		await fireEvent.input(dialog.getByRole('textbox'), { target: { value: 'WIPE Phone-7' } });
		await rerender({ devices, onRequestWipe: replacement });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect((await openReview()).getByRole('textbox')).toHaveValue('');
		await rerender({ devices: [{ ...phone, canWipe: false }], onRequestWipe: replacement });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(original).not.toHaveBeenCalled();
		expect(replacement).not.toHaveBeenCalled();
	});

	it.each([
		['handler', 'reactive'], ['grant', 'reactive'],
		['handler', 'plain'], ['grant', 'plain']
	])('rechecks the %s from a %s getter when submit precedes the next render', async (change, kind) => {
		const original = vi.fn<RequestWipe>();
		const replacement = vi.fn<RequestWipe>();
		const host = writable({ devices: [phone], onRequestWipe: original });
		const scope = fromStore(host);
		const current = () => kind === 'plain' ? get(host) : scope.current;
		const panel = mount(EasDevicesPanel, {
			target: document.body,
			props: {
				get devices() { return current().devices; },
				get onRequestWipe() { return current().onRequestWipe; }
			}
		});
		try {
			await tick();
			const dialog = await openReview();
			await fireEvent.input(dialog.getByRole('textbox'), { target: { value: 'WIPE Phone-7' } });
			const submit = dialog.getByRole('button', { name: 'Request wipe' });
			expect(submit).toBeEnabled();

			host.set(change === 'handler'
				? { devices: [phone], onRequestWipe: replacement }
				: { devices: [{ ...phone, canWipe: false }], onRequestWipe: original });
			submit.click();
			await tick();

			expect(original).not.toHaveBeenCalled();
			expect(replacement).not.toHaveBeenCalled();
			expect(screen.queryByRole('dialog')).toBeNull();
		} finally {
			await unmount(panel);
		}
	});

	it.each(['reactive', 'plain'])('keeps a wipe closed when a %s handler getter changes before a queued refusal is applied', async kind => {
		const { onRequestWipe, resolve } = pendingRequest();
		const handler = writable(onRequestWipe);
		const scope = fromStore(handler);
		const panel = mount(EasDevicesPanel, {
			target: document.body,
			props: { devices: [phone], get onRequestWipe() { return kind === 'plain' ? get(handler) : scope.current; } }
		});
		try {
			await tick();
			await requestWipe();
			const signal = onRequestWipe.mock.calls[0][1];
			resolve('rejected');
			handler.set(vi.fn<RequestWipe>());
			await tick();
			await tick();

			expect(signal.aborted).toBe(true);
			expect(screen.getByRole('status')).toHaveTextContent('could not be verified');
			expect(screen.queryByRole('button')).toBeNull();
		} finally {
			await unmount(panel);
		}
	});

	it('ignores a late refusal after revocation and a stale active snapshot', async () => {
		const { onRequestWipe, resolve } = pendingRequest();
		const { rerender } = render(EasDevicesPanel, { props: { devices: [phone], onRequestWipe } });
		await requestWipe();
		const signal = onRequestWipe.mock.calls[0][1];
		expect(signal.aborted).toBe(false);
		await rerender({ devices: [{ ...phone, revoked: true }], onRequestWipe });
		expect(signal.aborted).toBe(true);
		resolve('rejected');
		await tick();
		await rerender({ devices: [phone], onRequestWipe });
		expect(screen.getByRole('status')).toHaveTextContent('Access revoked');
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('aborts on unmount and discards a late acceptance', async () => {
		const { onRequestWipe, resolve } = pendingRequest();
		const { unmount } = render(EasDevicesPanel, { props: { devices: [phone], onRequestWipe } });
		await requestWipe();
		const signal = onRequestWipe.mock.calls[0][1];
		await unmount();
		expect(signal.aborted).toBe(true);
		resolve('accepted');
		await tick();
		expect(screen.queryByRole('status')).toBeNull();
	});

	it('keeps an in-flight wipe closed across remount and a late refusal', async () => {
		const { onRequestWipe, resolve } = pendingRequest();
		const first = render(EasDevicesPanel, { props: { devices: [phone], onRequestWipe } });
		await requestWipe();
		await first.unmount();
		expect(onRequestWipe.mock.calls[0][1].aborted).toBe(true);

		const replacement = vi.fn<RequestWipe>();
		render(EasDevicesPanel, { props: { devices: [{ ...phone }, tablet], onRequestWipe: replacement } });
		const status = screen.getByRole('status', { name: 'Phone-7' });
		expect(status).toHaveTextContent('could not be verified');
		expect(screen.queryByRole('button', { name: /Phone-7/ })).toBeNull();
		expect(screen.getByRole('button', { name: /Tablet/ })).toBeEnabled();
		resolve('rejected');
		await tick();
		expect(status).toHaveTextContent('could not be verified');
		expect(screen.queryByRole('button', { name: /Phone-7/ })).toBeNull();
		expect(onRequestWipe).toHaveBeenCalledTimes(1);
		expect(replacement).not.toHaveBeenCalled();
	});

	it('blocks a blind retry after timeout and remount until the session is reset', async () => {
		const onRequestWipe = vi.fn<RequestWipe>().mockRejectedValue(new Error('timeout'));
		const first = render(EasDevicesPanel, { props: { devices: [phone], onRequestWipe } });
		await requestWipe();
		await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('could not be verified'));
		await first.unmount();

		const reopened = render(EasDevicesPanel, { props: { devices: [{ ...phone }], onRequestWipe } });
		expect(screen.getByRole('status')).toHaveTextContent('could not be verified');
		expect(screen.queryByRole('button')).toBeNull();
		expect(onRequestWipe).toHaveBeenCalledTimes(1);
		await reopened.unmount();

		resetWipeSession();
		render(EasDevicesPanel, { props: { devices: [phone], onRequestWipe } });
		expect(screen.getByRole('button', { name: /Phone-7/ })).toBeEnabled();
	});

	it('preserves wipe progress across stale remounts without blocking a new enrollment', async () => {
		const onRequestWipe = vi.fn<RequestWipe>().mockResolvedValue('accepted');
		const first = render(EasDevicesPanel, { props: { devices: [phone], onRequestWipe } });
		await requestWipe();
		await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('Request accepted'));
		await first.unmount();

		for (const [partnership, label] of [
			['active', 'Request accepted'],
			['wipePending', 'Wipe pending'],
			['active', 'Wipe pending'],
			['wiped', 'Wipe completed'],
			['active', 'Wipe completed']
		] as const) {
			const devices = [{ ...phone, partnership }];
			const panel = render(EasDevicesPanel, { props: { devices, onRequestWipe } });
			expect(screen.getByRole('status')).toHaveTextContent(label);
			expect(screen.queryByRole('button')).toBeNull();
			await panel.unmount();
		}
		const devices = [{ ...phone, enrollmentId: 'new-enrollment' }];
		render(EasDevicesPanel, { props: { devices, onRequestWipe } });
		expect(screen.getByRole('button', { name: /Phone-7/ })).toBeEnabled();
		expect(onRequestWipe).toHaveBeenCalledTimes(1);
	});

	it('requires fresh confirmation after refusal and closes on an uncertain outcome', async () => {
		const onRequestWipe = vi.fn<RequestWipe>()
			.mockResolvedValueOnce('rejected').mockRejectedValueOnce(new Error('diagnostic detail'));
		render(EasDevicesPanel, { props: { devices: [phone], onRequestWipe } });
		await requestWipe();
		const status = screen.getByRole('status');
		await waitFor(() => expect(status).toHaveTextContent('server declined'));
		const dialog = await openReview();
		expect(dialog.getByRole('textbox')).toHaveValue('');
		await fireEvent.input(dialog.getByRole('textbox'), { target: { value: 'WIPE Phone-7' } });
		await fireEvent.click(dialog.getByRole('button', { name: 'Request wipe' }));
		await waitFor(() => expect(status).toHaveTextContent('could not be verified'));
		expect(status).not.toHaveTextContent('diagnostic detail');
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('switches the live status, warning and controls across all three locales', async () => {
		const onRequestWipe = vi.fn<RequestWipe>();
		render(EasDevicesPanel, { props: { devices: [phone], onRequestWipe } });
		const status = screen.getByRole('status');
		const dialog = await openReview();
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'zh');
		expect(status).toHaveTextContent('正在等待您确认');
		expect(dialog.getByRole('textbox', { name: /请您准确输入 WIPE Phone-7/ })).toBeVisible();
		setLocale('de');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'de');
		expect(status).toHaveTextContent('Richtlinienkonform');
		expect(dialog.getByRole('textbox', { name: /Bitte geben Sie WIPE Phone-7/ })).toBeVisible();
		await fireEvent.click(dialog.getByRole('button', { name: 'Abbrechen' }));
		expect(status).toHaveTextContent('Sie haben die Löschanforderung abgebrochen');
		setLocale('en');
		await tick();
		expect(status).toHaveTextContent('You cancelled the wipe request');
		expect(onRequestWipe).not.toHaveBeenCalled();
	});
});
