import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores, mockSessionLoad } from '$lib/test-utils';
import { setLocale } from '$lib/i18n';
import { jmapSession } from '$lib/stores/session';
import { setDeviceAccess } from './deviceTestSession';

const api = vi.hoisted(() => ({
	listDevices: vi.fn(),
	lockDevice: vi.fn(),
	unlockDevice: vi.fn(),
}));
vi.mock('$lib/admin/client', () => ({
	adminMAMListDevices: api.listDevices,
	adminMAMLockDevice: api.lockDevice,
	adminMAMUnlockDevice: api.unlockDevice,
}));

import Page from './+page.svelte';

const devices = [
	{
		id: 11,
		device_name: 'Alice Laptop',
		platform: 'macos',
		os_version: '14.5',
		app_version: '1.2.3',
		compliance_status: 'compliant',
		last_checkin_at: null,
		wipe_requested: false,
		user_id: 1,
		created_at: null,
	},
	{
		id: 12,
		device_name: '',
		platform: 'ios',
		os_version: '17.0',
		app_version: '1.2.3',
		compliance_status: 'grace',
		last_checkin_at: null,
		wipe_requested: true,
		user_id: 2,
		created_at: null,
	},
];

describe('/admin/mam/devices', () => {
	beforeEach(() => {
		vi.clearAllMocks();
		resetStores();
		mockSessionLoad();
		api.listDevices.mockResolvedValue({ devices, total: devices.length });
		api.lockDevice.mockResolvedValue({ status: 'locked', device_id: '11' });
		api.unlockDevice.mockResolvedValue({ status: 'unlocked', device_id: '11' });
	});

	afterEach(() => {
		resetStores();
		vi.unstubAllGlobals();
	});

	async function renderDevices() {
		await renderAsUser(Page, {}, { isAdmin: true });
		setDeviceAccess();
		await waitFor(() => expect(screen.getByText(/Alice Laptop/)).toBeInTheDocument());
	}

	it('exposes a named scroll region with distinct localized selection and action columns', async () => {
		await renderDevices();

		const region = screen.getByRole('region', { name: 'Registered devices' });
		expect(region).toHaveAttribute('tabindex', '0');
		expect(within(region).getByRole('columnheader', { name: 'Actions' })).toBeInTheDocument();

		const selectAll = within(region).getByRole('checkbox', { name: 'Select all visible devices' });
		const first = within(region).getByRole('checkbox', { name: 'Select device Alice Laptop (11)' });
		const second = within(region).getByRole('checkbox', { name: 'Select device Unnamed device (12)' });

		await fireEvent.click(selectAll);
		expect(selectAll).toBeChecked();
		expect(first).toBeChecked();
		expect(second).toBeChecked();
		expect(screen.getByText('2 selected')).toBeInTheDocument();

		await fireEvent.click(first);
		expect(first).not.toBeChecked();
		expect(second).toBeChecked();
		expect(screen.getByText('1 selected')).toBeInTheDocument();
	});

	it('localizes the region, select-all, row selection, and actions names in zh', async () => {
		setLocale('zh');
		try {
			await renderDevices();

			const region = screen.getByRole('region', { name: '已注册设备' });
			expect(within(region).getByRole('columnheader', { name: '操作' })).toBeInTheDocument();
			expect(within(region).getByRole('checkbox', { name: '选择所有可见设备' })).toBeInTheDocument();
			expect(within(region).getByRole('checkbox', { name: '选择设备 Alice Laptop (11)' })).toBeInTheDocument();
		} finally {
			setLocale('en');
		}
	});

	it('localizes the region, select-all, row selection, and actions names in de', async () => {
		setLocale('de');
		try {
			await renderDevices();

			const region = screen.getByRole('region', { name: 'Registrierte Geräte' });
			expect(within(region).getByRole('columnheader', { name: 'Aktionen' })).toBeInTheDocument();
			expect(within(region).getByRole('checkbox', { name: 'Alle sichtbaren Geräte auswählen' })).toBeInTheDocument();
			expect(within(region).getByRole('checkbox', { name: 'Gerät auswählen Alice Laptop (11)' })).toBeInTheDocument();
		} finally {
			setLocale('en');
		}
	});

	it('scopes select-all and bulk actions to the filtered devices', async () => {
		await renderDevices();

		jmapSession.update(($session) => ({
			...$session!,
			capabilities: {
				...($session?.capabilities ?? {}),
				'urn:setjoin:params:jmap:mail': { admin: { consoles: ['mail'], permissions: ['mam.read', 'mam.write'] } },
			},
		}));

		const platformFilter = screen.getByLabelText('Platform');
		await waitFor(() => expect(platformFilter).not.toBeDisabled());
		await fireEvent.change(platformFilter, { target: { value: 'macos' } });
		await waitFor(() => expect(screen.queryByText(/Unnamed device/)).toBeNull());
		const region = screen.getByRole('region', { name: 'Registered devices' });
		const selectAll = within(region).getByRole('checkbox', { name: 'Select all visible devices' });
		const first = within(region).getByRole('checkbox', { name: 'Select device Alice Laptop (11)' });
		expect(within(region).queryByRole('checkbox', { name: 'Select device Unnamed device (12)' })).toBeNull();

		await fireEvent.click(selectAll);
		expect(selectAll).toBeChecked();
		expect(first).toBeChecked();
		expect(screen.getByText('1 selected')).toBeInTheDocument();

		const lockAll = screen.getByRole('button', { name: 'Lock all' });
		await waitFor(() => expect(lockAll).not.toBeDisabled());
		await fireEvent.click(lockAll);
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Confirm lock' }));
		await waitFor(() => expect(api.lockDevice).toHaveBeenCalledTimes(1));
		expect(api.lockDevice.mock.calls[0][0]).toBe(11);
		expect(api.lockDevice.mock.calls.some((call) => call[0] === 12)).toBe(false);
		expect(api.listDevices).toHaveBeenCalledTimes(2);
	});
});
