import { tick } from 'svelte';
import { get } from 'svelte/store';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores, mockSessionLoad } from '$lib/test-utils';
import type { MAMDevice } from '$lib/admin/client';

const api = vi.hoisted(() => ({
	list: vi.fn(),
	lock: vi.fn(),
	unlock: vi.fn(),
}));

vi.mock('$lib/admin/client', () => ({
	adminMAMListDevices: api.list,
	adminMAMLockDevice: api.lock,
	adminMAMUnlockDevice: api.unlock,
}));

import Page from './+page.svelte';
import {setDeviceAccess} from './deviceTestSession';
import { jmapSession } from '$lib/stores/session';

const devices: MAMDevice[] = [
	{
		id: 101,
		user_id: 9101,
		platform: 'ios',
		device_name: 'Field Phone',
		os_version: '18.4',
		app_version: '2.0.0',
		compliance_status: 'compliant',
		last_checkin_at: null,
		wipe_requested: false,
		created_at: '2026-01-01T00:00:00Z',
	},
	{
		id: 102,
		user_id: 9102,
		platform: 'ios',
		device_name: '',
		os_version: '18.4',
		app_version: '2.0.0',
		compliance_status: 'non_compliant',
		last_checkin_at: null,
		wipe_requested: true,
		created_at: '2026-01-02T00:00:00Z',
	},
	{
		id: 201,
		user_id: 9201,
		platform: 'android',
		device_name: 'Warehouse Scanner',
		os_version: '15',
		app_version: '2.0.0',
		compliance_status: 'non_compliant',
		last_checkin_at: null,
		wipe_requested: false,
		created_at: '2026-01-03T00:00:00Z',
	},
	{
		id: 202,
		user_id: 9202,
		platform: 'android',
		device_name: 'Dispatch Phone',
		os_version: '15',
		app_version: '2.0.0',
		compliance_status: 'compliant',
		last_checkin_at: null,
		wipe_requested: false,
		created_at: '2026-01-04T00:00:00Z',
	},
];

function hasDeviceIdentity(accessibleName: string, name: string, id: number): boolean {
	return accessibleName.includes(String(id)) && (name === '' || accessibleName.includes(name));
}

function getDeviceRow(name: string, id: number): HTMLElement {
	return screen.getByRole('row', {
		name: (accessibleName) => hasDeviceIdentity(accessibleName, name, id),
	});
}

function getDeviceCheckbox(name: string, id: number): HTMLElement {
	const row = getDeviceRow(name, id);
	return within(row).getByRole('checkbox', {
		name: (accessibleName) => hasDeviceIdentity(accessibleName, name, id),
	});
}

function getSelectAll(): HTMLElement {
	return screen.getByRole('checkbox', {
		name: (accessibleName) =>
			/select all/i.test(accessibleName) && /(device|visible|current|page)/i.test(accessibleName),
	});
}

async function renderDevices() {
	await renderAsUser(Page, {}, { isAdmin: true });
	setDeviceAccess();
	await waitFor(() => expect(screen.getByRole('table')).toBeInTheDocument());
}

function replaceSessionSameGrant() {
	const current = get(jmapSession);
	if (!current) throw new Error('missing synthetic JMAP session');
	jmapSession.set({ ...current });
}

describe('admin MAM device list selection and disclosure', () => {
	beforeEach(() => {
		vi.clearAllMocks();
		resetStores();
		mockSessionLoad();
		api.list.mockResolvedValue({ devices, total: devices.length });
		api.lock.mockResolvedValue({});
		api.unlock.mockResolvedValue({});
	});

	afterEach(() => { resetStores(); vi.unstubAllGlobals(); });

	it('names filters, select all, and each device row with its identity', async () => {
		await renderDevices();

		expect(screen.getByRole('combobox', { name: /platform/i })).toBeInTheDocument();
		expect(screen.getByRole('combobox', { name: /compliance/i })).toBeInTheDocument();
		expect(getSelectAll()).not.toBeChecked();

		const namedRow = getDeviceRow('Field Phone', 101);
		const namedCheckbox = within(namedRow).getByRole('checkbox', {
			name: (accessibleName) => hasDeviceIdentity(accessibleName, 'Field Phone', 101),
		});
		expect(namedCheckbox).not.toBeChecked();

		const namedDetailLinks = within(namedRow).getAllByRole('link', {
			name: (accessibleName) =>
				/(details?|open|view)/i.test(accessibleName) &&
				hasDeviceIdentity(accessibleName, 'Field Phone', 101),
		});
		expect(namedDetailLinks.length).toBeGreaterThan(0);

		const unnamedRow = getDeviceRow('', 102);
		expect(unnamedRow).toHaveTextContent('102');
		expect(
			within(unnamedRow).getByRole('checkbox', {
				name: (accessibleName) => hasDeviceIdentity(accessibleName, '', 102),
			})
		).not.toBeChecked();

		const unnamedLinks = within(unnamedRow).getAllByRole('link', {
			name: (accessibleName) => accessibleName.includes('102'),
		});
		expect(unnamedLinks.some((link) => link.textContent?.includes('102'))).toBe(true);

		const unnamedDetailLinks = within(unnamedRow).getAllByRole('link', {
			name: (accessibleName) => /(details?|open|view)/i.test(accessibleName) && accessibleName.includes('102'),
		});
		expect(unnamedDetailLinks.length).toBeGreaterThan(0);

		expect(api.lock).not.toHaveBeenCalled();
		expect(api.unlock).not.toHaveBeenCalled();
	});

	it('clears the selection when the platform filter swaps in equal-sized results', async () => {
		await renderDevices();

		const platform = screen.getByRole('combobox', { name: /platform/i });
		await fireEvent.change(platform, { target: { value: 'ios' } });

		await fireEvent.click(getDeviceCheckbox('Field Phone', 101));
		expect(screen.getByText('1 selected')).toBeInTheDocument();
		expect(getSelectAll()).not.toBeChecked();

		await fireEvent.click(getDeviceCheckbox('', 102));
		expect(screen.getByText('2 selected')).toBeInTheDocument();
		expect(getSelectAll()).toBeChecked();

		await fireEvent.change(platform, { target: { value: 'android' } });

		expect(screen.queryByText('Field Phone')).not.toBeInTheDocument();
		expect(screen.queryByText('101')).not.toBeInTheDocument();
		expect(screen.queryByText(/\d+ selected/)).not.toBeInTheDocument();
		expect(getSelectAll()).not.toBeChecked();
		expect(screen.queryByRole('button', { name: /^lock all/i })).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: /unlock all/i })).not.toBeInTheDocument();

		await fireEvent.click(getSelectAll());
		expect(screen.getByText('2 selected')).toBeInTheDocument();
		expect(getDeviceCheckbox('Warehouse Scanner', 201)).toBeChecked();
		expect(getDeviceCheckbox('Dispatch Phone', 202)).toBeChecked();

		await fireEvent.click(getDeviceCheckbox('Warehouse Scanner', 201));
		expect(screen.getByText('1 selected')).toBeInTheDocument();
		expect(getDeviceCheckbox('Warehouse Scanner', 201)).not.toBeChecked();
		expect(getDeviceCheckbox('Dispatch Phone', 202)).toBeChecked();
		expect(getSelectAll()).toBePartiallyChecked();

		await fireEvent.click(getSelectAll());
		expect(screen.getByText('2 selected')).toBeInTheDocument();
		expect(getDeviceCheckbox('Warehouse Scanner', 201)).toBeChecked();
		expect(getDeviceCheckbox('Dispatch Phone', 202)).toBeChecked();

		await fireEvent.click(getSelectAll());
		expect(screen.queryByText(/\d+ selected/)).not.toBeInTheDocument();

		expect(api.lock).not.toHaveBeenCalled();
		expect(api.unlock).not.toHaveBeenCalled();
	});

	it('clears the selection when the compliance filter swaps in equal-sized results', async () => {
		await renderDevices();

		const compliance = screen.getByRole('combobox', { name: /compliance/i });
		await fireEvent.change(compliance, { target: { value: 'compliant' } });
		expect(getDeviceRow('Field Phone', 101)).toBeInTheDocument();
		expect(getDeviceRow('Dispatch Phone', 202)).toBeInTheDocument();

		await fireEvent.click(getSelectAll());
		expect(screen.getByText('2 selected')).toBeInTheDocument();

		await fireEvent.change(compliance, { target: { value: 'non_compliant' } });

		expect(screen.queryByText('Field Phone')).not.toBeInTheDocument();
		expect(screen.queryByText('Dispatch Phone')).not.toBeInTheDocument();
		expect(screen.queryByText('202')).not.toBeInTheDocument();
		expect(screen.queryByText(/\d+ selected/)).not.toBeInTheDocument();
		expect(getSelectAll()).not.toBeChecked();
		expect(screen.queryByRole('button', { name: /^lock all/i })).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: /unlock all/i })).not.toBeInTheDocument();

		await fireEvent.click(getDeviceCheckbox('', 102));
		expect(screen.getByText('1 selected')).toBeInTheDocument();
		expect(getSelectAll()).not.toBeChecked();

		await fireEvent.click(getDeviceCheckbox('Warehouse Scanner', 201));
		expect(screen.getByText('2 selected')).toBeInTheDocument();
		expect(getSelectAll()).toBeChecked();
		expect(getDeviceCheckbox('', 102)).toBeChecked();
		expect(getDeviceCheckbox('Warehouse Scanner', 201)).toBeChecked();

		expect(api.lock).not.toHaveBeenCalled();
		expect(api.unlock).not.toHaveBeenCalled();
	});
	it('requires confirmation before bulk locking selected devices and Cancel sends no requests', async () => {
		await renderDevices();

		await fireEvent.click(getDeviceCheckbox('Field Phone', 101));
		await fireEvent.click(getDeviceCheckbox('', 102));
		await fireEvent.click(getDeviceCheckbox('Warehouse Scanner', 201));
		expect(screen.getByText('3 selected')).toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: /^lock all/i }));

		const dialog = await screen.findByRole('dialog');
		expect(api.lock).not.toHaveBeenCalled();
		expect(api.unlock).not.toHaveBeenCalled();

		await fireEvent.click(within(dialog).getByRole('button', { name: /cancel/i }));

		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(api.lock).not.toHaveBeenCalled();
		expect(api.unlock).not.toHaveBeenCalled();
	});

	it('shows a per-device receipt and retries only the rejected bulk lock', async () => {
		await renderDevices();

		await fireEvent.click(getDeviceCheckbox('Field Phone', 101));
		await fireEvent.click(getDeviceCheckbox('', 102));
		await fireEvent.click(getDeviceCheckbox('Warehouse Scanner', 201));

		let resolveSuccess: ((value: { status: string; device_id: string }) => void) | undefined;
		const successPromise = new Promise<{ status: string; device_id: string }>((resolve) => {
			resolveSuccess = resolve;
		});
		const interruption = Object.assign(new Error('The operation was interrupted before confirmation'), {
			name: 'AbortError',
		});
		let rejectedAttempts = 0;
		api.lock.mockImplementation((id: number) => {
			if (id === 101) {
				rejectedAttempts += 1;
				if (rejectedAttempts === 1) return Promise.reject(Object.assign(new Error('Rejected'), { status: 422 }));
				return Promise.resolve({ status: 'locked', device_id: '101' });
			}
			if (id === 102) return Promise.reject(interruption);
			if (id === 201) return successPromise;
			return Promise.reject(new Error(`Unexpected device ${id}`));
		});
		const lockIds = () => api.lock.mock.calls.map((args) => Number(args[0]));

		await fireEvent.click(screen.getByRole('button', { name: /^lock all/i }));
		const dialog = await screen.findByRole('dialog');
		expect(api.lock).not.toHaveBeenCalled();

		const confirm = within(dialog).getByRole('button', {
			name: /(confirm|lock|unlock|continue|apply|proceed|yes|send|start)/i,
		});
		await fireEvent.click(confirm);

		await waitFor(() => expect(lockIds()).toContain(201));
		expect(confirm).toBeDisabled();
		await fireEvent.click(confirm);
		expect(api.lock).toHaveBeenCalledTimes(3);
		expect(api.unlock).not.toHaveBeenCalled();

		resolveSuccess?.({ status: 'locked', device_id: '201' });

		expect(await screen.findByText(/^Accepted$/i)).toBeVisible();
		expect(screen.getByText(/^Rejected$/i)).toBeVisible();
		expect(screen.getByText(/^Unconfirmed$/i)).toBeVisible();
		const retry = screen.getByRole('button', { name: /retry rejected/i });
		await fireEvent.click(retry);
		const retryDialog = await screen.findByRole('dialog');
		expect(api.list).toHaveBeenCalledTimes(2);
		expect(api.lock).toHaveBeenCalledTimes(3);
		expect(retryDialog).toHaveTextContent('101');
		expect(retryDialog).not.toHaveTextContent('201');
		await fireEvent.click(within(retryDialog).getByRole('button', { name: 'Confirm lock' }));
		await waitFor(() => expect(lockIds().filter((id) => id === 101)).toHaveLength(2));
		const ids = lockIds();
		expect(ids.filter((id) => id === 102)).toHaveLength(1);
		expect(ids.filter((id) => id === 201)).toHaveLength(1);
		expect(ids).not.toContain(202);
		expect(api.unlock).not.toHaveBeenCalled();
	});

	it('keeps a registry-only 404 scoped to one device while later bulk targets still complete', async () => {
		await renderDevices();
		await fireEvent.click(getDeviceCheckbox('Field Phone', 101));
		await fireEvent.click(getDeviceCheckbox('', 102));

		api.lock.mockImplementation((id: number) => {
			if (id === 101) {
				return Promise.reject(
					Object.assign(new Error('Registry device unavailable'), { status: 404 })
				);
			}
			if (id === 102) return Promise.resolve({ status: 'locked', device_id: '102' });
			return Promise.reject(new Error(`Unexpected synthetic device ${id}`));
		});

		await fireEvent.click(screen.getByRole('button', { name: 'Lock all' }));
		const dialog = await screen.findByRole('dialog');
		expect(api.lock).not.toHaveBeenCalled();

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Confirm lock' }));

		expect(await screen.findByText(/^Unavailable$/i)).toBeVisible();
		expect(await screen.findByText(/^Accepted$/i)).toBeVisible();
		expect(screen.queryByText(/^Rejected$/i)).not.toBeInTheDocument();
		expect(screen.queryByText(/^Unconfirmed$/i)).not.toBeInTheDocument();
		expect(screen.queryByText('Registry device unavailable')).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: /retry/i })).not.toBeInTheDocument();
		expect(getDeviceRow('Field Phone', 101)).toBeVisible();
		expect(getDeviceRow('', 102)).toBeVisible();
		const dispatched = api.lock.mock.calls.map((args) => Number(args[0]));
		expect(dispatched).toHaveLength(2);
		expect([...dispatched].sort((a, b) => a - b)).toEqual([101, 102]);
		expect(api.unlock).not.toHaveBeenCalled();
	});

	it.each([401, 403])('clears protected rows and dispatches no later target after a first-action %i', async (status) => {
		await renderDevices();
		await fireEvent.click(getDeviceCheckbox('Field Phone', 101));
		await fireEvent.click(getDeviceCheckbox('', 102));

		api.lock.mockImplementation((id: number) => {
			if (id === 101) {
				return Promise.reject(
					Object.assign(new Error('Synthetic server authorization refusal'), { status })
				);
			}
			if (id === 102) return Promise.resolve({ status: 'locked', device_id: '102' });
			return Promise.reject(new Error(`Unexpected synthetic device ${id}`));
		});

		await fireEvent.click(screen.getByRole('button', { name: 'Lock all' }));
		const dialog = await screen.findByRole('dialog');
		expect(api.lock).not.toHaveBeenCalled();

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Confirm lock' }));

		await waitFor(() => expect(api.lock).toHaveBeenCalledTimes(1));
		expect(api.lock.mock.calls.map((args) => Number(args[0]))).toEqual([101]);
		expect(api.unlock).not.toHaveBeenCalled();
		await waitFor(() => expect(screen.queryByRole('table')).not.toBeInTheDocument());
		expect(screen.queryByText('Field Phone')).not.toBeInTheDocument();
		expect(screen.queryByText('101')).not.toBeInTheDocument();
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(screen.queryByText(/^Accepted$/i)).not.toBeInTheDocument();
		expect(screen.queryByText(/^Rejected$/i)).not.toBeInTheDocument();
		expect(screen.queryByText(/^Unconfirmed$/i)).not.toBeInTheDocument();
		expect(screen.queryByText(/^Unavailable$/i)).not.toBeInTheDocument();
		expect(screen.queryByText('Synthetic server authorization refusal')).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: /retry/i })).not.toBeInTheDocument();
	});

	it('discards a pending initial list after mam.read is revoked', async () => {
		let resolveList: ((value: { devices: MAMDevice[]; total: number }) => void) | undefined;
		const pendingList = new Promise<{ devices: MAMDevice[]; total: number }>((resolve) => {
			resolveList = resolve;
		});
		api.list.mockImplementationOnce(() => pendingList);

		await renderAsUser(Page, {}, { isAdmin: true });
		setDeviceAccess();
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(1));

		setDeviceAccess(['mam.write']);
		resolveList?.({ devices, total: devices.length });
		await pendingList;
		await tick();

		await waitFor(() => expect(screen.queryByRole('table')).not.toBeInTheDocument());
		expect(screen.queryByText('Field Phone')).not.toBeInTheDocument();
		expect(screen.queryByText('101')).not.toBeInTheDocument();
		expect(api.list).toHaveBeenCalledTimes(1);
		expect(api.lock).not.toHaveBeenCalled();
		expect(api.unlock).not.toHaveBeenCalled();
	});

	it('invalidates a captured mutation callback after write access is lost', async () => {
		await renderDevices();
		await fireEvent.click(getDeviceCheckbox('Field Phone', 101));

		let settle: ((value: { status: string; device_id: string }) => void) | undefined;
		let guard: (() => boolean) | undefined;
		const pending = new Promise<{ status: string; device_id: string }>((resolve) => {
			settle = resolve;
		});
		api.lock.mockImplementationOnce((_id: number, stillCurrent?: () => boolean) => {
			guard = stillCurrent;
			return pending;
		});

		await fireEvent.click(screen.getByRole('button', { name: 'Lock all' }));
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Confirm lock' }));
		await waitFor(() => expect(guard).toEqual(expect.any(Function)));
		if (!guard) throw new Error('lock request did not receive a callback');
		const currentGuard = guard;
		expect(currentGuard()).toBe(true);

		setDeviceAccess(['mam.read']);
		await waitFor(() => expect(currentGuard()).toBe(false));

		settle?.({ status: 'locked', device_id: '101' });
		await pending;
		await tick();
		expect(api.lock).toHaveBeenCalledTimes(1);
	});

	it('invalidates a pending device write when the JMAP session is replaced with the same grant', async () => {
		await renderDevices();
		await fireEvent.click(getDeviceCheckbox('Field Phone', 101));

		let settle: ((value: { status: string; device_id: string }) => void) | undefined;
		let guard: (() => boolean) | undefined;
		const pending = new Promise<{ status: string; device_id: string }>((resolve) => {
			settle = resolve;
		});
		api.lock.mockImplementationOnce((_id: number, stillCurrent?: () => boolean) => {
			guard = stillCurrent;
			return pending;
		});

		await fireEvent.click(screen.getByRole('button', { name: 'Lock all' }));
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Confirm lock' }));
		await waitFor(() => expect(guard).toEqual(expect.any(Function)));
		if (!guard) throw new Error('lock request did not receive a callback');
		const currentGuard = guard;
		expect(currentGuard()).toBe(true);

		replaceSessionSameGrant();
		await waitFor(() => expect(currentGuard()).toBe(false));

		settle?.({ status: 'locked', device_id: '101' });
		await pending;
		await tick();
		expect(api.lock).toHaveBeenCalledTimes(1);
		expect(screen.queryByText(/^Accepted$/i)).not.toBeInTheDocument();
	});

	it('invalidates loaded device rows when the JMAP session is replaced with the same grant', async () => {
		await renderDevices();
		expect(getDeviceRow('Field Phone', 101)).toBeVisible();

		let resolveFresh: ((value: { devices: MAMDevice[]; total: number }) => void) | undefined;
		const fresh = new Promise<{ devices: MAMDevice[]; total: number }>((resolve) => {
			resolveFresh = resolve;
		});
		api.list.mockImplementationOnce(() => fresh);

		replaceSessionSameGrant();
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(2));
		expect(screen.queryByRole('table')).not.toBeInTheDocument();
		expect(screen.queryByText('Field Phone')).not.toBeInTheDocument();
		expect(screen.queryByText('101')).not.toBeInTheDocument();

		resolveFresh?.({ devices: devices.slice(0, 1), total: 1 });
		await waitFor(() => expect(getDeviceRow('Field Phone', 101)).toBeVisible());
		expect(screen.queryByText('Warehouse Scanner')).not.toBeInTheDocument();
		expect(api.lock).not.toHaveBeenCalled();
		expect(api.unlock).not.toHaveBeenCalled();
	});
});
