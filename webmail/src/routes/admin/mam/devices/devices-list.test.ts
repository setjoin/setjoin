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

async function pressEnter(element: HTMLElement) {
	const notPrevented = await fireEvent.keyDown(element, { key: 'Enter', code: 'Enter' });
	if (notPrevented) await fireEvent.click(element);
	await fireEvent.keyUp(element, { key: 'Enter', code: 'Enter' });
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
		expect(namedDetailLinks).toHaveLength(1);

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
		expect(unnamedDetailLinks).toHaveLength(1);

		expect(api.lock).not.toHaveBeenCalled();
		expect(api.unlock).not.toHaveBeenCalled();
	});

	it('renders compliance and wipe status with the shared Badge semantic variants', async () => {
		await renderDevices();
		const compliant = within(getDeviceRow('Field Phone', 101)).getByText('Compliant');
		expect(compliant).toHaveClass('badge');
		expect(compliant.className).not.toMatch(/badge-(green|red|orange|gray)/);
		expect(compliant.getAttribute('style')).toContain('var(--success-bg)');
		expect(compliant.querySelector('.badge__dot')).not.toBeNull();

		const nonCompliant = within(getDeviceRow('', 102)).getByText('Non-compliant');
		expect(nonCompliant.className).not.toMatch(/badge-(green|red|orange|gray)/);
		expect(nonCompliant.getAttribute('style')).toContain('var(--danger-bg)');
		expect(nonCompliant.querySelector('.badge__dot')).not.toBeNull();

		const pending = within(getDeviceRow('', 102)).getByText('Pending');
		expect(pending.className).not.toMatch(/badge-(green|red|orange|gray)/);
		expect(pending.getAttribute('style')).toContain('var(--warning-bg)');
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
	it('announces the selection count, clears it with Cancel and returns focus to select all', async () => {
		await renderDevices();
		await fireEvent.click(getDeviceCheckbox('Field Phone', 101));
		expect(screen.getByText('1 selected')).toHaveAttribute('aria-live', 'polite');
		const toolbar = screen.getByRole('region', { name: /batch actions/i });
		const cancel = within(toolbar).getByRole('button', { name: /^cancel$/i });
		expect(cancel).toBeEnabled();
		await fireEvent.click(cancel);
		await waitFor(() => expect(screen.queryByText(/\d+ selected/)).not.toBeInTheDocument());
		expect(getDeviceCheckbox('Field Phone', 101)).not.toBeChecked();
		expect(getSelectAll()).not.toBeChecked();
		await waitFor(() => expect(getSelectAll()).toHaveFocus());
		expect(api.lock).not.toHaveBeenCalled();
		expect(api.unlock).not.toHaveBeenCalled();
	});

	it('clears the selection from Escape inside the batch toolbar and restores table focus', async () => {
		await renderDevices();
		await fireEvent.click(getDeviceCheckbox('Field Phone', 101));
		const toolbar = screen.getByRole('region', { name: /batch actions/i });
		await fireEvent.keyDown(toolbar, { key: 'Escape', code: 'Escape' });
		await waitFor(() => expect(screen.queryByText(/\d+ selected/)).not.toBeInTheDocument());
		expect(getDeviceCheckbox('Field Phone', 101)).not.toBeChecked();
		await waitFor(() => expect(getSelectAll()).toHaveFocus());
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

	it('links each duplicate display identity with exactly one name and ID link per row', async () => {
		const [namedFixture, unnamedFixture] = devices;
		if (!namedFixture || !unnamedFixture) throw new Error('Missing synthetic device fixtures');
		const duplicateDevices: MAMDevice[] = [
			{ ...namedFixture, id: 301, device_name: 'Field Phone' },
			{ ...namedFixture, id: 302, device_name: 'Field Phone' },
			{ ...unnamedFixture, id: 303, device_name: '' },
			{ ...unnamedFixture, id: 304, device_name: '' },
		];
		api.list.mockResolvedValue({ devices: duplicateDevices, total: duplicateDevices.length });
		await renderDevices();

		for (const { name, id } of [
			{ name: 'Field Phone', id: 301 },
			{ name: 'Field Phone', id: 302 },
			{ name: '', id: 303 },
			{ name: '', id: 304 },
		]) {
			const row = getDeviceRow(name, id);
			const link = within(row).getByRole('link', {
				name: (accessibleName) => hasDeviceIdentity(accessibleName, name, id),
			});
			expect(within(row).getAllByRole('link')).toHaveLength(1);
			expect(link).toBeVisible();
			expect(link).toHaveTextContent(`(${id})`);
			if (name !== '') expect(link).toHaveTextContent(`${name} (${id})`);
			expect(link.getAttribute('href')).toBe(`/admin/mam/devices/${id}`);
		}
	});

	it.each([401, 403])('clears protected rows and stops later bulk targets when a non-first device returns %i', async (status) => {
		await renderDevices();
		await fireEvent.click(getDeviceCheckbox('Field Phone', 101));
		await fireEvent.click(getDeviceCheckbox('', 102));
		await fireEvent.click(getDeviceCheckbox('Warehouse Scanner', 201));

		api.lock.mockImplementation((id: number) => {
			if (id === 101) return Promise.resolve({ status: 'locked', device_id: '101' });
			if (id === 102) {
				return Promise.reject(
					Object.assign(new Error('Synthetic server authorization refusal'), { status })
				);
			}
			if (id === 201) return Promise.resolve({ status: 'locked', device_id: '201' });
			return Promise.reject(new Error(`Unexpected synthetic device ${id}`));
		});

		await fireEvent.click(screen.getByRole('button', { name: 'Lock all' }));
		const dialog = await screen.findByRole('dialog');
		expect(api.lock).not.toHaveBeenCalled();

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Confirm lock' }));

		await waitFor(() => expect(api.lock).toHaveBeenCalledTimes(2));
		expect(api.lock.mock.calls.map((args) => Number(args[0]))).toEqual([101, 102]);
		expect(api.unlock).not.toHaveBeenCalled();
		await waitFor(() => expect(screen.queryByRole('table')).not.toBeInTheDocument());
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(screen.queryByText('Field Phone')).not.toBeInTheDocument();
		expect(screen.queryByText('101')).not.toBeInTheDocument();
		expect(screen.queryByText(/^Accepted$/i)).not.toBeInTheDocument();
		expect(screen.queryByText(/^Rejected$/i)).not.toBeInTheDocument();
		expect(screen.queryByText('Synthetic server authorization refusal')).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: /retry/i })).not.toBeInTheDocument();
		expect(api.lock).toHaveBeenCalledTimes(2);
	});

	it('confirms a single-row lock once from Enter and ignores rapid repeat attempts', async () => {
		await renderDevices();
		const row = getDeviceRow('Field Phone', 101);
		const lockButton = within(row).getByRole('button', {
			name: (accessibleName) => /^lock/i.test(accessibleName) && hasDeviceIdentity(accessibleName, 'Field Phone', 101),
		});

		let resolveLock: ((value: { status: string; device_id: string }) => void) | undefined;
		const pending = new Promise<{ status: string; device_id: string }>((resolve) => {
			resolveLock = resolve;
		});
		api.lock.mockImplementationOnce(() => pending);

		await fireEvent.click(lockButton);
		const dialog = await screen.findByRole('dialog');
		expect(dialog).toHaveTextContent('Field Phone');
		expect(dialog).toHaveTextContent('101');
		expect(api.lock).not.toHaveBeenCalled();

		const confirm = within(dialog).getByRole('button', { name: 'Confirm lock' });
		await pressEnter(confirm);
		await waitFor(() => expect(api.lock).toHaveBeenCalledTimes(1));
		expect(api.lock.mock.calls.map((args) => Number(args[0]))).toEqual([101]);
		expect(api.unlock).not.toHaveBeenCalled();

		await pressEnter(confirm);
		await fireEvent.click(confirm);
		await pressEnter(confirm);
		expect(api.lock).toHaveBeenCalledTimes(1);

		resolveLock?.({ status: 'locked', device_id: '101' });
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(await screen.findByText(/^Accepted$/i)).toBeVisible();
		expect(api.lock).toHaveBeenCalledTimes(1);
		expect(api.unlock).not.toHaveBeenCalled();
	});

	it('runs single-row unlock and lock while disabling the opposite action during each request', async () => {
		await renderDevices();
		const row = getDeviceRow('Field Phone', 101);
		const lockButton = within(row).getByRole('button', {
			name: (accessibleName) => /^lock/i.test(accessibleName) && hasDeviceIdentity(accessibleName, 'Field Phone', 101),
		});
		const unlockButton = within(row).getByRole('button', {
			name: (accessibleName) => /^unlock/i.test(accessibleName) && hasDeviceIdentity(accessibleName, 'Field Phone', 101),
		});

		let resolveUnlock: ((value: { status: string; device_id: string }) => void) | undefined;
		const pendingUnlock = new Promise<{ status: string; device_id: string }>((resolve) => {
			resolveUnlock = resolve;
		});
		api.unlock.mockImplementationOnce(() => pendingUnlock);

		await fireEvent.click(unlockButton);
		let dialog = await screen.findByRole('dialog');
		expect(api.unlock).not.toHaveBeenCalled();
		expect(dialog).toHaveTextContent('101');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Confirm unlock' }));

		await waitFor(() => expect(api.unlock).toHaveBeenCalledTimes(1));
		expect(api.unlock.mock.calls.map((args) => Number(args[0]))).toEqual([101]);
		expect(lockButton).toBeDisabled();
		expect(unlockButton).toBeDisabled();
		expect(api.lock).not.toHaveBeenCalled();

		resolveUnlock?.({ status: 'unlocked', device_id: '101' });
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(await screen.findByText(/^Accepted$/i)).toBeVisible();
		expect(api.lock).not.toHaveBeenCalled();

		await waitFor(() => expect(lockButton).toBeEnabled());
		api.lock.mockResolvedValueOnce({ status: 'locked', device_id: '101' });
		await fireEvent.click(lockButton);
		dialog = await screen.findByRole('dialog');
		expect(api.lock).not.toHaveBeenCalled();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Confirm lock' }));

		await waitFor(() => expect(api.lock).toHaveBeenCalledTimes(1));
		expect(api.lock.mock.calls.map((args) => Number(args[0]))).toEqual([101]);
		expect(api.unlock).toHaveBeenCalledTimes(1);
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(await screen.findByText(/^Accepted$/i)).toBeVisible();
		expect(api.lock).toHaveBeenCalledTimes(1);
		expect(api.unlock).toHaveBeenCalledTimes(1);
	});

	it('keeps filters and selection frozen while confirming, writing, and retrying', async () => {
		await renderDevices();
		const platform = screen.getByRole('combobox', { name: /platform/i });
		const compliance = screen.getByRole('combobox', { name: /compliance/i });
		await fireEvent.change(platform, { target: { value: 'ios' } });
		await fireEvent.click(getDeviceCheckbox('Field Phone', 101));
		expect(screen.getByText('1 selected')).toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'Lock all' }));
		const dialog = await screen.findByRole('dialog');
		expect(platform).toBeDisabled();
		expect(compliance).toBeDisabled();
		await fireEvent.click(within(dialog).getByRole('button', { name: /cancel/i }));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());

		let rejectLock: ((reason?: unknown) => void) | undefined;
		const pendingLock = new Promise<{ status: string; device_id: string }>((_resolve, reject) => {
			rejectLock = reject;
		});
		api.lock.mockImplementationOnce(() => pendingLock);
		await fireEvent.click(screen.getByRole('button', { name: 'Lock all' }));
		const writingDialog = await screen.findByRole('dialog');
		await fireEvent.click(within(writingDialog).getByRole('button', { name: 'Confirm lock' }));
		await waitFor(() => expect(api.lock).toHaveBeenCalledTimes(1));

		expect(platform).toBeDisabled();
		expect(compliance).toBeDisabled();
		await fireEvent.change(platform, { target: { value: 'android' } });
		await fireEvent.change(compliance, { target: { value: 'non_compliant' } });
		expect(getDeviceRow('Field Phone', 101)).toBeVisible();
		expect(screen.queryByText('Warehouse Scanner')).not.toBeInTheDocument();
		expect(screen.getByText('1 selected')).toBeInTheDocument();
		expect(getDeviceCheckbox('Field Phone', 101)).toBeChecked();

		rejectLock?.(Object.assign(new Error('Synthetic lock rejection'), { status: 422 }));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(await screen.findByText(/^Rejected$/i)).toBeVisible();
		expect(platform).toBeEnabled();
		expect(compliance).toBeEnabled();
		expect(screen.queryByText(/\d+ selected/)).not.toBeInTheDocument();

		let resolveRefresh: ((value: { devices: MAMDevice[]; total: number }) => void) | undefined;
		const pendingRefresh = new Promise<{ devices: MAMDevice[]; total: number }>((resolve) => {
			resolveRefresh = resolve;
		});
		api.list.mockImplementationOnce(() => pendingRefresh);
		await fireEvent.click(screen.getByRole('button', { name: /retry rejected/i }));
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(2));

		expect(platform).toBeDisabled();
		expect(compliance).toBeDisabled();
		await fireEvent.change(platform, { target: { value: 'android' } });
		resolveRefresh?.({ devices, total: devices.length });
		await screen.findByRole('dialog');
		expect(getDeviceRow('Field Phone', 101)).toBeVisible();
		expect(screen.queryByText('Warehouse Scanner')).not.toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: /cancel/i }));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
	});

	it('skips accepted and unknown IDs when retrying rejected bulk targets', async () => {
		api.list.mockReset();
		api.list.mockResolvedValueOnce({ devices, total: devices.length });
		api.list.mockResolvedValueOnce({ devices: devices.slice(0, 2), total: 2 });
		await renderDevices();
		await fireEvent.click(getDeviceCheckbox('Field Phone', 101));
		await fireEvent.click(getDeviceCheckbox('', 102));
		await fireEvent.click(getDeviceCheckbox('Warehouse Scanner', 201));

		let rejectedAttempts = 0;
		api.lock.mockImplementation((id: number) => {
			if (id === 101) return Promise.resolve({ status: 'locked', device_id: '101' });
			if (id === 102) {
				rejectedAttempts += 1;
				if (rejectedAttempts === 1) {
					return Promise.reject(Object.assign(new Error('Synthetic lock rejection'), { status: 422 }));
				}
				return Promise.resolve({ status: 'locked', device_id: '102' });
			}
			if (id === 201) {
				return Promise.reject(Object.assign(new Error('Synthetic lock rejection'), { status: 422 }));
			}
			return Promise.reject(new Error(`Unexpected synthetic device ${id}`));
		});

		await fireEvent.click(screen.getByRole('button', { name: 'Lock all' }));
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Confirm lock' }));
		await waitFor(() => expect(api.lock).toHaveBeenCalledTimes(3));
		const retry = await screen.findByRole('button', { name: /retry rejected/i });
		expect(api.list).toHaveBeenCalledTimes(1);

		await fireEvent.click(retry);
		const retryDialog = await screen.findByRole('dialog');
		expect(api.list).toHaveBeenCalledTimes(2);
		expect(api.lock).toHaveBeenCalledTimes(3);
		expect(retryDialog).toHaveTextContent('102');
		expect(retryDialog).not.toHaveTextContent('101');
		expect(retryDialog).not.toHaveTextContent('201');

		await fireEvent.click(within(retryDialog).getByRole('button', { name: 'Confirm lock' }));
		await waitFor(() => expect(api.lock.mock.calls.filter((args) => Number(args[0]) === 102)).toHaveLength(2));
		const ids = api.lock.mock.calls.map((args) => Number(args[0]));
		expect(ids.filter((id) => id === 101)).toHaveLength(1);
		expect(ids.filter((id) => id === 102)).toHaveLength(2);
		expect(ids.filter((id) => id === 201)).toHaveLength(1);
		expect(ids).not.toContain(202);
		expect(api.unlock).not.toHaveBeenCalled();
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(screen.queryByRole('button', { name: /retry rejected/i })).not.toBeInTheDocument();
		const accepted = await screen.findAllByText(/^Accepted$/i);
		expect(accepted).toHaveLength(2);
		for (const label of accepted) expect(label).toBeVisible();
	});

	function getOutcomeRows(): HTMLElement[] {
		return screen.getAllByRole('listitem').filter((item) =>
			/(accepted|rejected|unavailable|unconfirmed)/i.test(item.textContent ?? '')
		);
	}

	function getOutcomeRow(id: number): HTMLElement {
		const matches = getOutcomeRows().filter((item) => item.textContent?.includes(`(${id})`));
		expect(matches).toHaveLength(1);
		return matches[0];
	}

	it('marks rejected devices missing from a retry refresh unavailable and retries only present rows', async () => {
		await renderDevices();
		await fireEvent.click(getDeviceCheckbox('Field Phone', 101));
		await fireEvent.click(getDeviceCheckbox('', 102));
		await fireEvent.click(getDeviceCheckbox('Warehouse Scanner', 201));

		const attempts = new Map<number, number>();
		api.lock.mockImplementation((id: number) => {
			const attempt = (attempts.get(id) ?? 0) + 1;
			attempts.set(id, attempt);
			if ((id === 101 || id === 102) && attempt === 1) {
				return Promise.reject(Object.assign(new Error('Rejected'), { status: 422 }));
			}
			if (id === 102 || id === 201) {
				return Promise.resolve({ status: 'locked', device_id: String(id) });
			}
			return Promise.reject(new Error(`Unexpected synthetic device ${id}`));
		});

		await fireEvent.click(screen.getByRole('button', { name: 'Lock all' }));
		const dialog = await screen.findByRole('dialog');
		expect(api.lock).not.toHaveBeenCalled();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Confirm lock' }));

		await waitFor(() => expect(api.lock).toHaveBeenCalledTimes(3));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		await waitFor(() => {
			expect(getOutcomeRows()).toHaveLength(3);
			expect(getOutcomeRow(101)).toHaveTextContent(/Rejected/i);
			expect(getOutcomeRow(102)).toHaveTextContent(/Rejected/i);
			expect(getOutcomeRow(201)).toHaveTextContent(/Accepted/i);
		});

		const fresh = devices.filter((device) => device.id !== 101);
		api.list.mockResolvedValueOnce({ devices: fresh, total: fresh.length });
		await fireEvent.click(screen.getByRole('button', { name: /retry rejected/i }));

		const retryDialog = await screen.findByRole('dialog');
		expect(retryDialog).toHaveTextContent('102');
		expect(retryDialog).not.toHaveTextContent('101');
		expect(retryDialog).not.toHaveTextContent('201');
		expect(getOutcomeRows()).toHaveLength(3);
		expect(getOutcomeRows().some((row) => row.textContent?.includes('(202)'))).toBe(false);
		expect(getOutcomeRow(101)).toHaveTextContent(/Unavailable/i);
		expect(getOutcomeRow(102)).toHaveTextContent(/Rejected/i);
		expect(getOutcomeRow(201)).toHaveTextContent(/Accepted/i);
		expect(screen.getAllByText(/^Unavailable$/i)).toHaveLength(1);
		expect(screen.getAllByText(/^Rejected$/i)).toHaveLength(1);
		expect(screen.getAllByText(/^Accepted$/i)).toHaveLength(1);
		expect(api.lock).toHaveBeenCalledTimes(3);

		await fireEvent.click(within(retryDialog).getByRole('button', { name: 'Confirm lock' }));
		await waitFor(() => expect(api.lock).toHaveBeenCalledTimes(4));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());

		const dispatched = api.lock.mock.calls.map((args) => Number(args[0]));
		expect(dispatched).toEqual([101, 102, 201, 102]);
		expect(dispatched.filter((id) => id === 101)).toHaveLength(1);
		expect(dispatched.filter((id) => id === 201)).toHaveLength(1);
		expect(dispatched).not.toContain(202);
		expect(getOutcomeRows()).toHaveLength(3);
		expect(getOutcomeRow(101)).toHaveTextContent(/Unavailable/i);
		expect(getOutcomeRow(102)).toHaveTextContent(/Accepted/i);
		expect(getOutcomeRow(201)).toHaveTextContent(/Accepted/i);
		expect(api.unlock).not.toHaveBeenCalled();
	});

	it('keeps a rejected device rejected without dispatch when fresh rows fall outside the current filter', async () => {
		await renderDevices();
		const compliance = screen.getByRole('combobox', { name: /compliance/i });
		await fireEvent.change(compliance, { target: { value: 'compliant' } });
		expect(getDeviceRow('Field Phone', 101)).toBeVisible();
		expect(getDeviceRow('Dispatch Phone', 202)).toBeVisible();
		expect(screen.getAllByRole('row')).toHaveLength(3);
		expect(
			screen.queryByRole('row', { name: (name) => hasDeviceIdentity(name, '', 102) })
		).not.toBeInTheDocument();

		await fireEvent.click(getDeviceCheckbox('Field Phone', 101));
		api.lock.mockRejectedValueOnce(Object.assign(new Error('Rejected'), { status: 422 }));
		await fireEvent.click(screen.getByRole('button', { name: 'Lock all' }));
		const dialog = await screen.findByRole('dialog');
		expect(api.lock).not.toHaveBeenCalled();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Confirm lock' }));

		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		await waitFor(() => {
			expect(getOutcomeRows()).toHaveLength(1);
			expect(getOutcomeRow(101)).toHaveTextContent(/Rejected/i);
		});
		expect(api.lock).toHaveBeenCalledTimes(1);
		expect(api.lock.mock.calls.map((args) => Number(args[0]))).toEqual([101]);

		const fresh = devices.map((device) =>
			device.id === 101 ? { ...device, compliance_status: 'non_compliant' } : device
		);
		api.list.mockResolvedValueOnce({ devices: fresh, total: fresh.length });
		await fireEvent.click(screen.getByRole('button', { name: /retry rejected/i }));
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(2));
		await waitFor(() => {
			expect(screen.getByRole('table')).toBeInTheDocument();
			expect(screen.getByRole('button', { name: /refresh/i })).toBeEnabled();
		});

		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(screen.queryByText(/^Unavailable$/i)).not.toBeInTheDocument();
		expect(getOutcomeRows()).toHaveLength(1);
		expect(getOutcomeRow(101)).toHaveTextContent(/Rejected/i);
		expect(screen.queryByRole('button', { name: /retry rejected/i })).not.toBeInTheDocument();
		expect(getDeviceRow('Dispatch Phone', 202)).toBeVisible();
		expect(screen.getAllByRole('row')).toHaveLength(2);
		expect(
			screen.queryByRole('row', { name: (name) => hasDeviceIdentity(name, 'Field Phone', 101) })
		).not.toBeInTheDocument();
		expect(api.lock).toHaveBeenCalledTimes(1);
		expect(api.lock.mock.calls.map((args) => Number(args[0]))).toEqual([101]);
		expect(api.unlock).not.toHaveBeenCalled();
	});

	it('keeps an unconfirmed receipt across a refresh that omits and later restores the device', async () => {
		await renderDevices();
		await fireEvent.click(getDeviceCheckbox('Field Phone', 101));
		api.lock.mockRejectedValueOnce(
			Object.assign(new Error('The operation was interrupted before confirmation'), { name: 'AbortError' })
		);
		await fireEvent.click(screen.getByRole('button', { name: 'Lock all' }));
		const dialog = await screen.findByRole('dialog');
		expect(api.lock).not.toHaveBeenCalled();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Confirm lock' }));

		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		await waitFor(() => {
			expect(getOutcomeRows()).toHaveLength(1);
			expect(getOutcomeRow(101)).toHaveTextContent(/Unconfirmed/i);
		});
		expect(api.lock).toHaveBeenCalledTimes(1);
		expect(api.lock.mock.calls.map((args) => Number(args[0]))).toEqual([101]);

		const without101 = devices.filter((device) => device.id !== 101);
		api.list.mockResolvedValueOnce({ devices: without101, total: without101.length });
		await fireEvent.click(screen.getByRole('button', { name: /refresh/i }));
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(2));
		await waitFor(() => {
			expect(screen.getByRole('table')).toBeInTheDocument();
			expect(screen.getByRole('button', { name: /refresh/i })).toBeEnabled();
		});

		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(getOutcomeRows()).toHaveLength(1);
		expect(getOutcomeRow(101)).toHaveTextContent(/Unconfirmed/i);
		expect(screen.getAllByRole('row')).toHaveLength(4);
		expect(getDeviceRow('', 102)).toBeVisible();
		expect(getDeviceRow('Warehouse Scanner', 201)).toBeVisible();
		expect(getDeviceRow('Dispatch Phone', 202)).toBeVisible();
		expect(
			screen.queryByRole('row', { name: (name) => hasDeviceIdentity(name, 'Field Phone', 101) })
		).not.toBeInTheDocument();
		expect(api.lock).toHaveBeenCalledTimes(1);

		api.list.mockResolvedValueOnce({ devices, total: devices.length });
		await fireEvent.click(screen.getByRole('button', { name: /refresh/i }));
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(3));
		await waitFor(() => {
			expect(getDeviceRow('Field Phone', 101)).toBeVisible();
			expect(screen.getByRole('button', { name: /refresh/i })).toBeEnabled();
		});

		expect(screen.getAllByRole('row')).toHaveLength(5);
		expect(getOutcomeRows()).toHaveLength(1);
		expect(getOutcomeRow(101)).toHaveTextContent(/Unconfirmed/i);
		const restoredRow = getDeviceRow('Field Phone', 101);
		expect(within(restoredRow).getByRole('button', { name: /^lock /i })).toBeDisabled();
		expect(within(restoredRow).getByRole('button', { name: /^unlock /i })).toBeDisabled();
		expect(api.lock).toHaveBeenCalledTimes(1);
		expect(api.unlock).not.toHaveBeenCalled();
	});

	it('keeps an unconfirmed receipt scoped to its device across an equal-size refresh with unrelated rows', async () => {
		await renderDevices();
		await fireEvent.click(getDeviceCheckbox('Field Phone', 101));
		api.lock.mockRejectedValueOnce(
			Object.assign(new Error('The operation was interrupted before confirmation'), { name: 'AbortError' })
		);
		await fireEvent.click(screen.getByRole('button', { name: 'Lock all' }));
		const dialog = await screen.findByRole('dialog');
		expect(api.lock).not.toHaveBeenCalled();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Confirm lock' }));

		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		await waitFor(() => {
			expect(getOutcomeRows()).toHaveLength(1);
			expect(getOutcomeRow(101)).toHaveTextContent(/Unconfirmed/i);
		});

		const unrelated: MAMDevice[] = [
			{ ...devices[0], id: 301, user_id: 9301, device_name: 'Roster Phone One' },
			{ ...devices[1], id: 302, user_id: 9302, device_name: '' },
			{ ...devices[2], id: 303, user_id: 9303, device_name: 'Roster Scanner Two' },
			{ ...devices[3], id: 304, user_id: 9304, device_name: 'Roster Phone Three' },
		];
		api.list.mockResolvedValueOnce({ devices: unrelated, total: unrelated.length });
		await fireEvent.click(screen.getByRole('button', { name: /refresh/i }));
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(2));
		await waitFor(() => {
			expect(getDeviceRow('Roster Phone One', 301)).toBeVisible();
			expect(screen.getByRole('button', { name: /refresh/i })).toBeEnabled();
		});

		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(screen.getAllByRole('row')).toHaveLength(5);
		for (const device of unrelated) {
			expect(getDeviceRow(device.device_name, device.id)).toBeVisible();
		}
		expect(
			screen.queryByRole('row', { name: (name) => hasDeviceIdentity(name, 'Field Phone', 101) })
		).not.toBeInTheDocument();
		expect(getOutcomeRows()).toHaveLength(1);
		expect(getOutcomeRow(101)).toHaveTextContent(/Unconfirmed/i);
		expect(screen.getAllByText(/^Unconfirmed$/i)).toHaveLength(1);
		const freshRow = getDeviceRow('Roster Phone One', 301);
		expect(within(freshRow).getByRole('button', { name: /^lock /i })).toBeEnabled();
		expect(api.lock).toHaveBeenCalledTimes(1);
		expect(api.lock.mock.calls.map((args) => Number(args[0]))).toEqual([101]);
		expect(api.unlock).not.toHaveBeenCalled();
	});
});
