import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { fireEvent, cleanup } from '@testing-library/svelte';
import { tick } from 'svelte';
import Page from './+page.svelte';
import * as client from '$lib/admin/client';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import { authenticated, authGeneration, authInitializing, impersonating, user } from '$lib/stores/auth';
const MAIL_CAP = 'urn:setjoin:params:jmap:mail';
function deferred<T>() {
	let resolve: (value: T) => void = () => {};
	const promise = new Promise<T>((res) => { resolve = res; });
	return { promise, resolve };
}
const httpError = (status: number) => Object.assign(new Error('request failed'), { status });
function setAdminAccess(consoles: readonly string[], permissions: readonly string[]) {
	jmapSession.update((session) => {
		if (!session) throw new Error('expected synthetic session');
		return { ...session, capabilities: { ...session.capabilities, [MAIL_CAP]: { admin: { consoles: [...consoles], permissions: [...permissions] } } } };
	});
}
function setGrants(permissions: readonly string[]) {
	setAdminAccess(['system'], permissions);
}
function replaceMailbox(username: string) {
	jmapSession.update((session) => {
		if (!session) throw new Error('expected synthetic session');
		return { ...session, username };
	});
}
async function mountPage(grants: readonly string[], options: { resolved?: boolean } = {}) {
	const view = await renderAsUser(Page, {}, { email: 'member@example.test', userId: 101, isAdmin: false, accountType: 'member' });
	setGrants(grants);
	if (options.resolved !== false) sessionResolved.set(true);
	return view;
}
function pendingDevice(overrides: Partial<client.OfflinePendingDevice> = {}): client.OfflinePendingDevice {
	return { id: 501, user_id: 4242, platform: 'desktop', device_name: 'Field Laptop', offline_approval: 'pending', last_seen_at: '2026-01-15T10:30:00.000Z', ...overrides };
}
beforeEach(() => { resetStores(); sessionResolved.set(false); });
afterEach(() => { cleanup(); resetStores(); sessionResolved.set(false); vi.restoreAllMocks(); });
describe('/admin/offline', () => {
	it('opens policy management and the device queue without the retired org-wide switch', async () => {
		vi.spyOn(client, 'adminOfflinePolicyList').mockResolvedValue([]);
		vi.spyOn(client, 'adminOfflineListPendingDevices').mockResolvedValue([]);
		const master = vi.spyOn(client, 'adminOfflineGetEnabled').mockResolvedValue(true);
		const page = await mountPage(['mail.offline_policy', 'mam.read']);
		expect(await page.findByRole('button', { name: /new policy/i })).toBeVisible();
		expect(master).not.toHaveBeenCalled();
		expect(page.queryByRole('switch', { name: /enabled org-wide/i })).toBeNull();
		await fireEvent.click(page.getByRole('tab', { name: /devices/i }));
		expect(await page.findByText('No devices awaiting approval')).toBeVisible();
		expect(page.queryByRole('button', { name: /new policy/i })).toBeNull();
	});
	it('does not present an empty pending-device queue as first-time use', async () => {
		vi.spyOn(client, 'adminOfflinePolicyList').mockResolvedValue([]);
		const listDevices = vi.spyOn(client, 'adminOfflineListPendingDevices').mockResolvedValue([]);
		const page = await mountPage(['mail.offline_policy', 'mam.read']);
		await page.findByRole('button', { name: /new policy/i });
		await fireEvent.click(page.getByRole('tab', { name: /devices/i }));
		expect(await page.findByText('No devices awaiting approval')).toBeVisible();
		expect(page.queryByText(/offline mail is enabled/i)).toBeNull();
		expect(page.queryByRole('combobox')).toBeNull();
		expect(listDevices).toHaveBeenCalled();
	});
	const grantCases: Array<{ label: string; grants: string[]; policy: boolean; devices: boolean; write: boolean }> = [
		{ label: 'no grants', grants: [], policy: false, devices: false, write: false },
		{ label: 'policy only', grants: ['mail.offline_policy'], policy: true, devices: false, write: false },
		{ label: 'device read only', grants: ['mam.read'], policy: false, devices: true, write: false },
		{ label: 'device write only', grants: ['mam.write'], policy: false, devices: false, write: false },
		{ label: 'policy and device write', grants: ['mail.offline_policy', 'mam.write'], policy: true, devices: false, write: false },
		{ label: 'device read and write', grants: ['mam.read', 'mam.write'], policy: false, devices: true, write: true },
		{ label: 'policy and device read', grants: ['mail.offline_policy', 'mam.read'], policy: true, devices: true, write: false },
		{ label: 'all grants', grants: ['mail.offline_policy', 'mam.read', 'mam.write'], policy: true, devices: true, write: true },
	];
	it.each(grantCases)('honors $label', async ({ grants, policy, devices, write }) => {
		const listPolicies = vi.spyOn(client, 'adminOfflinePolicyList').mockResolvedValue([]);
		const listDevices = vi.spyOn(client, 'adminOfflineListPendingDevices').mockResolvedValue([pendingDevice()]);
		const approve = vi.spyOn(client, 'adminOfflineApproveDevice').mockResolvedValue(undefined);
		const page = await mountPage(grants);
		if (policy) {
			expect(await page.findByRole('button', { name: /new policy/i })).toBeVisible();
		} else {
			expect(page.queryByRole('button', { name: /new policy/i })).toBeNull();
			expect(page.queryByRole('tab', { name: /policies/i })).toBeNull();
		}
		if (devices) {
			if (policy) {
				expect(page.queryByText('Field Laptop')).toBeNull();
				await fireEvent.click(page.getByRole('tab', { name: /devices/i }));
			}
			expect(await page.findByText('Field Laptop')).toBeVisible();
			expect(page.getByText('User #4242')).toBeVisible();
			expect(listDevices).toHaveBeenCalled();
			const approveButton = page.queryByRole('button', { name: /approve/i });
			if (write) {
				expect(approveButton).toBeVisible();
				expect(page.getByRole('button', { name: /deny/i })).toBeVisible();
			} else {
				expect(approveButton).toBeNull();
				expect(page.queryByRole('button', { name: /deny/i })).toBeNull();
				expect(page.queryByRole('button', { name: /revoke/i })).toBeNull();
				expect(page.queryByRole('button', { name: /wipe/i })).toBeNull();
			}
			if (policy) {
				await fireEvent.click(page.getByRole('tab', { name: /policies/i }));
				expect(await page.findByRole('button', { name: /new policy/i })).toBeVisible();
			}
		} else {
			expect(page.queryByRole('tab', { name: /devices/i })).toBeNull();
			expect(listDevices).not.toHaveBeenCalled();
		}
		if (!policy) expect(listPolicies).not.toHaveBeenCalled();
		expect(approve).not.toHaveBeenCalled();
	});
	it('keeps the queue loading and fetch-free until auth initialization completes', async () => {
		const listPolicies = vi.spyOn(client, 'adminOfflinePolicyList').mockResolvedValue([]);
		const listDevices = vi.spyOn(client, 'adminOfflineListPendingDevices').mockResolvedValue([]);
		const page = await renderAsUser(Page, {}, { email: 'member@example.test', userId: 101, isAdmin: false, accountType: 'member' });
		setGrants(['mail.offline_policy']);
		authInitializing.set(true);
		sessionResolved.set(true);
		await tick();
		expect(listPolicies).not.toHaveBeenCalled();
		expect(listDevices).not.toHaveBeenCalled();
		expect(page.queryByRole('button', { name: /new policy/i })).toBeNull();
		expect(page.queryByText('No devices awaiting approval')).toBeNull();
		authInitializing.set(false);
		expect(await page.findByRole('button', { name: /new policy/i })).toBeVisible();
		expect(listDevices).not.toHaveBeenCalled();
	});
	const deniedStates: Array<[string, () => void]> = [
		['unauthenticated', () => authenticated.set(false)],
		['missing current user', () => user.set(null)],
		['guest account', () => user.update((current) => (current ? { ...current, accountType: 'guest' as const } : current))],
		['guest session', () => jmapSession.update((session) => (session ? { ...session, isGuest: true } : session))],
	];
	it.each(deniedStates)('gives no access or requests when %s', async (_name, apply) => {
		const listPolicies = vi.spyOn(client, 'adminOfflinePolicyList').mockResolvedValue([]);
		const listDevices = vi.spyOn(client, 'adminOfflineListPendingDevices').mockResolvedValue([]);
		const page = await renderAsUser(Page, {}, { email: 'member@example.test', userId: 101, isAdmin: false, accountType: 'member' });
		setGrants(['mail.offline_policy', 'mam.read']);
		apply();
		await tick();
		sessionResolved.set(true);
		await tick();
		await Promise.resolve();
		expect(listPolicies).not.toHaveBeenCalled();
		expect(listDevices).not.toHaveBeenCalled();
		expect(page.queryAllByRole('tab')).toHaveLength(0);
		expect(page.queryByRole('button', { name: /new policy/i })).toBeNull();
		expect(page.queryByText('No devices awaiting approval')).toBeNull();
	});
	it('shows private-data-free loading while a signed-in member awaits session resolution', async () => {
		const listPolicies = vi.spyOn(client, 'adminOfflinePolicyList').mockResolvedValue([]);
		const listDevices = vi.spyOn(client, 'adminOfflineListPendingDevices').mockResolvedValue([]);
		const page = await renderAsUser(Page, {}, { email: 'member@example.test', userId: 101, isAdmin: false, accountType: 'member' });
		setGrants(['mail.offline_policy', 'mam.read']);
		await tick();
		expect(page.queryAllByRole('tab')).toHaveLength(0);
		expect(page.queryByRole('alert')).toBeNull();
		expect(page.queryByRole('button', { name: /new policy/i })).toBeNull();
		expect(page.queryByText('No devices awaiting approval')).toBeNull();
		expect(listPolicies).not.toHaveBeenCalled();
		expect(listDevices).not.toHaveBeenCalled();
		sessionResolved.set(true);
		expect(await page.findByRole('button', { name: /new policy/i })).toBeVisible();
	});
	it('shows policy-only loading then a 5xx error and recovers on one retry read', async () => {
		const first = deferred<client.OfflinePolicy[]>();
		const listPolicies = vi.spyOn(client, 'adminOfflinePolicyList').mockImplementationOnce(() => first.promise).mockRejectedValueOnce(httpError(503)).mockResolvedValueOnce([]);
		const listDevices = vi.spyOn(client, 'adminOfflineListPendingDevices').mockResolvedValue([]);
		const page = await mountPage(['mail.offline_policy']);
		await vi.waitFor(() => expect(listPolicies).toHaveBeenCalledTimes(1));
		expect(page.queryByRole('button', { name: /new policy/i })).toBeNull();
		first.resolve([]);
		expect(await page.findByRole('button', { name: /new policy/i })).toBeVisible();
		expect(listDevices).not.toHaveBeenCalled();
		setGrants([]);
		await tick();
		setGrants(['mail.offline_policy']);
		await vi.waitFor(() => expect(listPolicies).toHaveBeenCalledTimes(2));
		await tick();
		expect(listPolicies).toHaveBeenCalledTimes(2);
		expect((await page.findAllByRole('alert')).length).toBeGreaterThan(0);
		expect(page.queryByRole('button', { name: /new policy/i })).toBeNull();
		await fireEvent.click(page.getByRole('button', { name: /retry|try again/i }));
		await vi.waitFor(() => expect(listPolicies).toHaveBeenCalledTimes(3));
		expect(await page.findByRole('button', { name: /new policy/i })).toBeVisible();
		await tick();
		expect(listPolicies).toHaveBeenCalledTimes(3);
		expect(listDevices).not.toHaveBeenCalled();
	});
	it('ignores a long policy response after a grant revocation and A-B-A reactivation', async () => {
		const stale = deferred<client.OfflinePolicy[]>();
		const fresh = deferred<client.OfflinePolicy[]>();
		const listPolicies = vi.spyOn(client, 'adminOfflinePolicyList').mockImplementationOnce(() => stale.promise).mockImplementationOnce(() => fresh.promise);
		vi.spyOn(client, 'adminOfflineListPendingDevices').mockResolvedValue([]);
		const page = await mountPage(['mail.offline_policy']);
		await vi.waitFor(() => expect(listPolicies).toHaveBeenCalledTimes(1));
		setGrants([]);
		setGrants(['mail.offline_policy']);
		await vi.waitFor(() => expect(listPolicies).toHaveBeenCalledTimes(2));
		fresh.resolve([]);
		expect(await page.findByRole('button', { name: /new policy/i })).toBeVisible();
		stale.resolve([{ id: 900, name: 'Stale Policy', scope_type: 'global', scope_id: null, enabled: true, max_offline_days: 1, require_approval: false, background_sync_allowed: false, automatic_network_max: 'never', attachment_prefetch_max: 'never', wipe_on_logout: 'never', priority: 1 }]);
		await tick();
		await Promise.resolve();
		await tick();
		expect(page.queryByText('Stale Policy')).toBeNull();
		expect(page.getByRole('button', { name: /new policy/i })).toBeVisible();
	});
	it('invalidates both panels and blocks automatic retry after a typed 403 read', async () => {
		const listPolicies = vi.spyOn(client, 'adminOfflinePolicyList').mockResolvedValue([]);
		const listDevices = vi.spyOn(client, 'adminOfflineListPendingDevices').mockRejectedValue(httpError(403));
		const page = await mountPage(['mail.offline_policy', 'mam.read']);
		expect(await page.findByRole('button', { name: /new policy/i })).toBeVisible();
		await fireEvent.click(page.getByRole('tab', { name: /devices/i }));
		await vi.waitFor(() => expect(listDevices).toHaveBeenCalled());
		expect((await page.findAllByRole('alert')).length).toBeGreaterThan(0);
		expect(page.queryByRole('button', { name: /new policy/i })).toBeNull();
		expect(page.queryByText('No devices awaiting approval')).toBeNull();
		const policyCalls = listPolicies.mock.calls.length;
		const deviceCalls = listDevices.mock.calls.length;
		await tick();
		await Promise.resolve();
		await tick();
		expect(listPolicies).toHaveBeenCalledTimes(policyCalls);
		expect(listDevices).toHaveBeenCalledTimes(deviceCalls);
	});
	it.each(['disabled', 'unknown', 'history'] as const)('shows only the pending-empty explanation when capability is %s', async (state) => {
		const master = state === 'disabled' ? vi.spyOn(client, 'adminOfflineGetEnabled').mockResolvedValue(false) : vi.spyOn(client, 'adminOfflineGetEnabled').mockRejectedValue(new Error('unavailable'));
		vi.spyOn(client, 'adminOfflinePolicyList').mockResolvedValue([]);
		vi.spyOn(client, 'adminOfflineListPendingDevices').mockResolvedValue([]);
		const page = await mountPage(['mam.read'], { resolved: false });
		if (state !== 'unknown') {
			jmapSession.update((current) => {
				if (!current?.effectiveCapabilities) throw new Error('missing synthetic capabilities');
				return { ...current, effectiveCapabilities: { ...current.effectiveCapabilities, offline: {
					approvalState: state === 'history' ? 'approved' : 'pending',
					allowed: state === 'history', requireApproval: true, maxOfflineDays: 7, wipeOnLogout: 'always'
				} } };
			});
		}
		sessionResolved.set(true);
		expect(await page.findByText('No devices awaiting approval')).toBeVisible();
		expect(master).not.toHaveBeenCalled();
		expect(page.queryByText(/offline mail is enabled/i)).toBeNull();
		expect(page.queryByRole('combobox')).toBeNull();
	});

	it.each([401, 403])('retires both panels when policy read loses authority (%i)', async (status) => {
		const policies = vi.spyOn(client, 'adminOfflinePolicyList').mockRejectedValue(httpError(status));
		const pending = vi.spyOn(client, 'adminOfflineListPendingDevices').mockResolvedValue([]);
		const page = await mountPage(['mail.offline_policy', 'mam.read', 'mam.write']);
		expect(await page.findByRole('alert')).toBeVisible();
		expect(page.queryByRole('tab')).toBeNull();
		expect(page.queryByRole('button', { name: /retry|new policy/i })).toBeNull();
		await tick();
		expect(policies).toHaveBeenCalledTimes(1);
		expect(pending).not.toHaveBeenCalled();
	});

	it('keeps the approval receipt while refresh is unavailable and retries only the read', async () => {
		const pending = vi.spyOn(client, 'adminOfflineListPendingDevices')
			.mockResolvedValueOnce([pendingDevice()]).mockRejectedValueOnce(httpError(503)).mockResolvedValueOnce([]);
		const approve = vi.spyOn(client, 'adminOfflineApproveDevice').mockResolvedValue(undefined);
		const page = await mountPage(['mam.read', 'mam.write']);
		await fireEvent.click(await page.findByRole('button', { name: /approve offline/i }));
		await vi.waitFor(() => expect(pending).toHaveBeenCalledTimes(2));
		expect(await page.findByRole('alert')).toBeVisible();
		expect(page.getByRole('status')).toHaveTextContent(/approved/i);
		expect(page.queryByText('No devices awaiting approval')).toBeNull();
		expect(page.queryByText('Field Laptop')).toBeNull();
		await fireEvent.click(page.getByRole('button', { name: /retry|try again/i }));
		expect(await page.findByText('No devices awaiting approval')).toBeVisible();
		expect(pending).toHaveBeenCalledTimes(3);
		expect(approve).toHaveBeenCalledExactlyOnceWith(501, expect.any(Function));
	});

	it('does not start an approval from the stale DOM after a same-turn grant loss', async () => {
		vi.spyOn(client, 'adminOfflineListPendingDevices').mockResolvedValue([pendingDevice()]);
		const approve = vi.spyOn(client, 'adminOfflineApproveDevice').mockResolvedValue(undefined);
		const page = await mountPage(['mam.read', 'mam.write']);
		const button = await page.findByRole('button', { name: /approve offline/i });
		setGrants(['mam.read']);
		setGrants(['mam.read', 'mam.write']);
		button.click();
		await tick();
		expect(approve).not.toHaveBeenCalled();
		expect(await page.findByRole('button', { name: /approve offline/i })).toBeEnabled();
	});

	it('discards an old device receipt and any follow-up read after account replacement', async () => {
		const pending = vi.spyOn(client, 'adminOfflineListPendingDevices')
			.mockResolvedValueOnce([pendingDevice()]).mockResolvedValue([]);
		const delayed = deferred<void>();
		vi.spyOn(client, 'adminOfflineApproveDevice').mockImplementationOnce(() => delayed.promise);
		const page = await mountPage(['mam.read', 'mam.write']);
		await fireEvent.click(await page.findByRole('button', { name: /approve offline/i }));
		user.set({ userId: 202, email: 'other@example.test', isAdmin: false, hasMailbox: true });
		await page.findByText('No devices awaiting approval');
		delayed.resolve();
		await tick();
		expect(pending).toHaveBeenCalledTimes(2);
		expect(page.queryByText('Field Laptop')).toBeNull();
		expect(page.queryByText(/User #4242/)).toBeNull();
	});

	function controlled<T>() {
		let resolve: (value: T) => void = () => {};
		let reject: (reason?: unknown) => void = () => {};
		const promise = new Promise<T>((res, rej) => { resolve = res; reject = rej; });
		return { promise, resolve, reject };
	}

	it('keeps the confirmed receipt visible and focus on the panel when a reload replaces the trigger', async () => {
		const action = controlled<void>();
		const reload = controlled<client.OfflinePendingDevice[]>();
		vi.spyOn(client, 'adminOfflineListPendingDevices')
			.mockResolvedValueOnce([pendingDevice()])
			.mockImplementationOnce(() => reload.promise);
		vi.spyOn(client, 'adminOfflineApproveDevice').mockReturnValue(action.promise);
		const page = await mountPage(['mam.read', 'mam.write']);
		const trigger = await page.findByRole('button', { name: /approve offline/i });
		trigger.focus();
		await fireEvent.click(trigger);
		action.resolve();
		await tick();
		expect(await page.findByText(/approved offline mail/i)).toBeVisible();
		expect(page.queryByRole('button', { name: /approve offline/i })).toBeNull();
		reload.resolve([]);
		expect(await page.findByText('No devices awaiting approval')).toBeVisible();
		await tick();
		const panel = page.container.querySelector<HTMLElement>('.sj-offline-page__panel');
		expect(panel).not.toBeNull();
		expect(document.activeElement).toBe(panel);
		expect(panel?.textContent).toMatch(/approved offline mail/i);
	});

	it('focuses retry on a 503 reload while preserving the confirmed receipt', async () => {
		const action = controlled<void>();
		const reload = controlled<client.OfflinePendingDevice[]>();
		const retry = controlled<client.OfflinePendingDevice[]>();
		const pending = vi.spyOn(client, 'adminOfflineListPendingDevices')
			.mockResolvedValueOnce([pendingDevice()])
			.mockImplementationOnce(() => reload.promise)
			.mockImplementationOnce(() => retry.promise);
		vi.spyOn(client, 'adminOfflineApproveDevice').mockReturnValue(action.promise);
		const page = await mountPage(['mam.read', 'mam.write']);
		await fireEvent.click(await page.findByRole('button', { name: /approve offline/i }));
		action.resolve();
		await tick();
		expect(await page.findByText(/approved offline mail/i)).toBeVisible();
		reload.reject(httpError(503));
		const retryButton = await page.findByRole('button', { name: /retry|try again/i });
		expect(await page.findByRole('alert')).toBeVisible();
		await tick();
		expect(retryButton).toHaveFocus();
		expect(page.getByText(/approved offline mail/i)).toBeVisible();
		expect(page.queryByText('Field Laptop')).toBeNull();
		await fireEvent.click(retryButton);
		retry.resolve([]);
		expect(await page.findByText('No devices awaiting approval')).toBeVisible();
		await tick();
		expect(pending).toHaveBeenCalledTimes(3);
		expect(page.queryByRole('alert')).toBeNull();
	});

	it.each([401, 403])('clears both panels and modal state when a device action loses authority (%i)', async (status) => {
		const action = controlled<void>();
		const policies = vi.spyOn(client, 'adminOfflinePolicyList').mockResolvedValue([]);
		const pending = vi.spyOn(client, 'adminOfflineListPendingDevices').mockResolvedValue([pendingDevice()]);
		const deny = vi.spyOn(client, 'adminOfflineDenyDevice').mockReturnValue(action.promise);
		const page = await mountPage(['mail.offline_policy', 'mam.read', 'mam.write']);
		expect(await page.findByRole('button', { name: /new policy/i })).toBeVisible();
		await fireEvent.click(page.getByRole('tab', { name: /devices/i }));
		await fireEvent.click(await page.findByRole('button', { name: /deny offline/i }));
		await fireEvent.click(page.getByRole('button', { name: /^deny$/i }));
		expect(deny).toHaveBeenCalledExactlyOnceWith(501, expect.any(Function));
		action.reject(httpError(status));
		expect(await page.findByRole('alert')).toBeVisible();
		await tick();
		expect(page.queryByRole('dialog')).toBeNull();
		expect(page.queryByRole('tab')).toBeNull();
		expect(page.queryByRole('button', { name: /new policy|deny offline|approve offline|retry|try again/i })).toBeNull();
		expect(page.queryByText('Field Laptop')).toBeNull();
		expect(page.queryByRole('status')).toBeNull();
		await tick();
		expect(pending).toHaveBeenCalledTimes(1);
		expect(policies).toHaveBeenCalledTimes(1);
	});

	it('rejects duplicate clicks, Enter and dismissal attempts while a modal action is busy', async () => {
		const action = controlled<void>();
		const deny = vi.spyOn(client, 'adminOfflineDenyDevice').mockReturnValue(action.promise);
		vi.spyOn(client, 'adminOfflineListPendingDevices').mockResolvedValue([pendingDevice()]);
		const page = await mountPage(['mam.read', 'mam.write']);
		await fireEvent.click(await page.findByRole('button', { name: /deny offline/i }));
		const dialog = await page.findByRole('dialog');
		const submit = page.getByRole('button', { name: /^deny$/i });
		await fireEvent.click(submit);
		await tick();
		expect(deny).toHaveBeenCalledExactlyOnceWith(501, expect.any(Function));
		expect(dialog).toHaveFocus();
		expect(page.queryByRole('button', { name: /^close$/i })).toBeNull();
		expect((page.getByRole('button', { name: /refresh/i }) as HTMLButtonElement).disabled).toBe(true);
		await fireEvent.click(submit);
		await fireEvent.keyDown(submit, { key: 'Enter' });
		await fireEvent.keyDown(dialog, { key: 'Escape' });
		const backdrop = dialog.parentElement;
		expect(backdrop).not.toBeNull();
		if (!backdrop) throw new Error('missing backdrop');
		await fireEvent.mouseDown(backdrop);
		expect(deny).toHaveBeenCalledTimes(1);
		expect(dialog).toBeVisible();
		expect(dialog).toHaveFocus();
		action.reject(Object.assign(new Error('conflict'), { status: 409 }));
		expect(await page.findByRole('alert')).toBeVisible();
		await tick(); await tick();
		expect(page.getByRole('button', { name: /^cancel$/i })).toHaveFocus();
	});
});

describe('current policy receipts', () => {
	const stored: client.OfflinePolicy = {
		id: 44, name: 'Example group', scope_type: 'group', scope_id: 51, enabled: true,
		max_offline_days: 7, require_approval: false, background_sync_allowed: true,
		automatic_network_max: 'unmetered', attachment_prefetch_max: 'never', wipe_on_logout: 'admin_default',
		priority: 20
	};

	async function saveCurrent() {
		const page = await mountPage(['mail.offline_policy']);
		await fireEvent.click(await page.findByRole('button', { name: /edit/i }));
		await fireEvent.click(page.getByRole('button', { name: /^save$/i }));
		return page;
	}

	it('keeps a confirmed save when the read fails, then focuses the receipt after retry', async () => {
		const list = vi.spyOn(client, 'adminOfflinePolicyList').mockResolvedValueOnce([stored])
			.mockRejectedValueOnce(httpError(503)).mockResolvedValueOnce([stored]);
		const update = vi.spyOn(client, 'adminOfflinePolicyUpdate').mockResolvedValue({ id: 44 });
		const page = await saveCurrent();
		const message = await page.findByText('Saved Example group (ID 44).');
		expect(message).toHaveAttribute('role', 'status');
		const retry = await page.findByRole('button', { name: /retry/i });
		await vi.waitFor(() => expect(retry).toHaveFocus());
		expect(page.queryByRole('button', { name: /edit/i })).toBeNull();
		await fireEvent.click(retry);
		await vi.waitFor(() => expect(message).toHaveFocus());
		expect(list).toHaveBeenCalledTimes(3);
		expect(update).toHaveBeenCalledTimes(1);
	});

	it.each([404, 500])('retires every stale action on %i until one explicit current read', async (status) => {
		const list = vi.spyOn(client, 'adminOfflinePolicyList').mockResolvedValueOnce([stored]).mockResolvedValue([]);
		const update = vi.spyOn(client, 'adminOfflinePolicyUpdate').mockRejectedValue(httpError(status));
		const page = await saveCurrent();
		const retry = await page.findByRole('button', { name: /retry/i });
		expect(page.getByRole('alert')).toHaveTextContent(status === 404 ? /no longer available/i : /could not be confirmed/i);
		expect(page.queryByText('Example group')).toBeNull();
		expect(page.queryByRole('button', { name: /new policy|edit|delete policy/i })).toBeNull();
		expect(list).toHaveBeenCalledTimes(1);
		await fireEvent.click(retry);
		expect(await page.findByRole('button', { name: /new policy/i })).toBeVisible();
		expect(list).toHaveBeenCalledTimes(2);
		expect(update).toHaveBeenCalledTimes(1);
	});

	it.each([401, 403])('retires a write before a same-turn grant restoration and suppresses its late %i', async (status) => {
		const list = vi.spyOn(client, 'adminOfflinePolicyList').mockResolvedValueOnce([stored]).mockResolvedValue([]);
		const response = deferred<{ id: number }>();
		const update = vi.spyOn(client, 'adminOfflinePolicyUpdate').mockImplementationOnce(async () => {
			await response.promise;
			throw httpError(status);
		});
		const page = await saveCurrent();
		const current = update.mock.calls[0]?.[2];
		expect(current?.()).toBe(true);
		setGrants([]);
		setGrants(['mail.offline_policy']);
		expect(current?.()).toBe(false);
		response.resolve({ id: 44 });
		await vi.waitFor(() => {
			const create = page.getByRole('button', { name: /new policy/i });
			expect(create).toBeVisible();
			expect(create).toBeEnabled();
		});
		expect(page.queryByText('Example group')).toBeNull();
		expect(page.queryByText(/access denied/i)).toBeNull();
		expect(list).toHaveBeenCalledTimes(2);
	});
});
describe('policy authority and lookup', () => {
	type PageView = Awaited<ReturnType<typeof mountPage>>;
	const listedUser = {
		id: 202,
		email: 'taylor@example.test',
		enabled: true, isLocalAdmin: false, manageable: true, isSelf: false, createdAt: '2026-01-01T00:00:00Z',
		displayName: 'Taylor Example',
	};
	async function openUserPolicy(page: PageView) {
		await fireEvent.click(await page.findByRole('button', { name: /new policy/i }));
		await fireEvent.change(page.getByLabelText(/scope/i), { target: { value: 'user' } });
		await tick();
	}
	function lookupControls(page: PageView) {
		const input = page.getByLabelText('Find a user');
		const search = page.getByRole('button', { name: 'Search users' });
		return { input, search };
	}
	it('offers manual policy user ID without user lookup for permission-only mail.offline_policy', async () => {
		vi.spyOn(client, 'adminOfflinePolicyList').mockResolvedValue([]);
		const listUsers = vi.spyOn(client, 'adminUserList').mockResolvedValue([]);
		const page = await mountPage(['mail.offline_policy']);
		await openUserPolicy(page);
		const manual = await page.findByLabelText('Policy user ID');
		expect(manual).toBeVisible();
		expect(manual).toBeEnabled();
		await fireEvent.input(manual, { target: { value: '303' } });
		expect(manual).toHaveValue('303');
		expect(page.queryByRole('button', { name: 'Search users' })).toBeNull();
		expect(listUsers).not.toHaveBeenCalled();
	});
	it('searches the user list only through current grants and fills the manual policy user ID', async () => {
		vi.spyOn(client, 'adminOfflinePolicyList').mockResolvedValue([]);
		const listUsers = vi.spyOn(client, 'adminUserList').mockResolvedValue([listedUser]);
		const page = await mountPage(['mail.offline_policy', 'users.read']);
		await openUserPolicy(page);
		const { input, search } = lookupControls(page);
		await fireEvent.input(input, { target: { value: 'taylor' } });
		await fireEvent.click(search);
		await vi.waitFor(() => expect(listUsers).toHaveBeenCalledWith('taylor', 20, 0, expect.any(AbortSignal)));
		await fireEvent.click(await page.findByRole('button', { name: /taylor@example\.test/i }));
		expect(await page.findByLabelText('Policy user ID')).toHaveValue('202');
	});
	it.each([401, 403])('aborts lookup before same-turn grant restoration and ignores stale %i', async (status) => {
		const pending = deferred<void>();
		const policies = vi.spyOn(client, 'adminOfflinePolicyList').mockResolvedValue([]);
		const lookup = vi.spyOn(client, 'adminUserList').mockImplementationOnce(async () => {
			await pending.promise;
			throw httpError(status);
		});
		const grants = ['mail.offline_policy', 'users.read'];
		const page = await mountPage(grants);
		await openUserPolicy(page);
		const { input, search } = lookupControls(page);
		await fireEvent.input(input, { target: { value: 'taylor' } });
		await fireEvent.click(search);
		expect(lookup).toHaveBeenCalledTimes(1);
		const arg = lookup.mock.calls[0][3];
		const signal = arg instanceof AbortSignal ? arg : arg?.signal;
		expect(signal?.aborted).toBe(false);
		setGrants([]);
		setGrants(grants);
		expect(signal?.aborted).toBe(true);
		pending.resolve();
		await vi.waitFor(() => {
			expect(policies).toHaveBeenCalledTimes(2);
			expect(page.getByRole('button', { name: /new policy/i })).toBeEnabled();
		});
		expect(page.queryByText(/access denied|user list unavailable/i)).toBeNull();
		expect(page.queryByLabelText('Policy user ID')).toBeNull();
	});
	it('keeps manual policy editing when a current generic user lookup returns 403', async () => {
		vi.spyOn(client, 'adminOfflinePolicyList').mockResolvedValue([]);
		const listUsers = vi.spyOn(client, 'adminUserList').mockRejectedValue(httpError(403));
		const page = await mountPage(['mail.offline_policy', 'users.read']);
		await openUserPolicy(page);
		const { input, search } = lookupControls(page);
		await fireEvent.input(input, { target: { value: 'taylor' } });
		await fireEvent.click(search);
		expect(await page.findByText('User list unavailable')).toBeVisible();
		expect(listUsers).toHaveBeenCalledTimes(1);
		const manual = await page.findByLabelText('Policy user ID');
		expect(manual).toBeVisible();
		expect(manual).toBeEnabled();
		await fireEvent.input(manual, { target: { value: '305' } });
		expect(manual).toHaveValue('305');
		expect(page.queryByText(/access denied/i)).toBeNull();
		expect(page.getByRole('button', { name: /new policy/i })).toBeVisible();
	});
});

describe('offline console session admission', () => {
	const policy = (name: string, id: number): client.OfflinePolicy => ({
		id, name, scope_type: 'global', scope_id: null, enabled: true, max_offline_days: 7,
		require_approval: false, background_sync_allowed: false, automatic_network_max: 'never',
		attachment_prefetch_max: 'never', wipe_on_logout: 'never', priority: 1,
	});

	it('reviews admission under unchanged grants after a same-grant mailbox session replacement', async () => {
		const stale = deferred<client.OfflinePolicy[]>();
		const current = deferred<client.OfflinePolicy[]>();
		const list = vi.spyOn(client, 'adminOfflinePolicyList')
			.mockImplementationOnce(() => stale.promise)
			.mockImplementationOnce(() => current.promise);
		const page = await mountPage(['mail.offline_policy']);
		await vi.waitFor(() => expect(list).toHaveBeenCalledTimes(1));
		const staleSignal = list.mock.calls[0]?.[0];
		expect(staleSignal?.aborted).toBe(false);
		replaceMailbox('replacement@other.example.test');
		await vi.waitFor(() => expect(list).toHaveBeenCalledTimes(2));
		expect(staleSignal?.aborted).toBe(true);
		stale.resolve([policy('Stale mailbox policy', 901)]);
		await tick();
		await Promise.resolve();
		await tick();
		expect(page.queryByText('Stale mailbox policy')).toBeNull();
		current.resolve([policy('Replacement mailbox policy', 902)]);
		expect(await page.findByText('Replacement mailbox policy')).toBeVisible();
		expect(page.getByRole('button', { name: /edit/i })).toBeVisible();
	});

	it('clears private panels, aborts reads and suppresses late results across impersonation transitions', async () => {
		const delegated = deferred<client.OfflinePolicy[]>();
		const own = deferred<client.OfflinePolicy[]>();
		const list = vi.spyOn(client, 'adminOfflinePolicyList')
			.mockResolvedValueOnce([policy('Original actor policy', 911)])
			.mockImplementationOnce(() => delegated.promise)
			.mockImplementationOnce(() => own.promise);
		const page = await mountPage(['mail.offline_policy']);
		expect(await page.findByText('Original actor policy')).toBeVisible();
		impersonating.set(true);
		await vi.waitFor(() => expect(list).toHaveBeenCalledTimes(2));
		await tick();
		expect(page.queryByText('Original actor policy')).toBeNull();
		const delegatedSignal = list.mock.calls[1]?.[0];
		impersonating.set(false);
		await vi.waitFor(() => expect(list).toHaveBeenCalledTimes(3));
		expect(delegatedSignal?.aborted).toBe(true);
		delegated.resolve([policy('Late delegated policy', 912)]);
		await tick();
		await Promise.resolve();
		await tick();
		expect(page.queryByText('Late delegated policy')).toBeNull();
		own.resolve([policy('Current actor policy', 913)]);
		expect(await page.findByText('Current actor policy')).toBeVisible();
		expect(page.getByRole('button', { name: /edit/i })).toBeVisible();
	});

	it('clears the device panel, aborts reads and suppresses late results across auth generation rotation', async () => {
		const stale = deferred<client.OfflinePendingDevice[]>();
		const current = deferred<client.OfflinePendingDevice[]>();
		const list = vi.spyOn(client, 'adminOfflineListPendingDevices')
			.mockResolvedValueOnce([pendingDevice({ id: 501, device_name: 'Before rotation' })])
			.mockImplementationOnce(() => stale.promise)
			.mockImplementationOnce(() => current.promise);
		const page = await mountPage(['mam.read', 'mam.write']);
		expect(await page.findByText('Before rotation')).toBeVisible();
		authGeneration.update((generation) => generation + 1);
		await vi.waitFor(() => expect(list).toHaveBeenCalledTimes(2));
		await tick();
		expect(page.queryByText('Before rotation')).toBeNull();
		const staleSignal = list.mock.calls[1]?.[0];
		authGeneration.update((generation) => generation + 1);
		await vi.waitFor(() => expect(list).toHaveBeenCalledTimes(3));
		expect(staleSignal?.aborted).toBe(true);
		stale.resolve([pendingDevice({ id: 502, device_name: 'Late rotation device' })]);
		await tick();
		await Promise.resolve();
		await tick();
		expect(page.queryByText('Late rotation device')).toBeNull();
		current.resolve([pendingDevice({ id: 503, device_name: 'Current rotation device' })]);
		expect(await page.findByText('Current rotation device')).toBeVisible();
		expect(page.getByRole('button', { name: /approve offline/i })).toBeVisible();
	});

	it('does not fetch or expose panels for a non-system console with matching grants', async () => {
		const listPolicies = vi.spyOn(client, 'adminOfflinePolicyList').mockResolvedValue([]);
		const listDevices = vi.spyOn(client, 'adminOfflineListPendingDevices').mockResolvedValue([]);
		const page = await renderAsUser(Page, {}, { email: 'sample@example.test', userId: 101, isAdmin: false, accountType: 'member' });
		setAdminAccess(['mail'], ['mail.offline_policy', 'mam.read', 'mam.write']);
		sessionResolved.set(true);
		await tick();
		await Promise.resolve();
		await tick();
		expect(listPolicies).not.toHaveBeenCalled();
		expect(listDevices).not.toHaveBeenCalled();
		expect(page.queryAllByRole('tab')).toHaveLength(0);
		expect(page.queryByRole('button', { name: /new policy|approve offline|retry/i })).toBeNull();
	});
});

describe('offline device receipts and recovery', () => {
	function pendingAction() {
		let reject: (reason?: unknown) => void = () => {};
		const promise = new Promise<void>((_resolve, rejectPromise) => { reject = rejectPromise; });
		return { promise, reject };
	}

	it('clears an earlier approval receipt while a follow-up command is pending and after it is rejected', async () => {
		const secondAction = pendingAction();
		const pending = vi.spyOn(client, 'adminOfflineListPendingDevices')
			.mockResolvedValueOnce([pendingDevice()])
			.mockResolvedValueOnce([pendingDevice({ id: 502, user_id: 4343, device_name: 'Backup Tablet' })]);
		const approve = vi.spyOn(client, 'adminOfflineApproveDevice')
			.mockResolvedValueOnce(undefined)
			.mockReturnValueOnce(secondAction.promise);
		const page = await mountPage(['mam.read', 'mam.write']);
		await fireEvent.click(await page.findByRole('button', { name: /approve offline/i }));
		await vi.waitFor(() => expect(pending).toHaveBeenCalledTimes(2));
		expect(await page.findByText('Backup Tablet')).toBeVisible();
		expect(await page.findByText(/approved offline mail/i)).toBeVisible();
		await fireEvent.click(page.getByRole('button', { name: /approve offline/i }));
		await tick();
		expect(approve).toHaveBeenCalledTimes(2);
		expect(approve).toHaveBeenNthCalledWith(2, 502, expect.any(Function));
		expect(page.queryByText(/approved offline mail/i)).toBeNull();
		secondAction.reject(httpError(409));
		expect(await page.findByRole('alert')).toBeVisible();
		expect(page.queryByText(/approved offline mail/i)).toBeNull();
		expect(page.getByText('Backup Tablet')).toBeVisible();
		expect(pending).toHaveBeenCalledTimes(2);
	});

	it('treats a malformed device list as unavailable and withdraws recovery when the access claim is gone', async () => {
		const pending = vi.spyOn(client, 'adminOfflineListPendingDevices')
			.mockResolvedValueOnce([pendingDevice({ id: Number.NaN, user_id: Number.NaN, last_seen_at: 'not-a-timestamp' })])
			.mockResolvedValue([]);
		const page = await mountPage(['mam.read', 'mam.write']);
		expect(await page.findByRole('alert')).toBeVisible();
		expect(page.queryByText('Field Laptop')).toBeNull();
		expect(page.queryByRole('button', { name: /approve offline|deny offline/i })).toBeNull();
		expect(page.getByRole('button', { name: /retry|try again/i })).toBeVisible();
		expect(pending).toHaveBeenCalledTimes(1);
		setGrants([]);
		await tick();
		expect(page.queryByRole('tab')).toBeNull();
		expect(page.queryByRole('button', { name: /retry|try again/i })).toBeNull();
		expect(page.queryByRole('button', { name: /approve offline|deny offline/i })).toBeNull();
		expect(page.queryByText('Field Laptop')).toBeNull();
		await tick();
		expect(pending).toHaveBeenCalledTimes(1);
	});

	it('replaces an approval receipt with the unconfirmed device recovery state', async () => {
		const pending = vi.spyOn(client, 'adminOfflineListPendingDevices')
			.mockResolvedValueOnce([pendingDevice()])
			.mockResolvedValueOnce([pendingDevice({ id: 502, user_id: 4343, device_name: 'Backup Tablet' })]);
		const approve = vi.spyOn(client, 'adminOfflineApproveDevice')
			.mockResolvedValueOnce(undefined)
			.mockRejectedValueOnce(new Error('Invalid offline device action response body'));
		const page = await mountPage(['mam.read', 'mam.write']);
		await fireEvent.click(await page.findByRole('button', { name: /approve offline/i }));
		await vi.waitFor(() => expect(pending).toHaveBeenCalledTimes(2));
		expect(await page.findByText('Backup Tablet')).toBeVisible();
		expect(await page.findByText(/approved offline mail/i)).toBeVisible();
		await fireEvent.click(page.getByRole('button', { name: /approve offline/i }));
		expect(await page.findByRole('alert')).toBeVisible();
		await tick();
		expect(approve).toHaveBeenCalledTimes(2);
		expect(page.queryByText(/approved offline mail/i)).toBeNull();
		expect(page.queryByText('Backup Tablet')).toBeNull();
		expect(page.getByRole('button', { name: /retry|try again/i })).toBeVisible();
		expect(pending).toHaveBeenCalledTimes(2);
	});

	it('retries only the pending-device read after an unconfirmed outcome with no command replay', async () => {
		const pending = vi.spyOn(client, 'adminOfflineListPendingDevices')
			.mockResolvedValueOnce([pendingDevice()])
			.mockResolvedValueOnce([]);
		const approve = vi.spyOn(client, 'adminOfflineApproveDevice').mockRejectedValueOnce(new TypeError('Response interrupted'));
		const page = await mountPage(['mam.read', 'mam.write']);
		await fireEvent.click(await page.findByRole('button', { name: /approve offline/i }));
		const retry = await page.findByRole('button', { name: /retry|try again/i });
		expect(pending).toHaveBeenCalledTimes(1);
		await fireEvent.click(retry);
		expect(await page.findByText('No devices awaiting approval')).toBeVisible();
		await tick();
		expect(pending).toHaveBeenCalledTimes(2);
		expect(approve).toHaveBeenCalledExactlyOnceWith(501, expect.any(Function));
		expect(page.queryByRole('alert')).toBeNull();
		expect(page.queryByText(/approved offline mail/i)).toBeNull();
	});

	it('orders the policy and device panels under one H1 without skipping heading levels', async () => {
		vi.spyOn(client, 'adminOfflinePolicyList').mockResolvedValue([]);
		vi.spyOn(client, 'adminOfflineListPendingDevices').mockResolvedValue([]);
		const page = await mountPage(['mail.offline_policy', 'mam.read']);
		expect(await page.findByRole('heading', { level: 1, name: 'Offline mail' })).toBeVisible();
		expect(await page.findByRole('heading', { level: 2, name: 'Policies' })).toBeInTheDocument();
		expect(page.getByRole('heading', { level: 2, name: 'Sync policy preview' })).toBeInTheDocument();

		const levels = () =>
			[...page.container.querySelectorAll<HTMLElement>('h1,h2,h3,h4,h5,h6,[role="heading"]')].map((el) => {
				const tagLevel = /^H([1-6])$/.exec(el.tagName)?.[1];
				return tagLevel ? Number(tagLevel) : Number(el.getAttribute('aria-level') ?? 0);
			});
		const assertOrder = () => {
			const found = levels();
			expect(page.container.querySelectorAll('h1')).toHaveLength(1);
			expect(page.container.querySelectorAll('h3,h4,h5,h6')).toHaveLength(0);
			expect(found[0]).toBe(1);
			expect(Math.max(...found)).toBe(2);
			for (let i = 1; i < found.length; i++) {
				expect(found[i] - found[i - 1], `heading jump before index ${i}`).toBeLessThanOrEqual(1);
			}
		};
		assertOrder();

		await fireEvent.click(page.getByRole('tab', { name: /devices/i }));
		expect(await page.findByRole('heading', { level: 2, name: 'Pending devices' })).toBeInTheDocument();
		expect(page.getByRole('heading', { level: 1, name: 'Offline mail' })).toBeInTheDocument();
		assertOrder();
	});
});
