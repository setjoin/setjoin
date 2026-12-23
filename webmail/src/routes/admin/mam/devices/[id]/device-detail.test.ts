import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, screen, waitFor } from '@testing-library/svelte/svelte5';
import { setDeviceAccess } from '../deviceTestSession';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { get } from 'svelte/store';
import { authGeneration } from '$lib/stores/auth';
import { jmapSession } from '$lib/stores/session';

const pageState = vi.hoisted(() => ({ set: null as ((value: { params: { id: string } }) => void) | null }));
vi.mock('$app/stores', async () => {
	const { readable } = await import('svelte/store');
	return { page: readable({ params: { id: '101' } }, (set) => { pageState.set = set; }) };
});
const api = vi.hoisted(() => ({ list: vi.fn(), events: vi.fn(), lock: vi.fn(), unlock: vi.fn(), setPolicy: vi.fn() }));
vi.mock('$lib/admin/client', () => ({
	adminMAMListDevices: api.list, adminMAMGetDeviceEvents: api.events, adminMAMLockDevice: api.lock,
	adminMAMUnlockDevice: api.unlock, adminMAMSetPerDevicePolicy: api.setPolicy,
}));
import Page from './+page.svelte';

type DeviceFixture = { id: number; user_id: number; platform: string; device_name: string; os_version: string; app_version: string; compliance_status: string; last_checkin_at: string | null; wipe_requested: boolean; created_at: string | null };
type EventFixture = { device_id: number; event_type: string; severity: string; occurred_at: string };
type ListResponse = { devices: DeviceFixture[]; total: number };
type EventsResponse = { events: EventFixture[]; total: number };

function deferred<T>() {
	let resolve: (value: T) => void = () => {};
	let reject: (reason?: unknown) => void = () => {};
	const promise = new Promise<T>((res, rej) => { resolve = res; reject = rej; });
	return { promise, resolve, reject };
}

const device: DeviceFixture = { id: 101, user_id: 9301, platform: 'ios', device_name: '', os_version: '18.4', app_version: '3.1.0', compliance_status: 'compliant', last_checkin_at: null, wipe_requested: false, created_at: null };
const occurred = '2026-03-14T10:15:00.000Z';
const events: EventFixture[] = [
	{ device_id: 701, event_type: 'fixture_enrollment_completed', severity: 'info', occurred_at: occurred },
	{ device_id: 701, event_type: 'fixture_policy_synced', severity: 'warn', occurred_at: occurred },
];

function mountPage() {
	const rendered = renderAsUser(Page, {}, { isAdmin: true });
	setDeviceAccess();
	return rendered;
}
function retryControl() {
	return screen.queryByRole('button', { name: /retry/i }) ?? screen.getByRole('button', { name: /refresh/i });
}


describe('device detail independent reads', () => {
	beforeEach(() => { resetStores(); vi.clearAllMocks(); pageState.set?.({ params: { id: '101' } }); });
	afterEach(() => { cleanup(); resetStores(); });

	it('shows events while the device read is pending and renders registry-only fields', async () => {
		const pending = deferred<ListResponse>();
		api.list.mockReturnValue(pending.promise);
		api.events.mockResolvedValue({ events, total: events.length });
		await mountPage();
		await screen.findByText('fixture_enrollment_completed');
		expect(screen.getByText('fixture_policy_synced')).toBeInTheDocument();
		expect(screen.getByText(/loading device/i)).toBeInTheDocument();
		pending.resolve({ devices: [device], total: 1 });
		await screen.findByText('9301');
		expect(screen.queryByText(/invalid date/i)).not.toBeInTheDocument();
		expect(screen.getByRole('button', { name: /^lock device/i })).toBeEnabled();
	});

	it('renders compliance, wipe and event severity status with the shared Badge variants', async () => {
		const warned: DeviceFixture = { ...device, compliance_status: 'non_compliant', wipe_requested: true };
		api.list.mockResolvedValue({ devices: [warned], total: 1 });
		api.events.mockResolvedValue({ events, total: events.length });
		await mountPage();
		await screen.findByText('9301');

		const compliance = screen.getByText('Non-compliant');
		expect(compliance.className).not.toMatch(/badge-(green|red|orange|gray)/);
		expect(compliance.getAttribute('style')).toContain('var(--danger-bg)');
		expect(compliance.querySelector('.badge__dot')).not.toBeNull();

		const wipe = screen.getByText('Pending');
		expect(wipe.className).not.toMatch(/badge-(green|red|orange|gray)/);
		expect(wipe.getAttribute('style')).toContain('var(--warning-bg)');

		const warn = screen.getByText('warn');
		expect(warn.className).not.toMatch(/badge-(green|red|orange|gray)/);
		expect(warn.getAttribute('style')).toContain('var(--warning-bg)');
		const info = screen.getByText('info');
		expect(info.getAttribute('style')).toContain('var(--gray-100)');
	});

	it('retries only events when the device read succeeds first', async () => {
		api.list.mockResolvedValue({ devices: [device], total: 1 });
		api.events.mockRejectedValueOnce(new Error('fixture event feed unavailable')).mockResolvedValueOnce({ events, total: events.length });
		await mountPage();
		await screen.findByText('9301');
		await screen.findByText(/Device history could not be loaded/i);
		await fireEvent.click(retryControl());
		await screen.findByText('fixture_enrollment_completed');
		expect(api.list).toHaveBeenCalledTimes(1);
		expect(api.events).toHaveBeenCalledTimes(2);
	});

	it('shows events when the device read fails and distinguishes unavailable from absent', async () => {
		api.list.mockRejectedValue(new Error('fixture directory offline'));
		api.events.mockResolvedValue({ events, total: events.length });
		await mountPage();
		await screen.findByText(/Device information could not be loaded/i);
		expect(screen.getByText('fixture_enrollment_completed')).toBeInTheDocument();
		expect(screen.queryByText(/^Device not found\.?$/i)).not.toBeInTheDocument();
	});

	it('disables writes when a refresh cannot verify the device and retries only that read', async () => {
		api.list.mockResolvedValueOnce({ devices: [device], total: 1 }).mockRejectedValueOnce(new Error('fixture directory unavailable')).mockResolvedValueOnce({ devices: [device], total: 1 });
		api.events.mockResolvedValue({ events, total: events.length });
		await mountPage();
		await screen.findByText('9301');
		expect(screen.getByRole('button', { name: /^lock device/i })).toBeEnabled();
		await fireEvent.click(screen.getByRole('button', { name: /refresh/i }));
		await screen.findByText(/Device information could not be loaded/i);
		expect(screen.queryByRole('button', { name: /^lock device/i })?.matches(':enabled') ?? false).toBe(false);
		expect(screen.queryByRole('button', { name: /^unlock device/i })?.matches(':enabled') ?? false).toBe(false);
		expect(screen.queryByText(/^Device not found\.?$/i)).not.toBeInTheDocument();
		await fireEvent.click(retryControl());
		await waitFor(() => expect(screen.getByRole('button', { name: /^lock device/i })).toBeEnabled());
		expect(api.list).toHaveBeenCalledTimes(3);
		expect(api.events).toHaveBeenCalledTimes(2);
	});

	it('reports confirmed absence when the registry omits the route device', async () => {
		api.list.mockResolvedValue({ devices: [], total: 0 });
		api.events.mockResolvedValue({ events: [], total: 0 });
		await mountPage();
		await screen.findByText(/^Device not found\.?$/i);
		expect(screen.queryByRole('button', { name: /retry/i })).not.toBeInTheDocument();
	});

	it('ignores late responses from the previous route after navigating to another device', async () => {
		const oldList = deferred<ListResponse>();
		const newList = deferred<ListResponse>();
		const oldEvents = deferred<EventsResponse>();
		const newEvents = deferred<EventsResponse>();
		api.list.mockReturnValueOnce(oldList.promise).mockReturnValueOnce(newList.promise);
		api.events.mockReturnValueOnce(oldEvents.promise).mockReturnValueOnce(newEvents.promise);
		await mountPage();
		await waitFor(() => expect(api.events).toHaveBeenCalledWith(101, 50, expect.any(Function)));
		pageState.set?.({ params: { id: '102' } });
		await waitFor(() => expect(api.events).toHaveBeenCalledWith(102, 50, expect.any(Function)));
		const newer: DeviceFixture = { ...device, id: 102, user_id: 9302, device_name: 'Cinder Route Fixture', platform: 'android' };
		newList.resolve({ devices: [newer], total: 1 });
		newEvents.resolve({ events: [{ device_id: 102, event_type: 'fixture_new_route_event', severity: 'info', occurred_at: occurred }], total: 1 });
		await screen.findByText('Cinder Route Fixture');
		await screen.findByText('fixture_new_route_event');
		oldList.resolve({ devices: [device], total: 1 });
		oldEvents.resolve({ events, total: events.length });
		await Promise.all([oldList.promise, oldEvents.promise]);
		await tick();
		expect(screen.getByText('Cinder Route Fixture')).toBeInTheDocument();
		expect(screen.getByText('fixture_new_route_event')).toBeInTheDocument();
		expect(screen.queryByText('fixture_enrollment_completed')).not.toBeInTheDocument();
	});

	it('surfaces errors for malformed registry and history responses', async () => {
		api.list.mockResolvedValue({ devices: [device], total: 2 });
		api.events.mockResolvedValue({ events: [{ ...events[0], occurred_at: null }], total: 1 });
		await mountPage();
		await screen.findByText(/Device information could not be loaded/i);
		await screen.findByText(/Device history could not be loaded/i);
		expect(api.list).toHaveBeenCalledWith(expect.any(Function));
		expect(api.events).toHaveBeenCalledWith(101, 50, expect.any(Function));
		expect(screen.queryByText('9301')).not.toBeInTheDocument();
		expect(screen.queryByText('fixture_enrollment_completed')).not.toBeInTheDocument();
		expect(screen.getAllByRole('button', { name: /retry/i })).toHaveLength(2);
	});

	it.each([
		['list', 401],
		['list', 403],
		['events', 401],
		['events', 403],
	] as const)('withdraws the whole scope when %s rejects with %i', async (failing, status) => {
		const pending = deferred<ListResponse | EventsResponse>();
		if (failing === 'list') {
			api.list.mockReturnValue(pending.promise);
			api.events.mockResolvedValue({ events, total: events.length });
		} else {
			api.list.mockResolvedValue({ devices: [device], total: 1 });
			api.events.mockReturnValue(pending.promise);
		}
		await mountPage();
		if (failing === 'list') await screen.findByText('fixture_enrollment_completed');
		else await screen.findByText('9301');
		pending.reject({ status });
		await waitFor(() => expect(screen.getByRole('button', { name: /refresh/i })).toBeDisabled());
		expect(screen.queryByText('9301')).not.toBeInTheDocument();
		expect(screen.queryByText('fixture_enrollment_completed')).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: /^lock device/i })).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: /retry/i })).not.toBeInTheDocument();
	});

	it('ignores old reads when the grant changes while both requests are pending', async () => {
		const oldList = deferred<ListResponse>();
		const newList = deferred<ListResponse>();
		const oldEvents = deferred<EventsResponse>();
		const newEvents = deferred<EventsResponse>();
		api.list.mockReturnValueOnce(oldList.promise).mockReturnValueOnce(newList.promise);
		api.events.mockReturnValueOnce(oldEvents.promise).mockReturnValueOnce(newEvents.promise);
		await mountPage();
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(1));
		await waitFor(() => expect(api.events).toHaveBeenCalledTimes(1));
		setDeviceAccess(['mam.read']);
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(2));
		await waitFor(() => expect(api.events).toHaveBeenCalledTimes(2));
		const reloaded: DeviceFixture = { ...device, user_id: 9311 };
		oldList.resolve({ devices: [device], total: 1 });
		oldEvents.resolve({ events, total: events.length });
		await Promise.all([oldList.promise, oldEvents.promise]);
		await tick();
		expect(screen.queryByText('9301')).not.toBeInTheDocument();
		expect(screen.queryByText('fixture_enrollment_completed')).not.toBeInTheDocument();
		newList.resolve({ devices: [reloaded], total: 1 });
		newEvents.resolve({ events: [{ ...events[0], event_type: 'fixture_grant_reload_event' }], total: 1 });
		await screen.findByText('9311');
		await screen.findByText('fixture_grant_reload_event');
		expect(screen.queryByText('9301')).not.toBeInTheDocument();
		expect(screen.getByRole('button', { name: /^lock device/i })).toBeDisabled();
	});

	it('withdraws both pending reads when the session becomes a guest session', async () => {
		const list = deferred<ListResponse>();
		const history = deferred<EventsResponse>();
		api.list.mockReturnValue(list.promise);
		api.events.mockReturnValue(history.promise);
		await mountPage();
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(1));
		await waitFor(() => expect(api.events).toHaveBeenCalledTimes(1));
		jmapSession.update((session) => session && { ...session, isGuest: true });
		await waitFor(() => expect(screen.getByRole('button', { name: /refresh/i })).toBeDisabled());
		list.resolve({ devices: [device], total: 1 });
		history.resolve({ events, total: events.length });
		await Promise.all([list.promise, history.promise]);
		await tick();
		expect(api.list).toHaveBeenCalledTimes(1);
		expect(api.events).toHaveBeenCalledTimes(1);
		expect(screen.queryByText('9301')).not.toBeInTheDocument();
		expect(screen.queryByText('fixture_enrollment_completed')).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: /^lock device/i })).not.toBeInTheDocument();
	});

	it.each(['session', 'login'])('retires both pending reads on %s replacement', async (kind) => {
		const oldList = deferred<ListResponse>();
		const newList = deferred<ListResponse>();
		const oldEvents = deferred<EventsResponse>();
		const newEvents = deferred<EventsResponse>();
		api.list.mockReturnValueOnce(oldList.promise).mockReturnValueOnce(newList.promise);
		api.events.mockReturnValueOnce(oldEvents.promise).mockReturnValueOnce(newEvents.promise);
		await mountPage();
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(1));
		await waitFor(() => expect(api.events).toHaveBeenCalledTimes(1));
		const session = get(jmapSession);
		if (!session) throw new Error('Missing fixture session');
		if (kind === 'session') jmapSession.set({ ...session });
		else authGeneration.update((value) => value + 1);
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(2));
		await waitFor(() => expect(api.events).toHaveBeenCalledTimes(2));
		const replacement: DeviceFixture = { ...device, user_id: 9312 };
		oldList.resolve({ devices: [device], total: 1 });
		oldEvents.resolve({ events, total: events.length });
		await Promise.all([oldList.promise, oldEvents.promise]);
		await tick();
		expect(screen.queryByText('9301')).not.toBeInTheDocument();
		expect(screen.queryByText('fixture_enrollment_completed')).not.toBeInTheDocument();
		newList.resolve({ devices: [replacement], total: 1 });
		newEvents.resolve({ events: [{ ...events[0], event_type: 'fixture_session_replacement_event' }], total: 1 });
		await screen.findByText('9312');
		await screen.findByText('fixture_session_replacement_event');
		expect(screen.queryByText('9301')).not.toBeInTheDocument();
		expect(screen.getByRole('button', { name: /^lock device/i })).toBeEnabled();
	});

	it('renders the successful empty history state for a found device', async () => {
		api.list.mockResolvedValue({ devices: [device], total: 1 });
		api.events.mockResolvedValue({ events: [], total: 0 });
		await mountPage();
		await screen.findByText('9301');
		await screen.findByText(/no\b.*\b(history|events|activity)\b/i);
		expect(api.events).toHaveBeenCalledWith(101, 50, expect.any(Function));
		expect(screen.queryByText(/Device history could not be loaded/i)).not.toBeInTheDocument();
		expect(screen.queryByRole('table')).not.toBeInTheDocument();
		expect(screen.getByRole('button', { name: /^lock device/i })).toBeEnabled();
	});

	it('retries each failed read independently when both requests fail', async () => {
		api.list.mockRejectedValueOnce(new Error('fixture directory offline')).mockResolvedValueOnce({ devices: [device], total: 1 });
		api.events.mockRejectedValueOnce(new Error('fixture event feed offline')).mockResolvedValueOnce({ events, total: events.length });
		await mountPage();
		await screen.findByText(/Device information could not be loaded/i);
		await screen.findByText(/Device history could not be loaded/i);
		const retries = screen.getAllByRole('button', { name: /retry/i });
		expect(retries).toHaveLength(2);
		await fireEvent.click(retries[0]);
		await screen.findByText('9301');
		expect(api.list).toHaveBeenCalledTimes(2);
		expect(api.events).toHaveBeenCalledTimes(1);
		expect(screen.getByText(/Device history could not be loaded/i)).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: /retry/i }));
		await screen.findByText('fixture_enrollment_completed');
		expect(api.list).toHaveBeenCalledTimes(2);
		expect(api.events).toHaveBeenCalledTimes(2);
		expect(screen.queryByText(/Device history could not be loaded/i)).not.toBeInTheDocument();
	});
});
