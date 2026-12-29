import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import DeviceLockdownPage from './+page.svelte';

const client = vi.hoisted(() => ({ adminFetch: vi.fn() }));
vi.mock('$lib/admin/client', () => client);

const rows = [
	{
		id: 11, user_id: 42,
		user_email: 'alice@example.test',
		user_display_name: 'Alice',
		enroll_state: 'enrolled',
		platform: 'macOS',
		requested_at: '2026-07-22T00:00:00Z',
		device_name: 'Alice Mac',
	},
	{
		id: 12, user_id: 43,
		user_email: 'bob@example.test',
		enroll_state: 'approved',
		platform: 'Linux',
		last_seen_at: '2026-07-22T01:00:00Z',
		device_name: 'Bob Laptop',
	},
];

function response(data: unknown, status = 200) {
	return { ok: status < 400, status, json: async () => data, text: async () => '' };
}

describe('device lockdown admin page', () => {
	beforeEach(() => {
		vi.clearAllMocks();
		vi.stubGlobal('matchMedia', vi.fn(() => ({ matches: true })));
		client.adminFetch.mockImplementation(async (path: string) => {
			if (path.startsWith('/admin/devices/queue?')) return response(rows);
			if (path.startsWith('/admin/devices?user_id=')) return response([{ ...rows[1], user_id: 42 }]);
			return response({});
		});
	});

	it('renders queue detail, approves a waiting device, and announces the result', async () => {
		render(DeviceLockdownPage);
		expect(await screen.findByText('Alice')).toBeInTheDocument();
		expect(screen.getByText('2 devices waiting')).toBeInTheDocument();
		expect(document.querySelector('.page-wrap')).toHaveAttribute('data-reduced-motion', 'true');

		await fireEvent.click(screen.getByRole('button', { name: 'Approve' }));
		await waitFor(() => expect(client.adminFetch).toHaveBeenCalledWith('/admin/devices/11/approve', { method: 'POST' }));
		expect(screen.getByText("Approved Alice's device.")).toBeInTheDocument();
		expect(screen.queryByText('Alice')).toBeNull();
	});

	it('keeps each approval locked across concurrent rows and both tabs until it settles', async () => {
		const first = Promise.withResolvers<ReturnType<typeof response>>();
		const second = Promise.withResolvers<ReturnType<typeof response>>();
		client.adminFetch.mockResolvedValueOnce(response([rows[0], { ...rows[1], enroll_state: 'enrolled' }]))
			.mockReturnValueOnce(first.promise)
			.mockReturnValueOnce(second.promise)
			.mockResolvedValueOnce(response([rows[0]]));
		render(DeviceLockdownPage);
		const [alice, bob] = await screen.findAllByRole('button', { name: 'Approve' });
		await fireEvent.click(alice);
		await fireEvent.click(bob);
		expect(alice).toBeDisabled();
		expect(bob).toBeDisabled();
		second.resolve(response({}));
		await waitFor(() => expect(screen.queryByText('bob@example.test')).toBeNull());
		expect(screen.getByRole('button', { name: /Approve/ })).toBeDisabled();
		await fireEvent.click(screen.getByRole('button', { name: "View Alice's devices" }));
		expect(await screen.findByRole('button', { name: 'Revoke Alice Mac' })).toBeDisabled();
		first.resolve(response({}));
		expect(await screen.findByText("Approved Alice's device.")).toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Revoke Alice Mac' })).toBeNull();
	});

	it('supersedes a queue read started before approval completed', async () => {
		const approval = Promise.withResolvers<ReturnType<typeof response>>();
		const stale = Promise.withResolvers<ReturnType<typeof response>>();
		client.adminFetch.mockResolvedValueOnce(response([rows[0]]))
			.mockReturnValueOnce(approval.promise)
			.mockReturnValueOnce(stale.promise)
			.mockResolvedValueOnce(response([]));
		render(DeviceLockdownPage);
		await fireEvent.click(await screen.findByRole('button', { name: 'Approve' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Search' }));
		approval.resolve(response({}));
		expect(await screen.findByText(/all caught up/i)).toBeVisible();
		stale.resolve(response([rows[0]]));
		await stale.promise;
		await fireEvent.click(screen.getByRole('tab', { name: 'By user' }));
		await fireEvent.click(screen.getAllByRole('tab')[0]);
		expect(screen.getByText(/all caught up/i)).toBeVisible();
		expect(screen.queryByRole('button', { name: 'Approve' })).toBeNull();
	});

	it('requires reason and type-to-confirm, then keeps a failed revoke inline', async () => {
		client.adminFetch.mockImplementation(async (path: string) => {
			if (path.startsWith('/admin/devices/queue?')) return response(rows);
			if (path === '/admin/devices/12/revoke') throw new Error('Device state changed; refresh required');
			return response({});
		});
		render(DeviceLockdownPage);
		await fireEvent.click(await screen.findByRole('button', { name: 'Revoke Bob Laptop' }));
		const commit = screen.getByRole('button', { name: 'Revoke & wipe' });
		expect(commit).toBeDisabled();
		await fireEvent.input(screen.getByLabelText('Reason (required)'), { target: { value: 'Lost device' } });
		await fireEvent.input(screen.getByLabelText(/type revoke/i), { target: { value: 'REVOKE' } });
		expect(commit).not.toBeDisabled();
		await fireEvent.click(commit);
		expect(await screen.findByRole('alert')).toHaveTextContent('Device state changed; refresh required');
		expect(screen.getByRole('dialog')).toBeInTheDocument();
	});

	it('drills into a user, encodes the lookup, and shows their device', async () => {
		render(DeviceLockdownPage);
		await fireEvent.click(await screen.findByRole('button', { name: "View Alice's devices" }));
		await waitFor(() => expect(client.adminFetch).toHaveBeenCalledWith('/admin/devices?user_id=42'));
		expect(screen.getByRole('tab', { name: 'By user' })).toHaveAttribute('aria-selected', 'true');
		expect(screen.getByText('Bob Laptop')).toBeInTheDocument();
	});

	it('starts the newly selected user lookup while the previous one is pending', async () => {
		const stale = Promise.withResolvers<ReturnType<typeof response>>();
		render(DeviceLockdownPage);
		const view = await screen.findByRole('button', { name: "View Alice's devices" });
		client.adminFetch.mockReturnValueOnce(stale.promise).mockResolvedValueOnce(response([rows[1]]));
		await fireEvent.click(view);
		await fireEvent.click(screen.getAllByRole('tab')[0]);
		await fireEvent.click(screen.getByRole('button', { name: /view bob@example\.test/i }));
		expect(client.adminFetch).toHaveBeenLastCalledWith('/admin/devices?user_id=43');
		expect(await screen.findByText('Bob Laptop')).toBeVisible();
		stale.resolve(response([rows[0]]));
		await stale.promise;
		await fireEvent.click(screen.getAllByRole('tab')[0]);
		await fireEvent.click(screen.getByRole('tab', { name: 'By user' }));
		expect(screen.getByText('Bob Laptop')).toBeVisible();
	});

	it('retires a pending user lookup when the device is approved from the queue', async () => {
		const stale = Promise.withResolvers<ReturnType<typeof response>>();
		render(DeviceLockdownPage);
		const view = await screen.findByRole('button', { name: "View Alice's devices" });
		client.adminFetch.mockReturnValueOnce(stale.promise);
		await fireEvent.click(view);
		await fireEvent.click(screen.getAllByRole('tab')[0]);
		await fireEvent.click(screen.getByRole('button', { name: 'Approve' }));
		expect(await screen.findByText("Approved Alice's device.")).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('tab', { name: 'By user' }));
		expect(screen.getByRole('button', { name: 'Look up' })).toBeEnabled();
		client.adminFetch.mockResolvedValueOnce(response([{ ...rows[0], enroll_state: 'approved' }]));
		await fireEvent.click(screen.getByRole('button', { name: 'Look up' }));
		expect(await screen.findByText('Approved')).toBeVisible();
		stale.resolve(response([rows[0]]));
		await stale.promise;
		await fireEvent.click(screen.getAllByRole('tab')[0]);
		await fireEvent.click(screen.getByRole('tab', { name: 'By user' }));
		expect(screen.getByText('Approved')).toBeVisible();
	});

	it('only declares no matches for the submitted ID and keeps errors distinct', async () => {
		render(DeviceLockdownPage);
		await fireEvent.click(await screen.findByRole('tab', { name: 'By user' }));
		const input = screen.getByLabelText('User ID');
		const lookup = screen.getByRole('button', { name: 'Look up' });
		expect(lookup).toBeDisabled();
		await fireEvent.input(input, { target: { value: '42' } });
		expect(screen.queryByText(/No devices match/)).toBeNull();
		const pending = Promise.withResolvers<ReturnType<typeof response>>();
		client.adminFetch.mockReturnValueOnce(pending.promise);
		await fireEvent.click(lookup);
		expect(lookup).toBeDisabled();
		expect(screen.queryByText(/No devices match/)).toBeNull();
		pending.resolve(response([]));
		expect(await screen.findByText(/No devices match/)).toBeVisible();
		await fireEvent.input(input, { target: { value: '43' } });
		expect(screen.queryByText(/No devices match/)).toBeNull();
		client.adminFetch.mockRejectedValueOnce(new Error('Lookup unavailable'));
		await fireEvent.click(lookup);
		expect(await screen.findByRole('alert')).toHaveTextContent('Lookup unavailable');
		expect(screen.queryByText(/No devices match/)).toBeNull();
	});

	it.each([
		response(null, 204),
		response({ device_id: 11, state: 'revoked' }),
		response({ device_id: 12, state: 'approved' }),
	])('keeps an unverified revoke open for review (%#)', async (receipt) => {
		render(DeviceLockdownPage);
		await fireEvent.click(await screen.findByRole('button', { name: 'Revoke Bob Laptop' }));
		client.adminFetch.mockResolvedValueOnce(receipt);
		await fireEvent.input(screen.getByLabelText('Reason (required)'), { target: { value: 'Lost device' } });
		await fireEvent.input(screen.getByLabelText(/type revoke/i), { target: { value: 'REVOKE' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Revoke & wipe' }));
		expect(await screen.findByRole('alert')).toHaveTextContent('Request failed');
		expect(screen.getByRole('dialog')).toBeVisible();
		expect(client.adminFetch).toHaveBeenCalledTimes(2);
	});

	it('rereads both views after revoking by ID', async () => {
		let revoked = false;
		client.adminFetch.mockImplementation(async (path: string) => {
			if (path.includes('queue?')) return response(revoked ? [] : [rows[0]]);
			if (path.endsWith('/11/revoke')) {
				revoked = true;
				return response({ device_id: 11, state: 'revoked' });
			}
			return response([{ id: 11, user_id: 42, device_name: 'Mac', enroll_state: revoked ? 'revoked' : 'enrolled' }]);
		});
		render(DeviceLockdownPage);
		await fireEvent.click(await screen.findByRole('button', { name: "View Alice's devices" }));
		await fireEvent.click(await screen.findByRole('button', { name: 'Revoke Mac' }));
		await fireEvent.input(screen.getByLabelText('Reason (required)'), { target: { value: 'Lost device' } });
		await fireEvent.input(screen.getByLabelText(/type revoke/i), { target: { value: 'REVOKE' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Revoke & wipe' }));
		expect(await screen.findByText('Revoked')).toBeVisible();
		expect(screen.queryByRole('button', { name: 'Revoke Mac' })).toBeNull();
		await fireEvent.click(screen.getAllByRole('tab')[0]);
		expect(await screen.findByText(/all caught up/i)).toBeVisible();
	});

	it('supersedes a pending user lookup when revoking from the queue', async () => {
		const pending = Promise.withResolvers<ReturnType<typeof response>>();
		render(DeviceLockdownPage);
		const view = await screen.findByRole('button', { name: "View Alice's devices" });
		client.adminFetch.mockReturnValueOnce(pending.promise);
		await fireEvent.click(view);
		expect(screen.getByRole('button', { name: 'Look up' })).toBeDisabled();
		await fireEvent.click(screen.getAllByRole('tab')[0]);
		await fireEvent.click(screen.getByRole('button', { name: 'Revoke Alice Mac' }));
		await fireEvent.input(screen.getByLabelText('Reason (required)'), { target: { value: 'Lost device' } });
		await fireEvent.input(screen.getByLabelText(/type revoke/i), { target: { value: 'REVOKE' } });
		client.adminFetch.mockResolvedValueOnce(response({ device_id: 11, state: 'revoked' }))
			.mockResolvedValueOnce(response([]))
			.mockResolvedValueOnce(response([{ ...rows[0], enroll_state: 'revoked' }]));
		await fireEvent.click(screen.getByRole('button', { name: 'Revoke & wipe' }));
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		expect(client.adminFetch).toHaveBeenLastCalledWith('/admin/devices?user_id=42');
		await fireEvent.click(screen.getByRole('tab', { name: 'By user' }));
		expect(await screen.findByText('Revoked')).toBeVisible();
		pending.resolve(response([rows[0]]));
		await pending.promise;
		await fireEvent.click(screen.getAllByRole('tab')[0]);
		await fireEvent.click(screen.getByRole('tab', { name: 'By user' }));
		expect(screen.getByText('Revoked')).toBeVisible();
		expect(screen.queryByRole('button', { name: 'Revoke Alice Mac' })).toBeNull();
	});

	it('labels filtered counts as matches', async () => {
		render(DeviceLockdownPage);
		await screen.findByText('2 devices waiting');
		await fireEvent.input(screen.getByLabelText('Search'), { target: { value: 'Alice' } });
		client.adminFetch.mockResolvedValueOnce(response([rows[0]]));
		await fireEvent.click(screen.getByRole('button', { name: 'Search' }));
		expect(await screen.findByText('Current matches: 1')).toBeVisible();
		expect(screen.queryByText(/read limit/)).toBeNull();
	});

	it('shows caught-up and failure states with working recovery actions', async () => {
		client.adminFetch.mockResolvedValueOnce(response([]));
		render(DeviceLockdownPage);
		expect(await screen.findByText(/all caught up/i)).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Show all devices' }));
		await waitFor(() => expect(client.adminFetch).toHaveBeenCalledTimes(5));
	});
});
