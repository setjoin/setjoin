import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import AdminAuditPanel from './AdminAuditPanel.svelte';

const mocks = vi.hoisted(() => ({
	getAuditActions: vi.fn(),
	queryAudit: vi.fn(),
	listAuditAlarms: vi.fn(),
	auditCsvUrl: vi.fn(() => '/api/drive/audit?format=csv'),
	createAuditAlarm: vi.fn(),
	updateAuditAlarm: vi.fn(),
	deleteAuditAlarm: vi.fn(),
	subscribeEvent: vi.fn(),
	alarmHandler: undefined as undefined | ((event: Record<string, unknown>) => void),
}));

vi.mock('$lib/drive/api', async () => ({
	...(await vi.importActual<typeof import('$lib/drive/api')>('$lib/drive/api')),
	getAuditActions: mocks.getAuditActions,
	queryAudit: mocks.queryAudit,
	listAuditAlarms: mocks.listAuditAlarms,
	auditCsvUrl: mocks.auditCsvUrl,
	createAuditAlarm: mocks.createAuditAlarm,
	updateAuditAlarm: mocks.updateAuditAlarm,
	deleteAuditAlarm: mocks.deleteAuditAlarm,
}));

vi.mock('$lib/jmap/websocket', async () => ({
	...(await vi.importActual<typeof import('$lib/jmap/websocket')>('$lib/jmap/websocket')),
	subscribeEvent: mocks.subscribeEvent,
}));

const rows = [
	{ id: 12, occurredAt: '2026-07-20T10:05:00Z', userId: 5, userEmail: 'alice@example.test', ip: '192.0.2.5', action: 'node.read', notes: 'opened' },
	{ id: 11, occurredAt: '2026-07-20T10:00:00Z', userId: 5, userEmail: 'alice@example.test', ip: '192.0.2.5', action: 'node.read' },
];
const alarm = { id: 3, spaceId: null, actionPattern: 'node.*', threshold: 5, windowMinutes: 10, enabled: true, createdBy: 1, createdAt: '2026-07-20T09:00:00Z' };

describe('AdminAuditPanel', () => {
	beforeEach(() => {
		mocks.getAuditActions.mockReset().mockResolvedValue(['node.read', 'node.download']);
		mocks.queryAudit.mockReset().mockImplementation((params: { action?: string }) => Promise.resolve(params.action === 'alarm.fire' ? { items: [rows[0]], hasMore: false } : { items: rows, hasMore: true }));
		mocks.listAuditAlarms.mockReset().mockResolvedValue([alarm]);
		mocks.createAuditAlarm.mockReset().mockResolvedValue({ id: 4 });
		mocks.updateAuditAlarm.mockReset().mockResolvedValue(undefined);
		mocks.deleteAuditAlarm.mockReset().mockResolvedValue(undefined);
		mocks.subscribeEvent.mockReset().mockImplementation((_type, handler) => {
			mocks.alarmHandler = handler;
			return vi.fn();
		});
	});

	it('loads rows, groups a session, exposes CSV, and expands the raw evidence', async () => {
		render(AdminAuditPanel, { spaceId: 7, canManage: true });
		await vi.waitFor(() => expect(screen.getByText(/alice@example\.test/)).toBeTruthy());
		expect(mocks.queryAudit).toHaveBeenCalledWith(expect.objectContaining({ spaceId: 7, max: 50 }));
		expect(screen.getByRole('link', { name: /Export CSV/ })).toHaveAttribute('href', '/api/drive/audit?format=csv');

		await fireEvent.click(screen.getByRole('button', { name: /alice@example\.test/ }));
		expect(screen.getAllByText('node.read').length).toBeGreaterThan(0);
		await fireEvent.click(screen.getByRole('button', { name: 'Raw events' }));
		expect(screen.getAllByText('alice@example.test').length).toBeGreaterThan(0);
		await fireEvent.click(screen.getByRole('button', { name: 'Load more' }));
		await vi.waitFor(() => expect(mocks.queryAudit).toHaveBeenCalledWith(expect.objectContaining({ beforeId: 11 })));
	});

	it('paginates the applied query until the edited filters are submitted', async () => {
		render(AdminAuditPanel, { spaceId: 7, canManage: true });
		const more = await screen.findByRole('button', { name: 'Load more' });
		const action = screen.getByLabelText(/action/i);
		await fireEvent.change(action, { target: { value: 'node.download' } });
		const pending = Promise.withResolvers<{ items: typeof rows; hasMore: boolean }>();
		mocks.queryAudit.mockReturnValueOnce(pending.promise);
		await fireEvent.click(more);
		expect(more).toBeDisabled();
		expect(mocks.queryAudit).toHaveBeenLastCalledWith(expect.objectContaining({
			spaceId: 7, action: null, beforeId: 11,
		}));
		pending.resolve({ items: [], hasMore: false });
		await vi.waitFor(() => expect(screen.queryByRole('button', { name: 'Load more' })).toBeNull());
		await fireEvent.click(screen.getByRole('button', { name: /action/i }));
		expect(mocks.queryAudit).toHaveBeenLastCalledWith(expect.objectContaining({
			spaceId: 7, action: 'node.download', beforeId: null,
		}));
	});

	it('requires a catalog action and positive whole numbers before creating an alarm', async () => {
		const catalog = Promise.withResolvers<string[]>();
		mocks.getAuditActions.mockReturnValueOnce(catalog.promise);
		render(AdminAuditPanel, { spaceId: 7, canManage: true });
		await fireEvent.click(screen.getByRole('button', { name: 'New alarm rule' }));
		const dialog = within(screen.getByRole('dialog'));
		const submit = dialog.getByRole('button', { name: 'New alarm rule' });
		expect(submit).toBeDisabled();
		catalog.resolve(['node.read']);
		await vi.waitFor(() => expect(submit).toBeEnabled());
		const fields = dialog.getAllByRole('spinbutton');
		expect(fields).toHaveLength(2);
		for (const field of fields) {
			for (const value of ['', '0', '-1', '1.5']) {
				await fireEvent.input(field, { target: { value } });
				expect(submit).toBeDisabled();
			}
			await fireEvent.input(field, { target: { value: '2' } });
			expect(submit).toBeEnabled();
		}
		await fireEvent.click(submit);
		expect(mocks.createAuditAlarm.mock.calls).toEqual([[
			{ spaceId: 7, actionPattern: 'node.read', threshold: 2, windowMinutes: 2 },
		]]);
	});

	it('locks a pending rule switch and restores the confirmed value on rejection', async () => {
		const pending = Promise.withResolvers<void>();
		mocks.updateAuditAlarm.mockReturnValueOnce(pending.promise);
		render(AdminAuditPanel, { spaceId: 7, canManage: true });
		const toggle = await screen.findByRole('switch', { name: 'Enabled' });
		await fireEvent.click(toggle);
		expect(toggle).toBeDisabled();
		expect(screen.getByRole('button', { name: 'Delete rule' })).toBeDisabled();
		expect(screen.getByRole('button', { name: 'New alarm rule' })).toBeDisabled();
		expect(toggle).not.toBeChecked();
		pending.reject(new Error('Rejected'));
		expect(await screen.findByRole('alert')).toBeVisible();
		expect(toggle).toBeEnabled();
		expect(toggle).toBeChecked();
		expect(mocks.updateAuditAlarm.mock.calls).toEqual([[3, { enabled: false }]]);
	});

	it.each(['New alarm rule', 'Delete rule'])('retires the %s dialog on access loss', async (name) => {
		const view = render(AdminAuditPanel, { spaceId: 7, canManage: true });
		await fireEvent.click(await screen.findByRole('button', { name }));
		expect(screen.getByRole('dialog')).toBeTruthy();
		await view.rerender({ spaceId: 7, canManage: false });
		expect(screen.queryByRole('dialog')).toBeNull();
		await view.rerender({ spaceId: 7, canManage: true });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(mocks.createAuditAlarm).not.toHaveBeenCalled();
		expect(mocks.deleteAuditAlarm).not.toHaveBeenCalled();
	});

	it('creates, toggles, and deletes an alarm only for a manager', async () => {
		render(AdminAuditPanel, { spaceId: 7, canManage: true });
		await vi.waitFor(() => expect(screen.getByText('node.*')).toBeTruthy());
		await fireEvent.click(screen.getByRole('button', { name: 'New alarm rule' }));
		const createButtons = screen.getAllByRole('button', { name: 'New alarm rule' });
		await fireEvent.click(createButtons.at(-1)!);
		await vi.waitFor(() => expect(mocks.createAuditAlarm).toHaveBeenCalledWith({
			spaceId: 7,
			actionPattern: 'node.read',
			threshold: 5,
			windowMinutes: 10,
		}));

		await fireEvent.click(screen.getByRole('switch', { name: 'Enabled' }));
		await vi.waitFor(() => expect(mocks.updateAuditAlarm).toHaveBeenCalledWith(3, { enabled: false }));
		await fireEvent.click(screen.getByRole('button', { name: 'Delete rule' }));
		const deleteButtons = screen.getAllByRole('button', { name: 'Delete rule' });
		await fireEvent.click(deleteButtons.at(-1)!);
		await vi.waitFor(() => expect(mocks.deleteAuditAlarm).toHaveBeenCalledWith(3));
	});

	it('subscribes only for managers and refreshes after a live alarm', async () => {
		render(AdminAuditPanel, { spaceId: 7, canManage: true });
		await vi.waitFor(() => expect(mocks.alarmHandler).toBeTypeOf('function'));
		mocks.alarmHandler?.({ pattern: 'node.read', hits: 8 });
		await vi.waitFor(() => expect(screen.getByRole('status').textContent).toContain('node.read'));
		expect(mocks.queryAudit).toHaveBeenCalledWith(expect.objectContaining({ action: 'alarm.fire' }));
	});

	it('renders read-only and error states without management actions', async () => {
		mocks.getAuditActions.mockRejectedValueOnce(new Error('catalog unavailable'));
		mocks.queryAudit.mockRejectedValue(new Error('audit unavailable'));
		mocks.listAuditAlarms.mockResolvedValue([]);
		render(AdminAuditPanel, { spaceId: 8, canManage: false });
		await vi.waitFor(() => expect(screen.getByRole('alert').textContent).toContain('An error occurred'));
		expect(screen.queryByRole('button', { name: 'New alarm rule' })).toBeNull();
		expect(mocks.subscribeEvent).not.toHaveBeenCalled();
	});

	it('resets state on space switch, drops late responses, and ignores DriveAlarm from another space', async () => {
		const audit1 = Promise.withResolvers<{ items: typeof rows; hasMore: boolean }>();
		const audit2 = Promise.withResolvers<{ items: typeof rows; hasMore: boolean }>();
		mocks.queryAudit.mockImplementation((params: { spaceId: number; action?: string }) => {
			if (params.action === 'alarm.fire') return Promise.resolve({ items: [], hasMore: false });
			return params.spaceId === 7 ? audit1.promise : audit2.promise;
		});
		const view = render(AdminAuditPanel, { spaceId: 7, canManage: true });
		await vi.waitFor(() => expect(mocks.alarmHandler).toBeTypeOf('function'));
		mocks.alarmHandler?.({ spaceId: 7, pattern: 'node.read', hits: 8 });
		await vi.waitFor(() => expect(view.container.querySelector('.sr-only[role="status"]')).toHaveTextContent('node.read'));
		await view.rerender({ spaceId: 8, canManage: true });
		audit2.resolve({ items: [{ ...rows[0], id: 22, userEmail: 'space8@example.test' }], hasMore: false });
		await vi.waitFor(() => expect(screen.getByText(/space8@example\.test/)).toBeTruthy());
		expect(screen.getByRole('status')).not.toHaveTextContent('node.read');
		audit1.resolve({ items: [{ ...rows[0], id: 21, userEmail: 'stale7@example.test' }], hasMore: false });
		await new Promise((r) => setTimeout(r, 10));
		expect(screen.queryByText(/stale7@example\.test/)).toBeNull();

		mocks.alarmHandler?.({ spaceId: 7, pattern: 'other.space', hits: 99 });
		await new Promise((r) => setTimeout(r, 10));
		expect(screen.getByRole('status').textContent).not.toContain('other.space');
	});

	it('closes an open deleteTarget dialog when switching spaces', async () => {
		const view = render(AdminAuditPanel, { spaceId: 7, canManage: true });
		await vi.waitFor(() => expect(screen.getByText('node.*')).toBeTruthy());
		await fireEvent.click(screen.getByRole('button', { name: 'Delete rule' }));
		expect(screen.getByRole('dialog')).toBeTruthy();
		await view.rerender({ spaceId: 8, canManage: true });
		await vi.waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
	});

	it('locks the rule against repeat deletion and toggles until deletion settles', async () => {
		const pending = Promise.withResolvers<void>();
		mocks.deleteAuditAlarm.mockReturnValueOnce(pending.promise);
		render(AdminAuditPanel, { spaceId: 7, canManage: true });
		const remove = await screen.findByRole('button', { name: 'Delete rule' });
		await fireEvent.click(remove);
		await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Delete rule' }));
		expect(remove).toBeDisabled();
		expect(screen.getByRole('button', { name: 'New alarm rule' })).toBeDisabled();
		expect(screen.getByRole('switch', { name: 'Enabled' })).toBeDisabled();
		await fireEvent.click(remove);
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(mocks.deleteAuditAlarm).toHaveBeenCalledOnce();
		pending.reject(new Error('Rejected'));
		expect(await screen.findByRole('alert')).toBeVisible();
		expect(remove).toBeEnabled();
		expect(screen.getByRole('button', { name: 'New alarm rule' })).toBeEnabled();
		expect(screen.getByRole('switch', { name: 'Enabled' })).toBeEnabled();
	});

	it('drops a late delete warning after leaving and returning to the same space', async () => {
		const refresh = Promise.withResolvers<typeof alarm[]>();
		mocks.deleteAuditAlarm.mockRejectedValueOnce(Object.assign(new Error('bad gateway'), { status: 502 }));
		const view = render(AdminAuditPanel, { spaceId: 7, canManage: true });
		await fireEvent.click(await screen.findByRole('button', { name: 'Delete rule' }));
		mocks.listAuditAlarms.mockReturnValueOnce(refresh.promise);
		await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Delete rule' }));
		await vi.waitFor(() => expect(mocks.listAuditAlarms).toHaveBeenCalledTimes(2));
		await view.rerender({ spaceId: 8, canManage: true });
		await view.rerender({ spaceId: 7, canManage: true });
		expect(await screen.findByText('node.*')).toBeVisible();
		refresh.resolve([]);
		await refresh.promise;
		await tick();
		expect(screen.getByText('node.*')).toBeVisible();
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it('re-reads alarms on unknown-outcome deleteAlarm error', async () => {
		mocks.deleteAuditAlarm.mockRejectedValueOnce(Object.assign(new Error('bad gateway'), { status: 502 }));
		render(AdminAuditPanel, { spaceId: 7, canManage: true });
		await vi.waitFor(() => expect(screen.getByText('node.*')).toBeTruthy());
		await fireEvent.click(screen.getByRole('button', { name: 'Delete rule' }));
		await fireEvent.click(screen.getAllByRole('button', { name: 'Delete rule' }).at(-1)!);
		await vi.waitFor(() => expect(mocks.listAuditAlarms).toHaveBeenCalledTimes(2));
		await vi.waitFor(() => expect(screen.getByRole('alert').textContent).toContain('timed out'));
	});

	it('preserves filter values when changing a filter (does not re-run space-switch reset)', async () => {
		mocks.queryAudit.mockResolvedValue({ items: [], hasMore: false });
		render(AdminAuditPanel, { spaceId: 1, canManage: true });
		await vi.waitFor(() => expect(screen.getByRole('option', { name: 'node.read' })).toBeTruthy());

		const actionSelect = screen.getByLabelText(/action/i) as HTMLSelectElement;
		await fireEvent.change(actionSelect, { target: { value: 'node.read' } });
		// Wait a microtask/tick to confirm the space-switch $effect does NOT wipe filters
		await Promise.resolve();
		expect(actionSelect.value).toBe('node.read');
	});

	it('resets alarmSaving after creating an alarm and refreshing so a second alarm can be created immediately', async () => {
		mocks.createAuditAlarm.mockResolvedValue({ id: 99 });
		render(AdminAuditPanel, { spaceId: 7, canManage: true });
		await vi.waitFor(() => expect(screen.getByText('node.*')).toBeTruthy());

		await fireEvent.click(screen.getByRole('button', { name: 'New alarm rule' }));
		await fireEvent.click(screen.getAllByRole('button', { name: 'New alarm rule' }).at(-1)!);
		await vi.waitFor(() => expect(mocks.createAuditAlarm).toHaveBeenCalledTimes(1));
		await vi.waitFor(() => expect(mocks.listAuditAlarms).toHaveBeenCalledTimes(2));

		await fireEvent.click(screen.getByRole('button', { name: 'New alarm rule' }));
		expect(screen.getAllByRole('button', { name: 'New alarm rule' }).at(-1)!).toBeEnabled();
	});
});
