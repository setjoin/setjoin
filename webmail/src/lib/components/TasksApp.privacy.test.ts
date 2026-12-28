import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { settled } from 'svelte';
import { get } from 'svelte/store';
import { offline } from '$lib/offline/state.svelte';
import { unlockMail } from '$lib/offline/biometric';
import { jmapSession } from '$lib/stores/session';
import { tasks, viewMode } from '$lib/stores/tasks';
import { taskLists, assignedTasks, listTasks } from '$lib/stores/taskLists';
import { clearToasts, showToast, Toast, toasts } from '$lib/components/ui';
import TasksApp from './TasksApp.svelte';

const api = vi.hoisted(() => ({
	loadSession: vi.fn(), taskQuery: vi.fn(), taskGet: vi.fn(), taskListGet: vi.fn(),
	taskSet: vi.fn(), taskActivityList: vi.fn(), resetJmapAuthContext: vi.fn(),
}));
vi.mock('$lib/jmap/client', async (importOriginal) => ({
	...api,
	jmapCall: vi.fn(),
	JmapMethodError: (await importOriginal<typeof import('$lib/jmap/client')>()).JmapMethodError,
}));
vi.mock('$app/navigation', () => ({ goto: vi.fn() }));
vi.mock('$lib/offline/store', () => ({
	isOfflineAvailable: () => true, getStore: () => null, MAIL_APP_KEY: 'mail',
}));
vi.mock('$lib/offline/biometric', () => ({ isBiometricEnrolled: async () => true, unlockMail: vi.fn() }));

const session = {
	apiUrl: '/jmap', downloadUrl: '', uploadUrl: '', eventSourceUrl: '', state: '1',
	username: 'member@example.test', capabilities: {},
	effectiveCapabilities: { apps: { tasks: true }, features: {} },
	primaryAccounts: { 'urn:ietf:params:jmap:mail': '71' },
	accounts: { '71': { name: 'Member', isPersonal: true, accountCapabilities: {} } },
};
const row = {
	id: '11', title: '合成机密甲', status: 'needs-action', priority: 1,
	reminderAt: '2024-06-15T09:00', description: 'Private notes',
};

async function lock() {
	offline.setLockState('locked');
	await settled();
	expect(screen.getByTestId('bio-dialog')).toBeVisible();
	expect(document.body.innerHTML).not.toMatch(/合成机密甲|Private notes|2024-06-15|To Do|Mention suggestions|Restore copy/);
	expect(get(tasks)).toEqual([]);
	expect(get(assignedTasks)).toEqual([]);
	expect(get(listTasks)).toEqual([]);
	expect(get(taskLists)).toEqual([]);
}

describe('U09-03 privacy lock with real Tasks stores', () => {
	beforeEach(() => {
		vi.resetAllMocks();
		jmapSession.set(session);
		viewMode.set('list');
		offline.featureEnabled = offline.capsAllowed = offline.workOffline = offline.enrolled = true;
		api.loadSession.mockResolvedValue(session);
		api.taskQuery.mockResolvedValue(['11']);
		api.taskGet.mockResolvedValue([row]);
		api.taskListGet.mockResolvedValue([]);
		api.taskActivityList.mockResolvedValue([]);
		api.taskSet.mockResolvedValue({});
	});
	afterEach(() => {
		offline.setLockState('unlocked');
		offline.featureEnabled = offline.capsAllowed = offline.workOffline = offline.enrolled = false;
		clearToasts();
		jmapSession.set(null);
		vi.restoreAllMocks();
	});

	it('removes open details and waits for genuine unlock and fresh publication before exposing controls', async () => {
		render(TasksApp);
		const trigger = await screen.findByRole('button', { name: 'View task — 合成机密甲' });
		trigger.focus();
		await fireEvent.click(trigger);
		const detail = within(await screen.findByRole('dialog', { name: row.title }));
		expect(detail.getByText('Reminder')).toBeVisible();
		await lock();
		api.loadSession.mockClear();
		offline.workOffline = false;
		await settled();
		expect(document.body.innerHTML).not.toContain(row.title);
		expect(api.loadSession).not.toHaveBeenCalled();
		const fresh = Promise.withResolvers<typeof session>();
		api.loadSession.mockReturnValueOnce(fresh.promise);
		const board = Promise.withResolvers<typeof row[]>();
		api.taskGet.mockReturnValueOnce(board.promise);
		offline.setLockState('unlocked');
		await settled();
		expect(api.loadSession).toHaveBeenCalledWith(expect.objectContaining({ fresh: true }));
		expect(document.body.innerHTML).not.toContain(row.title);
		fresh.resolve(session);
		await vi.waitFor(() => expect(api.taskGet).toHaveBeenCalledTimes(2));
		expect(document.body.innerHTML).not.toContain(row.title);
		board.resolve([row]);
		await vi.waitFor(() => expect(within(screen.getByRole('complementary')).getByLabelText('Filter by status')).toHaveFocus());
		expect(screen.getAllByText(row.title)).toHaveLength(1);
		expect(screen.getByRole('status').textContent).toBe('');
	});

	it('keeps the online board closed until a real vault result and a fresh authorized read', async () => {
		offline.workOffline = false;
		offline.setLockState('locked');
		render(TasksApp);
		const unlock = await screen.findByRole('button', { name: 'Unlock' });
		vi.mocked(unlockMail).mockResolvedValueOnce('failed');
		await fireEvent.click(unlock);
		expect(api.loadSession).not.toHaveBeenCalled();
		expect(document.body.innerHTML).not.toContain(row.title);
		vi.mocked(unlockMail).mockImplementationOnce(async () => {
			offline.setLockState('unlocked');
			return 'ok';
		});
		await fireEvent.click(unlock);
		expect(await screen.findByText(row.title)).toBeVisible();
		expect(api.loadSession).toHaveBeenCalledWith(expect.objectContaining({ fresh: true }));
	});

	it.each([
		{ ...session, username: 'other@example.test' },
		{ ...session, effectiveCapabilities: { apps: { tasks: false } } },
		{ ...session, primaryAccounts: { 'urn:ietf:params:jmap:mail': '72' } },
	])('keeps a changed discovery scope private until verified retry %#', async denied => {
		offline.setLockState('locked');
		render(TasksApp);
		await settled();
		expect(api.loadSession).not.toHaveBeenCalled();
		api.loadSession.mockResolvedValueOnce(denied);
		offline.setLockState('unlocked');
		const retry = await screen.findByRole('button', { name: 'Retry' });
		expect(api.taskQuery).not.toHaveBeenCalled();
		expect(document.body.innerHTML).not.toContain(row.title);
		await fireEvent.click(retry);
		expect(await screen.findByText(row.title)).toBeVisible();
	});

	it('discards a pre-lock completion and never writes its title to the console', async () => {
		const logs = (['log', 'debug', 'error', 'warn', 'info'] as const).map(name => vi.spyOn(console, name));
		const commit = Promise.withResolvers<void>();
		api.taskSet.mockReturnValueOnce(commit.promise);
		render(TasksApp);
		await fireEvent.click(await screen.findByRole('checkbox'));
		await vi.waitFor(() => expect(api.taskSet).toHaveBeenCalledOnce());
		await lock();
		offline.setLockState('unlocked');
		await screen.findByText(row.title);
		commit.reject(new Error(row.title));
		await settled();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByRole('status').textContent).toBe('');
		expect(api.taskQuery).toHaveBeenCalledTimes(2);
		for (const log of logs) expect(log.mock.calls.flat().map(String).join(' ')).not.toContain(row.title);
	});

	it('does not replay a superseded unlock or expose backend errors on a failed retry', async () => {
		offline.setLockState('locked');
		render(TasksApp);
		await settled();
		const stale = Promise.withResolvers<typeof session>();
		api.loadSession.mockReturnValueOnce(stale.promise);
		offline.setLockState('unlocked');
		await vi.waitFor(() => expect(api.loadSession).toHaveBeenCalledOnce());
		await lock();
		stale.resolve(session);
		await settled();
		expect(api.taskQuery).not.toHaveBeenCalled();
		api.taskListGet.mockRejectedValueOnce(new Error(row.title));
		offline.setLockState('unlocked');
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not verify access');
		expect(document.body.innerHTML).not.toContain(row.title);
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByText(row.title)).toBeVisible();
	});

	it('stops before Task/get if a lock retires an in-flight query', async () => {
		const ids = Promise.withResolvers<string[]>();
		api.taskQuery.mockReturnValueOnce(ids.promise);
		render(TasksApp);
		await vi.waitFor(() => expect(api.taskQuery).toHaveBeenCalledOnce());
		await lock();
		ids.resolve(['11']);
		await settled();
		expect(api.taskGet).not.toHaveBeenCalled();
		expect(get(tasks)).toEqual([]);
	});

	it('drops the polite receipt, its undo and late task reads across a second lock', async () => {
		render(TasksApp);
		const check = await screen.findByRole('checkbox');
		api.taskGet.mockResolvedValueOnce([{ ...row, status: 'completed' }]);
		await fireEvent.click(check);
		await screen.findByRole('button', { name: 'Undo' });
		await lock();
		const stale = Promise.withResolvers<typeof row[]>();
		api.taskGet.mockClear().mockReturnValueOnce(stale.promise);
		offline.setLockState('unlocked');
		await vi.waitFor(() => expect(api.taskGet).toHaveBeenCalledOnce());
		await lock();
		stale.resolve([row]);
		await settled();
		expect(document.body.innerHTML).not.toContain(row.title);
		expect(get(tasks)).toEqual([]);
		expect(screen.queryByRole('button', { name: 'Undo' })).toBeNull();
	});

	it('withdraws only task receipts after navigation and retires the retained restore action', async () => {
		render(Toast);
		showToast('Other app');
		const view = render(TasksApp);
		await fireEvent.click(await screen.findByRole('button', { name: 'Delete task — 合成机密甲' }));
		await fireEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Delete' }));
		await screen.findByRole('button', { name: 'Restore copy' });
		const restore = toasts.find(item => item.onAction)?.onAction;
		expect(restore).toBeTypeOf('function');
		view.unmount();
		offline.setLockState('locked');
		await settled();
		expect(screen.queryByText('Task deleted')).toBeNull();
		expect(screen.getByText('Other app')).toBeVisible();
		offline.setLockState('unlocked');
		await settled();
		await restore?.();
		expect(api.taskSet).toHaveBeenCalledOnce();
	});

	it('does not send a restore whose session lookup finishes after lock', async () => {
		render(Toast);
		render(TasksApp);
		await fireEvent.click(await screen.findByRole('button', { name: 'Delete task — 合成机密甲' }));
		await fireEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Delete' }));
		const restore = await screen.findByRole('button', { name: 'Restore copy' });
		const discovery = Promise.withResolvers<typeof session>();
		api.loadSession.mockReturnValueOnce(discovery.promise);
		await fireEvent.click(restore);
		await lock();
		discovery.resolve(session);
		await settled();
		expect(api.taskSet).toHaveBeenCalledOnce();
		expect(toasts).toHaveLength(0);
	});
});
