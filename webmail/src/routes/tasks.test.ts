import { describe, it, expect, vi, beforeEach, afterEach, onTestFinished } from 'vitest';
import { settled } from 'svelte';
import { get } from 'svelte/store';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { screen, fireEvent, waitFor, within } from '@testing-library/svelte/svelte5';
import { tasks, viewMode, searchText, statusFilter } from '$lib/stores/tasks';
import { reset as resetTaskLists, listTasks } from '$lib/stores/taskLists';
import { toasts, clearToasts } from '$lib/components/ui';
import { setLocale } from '$lib/i18n';
import { getWebmailSyncCoordinator } from '$lib/sync/webmail/runtime.svelte';
import { TasksActionCoordinator } from '$lib/tasks/actionCoordinator.svelte';
import TasksPage from './tasks/+page.svelte';

function createControlledPromise() {
	let resolve!: (value: any) => void;
	let reject!: (reason?: unknown) => void;
	const promise = new Promise<any>((res, rej) => { resolve = res; reject = rej; });
	return { promise, resolve, reject };
}

function taskSetUpdates() {
	return vi.mocked(globalThis.fetch).mock.calls.flatMap(([, init]) => {
		const raw = init?.body;
		if (typeof raw !== 'string') return [];
		const body = JSON.parse(raw) as { methodCalls?: Array<[string, { update?: Record<string, unknown> }, string]> };
		return (body.methodCalls ?? [])
			.filter(([name]) => name === 'Task/set')
			.map(([, args]) => args.update)
			.filter(Boolean);
	});
}

describe('Tasks Page - Loading States', () => {
	let saveCtrl = createControlledPromise();
	let deleteCtrl = createControlledPromise();
	let saveCalls = 0;
	let deleteCalls = 0;

	function resetCtrls() {
		saveCtrl = createControlledPromise();
		deleteCtrl = createControlledPromise();
		saveCalls = 0;
		deleteCalls = 0;
	}

	function setupFetch(tasksList: any[] = [], interceptSave = true, interceptDelete = true, queryIds?: () => Promise<string[]>) {
		vi.stubGlobal('fetch', vi.fn(async (_input: any, _init?: any) => {
			const url = typeof _input === 'string' ? _input : _input.toString();

			// Handle /.well-known/jmap (session discovery)
			if (url.includes('/.well-known/jmap')) {
				return {
					ok: true, status: 200,
					json: async () => ({ apiUrl: '/jmap', downloadUrl: '/blobs', uploadUrl: '/blobs', eventSourceUrl: '', username: 'alice@test.local', primaryAccounts: { 'urn:ietf:params:jmap:mail': 'a1' }, accounts: { a1: { name: 'alice@test.local' } } }),
					text: async () => '',
				};
			}

			const body = _init?.body ? JSON.parse(_init.body as string) : {};
			const methodCalls = body.methodCalls || [];

			// Intercept Task/set
			const taskSetCall = methodCalls.find((mc: string[]) => mc[0] === 'Task/set');
			if (taskSetCall) {
				const [, args] = taskSetCall;
				const hasDestroy = args && args.destroy && (Array.isArray(args.destroy) && args.destroy.length > 0);
				if (hasDestroy && interceptDelete) {
					deleteCalls++;
					return deleteCtrl.promise;
				}
				if (!hasDestroy && interceptSave) {
					saveCalls++;
					return saveCtrl.promise;
				}
				// Fallback: return success immediately
				const responses = [['Task/set', { created: {}, updated: {}, destroyed: [] }, '0']];
				return Response.json({ methodResponses: responses });
			}

			// Build response for known method calls
			const responses: any[] = [];
			for (const mc of methodCalls) {
				const [name, _args, callId] = mc;
				if (name === 'Task/query') {
					const ids = queryIds ? await queryIds() : tasksList.map((t: any) => t.id);
					responses.push([name, { ids, total: ids.length, position: ids.length }, callId]);
				} else if (name === 'Task/get') {
					responses.push([name, { list: tasksList, state: 's1' }, callId]);
				} else if (name === 'TaskList/get') {
					responses.push([name, { lists: [] }, callId]);
				} else if (name === 'Session') {
					responses.push([name, {
						accounts: { a1: { name: 'alice@test.local', isPrimary: true } },
						primaryAccounts: { 'urn:ietf:params:jmap:mail': 'a1' },
						capabilities: { 'urn:ietf:params:jmap:core': {} }
					}, callId]);
				} else {
					responses.push([name, {}, callId]);
				}
			}
			return Response.json({ methodResponses: responses });
		}));
	}

	beforeEach(() => {
		resetStores();
		resetTaskLists();
		resetCtrls();
		clearToasts();
		tasks.set([]);
		viewMode.set('list');
		searchText.set('');
		statusFilter.set(null);
	});

	afterEach(() => {
		vi.unstubAllGlobals();
	});

	it('mounts tasks page without crashing', async () => {
		setupFetch([]);
		const { container } = await renderAsUser(TasksPage);
		expect(container).toBeTruthy();
	});

	it.each(['empty result', 'error'])('closes a confirmed create and preserves a synced card and newer draft after a stale %s', async (outcome) => {
		// Observe the real post-save refresh so the final assertions run after its error handling.
		const create = vi.spyOn(TasksActionCoordinator.prototype, 'create');
		onTestFinished(() => { create.mockRestore(); });
		const created = { id: '42', title: 'Slow lock', status: 'needs-action', priority: 0 };
		const rows: typeof created[] = [];
		const held = Promise.withResolvers<void>();
		let reads = 0;
		setupFetch(rows, true, true, async () => {
			if (++reads !== 2) return rows.map((row) => row.id);
			await held.promise;
			if (outcome === 'error') throw new Error('Superseded Task/query failed');
			return [];
		});
		viewMode.set('kanban');
		const { container } = await renderAsUser(TasksPage);
		await waitFor(() => expect(reads).toBe(1));
		await screen.findByText('No tasks. Create your first task.');
		await fireEvent.click(screen.getByRole('button', { name: 'New task' }));
		const title = screen.getByLabelText('Title');
		await fireEvent.input(title, { target: { value: created.title } });
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		await waitFor(() => expect(saveCalls).toBe(1));
		expect(screen.getByRole('button', { name: 'Saving...' })).toBeDisabled();
		await fireEvent.submit(title.closest('form')!);
		rows.push(created);
		saveCtrl.resolve(Response.json({ methodResponses: [['Task/set', { created: { k1: { id: created.id } } }, '0']] }));
		try {
			await waitFor(() => expect(reads).toBe(2));
			const sync = getWebmailSyncCoordinator('member');
			sync.handleReconnect();
			await sync.flush();
			const cardTitle = await screen.findByRole('heading', { name: created.title });
			await waitFor(() => expect(screen.queryByRole('dialog', { name: 'New task' })).toBeNull());
			expect(container.querySelectorAll('.task-card')).toHaveLength(1);
			expect(saveCalls).toBe(1);
			expect(reads).toBe(3);
			// A new editor can already own this card while the older read is pending.
			await fireEvent.click(within(cardTitle).getByRole('button', { name: 'View task — ' + created.title }));
			await fireEvent.click(screen.getByRole('button', { name: 'Edit' }));
			await fireEvent.input(screen.getByLabelText('Title'), { target: { value: 'Newer draft' } });
		} finally {
			held.resolve();
		}
		expect(create).toHaveBeenCalledTimes(1);
		const saved = await create.mock.results[0].value;
		await expect(saved.refresh).resolves.toBeUndefined();
		await settled();
		expect(container.querySelectorAll('.task-card')).toHaveLength(1);
		expect(screen.getByRole('heading', { name: created.title })).toBeInTheDocument();
		expect(screen.getByRole('dialog', { name: 'Edit task' })).toBeInTheDocument();
		expect(screen.getByLabelText('Title')).toHaveValue('Newer draft');
		expect(screen.queryByRole('alert')).toBeNull();
		expect(reads).toBe(3);
		expect(saveCalls).toBe(1);
	});

	it('disables Save button and shows loading text during task save', async () => {
		setupFetch([]);
		await renderAsUser(TasksPage);

		// Open create modal
		await waitFor(() => {
			expect(screen.getByText('New task')).toBeTruthy();
		});
		await fireEvent.click(screen.getByText('New task').closest('button')!);

		// Save button starts enabled (validation happens on submit)
		await waitFor(() => {
			expect(screen.getByText('Save')).toBeTruthy();
		});
		const saveBtn = screen.getByText('Save').closest('button')!;

		// Set title so validation passes
		const titleInput = screen.getByLabelText('Title') as HTMLInputElement;
		titleInput.value = 'Test Task';
		await fireEvent.input(titleInput);

		// Click Save — button should show 'Saving...' and become disabled
		await fireEvent.click(saveBtn);

		// Should show 'Saving...' and be disabled during save
		await waitFor(() => {
			expect(saveBtn.textContent).toContain('Saving...');
		});
		expect(saveBtn.disabled).toBe(true);

		// Resolve save
		saveCtrl.resolve({
			ok: true, status: 200,
			json: async () => ({ methodResponses: [[
				'Task/set', { created: { k1: { id: '11' } }, updated: {}, destroyed: [] }, '0'
			]] }),
			text: async () => '',
		});

		// After save completes, modal closes
		await waitFor(() => {
			expect(screen.queryByText('Save')).toBeFalsy();
		});
	});

	it('shows tasks when store has data', async () => {
		const mockTask = { id: '11', title: 'Task to delete', status: 'needs-action' as const, priority: 0 };
		// Pre-populate the store and set up fetch for onMount calls
		tasks.set([mockTask as any]);
		setupFetch([mockTask]);

		await renderAsUser(TasksPage);

		// Task should be visible
		await waitFor(() => {
			expect(screen.getByText('Task to delete')).toBeTruthy();
		});
	});

	it('keeps native task rows and keyboard activation on their own detail buttons', async () => {
		const mockTask = { id: '11', title: 'Keyboard Task', status: 'needs-action' as const, priority: 0 };
		tasks.set([mockTask as any]);
		setupFetch([mockTask]);
		viewMode.set('list');

		await renderAsUser(TasksPage);

		await waitFor(() => {
			expect(screen.getByText('Keyboard Task')).toBeTruthy();
		});

		const row = screen.getByRole('row', { name: /Keyboard Task/ });
		expect(row).not.toHaveAttribute('role');
		expect(row).not.toHaveAttribute('tabindex');
		const trigger = within(row).getByRole('button', { name: 'View task — Keyboard Task' });
		expect(trigger.tagName).toBe('BUTTON');
		trigger.focus();
		expect(trigger).toHaveFocus();
		const space = new KeyboardEvent('keydown', { key: ' ', code: 'Space', bubbles: true, cancelable: true });
		await fireEvent(trigger, space);
		expect(space.defaultPrevented).toBe(false);
		// jsdom requires the native activation click after keyup.
		await fireEvent.keyUp(trigger, { key: ' ', code: 'Space' });
		await fireEvent.click(trigger);
		await waitFor(() => {
			// Detail dialog renders the Edit action button.
			expect(screen.getByText('Edit')).toBeTruthy();
		});
	});

	it('deletes a task after explicit in-app confirmation without native confirm() (act-then-undo)', async () => {
		const mockTask = { id: '11', title: 'Task to delete', status: 'needs-action' as const, priority: 0 };
		tasks.set([mockTask]);
		setupFetch([mockTask]);
		// confirm() must NOT be used for reversible actions (AGENTS.md voice rule).
		// Stub it to throw so any accidental usage fails the test loudly.
		const confirmMock = vi.fn(() => { throw new Error('confirm() must not be called'); });
		vi.stubGlobal('confirm', confirmMock);

		await renderAsUser(TasksPage);

		await waitFor(() => {
			expect(screen.getByText('Task to delete')).toBeTruthy();
		});

		// Find the per-task delete button by its title-scoped accessible name.
		const deleteBtn = screen.getByRole('button', { name: 'Delete task — Task to delete' });
		expect(deleteBtn).toBeTruthy();

		await fireEvent.click(deleteBtn);

		// Explicit in-app confirmation is required before any Task/set destroy request.
		expect(confirmMock).not.toHaveBeenCalled();
		expect(deleteCalls).toBe(0);
		const confirmDialog = screen.getByRole('dialog', { name: 'Delete task — Task to delete' });
		await fireEvent.click(within(confirmDialog).getByRole('button', { name: 'Delete' }));
		expect(confirmMock).not.toHaveBeenCalled();
		await waitFor(() => {
			expect(deleteCalls).toBe(1);
		});

		// Resolve delete
		deleteCtrl.resolve({
			ok: true, status: 200,
			json: async () => ({ methodResponses: [[
				'Task/set', { destroyed: ['11'] }, '0'
			]] }),
			text: async () => '',
		});

		// Destructive Task/delete cannot restore identity, children, or activity;
		// the UI therefore offers an honest copy restoration rather than "Undo".
		await waitFor(() => {
			expect(toasts.some((t) => t.actionLabel === 'Restore copy')).toBe(true);
		});
	});

	it('unlocks another delete after a real store publication removes the uncertain task', async () => {
		const first = { id: '11', title: 'Task to check', status: 'needs-action' as const, priority: 0 };
		const second = { id: '12', title: 'Other task', status: 'needs-action' as const, priority: 0 };
		const rows = [first, second];
		setupFetch(rows);
		vi.stubGlobal('confirm', vi.fn(() => { throw new Error('confirm() must not be called'); }));
		await renderAsUser(TasksPage);
		await screen.findByText(first.title);

		await fireEvent.click(screen.getByRole('button', { name: 'Delete task — ' + first.title }));
		const confirm = screen.getByRole('dialog', { name: 'Delete task — ' + first.title });
		const firstDelete = deleteCtrl;
		await fireEvent.click(within(confirm).getByRole('button', { name: 'Delete' }));
		await waitFor(() => expect(deleteCalls).toBe(1));
		firstDelete.reject(new Error('synthetic delete response loss'));
		expect(await within(confirm).findByRole('alert')).toBeVisible();
		expect(within(confirm).getByRole('button', { name: 'Delete' })).toBeDisabled();

		// The explicit check publishes a real, current list without the task:
		// the store removes it, the dialog closes, and another task stays deletable.
		rows.splice(rows.indexOf(first), 1);
		await fireEvent.click(within(confirm).getByRole('button', { name: 'Refresh list' }));
		await waitFor(() => expect(get(tasks).map((task) => task.id)).toEqual(['12']));
		await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Delete task — ' + first.title })).toBeNull());
		expect(deleteCalls).toBe(1);

		deleteCtrl = createControlledPromise();
		await fireEvent.click(screen.getByRole('button', { name: 'Delete task — ' + second.title }));
		const secondConfirm = screen.getByRole('dialog', { name: 'Delete task — ' + second.title });
		await fireEvent.click(within(secondConfirm).getByRole('button', { name: 'Delete' }));
		await waitFor(() => expect(deleteCalls).toBe(2));
		deleteCtrl.resolve(Response.json({ methodResponses: [['Task/set', { destroyed: ['12'] }, '0']] }));
		await waitFor(() => expect(toasts.some((t) => t.actionLabel === 'Restore copy')).toBe(true));
	});

	it('unlocks another shared-list delete after a real list publication removes the uncertain task', async () => {
		const list = { id: 'team-901', name: 'Team Board 901', role: 'owner', color: null, openCount: 2, members: [] };
		const rows = [
			{ id: '11', title: 'Shared task to check', status: 'needs-action' as const, priority: 0, listId: list.id },
			{ id: '12', title: 'Other shared task', status: 'needs-action' as const, priority: 0, listId: list.id }
		];
		let deleteCalls = 0;
		const lostDelete = createControlledPromise();
		vi.stubGlobal('fetch', vi.fn(async (input: any, init?: any) => {
			const url = typeof input === 'string' ? input : input.toString();
			if (url.includes('/.well-known/jmap')) {
				return {
					ok: true, status: 200,
					json: async () => ({
						apiUrl: '/jmap', downloadUrl: '/blobs', uploadUrl: '/blobs', eventSourceUrl: '',
						username: 'alice@test.local',
						primaryAccounts: { 'urn:ietf:params:jmap:mail': 'a1' },
						accounts: { a1: { name: 'alice@test.local' } }
					}),
					text: async () => ''
				};
			}
			const body = init?.body ? JSON.parse(init.body as string) : {};
			const responses: any[] = [];
			for (const [name, args, callId] of body.methodCalls || []) {
				if (name === 'Task/query') {
					responses.push([name, { ids: [], total: 0, position: 0 }, callId]);
				} else if (name === 'Task/get') {
					responses.push([name, { list: [], state: 's1' }, callId]);
				} else if (name === 'TaskList/get') {
					responses.push([name, { lists: [list] }, callId]);
				} else if (name === 'TaskList/tasks') {
					responses.push([name, { listId: args.listId, state: 's1', list: rows }, callId]);
				} else if (name === 'TaskList/taskSet' && args.destroy) {
					deleteCalls++;
					if (deleteCalls === 1) return lostDelete.promise;
					responses.push([name, { listId: args.listId, destroyed: args.destroy }, callId]);
				} else {
					responses.push([name, {}, callId]);
				}
			}
			return Response.json({ methodResponses: responses });
		}));
		await renderAsUser(TasksPage);
		const sidebar = document.querySelector<HTMLElement>('[data-pim-shell] aside.pim-sidebar');
		if (!sidebar) throw new Error('Expected PimShell sidebar');
		await fireEvent.click(await within(sidebar).findByText(list.name));
		await screen.findByText(rows[0].title);
		const firstTitle = rows[0].title;

		await fireEvent.click(screen.getByRole('button', { name: 'Delete task — ' + firstTitle }));
		const confirm = screen.getByRole('dialog', { name: 'Delete task — ' + firstTitle });
		await fireEvent.click(within(confirm).getByRole('button', { name: 'Delete' }));
		await waitFor(() => expect(deleteCalls).toBe(1));
		lostDelete.reject(new Error('synthetic shared delete response loss'));
		expect(await within(confirm).findByRole('alert')).toBeVisible();
		expect(within(confirm).getByRole('button', { name: 'Delete' })).toBeDisabled();

		// The explicit check publishes a real shared-list read without the task:
		// the store removes it, the dialog closes, and another task stays deletable.
		rows.splice(0, 1);
		await fireEvent.click(within(confirm).getByRole('button', { name: 'Refresh list' }));
		await waitFor(() => expect(get(listTasks).map((task) => task.id)).toEqual(['12']));
		await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Delete task — ' + firstTitle })).toBeNull());
		expect(deleteCalls).toBe(1);

		await fireEvent.click(screen.getByRole('button', { name: 'Delete task — Other shared task' }));
		const secondConfirm = screen.getByRole('dialog', { name: 'Delete task — Other shared task' });
		await fireEvent.click(within(secondConfirm).getByRole('button', { name: 'Delete' }));
		await waitFor(() => expect(deleteCalls).toBe(2));
		await waitFor(() => expect(toasts.some((t) => t.actionLabel === 'Restore copy')).toBe(true));
	});

	it('prevents double submit on Save button', async () => {
		setupFetch([]);
		await renderAsUser(TasksPage);

		await waitFor(() => {
			expect(screen.getByText('New task')).toBeTruthy();
		});
		await fireEvent.click(screen.getByText('New task').closest('button')!);

		await waitFor(() => {
			expect(screen.getByText('Save')).toBeTruthy();
		});
		const titleInput = screen.getByLabelText('Title') as HTMLInputElement;
		titleInput.value = 'Test';
		await fireEvent.input(titleInput);

		const saveBtn = screen.getByText('Save').closest('button')!;
		await waitFor(() => {
			expect(saveBtn.disabled).toBe(false);
		});

		void fireEvent.click(saveBtn);
		// The guard (saving=true) should prevent second click from starting a new request
		void fireEvent.click(saveBtn);

		// saveCalls is incremented synchronously inside the fetch stub before the promise
		await waitFor(() => {
			expect(saveCalls).toBe(1);
		});

		saveCtrl.resolve({
			ok: true, status: 200,
			json: async () => ({ methodResponses: [['Task/set', { created: { k1: { id: '11' } } }, '0']] }),
			text: async () => '',
		});
	});
});
