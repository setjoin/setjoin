import { describe, it, expect, vi, beforeEach, afterEach, onTestFinished } from 'vitest';
import { settled } from 'svelte';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { screen, fireEvent, waitFor, within } from '@testing-library/svelte/svelte5';
import { tasks, viewMode, searchText, statusFilter } from '$lib/stores/tasks';
import { toasts, clearToasts } from '$lib/components/ui';
import { setLocale } from '$lib/i18n';
import { getWebmailSyncCoordinator } from '$lib/sync/webmail/runtime.svelte';
import { TasksActionCoordinator } from '$lib/tasks/actionCoordinator.svelte';
import TasksPage from './tasks/+page.svelte';

function createControlledPromise() {
	let resolve!: (value: any) => void;
	const promise = new Promise<any>((res) => { resolve = res; });
	return { promise, resolve };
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
				return { ok: true, status: 200, json: async () => ({ methodResponses: responses }), text: async () => '' };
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
			return { ok: true, status: 200, json: async () => ({ methodResponses: responses }), text: async () => '' };
		}));
	}

	beforeEach(() => {
		resetStores();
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
		const created = { id: 't42', title: 'Slow lock', status: 'needs-action', priority: 0 };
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
			await fireEvent.click(cardTitle);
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
				'Task/set', { created: { k1: { id: 't1' } }, updated: {}, destroyed: [] }, '0'
			]] }),
			text: async () => '',
		});

		// After save completes, modal closes
		await waitFor(() => {
			expect(screen.queryByText('Save')).toBeFalsy();
		});
	});

	it('shows tasks when store has data', async () => {
		const mockTask = { id: 't1', title: 'Task to delete', status: 'needs-action' as const, priority: 0 };
		// Pre-populate the store and set up fetch for onMount calls
		tasks.set([mockTask as any]);
		setupFetch([mockTask]);

		await renderAsUser(TasksPage);

		// Task should be visible
		await waitFor(() => {
			expect(screen.getByText('Task to delete')).toBeTruthy();
		});
	});

	it('list rows keep plain row semantics and open details from a semantic title button', async () => {
		const mockTask = { id: 't1', title: 'Keyboard Task', status: 'needs-action' as const, priority: 0 };
		tasks.set([mockTask as any]);
		setupFetch([mockTask]);
		viewMode.set('list');

		await renderAsUser(TasksPage);

		await waitFor(() => {
			expect(screen.getByText('Keyboard Task')).toBeTruthy();
		});

		const row = document.querySelector('tr.list-row') as HTMLElement;
		expect(row).toBeTruthy();
		expect(row.getAttribute('role')).toBeNull();
		expect(row.hasAttribute('tabindex')).toBe(false);

		const openButton = within(row).getByRole('button', { name: 'Keyboard Task' });
		expect(openButton.tagName).toBe('BUTTON');
		expect(openButton.getAttribute('type')).toBe('button');
		expect(openButton.closest('[role="button"]')).toBeNull();

		await fireEvent.click(openButton);
		await waitFor(() => {
			// Detail dialog renders the Edit action button.
			expect(screen.getByText('Edit')).toBeTruthy();
		});
	});

	it('exposes the task list as a named scroll region with localized selection and action columns', async () => {
		const mockTask = { id: 't1', title: 'Keyboard Task', status: 'needs-action' as const, priority: 0 };
		tasks.set([mockTask as any]);
		setupFetch([mockTask]);
		viewMode.set('list');

		await renderAsUser(TasksPage);
		await waitFor(() => expect(screen.getByText('Keyboard Task')).toBeTruthy());

		const region = screen.getByRole('region', { name: 'Task list' });
		expect(region).toHaveAttribute('tabindex', '0');
		expect(within(region).getByRole('columnheader', { name: 'Done' })).toBeInTheDocument();
		expect(within(region).getByRole('columnheader', { name: 'Task' })).toBeInTheDocument();
		expect(within(region).getByRole('columnheader', { name: 'Status' })).toBeInTheDocument();
		expect(within(region).getByRole('columnheader', { name: 'Actions' })).toBeInTheDocument();
		expect(within(region).getByRole('checkbox', { name: 'Mark task done — Keyboard Task' })).toBeInTheDocument();
		expect(within(region).getByRole('button', { name: 'Edit task' })).toBeInTheDocument();
		expect(within(region).getByRole('button', { name: 'Delete task' })).toBeInTheDocument();
	});

	it('localizes the task list region, selection, and action names in zh', async () => {
		setLocale('zh');
		try {
			const mockTask = { id: 't1', title: 'Keyboard Task', status: 'needs-action' as const, priority: 0 };
			tasks.set([mockTask as any]);
			setupFetch([mockTask]);
			viewMode.set('list');

			await renderAsUser(TasksPage);
			await waitFor(() => expect(screen.getByText('Keyboard Task')).toBeTruthy());

			const region = screen.getByRole('region', { name: '任务列表' });
			expect(within(region).getByRole('columnheader', { name: '完成' })).toBeInTheDocument();
			expect(within(region).getByRole('columnheader', { name: '任务' })).toBeInTheDocument();
			expect(within(region).getByRole('columnheader', { name: '状态' })).toBeInTheDocument();
			expect(within(region).getByRole('columnheader', { name: '操作' })).toBeInTheDocument();
			expect(within(region).getByRole('checkbox', { name: '完成任务 — Keyboard Task' })).toBeInTheDocument();
			expect(within(region).getByRole('button', { name: '编辑任务' })).toBeInTheDocument();
			expect(within(region).getByRole('button', { name: '删除任务' })).toBeInTheDocument();
		} finally {
			setLocale('en');
		}
	});

	it('localizes the task list region, selection, and action names in de', async () => {
		setLocale('de');
		try {
			const mockTask = { id: 't1', title: 'Keyboard Task', status: 'needs-action' as const, priority: 0 };
			tasks.set([mockTask as any]);
			setupFetch([mockTask]);
			viewMode.set('list');

			await renderAsUser(TasksPage);
			await waitFor(() => expect(screen.getByText('Keyboard Task')).toBeTruthy());

			const region = screen.getByRole('region', { name: 'Aufgabenliste' });
			expect(within(region).getByRole('columnheader', { name: 'Erledigt' })).toBeInTheDocument();
			expect(within(region).getByRole('columnheader', { name: 'Aufgabe' })).toBeInTheDocument();
			expect(within(region).getByRole('columnheader', { name: 'Status' })).toBeInTheDocument();
			expect(within(region).getByRole('columnheader', { name: 'Aktionen' })).toBeInTheDocument();
			expect(within(region).getByRole('checkbox', { name: 'Aufgabe abschließen — Keyboard Task' })).toBeInTheDocument();
			expect(within(region).getByRole('button', { name: 'Aufgabe bearbeiten' })).toBeInTheDocument();
			expect(within(region).getByRole('button', { name: 'Aufgabe löschen' })).toBeInTheDocument();
		} finally {
			setLocale('en');
		}
	});

	it.each([
		['en', 'Reopen task — Completed Task'],
		['zh', '重新打开任务 — Completed Task'],
		['de', 'Aufgabe wieder öffnen — Completed Task'],
	] as const)('labels completed row checkboxes with tasks.board.reopenTask in %s', async (lang, label) => {
		setLocale(lang);
		try {
			const mockTask = { id: 't2', title: 'Completed Task', status: 'completed' as const, priority: 0 };
			tasks.set([mockTask as any]);
			setupFetch([mockTask]);
			viewMode.set('list');

			await renderAsUser(TasksPage);
			await waitFor(() => expect(screen.getByText('Completed Task')).toBeTruthy());
			expect(screen.getByRole('checkbox', { name: label })).toBeInTheDocument();
		} finally {
			setLocale('en');
		}
	});

	it('clicking the check target moves status without opening the detail modal', async () => {
		const mockTask = { id: 't1', title: 'Target Task', status: 'needs-action' as const, priority: 0 };
		tasks.set([mockTask as any]);
		setupFetch([mockTask], false, false);
		viewMode.set('list');

		await renderAsUser(TasksPage);
		await waitFor(() => expect(screen.getByText('Target Task')).toBeTruthy());

		const checkbox = screen.getByRole('checkbox', { name: 'Mark task done — Target Task' }) as HTMLInputElement;
		const label = checkbox.closest('label.check-target') as HTMLLabelElement;
		expect(label).toBeTruthy();
		expect(label.htmlFor).toBe(checkbox.id);
		expect(checkbox.id).toBeTruthy();

		await fireEvent.click(label);
		await waitFor(() => expect(taskSetUpdates()).toContainEqual({ t1: { status: 'completed' } }));
		expect(screen.queryByRole('dialog')).toBeNull();
	});

	it('keeps row checkbox and action buttons independent of the title button activation', async () => {
		const mockTask = { id: 't1', title: 'Keyboard Task', status: 'needs-action' as const, priority: 0 };
		tasks.set([mockTask as any]);
		setupFetch([mockTask], false, false);
		viewMode.set('list');

		await renderAsUser(TasksPage);
		await waitFor(() => expect(screen.getByText('Keyboard Task')).toBeTruthy());

		const row = document.querySelector('tr.list-row') as HTMLElement;
		const checkbox = screen.getByRole('checkbox', { name: 'Mark task done — Keyboard Task' });
		const edit = screen.getByRole('button', { name: 'Edit task' });
		const del = screen.getByRole('button', { name: 'Delete task' });

		for (const [control, key] of [
			[checkbox, ' '],
			[checkbox, 'Enter'],
			[edit, 'Enter'],
			[edit, ' '],
			[del, 'Enter'],
			[del, ' '],
		] as const) {
			control.focus();
			await fireEvent.keyDown(control, { key });
			expect(screen.queryByRole('dialog')).toBeNull();
		}

		await fireEvent.click(within(row).getByRole('button', { name: 'Keyboard Task' }));
		await waitFor(() => expect(screen.getByRole('dialog')).toBeInTheDocument());
	});

	it('keeps kanban card keyboard activation on the card itself', async () => {
		const mockTask = { id: 't1', title: 'Card Task', status: 'needs-action' as const, priority: 0 };
		tasks.set([mockTask as any]);
		setupFetch([mockTask], false, false);
		viewMode.set('kanban');

		const { container } = await renderAsUser(TasksPage);
		await waitFor(() => expect(screen.getByText('Card Task')).toBeTruthy());

		const card = container.querySelector('.task-card') as HTMLElement;
		expect(card).toBeTruthy();
		const start = within(card).getByRole('button', { name: 'Start' });
		start.focus();
		await fireEvent.keyDown(start, { key: 'Enter' });
		expect(screen.queryByRole('dialog')).toBeNull();

		card.focus();
		await fireEvent.keyDown(card, { key: ' ' });
		await waitFor(() => expect(screen.getByRole('dialog')).toBeInTheDocument());
	});

	it('deletes a task directly without a confirm() dialog (act-then-undo)', async () => {
		const mockTask = { id: 't1', title: 'Task to delete', status: 'needs-action' as const, priority: 0 };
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

		// Find delete button by aria-label (restyled uses the Trash2 Lucide icon, not an emoji)
		const deleteBtn = document.querySelector('button[aria-label="Delete task"]') as HTMLButtonElement;
		expect(deleteBtn).toBeTruthy();

		await fireEvent.click(deleteBtn);

		// No confirm dialog — the delete request fires immediately.
		expect(confirmMock).not.toHaveBeenCalled();
		await waitFor(() => {
			expect(deleteCalls).toBe(1);
		});

		// Resolve delete
		deleteCtrl.resolve({
			ok: true, status: 200,
			json: async () => ({ methodResponses: [[
				'Task/set', { destroyed: ['t1'] }, '0'
			]] }),
			text: async () => '',
		});

		// Destructive Task/delete cannot restore identity, children, or activity;
		// the UI therefore offers an honest copy restoration rather than "Undo".
		await waitFor(() => {
			expect(toasts.some((t) => t.actionLabel === 'Restore copy')).toBe(true);
		});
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
			json: async () => ({ methodResponses: [['Task/set', { created: { k1: { id: 't1' } } }, '0']] }),
			text: async () => '',
		});
	});
});
