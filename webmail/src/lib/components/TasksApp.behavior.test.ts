import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { settled } from 'svelte';
import { setLocale } from '$lib/i18n';
import { getWebmailSyncCoordinator, resetWebmailSyncRuntimeForTests } from '$lib/sync/webmail/runtime.svelte';
import TasksApp from './TasksApp.svelte';

const h = vi.hoisted(() => {
	function store<T>(initial: T) {
		let value = initial;
		const subscribers = new Set<(next: T) => void>();
		return {
			subscribe(callback: (next: T) => void) { subscribers.add(callback); callback(value); return () => subscribers.delete(callback); },
			set(next: T) { value = next; for (const callback of subscribers) callback(next); },
			update(callback: (current: T) => T) { this.set(callback(value)); },
			get value() { return value; },
		};
	}
	return {
		tasks: store<unknown[]>([]), viewMode: store('list'), searchText: store(''), statusFilter: store<string | null>(null),
		taskLists: store<unknown[]>([]), activeView: store<unknown>({ kind: 'personal' }), assignedTasks: store<unknown[]>([]), listTasks: store<unknown[]>([]), listLoadError: store<{ listId: string | null; cause: unknown } | null>(null), listViewLoading: store(false),
		loadSession: vi.fn(), loadTasks: vi.fn(), createTask: vi.fn(), updateTask: vi.fn(), deleteTask: vi.fn(),
		galSearch: vi.fn(), taskActivityList: vi.fn(), taskCommentCreate: vi.fn(), goto: vi.fn(), showToast: vi.fn(),
		loadLists: vi.fn(), setActiveView: vi.fn(), createTaskList: vi.fn(), renameTaskList: vi.fn(), deleteTaskList: vi.fn(),
		createListTask: vi.fn(), updateListTask: vi.fn(), deleteListTask: vi.fn(), refreshListTaskTarget: vi.fn(),
		setAssignedStatus: vi.fn(), onTaskListPush: vi.fn(),
	};
});

vi.mock('$lib/stores/tasks', async () => {
	const { t } = await vi.importActual<typeof import('$lib/i18n')>('$lib/i18n');
	return {
		reset: () => { h.tasks.set([]); h.searchText.set(''); h.statusFilter.set(null); },
		isTaskAccessLoss: (error: { status?: number }) => error.status === 401 || error.status === 403,
		tasks: h.tasks, viewMode: h.viewMode, searchText: h.searchText, statusFilter: h.statusFilter,
		loadTasks: h.loadTasks, createTask: h.createTask, updateTask: h.updateTask, deleteTask: h.deleteTask,
		groupByStatus: (tasks: Array<{ status: string }>) => Object.groupBy(tasks, (task) => task.status),
		priorityLabel: (priority: number) => priority === 9 ? t('tasks.board.priorityHigh')
			: priority === 5 ? t('tasks.board.priorityMedium')
				: priority === 1 ? t('tasks.board.priorityLow') : t('tasks.board.priorityNone'),
		priorityColor: () => 'var(--text-primary)',
		statusLabel: (status: string) => ({
			'needs-action': t('tasks.board.needsAction'),
			'in-progress': t('tasks.board.inProgress'),
			completed: t('tasks.board.completed'),
			cancelled: t('tasks.board.cancelled'),
		})[status] ?? status,
		formatDateShort: (date?: string) => date ? 'Jul 30' : '',
		isOverdue: () => false,
		computeReorderSortOrder: (before?: number, after?: number) => ((before ?? 0) + (after ?? 2)) / 2,
	};
});

vi.mock('$lib/stores/taskLists', () => ({
	reset: () => {
		h.taskLists.set([]); h.assignedTasks.set([]); h.listTasks.set([]);
		h.activeView.set({ kind: 'personal' }); h.listLoadError.set(null);
	},
	taskLists: h.taskLists, activeView: h.activeView, assignedTasks: h.assignedTasks, listTasks: h.listTasks, listLoadError: h.listLoadError, listViewLoading: h.listViewLoading,
	loadLists: h.loadLists, setActiveView: h.setActiveView, createTaskList: h.createTaskList, renameTaskList: h.renameTaskList,
	deleteTaskList: h.deleteTaskList, createListTask: h.createListTask, updateListTask: h.updateListTask,
	deleteListTask: h.deleteListTask, refreshListTaskTarget: h.refreshListTaskTarget,
	setAssignedStatus: h.setAssignedStatus, onTaskListPush: h.onTaskListPush, revokeTaskMailLinks: vi.fn(),
}));

vi.mock('$lib/jmap/client', () => ({
	resetJmapAuthContext: vi.fn(),
	loadSession: h.loadSession, galSearch: h.galSearch, taskActivityList: h.taskActivityList, taskCommentCreate: h.taskCommentCreate,
}));
vi.mock('$app/navigation', () => ({ goto: h.goto }));
vi.mock('$lib/components/ui', async () => ({ ...(await vi.importActual<typeof import('$lib/components/ui')>('$lib/components/ui')), showToast: h.showToast }));

const parent = {
	id: '11', title: 'Prepare launch', description: 'Coordinate the release checklist', status: 'needs-action', priority: 9,
	dueAt: '2026-07-30T09:00:00Z', sortOrder: 10, assigneeEmail: 'alice@example.test', assigneeName: 'Alice',
	recurrenceRule: 'FREQ=WEEKLY', linkedMessageId: 'm-7', categories: ['release'], checklist: [{ id: 'c1', text: 'Verify backup', done: true }],
};
const child = { id: '12', title: 'Notify support', status: 'completed', priority: 1, sortOrder: 20, parentId: '11', checklist: [] };

describe('TasksApp behavior', () => {
	beforeEach(() => {
		h.tasks.set([parent, child]); h.viewMode.set('list'); h.searchText.set(''); h.statusFilter.set(null);
		h.taskLists.set([]); h.activeView.set({ kind: 'personal' }); h.assignedTasks.set([]); h.listTasks.set([]); h.listLoadError.set(null); h.listViewLoading.set(false);
		for (const mock of Object.values(h)) if (typeof mock === 'function' && 'mockReset' in mock) (mock as ReturnType<typeof vi.fn>).mockReset();
		h.loadSession.mockResolvedValue({ capabilities: {} }); h.loadTasks.mockResolvedValue(true); h.createTask.mockResolvedValue('13');
		h.updateTask.mockResolvedValue(undefined); h.deleteTask.mockResolvedValue(undefined); h.galSearch.mockResolvedValue([]);
		h.refreshListTaskTarget.mockResolvedValue(undefined);
		h.taskActivityList.mockResolvedValue([]); h.taskCommentCreate.mockResolvedValue(undefined);
	});

	it('creates a validated task with category and checklist data', async () => {
		render(TasksApp);
		await vi.waitFor(() => expect(h.loadTasks).toHaveBeenCalled());
		await fireEvent.click(screen.getByRole('button', { name: 'New task' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		expect(screen.getByText('Title is required')).toBeTruthy();
		await fireEvent.input(screen.getByLabelText('Title'), { target: { value: 'Ship C3' } });
		await fireEvent.input(screen.getByLabelText('Description'), { target: { value: 'Exercise the core journey' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Add category' }));
		await fireEvent.input(screen.getByPlaceholderText('Category'), { target: { value: 'quality' } });
		await fireEvent.input(screen.getByPlaceholderText('Add an item'), { target: { value: 'Run tests' } });
		await fireEvent.click(screen.getByRole('button', { name: '+' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		await vi.waitFor(() => expect(h.createTask).toHaveBeenCalledWith(expect.objectContaining({
			title: 'Ship C3', description: 'Exercise the core journey', categories: ['quality'],
			checklist: [expect.objectContaining({ text: 'Run tests', done: false })], assigneeEmail: '', recurrenceRule: '',
		})));
	});

	it.each([
		['en', 'Edit task — Prepare launch', 'Delete task — Prepare launch'],
		['de', 'Aufgabe bearbeiten — Prepare launch', 'Aufgabe löschen — Prepare launch'],
		['zh', '编辑任务 — Prepare launch', '删除任务 — Prepare launch'],
	] as const)('localizes task-table row edit and delete action names in %s', async (language, editLabel, deleteLabel) => {
		setLocale(language);
		try {
			render(TasksApp);
			await vi.waitFor(() => expect(screen.getByText('Prepare launch')).toBeTruthy());
			const row = screen.getByText('Prepare launch').closest('tr');
			expect(row).toBeTruthy();
			expect(within(row!).getByRole('button', { name: editLabel })).toBeInTheDocument();
			expect(within(row!).getByRole('button', { name: deleteLabel })).toBeInTheDocument();
			if (language !== 'en') {
				expect(within(row!).queryByRole('button', { name: /Edit task/ })).toBeNull();
				expect(within(row!).queryByRole('button', { name: /Delete task/ })).toBeNull();
			}
		} finally {
			setLocale('en');
		}
	});

	it('displays local minutes, preserves an unedited instant and clears a reminder', async () => {
		const due = '2026-07-30T10:45:34.123456+08:00';
		h.tasks.set([{ ...parent, dueAt: due, reminderAt: '2026-07-30T09:45:00+08:00' }]);
		const view = render(TasksApp);
		await fireEvent.click(await screen.findByRole('button', { name: 'Edit task — Prepare launch' }));
		const local = new Date(due);
		const expected = new Date(local.getTime() - local.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
		expect(view.container.ownerDocument.querySelector('input[name="dueAt"]')).toHaveValue(expected);
		await fireEvent.input(view.container.ownerDocument.querySelector('input[name="reminderAt"]')!, { target: { value: '' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		await vi.waitFor(() => expect(h.updateTask).toHaveBeenCalledWith('11', expect.objectContaining({
			dueAt: due, reminderAt: null,
		})));
	});

	it('omits categories on shared-list reorder and sends an empty array when the last category is removed', async () => {
		h.taskLists.set([{ id: 'team', name: 'Team', role: 'owner', members: [] }]);
		h.activeView.set({ kind: 'list', listId: 'team' });
		h.listTasks.set([{ ...parent, id: '10', title: 'Review plan', sortOrder: 5 }, parent]);
		h.refreshListTaskTarget.mockResolvedValue(true);
		render(TasksApp);

		const edit = await screen.findByRole('button', { name: 'Edit task — Prepare launch' });
		await fireEvent.dragStart(edit.closest('tr')!);
		await fireEvent.drop(screen.getByRole('button', { name: 'Edit task — Review plan' }).closest('tr')!);
		await vi.waitFor(() => expect(h.updateListTask).toHaveBeenCalledWith('team', '11', { sortOrder: expect.any(Number) }, false));

		await vi.waitFor(() => expect(edit).toBeEnabled());
		await fireEvent.click(edit);
		await fireEvent.click(screen.getByRole('button', { name: 'Remove category' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		await vi.waitFor(() => expect(h.updateListTask).toHaveBeenLastCalledWith('team', '11', expect.objectContaining({ categories: [] }), false));
	});

	it('withdraws an open mail link when primary access is revoked', async () => {
		render(TasksApp);
		await fireEvent.click(await screen.findByRole('button', { name: 'View task — Prepare launch' }));
		expect(await screen.findByRole('button', { name: 'Open email' })).toBeVisible();
		await getWebmailSyncCoordinator('member').handleScopeRevoked({
			scopeKind: 'mailbox', scopeId: 'primary', reason: 'grant_revoked',
		});
		await settled();
		expect(screen.queryByRole('button', { name: 'Open email' })).toBeNull();
		expect(screen.getByText(parent.description, { selector: 'p' })).toBeVisible();
	});

	it('edits, completes, deletes, and offers a behavioral undo', async () => {
		render(TasksApp);
		await vi.waitFor(() => expect(screen.getByText('Prepare launch')).toBeTruthy());
		await fireEvent.click(screen.getByRole('checkbox', { name: 'Mark task done — Prepare launch' }));
		await vi.waitFor(() => expect(h.updateTask).toHaveBeenCalledWith('11', { status: 'completed' }));

		const editButton = screen.getByRole('button', { name: 'Edit task — Prepare launch' });
		await vi.waitFor(() => expect(editButton).toBeEnabled());
		await fireEvent.click(editButton);
		await fireEvent.input(screen.getByLabelText('Title'), { target: { value: 'Prepare release' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Remove category' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		await vi.waitFor(() => expect(h.updateTask).toHaveBeenCalledWith('11', expect.objectContaining({ title: 'Prepare release', categories: [] })));
		await vi.waitFor(() => expect(screen.queryByRole('dialog', { name: 'Edit task' })).toBeNull());

		const deleteButton = screen.getByRole('button', { name: 'Delete task — Prepare launch' });
		await vi.waitFor(() => expect(deleteButton).toBeEnabled());
		await fireEvent.click(deleteButton);
		const confirmDialog = screen.getByRole('dialog', { name: 'Delete task — Prepare launch' });
		expect(within(confirmDialog).getByText(/Prepare launch/)).toBeVisible();
		expect(within(confirmDialog).queryByText(/Notify support/)).toBeNull();
		expect(h.deleteTask).not.toHaveBeenCalled();
		await fireEvent.click(within(confirmDialog).getByRole('button', { name: 'Delete' }));
		await vi.waitFor(() => expect(h.deleteTask).toHaveBeenCalledWith('11'));
		await vi.waitFor(() => expect(h.showToast).toHaveBeenCalledWith('Task deleted', expect.objectContaining({ actionLabel: 'Restore copy', onAction: expect.any(Function) })));
		await h.showToast.mock.calls.at(-1)?.[1].onAction();
		expect(h.createTask).toHaveBeenCalledWith({
			title: 'Prepare launch',
			description: 'Coordinate the release checklist',
			status: 'needs-action',
			priority: 9,
			dueAt: '2026-07-30T09:00:00Z',
			reminderAt: undefined,
			categories: ['release'],
		});
		expect(h.createTask.mock.calls.at(-1)?.[0]).not.toHaveProperty('recurrenceRule');
		expect(h.createTask.mock.calls.at(-1)?.[0]).not.toHaveProperty('linkedMessageId');
	});

	it.each([false, true])('isolates a pending personal refresh from a shared list (empty=%s)', async (empty) => {
		h.viewMode.set('kanban');
		h.tasks.set([parent]);
		h.taskLists.set([{ id: 'team', name: 'Team Plan', role: 'owner', members: [] }]);
		h.setActiveView.mockImplementation((view: unknown) => {
			h.activeView.set(view);
			h.listTasks.set(empty ? [] : [{ ...parent, id: 'shared-1', title: 'Team item' }]);
		});
		const view = render(TasksApp);
		await vi.waitFor(() => expect(h.loadTasks).toHaveBeenCalledTimes(1));
		let release!: () => void;
		h.loadTasks.mockReturnValueOnce(new Promise<void>((resolve) => { release = resolve; }));
		await fireEvent.click(screen.getByRole('button', { name: 'Start — Prepare launch' }));
		await vi.waitFor(() => expect(h.loadTasks).toHaveBeenCalledTimes(2));
		const sidebar = document.querySelector<HTMLElement>('[data-pim-shell] aside.pim-sidebar');
		if (!sidebar) throw new Error('Expected PimShell sidebar');
		await fireEvent.click(within(sidebar).getByText('Team Plan').closest('button')!);
		expect(h.activeView.value).toEqual({ kind: 'list', listId: 'team' });
		if (!empty) {
			h.refreshListTaskTarget.mockRejectedValueOnce(new Error('Team refresh failed'));
			await fireEvent.click(screen.getByRole('button', { name: 'Start — Team item' }));
			await screen.findByText('Team refresh failed');
		}
		const busy = view.container.querySelector('[aria-busy="true"]') !== null;
		const emptyShown = screen.queryByText('No tasks. Create your first task.') !== null;
		release();
		await settled();
		if (!empty) expect(screen.getByText('Team refresh failed')).toBeInTheDocument();
		expect(emptyShown).toBe(empty);
		expect(busy).toBe(false);
	});

	it('preserves newer shared-list refresh error when a superseded refresh settles and clears on newer publication', async () => {
		const itemA = { ...parent, id: 'shared-a', title: 'Team item A' };
		const itemB = { ...parent, id: 'shared-b', title: 'Team item B' };
		h.viewMode.set('kanban');
		h.activeView.set({ kind: 'list', listId: 'team' });
		h.taskLists.set([{ id: 'team', name: 'Team Plan', role: 'owner', members: [] }]);
		h.listTasks.set([itemA, itemB]);
		render(TasksApp);

		let resolveOlder!: () => void;
		h.refreshListTaskTarget
			.mockReturnValueOnce(new Promise<void>((resolve) => { resolveOlder = resolve; }))
			.mockRejectedValueOnce(new Error('Newer team refresh failed'));

		const startButtons = screen.getAllByRole('button', { name: /^Start — Team item [AB]$/ });
		expect(startButtons).toHaveLength(2);
		await fireEvent.click(startButtons[0]);
		await fireEvent.click(startButtons[1]);
		await screen.findByText('Newer team refresh failed');

		resolveOlder();
		await settled();
		expect(screen.getByText('Newer team refresh failed')).toBeInTheDocument();

		// Newer push / loadActiveView publication clears the resolved list error.
		h.listTasks.set([itemA, { ...itemB, status: 'in-progress' }]);
		await settled();
		expect(screen.queryByText('Newer team refresh failed')).toBeNull();
	});

	async function openDraft(title: string) {
		await fireEvent.click(screen.getByRole('button', { name: 'New task' }));
		const dialog = screen.getByRole('dialog', { name: 'New task' });
		await fireEvent.input(within(dialog).getByLabelText('Title'), { target: { value: title } });
		return within(dialog);
	}

	it('closes a confirmed create before the read returns and keeps board and new draft errors separate', async () => {
		render(TasksApp);
		await vi.waitFor(() => expect(h.loadTasks).toHaveBeenCalledTimes(1));
		const commit = Promise.withResolvers<string>();
		const refresh = Promise.withResolvers<void>();
		h.createTask.mockReturnValueOnce(commit.promise);
		h.loadTasks.mockReturnValueOnce(refresh.promise);
		const draft = await openDraft('First task');
		await fireEvent.click(draft.getByRole('button', { name: 'Save' }));
		expect(draft.getByRole('button', { name: 'Saving...' })).toBeDisabled();
		await fireEvent.submit(draft.getByLabelText('Title').closest('form')!);
		expect(h.createTask).toHaveBeenCalledTimes(1);
		commit.resolve('13');
		await vi.waitFor(() => expect(h.loadTasks).toHaveBeenCalledTimes(2));
		try {
			await vi.waitFor(() => expect(screen.queryByRole('dialog', { name: 'New task' })).toBeNull());
			const next = await openDraft('Second task');
			expect(next.getByRole('button', { name: 'Save' })).toBeEnabled();
			h.createTask.mockRejectedValueOnce(new Error('quota reached'));
			await fireEvent.click(next.getByRole('button', { name: 'Save' }));
			await next.findByText('quota reached');
		} finally {
			refresh.reject(new Error('board refresh failed'));
		}
		const boardAlert = await screen.findByText('board refresh failed');
		expect(boardAlert.closest('[role="dialog"]')).toBeNull();
		const next = within(screen.getByRole('dialog', { name: 'New task' }));
		expect(next.getByLabelText('Title')).toHaveValue('Second task');
		expect(next.getByRole('alert')).toHaveTextContent('quota reached');
		expect(next.getByRole('alert')).toHaveFocus();
		expect(h.createTask).toHaveBeenCalledTimes(2);
		expect(h.loadTasks).toHaveBeenCalledTimes(2);
	});

	it('retains a current shared-list refresh error after another dialog opens and closes', async () => {
		h.activeView.set({ kind: 'list', listId: 'team' });
		h.taskLists.set([{ id: 'team', name: 'Team', role: 'owner', members: [
			{ email: 'alice@example.test', displayName: 'Alice' }, { email: 'bob@example.test' },
		] }]);
		h.createListTask.mockResolvedValueOnce('14');
		const refresh = Promise.withResolvers<boolean>();
		h.refreshListTaskTarget.mockReturnValueOnce(refresh.promise);
		render(TasksApp);
		const first = await openDraft('Team task');
		await fireEvent.click(first.getByRole('button', { name: 'Save' }));
		try {
			await vi.waitFor(() => expect(screen.queryByRole('dialog', { name: 'New task' })).toBeNull());
			const later = await openDraft('Later');
			await fireEvent.click(later.getByRole('button', { name: 'Cancel' }));
			await fireEvent.click(screen.getByRole('button', { name: 'Discard changes' }));
		} finally {
			refresh.reject(new Error('team board unavailable'));
		}
		expect(await screen.findByRole('alert')).toHaveTextContent('team board unavailable');
		expect(h.createListTask).toHaveBeenCalledTimes(1);
		expect(h.refreshListTaskTarget).toHaveBeenCalledTimes(1);
		// A later successful read of that board clears its previous error.
		h.createListTask.mockResolvedValueOnce('15');
		h.refreshListTaskTarget.mockResolvedValueOnce(true);
		const next = await openDraft('Assigned task');
		await fireEvent.change(next.getByLabelText('Assignee'), { target: { value: 'bob@example.test' } });
		await fireEvent.click(next.getByRole('button', { name: 'Save' }));
		await vi.waitFor(() => expect(screen.queryByRole('alert')).toBeNull());
		expect(h.createListTask).toHaveBeenLastCalledWith('team', expect.objectContaining({
			title: 'Assigned task', assigneeEmail: 'bob@example.test',
		}), false);
		expect(h.refreshListTaskTarget).toHaveBeenCalledTimes(2);
	});

	it('keeps an unconfirmed create busy until its one refresh settles, then preserves the draft', async () => {
		h.createTask.mockResolvedValueOnce(undefined);
		render(TasksApp);
		await vi.waitFor(() => expect(h.loadTasks).toHaveBeenCalledTimes(1));
		const refresh = Promise.withResolvers<void>();
		h.loadTasks.mockReturnValueOnce(refresh.promise);
		const draft = await openDraft('Unconfirmed');
		await fireEvent.change(draft.getByLabelText('Parent task'), { target: { value: parent.id } });
		const item = draft.getByPlaceholderText('Add an item');
		await fireEvent.input(item, { target: { value: 'Keep my checklist' } });
		await fireEvent.keyDown(item, { key: 'Enter' });
		expect(h.createTask).not.toHaveBeenCalled();
		await fireEvent.click(draft.getByRole('button', { name: 'Save' }));
		await vi.waitFor(() => expect(h.loadTasks).toHaveBeenCalledTimes(2));
		try {
			expect(draft.getByRole('button', { name: 'Saving...' })).toBeDisabled();
			await fireEvent.submit(draft.getByLabelText('Title').closest('form')!);
			expect(h.createTask).toHaveBeenCalledTimes(1);
		} finally {
			refresh.resolve();
		}
		expect(await draft.findByRole('alert')).toHaveTextContent('Task creation was not confirmed');
		expect(draft.getByLabelText('Title')).toHaveValue('Unconfirmed');
		expect(draft.getByLabelText('Parent task')).toHaveValue(parent.id);
		expect(draft.getByDisplayValue('Keep my checklist')).toBeInTheDocument();
		expect(draft.getByRole('button', { name: 'Save' })).toBeEnabled();
		expect(h.loadTasks).toHaveBeenCalledTimes(2);
	});

	it('does not refresh a list from a component unmounted before the create was acknowledged', async () => {
		h.activeView.set({ kind: 'list', listId: 'team' });
		h.taskLists.set([{ id: 'team', name: 'Team', role: 'owner', members: [] }]);
		const commit = Promise.withResolvers<string>();
		h.createListTask.mockReturnValueOnce(commit.promise);
		const view = render(TasksApp);
		const first = await openDraft('Team task');
		await fireEvent.click(first.getByRole('button', { name: 'Save' }));
		expect(h.createListTask).toHaveBeenCalledTimes(1);
		view.unmount();
		commit.resolve('14');
		await commit.promise;
		await settled();
		expect(h.refreshListTaskTarget).not.toHaveBeenCalled();
	});

	it.each(['confirmed', 'rejected'])('ignores a %s create after session teardown', async (outcome) => {
		const commit = Promise.withResolvers<string>();
		h.createTask.mockReturnValueOnce(commit.promise);
		render(TasksApp);
		await vi.waitFor(() => expect(h.loadTasks).toHaveBeenCalledTimes(1));
		const draft = await openDraft('First session');
		await fireEvent.click(draft.getByRole('button', { name: 'Save' }));
		expect(draft.getByRole('button', { name: 'Saving...' })).toBeDisabled();
		resetWebmailSyncRuntimeForTests();
		if (outcome === 'confirmed') commit.resolve('13');
		else commit.reject(new Error('previous session'));
		await vi.waitFor(() => expect(screen.queryByRole('button', { name: 'Saving...' })).toBeNull());
		expect(h.loadTasks).toHaveBeenCalledTimes(1);
		expect(screen.queryByText('previous session')).toBeNull();
		expect(screen.getByLabelText('Title')).toHaveValue('First session');
	});

	it('does not close a later draft when the dismissed creation is confirmed', async () => {
		const commit = Promise.withResolvers<string>();
		h.createTask.mockReturnValueOnce(commit.promise);
		render(TasksApp);
		await vi.waitFor(() => expect(h.loadTasks).toHaveBeenCalledTimes(1));
		const first = await openDraft('Dismissed');
		await fireEvent.click(first.getByRole('button', { name: 'Save' }));
		await fireEvent.click(first.getByRole('button', { name: 'Cancel' }));
		await openDraft('Current');
		commit.resolve('13');
		await vi.waitFor(() => expect(h.loadTasks).toHaveBeenCalledTimes(2));
		await vi.waitFor(() => expect(screen.getByRole('button', { name: 'Save' })).toBeEnabled());
		expect(screen.getByLabelText('Title')).toHaveValue('Current');
		expect(h.createTask).toHaveBeenCalledTimes(1);
	});

	it.each(['session reset', 'session disposed'])('invalidates in-progress create reads after %s', async (event) => {
		render(TasksApp);
		await vi.waitFor(() => expect(h.loadTasks).toHaveBeenCalledTimes(1));
		const refresh = Promise.withResolvers<void>();
		let mayPublish!: () => boolean;
		h.loadTasks.mockImplementationOnce((_filter, opts: { isCurrent: () => boolean }) => {
			mayPublish = opts.isCurrent;
			return refresh.promise;
		});
		const draft = await openDraft('Old read');
		await fireEvent.click(draft.getByRole('button', { name: 'Save' }));
		await vi.waitFor(() => expect(h.loadTasks).toHaveBeenCalledTimes(2));
		try {
			expect(mayPublish()).toBe(true);
			const session = getWebmailSyncCoordinator('member');
			if (event === 'session reset') session.resetSession();
			else session.dispose();
			expect(mayPublish()).toBe(false);
		} finally {
			refresh.reject(new Error('obsolete board error'));
		}
		await settled();
		expect(screen.queryByText('obsolete board error')).toBeNull();
	});

	it('keeps a stale shared-list completion scoped to its captured target', async () => {
		let resolveCreate!: (value: string) => void;
		h.taskLists.set([{ id: 'list-a', name: 'List A', role: 'owner', members: [] }]);
		h.activeView.set({ kind: 'list', listId: 'list-a' });
		h.createListTask.mockReturnValue(new Promise<string>((resolve) => { resolveCreate = resolve; }));
		render(TasksApp);
		await fireEvent.click(screen.getByRole('button', { name: 'New task' }));
		await fireEvent.input(screen.getByLabelText('Title'), { target: { value: 'List work' } });
		h.activeView.set({ kind: 'personal' });
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		expect(screen.getByRole('button', { name: 'Saving...' })).toBeDisabled();
		resolveCreate('new-list-task');

		await vi.waitFor(() => expect(h.refreshListTaskTarget).toHaveBeenCalledTimes(1));
		expect(h.refreshListTaskTarget).toHaveBeenCalledWith('list-a', expect.any(Function));
		expect(h.refreshListTaskTarget.mock.calls[0][1]()).toBe(true);
		expect(h.createListTask).toHaveBeenCalledWith('list-a', expect.objectContaining({ title: 'List work' }), false);
		expect(screen.getByRole('dialog', { name: 'New task' })).toBeTruthy();
	});

	it('keeps a failed save in its dialog and announces the local error', async () => {
		h.createTask.mockRejectedValueOnce(new Error('task save denied'));
		render(TasksApp);
		await fireEvent.click(screen.getByRole('button', { name: 'New task' }));
		await fireEvent.input(screen.getByLabelText('Title'), { target: { value: 'Blocked task' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));

		const dialog = screen.getByRole('dialog', { name: 'New task' });
		await vi.waitFor(() => expect(dialog.querySelector('[role="alert"]')?.textContent).toContain('task save denied'));
		expect(dialog.querySelector('[role="alert"]')).toHaveFocus();
		expect(screen.getByLabelText('Title')).toHaveValue('Blocked task');
	});

	it('opens detail activity, submits a mention comment, and follows the linked email', async () => {
		h.taskActivityList.mockResolvedValue([
			{ id: 'a1', kind: 'status_change', authorEmail: 'admin@example.test', authorName: 'Admin', createdAt: '2026-07-20T10:00:00Z', meta: { old: 'needs-action', new: 'completed' } },
			{ id: 'a2', kind: 'comment', authorEmail: 'alice@example.test', authorName: 'Alice', createdAt: '2026-07-20T10:01:00Z', body: 'Ready' },
		]);
		h.galSearch.mockResolvedValue([{ id: 'u2', displayName: 'Bob', email: 'bob@example.test' }]);
		render(TasksApp);
		await vi.waitFor(() => expect(screen.getByText('Prepare launch')).toBeTruthy());
		await fireEvent.click(screen.getByRole('button', { name: 'View task — Prepare launch' }));
		await vi.waitFor(() => expect(screen.getByText('Alice commented')).toBeTruthy());
		await fireEvent.input(screen.getByLabelText('Comment'), { target: { value: 'Ask @Bo', selectionStart: 7 } });
		await new Promise((resolve) => setTimeout(resolve, 220));
		await vi.waitFor(() => expect(screen.getByRole('option', { name: /Bob/ })).toBeTruthy());
		await fireEvent.click(screen.getByRole('option', { name: /Bob/ }));
		await fireEvent.click(screen.getByRole('button', { name: 'Comment' }));
		await vi.waitFor(() => expect(h.taskCommentCreate).toHaveBeenCalledWith('11', 'Ask @Bob', ['bob@example.test']));
		await fireEvent.click(screen.getByRole('button', { name: 'Open email' }));
		expect(h.goto).toHaveBeenCalledWith('/inbox?t=m-7');
	});

	it('loads shared lists and enforces the assigned-to-me status-only surface', async () => {
		h.loadSession.mockResolvedValue({ capabilities: { 'urn:ietf:params:jmap:tasks': { sharedLists: true } } });
		h.activeView.set({ kind: 'assigned' });
		h.assignedTasks.set([{ id: '31', title: 'Review policy', status: 'needs-action', ownerEmail: 'owner@example.test', ownerName: 'Owner', listName: 'Governance', dueAt: '2026-07-30T09:00:00Z' }]);
		h.setAssignedStatus.mockResolvedValue(undefined);
		render(TasksApp);
		await vi.waitFor(() => expect(h.loadLists).toHaveBeenCalled());
		expect(screen.queryByRole('button', { name: 'New task' })).toBeNull();
		await fireEvent.change(screen.getByLabelText('Assigned to me: Review policy'), { target: { value: 'completed' } });
		await vi.waitFor(() => expect(h.setAssignedStatus).toHaveBeenCalledWith('31', 'completed'));
	});

	it('renders all kanban columns and moves cards through explicit actions', async () => {
		h.viewMode.set('kanban');
		render(TasksApp);
		await vi.waitFor(() => expect(screen.getByRole('list', { name: 'To Do' })).toBeTruthy());
		expect(screen.getByRole('group', { name: 'In Progress' })).toHaveTextContent('0');
		expect(screen.queryByRole('list', { name: 'In Progress' })).toBeNull();
		expect(within(screen.getByRole('list', { name: 'Done' })).getByRole('listitem')).toHaveTextContent('Notify support');
		expect(screen.getByRole('group', { name: 'Cancelled' })).toHaveTextContent('0');
		expect(screen.queryByRole('list', { name: 'Cancelled' })).toBeNull();
		expect(screen.getByText('1/1')).toBeTruthy();
		await fireEvent.click(screen.getByRole('button', { name: 'Start — Prepare launch' }));
		await vi.waitFor(() => expect(h.updateTask).toHaveBeenCalledWith('11', { status: 'in-progress' }));
		const doneButton = screen.getByRole('button', { name: 'Done — Prepare launch' });
		await vi.waitFor(() => expect(doneButton).toBeEnabled());
		await fireEvent.click(doneButton);
		await vi.waitFor(() => expect(h.updateTask).toHaveBeenCalledWith('11', { status: 'completed' }));
	});

	it('creates, renames, selects, and deletes shared lists behind the capability gate', async () => {
		h.loadSession.mockResolvedValue({ capabilities: { 'urn:ietf:params:jmap:tasks': { sharedLists: true } } });
		h.taskLists.set([{ id: 'l1', name: 'Team Plan', role: 'owner', color: '#123456', openCount: 2, members: [] }]);
		h.createTaskList.mockResolvedValue('l2'); h.renameTaskList.mockResolvedValue(undefined); h.deleteTaskList.mockResolvedValue(undefined);
		const confirmSpy = vi.spyOn(window, 'confirm').mockImplementation(() => {
			throw new Error('confirm must not be called');
		});
		render(TasksApp);
		const sidebar = document.querySelector<HTMLElement>('[data-pim-shell] aside.pim-sidebar');
		if (!sidebar) throw new Error('Expected PimShell sidebar');
		await vi.waitFor(() => expect(within(sidebar).getByRole('button', { name: 'New list' })).toBeTruthy());
		expect(within(sidebar).getByText('Team Plan')).toBeTruthy();
		expect(within(sidebar).getByText('2')).toBeTruthy();
		await fireEvent.click(within(sidebar).getByText('Team Plan').closest('button')!);
		expect(h.setActiveView).toHaveBeenCalledWith({ kind: 'list', listId: 'l1' });

		await fireEvent.click(within(sidebar).getByRole('button', { name: 'New list' }));
		const newListInput = screen.getByRole('dialog', { name: 'New list' }).querySelector('input')!;
		await fireEvent.input(newListInput, { target: { value: ' Release ' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		await vi.waitFor(() => expect(h.createTaskList).toHaveBeenCalledWith('Release'));
		expect(h.setActiveView).toHaveBeenCalledWith({ kind: 'list', listId: 'l2' });

		await fireEvent.click(within(sidebar).getByRole('button', { name: 'Manage Team Plan' }));
		await fireEvent.click(screen.getByRole('menuitem', { name: 'Rename' }));
		const renameInput = screen.getByRole('dialog', { name: 'Rename' }).querySelector('input')!;
		await fireEvent.input(renameInput, { target: { value: 'Team Roadmap' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		await vi.waitFor(() => expect(h.renameTaskList).toHaveBeenCalledWith('l1', 'Team Roadmap'));

		// Cancelling delete Dialog does not delete the shared list
		await fireEvent.click(within(sidebar).getByRole('button', { name: 'Manage Team Plan' }));
		await fireEvent.click(screen.getByRole('menuitem', { name: 'Delete' }));
		const cancelDialog = await screen.findByRole('dialog');
		await fireEvent.click(within(cancelDialog).getByRole('button', { name: 'Cancel' }));
		expect(h.deleteTaskList).not.toHaveBeenCalled();

		// Confirming delete Dialog deletes the shared list without native confirm()
		await fireEvent.click(within(sidebar).getByRole('button', { name: 'Manage Team Plan' }));
		await fireEvent.click(screen.getByRole('menuitem', { name: 'Delete' }));
		const deleteDialog = await screen.findByRole('dialog');
		expect(deleteDialog).toHaveTextContent('Team Plan');
		await fireEvent.click(within(deleteDialog).getByRole('button', { name: 'Delete' }));
		expect(confirmSpy).not.toHaveBeenCalled();
		await vi.waitFor(() => expect(h.deleteTaskList).toHaveBeenCalledWith('l1'));
	});

	it('surfaces initialization and assigned-status failures', async () => {
		h.loadSession.mockRejectedValueOnce(new Error('session unavailable'));
		const first = render(TasksApp);
		await vi.waitFor(() => expect(screen.getByText('session unavailable')).toBeTruthy());
		first.unmount();

		h.loadSession.mockResolvedValue({ capabilities: { 'urn:ietf:params:jmap:tasks': { sharedLists: true } } });
		h.activeView.set({ kind: 'assigned' });
		h.assignedTasks.set([{ id: '31', title: 'Review policy', status: 'needs-action', ownerEmail: 'owner@example.test', listName: '' }]);
		h.setAssignedStatus.mockRejectedValueOnce(new Error('status denied'));
		render(TasksApp);
		await vi.waitFor(() => expect(screen.getByLabelText('Assigned to me: Review policy')).toBeTruthy());
		await fireEvent.change(screen.getByLabelText('Assigned to me: Review policy'), { target: { value: 'completed' } });
		await vi.waitFor(() => expect(screen.getByText('Review policy: status denied')).toBeTruthy());
	});

	it('renders ListSkeleton instead of a centered spinner on initial task load', async () => {
		h.tasks.set([]);
		h.loadSession.mockResolvedValueOnce({ capabilities: {} });
		h.loadTasks.mockReturnValueOnce(new Promise(() => {}));
		const { container } = render(TasksApp);
		await vi.waitFor(() => expect(container.querySelector('.sj-skeleton')).not.toBeNull());
		expect(container.querySelector('.sj-spinner')).toBeNull();
		expect(screen.getByRole('status', { name: 'Loading tasks…' }).getAttribute('aria-busy')).toBe('true');
	});

	it.each(['Enter', ' '])('does not open task detail when pressing %s on a kanban Start button', async (key) => {
		h.viewMode.set('kanban');
		render(TasksApp);
		const column = within(await screen.findByRole('list', { name: 'To Do' }));
		const card = column.getByRole('listitem');
		const start = within(card).getByRole('button', { name: 'Start — Prepare launch' });
		start.focus();
		expect(start).toHaveFocus();
		const event = new KeyboardEvent('keydown', { key, code: key === ' ' ? 'Space' : key, bubbles: true, cancelable: true });
		await fireEvent(start, event);
		expect(event.defaultPrevented).toBe(false);
		await settled();
		expect(screen.queryByRole('dialog')).toBeNull();
		await fireEvent.keyUp(start, { key });
		await fireEvent.click(start);
		await vi.waitFor(() => expect(h.updateTask).toHaveBeenCalledExactlyOnceWith('11', { status: 'in-progress' }));
		expect(screen.queryByRole('dialog')).toBeNull();
	});

	it.each([
		['Done — Prepare launch', '11', 'completed'],
		['Reopen — Notify support', '12', 'in-progress'],
	] as const)('activates the board %s control once with Enter and Space without opening detail', async (name, id, status) => {
		h.viewMode.set('kanban');
		render(TasksApp);
		const button = await screen.findByRole('button', { name });
		for (const key of ['Enter', ' '] as const) {
			const pending = Promise.withResolvers<void>();
			h.updateTask.mockReturnValueOnce(pending.promise);
			button.focus();
			expect(button).toHaveFocus();
			const event = new KeyboardEvent('keydown', {
				key, code: key === ' ' ? 'Space' : key, bubbles: true, cancelable: true,
			});
			await fireEvent(button, event);
			expect(event.defaultPrevented).toBe(false);
			await settled();
			expect(screen.queryByRole('dialog')).toBeNull();
			await fireEvent.keyUp(button, { key });
			const calls = h.updateTask.mock.calls.length;
			await Promise.all([fireEvent.click(button), fireEvent.click(button)]);
			await vi.waitFor(() => expect(h.updateTask).toHaveBeenCalledTimes(calls + 1));
			expect(h.updateTask).toHaveBeenLastCalledWith(id, { status });
			pending.resolve();
			await settled();
			expect(screen.queryByRole('dialog')).toBeNull();
		}
		expect(h.deleteTask).not.toHaveBeenCalled();
	});

	it('surfaces an unconfirmed status write and allows an explicit retry', async () => {
		h.viewMode.set('kanban');
		h.updateTask.mockRejectedValueOnce(new Error('Unconfirmed task operation'));
		render(TasksApp);
		const done = await screen.findByRole('button', { name: 'Done — Prepare launch' });
		await fireEvent.click(done);
		expect(await screen.findByRole('alert')).toHaveTextContent('Unconfirmed task operation');
		expect(screen.queryByRole('dialog')).toBeNull();
		h.updateTask.mockResolvedValueOnce(undefined);
		await fireEvent.click(done);
		await vi.waitFor(() => expect(h.updateTask).toHaveBeenCalledTimes(2));
	});

	it('keeps the editor and its draft after an unconfirmed update', async () => {
		render(TasksApp);
		await fireEvent.click(await screen.findByRole('button', { name: 'Edit task — Prepare launch' }));
		const dialog = within(screen.getByRole('dialog', { name: 'Edit task' }));
		await fireEvent.input(dialog.getByLabelText('Title'), { target: { value: 'Prepare launch later' } });
		h.updateTask.mockRejectedValueOnce(new Error('Unconfirmed task operation'));
		await fireEvent.click(dialog.getByRole('button', { name: 'Save' }));
		const alert = await dialog.findByRole('alert');
		expect(alert).toHaveTextContent('Unconfirmed task operation');
		expect(alert).toHaveFocus();
		expect(dialog.getByLabelText('Title')).toHaveValue('Prepare launch later');
		expect(screen.getByRole('dialog', { name: 'Edit task' })).toBeVisible();
	});

	it('preserves table semantics and identifies each row action by its task and next step', async () => {
		render(TasksApp);
		const table = within(await screen.findByRole('table'));
		expect(table.getByRole('columnheader', { name: 'Task' })).toBeVisible();
		const launch = within(table.getByRole('row', { name: /Prepare launch/ }));
		const support = within(table.getByRole('row', { name: /Notify support/ }));
		expect(launch.getByRole('cell', { name: 'High' })).toBeVisible();
		expect(support.getByRole('cell', { name: 'Low' })).toBeVisible();
		expect(launch.getByRole('checkbox', { name: /(?:complete|done).*Prepare launch/i })).not.toBeChecked();
		expect(support.getByRole('checkbox', { name: /reopen.*Notify support/i })).toBeChecked();
		for (const [scope, task] of [[launch, 'Prepare launch'], [support, 'Notify support']] as const) {
			for (const action of ['View', 'Edit', 'Delete']) {
				const control = scope.getByRole('button', { name: new RegExp(action + '.*' + task, 'i') });
				control.focus();
				expect(control).toHaveFocus();
				expect(control.closest('tr')).toHaveRole('row');
			}
		}
		expect(h.deleteTask).not.toHaveBeenCalled();
	});

	it('keeps the completed row checkbox independent from edit and detail', async () => {
		render(TasksApp);
		const support = within(await screen.findByRole('row', { name: /Notify support/ }));
		const reopen = support.getByRole('checkbox', { name: /reopen.*Notify support/i });
		reopen.focus();
		expect(reopen).toHaveFocus();
		const space = new KeyboardEvent('keydown', { key: ' ', code: 'Space', bubbles: true, cancelable: true });
		await fireEvent(reopen, space);
		expect(space.defaultPrevented).toBe(false);
		expect(screen.queryByRole('dialog')).toBeNull();
		// jsdom does not synthesize a native activation click after keyup.
		await fireEvent.keyUp(reopen, { key: ' ', code: 'Space' });
		await fireEvent.click(reopen);
		await vi.waitFor(() => expect(h.updateTask).toHaveBeenCalledExactlyOnceWith('12', { status: 'needs-action' }));
		const edit = support.getByRole('button', { name: /edit.*Notify support/i });
		await vi.waitFor(() => expect(edit).toBeEnabled());
		edit.focus();
		const enter = new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
		await fireEvent(edit, enter);
		expect(enter.defaultPrevented).toBe(false);
		expect(screen.queryByRole('dialog')).toBeNull();
		await fireEvent.click(edit);
		const dialog = screen.getByRole('dialog', { name: 'Edit task' });
		expect(within(dialog).getByLabelText('Title')).toHaveValue('Notify support');
		expect(h.taskActivityList).not.toHaveBeenCalled();
		expect(h.deleteTask).not.toHaveBeenCalled();
		expect(h.updateTask).toHaveBeenCalledTimes(1);
	});

	it('makes the board priority readable and provides sibling detail, start and complete controls', async () => {
		h.viewMode.set('kanban');
		render(TasksApp);
		const todo = within(await screen.findByRole('list', { name: 'To Do' }));
		const card = within(todo.getByRole('listitem'));
		expect(card.getByText('High')).toBeVisible();
		const done = within(screen.getByRole('list', { name: 'Done' }));
		expect(done.getByText('Low')).toBeVisible();
		expect(done.getByRole('button', { name: /reopen.*Notify support/i })).toBeEnabled();
		const view = card.getByRole('button', { name: /view.*Prepare launch/i });
		for (const control of [
			view, card.getByRole('button', { name: /start.*Prepare launch/i }),
			card.getByRole('button', { name: /(?:complete|done).*Prepare launch/i })
		]) {
			control.focus();
			expect(control).toHaveFocus();
			expect(control.parentElement?.closest('button, [role="button"]')).toBeNull();
		}
		await fireEvent.click(view);
		expect(screen.getByRole('dialog')).toHaveTextContent('Prepare launch');
		expect(h.updateTask).not.toHaveBeenCalled();
	});

	it.each([
		{ query: 'unmatched text', status: null },
		{ query: '', status: 'cancelled' },
		{ query: 'unmatched text', status: 'completed' }
	])('distinguishes a filtered miss for "$query" / $status from an empty personal list', async ({ query, status }) => {
		h.tasks.set([]);
		h.searchText.set(query);
		h.statusFilter.set(status);
		const initial = Promise.withResolvers<void>();
		h.loadTasks.mockReturnValueOnce(initial.promise);
		render(TasksApp);
		// An initial empty store says nothing about the result of the first query.
		expect(screen.queryByRole('button', { name: 'Clear filters' })).toBeNull();
		expect(screen.queryByText(/create your first task|no tasks match/i)).toBeNull();
		const expected = { ...(query ? { text: query } : {}), ...(status ? { status } : {}) };
		await vi.waitFor(() => expect(h.loadTasks).toHaveBeenCalledExactlyOnceWith(expected, expect.any(Object)));
		expect(screen.getByRole('status', { name: 'Loading tasks…' })).toBeVisible();
		initial.resolve();
		const clear = await screen.findByRole('button', { name: 'Clear filters' });
		expect(clear).toBeInTheDocument();
		expect(screen.queryByText(/create your first task/i)).toBeNull();
		expect(screen.getByText(/no tasks match/i)).toBeVisible();
		await fireEvent.click(clear);
		await vi.waitFor(() => expect(h.loadTasks).toHaveBeenLastCalledWith({}, expect.any(Object)));
		expect(h.loadTasks).toHaveBeenCalledTimes(2);
		expect(h.searchText.value).toBe('');
		expect(h.statusFilter.value).toBeNull();
		expect(await screen.findByText('No tasks. Create your first task.')).toBeVisible();
		expect(h.createTask).not.toHaveBeenCalled();
	});

	it('never claims the first task is missing after a failed board read', async () => {
		h.tasks.set([]);
		h.loadTasks.mockRejectedValueOnce(new Error('Board unavailable'));
		render(TasksApp);
		expect(await screen.findByRole('alert')).toHaveTextContent('Board unavailable');
		expect(screen.queryByText(/create your first task/i)).toBeNull();
		expect(screen.queryByText(/no tasks match/i)).toBeNull();
	});

	it('confirms deleting a personal task, shows its exact title, and preserves focus on cancel', async () => {
		render(TasksApp);
		const deleteButton = await screen.findByRole('button', { name: 'Delete task — Prepare launch' });
		await vi.waitFor(() => expect(deleteButton).toBeEnabled());
		deleteButton.focus();
		expect(deleteButton).toHaveFocus();
		await fireEvent.click(deleteButton);

		const dialog = screen.getByRole('dialog');
		const title = within(dialog).getByText(/(?:^|[^\w])Prepare launch(?:$|[^\w])/);
		expect(title).toBeVisible();
		expect(within(dialog).queryByText(/Notify support/)).toBeNull();
		expect(h.deleteTask).not.toHaveBeenCalled();
		expect(h.showToast).not.toHaveBeenCalled();

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
		await vi.waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		await vi.waitFor(() => expect(deleteButton).toHaveFocus());
		expect(h.deleteTask).not.toHaveBeenCalled();
		expect(h.showToast).not.toHaveBeenCalled();
	});
	it('retires a task delete confirmation when its task or view scope changes', async () => {
		render(TasksApp);
		const deleteButton = await screen.findByRole('button', { name: 'Delete task — Prepare launch' });
		await fireEvent.click(deleteButton);
		expect(screen.getByRole('dialog', { name: 'Delete task — Prepare launch' })).toBeVisible();

		h.tasks.set([{ ...parent, title: 'Changed elsewhere' }]);
		await settled();
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(h.deleteTask).not.toHaveBeenCalled();

		const changedDeleteButton = await screen.findByRole('button', { name: 'Delete task — Changed elsewhere' });
		await fireEvent.click(changedDeleteButton);
		expect(screen.getByRole('dialog', { name: 'Delete task — Changed elsewhere' })).toBeVisible();
		h.taskLists.set([{ id: 'team', name: 'Team Plan', role: 'owner', members: [] }]);
		h.listTasks.set([{ ...parent, id: '21', title: 'Team item' }]);
		h.activeView.set({ kind: 'list', listId: 'team' });
		await settled();
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(h.deleteTask).not.toHaveBeenCalled();
		expect(h.deleteListTask).not.toHaveBeenCalled();
	});

	it('keeps exactly one compact scope wired to the task shell', async () => {
		h.loadSession.mockResolvedValue({ capabilities: { 'urn:ietf:params:jmap:tasks': { sharedLists: true } } });
		h.taskLists.set([{ id: 'list-scope-fixture', name: 'Scope Board', role: 'owner', members: [] }]);
		render(TasksApp);
		await vi.waitFor(() => expect(h.loadTasks).toHaveBeenCalledTimes(1));
		const shell = document.querySelector<HTMLElement>('[data-pim-shell]');
		if (!shell) throw new Error('Expected PimShell');
		const topbar = shell.querySelector<HTMLElement>('.pim-topbar');
		if (!topbar) throw new Error('Expected PimShell topbar');
		const scopeQuery = { name: /(scope|view|task lists?|^tasks$|^lists?$)/i };
		const scopes = within(topbar).getAllByRole('combobox', scopeQuery);
		expect(scopes).toHaveLength(1);
		const scope = scopes[0];
		expect(scope.closest('[data-pim-shell]')).toBe(shell);
		expect(scope.closest('[style*="container-type"]')).toBe(shell);
		const assigned = within(scope).getByRole('option', { name: 'Assigned to me' });
		const assignedValue = assigned.getAttribute('value');
		expect(assignedValue).not.toBeNull();
		await fireEvent.change(scope, { target: { value: assignedValue ?? '' } });
		expect(h.setActiveView).toHaveBeenCalledWith({ kind: 'assigned' });
		const board = within(scope).getByRole('option', { name: 'Scope Board' });
		const boardValue = board.getAttribute('value');
		expect(boardValue).not.toBeNull();
		await fireEvent.change(scope, { target: { value: boardValue ?? '' } });
		expect(h.setActiveView).toHaveBeenCalledWith({ kind: 'list', listId: 'list-scope-fixture' });
	});

	it('wires the compact owner action and omits it for non-owners', async () => {
		h.loadSession.mockResolvedValue({ capabilities: { 'urn:ietf:params:jmap:tasks': { sharedLists: true } } });
		h.taskLists.set([{ id: 'list-owner-fixture', name: 'Owner Board', role: 'owner', members: [] }]);
		h.activeView.set({ kind: 'list', listId: 'list-owner-fixture' });
		h.listTasks.set([{ ...parent, id: 'owner-task-fixture', title: 'Owner task fixture' }]);
		h.renameTaskList.mockResolvedValue(undefined);
		const view = render(TasksApp);
		await vi.waitFor(() => expect(screen.getByText('Owner task fixture')).toBeTruthy());
		const shell = document.querySelector<HTMLElement>('[data-pim-shell]');
		if (!shell) throw new Error('Expected PimShell');
		const topbar = shell.querySelector<HTMLElement>('.pim-topbar');
		if (!topbar) throw new Error('Expected PimShell topbar');
		const manageQuery = { name: /manage.*Owner Board/i };
		expect(within(topbar).getAllByRole('button', manageQuery)).toHaveLength(1);
		await fireEvent.click(within(topbar).getByRole('button', manageQuery));
		await fireEvent.click(screen.getByRole('menuitem', { name: 'Rename' }));
		const rename = screen.getByRole('dialog', { name: 'Rename' });
		const renameInput = rename.querySelector<HTMLInputElement>('input');
		if (!renameInput) throw new Error('Expected rename input');
		await fireEvent.input(renameInput, { target: { value: 'Renamed Board' } });
		await fireEvent.click(within(rename).getByRole('button', { name: 'Save' }));
		await vi.waitFor(() => expect(h.renameTaskList).toHaveBeenCalledWith('list-owner-fixture', 'Renamed Board'));
		await vi.waitFor(() => expect(screen.queryByRole('dialog', { name: 'Rename' })).toBeNull());
		view.unmount();

		h.taskLists.set([{ id: 'list-member-fixture', name: 'Member Board', role: 'member', members: [] }]);
		h.activeView.set({ kind: 'list', listId: 'list-member-fixture' });
		h.listTasks.set([{ ...parent, id: 'member-task-fixture', title: 'Member task fixture' }]);
		render(TasksApp);
		await vi.waitFor(() => expect(screen.getByText('Member task fixture')).toBeTruthy());
		const memberTopbar = document.querySelector<HTMLElement>('[data-pim-shell] .pim-topbar');
		if (!memberTopbar) throw new Error('Expected PimShell topbar');
		expect(within(memberTopbar).queryByRole('button', { name: /manage.*Member Board/i })).toBeNull();
	});

	it('keeps compact scope available while assigned view remains status-only', async () => {
		h.loadSession.mockResolvedValue({ capabilities: { 'urn:ietf:params:jmap:tasks': { sharedLists: true } } });
		h.activeView.set({ kind: 'assigned' });
		h.taskLists.set([{ id: 'list-assigned-fixture', name: 'Assigned Board', role: 'owner', members: [] }]);
		h.assignedTasks.set([{ id: 'assigned-fixture', title: 'Assigned fixture', status: 'needs-action', ownerEmail: 'owner@example.test', ownerName: 'Owner', listName: 'Assigned Board', dueAt: '2026-07-30T09:00:00Z' }]);
		render(TasksApp);
		await vi.waitFor(() => expect(screen.getByLabelText('Assigned to me: Assigned fixture')).toBeTruthy());
		const topbar = document.querySelector<HTMLElement>('[data-pim-shell] .pim-topbar');
		if (!topbar) throw new Error('Expected PimShell topbar');
		const scopeQuery = { name: /(scope|view|task lists?|^tasks$|^lists?$)/i };
		expect(within(topbar).getAllByRole('combobox', scopeQuery)).toHaveLength(1);
		expect(within(topbar).queryByRole('button', { name: 'New task' })).toBeNull();
		expect(within(topbar).queryByRole('button', { name: 'Kanban view' })).toBeNull();
		expect(within(topbar).queryByRole('button', { name: /manage.*Assigned Board/i })).toBeNull();
	});

	it('supports keyboard selection and dismissal in the assignee combobox', async () => {
		h.galSearch.mockResolvedValue([
			{ id: 'contact-assignee-alpha', displayName: 'Mira Vale', email: 'mira.vale@example.test' },
			{ id: 'contact-assignee-beta', displayName: 'Nico Hale', email: 'nico.hale@example.test' },
		]);
		render(TasksApp);
		await vi.waitFor(() => expect(h.loadTasks).toHaveBeenCalledTimes(1));
		await fireEvent.click(screen.getByRole('button', { name: 'New task' }));
		const dialog = screen.getByRole('dialog', { name: 'New task' });
		const assignee = within(dialog).getByRole('combobox', { name: 'Assignee' });
		expect(assignee).toHaveAttribute('aria-expanded', 'false');
		await fireEvent.input(assignee, { target: { value: 'Ni' } });
		await vi.waitFor(() => expect(h.galSearch).toHaveBeenCalledWith('Ni', 8));
		await vi.waitFor(() => expect(within(dialog).getByRole('option', { name: /Nico Hale/ })).toBeTruthy());
		expect(assignee).toHaveAttribute('aria-expanded', 'true');
		const listbox = within(dialog).getByRole('listbox');
		expect(listbox.id).not.toBe('');
		expect(assignee).toHaveAttribute('aria-controls', listbox.id);
		const options = within(listbox).getAllByRole('option');
		expect(options).toHaveLength(2);
		expect(new Set(options.map((option) => option.id)).size).toBe(2);
		expect(options.every((option) => option.id !== '')).toBe(true);
		assignee.focus();
		if (!assignee.getAttribute('aria-activedescendant')) {
			await fireEvent.keyDown(assignee, { key: 'ArrowDown' });
		}
		expect(assignee).toHaveAttribute('aria-activedescendant', options[0].id);
		expect(options[0]).toHaveAttribute('aria-selected', 'true');
		await fireEvent.keyDown(assignee, { key: 'ArrowDown' });
		expect(assignee).toHaveAttribute('aria-activedescendant', options[1].id);
		expect(options[1]).toHaveAttribute('aria-selected', 'true');
		const escape = new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true });
		await fireEvent(assignee, escape);
		expect(escape.defaultPrevented).toBe(true);
		expect(within(dialog).queryByRole('listbox')).toBeNull();
		expect(assignee).toHaveAttribute('aria-expanded', 'false');
		expect(assignee.getAttribute('aria-activedescendant')).not.toBe(options[1].id);
		expect(dialog).toBeVisible();
		await fireEvent.input(assignee, { target: { value: 'Ni' } });
		await vi.waitFor(() => expect(within(dialog).getByRole('option', { name: /Nico Hale/ })).toBeTruthy());
		const reopened = within(dialog).getByRole('listbox');
		expect(reopened.id).toBe(listbox.id);
		expect(within(reopened).getAllByRole('option').map((option) => option.id)).toEqual(options.map((option) => option.id));
		assignee.focus();
		if (!assignee.getAttribute('aria-activedescendant')) await fireEvent.keyDown(assignee, { key: 'ArrowDown' });
		await fireEvent.keyDown(assignee, { key: 'ArrowDown' });
		await fireEvent.keyDown(assignee, { key: 'Enter' });
		expect(within(dialog).queryByRole('listbox')).toBeNull();
		expect(assignee).toHaveValue('nico.hale@example.test');
		expect(assignee).toHaveAttribute('aria-expanded', 'false');
		expect(within(dialog).getByText('Nico Hale')).toBeVisible();
		await fireEvent.input(within(dialog).getByLabelText('Title'), { target: { value: 'Keyboard assignee task' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
		await vi.waitFor(() => expect(h.createTask).toHaveBeenCalledWith(expect.objectContaining({
			title: 'Keyboard assignee task', assigneeEmail: 'nico.hale@example.test',
		})));
	});

	it('supports mention suggestions by keyboard and keeps the comment payload linked', async () => {
		h.galSearch.mockResolvedValue([
			{ id: 'contact-mention-alpha', displayName: 'Kai Mercer', email: 'kai.mercer@example.test' },
			{ id: 'contact-mention-beta', displayName: 'Lena Ortiz', email: 'lena.ortiz@example.test' },
		]);
		render(TasksApp);
		await vi.waitFor(() => expect(screen.getByText('Prepare launch')).toBeTruthy());
		await fireEvent.click(screen.getByRole('button', { name: 'View task — Prepare launch' }));
		const dialog = await screen.findByRole('dialog', { name: 'Prepare launch' });
		await vi.waitFor(() => expect(h.taskActivityList).toHaveBeenCalledWith('11'));
		await settled();
		const editor = within(dialog).getByRole('textbox', { name: 'Comment' });
		expect(editor.tagName).toBe('TEXTAREA');
		expect(editor).toHaveAttribute('rows', '2');
		expect(editor).toHaveAttribute('maxlength', '5000');
		expect(editor.getAttribute('placeholder')).toBeTruthy();
		const mentionToggle = within(dialog).getByRole('button', { name: /mention/i });
		expect(mentionToggle).toHaveAttribute('aria-expanded', 'false');
		const describedIds = editor.getAttribute('aria-describedby')?.split(/\s+/) ?? [];
		const liveStatus = Array.from(dialog.querySelectorAll<HTMLElement>('[id]')).find((node) =>
			describedIds.includes(node.id) && (node.getAttribute('role') === 'status' || node.hasAttribute('aria-live')),
		);
		if (!liveStatus) throw new Error('Expected a described mention live status');
		await fireEvent.input(editor, { target: { value: 'Ping @Ka', selectionStart: 8 } });
		await vi.waitFor(() => expect(within(dialog).getByRole('option', { name: /Kai Mercer/ })).toBeTruthy());
		const listbox = within(dialog).getByRole('listbox');
		expect(listbox.id).not.toBe('');
		expect(editor).toHaveAttribute('aria-controls', listbox.id);
		expect(mentionToggle).toHaveAttribute('aria-expanded', 'true');
		expect(mentionToggle).toHaveAttribute('aria-controls', listbox.id);
		const options = within(listbox).getAllByRole('option');
		expect(options).toHaveLength(2);
		expect(new Set(options.map((option) => option.id)).size).toBe(2);
		editor.focus();
		if (!editor.getAttribute('aria-activedescendant')) {
			await fireEvent.keyDown(editor, { key: 'ArrowDown' });
		}
		expect(editor).toHaveAttribute('aria-activedescendant', options[0].id);
		expect(options[0]).toHaveAttribute('aria-selected', 'true');
		await fireEvent.keyDown(editor, { key: 'ArrowDown' });
		expect(editor).toHaveAttribute('aria-activedescendant', options[1].id);
		expect(options[1]).toHaveAttribute('aria-selected', 'true');
		expect(liveStatus).toHaveTextContent('Lena Ortiz');
		const openStatus = liveStatus.textContent;
		const composing = new KeyboardEvent('keydown', { key: 'Enter', isComposing: true, bubbles: true, cancelable: true });
		await fireEvent(editor, composing);
		expect(within(dialog).getByRole('listbox')).toBeInTheDocument();
		expect(editor).toHaveValue('Ping @Ka');
		await fireEvent.keyDown(editor, { key: 'Enter' });
		expect(editor).toHaveValue('Ping @Lena Ortiz ');
		expect(within(dialog).queryByRole('listbox')).toBeNull();
		expect(mentionToggle).toHaveAttribute('aria-expanded', 'false');
		expect(editor.getAttribute('aria-activedescendant')).not.toBe(options[1].id);
		expect(liveStatus.textContent).not.toBe(openStatus);
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Comment' }));
		await vi.waitFor(() => expect(h.taskCommentCreate).toHaveBeenCalledWith('11', 'Ping @Lena Ortiz', ['lena.ortiz@example.test']));
	});

	it('dismisses mention suggestions on Escape before the detail dialog', async () => {
		h.galSearch.mockResolvedValue([
			{ id: 'contact-dismiss-alpha', displayName: 'Rhea Stone', email: 'rhea.stone@example.test' },
		]);
		render(TasksApp);
		await vi.waitFor(() => expect(screen.getByText('Prepare launch')).toBeTruthy());
		await fireEvent.click(screen.getByRole('button', { name: 'View task — Prepare launch' }));
		const dialog = await screen.findByRole('dialog', { name: 'Prepare launch' });
		await vi.waitFor(() => expect(h.taskActivityList).toHaveBeenCalledWith('11'));
		await settled();
		const editor = within(dialog).getByRole('textbox', { name: 'Comment' });
		const mentionToggle = within(dialog).getByRole('button', { name: /mention/i });
		await fireEvent.input(editor, { target: { value: 'Check @Rh', selectionStart: 9 } });
		await vi.waitFor(() => expect(within(dialog).getByRole('option', { name: /Rhea Stone/ })).toBeTruthy());
		const listbox = within(dialog).getByRole('listbox');
		expect(mentionToggle).toHaveAttribute('aria-expanded', 'true');
		expect(mentionToggle).toHaveAttribute('aria-controls', listbox.id);
		editor.focus();
		const escape = new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true });
		await fireEvent(editor, escape);
		expect(escape.defaultPrevented).toBe(true);
		expect(within(dialog).queryByRole('listbox')).toBeNull();
		expect(mentionToggle).toHaveAttribute('aria-expanded', 'false');
		expect(editor).toHaveValue('Check @Rh');
		expect(document.activeElement).toBe(editor);
		expect(screen.getByRole('dialog', { name: 'Prepare launch' })).toBeVisible();
	});

	it('clears a withdrawn shared-list detail and its private mention suggestions', async () => {
		const list = { id: 'harbor-detail-91', name: 'Harbor Detail 91', role: 'owner', members: [] };
		const listTask = { ...parent, id: 'harbor-detail-task-91', title: 'Harbor review 91' };
		h.taskLists.set([list]);
		h.listTasks.set([listTask]);
		h.activeView.set({ kind: 'list', listId: list.id });
		const searches = Promise.withResolvers<Array<{ id: string; displayName: string; email: string }>>();
		h.galSearch.mockReturnValueOnce(searches.promise);
		render(TasksApp);

		await fireEvent.click(await screen.findByRole('button', { name: 'View task — Harbor review 91' }));
		const detail = screen.getByRole('dialog', { name: 'Harbor review 91' });
		const editor = within(detail).getByRole('textbox', { name: 'Comment' });
		await fireEvent.input(editor, { target: { value: 'Ping @Ha', selectionStart: 8 } });
		await vi.waitFor(() => expect(h.galSearch).toHaveBeenCalledWith('Ha', 8));

		h.taskLists.set([]);
		h.listTasks.set([]);
		h.activeView.set({ kind: 'personal' });
		await settled();
		searches.resolve([{ id: 'harbor-contact-91', displayName: 'Harbor Contact 91', email: 'harbor.contact.91@example.test' }]);
		await settled();

		expect(screen.queryByRole('dialog', { name: 'Harbor review 91' })).toBeNull();
		expect(screen.queryByRole('textbox', { name: 'Comment' })).toBeNull();
		expect(screen.queryByRole('listbox')).toBeNull();
		expect(screen.queryByRole('option', { name: /Harbor Contact 91/ })).toBeNull();
		expect(screen.getByRole('button', { name: 'View task — Prepare launch' })).toBeVisible();
	});

	it('retires a shared-list draft, pending update, and restore recipe after same-ID withdrawal and reaccess', async () => {
		const list = { id: 'harbor-draft-91', name: 'Harbor Draft 91', role: 'owner', members: [] };
		const listTask = { ...parent, id: 'harbor-draft-task-91', title: 'Harbor draft task 91' };
		h.taskLists.set([list]);
		h.listTasks.set([listTask]);
		h.activeView.set({ kind: 'list', listId: list.id });
		const update = Promise.withResolvers<void>();
		h.updateListTask.mockReturnValueOnce(update.promise);
		h.createListTask.mockResolvedValue('harbor-restored-91');
		render(TasksApp);

		await fireEvent.click(await screen.findByRole('button', { name: 'Edit task — Harbor draft task 91' }));
		const editor = screen.getByRole('dialog', { name: 'Edit task' });
		await fireEvent.input(within(editor).getByLabelText('Title'), { target: { value: 'Stale Harbor draft 91' } });
		await fireEvent.click(within(editor).getByRole('button', { name: 'Save' }));
		expect(h.updateListTask).toHaveBeenCalledWith(list.id, listTask.id, expect.objectContaining({ title: 'Stale Harbor draft 91' }), false);
		expect(within(editor).getByRole('button', { name: 'Saving...' })).toBeDisabled();

		h.taskLists.set([]);
		h.listTasks.set([]);
		h.activeView.set({ kind: 'personal' });
		await settled();
		expect(screen.queryByRole('dialog', { name: 'Edit task' })).toBeNull();
		expect(screen.queryByDisplayValue('Stale Harbor draft 91')).toBeNull();

		h.taskLists.set([{ ...list, name: 'Harbor Reappeared 91' }]);
		h.listTasks.set([{ ...listTask, title: 'Harbor fresh task 91' }]);
		h.activeView.set({ kind: 'list', listId: list.id });
		await settled();
		expect(screen.queryByRole('dialog', { name: 'Edit task' })).toBeNull();
		expect(screen.queryByDisplayValue('Stale Harbor draft 91')).toBeNull();
		expect(screen.getByText('Harbor fresh task 91')).toBeVisible();

		update.reject(new Error('stale list edit failed 91'));
		await settled();
		expect(screen.queryByText('stale list edit failed 91')).toBeNull();
		expect(h.updateListTask).toHaveBeenCalledTimes(1);

		const freshDeleteButton = screen.getByRole('button', { name: 'Delete task — Harbor fresh task 91' });
		await vi.waitFor(() => expect(freshDeleteButton).toBeEnabled());
		await fireEvent.click(freshDeleteButton);
		const confirm = screen.getByRole('dialog', { name: 'Delete task — Harbor fresh task 91' });
		await fireEvent.click(within(confirm).getByRole('button', { name: 'Delete' }));
		await vi.waitFor(() => expect(h.deleteListTask).toHaveBeenCalledWith(list.id, listTask.id, false));
		await vi.waitFor(() => expect(h.showToast).toHaveBeenCalledWith('Task deleted', expect.objectContaining({ onAction: expect.any(Function) })));
		const restoreAction = h.showToast.mock.calls.at(-1)?.[1]?.onAction;
		if (typeof restoreAction !== 'function') throw new Error('Expected a restore action for the deleted shared-list task');

		h.taskLists.set([]);
		h.listTasks.set([]);
		h.activeView.set({ kind: 'personal' });
		await settled();
		h.taskLists.set([list]);
		h.listTasks.set([{ ...listTask, title: 'Harbor restored target 91' }]);
		h.activeView.set({ kind: 'list', listId: list.id });
		await settled();
		await restoreAction();

		expect(h.createListTask).not.toHaveBeenCalled();
		expect(h.updateListTask).toHaveBeenCalledTimes(1);
	});

	it('guards a dirty new task across Escape, keep editing, header close, and discard', async () => {
		render(TasksApp);
		await vi.waitFor(() => expect(h.loadTasks).toHaveBeenCalledTimes(1));
		await openDraft('Keep this draft');
		const title = screen.getByLabelText('Title');
		title.focus();
		await fireEvent.keyDown(document, { key: 'Escape' });
		expect(await screen.findByText('Unsaved changes')).toBeTruthy();
		await fireEvent.click(screen.getByRole('button', { name: 'Keep editing' }));
		await vi.waitFor(() => expect(screen.queryByText('Unsaved changes')).toBeNull());
		const keptDialog = screen.getByRole('dialog', { name: 'New task' });
		const keptTitle = within(keptDialog).getByLabelText('Title');
		expect(keptTitle).toHaveValue('Keep this draft');
		await vi.waitFor(() => expect(keptTitle).toHaveFocus());

		await fireEvent.click(within(keptDialog).getByRole('button', { name: 'Close' }));
		expect(await screen.findByText('Unsaved changes')).toBeTruthy();
		await fireEvent.click(screen.getByRole('button', { name: 'Discard changes' }));
		await vi.waitFor(() => expect(screen.queryByRole('dialog', { name: 'New task' })).toBeNull());
		expect(screen.queryByText('Unsaved changes')).toBeNull();
	});

	it('guards changes to an existing task and backdrop dismissal', async () => {
		render(TasksApp);
		await vi.waitFor(() => expect(screen.getByText('Prepare launch')).toBeTruthy());
		const editButton = screen.getByRole('button', { name: 'Edit task — Prepare launch' });
		await vi.waitFor(() => expect(editButton).toBeEnabled());
		await fireEvent.click(editButton);
		const dialog = screen.getByRole('dialog', { name: 'Edit task' });
		await fireEvent.input(within(dialog).getByLabelText('Title'), { target: { value: 'Prepare launch edited' } });
		const backdrop = dialog.parentElement;
		if (!backdrop) throw new Error('Expected dialog backdrop');
		await fireEvent.mouseDown(backdrop);
		expect(await screen.findByText('Unsaved changes')).toBeTruthy();
		await fireEvent.click(screen.getByRole('button', { name: 'Discard changes' }));
		await vi.waitFor(() => expect(screen.queryByRole('dialog', { name: 'Edit task' })).toBeNull());
		expect(screen.queryByText('Unsaved changes')).toBeNull();
	});

	it('retains a dirty new task when another New task is requested', async () => {
		render(TasksApp);
		await vi.waitFor(() => expect(h.loadTasks).toHaveBeenCalledTimes(1));
		const newTaskButton = screen.getByRole('button', { name: 'New task' });
		await openDraft('Do not replace');
		await fireEvent.click(newTaskButton);
		expect(await screen.findByText('Unsaved changes')).toBeTruthy();
		await fireEvent.click(screen.getByRole('button', { name: 'Keep editing' }));
		await vi.waitFor(() => expect(screen.queryByText('Unsaved changes')).toBeNull());
		const keptDialog = screen.getByRole('dialog', { name: 'New task' });
		expect(within(keptDialog).getByLabelText('Title')).toHaveValue('Do not replace');
	});

	it('retains a dirty new list name when another New list is requested', async () => {
		h.loadSession.mockResolvedValue({ capabilities: { 'urn:ietf:params:jmap:tasks': { sharedLists: true } } });
		render(TasksApp);
		const sidebar = document.querySelector<HTMLElement>('[data-pim-shell] aside.pim-sidebar');
		if (!sidebar) throw new Error('Expected PimShell sidebar');
		await vi.waitFor(() => expect(within(sidebar).getByRole('button', { name: 'New list' })).toBeTruthy());
		const newListButton = within(sidebar).getByRole('button', { name: 'New list' });
		await fireEvent.click(newListButton);
		const listDialog = screen.getByRole('dialog', { name: 'New list' });
		const listInput = listDialog.querySelector<HTMLInputElement>('input');
		if (!listInput) throw new Error('Expected list name input');
		await fireEvent.input(listInput, { target: { value: 'Keep this list' } });
		await fireEvent.click(newListButton);
		expect(await screen.findByText('Unsaved changes')).toBeTruthy();
		await fireEvent.click(screen.getByRole('button', { name: 'Keep editing' }));
		await vi.waitFor(() => expect(screen.queryByText('Unsaved changes')).toBeNull());
		const keptDialog = screen.getByRole('dialog', { name: 'New list' });
		const keptInput = keptDialog.querySelector<HTMLInputElement>('input');
		if (!keptInput) throw new Error('Expected retained list name input');
		expect(keptInput).toHaveValue('Keep this list');
	});

	it('closes clean task and list forms without prompting', async () => {
		h.loadSession.mockResolvedValue({ capabilities: { 'urn:ietf:params:jmap:tasks': { sharedLists: true } } });
		render(TasksApp);
		await vi.waitFor(() => expect(h.loadTasks).toHaveBeenCalledTimes(1));
		await fireEvent.click(screen.getByRole('button', { name: 'New task' }));
		const taskDialog = screen.getByRole('dialog', { name: 'New task' });
		await fireEvent.click(within(taskDialog).getByRole('button', { name: 'Cancel' }));
		await vi.waitFor(() => expect(screen.queryByRole('dialog', { name: 'New task' })).toBeNull());
		expect(screen.queryByText('Unsaved changes')).toBeNull();

		const sidebar = document.querySelector<HTMLElement>('[data-pim-shell] aside.pim-sidebar');
		if (!sidebar) throw new Error('Expected PimShell sidebar');
		await vi.waitFor(() => expect(within(sidebar).getByRole('button', { name: 'New list' })).toBeTruthy());
		await fireEvent.click(within(sidebar).getByRole('button', { name: 'New list' }));
		const listDialog = screen.getByRole('dialog', { name: 'New list' });
		await fireEvent.click(within(listDialog).getByRole('button', { name: 'Close' }));
		await vi.waitFor(() => expect(screen.queryByRole('dialog', { name: 'New list' })).toBeNull());
		expect(screen.queryByText('Unsaved changes')).toBeNull();
	});

	it('guards an unsaved shared list rename on Escape', async () => {
		h.loadSession.mockResolvedValue({ capabilities: { 'urn:ietf:params:jmap:tasks': { sharedLists: true } } });
		h.taskLists.set([{ id: 'l1', name: 'Team Plan', role: 'owner', color: '#123456', openCount: 2, members: [] }]);
		render(TasksApp);
		const sidebar = document.querySelector<HTMLElement>('[data-pim-shell] aside.pim-sidebar');
		if (!sidebar) throw new Error('Expected PimShell sidebar');
		await vi.waitFor(() => expect(within(sidebar).getByRole('button', { name: 'Manage Team Plan' })).toBeTruthy());
		await fireEvent.click(within(sidebar).getByRole('button', { name: 'Manage Team Plan' }));
		await fireEvent.click(screen.getByRole('menuitem', { name: 'Rename' }));
		const dialog = screen.getByRole('dialog', { name: 'Rename' });
		const nameInput = dialog.querySelector<HTMLInputElement>('input');
		if (!nameInput) throw new Error('Expected rename input');
		await fireEvent.input(nameInput, { target: { value: 'Team Roadmap' } });
		nameInput.focus();
		await fireEvent.keyDown(document, { key: 'Escape' });
		expect(await screen.findByText('Unsaved changes')).toBeTruthy();
		await fireEvent.click(screen.getByRole('button', { name: 'Keep editing' }));
		await vi.waitFor(() => expect(screen.queryByText('Unsaved changes')).toBeNull());
		const keptDialog = screen.getByRole('dialog', { name: 'Rename' });
		const keptInput = keptDialog.querySelector<HTMLInputElement>('input');
		if (!keptInput) throw new Error('Expected retained rename input');
		expect(keptInput).toHaveValue('Team Roadmap');
	});

	it('localizes task modal and list actions across EN, DE, and ZH without losing an unsaved title', async () => {
		const { switchLocale, t } = await import('$lib/i18n');
		try {
			await switchLocale('en');
			render(TasksApp);
			await vi.waitFor(() => expect(h.loadTasks).toHaveBeenCalled());
			expect(screen.getByRole('button', { name: 'New task' })).toBeVisible();
			expect(screen.getByPlaceholderText('Search tasks')).toBeVisible();
			expect(screen.getByLabelText('Search tasks')).toBeVisible();

			await fireEvent.click(screen.getByRole('button', { name: 'New task' }));
			expect(screen.getByRole('dialog', { name: 'New task' })).toBeVisible();
			expect(screen.getByLabelText('Title')).toBeVisible();
			expect(screen.getByLabelText('Description')).toBeVisible();
			expect(screen.getByRole('button', { name: 'Save' })).toBeVisible();
			await fireEvent.input(screen.getByLabelText('Title'), { target: { value: 'Draft across locales 901' } });
			await fireEvent.input(screen.getByLabelText('Description'), { target: { value: 'Draft description across locales 901' } });

			for (const code of ['de', 'zh'] as const) {
				await switchLocale(code);
				await settled();
				expect(t('tasks.form.new')).not.toBe('New task');
				expect(t('tasks.form.title')).not.toBe('Title');
				expect(t('tasks.form.description')).not.toBe('Description');
				expect(t('tasks.form.save')).not.toBe('Save');
				expect(t('tasks.form.search')).not.toBe('Search tasks');
				expect(screen.getByRole('dialog', { name: t('tasks.form.new') })).toBeVisible();
				expect(screen.getByLabelText(t('tasks.form.title'))).toHaveValue('Draft across locales 901');
				expect(screen.getByLabelText(t('tasks.form.description'))).toHaveValue('Draft description across locales 901');
				expect(screen.getByRole('button', { name: t('tasks.form.save') })).toBeVisible();
			}

			await switchLocale('en');
			await settled();
			expect(screen.getByRole('dialog', { name: 'New task' })).toBeVisible();
			expect(screen.getByLabelText('Title')).toHaveValue('Draft across locales 901');
			expect(screen.getByLabelText('Description')).toHaveValue('Draft description across locales 901');
			expect(screen.getByRole('button', { name: 'Save' })).toBeVisible();
			await fireEvent.click(within(screen.getByRole('dialog', { name: 'New task' })).getByRole('button', { name: 'Cancel' }));
			await fireEvent.click(screen.getByRole('button', { name: 'Discard changes' }));
			await vi.waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());

			for (const code of ['de', 'zh'] as const) {
				await switchLocale(code);
				await settled();
				expect(screen.getByRole('button', { name: t('tasks.form.new') })).toBeVisible();
				expect(screen.getByPlaceholderText(t('tasks.form.search'))).toBeVisible();
				expect(screen.getByLabelText(t('tasks.form.search'))).toBeVisible();
			}
		} finally {
			await switchLocale('en');
		}
	});

	it('localizes the edit modal while preserving unsaved task fields across EN, DE, and ZH', async () => {
		const { switchLocale, t } = await import('$lib/i18n');
		try {
			await switchLocale('en');
			render(TasksApp);
			await vi.waitFor(() => expect(screen.getByText('Prepare launch')).toBeTruthy());
			const editButton = screen.getByRole('button', { name: 'Edit task — Prepare launch' });
			await vi.waitFor(() => expect(editButton).toBeEnabled());
			await fireEvent.click(editButton);
			expect(screen.getByRole('dialog', { name: 'Edit task' })).toBeVisible();
			expect(screen.getByLabelText('Title')).toHaveValue('Prepare launch');
			expect(screen.getByLabelText('Description')).toHaveValue('Coordinate the release checklist');
			expect(screen.getByRole('button', { name: 'Save' })).toBeVisible();
			await fireEvent.input(screen.getByLabelText('Title'), { target: { value: 'Prepare launch localized draft 901' } });

			for (const code of ['de', 'zh'] as const) {
				await switchLocale(code);
				await settled();
				expect(t('tasks.form.edit')).not.toBe('Edit task');
				expect(t('tasks.form.title')).not.toBe('Title');
				expect(t('tasks.form.description')).not.toBe('Description');
				expect(t('tasks.form.save')).not.toBe('Save');
				expect(screen.getByRole('dialog', { name: t('tasks.form.edit') })).toBeVisible();
				expect(screen.getByLabelText(t('tasks.form.title'))).toHaveValue('Prepare launch localized draft 901');
				expect(screen.getByLabelText(t('tasks.form.description'))).toHaveValue('Coordinate the release checklist');
				expect(screen.getByRole('button', { name: t('tasks.form.save') })).toBeVisible();
			}
		} finally {
			await switchLocale('en');
		}
	});

	it.each(['de', 'zh'] as const)('announces deletion and restoration as a new copy in %s', async (language) => {
		const { switchLocale, t } = await import('$lib/i18n');
		try {
			await switchLocale(language);
			render(TasksApp);
			await vi.waitFor(() => expect(h.loadTasks).toHaveBeenCalled());
			const name = t('tasks.board.delete') + ' — ' + parent.title;
			await fireEvent.click(screen.getByRole('button', { name }));
			const review = within(screen.getByRole('dialog', { name }));
			await fireEvent.click(review.getByRole('button', { name: t('common.delete') }));
			await vi.waitFor(() => expect(h.showToast).toHaveBeenCalledWith(t('tasks.receipt.deleted'), expect.objectContaining({
				actionLabel: t('tasks.receipt.restore'), onAction: expect.any(Function),
			})));
			await h.showToast.mock.calls[0][1].onAction();
			expect(h.showToast).toHaveBeenCalledWith(t('tasks.receipt.restored'), { variant: 'success' });
			expect(h.createTask).toHaveBeenCalledTimes(1);
		} finally {
			await switchLocale('en');
		}
	});

	it.each(['de', 'zh'] as const)('localizes board status and priority labels in %s', async (language) => {
		const { switchLocale, t } = await import('$lib/i18n');
		try {
			await switchLocale(language);
			render(TasksApp);
			await vi.waitFor(() => expect(screen.getByText(parent.title)).toBeVisible());
			const launch = within(screen.getByRole('row', { name: new RegExp(parent.title) }));
			expect(launch.getByRole('cell', { name: t('tasks.board.needsAction') })).toBeVisible();
			expect(launch.getByRole('cell', { name: t('tasks.board.priorityHigh') })).toBeVisible();
			expect(launch.getByRole('checkbox', {
				name: t('tasks.board.complete') + ' — ' + parent.title,
			})).not.toBeChecked();
			const support = within(screen.getByRole('row', { name: new RegExp(child.title) }));
			expect(support.getByRole('cell', { name: t('tasks.board.completed') })).toBeVisible();
			expect(support.getByRole('cell', { name: t('tasks.board.priorityLow') })).toBeVisible();
			expect(support.getByRole('checkbox', {
				name: t('tasks.board.reopenTask') + ' — ' + child.title,
			})).toBeChecked();

			h.viewMode.set('kanban');
			const todo = within(await screen.findByRole('list', { name: t('tasks.board.needsAction') }));
			expect(todo.getByText(t('tasks.board.priorityHigh'))).toBeVisible();
			expect(screen.getByRole('list', { name: t('tasks.board.completed') })).toBeVisible();
		} finally {
			await switchLocale('en');
		}
	});

	it.each(['de', 'zh'] as const)('localizes filtered miss, empty board copy and clear action in %s', async (language) => {
		const { switchLocale, t } = await import('$lib/i18n');
		try {
			await switchLocale(language);
			h.tasks.set([]);
			h.searchText.set('no-such-task-901');
			render(TasksApp);
			expect(t('tasks.board.noResults')).not.toBe('No tasks match these filters.');
			expect(await screen.findByText(t('tasks.board.noResults'))).toBeVisible();
			expect(screen.queryByText(t('tasks.board.empty'))).toBeNull();
			await fireEvent.click(screen.getByRole('button', { name: t('tasks.board.clear') }));
			await vi.waitFor(() => expect(h.searchText.value).toBe(''));
			expect(await screen.findByText(t('tasks.board.empty'))).toBeVisible();
			expect(screen.queryByText(t('tasks.board.noResults'))).toBeNull();
		} finally {
			await switchLocale('en');
		}
	});

	it('withdraws editor, list state and retained copy callback on real auth teardown followed by the same person', async () => {
		const { reset: logout, user } = await import('$lib/stores/auth');
		const member = { email: 'member@example.test', userId: 42, isAdmin: false, hasMailbox: true, accountType: 'member' } as const;
		user.set(member);
		h.taskLists.set([{ id: '29', name: 'Team Plan', role: 'member', openCount: 1, members: [] }]);
		const page = render(TasksApp);
		try {
			await vi.waitFor(() => expect(h.loadTasks).toHaveBeenCalledTimes(1));
			await fireEvent.click(screen.getByRole('button', { name: 'Delete task — Prepare launch' }));
			await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Delete' }));
			await vi.waitFor(() => expect(h.showToast).toHaveBeenCalledTimes(1));
			const restore = h.showToast.mock.calls[0][1].onAction;
			await openDraft('First session draft');
			logout();
			user.set(member);
			await settled();
			expect(screen.queryByDisplayValue('First session draft')).toBeNull();
			expect(screen.queryByText('Team Plan')).toBeNull();
			expect(screen.queryByText('Prepare launch')).toBeNull();
			await restore();
			expect(h.createTask).not.toHaveBeenCalled();
		} finally {
			page.unmount();
			user.set(null);
		}
	});

	it('uses the compact status control for personal task queries', async () => {
		render(TasksApp);
		await vi.waitFor(() => expect(h.loadTasks).toHaveBeenCalledTimes(1));
		const topbar = document.querySelector<HTMLElement>('[data-pim-shell] .pim-topbar');
		if (!topbar) throw new Error('Expected PimShell topbar');
		const status = within(topbar).getByRole('combobox', { name: 'Filter by status' });
		await fireEvent.change(status, { target: { value: 'completed' } });
		await vi.waitFor(() => expect(h.loadTasks).toHaveBeenLastCalledWith({ status: 'completed' }, expect.any(Object)));
		expect(h.statusFilter.value).toBe('completed');
	});

	it('filters assigned and shared rows locally and clears local filters on scope switches', async () => {
		const list = { id: 'list-filter-fixture', name: 'Filter Board', role: 'owner', members: [] };
		const assignedOpen = { id: 'assigned-open-fixture', title: 'Assigned open fixture', status: 'needs-action', ownerEmail: 'sample@example.test', ownerName: 'Owner', listName: 'Filter Board', dueAt: '2026-07-30T09:00:00Z' };
		const assignedDone = { ...assignedOpen, id: 'assigned-done-fixture', title: 'Assigned done fixture', status: 'completed' };
		const listOpen = { ...parent, id: 'list-open-fixture', title: 'List open fixture' };
		const listDone = { ...parent, id: 'list-done-fixture', title: 'List done fixture', status: 'completed' };
		h.loadSession.mockResolvedValue({ capabilities: { 'urn:ietf:params:jmap:tasks': { sharedLists: true } } });
		h.taskLists.set([list]);
		h.activeView.set({ kind: 'assigned' });
		h.assignedTasks.set([assignedOpen, assignedDone]);
		h.listTasks.set([listOpen, listDone]);
		render(TasksApp);
		await vi.waitFor(() => expect(screen.getByText('Assigned open fixture')).toBeVisible());
		const topbar = document.querySelector<HTMLElement>('[data-pim-shell] .pim-topbar');
		if (!topbar) throw new Error('Expected PimShell topbar');
		const scopeQuery = { name: 'Scope' };
		const statusQuery = { name: 'Filter by status' };
		const scopeSelect = () => within(topbar).getByRole('combobox', scopeQuery);
		const statusSelect = () => within(topbar).getByRole('combobox', statusQuery);
		const switchToScope = async (name: string) => {
			const select = scopeSelect();
			const optionValue = within(select).getByRole('option', { name }).getAttribute('value');
			expect(optionValue).not.toBeNull();
			await fireEvent.change(select, { target: { value: optionValue ?? '' } });
		};

		await fireEvent.change(statusSelect(), { target: { value: 'completed' } });
		await settled();
		expect(screen.getByText('Assigned done fixture')).toBeVisible();
		expect(screen.queryByText('Assigned open fixture')).toBeNull();
		expect(screen.queryByText('Prepare launch')).toBeNull();
		expect(h.setAssignedStatus).not.toHaveBeenCalled();
		expect(h.statusFilter.value).toBeNull();

		await switchToScope('Filter Board');
		expect(h.setActiveView).toHaveBeenLastCalledWith({ kind: 'list', listId: list.id });
		h.activeView.set({ kind: 'list', listId: list.id });
		await settled();
		expect(await screen.findByText('List open fixture')).toBeVisible();
		expect(screen.getByText('List done fixture')).toBeVisible();
		expect(screen.queryByText('Assigned open fixture')).toBeNull();
		expect(screen.queryByText('Assigned done fixture')).toBeNull();

		await fireEvent.change(statusSelect(), { target: { value: 'needs-action' } });
		await settled();
		expect(screen.getByText('List open fixture')).toBeVisible();
		expect(screen.queryByText('List done fixture')).toBeNull();
		expect(screen.queryByText('Prepare launch')).toBeNull();
		expect(h.statusFilter.value).toBeNull();

		await switchToScope('Assigned to me');
		expect(h.setActiveView).toHaveBeenLastCalledWith({ kind: 'assigned' });
		h.activeView.set({ kind: 'assigned' });
		await settled();
		expect(await screen.findByText('Assigned open fixture')).toBeVisible();
		expect(screen.getByText('Assigned done fixture')).toBeVisible();

		await switchToScope('Filter Board');
		expect(h.setActiveView).toHaveBeenLastCalledWith({ kind: 'list', listId: list.id });
		h.activeView.set({ kind: 'list', listId: list.id });
		await settled();
		expect(await screen.findByText('List open fixture')).toBeVisible();
		expect(screen.getByText('List done fixture')).toBeVisible();
		expect(h.setAssignedStatus).not.toHaveBeenCalled();
	});

	it('does not show a fresh task CTA when assigned or shared local filters match no rows', async () => {
		const list = { id: 'list-empty-filter-fixture', name: 'Empty Filter Board', role: 'owner', members: [] };
		const assignedOpen = { id: 'assigned-filter-miss-fixture', title: 'Assigned filter miss fixture', status: 'needs-action', ownerEmail: 'sample@example.test', ownerName: 'Owner', listName: 'Empty Filter Board', dueAt: '2026-07-30T09:00:00Z' };
		const listOpen = { ...parent, id: 'list-filter-miss-fixture', title: 'List filter miss fixture' };
		h.loadSession.mockResolvedValue({ capabilities: { 'urn:ietf:params:jmap:tasks': { sharedLists: true } } });
		h.taskLists.set([list]);
		h.activeView.set({ kind: 'assigned' });
		h.assignedTasks.set([assignedOpen]);
		h.listTasks.set([listOpen]);
		render(TasksApp);
		await vi.waitFor(() => expect(screen.getByText('Assigned filter miss fixture')).toBeVisible());
		const topbar = document.querySelector<HTMLElement>('[data-pim-shell] .pim-topbar');
		if (!topbar) throw new Error('Expected PimShell topbar');
		const scopeQuery = { name: 'Scope' };
		const statusQuery = { name: 'Filter by status' };

		await fireEvent.change(within(topbar).getByRole('combobox', statusQuery), { target: { value: 'completed' } });
		await settled();
		expect(screen.queryByText(/create your first task/i)).toBeNull();
		expect(screen.getByText(/no tasks match/i)).toBeVisible();

		const scope = within(topbar).getByRole('combobox', scopeQuery);
		const listValue = within(scope).getByRole('option', { name: 'Empty Filter Board' }).getAttribute('value');
		expect(listValue).not.toBeNull();
		await fireEvent.change(scope, { target: { value: listValue ?? '' } });
		expect(h.setActiveView).toHaveBeenLastCalledWith({ kind: 'list', listId: list.id });
		h.activeView.set({ kind: 'list', listId: list.id });
		await settled();
		expect(await screen.findByText('List filter miss fixture')).toBeVisible();

		await fireEvent.change(within(topbar).getByRole('combobox', statusQuery), { target: { value: 'completed' } });
		await settled();
		expect(screen.queryByText(/create your first task/i)).toBeNull();
		expect(screen.getByText(/no tasks match/i)).toBeVisible();
	});

	it('renders a visible accessible row when a personal query matches only a child task', async () => {
		h.tasks.set([child]);
		h.searchText.set('Notify');
		h.statusFilter.set('completed');
		render(TasksApp);
		const row = await screen.findByRole('row', { name: /Notify support/i });
		expect(row).toBeVisible();
	});

	it('keeps an uncertain shared-list delete visible until an explicit list refresh', async () => {
		const list = { id: 'list-delete-uncertain-91', name: 'Uncertain Delete Board 91', role: 'owner', members: [] };
		const listTask = { ...parent, id: 'list-delete-task-91', title: 'Uncertain delete task 91' };
		h.taskLists.set([list]);
		h.listTasks.set([listTask]);
		h.activeView.set({ kind: 'list', listId: list.id });
		h.refreshListTaskTarget.mockResolvedValue(true);
		h.deleteListTask.mockRejectedValueOnce(new Error('synthetic delete transport detail 901'));
		render(TasksApp);

		await fireEvent.click(await screen.findByRole('button', { name: 'Delete task — Uncertain delete task 91' }));
		const confirm = screen.getByRole('dialog', { name: 'Delete task — Uncertain delete task 91' });
		await fireEvent.click(within(confirm).getByRole('button', { name: 'Delete' }));
		await vi.waitFor(() => expect(h.deleteListTask).toHaveBeenCalledTimes(1));

		const alert = await within(confirm).findByRole('alert');
		expect(alert).toBeVisible();
		expect(alert.textContent ?? '').not.toContain('synthetic delete transport detail 901');
		expect(screen.getByText('Uncertain delete task 91')).toBeVisible();
		expect(screen.queryByText('Restore copy')).toBeNull();
		expect(h.showToast.mock.calls.some((call) => call[1]?.actionLabel === 'Restore copy')).toBe(false);
		expect(h.deleteListTask).toHaveBeenCalledTimes(1);
		expect(h.refreshListTaskTarget).not.toHaveBeenCalled();

		expect(within(confirm).getByRole('button', { name: 'Delete' })).toBeDisabled();
		await fireEvent.click(screen.getByRole('button', { name: 'Refresh list' }));
		await vi.waitFor(() => expect(h.refreshListTaskTarget).toHaveBeenCalledTimes(1));
		await settled();
		expect(screen.getByText('Uncertain delete task 91')).toBeVisible();

		await fireEvent.click(screen.getByRole('button', { name: 'Delete task — Uncertain delete task 91' }));
		const retry = screen.getByRole('dialog', { name: 'Delete task — Uncertain delete task 91' });
		await fireEvent.click(within(retry).getByRole('button', { name: 'Delete' }));
		await vi.waitFor(() => expect(h.deleteListTask).toHaveBeenCalledTimes(2));
	});

	it('does not revive a retired shared-list restore action after route unmount', async () => {
		const list = { id: 'list-unmount-91', name: 'Unmount Board 91', role: 'owner', members: [] };
		const listTask = { ...parent, id: 'list-unmount-task-91', title: 'Unmount task 91' };
		h.taskLists.set([list]);
		h.listTasks.set([listTask]);
		h.activeView.set({ kind: 'list', listId: list.id });
		h.createListTask.mockResolvedValue('restored-unmount-91');
		const view = render(TasksApp);

		await fireEvent.click(await screen.findByRole('button', { name: 'Delete task — Unmount task 91' }));
		const confirm = screen.getByRole('dialog', { name: 'Delete task — Unmount task 91' });
		await fireEvent.click(within(confirm).getByRole('button', { name: 'Delete' }));
		await vi.waitFor(() => expect(h.deleteListTask).toHaveBeenCalledTimes(1));
		await vi.waitFor(() => expect(h.showToast).toHaveBeenCalledWith('Task deleted', expect.objectContaining({ onAction: expect.any(Function) })));
		const restoreAction = h.showToast.mock.calls.at(-1)?.[1]?.onAction;
		if (typeof restoreAction !== 'function') throw new Error('Expected a stale restore action after list delete');

		view.unmount();
		h.taskLists.set([]);
		h.listTasks.set([]);
		h.activeView.set({ kind: 'personal' });
		h.taskLists.set([list]);
		h.listTasks.set([{ ...listTask, title: 'Unmount task restored 91' }]);
		h.activeView.set({ kind: 'list', listId: list.id });
		await settled();
		await restoreAction();

		expect(h.createListTask).not.toHaveBeenCalled();
		expect(h.createTask).not.toHaveBeenCalled();
		expect(h.deleteListTask).toHaveBeenCalledTimes(1);
	});

	it.each(['assigned', 'list'] as const)('does not offer a false empty state while a %s view loads or fails', async (kind) => {
		h.activeView.set(kind === 'assigned' ? { kind } : { kind, listId: '29' });
		h.taskLists.set([{ id: '29', name: 'Studio', role: 'member', members: [] }]);
		h.listViewLoading.set(true);
		render(TasksApp);
		await vi.waitFor(() => expect(h.loadTasks).toHaveBeenCalledTimes(1));
		expect(screen.getByRole('status')).toHaveAttribute('aria-busy', 'true');
		expect(screen.queryByText(/first task|Nothing assigned/)).toBeNull();
		h.listLoadError.set({ listId: kind === 'list' ? '29' : null, cause: new Error('unavailable') });
		h.listViewLoading.set(false);
		await settled();
		expect(screen.getByRole('alert')).toBeVisible();
		expect(screen.queryByText(/first task|Nothing assigned/)).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(h.setActiveView).toHaveBeenCalledWith(h.activeView.value);
	});

	it('ignores a completed mention search after the comment caret has moved', async () => {
		const deferred = Promise.withResolvers<{ id: string; displayName: string; email: string }[]>();
		h.galSearch.mockReturnValueOnce(deferred.promise);
		render(TasksApp);
		await fireEvent.click(await screen.findByRole('button', { name: 'View task — Prepare launch' }));
		const editor = screen.getByRole('textbox', { name: 'Comment' }) as HTMLTextAreaElement;
		await fireEvent.input(editor, { target: { value: 'Ping @Ka', selectionStart: 8 } });
		await vi.waitFor(() => expect(h.galSearch).toHaveBeenCalledWith('Ka', 8));
		editor.setSelectionRange(0, 0);
		await fireEvent.keyUp(editor, { key: 'Home' });
		deferred.resolve([{ id: '43', displayName: 'Kai', email: 'kai@example.test' }]);
		await deferred.promise;
		await settled();
		expect(screen.queryByRole('option', { name: /Kai/ })).toBeNull();
		await fireEvent.keyDown(editor, { key: 'Enter' });
		expect(editor).toHaveValue('Ping @Ka');
		expect(h.taskCommentCreate).not.toHaveBeenCalled();
	});
	it('opens blank new task and list drafts after explicit discard', async () => {
		h.loadSession.mockResolvedValue({ capabilities: { 'urn:ietf:params:jmap:tasks': { sharedLists: true } } });
		render(TasksApp);
		await vi.waitFor(() => expect(h.loadTasks).toHaveBeenCalledTimes(1));
		const newTaskButton = screen.getByRole('button', { name: 'New task' });
		await openDraft('Discard task draft');
		await fireEvent.click(newTaskButton);
		await screen.findByText('Unsaved changes');
		await fireEvent.click(screen.getByRole('button', { name: 'Discard changes' }));
		await vi.waitFor(() => expect(screen.queryByText('Unsaved changes')).toBeNull());
		const taskDialog = screen.getByRole('dialog', { name: 'New task' });
		expect(within(taskDialog).getByLabelText('Title')).toHaveValue('');
		await fireEvent.click(within(taskDialog).getByRole('button', { name: 'Cancel' }));
		await vi.waitFor(() => expect(screen.queryByRole('dialog', { name: 'New task' })).toBeNull());
		const sidebar = document.querySelector<HTMLElement>('[data-pim-shell] aside.pim-sidebar');
		if (!sidebar) throw new Error('Expected PimShell sidebar');
		await vi.waitFor(() => expect(within(sidebar).getByRole('button', { name: 'New list' })).toBeTruthy());
		const newListButton = within(sidebar).getByRole('button', { name: 'New list' });
		await fireEvent.click(newListButton);
		const listDialog = screen.getByRole('dialog', { name: 'New list' });
		const input = within(listDialog).getByLabelText('Shared lists');
		await fireEvent.input(input, { target: { value: 'Discard list draft' } });
		await fireEvent.click(newListButton);
		await screen.findByText('Unsaved changes');
		await fireEvent.click(screen.getByRole('button', { name: 'Discard changes' }));
		await vi.waitFor(() => expect(screen.queryByText('Unsaved changes')).toBeNull());
		const freshList = screen.getByRole('dialog', { name: 'New list' });
		const freshInput = within(freshList).getByLabelText('Shared lists');
		expect(freshInput).toHaveValue('');
	});

	it('keeps a denied new list draft editable with a local safe alert', async () => {
		h.loadSession.mockResolvedValue({ capabilities: { 'urn:ietf:params:jmap:tasks': { sharedLists: true } } });
		h.createTaskList.mockRejectedValueOnce(Object.assign(new Error('synthetic list denial 901'), { status: 403 }));
		render(TasksApp);
		const sidebar = document.querySelector<HTMLElement>('[data-pim-shell] aside.pim-sidebar');
		if (!sidebar) throw new Error('Expected PimShell sidebar');
		await vi.waitFor(() => expect(within(sidebar).getByRole('button', { name: 'New list' })).toBeTruthy());
		await fireEvent.click(within(sidebar).getByRole('button', { name: 'New list' }));
		const dialog = screen.getByRole('dialog', { name: 'New list' });
		const input = within(dialog).getByLabelText('Shared lists');
		await fireEvent.input(input, { target: { value: 'Team list 901' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
		await vi.waitFor(() => expect(h.createTaskList).toHaveBeenCalledWith('Team list 901'));
		const alert = await within(dialog).findByRole('alert');
		expect(alert).toBeVisible();
		expect(alert.textContent ?? '').not.toContain('synthetic list denial 901');
		expect(input).toHaveValue('Team list 901');
		expect(input).toBeEnabled();
		await fireEvent.input(input, { target: { value: 'Team list 901 revised' } });
		expect(input).toHaveValue('Team list 901 revised');
	});

	it('keeps personal delete locked through failed delete and refresh until retry', async () => {
		h.tasks.set([parent]);
		h.deleteTask.mockRejectedValueOnce(new Error('synthetic task delete denial 901'));
		render(TasksApp);
		await fireEvent.click(await screen.findByRole('button', { name: 'Delete task — Prepare launch' }));
		const confirm = screen.getByRole('dialog', { name: 'Delete task — Prepare launch' });
		await fireEvent.click(within(confirm).getByRole('button', { name: 'Delete' }));
		await vi.waitFor(() => expect(h.deleteTask).toHaveBeenCalledTimes(1));
		const alert = await within(confirm).findByRole('alert');
		expect(alert).toBeVisible();
		expect(alert.textContent ?? '').not.toContain('synthetic task delete denial 901');
		const deleteButton = within(confirm).getByRole('button', { name: 'Delete' });
		expect(deleteButton).toBeDisabled();
		h.loadTasks.mockRejectedValueOnce(new Error('synthetic task refresh failure 901'));
		await fireEvent.click(screen.getByRole('button', { name: 'Refresh list' }));
		await vi.waitFor(() => expect(h.loadTasks).toHaveBeenCalledTimes(2));
		await settled();
		expect(deleteButton).toBeDisabled();
		h.loadTasks.mockResolvedValueOnce(true);
		await fireEvent.click(screen.getByRole('button', { name: 'Refresh list' }));
		await vi.waitFor(() => expect(h.loadTasks).toHaveBeenCalledTimes(3));
		await vi.waitFor(() => expect(screen.queryByRole('dialog', { name: 'Delete task — Prepare launch' })).toBeNull());
		await fireEvent.click(screen.getByRole('button', { name: 'Delete task — Prepare launch' }));
		const retry = screen.getByRole('dialog', { name: 'Delete task — Prepare launch' });
		await fireEvent.click(within(retry).getByRole('button', { name: 'Delete' }));
		await vi.waitFor(() => expect(h.deleteTask).toHaveBeenCalledTimes(2));
	});

	async function failPersonalTaskDelete() {
		h.tasks.set([parent]);
		h.deleteTask.mockRejectedValueOnce(new Error('task delete failed'));
		render(TasksApp);
		await vi.waitFor(() => expect(h.loadTasks).toHaveBeenCalledTimes(1));
		await settled();
		await fireEvent.click(await screen.findByRole('button', { name: 'Delete task — Prepare launch' }));
		const confirm = screen.getByRole('dialog', { name: 'Delete task — Prepare launch' });
		await fireEvent.click(within(confirm).getByRole('button', { name: 'Delete' }));
		await vi.waitFor(() => expect(h.deleteTask).toHaveBeenCalledTimes(1));
		await within(confirm).findByRole('alert');
		return confirm;
	}

	async function retryPersonalTaskDelete() {
		await fireEvent.click(await screen.findByRole('button', { name: 'Delete task — Prepare launch' }));
		const confirm = screen.getByRole('dialog', { name: 'Delete task — Prepare launch' });
		await fireEvent.click(within(confirm).getByRole('button', { name: 'Delete' }));
		await vi.waitFor(() => expect(h.deleteTask).toHaveBeenCalledTimes(2));
		await vi.waitFor(() => expect(h.showToast).toHaveBeenCalledWith('Task deleted', expect.objectContaining({
			actionLabel: 'Restore copy', onAction: expect.any(Function),
		})));
	}

	it('keeps a personal uncertain delete locked when its check read is superseded before publication', async () => {
		const confirm = await failPersonalTaskDelete();
		const checkRead = Promise.withResolvers<boolean>();
		const newerRead = Promise.withResolvers<boolean>();
		h.loadTasks.mockReturnValueOnce(checkRead.promise).mockReturnValueOnce(newerRead.promise);

		await fireEvent.click(within(confirm).getByRole('button', { name: 'Refresh list' }));
		await vi.waitFor(() => expect(h.loadTasks).toHaveBeenCalledTimes(2));
		h.searchText.set('Prepare');
		await vi.waitFor(() => expect(h.loadTasks).toHaveBeenCalledTimes(3));

		expect(h.loadTasks.mock.calls[1][1].isCurrent()).toBe(false);
		expect(h.loadTasks.mock.calls[2][0]).toMatchObject({ text: 'Prepare' });
		newerRead.resolve(true);
		await newerRead.promise;
		checkRead.resolve(false);
		await checkRead.promise;
		await vi.waitFor(() => expect(within(confirm).getByRole('alert')).toHaveTextContent('The task list could not be loaded. Try again.'));
		expect(within(confirm).getByRole('button', { name: 'Refresh list' })).toBeEnabled();
		expect(screen.getByRole('dialog', { name: 'Delete task — Prepare launch' })).toBeVisible();
		expect(within(confirm).getByRole('button', { name: 'Delete' })).toBeDisabled();
		expect(h.deleteTask).toHaveBeenCalledTimes(1);

		h.loadTasks.mockResolvedValueOnce(true);
		await fireEvent.click(within(confirm).getByRole('button', { name: 'Refresh list' }));
		await vi.waitFor(() => expect(h.loadTasks).toHaveBeenCalledTimes(4));
		await vi.waitFor(() => expect(screen.queryByRole('dialog', { name: 'Delete task — Prepare launch' })).toBeNull());
		await retryPersonalTaskDelete();
	});

	it('requires a published result even if the personal store alone supersedes the check', async () => {
		const confirm = await failPersonalTaskDelete();
		h.loadTasks.mockResolvedValueOnce(false);
		await fireEvent.click(within(confirm).getByRole('button', { name: 'Refresh list' }));
		await vi.waitFor(() => expect(within(confirm).getByRole('alert')).toHaveTextContent('The task list could not be loaded. Try again.'));
		expect(within(confirm).getByRole('button', { name: 'Delete' })).toBeDisabled();
		expect(h.deleteTask).toHaveBeenCalledTimes(1);
		h.loadTasks.mockResolvedValueOnce(true);
		await fireEvent.click(within(confirm).getByRole('button', { name: 'Refresh list' }));
		await vi.waitFor(() => expect(screen.queryByRole('dialog', { name: 'Delete task — Prepare launch' })).toBeNull());
		await retryPersonalTaskDelete();
	});

	it('keeps a personal uncertain delete locked when its check read aborts', async () => {
		const confirm = await failPersonalTaskDelete();
		h.loadTasks.mockRejectedValueOnce(Object.assign(new Error('check read cancelled'), { name: 'AbortError' }));

		await fireEvent.click(within(confirm).getByRole('button', { name: 'Refresh list' }));
		await vi.waitFor(() => expect(h.loadTasks).toHaveBeenCalledTimes(2));
		await settled();
		expect(screen.getByRole('dialog', { name: 'Delete task — Prepare launch' })).toBeVisible();
		expect(within(confirm).getByRole('button', { name: 'Delete' })).toBeDisabled();
		expect(within(confirm).getByRole('button', { name: 'Refresh list' })).toBeEnabled();
		expect(h.deleteTask).toHaveBeenCalledTimes(1);

		h.loadTasks.mockResolvedValueOnce(true);
		await fireEvent.click(within(confirm).getByRole('button', { name: 'Refresh list' }));
		await vi.waitFor(() => expect(h.loadTasks).toHaveBeenCalledTimes(3));
		await vi.waitFor(() => expect(screen.queryByRole('dialog', { name: 'Delete task — Prepare launch' })).toBeNull());
		await retryPersonalTaskDelete();
	});

	it('keeps a personal uncertain delete locked when its check read is discarded by a cancelled dialog', async () => {
		const confirm = await failPersonalTaskDelete();
		const checkRead = Promise.withResolvers<boolean>();
		h.loadTasks.mockReturnValueOnce(checkRead.promise);

		await fireEvent.click(within(confirm).getByRole('button', { name: 'Refresh list' }));
		await vi.waitFor(() => expect(h.loadTasks).toHaveBeenCalledTimes(2));
		await fireEvent.click(within(confirm).getByRole('button', { name: 'Cancel' }));
		await vi.waitFor(() => expect(screen.queryByRole('dialog', { name: 'Delete task — Prepare launch' })).toBeNull());

		checkRead.resolve(false);
		await settled();
		await fireEvent.click(await screen.findByRole('button', { name: 'Delete task — Prepare launch' }));
		const reopened = screen.getByRole('dialog', { name: 'Delete task — Prepare launch' });
		expect(within(reopened).getByRole('button', { name: 'Delete' })).toBeDisabled();
		expect(within(reopened).getByRole('alert')).toBeVisible();
		expect(h.deleteTask).toHaveBeenCalledTimes(1);

		h.loadTasks.mockResolvedValueOnce(true);
		await fireEvent.click(within(reopened).getByRole('button', { name: 'Refresh list' }));
		await vi.waitFor(() => expect(h.loadTasks).toHaveBeenCalledTimes(3));
		await vi.waitFor(() => expect(screen.queryByRole('dialog', { name: 'Delete task — Prepare launch' })).toBeNull());
		await retryPersonalTaskDelete();
	});
	it('does not repeat a confirmed copy on a retained restore toast action', async () => {
		render(TasksApp);
		await fireEvent.click(await screen.findByRole('button', { name: 'Delete task — Prepare launch' }));
		const confirm = screen.getByRole('dialog', { name: 'Delete task — Prepare launch' });
		await fireEvent.click(within(confirm).getByRole('button', { name: 'Delete' }));
		await vi.waitFor(() => expect(h.showToast).toHaveBeenCalledWith('Task deleted', expect.objectContaining({ actionLabel: 'Restore copy', onAction: expect.any(Function) })));
		const restore = h.showToast.mock.calls.at(-1)?.[1]?.onAction;
		if (typeof restore !== 'function') throw new Error('Expected retained restore action');
		await restore();
		await vi.waitFor(() => expect(h.createTask).toHaveBeenCalledTimes(1));
		await restore();
		await settled();
		expect(h.createTask).toHaveBeenCalledTimes(1);
		expect(h.showToast).toHaveBeenCalledTimes(2);
		expect(h.showToast).toHaveBeenLastCalledWith('Task copy restored', { variant: 'success' });
	});
});
