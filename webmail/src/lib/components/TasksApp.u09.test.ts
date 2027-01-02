/**
 * U09 (#988) synthetic accessibility/focus checks on the task list, board and
 * dialogs. These pin DOM-level behaviour and focus landings; they do NOT
 * replace a real Windows screen-reader pass or Outlook Classic comparison.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { settled, tick } from 'svelte';
import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import TasksApp from './TasksApp.svelte';

type Row = {
	id: string;
	title: string;
	status: string;
	priority: number;
	sortOrder: number;
	description: string;
	categories: string[];
	checklist: unknown[];
	startAt?: string;
	dueAt?: string;
	reminderAt?: string;
	recurrenceRule?: string;
};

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
		tasks: store<Row[]>([]),
		viewMode: store('list'),
		searchText: store(''),
		statusFilter: store<string | null>(null),
		taskLists: store<unknown[]>([]),
		activeView: store<unknown>({ kind: 'personal' }),
		assignedTasks: store<unknown[]>([]),
		listTasks: store<Row[]>([]),
		listLoadError: store<{ listId: string; cause: unknown } | null>(null),
		listViewLoading: store(false),
		resetJmapAuthContext: vi.fn(),
		loadSession: vi.fn(), loadTasks: vi.fn(), createTask: vi.fn(), updateTask: vi.fn(), deleteTask: vi.fn(),
		galSearch: vi.fn(), taskActivityList: vi.fn(), taskCommentCreate: vi.fn(), goto: vi.fn(), showToast: vi.fn(),
		loadLists: vi.fn(), setActiveView: vi.fn(), createTaskList: vi.fn(), renameTaskList: vi.fn(), deleteTaskList: vi.fn(),
		createListTask: vi.fn(), updateListTask: vi.fn(), deleteListTask: vi.fn(), refreshListTaskTarget: vi.fn(),
		setAssignedStatus: vi.fn(), onTaskListPush: vi.fn(),
	};
});

vi.mock('$lib/stores/tasks', () => ({
	reset: () => { h.tasks.set([]); h.searchText.set(''); h.statusFilter.set(null); },
	isTaskAccessLoss: (error: { status?: number }) => error.status === 401 || error.status === 403,
	tasks: h.tasks, viewMode: h.viewMode, searchText: h.searchText, statusFilter: h.statusFilter,
	loadTasks: h.loadTasks, createTask: h.createTask, updateTask: h.updateTask, deleteTask: h.deleteTask,
	groupByStatus: (tasks: Row[]) => Object.groupBy(tasks, (task) => task.status),
	priorityLabel: (priority: number) => priority === 9 ? 'High' : priority === 5 ? 'Medium' : priority === 1 ? 'Low' : 'None',
	priorityColor: () => 'var(--text-primary)',
	statusLabel: (status: string) => ({ 'needs-action': 'To Do', 'in-progress': 'In Progress', completed: 'Done', cancelled: 'Cancelled' })[status] ?? status,
	formatDateShort: (date?: string) => date ? 'Jul 30' : '',
	isOverdue: () => false,
	computeReorderSortOrder: (before?: number, after?: number) => ((before ?? 0) + (after ?? 2)) / 2,
}));

vi.mock('$lib/stores/taskLists', () => ({
	reset: () => {
		h.taskLists.set([]); h.assignedTasks.set([]); h.listTasks.set([]);
		h.activeView.set({ kind: 'personal' }); h.listLoadError.set(null);
	},
	taskLists: h.taskLists, activeView: h.activeView, assignedTasks: h.assignedTasks, listTasks: h.listTasks, listLoadError: h.listLoadError, listViewLoading: h.listViewLoading,
	loadLists: h.loadLists, setActiveView: h.setActiveView, createTaskList: h.createTaskList, renameTaskList: h.renameTaskList,
	deleteTaskList: h.deleteTaskList, createListTask: h.createListTask, updateListTask: h.updateListTask,
	deleteListTask: h.deleteListTask, refreshListTaskTarget: h.refreshListTaskTarget,
	setAssignedStatus: h.setAssignedStatus, onTaskListPush: h.onTaskListPush,
}));

vi.mock('$lib/jmap/client', () => ({
	resetJmapAuthContext: h.resetJmapAuthContext,
	loadSession: h.loadSession, galSearch: h.galSearch, taskActivityList: h.taskActivityList, taskCommentCreate: h.taskCommentCreate,
}));
vi.mock('$app/navigation', () => ({ goto: h.goto }));
vi.mock('$lib/components/ui', async () => ({ ...(await vi.importActual<typeof import('$lib/components/ui')>('$lib/components/ui')), showToast: h.showToast }));

function taskRow(id: string, title: string, status: string, priority = 0): Row {
	return { id, title, status, priority, sortOrder: 10, description: '', categories: [], checklist: [] };
}
const alpha = taskRow('11', 'Prepare launch', 'needs-action', 9);
const beta = taskRow('12', 'Review policy', 'completed', 1);

/** Let a status write really move the row between groups, as the store + refresh do. */
function moveOnUpdate() {
	h.updateTask.mockImplementation(async (id: string, patch: Partial<Row>) => {
		h.tasks.set(h.tasks.value.map((t) => (t.id === id ? { ...t, ...patch } : t)));
	});
}

async function openDetailFromTrigger(title: string) {
	const row = screen.getByRole('row', { name: new RegExp(title) });
	const trigger = within(row).getByRole('button', { name: `View task — ${title}` });
	trigger.focus();
	await fireEvent.click(trigger);
	return (await screen.findByRole('dialog', { name: title })) as HTMLElement;
}

describe('TasksApp U09 — task reading, keyboard and focus', () => {
	beforeEach(() => {
		h.tasks.set([]); h.viewMode.set('list'); h.searchText.set(''); h.statusFilter.set(null);
		h.taskLists.set([]); h.activeView.set({ kind: 'personal' }); h.assignedTasks.set([]); h.listTasks.set([]); h.listLoadError.set(null);
		for (const mock of Object.values(h)) if (typeof mock === 'function' && 'mockReset' in mock) (mock as ReturnType<typeof vi.fn>).mockReset();
		h.loadSession.mockResolvedValue({ capabilities: {} });
		h.loadTasks.mockResolvedValue(undefined);
		h.createTask.mockResolvedValue('13');
		h.updateTask.mockResolvedValue(undefined);
		h.deleteTask.mockResolvedValue(undefined);
		h.galSearch.mockResolvedValue([]);
		h.refreshListTaskTarget.mockResolvedValue(undefined);
		h.taskActivityList.mockResolvedValue([]);
		h.taskCommentCreate.mockResolvedValue(undefined);
	});

	it('U09-01 returns Escape to the exact row edit control', async () => {
		h.tasks.set([alpha, beta, taskRow('13', 'Next', 'needs-action')]);
		render(TasksApp);
		const edit = await screen.findByRole('button', { name: 'Edit task — Review policy' });
		edit.focus();
		await fireEvent.click(edit);
		const dialog = await screen.findByRole('dialog', { name: 'Edit task' });
		await fireEvent.keyDown(dialog, { key: 'Escape' });
		await settled();
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(edit).toHaveFocus();
	});

	it('U09-02 describes the schedule and rejects invalid due dates without changing status', async () => {
		h.tasks.set([{ ...alpha, dueAt: '2024-06-15T10:00', reminderAt: '2024-06-15T09:00' }]);
		render(TasksApp);
		const open = await screen.findByRole('button', { name: 'View task — Prepare launch' });
		expect(open).toHaveAccessibleDescription(/To Do.*Due date.*Reminder/);
		await fireEvent.click(screen.getByRole('button', { name: 'Edit task — Prepare launch' }));
		const dialog = within(await screen.findByRole('dialog'));
		const due = dialog.getByLabelText('Due date') as HTMLInputElement;
		due.setCustomValidity('invalid');
		await fireEvent.click(dialog.getByRole('button', { name: 'Save' }));
		expect(h.updateTask).not.toHaveBeenCalled();
		expect(due).toHaveFocus();
		expect(due).toHaveAttribute('aria-invalid', 'true');
		expect(due).toHaveAccessibleDescription('Enter a valid date and time.');
		due.setCustomValidity('');
		const localDue = '2024-06-15T11:00';
		await fireEvent.input(due, { target: { value: localDue } });
		expect(due).not.toHaveAttribute('aria-invalid');
		await fireEvent.click(dialog.getByRole('button', { name: 'Save' }));
		expect(h.updateTask).toHaveBeenCalledWith('11', expect.objectContaining({
			status: 'needs-action',
			dueAt: new Date(localDue).toISOString(),
		}));
	});

	it('U09-02 focuses the next surviving row and announces one confirmed completion across re-renders', async () => {
		const rows = [alpha, taskRow('12', '核对周报', 'needs-action'), taskRow('13', 'Next', 'needs-action')];
		h.statusFilter.set('needs-action');
		h.tasks.set(rows);
		render(TasksApp);
		await vi.waitFor(() => expect(h.loadTasks).toHaveBeenCalledOnce());
		const changes: string[] = [];
		const observer = new MutationObserver((records) => {
			for (const record of records) {
				const el = record.target instanceof Element ? record.target : record.target.parentElement;
				const live = el?.closest('[aria-live="polite"]');
				if (live?.textContent && (record.type === 'characterData' || record.addedNodes.length)) changes.push(live.textContent);
			}
		});
		observer.observe(document.body, { childList: true, characterData: true, subtree: true });
		const check = screen.getByRole('checkbox', { name: 'Mark task done — 核对周报' });
		check.focus();
		h.loadTasks.mockImplementationOnce(async () => { h.tasks.set([rows[0], rows[2]]); return true; });
		await fireEvent.click(check);
		await settled();
		await vi.waitFor(() => expect(screen.getByRole('checkbox', { name: 'Mark task done — Next' })).toHaveFocus());
		await screen.findByRole('button', { name: 'Undo' });
		h.tasks.set([{ ...rows[0] }, { ...rows[2] }]);
		await settled();
		observer.disconnect();
		expect(changes).toEqual(['核对周报 — Done']);
		expect(h.showToast).not.toHaveBeenCalled();
		const undo = screen.getByRole('button', { name: 'Undo' });
		undo.focus();
		h.loadTasks.mockImplementationOnce(async () => { h.tasks.set(rows); return true; });
		await fireEvent.click(undo);
		await settled();
		expect(h.updateTask).toHaveBeenLastCalledWith('12', { status: 'needs-action' });
		await vi.waitFor(() => expect(screen.getByRole('checkbox', { name: 'Mark task done — 核对周报' })).toHaveFocus());
	});

	it('U09-02 keeps Undo focused on failure and clears the error after successful retry', async () => {
		h.tasks.set([alpha]);
		moveOnUpdate();
		render(TasksApp);
		await fireEvent.click(await screen.findByRole('checkbox'));
		const undo = await screen.findByRole('button', { name: 'Undo' });
		h.updateTask.mockRejectedValueOnce(new Error('Undo failed'));
		undo.focus();
		await fireEvent.click(undo);
		const alert = await screen.findByRole('alert');
		expect(alert).toHaveAttribute('aria-live', 'assertive');
		expect(alert).toHaveTextContent('Undo failed');
		expect(undo).toHaveFocus();
		await fireEvent.click(undo);
		await vi.waitFor(() => expect(screen.getByRole('checkbox')).toHaveFocus());
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByRole('checkbox')).not.toBeChecked();
	});

	it('U09-02 rolls back a failed checkbox and announces one assertive error', async () => {
		h.tasks.set([alpha]);
		h.updateTask.mockRejectedValueOnce(new Error('Write failed'));
		render(TasksApp);
		const check = await screen.findByRole('checkbox');
		check.focus();
		await fireEvent.click(check);
		const alert = await screen.findByRole('alert');
		expect(alert).toHaveAttribute('aria-live', 'assertive');
		expect(check).not.toBeChecked();
		expect(check).toHaveFocus();
		expect(screen.queryByRole('button', { name: 'Undo' })).toBeNull();
	});

	it('names each list action after its task and renames the completed checkbox to reopen', async () => {
		h.tasks.set([alpha, beta]);
		render(TasksApp);
		await screen.findByText('Prepare launch');
		expect(screen.getByRole('checkbox', { name: 'Mark task done — Prepare launch' })).toBeEnabled();
		expect(screen.getByRole('checkbox', { name: 'Reopen task — Review policy' })).toBeChecked();
		expect(screen.getByRole('button', { name: 'View task — Prepare launch' })).toBeEnabled();
		expect(screen.getByRole('button', { name: 'Edit task — Prepare launch' })).toBeEnabled();
		expect(screen.getByRole('button', { name: 'Delete task — Review policy' })).toBeEnabled();
	});

	it('keeps list rows native and gives the detail trigger its own keyboard control', async () => {
		h.tasks.set([alpha]);
		render(TasksApp);
		await screen.findByText('Prepare launch');
		const row = screen.getByRole('row', { name: /Prepare launch/ });
		expect(row).not.toHaveAttribute('role');
		expect(row).not.toHaveAttribute('tabindex');
		const trigger = within(row).getByRole('button', { name: 'View task — Prepare launch' });
		expect(trigger.tagName).toBe('BUTTON');
		trigger.focus();
		expect(trigger).toHaveFocus();
		const space = new KeyboardEvent('keydown', { key: ' ', code: 'Space', bubbles: true, cancelable: true });
		await fireEvent(trigger, space);
		expect(space.defaultPrevented).toBe(false);
		// jsdom does not synthesize the native button activation click on keyup.
		await fireEvent.click(trigger);
		await screen.findByRole('dialog', { name: 'Prepare launch' });
	});

	it('names kanban actions after their task and offers Reopen on completed cards', async () => {
		h.viewMode.set('kanban');
		h.tasks.set([alpha, beta]);
		render(TasksApp);
		const todo = await screen.findByRole('list', { name: 'To Do' });
		expect(within(todo).getByRole('listitem')).toHaveTextContent('Prepare launch');
		expect(screen.getByRole('button', { name: 'Start — Prepare launch' })).toBeEnabled();
		expect(screen.getByRole('button', { name: 'Done — Prepare launch' })).toBeEnabled();
		expect(screen.getByRole('button', { name: 'Reopen — Review policy' })).toBeEnabled();
		expect(screen.queryByRole('button', { name: 'Start — Review policy' })).toBeNull();
		expect(screen.getByRole('button', { name: 'View task — Prepare launch' })).toBeEnabled();
	});

	it('moves kanban focus to the task’s new action after Done instead of dropping it to body', async () => {
		h.viewMode.set('kanban');
		h.tasks.set([alpha]);
		moveOnUpdate();
		render(TasksApp);
		await screen.findByRole('list', { name: 'To Do' });
		const done = screen.getByRole('button', { name: 'Done — Prepare launch' });
		done.focus();
		expect(done).toHaveFocus();
		await fireEvent.click(done);
		await within(screen.getByRole('list', { name: 'Done' })).findByText('Prepare launch');
		await vi.waitFor(() => expect(h.updateTask).toHaveBeenCalledWith('11', { status: 'completed' }));
		await vi.waitFor(() => expect(screen.getByRole('button', { name: 'Reopen — Prepare launch' })).toHaveFocus());
		expect(document.activeElement).not.toBe(document.body);
	});

	it('keeps list focus on the checkbox and announces completion by renaming it to Reopen', async () => {
		h.tasks.set([alpha]);
		moveOnUpdate();
		render(TasksApp);
		await screen.findByText('Prepare launch');
		const checkbox = screen.getByRole('checkbox', { name: 'Mark task done — Prepare launch' });
		checkbox.focus();
		await fireEvent.click(checkbox);
		await vi.waitFor(() => expect(h.updateTask).toHaveBeenCalledWith('11', { status: 'completed' }));
		const reopened = await screen.findByRole('checkbox', { name: 'Reopen task — Prepare launch' });
		expect(reopened).toBeChecked();
		expect(reopened).toHaveFocus();
	});

	it('returns focus to the View task trigger after closing Edit from Detail', async () => {
		h.tasks.set([alpha]);
		render(TasksApp);
		await screen.findByText('Prepare launch');
		const trigger = screen.getByRole('button', { name: 'View task — Prepare launch' });
		await openDetailFromTrigger('Prepare launch');
		await fireEvent.click(screen.getByRole('button', { name: 'Edit' }));
		await screen.findByRole('dialog', { name: 'Edit task' });
		await fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
		await vi.waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		expect(trigger).toHaveFocus();
	});

	it('returns focus to the View task trigger after saving Edit from Detail', async () => {
		h.tasks.set([alpha]);
		render(TasksApp);
		await screen.findByText('Prepare launch');
		const trigger = screen.getByRole('button', { name: 'View task — Prepare launch' });
		await openDetailFromTrigger('Prepare launch');
		await fireEvent.click(screen.getByRole('button', { name: 'Edit' }));
		const edit = await screen.findByRole('dialog', { name: 'Edit task' });
		await fireEvent.input(within(edit).getByLabelText('Title'), { target: { value: 'Prepare release' } });
		await fireEvent.click(within(edit).getByRole('button', { name: 'Save' }));
		await vi.waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		await vi.waitFor(() => expect(h.updateTask).toHaveBeenCalledWith('11', expect.objectContaining({ title: 'Prepare release' })));
		expect(trigger).toHaveFocus();
	});

	it('keeps focus inside the Delete Confirmation dialog and restores the Detail opener on cancel', async () => {
		h.tasks.set([alpha]);
		render(TasksApp);
		await screen.findByText('Prepare launch');
		const trigger = screen.getByRole('button', { name: 'View task — Prepare launch' });
		const detail = await openDetailFromTrigger('Prepare launch');
		expect(detail.contains(document.activeElement)).toBe(true);
		const deleteButton = within(detail).getByRole('button', { name: 'Delete' });
		deleteButton.focus();
		expect(deleteButton).toHaveFocus();
		const focusTargets: Array<Node | null> = [];
		const recordFocus = (event: FocusEvent) => {
			focusTargets.push(event.target instanceof Node ? event.target : null);
		};
		document.addEventListener('focusin', recordFocus);
		await fireEvent.click(deleteButton);
		const confirm = await screen.findByRole('dialog', { name: 'Delete task — Prepare launch' });
		await tick();
		await tick();
		document.removeEventListener('focusin', recordFocus);
		expect(confirm.contains(document.activeElement)).toBe(true);
		expect(trigger).not.toHaveFocus();
		expect(h.deleteTask).not.toHaveBeenCalled();
		const firstConfirmFocus = focusTargets.findIndex((target) => target !== null && confirm.contains(target));
		expect(firstConfirmFocus).toBeGreaterThanOrEqual(0);
		expect(focusTargets.slice(firstConfirmFocus).every((target) => target !== null && confirm.contains(target))).toBe(true);

		await fireEvent.click(within(confirm).getByRole('button', { name: 'Cancel' }));
		await vi.waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		await vi.waitFor(() => expect(trigger).toHaveFocus());
		expect(h.deleteTask).not.toHaveBeenCalled();
	});

	it('falls back to the status filter when confirming deletion from a list row unmounts the opener', async () => {
		h.viewMode.set('list');
		h.tasks.set([alpha]);
		h.deleteTask.mockImplementation(async (id: string) => {
			h.tasks.update((list) => list.filter((item) => item.id !== id));
		});
		render(TasksApp);
		const deleteBtn = await screen.findByRole('button', { name: 'Delete task — Prepare launch' });
		deleteBtn.focus();
		await fireEvent.click(deleteBtn);
		const confirm = await screen.findByRole('dialog', { name: 'Delete task — Prepare launch' });
		await fireEvent.click(within(confirm).getByRole('button', { name: 'Delete' }));
		await vi.waitFor(() => expect(h.deleteTask).toHaveBeenCalledWith('11'));
		await vi.waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		await vi.waitFor(() => expect(within(screen.getByRole('complementary')).getByLabelText('Filter by status')).toHaveFocus());
	});

	it('falls back to the status filter when confirming deletion from Detail unmounts the opener', async () => {
		h.tasks.set([alpha]);
		h.deleteTask.mockImplementation(async (id: string) => {
			h.tasks.update((list) => list.filter((item) => item.id !== id));
		});
		render(TasksApp);
		await screen.findByText('Prepare launch');
		const detail = await openDetailFromTrigger('Prepare launch');
		await fireEvent.click(within(detail).getByRole('button', { name: 'Delete' }));
		const confirm = await screen.findByRole('dialog', { name: 'Delete task — Prepare launch' });
		await fireEvent.click(within(confirm).getByRole('button', { name: 'Delete' }));
		await vi.waitFor(() => expect(h.deleteTask).toHaveBeenCalledWith('11'));
		await vi.waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		await vi.waitFor(() => expect(within(screen.getByRole('complementary')).getByLabelText('Filter by status')).toHaveFocus());
	});

	it('falls back to the status filter when completing a task removes its filtered row', async () => {
		h.statusFilter.set('needs-action');
		h.tasks.set([alpha]);
		moveOnUpdate();
		h.loadTasks.mockResolvedValueOnce(undefined); // initial load keeps the fixture
		h.loadTasks.mockImplementation(async () => { h.tasks.set([]); }); // server-side status filter excludes it now
		render(TasksApp);
		await screen.findByText('Prepare launch');
		const checkbox = screen.getByRole('checkbox', { name: 'Mark task done — Prepare launch' });
		checkbox.focus();
		await fireEvent.click(checkbox);
		await vi.waitFor(() => expect(h.updateTask).toHaveBeenCalledWith('11', { status: 'completed' }));
		await vi.waitFor(() => expect(screen.queryByText('Prepare launch')).toBeNull());
		await vi.waitFor(() => expect(within(screen.getByRole('complementary')).getByLabelText('Filter by status')).toHaveFocus());
	});

	it('falls back to the visible compact status filter when the sidebar filter is hidden', async () => {
		h.statusFilter.set('needs-action');
		h.tasks.set([alpha]);
		moveOnUpdate();
		h.loadTasks.mockResolvedValueOnce(undefined);
		h.loadTasks.mockImplementation(async () => { h.tasks.set([]); });
		render(TasksApp);
		await screen.findByText('Prepare launch');
		const compactFilter = document.querySelector<HTMLSelectElement>('[data-compact-status-filter]');
		if (!compactFilter) throw new Error('Expected the compact status filter');
		expect(compactFilter.closest('.compact-scope')).not.toBeNull();
		// Simulate the narrow-container layout where the sidebar is display:none:
		// its filter is out of the focus order and cannot receive focus.
		screen.getByRole('complementary').remove();
		const checkbox = screen.getByRole('checkbox', { name: 'Mark task done — Prepare launch' });
		checkbox.focus();
		await fireEvent.click(checkbox);
		await vi.waitFor(() => expect(h.updateTask).toHaveBeenCalledWith('11', { status: 'completed' }));
		await vi.waitFor(() => expect(screen.queryByText('Prepare launch')).toBeNull());
		await vi.waitFor(() => expect(compactFilter).toHaveFocus());
		expect(document.activeElement).not.toBe(document.body);
	});

	it('falls back to the status filter when a filtered edit changes status and removes the row', async () => {
		h.statusFilter.set('needs-action');
		h.tasks.set([alpha]);
		moveOnUpdate();
		h.loadTasks.mockResolvedValueOnce(undefined);
		h.loadTasks.mockImplementation(async () => { h.tasks.set([]); });
		render(TasksApp);
		await screen.findByText('Prepare launch');
		await openDetailFromTrigger('Prepare launch');
		await fireEvent.click(screen.getByRole('button', { name: 'Edit' }));
		const edit = await screen.findByRole('dialog', { name: 'Edit task' });
		await fireEvent.change(within(edit).getByLabelText('Status'), { target: { value: 'completed' } });
		await fireEvent.click(within(edit).getByRole('button', { name: 'Save' }));
		await vi.waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		await vi.waitFor(() => expect(screen.queryByText('Prepare launch')).toBeNull());
		expect(within(screen.getByRole('complementary')).getByLabelText('Filter by status')).toHaveFocus();
	});

	it('moves focus to Title with its error described when a whitespace-only title is rejected', async () => {
		h.tasks.set([alpha]);
		render(TasksApp);
		await fireEvent.click(screen.getByRole('button', { name: 'New task' }));
		const title = screen.getByLabelText('Title');
		await fireEvent.input(title, { target: { value: '   ' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		await screen.findByText('Title is required');
		await vi.waitFor(() => expect(title).toHaveFocus());
		expect(title).toHaveAttribute('aria-invalid', 'true');
		const describedBy = title.getAttribute('aria-describedby') ?? '';
		expect(document.getElementById(describedBy.split(' ')[0])?.textContent).toContain('Title is required');
		expect(h.createTask).not.toHaveBeenCalled();
	});

	it('associates the footer Save with its own title form and omits blank dates on create', async () => {
		render(TasksApp);
		await vi.waitFor(() => expect(h.loadTasks).toHaveBeenCalledTimes(1));
		const add = screen.getByRole('button', { name: 'New task' });
		add.focus();
		await fireEvent.click(add);
		const editor = within(screen.getByRole('dialog', { name: 'New task' }));
		const title = editor.getByLabelText('Title') as HTMLInputElement;
		const save = editor.getByRole('button', { name: 'Save' }) as HTMLButtonElement;
		expect(title.form).not.toBeNull();
		expect(save.form).toBe(title.form);
		expect(save.type).toBe('submit');
		await fireEvent.input(title, { target: { value: 'Check schedule' } });
		await fireEvent.click(save);
		await vi.waitFor(() => expect(add).toHaveFocus());
		expect(h.createTask).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ title: 'Check schedule' }));
		const [created] = h.createTask.mock.calls[0];
		expect(created).not.toHaveProperty('dueAt');
		expect(created).not.toHaveProperty('startAt');
		expect(created).not.toHaveProperty('reminderAt');
	});

	const scheduleFields = [
		['Due date', 'dueAt', 'reminderAt', 'startAt'],
		['Start date', 'startAt', 'dueAt', 'reminderAt'],
		['Reminder', 'reminderAt', 'startAt', 'dueAt'],
	] as const;

	it.each(scheduleFields)('clears %s after adding it in the preceding save', async (label, field, unchanged, absent) => {
		const exact = '2026-07-30T09:45:34.123456+08:00';
		h.tasks.set([{ ...alpha, [unchanged]: exact }]);
		const first = Promise.withResolvers<void>();
		h.updateTask.mockReturnValueOnce(first.promise);
		render(TasksApp);
		const edit = await screen.findByRole('button', { name: 'Edit task — Prepare launch' });
		edit.focus();
		await fireEvent.click(edit);
		const dialog = within(await screen.findByRole('dialog', { name: 'Edit task' }));
		const input = dialog.getByLabelText(label);
		const local = '2026-07-30T11:00';
		await fireEvent.input(input, { target: { value: local } });
		await fireEvent.click(dialog.getByRole('button', { name: 'Save' }));
		try {
			await fireEvent.input(input, { target: { value: '' } });
			await fireEvent.submit(input.closest('form')!);
			expect(h.updateTask).toHaveBeenCalledExactlyOnceWith('11', expect.objectContaining({
				[field]: new Date(local).toISOString(), [unchanged]: exact,
			}));
			expect(h.updateTask.mock.calls[0][1]).not.toHaveProperty(absent);
		} finally {
			first.resolve();
		}
		await dialog.findByRole('button', { name: 'Save' });
		expect(input).toHaveValue('');
		expect(h.tasks.value[0]).not.toHaveProperty(field);
		input.focus();
		await fireEvent.keyDown(input, { key: 'Escape' });
		await fireEvent.click(await screen.findByRole('button', { name: 'Keep editing' }));
		await vi.waitFor(() => expect(input).toHaveFocus());
		await fireEvent.click(dialog.getByRole('button', { name: 'Save' }));
		await vi.waitFor(() => expect(edit).toHaveFocus());
		expect(h.updateTask).toHaveBeenCalledTimes(2);
		expect(h.updateTask).toHaveBeenLastCalledWith('11', expect.objectContaining({ [field]: null, [unchanged]: exact }));
		expect(h.updateTask.mock.calls[1][1]).not.toHaveProperty(absent);
	});

	it.each(scheduleFields)('re-entering %s after a confirmed clear uses the new minute even if refresh fails', async (label, field) => {
		const exact = '2026-07-30T09:45:34.123456+08:00';
		h.tasks.set([{ ...alpha, [field]: exact }]);
		const first = Promise.withResolvers<void>();
		h.updateTask.mockReturnValueOnce(first.promise);
		render(TasksApp);
		await vi.waitFor(() => expect(h.loadTasks).toHaveBeenCalledTimes(1));
		h.loadTasks.mockRejectedValueOnce(new Error('Board refresh failed'));
		await fireEvent.click(await screen.findByRole('button', { name: 'Edit task — Prepare launch' }));
		const dialog = within(screen.getByRole('dialog', { name: 'Edit task' }));
		const input = dialog.getByLabelText(label) as HTMLInputElement;
		const minute = input.value;
		await fireEvent.input(input, { target: { value: '' } });
		await fireEvent.click(dialog.getByRole('button', { name: 'Save' }));
		try {
			expect(h.updateTask).toHaveBeenCalledExactlyOnceWith('11', expect.objectContaining({ [field]: null }));
			await fireEvent.input(input, { target: { value: minute } });
		} finally {
			first.resolve();
		}
		expect(await screen.findByText('Board refresh failed')).toBeVisible();
		expect(input).toHaveValue(minute);
		expect(h.tasks.value[0]).toMatchObject({ [field]: exact });
		await fireEvent.click(dialog.getByRole('button', { name: 'Save' }));
		await vi.waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		expect(h.updateTask).toHaveBeenCalledTimes(2);
		expect(h.updateTask).toHaveBeenLastCalledWith('11', expect.objectContaining({ [field]: new Date(minute).toISOString() }));
		expect(screen.queryByText('Board refresh failed')).toBeNull();
	});

	it.each(['discard', 'list withdrawal'])('keeps a late deadline out of a replacement editor after %s', async (reason) => {
		const shared = reason === 'list withdrawal';
		function showList() {
			h.taskLists.set([{ id: 'team', name: 'Team Plan', role: 'owner', members: [] }]);
			h.listTasks.set([alpha, beta]);
			h.activeView.set({ kind: 'list', listId: 'team' });
		}
		if (shared) showList();
		else h.tasks.set([alpha, beta]);
		const first = Promise.withResolvers<void>();
		const update = shared ? h.updateListTask : h.updateTask;
		update.mockReturnValueOnce(first.promise);
		render(TasksApp);
		const opener = () => screen.getByRole('button', { name: 'Edit task — Prepare launch' });
		await fireEvent.click(await screen.findByRole('button', { name: 'Edit task — Prepare launch' }));
		await fireEvent.input(screen.getByLabelText('Due date'), { target: { value: '2026-07-30T11:00' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		try {
			expect(update).toHaveBeenCalledTimes(1);
			if (shared) {
				h.taskLists.set([]);
				h.listTasks.set([]);
				h.activeView.set({ kind: 'personal' });
				await vi.waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
				showList();
			} else {
				await fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
				await fireEvent.click(screen.getByRole('button', { name: 'Discard changes' }));
			}
			await vi.waitFor(() => expect(opener()).toBeDisabled());
			await fireEvent.click(screen.getByRole('button', { name: 'Edit task — Review policy' }));
			await fireEvent.input(screen.getByLabelText('Title'), { target: { value: 'Check policy' } });
		} finally {
			first.resolve();
		}
		await vi.waitFor(() => expect(opener()).toBeEnabled());
		await settled();
		expect(h.refreshListTaskTarget).not.toHaveBeenCalled();
		expect(screen.getByLabelText('Title')).toHaveValue('Check policy');
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		await vi.waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		expect(update).toHaveBeenCalledTimes(2);
		const patch = update.mock.calls[1][shared ? 2 : 1];
		expect(patch).toMatchObject({ title: 'Check policy' });
		expect(patch).not.toHaveProperty('dueAt');
	});

	it('keeps the original deadline baseline when the update is rejected', async () => {
		h.tasks.set([alpha]);
		h.updateTask.mockRejectedValueOnce(new Error('Quota reached'));
		render(TasksApp);
		await fireEvent.click(await screen.findByRole('button', { name: 'Edit task — Prepare launch' }));
		const dialog = within(screen.getByRole('dialog', { name: 'Edit task' }));
		const due = dialog.getByLabelText('Due date');
		await fireEvent.input(due, { target: { value: '2026-07-30T11:00' } });
		await fireEvent.click(dialog.getByRole('button', { name: 'Save' }));
		const alert = await dialog.findByRole('alert');
		await vi.waitFor(() => expect(alert).toHaveFocus());
		expect(due).toHaveValue('2026-07-30T11:00');
		await fireEvent.input(due, { target: { value: '' } });
		await fireEvent.input(dialog.getByLabelText('Title'), { target: { value: 'Check schedule' } });
		await fireEvent.click(dialog.getByRole('button', { name: 'Save' }));
		await vi.waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		expect(h.updateTask).toHaveBeenCalledTimes(2);
		expect(h.updateTask.mock.calls[1][1]).not.toHaveProperty('dueAt');
	});

	it('announces an assigned-status failure once through the alert banner, not a toast', async () => {
		h.activeView.set({ kind: 'assigned' });
		h.assignedTasks.set([{ id: '31', title: 'Review policy', status: 'needs-action', ownerEmail: 'owner@example.test', ownerName: 'Owner', listName: 'Governance' }]);
		h.setAssignedStatus.mockRejectedValueOnce(new Error('status denied'));
		render(TasksApp);
		await screen.findByLabelText('Assigned to me: Review policy');
		await fireEvent.change(screen.getByLabelText('Assigned to me: Review policy'), { target: { value: 'completed' } });
		await screen.findByText('Review policy: status denied');
		expect(h.showToast).not.toHaveBeenCalled();
		expect(screen.getAllByRole('alert')).toHaveLength(1);
	});

	it('guards an edit made while an earlier save is still in flight', async () => {
		h.tasks.set([alpha]);
		const save = Promise.withResolvers<void>();
		h.updateTask.mockReturnValueOnce(save.promise);
		render(TasksApp);
		await screen.findByText('Prepare launch');
		await fireEvent.click(screen.getByRole('button', { name: 'Edit task — Prepare launch' }));
		const dialog = await screen.findByRole('dialog', { name: 'Edit task' });
		const title = within(dialog).getByLabelText('Title');
		await fireEvent.input(title, { target: { value: 'Submitted title' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
		await vi.waitFor(() => expect(h.updateTask).toHaveBeenCalledWith('11', expect.objectContaining({ title: 'Submitted title' })));
		await fireEvent.input(title, { target: { value: 'Mid-save edit' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
		await tick();
		expect(screen.getByText('Unsaved changes')).toBeVisible();
		await fireEvent.click(screen.getByRole('button', { name: 'Keep editing' }));
		await vi.waitFor(() => expect(screen.queryByText('Unsaved changes')).toBeNull());
		expect(within(screen.getByRole('dialog', { name: 'Edit task' })).getByLabelText('Title')).toHaveValue('Mid-save edit');
		save.resolve();
		await settled();
	});

	it('does not discard a mid-save edit when the earlier save completes', async () => {
		h.tasks.set([alpha]);
		const save = Promise.withResolvers<void>();
		h.updateTask.mockReturnValueOnce(save.promise);
		render(TasksApp);
		await screen.findByText('Prepare launch');
		await fireEvent.click(screen.getByRole('button', { name: 'Edit task — Prepare launch' }));
		const dialog = await screen.findByRole('dialog', { name: 'Edit task' });
		const title = within(dialog).getByLabelText('Title');
		await fireEvent.input(title, { target: { value: 'Submitted title' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
		await vi.waitFor(() => expect(h.updateTask).toHaveBeenCalledWith('11', expect.objectContaining({ title: 'Submitted title' })));
		await fireEvent.input(title, { target: { value: 'Late edit' } });
		save.resolve();
		await vi.waitFor(() => expect(h.loadTasks.mock.calls.length).toBeGreaterThanOrEqual(2));
		await settled();
		expect(screen.getByRole('dialog', { name: 'Edit task' })).toBeVisible();
		expect(within(screen.getByRole('dialog', { name: 'Edit task' })).getByLabelText('Title')).toHaveValue('Late edit');
		await fireEvent.click(within(screen.getByRole('dialog', { name: 'Edit task' })).getByRole('button', { name: 'Cancel' }));
		await tick();
		expect(screen.getByText('Unsaved changes')).toBeVisible();
	});

	it('leaves the next task comment enabled after closing a task with an in-flight comment', async () => {
		h.tasks.set([alpha, beta]);
		const post = Promise.withResolvers<void>();
		h.taskCommentCreate.mockReturnValueOnce(post.promise);
		render(TasksApp);
		await screen.findByText('Prepare launch');
		const detailA = await openDetailFromTrigger('Prepare launch');
		await fireEvent.input(within(detailA).getByLabelText('Comment'), { target: { value: 'First comment' } });
		await fireEvent.click(within(detailA).getByRole('button', { name: 'Comment' }));
		await vi.waitFor(() => expect(h.taskCommentCreate).toHaveBeenCalledWith('11', 'First comment', []));
		await fireEvent.click(within(detailA).getByRole('button', { name: 'Close' }));
		await vi.waitFor(() => expect(screen.queryByRole('dialog', { name: 'Prepare launch' })).toBeNull());
		const detailB = await openDetailFromTrigger('Review policy');
		await fireEvent.input(within(detailB).getByLabelText('Comment'), { target: { value: 'Second comment' } });
		expect(within(detailB).getByRole('button', { name: 'Comment' })).toBeEnabled();
		post.resolve();
		await settled();
		expect(screen.getByRole('dialog', { name: 'Review policy' })).toBeVisible();
		expect(within(detailB).getByRole('button', { name: 'Comment' })).toBeEnabled();
	});

	it('restores focus after an assigned status move removes its filtered row', async () => {
		h.activeView.set({ kind: 'assigned' });
		h.assignedTasks.set([{ id: '31', title: 'Review policy', status: 'needs-action', ownerEmail: 'owner@example.test', ownerName: 'Owner', listName: 'Governance' }]);
		const write = Promise.withResolvers<void>();
		h.setAssignedStatus.mockImplementation((id: string, status: string) => {
			h.assignedTasks.update((rows) => (rows as Array<{ id: string; status: string }>).map((row) => (row.id === id ? { ...row, status } : row)));
			return write.promise;
		});
		render(TasksApp);
		const assignedSelect = (await screen.findByLabelText('Assigned to me: Review policy')) as HTMLSelectElement;
		const compactFilter = document.querySelector<HTMLSelectElement>('[data-compact-status-filter="status"]');
		if (!compactFilter) throw new Error('Expected the compact status filter');
		await fireEvent.change(compactFilter, { target: { value: 'needs-action' } });
		await settled();
		assignedSelect.focus();
		expect(assignedSelect).toHaveFocus();
		await fireEvent.change(assignedSelect, { target: { value: 'completed' } });
		await vi.waitFor(() => expect(h.setAssignedStatus).toHaveBeenCalledWith('31', 'completed'));
		await vi.waitFor(() => expect(screen.queryByLabelText('Assigned to me: Review policy')).toBeNull());
		write.resolve();
		await settled();
		await vi.waitFor(() => expect(within(screen.getByRole('complementary')).getByLabelText('Filter by status')).toHaveFocus());
		expect(document.activeElement).not.toBe(document.body);
	});

	it('restores focus when personal access loss clears an open delete confirmation', async () => {
		h.tasks.set([alpha]);
		render(TasksApp);
		await screen.findByText('Prepare launch');
		const detail = await openDetailFromTrigger('Prepare launch');
		await fireEvent.click(within(detail).getByRole('button', { name: 'Delete' }));
		expect(await screen.findByRole('dialog', { name: 'Delete task — Prepare launch' })).toBeVisible();
		// The delete confirmation's opener (the list-row trigger) is removed before access loss retires the dialog.
		h.viewMode.set('kanban');
		await settled();
		h.loadTasks.mockRejectedValueOnce(Object.assign(new Error('tasks forbidden'), { status: 403 }));
		await fireEvent.input(screen.getByLabelText('Search tasks'), { target: { value: 'trigger access loss' } });
		await vi.waitFor(() => expect(h.loadTasks).toHaveBeenCalledTimes(2));
		await vi.waitFor(() => expect(screen.queryByRole('dialog', { name: 'Delete task — Prepare launch' })).toBeNull());
		await vi.waitFor(() => expect(within(screen.getByRole('complementary')).getByLabelText('Filter by status')).toHaveFocus());
		expect(document.activeElement).not.toBe(document.body);
	});

	it('restores focus when shared-list retirement clears an open delete confirmation', async () => {
		h.taskLists.set([{ id: 'team', name: 'Team Plan', role: 'owner', members: [] }]);
		h.listTasks.set([{ ...alpha, id: '21', title: 'Team task' }]);
		h.activeView.set({ kind: 'list', listId: 'team' });
		render(TasksApp);
		const deleteButton = await screen.findByRole('button', { name: 'Delete task — Team task' });
		deleteButton.focus();
		await fireEvent.click(deleteButton);
		expect(await screen.findByRole('dialog', { name: 'Delete task — Team task' })).toBeVisible();
		h.taskLists.set([]);
		h.listTasks.set([]);
		h.activeView.set({ kind: 'personal' });
		await vi.waitFor(() => expect(screen.queryByRole('dialog', { name: 'Delete task — Team task' })).toBeNull());
		await vi.waitFor(() => expect(within(screen.getByRole('complementary')).getByLabelText('Filter by status')).toHaveFocus());
		expect(document.activeElement).not.toBe(document.body);
	});

	it('adopts a confirmed create as an edit when the draft changed mid-save', async () => {
		const commit = Promise.withResolvers<string>();
		h.createTask.mockReturnValueOnce(commit.promise);
		render(TasksApp);
		await vi.waitFor(() => expect(h.loadTasks).toHaveBeenCalledTimes(1));
		await fireEvent.click(screen.getByRole('button', { name: 'New task' }));
		const createDialog = await screen.findByRole('dialog', { name: 'New task' });
		const title = within(createDialog).getByLabelText('Title');
		await fireEvent.input(title, { target: { value: 'Initial title' } });
		await fireEvent.click(within(createDialog).getByRole('button', { name: 'Save' }));
		await vi.waitFor(() => expect(h.createTask).toHaveBeenCalledTimes(1));
		expect(h.createTask).toHaveBeenCalledWith(expect.objectContaining({ title: 'Initial title' }));
		await fireEvent.input(title, { target: { value: 'Edited mid-save' } });
		commit.resolve('13');
		const editDialog = await screen.findByRole('dialog', { name: 'Edit task' });
		expect(within(editDialog).getByLabelText('Title')).toHaveValue('Edited mid-save');
		await vi.waitFor(() => expect(within(editDialog).getByRole('button', { name: 'Save' })).toBeEnabled());
		await fireEvent.click(within(editDialog).getByRole('button', { name: 'Save' }));
		await vi.waitFor(() => expect(h.updateTask).toHaveBeenCalledWith('13', expect.objectContaining({ title: 'Edited mid-save' })));
		expect(h.createTask).toHaveBeenCalledTimes(1);
	});

	it('prompts before discarding a draft while its create save is pending', async () => {
		const commit = Promise.withResolvers<string>();
		h.createTask.mockReturnValueOnce(commit.promise);
		render(TasksApp);
		await vi.waitFor(() => expect(h.loadTasks).toHaveBeenCalledTimes(1));
		await fireEvent.click(screen.getByRole('button', { name: 'New task' }));
		const dialog = await screen.findByRole('dialog', { name: 'New task' });
		await fireEvent.input(within(dialog).getByLabelText('Title'), { target: { value: 'Pending draft' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
		await vi.waitFor(() => expect(h.createTask).toHaveBeenCalledTimes(1));
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
		expect(await screen.findByText('Unsaved changes')).toBeVisible();
		expect(screen.getByRole('dialog', { name: 'New task' })).toBeVisible();
		await fireEvent.click(screen.getByRole('button', { name: 'Keep editing' }));
		await vi.waitFor(() => expect(screen.queryByText('Unsaved changes')).toBeNull());
		const kept = screen.getByRole('dialog', { name: 'New task' });
		expect(within(kept).getByLabelText('Title')).toHaveValue('Pending draft');
		commit.reject(new Error('save failed later'));
		await vi.waitFor(() => expect(within(kept).getByRole('alert')).toHaveTextContent('save failed later'));
		expect(within(kept).getByLabelText('Title')).toHaveValue('Pending draft');
		expect(h.createTask).toHaveBeenCalledTimes(1);
	});

	it('keeps a late assigned-status failure out of a personal search with no results', async () => {
		h.activeView.set({ kind: 'assigned' });
		h.assignedTasks.set([{ id: '31', title: 'Review policy', status: 'needs-action', ownerEmail: 'owner@example.test', ownerName: 'Owner', listName: 'Governance' }]);
		const write = Promise.withResolvers<void>();
		h.setAssignedStatus.mockReturnValueOnce(write.promise);
		render(TasksApp);
		const select = await screen.findByLabelText('Assigned to me: Review policy');
		await fireEvent.change(select, { target: { value: 'completed' } });
		await vi.waitFor(() => expect(h.setAssignedStatus).toHaveBeenCalledWith('31', 'completed'));
		h.searchText.set('no matching task');
		h.tasks.set([]);
		h.activeView.set({ kind: 'personal' });
		expect(await screen.findByRole('button', { name: 'Clear filters' })).toBeVisible();
		write.reject(new Error('status denied'));
		await new Promise((resolve) => setTimeout(resolve, 0));
		await settled();
		expect(screen.queryByText('status denied')).toBeNull();
		expect(screen.getByRole('button', { name: 'Clear filters' })).toBeVisible();
		expect(screen.getByText('No tasks match these filters.')).toBeVisible();
	});

	it('adopts a confirmed list create as rename when edited mid-save and resets saving on reopen', async () => {
		const commit = Promise.withResolvers<string>();
		h.createTaskList.mockReturnValueOnce(commit.promise);
		h.renameTaskList.mockResolvedValueOnce(undefined);
		render(TasksApp);
		await vi.waitFor(() => expect(h.loadTasks).toHaveBeenCalledTimes(1));
		await fireEvent.click(screen.getByRole('button', { name: 'New list' }));
		const dialog = await screen.findByRole('dialog', { name: 'New list' });
		const nameInput = within(dialog).getByLabelText('Shared lists');
		await fireEvent.input(nameInput, { target: { value: 'Roadmap' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
		await vi.waitFor(() => expect(h.createTaskList).toHaveBeenCalledWith('Roadmap'));
		await fireEvent.input(nameInput, { target: { value: 'Roadmap Q4' } });
		commit.resolve('list-99');
		const renameDialog = await screen.findByRole('dialog', { name: 'Rename' });
		expect(within(renameDialog).getByLabelText('Shared lists')).toHaveValue('Roadmap Q4');
		await vi.waitFor(() => expect(within(renameDialog).getByRole('button', { name: 'Save' })).toBeEnabled());
		await fireEvent.click(within(renameDialog).getByRole('button', { name: 'Save' }));
		await vi.waitFor(() => expect(h.renameTaskList).toHaveBeenCalledWith('list-99', 'Roadmap Q4'));
		expect(h.createTaskList).toHaveBeenCalledTimes(1);
	});

	it('keeps Clear filters visible in a filtered personal view after a prior write error', async () => {
		h.activeView.set({ kind: 'personal' });
		h.viewMode.set('kanban');
		h.tasks.set([alpha]);
		h.updateTask.mockRejectedValueOnce(new Error('write denied'));
		render(TasksApp);
		await screen.findByRole('list', { name: 'To Do' });
		await fireEvent.click(screen.getByRole('button', { name: 'Done — Prepare launch' }));
		await vi.waitFor(() => expect(screen.getByText('write denied')).toBeVisible());
		h.searchText.set('unmatched query');
		h.tasks.set([]);
		expect(await screen.findByRole('button', { name: 'Clear filters' })).toBeVisible();
		expect(screen.getByText('No tasks match these filters.')).toBeVisible();
	});

	it('clears assignedError after a subsequent successful assigned status update', async () => {
		h.activeView.set({ kind: 'assigned' });
		h.assignedTasks.set([{ id: '32', title: 'Audit logs', status: 'needs-action', ownerEmail: 'owner@example.test', ownerName: 'Owner', listName: 'Ops' }]);
		h.setAssignedStatus.mockRejectedValueOnce(new Error('temporary deny')).mockResolvedValueOnce(undefined);
		render(TasksApp);
		const select = await screen.findByLabelText('Assigned to me: Audit logs');
		await fireEvent.change(select, { target: { value: 'completed' } });
		await vi.waitFor(() => expect(screen.getByText('Audit logs: temporary deny')).toBeVisible());
		await fireEvent.change(select, { target: { value: 'in-progress' } });
		await vi.waitFor(() => expect(h.setAssignedStatus).toHaveBeenCalledWith('32', 'in-progress'));
		await vi.waitFor(() => expect(screen.queryByText('Audit logs: temporary deny')).toBeNull());
	});

	it('keeps listDialogDirty when renaming A to B and typing A back before save completes', async () => {
		const commit = Promise.withResolvers<void>();
		h.taskLists.set([{ id: 'list-1', name: 'Alpha', color: '', role: 'owner', openCount: 0 }]);
		h.renameTaskList.mockReturnValueOnce(commit.promise);
		render(TasksApp);
		await vi.waitFor(() => expect(h.loadTasks).toHaveBeenCalledTimes(1));
		await fireEvent.click(screen.getByRole('button', { name: 'Manage Alpha' }));
		await fireEvent.click(await screen.findByRole('menuitem', { name: 'Rename' }));
		const dialog = await screen.findByRole('dialog', { name: 'Rename' });
		const input = within(dialog).getByLabelText('Shared lists');
		await fireEvent.input(input, { target: { value: 'Beta' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
		await vi.waitFor(() => expect(h.renameTaskList).toHaveBeenCalledWith('list-1', 'Beta'));
		await fireEvent.input(input, { target: { value: 'Alpha' } });
		// Even before the pending save settles, reverting to Alpha must still guard closing.
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
		expect(await screen.findByText('Unsaved changes')).toBeVisible();
		await fireEvent.click(screen.getByRole('button', { name: 'Keep editing' }));
		commit.resolve();
		await settled();
		expect(screen.getByRole('dialog', { name: 'Rename' })).toBeVisible();
		await fireEvent.click(within(screen.getByRole('dialog', { name: 'Rename' })).getByRole('button', { name: 'Cancel' }));
		expect(await screen.findByText('Unsaved changes')).toBeVisible();
	});

	it('does not erase task A assignedError when task B status update succeeds', async () => {
		h.activeView.set({ kind: 'assigned' });
		h.assignedTasks.set([
			{ id: '33', title: 'Task A', status: 'needs-action', ownerEmail: 'o@example.test', ownerName: 'O', listName: 'Ops' },
			{ id: '34', title: 'Task B', status: 'needs-action', ownerEmail: 'o@example.test', ownerName: 'O', listName: 'Ops' },
		]);
		h.setAssignedStatus.mockRejectedValueOnce(new Error('task A denied')).mockResolvedValueOnce(undefined);
		render(TasksApp);
		await fireEvent.change(await screen.findByLabelText('Assigned to me: Task A'), { target: { value: 'completed' } });
		await vi.waitFor(() => expect(screen.getByText('Task A: task A denied')).toBeVisible());
		await fireEvent.change(screen.getByLabelText('Assigned to me: Task B'), { target: { value: 'completed' } });
		await vi.waitFor(() => expect(h.setAssignedStatus).toHaveBeenCalledWith('34', 'completed'));
		await settled();
		expect(screen.getByText('Task A: task A denied')).toBeVisible();
	});

	it('attributes concurrent assigned status failures without overwriting earlier errors', async () => {
		h.activeView.set({ kind: 'assigned' });
		h.assignedTasks.set([
			{ id: '35', title: 'Task Alpha', status: 'needs-action', ownerEmail: 'o@example.test', ownerName: 'O', listName: 'Ops' },
			{ id: '36', title: 'Task Beta', status: 'needs-action', ownerEmail: 'o@example.test', ownerName: 'O', listName: 'Ops' },
		]);
		h.setAssignedStatus.mockRejectedValueOnce(new Error('denied')).mockRejectedValueOnce(new Error('denied'));
		render(TasksApp);
		await fireEvent.change(await screen.findByLabelText('Assigned to me: Task Alpha'), { target: { value: 'completed' } });
		await fireEvent.change(screen.getByLabelText('Assigned to me: Task Beta'), { target: { value: 'completed' } });
		await vi.waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('Task Alpha: denied'));
		expect(screen.getByRole('alert')).toHaveTextContent('Task Beta: denied');
	});

	it('supports mention keyboard navigation, clears stale mentions on mid-flight submit, and announces active candidates', async () => {
		h.tasks.set([alpha]);
		h.galSearch.mockResolvedValue([
			{ id: 'c1', displayName: 'Ada Lovelace', email: 'ada@example.test' },
			{ id: 'c2', displayName: 'Grace Hopper', email: 'grace@example.test' },
		]);
		const firstPost = Promise.withResolvers<void>();
		h.taskCommentCreate.mockReturnValueOnce(firstPost.promise).mockResolvedValueOnce(undefined);
		render(TasksApp);
		await screen.findByText('Prepare launch');
		const detail = await openDetailFromTrigger('Prepare launch');
		const textarea = within(detail).getByLabelText('Comment') as HTMLTextAreaElement;
		await fireEvent.input(textarea, { target: { value: 'Hi @a', selectionStart: 5 } });
		await vi.waitFor(() => expect(within(detail).getByRole('listbox', { name: 'Mention suggestions' })).toBeVisible());
		await fireEvent.keyDown(textarea, { key: 'ArrowDown' });
		await vi.waitFor(() => expect(textarea.getAttribute('aria-activedescendant')).toBeTruthy());
		expect(within(detail).getByText(/Selected suggestion 1 of 2/)).toBeInTheDocument();
		await fireEvent.keyDown(textarea, { key: 'Escape' });
		await vi.waitFor(() => expect(within(detail).queryByRole('listbox', { name: 'Mention suggestions' })).toBeNull());
		await fireEvent.click(within(detail).getByRole('button', { name: 'Mention suggestions' }));
		await vi.waitFor(() => expect(within(detail).getByRole('listbox', { name: 'Mention suggestions' })).toBeVisible());
		await fireEvent.keyDown(textarea, { key: 'ArrowDown' });
		await fireEvent.keyDown(textarea, { key: 'Enter' });
		await vi.waitFor(() => expect(textarea.value).toContain('@Ada Lovelace'));

		await fireEvent.click(within(detail).getByRole('button', { name: 'Comment' }));
		await vi.waitFor(() => expect(h.taskCommentCreate).toHaveBeenCalledWith('11', expect.stringContaining('@Ada Lovelace'), ['ada@example.test']));
		// Replace the draft while the first request is pending and submit a second comment.
		await fireEvent.input(textarea, { target: { value: 'Follow-up note' } });
		firstPost.resolve();
		await vi.waitFor(() => expect(within(detail).getByRole('button', { name: 'Comment' })).toBeEnabled());
		await fireEvent.click(within(detail).getByRole('button', { name: 'Comment' }));
		await vi.waitFor(() => expect(h.taskCommentCreate).toHaveBeenNthCalledWith(2, '11', 'Follow-up note', []));
	});

	it('keeps modalDirty when reverting a task edit back to baseline while save is in flight', async () => {
		const commit = Promise.withResolvers<void>();
		h.tasks.set([alpha]);
		h.updateTask.mockReturnValueOnce(commit.promise);
		render(TasksApp);
		await screen.findByText('Prepare launch');
		const detail = await openDetailFromTrigger('Prepare launch');
		await fireEvent.click(within(detail).getByRole('button', { name: 'Edit' }));
		const dialog = await screen.findByRole('dialog', { name: 'Edit task' });
		const titleInput = within(dialog).getByLabelText(/Title/);
		await fireEvent.input(titleInput, { target: { value: 'Updated launch' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
		await vi.waitFor(() => expect(h.updateTask).toHaveBeenCalledTimes(1));
		await fireEvent.input(titleInput, { target: { value: 'Prepare launch' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
		expect(await screen.findByText('Unsaved changes')).toBeVisible();
		await fireEvent.click(screen.getByRole('button', { name: 'Keep editing' }));
		commit.resolve();
		await settled();
	});

	it('prunes an assigned status error once the affected task disappears from assignedTasks', async () => {
		h.activeView.set({ kind: 'assigned' });
		h.assignedTasks.set([
			{ id: '41', title: 'Vanishing task', status: 'needs-action', ownerEmail: 'o@example.test', ownerName: 'O', listName: 'Ops' },
		]);
		h.setAssignedStatus.mockRejectedValueOnce(new Error('temporary error'));
		render(TasksApp);
		await fireEvent.change(await screen.findByLabelText('Assigned to me: Vanishing task'), { target: { value: 'completed' } });
		await vi.waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('Vanishing task: temporary error'));
		h.assignedTasks.set([]);
		await vi.waitFor(() => expect(screen.queryByRole('alert')).toBeNull());
	});

	it('U09-02 does not promise to undo a recurring completion', async () => {
		h.tasks.set([{ ...alpha, recurrenceRule: 'FREQ=WEEKLY' }]);
		moveOnUpdate();
		render(TasksApp);
		await fireEvent.click(await screen.findByRole('checkbox'));
		expect(await screen.findByText('Prepare launch — Done')).toBeVisible();
		expect(screen.queryByRole('button', { name: 'Undo' })).toBeNull();
	});

	it('retires stale Undo on a later reopen and allows another completion', async () => {
		h.tasks.set([alpha]);
		moveOnUpdate();
		render(TasksApp);
		await fireEvent.click(await screen.findByRole('checkbox'));
		await screen.findByRole('button', { name: 'Undo' });
		h.tasks.set([{ ...alpha }]);
		await settled();
		expect(screen.queryByRole('button', { name: 'Undo' })).toBeNull();
		await fireEvent.click(screen.getByRole('checkbox'));
		expect(await screen.findByText('Prepare launch — Done')).toBeVisible();
	});

	it('announces two separate completions when the tasks share a title', async () => {
		h.tasks.set([alpha, { ...alpha, id: '12' }]);
		moveOnUpdate();
		render(TasksApp);
		const checks = await screen.findAllByRole('checkbox');
		await fireEvent.click(checks[0]);
		const first = await screen.findByText('Prepare launch — Done');
		const message = first.firstChild;
		await fireEvent.click(checks[1]);
		await vi.waitFor(() => expect(first.firstChild).not.toBe(message));
		expect(first).toHaveTextContent('Prepare launch — Done');
	});

	it('retires assigned feedback on withdrawal, even with a status change in flight', async () => {
		const row = { id: '31', title: 'Review policy', status: 'needs-action', ownerName: 'Owner' };
		h.activeView.set({ kind: 'assigned' });
		h.assignedTasks.set([row]);
		h.setAssignedStatus.mockImplementationOnce(async () => h.assignedTasks.set([{ ...row, status: 'in-progress' }]));
		render(TasksApp);
		const select = await screen.findByLabelText('Assigned to me: Review policy');
		await fireEvent.change(select, { target: { value: 'in-progress' } });
		expect(await screen.findByText('Review policy — In Progress')).toBeVisible();
		const write = Promise.withResolvers<void>();
		h.setAssignedStatus.mockReturnValueOnce(write.promise);
		await fireEvent.change(select, { target: { value: 'completed' } });
		h.assignedTasks.set([]);
		await settled();
		expect(document.body.innerHTML).not.toContain(row.title);
		write.resolve();
		await settled();
		expect(document.body.innerHTML).not.toContain(row.title);
	});
});
