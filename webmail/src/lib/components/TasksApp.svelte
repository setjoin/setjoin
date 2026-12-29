<svelte:options runes={true} />

<script lang="ts">
	import { onDestroy, tick, untrack } from 'svelte';
	import { get } from 'svelte/store';
	import { localMinute, readLocalMinute } from '$lib/calendar/format';
	import { SvelteSet } from 'svelte/reactivity';
	import { goto } from '$app/navigation';

	import { loadSession, galSearch, taskActivityList, taskCommentCreate } from '$lib/jmap/client';
	import { getWebmailSyncCoordinator } from '$lib/sync/webmail/runtime.svelte';
	import { createJmapRefreshAdapter, PIM_DEBOUNCE_MS } from '$lib/sync/webmail/adapters/jmapOnline';
	import { parseError } from '$lib/errors';
	import { validate, required, maxLength, normalize } from '$lib/validation';
	import { Dialog, Button, IconButton, Input, Select, Textarea, Checkbox, Spinner, ListSkeleton, EmptyState, Menu } from '$lib/components/ui';
	import BiometricUnlock from '$lib/components/BiometricUnlock.svelte';
	import { offline } from '$lib/offline/state.svelte';
	import { unlockMail } from '$lib/offline/biometric';
	import { taskPrivacy, verifyTaskAccess, showTaskReceipt } from '$lib/stores/tasksPrivacy.svelte';
	import type { MenuItem } from '$lib/components/ui/Menu.svelte';
	import Icon from '$lib/components/Icon.svelte';
	import PimShell from '$lib/components/PimShell.svelte';
	import TaskListMembersDialog from '$lib/components/TaskListMembersDialog.svelte';
	import { registerEscapeLayer } from '$lib/actions/focusTrap';
	import { listEpoch, taskLifetime } from '$lib/tasks/lifetime';
	import { t, formatDateTime, formatNumber } from '$lib/i18n';
	import {
		tasks, viewMode, searchText, statusFilter, isTaskAccessLoss,
		loadTasks, fetchTaskOrder, createTask, updateTask, deleteTask,
		groupByStatus, priorityLabel, priorityColor, statusLabel,
		formatDateShort, isOverdue, computeReorderSortOrder
	} from '$lib/stores/tasks';
	import {
		taskLists, activeView, assignedTasks, listTasks, listLoadError, listViewLoading,
		loadLists, setActiveView, createTaskList, renameTaskList, deleteTaskList,
		createListTask, updateListTask, deleteListTask, refreshListTaskTarget,
		setAssignedStatus, onTaskListPush, revokeTaskMailLinks
	} from '$lib/stores/taskLists';
	import type { Task, ContactCard, TaskActivity, ChecklistItem, TaskList } from '$lib/types/jmap';
	import {
		TasksActionConflictError,
		TasksActionCoordinator,
		actionTargetEquals,
		captureActionTarget,
		type ActionTarget,
	} from '$lib/tasks/actionCoordinator.svelte';
	const uid = $props.id();
	const assigneeListboxId = `tasks-assignee-listbox-${uid}`;
	const mentionListboxId = `tasks-mention-listbox-${uid}`;
	const commentEditorId = `tasks-comment-${uid}`;
	const mentionStatusId = `${commentEditorId}-status`;

	function assigneeOptionId(index: number): string {
		return `${assigneeListboxId}-option-${index}`;
	}

	function mentionOptionId(index: number): string {
		return `${mentionListboxId}-option-${index}`;
	}

	// Session and list setup precede the initial personal query. Until that
	// query settles, an empty store cannot establish an empty or filtered list.
	let personalLoading = $state(true);
	const loading = $derived($activeView.kind === 'personal' ? personalLoading : $listViewLoading);
	let error = $state('');
	let assignedErrors = $state<Record<string, { taskTitle: string; message: string }>>({});
	let personalRefreshError = $state('');
	let listRefreshError = $state.raw<{ listId: string; message: string } | null>(null);
	const refreshError = $derived(
		$activeView.kind === 'personal'
			? personalRefreshError
			: $listLoadError?.listId === ($activeView.kind === 'list' ? $activeView.listId : null)
				? parseError($listLoadError.cause).message
				: $activeView.kind === 'list' && listRefreshError?.listId === $activeView.listId
					? listRefreshError.message
					: ''
	);
	const assignedErrorText = $derived(
		Object.entries(assignedErrors)
			.filter(([id]) => $assignedTasks.some((task) => task.id === id))
			.map(([, entry]) => `${entry.taskTitle}: ${entry.message}`)
			.join(' · ')
	);
	const viewError = $derived(
		$activeView.kind === 'assigned' ? error || refreshError || assignedErrorText : error || refreshError
	);

	function reportRefreshErrorIfCurrent(target: ActionTarget, cause: unknown, access: number | null) {
		if (!cause || !alive || !actionTargetEquals(target, currentActionTarget()) || !isTargetAccessible(target, access)) return;
		const message = parseError(cause).message;
		if (target.kind === 'personal') personalRefreshError = message;
		else listRefreshError = { listId: target.listId, message };
	}

	const listRefreshSeqById: Record<string, number> = {};
	function nextListRefreshSeq(listId: string): number {
		const seq = (listRefreshSeqById[listId] ?? 0) + 1;
		listRefreshSeqById[listId] = seq;
		return seq;
	}

	let showModal = $state(false);
	let modalMode = $state<'create' | 'edit' | 'detail'>('create');
	let editingTask = $state<Task | null>(null);

	let form = $state({
		title: '',
		description: '',
		status: 'needs-action' as Task['status'],
		priority: 0,
		startAt: '',
		dueAt: '',
		reminderAt: '',
		categories: [] as string[],
		assignee: '',        // assigneeEmail — resolved to an internal user server-side
		assigneeName: '',    // display only; cleared when the email is edited by hand
		recurrenceRule: '',  // RFC-5545 RRULE (or '' for none)
		parentId: '',        // subtask parent task id (or '' for top-level)
		checklist: [] as ChecklistItem[]  // QoL #21 in-task steps
	});
	let formErrors = $state<Record<string, string>>({});
	let formServerError = $state('');
	let formServerErrorElement = $state<HTMLDivElement | null>(null);
	let taskFormElement = $state<HTMLFormElement | null>(null);
	let statusFilterHost = $state<HTMLDivElement | null>(null);
	let compactScopeHost = $state<HTMLDivElement | null>(null);
	let dialogReturnFocus: HTMLElement | null = null;
	let modalEpoch = 0;
	let modalActionTarget = $state<ActionTarget | null>(null);
	type UnsavedGuard = { surface: 'task' | 'list'; action: 'close' | 'new' };
	let pendingUnsaved = $state.raw<UnsavedGuard | null>(null);
	let unsavedReturnFocus = $state.raw<HTMLElement | null>(null);
	let modalBaseline = $state('');
	const formSnapshot = $derived(JSON.stringify(form));

	// Shared task lists (always enabled).
	const sharedListsEnabled = true;
	let showListDialog = $state(false);
	let listDialogMode = $state<'create' | 'rename'>('create');
	let listDialogListId = $state<string | null>(null);
	let listDialogName = $state('');
	let listDialogBaseline = $state('');
	let listDialogSaving = $state(false);
	const listDialogDirty = $derived(showListDialog && (listDialogName !== listDialogBaseline || listDialogSaving));
	let listDialogEpoch = 0;
	let listDialogError = $state('');
	let membersDialogList = $state<TaskList | null>(null);

	// Assignee GAL autocomplete (mirrors the compose recipient picker: debounced
	// galSearch over the directory; a task has ONE assignee, so no multi-select).
	let assigneeResults = $state<ContactCard[]>([]);
	let assigneeShow = $state(false);
	let assigneeTimer: ReturnType<typeof setTimeout> | null = null;
	let assigneeActiveIndex = $state(-1);
	let assigneeSearchSeq = 0;

	// Activity feed / comments (QoL #17) — shown in the detail modal.
	let activity = $state<TaskActivity[]>([]);
	let activityLoading = $state(false);
	let commentBody = $state('');
	let commentSaving = $state(false);
	let commentMentions = $state<string[]>([]); // resolved emails picked via '@'
	let mentionResults = $state<ContactCard[]>([]);
	let mentionShow = $state(false);
	let mentionTimer: ReturnType<typeof setTimeout> | null = null;
	let mentionStart = $state(-1); // index of the '@' currently being completed
	let mentionQuery = '';
	let mentionActiveIndex = $state(-1);
	let mentionSearchSeq = 0;
	let commentTextarea = $state<HTMLTextAreaElement | null>(null);
	const assigneeOpen = $derived(assigneeShow && assigneeResults.length > 0);
	const mentionOpen = $derived(mentionShow && mentionResults.length > 0);
	const mentionStatusText = $derived.by(() => {
		if (!mentionOpen) return t('tasks.keyboard.mention_status_closed');
		const openText = t('tasks.keyboard.mention_status_open', { count: formatNumber(mentionResults.length) });
		const active = mentionActiveIndex >= 0 ? mentionResults[mentionActiveIndex] : undefined;
		if (!active) return openText;
		const name = active.displayName || active.email || active.emails?.[0]?.address || '';
		if (!name) return openText;
		const activeText = t('tasks.keyboard.mention_status_active', {
			position: formatNumber(mentionActiveIndex + 1),
			count: formatNumber(mentionResults.length),
		});
		return `${openText} ${activeText} ${name}`;
	});

	let mounted = $state(false);
	let alive = true;
	const lifetime = get(taskLifetime);
	let retired = $state(false);
	let tasksRefreshSeq = 0;
	let personalAccess = 0;
	let offTasksSync: (() => void) | null = null;
	let listTasksInitialized = false;
	let offListTasks: (() => void) | null = listTasks.subscribe(() => {
		if (!listTasksInitialized) {
			listTasksInitialized = true;
			return;
		}
		if (!alive || $activeView.kind !== 'list') return;
		const listId = $activeView.listId;
		nextListRefreshSeq(listId);
		if (listRefreshError?.listId === listId) listRefreshError = null;
	});
	let knownListIds = new SvelteSet<string>();
	let offTaskLists: (() => void) | null = taskLists.subscribe((lists) => {
		if (!alive) return;
		const nextIds = new SvelteSet(lists.map((list) => list.id));
		const removed: string[] = [];
		for (const listId of knownListIds) {
			if (!nextIds.has(listId)) removed.push(listId);
		}
		knownListIds = nextIds;
		for (const listId of removed) retireListScope(listId);
	});
	const taskActions = new TasksActionCoordinator({
		async create(target, data) {
			return target.kind === 'list'
				? createListTask(target.listId, data, false)
				: createTask(data);
		},
		async update(target, taskId, patch) {
			if (target.kind === 'list') await updateListTask(target.listId, taskId, patch, false);
			else await updateTask(taskId, patch);
		},
		async remove(target, taskId) {
			if (target.kind === 'list') await deleteListTask(target.listId, taskId, false);
			else await deleteTask(taskId);
		},
		async refresh(target, isCurrent) {
			if (target.kind === 'list') {
				const seq = nextListRefreshSeq(target.listId);
				let published = false;
				try {
					published = (await refreshListTaskTarget(target.listId, isCurrent)) === true;
				} catch (e) {
					if (!alive || listRefreshSeqById[target.listId] !== seq) return;
					throw e;
				}
				if (
					published &&
					alive &&
					listRefreshSeqById[target.listId] === seq &&
					listRefreshError?.listId === target.listId &&
					actionTargetEquals(target, currentActionTarget())
				) {
					listRefreshError = null;
				}
				return;
			}
			await runPersonalRefresh(undefined, true, isCurrent);
		},
	});

	let verifying = $state(taskPrivacy.needsCheck);
	let verificationFailed = $state(false);
	let verifiedBoardLoaded = false;
	let unlocking = $state(false);

	// BiometricUnlock only renders its lock dialog in offline mode. The same
	// native vault must unlock a session that has since come back online.
	async function unlockOnline() {
		if (unlocking || !taskPrivacy.locked) return;
		unlocking = true;
		try {
			const result = await unlockMail();
			if (result !== 'ok' && taskPrivacy.locked) offline.setLockState(result);
		} finally {
			unlocking = false;
		}
	}

	$effect(() => {
		const locked = taskPrivacy.locked;
		const epoch = taskPrivacy.epoch;
		untrack(() => {
			if (!alive) return;
			if (locked) {
				mounted = false;
				verifying = true;
				personalAccess++;
				clearTaskSurface();
			} else {
				void initialize(epoch);
			}
		});
	});

	async function initialize(epoch: number) {
		const current = () => alive && !taskPrivacy.locked && epoch === taskPrivacy.epoch;
		const rechecking = taskPrivacy.needsCheck;
		verificationFailed = false;
		try {
			if (rechecking) {
				if (!await verifyTaskAccess(current)) {
					if (current()) verificationFailed = true;
					return;
				}
				if (!current()) return;
				verifiedBoardLoaded = true;
				personalLoading = false;
				verifying = false;
			} else {
				await loadSession();
				if (!current()) return;
				await loadLists();
				if (!current()) return;
			}
			// Cross-tab/device reactivity via SyncCoordinator (#555): re-fetch on
			// Task SyncWakeup, legacy StateChange, and reconnect catch-up.
			offTasksSync = getWebmailSyncCoordinator('member').register(
				createJmapRefreshAdapter({
					consumerId: 'pim:tasks',
					mailboxScopeId: 'primary',
					dataTypes: ['Task', 'Email'],
					onRevoke: () => {
						if (!current()) return;
						tasksRefreshSeq++;
						personalLoading = false;
						const redact = (task: Task): Task => ({
							...task, linkedMessageId: undefined, linkedMessageReceivedAt: undefined,
						});
						tasks.update(rows => rows.map(redact));
						revokeTaskMailLinks();
						if (editingTask) editingTask = redact(editingTask);
					},
					debounceMs: PIM_DEBOUNCE_MS,
					refresh: async (signal) => {
						if (!current() || signal.aborted) return;
						await refreshTasks(signal);
						if (!current() || signal.aborted) return;
						onTaskListPush(null);
					},
				}),
			);
		} catch (e) {
			if (!current()) return;
			if (verifying) verificationFailed = true;
			else error = parseError(e).message;
		} finally {
			if (current()) {
				mounted = !verifying;
				if (rechecking) {
					await tick();
					if (current() && document.activeElement === document.body) {
						if (verificationFailed) retryHost?.querySelector('button')?.focus();
						else focusStatusFilterFallback();
					}
				}
			}
		}
	}
	let retryHost = $state<HTMLDivElement | null>(null);

	const offLifetime = taskLifetime.subscribe((next) => {
		if (next === lifetime) return;
		retired = true;
		alive = false;
		clearTaskSurface();
	});

	function clearTaskSurface() {
		tasksRefreshSeq++;
		offTasksSync?.();
		offTasksSync = null;
		statusReceipt = null;
		dialogReturnFocus = null;
		draggingId = null;
		retireTaskModal();
		closeListDialog();
		pendingDeleteTask = null;
		pendingDeleteList = null;
		membersDialogList = null;
		error = '';
		assignedErrors = {};
		personalRefreshError = '';
		listRefreshError = null;
	}
	onDestroy(() => {
		offLifetime();
		alive = false;
		tasksRefreshSeq += 1;
		offTasksSync?.();
		offTasksSync = null;
		offListTasks?.();
		offListTasks = null;
		offTaskLists?.();
		offTaskLists = null;
		if (assigneeTimer) clearTimeout(assigneeTimer);
		if (mentionTimer) clearTimeout(mentionTimer);
		assigneeSearchSeq += 1;
		mentionSearchSeq += 1;
	});

	// ── Activity feed + comments (QoL #17) ──
	async function loadActivity(taskId: string) {
		const epoch = modalEpoch;
		const coordinator = getWebmailSyncCoordinator('member');
		const generation = coordinator.sessionGeneration;
		const target = modalActionTarget;
		const targetAccess = target ? captureTargetAccess(target) : null;
		const isCurrent = () =>
			alive && showModal && modalMode === 'detail' && modalEpoch === epoch &&
			editingTask?.id === taskId && !coordinator.disposed && coordinator.sessionGeneration === generation &&
			(!target || isTargetAccessible(target, targetAccess));
		activityLoading = true;
		try {
			const next = await taskActivityList(taskId);
			if (!isCurrent()) return;
			activity = next;
		} catch (e) {
			if (!isCurrent()) return;
			error = parseError(e).message;
		} finally {
			if (alive && (modalEpoch === epoch || !showModal)) activityLoading = false;
		}
	}

	// '@'-mention: reuse the same debounced galSearch the assignee picker uses,
	// with a caret-position trigger over the plain-text comment box (ponytail:
	// no TipTap Mention — that's coupled to the rich compose editor).
	function closeMentionSuggestions() {
		if (mentionTimer) clearTimeout(mentionTimer);
		mentionTimer = null;
		mentionSearchSeq += 1;
		mentionShow = false;
		mentionResults = [];
		mentionActiveIndex = -1;
		mentionQuery = '';
		mentionStart = -1;
	}

	function mentionCaretMatches(ta: HTMLTextAreaElement): boolean {
		if (mentionStart < 0) return false;
		const caret = ta.selectionStart;
		if (caret !== mentionStart + mentionQuery.length + 1) return false;
		const m = /(?:^|\s)@([^\s@]*)$/.exec(ta.value.slice(0, caret));
		return !!m && m[1] === mentionQuery && caret - m[1].length - 1 === mentionStart;
	}

	function onMentionCaretMove(e: Event & { currentTarget: EventTarget & HTMLTextAreaElement }) {
		if (mentionStart < 0) return;
		if (!mentionCaretMatches(e.currentTarget)) closeMentionSuggestions();
	}

	function scheduleMentionSearch(q: string, epoch: number, taskId: string | undefined) {
		if (mentionTimer) clearTimeout(mentionTimer);
		const seq = ++mentionSearchSeq;
		const coordinator = getWebmailSyncCoordinator('member');
		const generation = coordinator.sessionGeneration;
		mentionTimer = setTimeout(async () => {
			mentionTimer = null;
			const current = () =>
				alive && seq === mentionSearchSeq && showModal && modalMode === 'detail' &&
				modalEpoch === epoch && editingTask?.id === taskId &&
				!coordinator.disposed && coordinator.sessionGeneration === generation &&
				commentTextarea !== null && mentionCaretMatches(commentTextarea);
			if (!current()) return;
			try {
				const results = await galSearch(q, 8);
				if (!current()) return;
				mentionResults = results;
				mentionActiveIndex = -1;
				mentionShow = results.length > 0;
			} catch {
				if (!current()) return;
				mentionResults = [];
				mentionActiveIndex = -1;
				mentionShow = false;
			}
		}, 200);
	}

	function onCommentInput(e: Event & { currentTarget: EventTarget & HTMLTextAreaElement }) {
		const ta = e.currentTarget;
		commentTextarea = ta; // captured for caret math in pickMention
		commentBody = ta.value;
		if (!commentBody.trim()) {
			commentMentions = [];
		}
		const caret = ta.selectionStart ?? commentBody.length;
		const m = /(?:^|\s)@([^\s@]*)$/.exec(commentBody.slice(0, caret));
		closeMentionSuggestions();
		if (!m) return;
		mentionStart = caret - m[1].length - 1;
		mentionQuery = m[1];
		if (m[1].length < 1) return;
		scheduleMentionSearch(m[1], modalEpoch, editingTask?.id);
	}

	function toggleMentionSuggestions() {
		if (mentionOpen) {
			closeMentionSuggestions();
			return;
		}
		const ta = commentTextarea;
		if (!ta) return;
		ta.focus();
		const caret = ta.selectionStart ?? commentBody.length;
		const m = /(?:^|\s)@([^\s@]*)$/.exec(commentBody.slice(0, caret));
		if (!m || m[1].length < 1) return;
		mentionStart = caret - m[1].length - 1;
		mentionQuery = m[1];
		scheduleMentionSearch(m[1], modalEpoch, editingTask?.id);
	}

	function onMentionKeydown(e: KeyboardEvent) {
		if (!mentionOpen || e.isComposing || e.key === 'Process') return;
		const count = mentionResults.length;
		if (e.key === 'Escape') {
			e.preventDefault();
			e.stopPropagation();
			closeMentionSuggestions();
			return;
		}
		if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp' && e.key !== 'Enter') return;
		if (!commentTextarea || !mentionCaretMatches(commentTextarea)) {
			closeMentionSuggestions();
			return;
		}
		if (e.key === 'ArrowDown') {
			e.preventDefault();
			e.stopPropagation();
			mentionActiveIndex = mentionActiveIndex < 0 ? 0 : (mentionActiveIndex + 1) % count;
		} else if (e.key === 'ArrowUp') {
			e.preventDefault();
			e.stopPropagation();
			mentionActiveIndex = mentionActiveIndex <= 0 ? count - 1 : mentionActiveIndex - 1;
		} else if (e.key === 'Enter') {
			e.preventDefault();
			e.stopPropagation();
			const index = mentionActiveIndex >= 0 ? mentionActiveIndex : 0;
			const c = mentionResults[index];
			if (c) pickMention(c);
		}
	}

	function pickMention(c: ContactCard) {
		const addr = c.email || c.emails?.[0]?.address || '';
		const ta = commentTextarea;
		if (!addr) return;
		if (mentionStart < 0 || !ta || !mentionCaretMatches(ta)) {
			closeMentionSuggestions();
			return;
		}
		const name = c.displayName || addr;
		const caret = ta.selectionStart ?? commentBody.length;
		const start = mentionStart;
		const nextBody = commentBody.slice(0, start) + '@' + name + ' ' + commentBody.slice(caret);
		const nextCaret = start + name.length + 2;
		commentBody = nextBody;
		if (!commentMentions.includes(addr)) commentMentions = [...commentMentions, addr];
		closeMentionSuggestions();
		void tick().then(() => {
			if (!alive || !showModal || modalMode !== 'detail' || !commentTextarea?.isConnected) return;
			if (commentTextarea.value !== nextBody) return;
			commentTextarea.focus();
			const pos = Math.min(nextCaret, nextBody.length);
			commentTextarea.setSelectionRange(pos, pos);
		});
	}

	$effect(() => {
		if (!mentionOpen) return;
		return registerEscapeLayer(closeMentionSuggestions);
	});

	async function submitComment() {
		const body = commentBody.trim();
		if (!body || commentSaving || !editingTask) return;
		const taskId = editingTask.id;
		const epoch = modalEpoch;
		const coordinator = getWebmailSyncCoordinator('member');
		const generation = coordinator.sessionGeneration;
		const target = modalActionTarget;
		const targetAccess = target ? captureTargetAccess(target) : null;
		const isCurrent = () =>
			alive && showModal && modalMode === 'detail' && modalEpoch === epoch &&
			editingTask?.id === taskId && !coordinator.disposed && coordinator.sessionGeneration === generation &&
			(!target || isTargetAccessible(target, targetAccess));
		commentSaving = true;
		const submittedBody = commentBody;
		const submittedMentions = [...commentMentions];
		commentMentions = [];
		try {
			await taskCommentCreate(taskId, body, submittedMentions);
			if (!isCurrent()) return;
			// Preserve text typed while the comment submission was in flight.
			if (commentBody === submittedBody) {
				commentBody = '';
				closeMentionSuggestions();
			}
			await loadActivity(taskId);
		} catch (e) {
			if (!isCurrent()) return;
			if (commentBody === submittedBody && commentMentions.length === 0) {
				commentMentions = submittedMentions;
			}
			error = parseError(e).message;
		} finally {
			if (alive && modalEpoch === epoch) commentSaving = false;
		}
	}

	function activitySystemText(a: TaskActivity): string {
		const name = a.authorName || a.authorEmail;
		if (a.kind === 'status_change') {
			const oldV = a.meta?.old ? statusLabel(String(a.meta.old)) : '—';
			const newV = a.meta?.new ? statusLabel(String(a.meta.new)) : '—';
			return t('tasks.activity_status_change', { name, old: oldV, new: newV });
		}
		if (a.kind === 'assignee_change') return t('tasks.activity_assignee_change', { name });
		if (a.kind === 'due_change') return t('tasks.activity_due_change', { name });
		return '';
	}

	function closeAssigneeSuggestions() {
		if (assigneeTimer) clearTimeout(assigneeTimer);
		assigneeTimer = null;
		assigneeSearchSeq += 1;
		assigneeShow = false;
		assigneeResults = [];
		assigneeActiveIndex = -1;
	}

	function scheduleAssigneeSearch(q: string, epoch: number, taskId: string | undefined, mode: 'create' | 'edit' | 'detail') {
		if (assigneeTimer) clearTimeout(assigneeTimer);
		const seq = ++assigneeSearchSeq;
		const coordinator = getWebmailSyncCoordinator('member');
		const generation = coordinator.sessionGeneration;
		assigneeTimer = setTimeout(async () => {
			assigneeTimer = null;
			const current = () =>
				alive && seq === assigneeSearchSeq && showModal && modalEpoch === epoch &&
				modalMode === mode && editingTask?.id === taskId &&
				!coordinator.disposed && coordinator.sessionGeneration === generation;
			if (!current()) return;
			try {
				const results = await galSearch(q, 8);
				if (!current()) return;
				assigneeResults = results;
				assigneeActiveIndex = -1;
				assigneeShow = results.length > 0;
			} catch {
				if (!current()) return;
				assigneeResults = [];
				assigneeActiveIndex = -1;
				assigneeShow = false;
			}
		}, 200);
	}

	function onAssigneeInput(val: string) {
		form.assignee = val;
		form.assigneeName = ''; // hand-editing the address invalidates the picked name
		closeAssigneeSuggestions();
		const q = val.trim();
		if (q.length < 2) return;
		scheduleAssigneeSearch(q, modalEpoch, editingTask?.id, modalMode);
	}

	function onAssigneeKeydown(e: KeyboardEvent) {
		if (!assigneeOpen || e.isComposing || e.key === 'Process') return;
		const count = assigneeResults.length;
		if (e.key === 'ArrowDown') {
			e.preventDefault();
			e.stopPropagation();
			assigneeActiveIndex = assigneeActiveIndex < 0 ? 0 : (assigneeActiveIndex + 1) % count;
		} else if (e.key === 'ArrowUp') {
			e.preventDefault();
			e.stopPropagation();
			assigneeActiveIndex = assigneeActiveIndex <= 0 ? count - 1 : assigneeActiveIndex - 1;
		} else if (e.key === 'Enter') {
			e.preventDefault();
			e.stopPropagation();
			const index = assigneeActiveIndex >= 0 ? assigneeActiveIndex : 0;
			const c = assigneeResults[index];
			if (c) pickAssignee(c);
		} else if (e.key === 'Escape') {
			e.preventDefault();
			e.stopPropagation();
			closeAssigneeSuggestions();
		}
	}

	function pickAssignee(c: ContactCard) {
		const addr = c.email || c.emails?.[0]?.address || '';
		if (!addr) return;
		form.assignee = addr;
		form.assigneeName = c.displayName || '';
		closeAssigneeSuggestions();
	}

	$effect(() => {
		if (!assigneeOpen) return;
		return registerEscapeLayer(closeAssigneeSuggestions);
	});

	// Recurrence: a preset dropdown <-> RFC-5545 RRULE string (FREQ only). An
	// unrecognised stored rule shows as "Custom" and is preserved untouched.
	const RECURRENCE_FREQ: Record<string, string> = {
		DAILY: 'FREQ=DAILY', WEEKLY: 'FREQ=WEEKLY', MONTHLY: 'FREQ=MONTHLY', YEARLY: 'FREQ=YEARLY'
	};

	function rruleToPreset(rr: string): string {
		if (!rr) return '';
		const m = /FREQ=(DAILY|WEEKLY|MONTHLY|YEARLY)/.exec(rr);
		return m ? m[1] : 'CUSTOM';
	}

	function onRecurrenceChange(preset: string) {
		if (preset === 'CUSTOM') return; // display-only; leave the existing rule as-is
		form.recurrenceRule = preset ? RECURRENCE_FREQ[preset] : '';
	}

	function recurrenceLabel(rr: string): string {
		const p = rruleToPreset(rr);
		if (p === 'CUSTOM') return rr; // unrecognised rule — show it verbatim
		if (!p) return t('tasks.recurrence_none');
		return t('tasks.recurrence_' + p.toLowerCase());
	}

	const recurrencePreset = $derived(rruleToPreset(form.recurrenceRule));
	const recurrenceOptions = $derived([
		{ value: '', label: t('tasks.recurrence_none') },
		{ value: 'DAILY', label: t('tasks.recurrence_daily') },
		{ value: 'WEEKLY', label: t('tasks.recurrence_weekly') },
		{ value: 'MONTHLY', label: t('tasks.recurrence_monthly') },
		{ value: 'YEARLY', label: t('tasks.recurrence_yearly') },
		...(recurrencePreset === 'CUSTOM' ? [{ value: 'CUSTOM', label: t('tasks.recurrence_custom') }] : [])
	]);

	function retirePersonalAccess() {
		personalAccess++;
		if ($activeView.kind === 'personal') statusReceipt = null;
		if (modalActionTarget?.kind === 'personal') retireTaskModal();
		const pendingDelete = pendingDeleteTask;
		if (pendingDelete?.target.kind === 'personal') {
			pendingDeleteTask = null;
			restoreFocusAfterTaskDelete(pendingDelete.returnFocus);
		}
	}

	async function runPersonalRefresh(signal?: AbortSignal, rethrowIfCurrent = false, ownsRead?: () => boolean): Promise<boolean> {
		if (!alive || taskPrivacy.locked || verifying || signal?.aborted) return false;
		const seq = ++tasksRefreshSeq;
		const isCurrent = () => alive && seq === tasksRefreshSeq && !signal?.aborted && (ownsRead?.() ?? true);
		personalRefreshError = '';
		personalLoading = true;
		try {
			const filter: Record<string, unknown> = {};
			if ($searchText) filter.text = $searchText;
			if ($statusFilter) filter.status = $statusFilter;
			const published = await loadTasks(filter, { isCurrent, signal });
			if (!published || !isCurrent()) return false;
			personalRefreshError = '';
			return true;
		} catch (e) {
			if (!isCurrent() || (e as Error)?.name === 'AbortError') return false;
			if (isTaskAccessLoss(e)) retirePersonalAccess();
			if (rethrowIfCurrent) throw e;
			personalRefreshError = parseError(e).message;
			return false;
		} finally {
			if (alive && seq === tasksRefreshSeq) {
				personalLoading = false;
			}
		}
	}

	async function refreshTasks(signal?: AbortSignal): Promise<void> {
		await runPersonalRefresh(signal, false);
	}

	$effect(() => {
		// Dependencies tracked automatically by Svelte via store accesses
		void $searchText; void $statusFilter;
		if (!mounted || !alive) return;
		if (verifiedBoardLoaded) {
			verifiedBoardLoaded = false;
			return;
		}
		refreshTasks();
	});

	// ── Shared task lists (Phase 1): view-aware data source + CRUD ──
	// Personal and shared-list actions share one immutable-target coordinator;
	// assigned is a separate, list-mode-only view with its own reducer contract.
	const currentListId = $derived($activeView.kind === 'list' ? $activeView.listId : null);
	const boardTasks = $derived(currentListId ? $listTasks : $tasks);
	let localStatusFilter = $state<Task['status'] | null>(null);
	const activeStatusFilter = $derived(
		$activeView.kind === 'personal' ? $statusFilter : localStatusFilter
	);
	const visibleBoardTasks = $derived(
		$activeView.kind === 'list' && localStatusFilter
			? boardTasks.filter((task) => task.status === localStatusFilter)
			: boardTasks
	);
	const visibleAssignedTasks = $derived(
		$activeView.kind === 'assigned' && localStatusFilter
			? $assignedTasks.filter((task) => task.status === localStatusFilter)
			: $assignedTasks
	);
	const currentListMembers = $derived($taskLists.find((l) => l.id === currentListId)?.members);
	const modalTaskId = $derived(modalMode === 'create' ? 'new' : editingTask?.id ?? 'new');
	const modalSaving = $derived(modalActionTarget ? taskActions.isTaskBusy(modalActionTarget, modalTaskId) : false);
	const modalDirty = $derived(
		showModal && modalMode !== 'detail' && (formSnapshot !== modalBaseline || modalSaving ||
			!!(formErrors.startAt || formErrors.dueAt || formErrors.reminderAt))
	);

	function currentActionTarget(): ActionTarget | null {
		return captureActionTarget($activeView);
	}

	function isTaskBusy(taskId: string): boolean {
		const target = currentActionTarget();
		return target ? taskActions.isTaskBusy(target, taskId) : false;
	}

	/** Remember where a Detail/Edit dialog was opened from (never a control
	 *  inside a dialog: switching Detail → Edit must keep the original opener). */
	function captureDialogOpener() {
		const active = document.activeElement;
		if (active instanceof HTMLElement && active !== document.body && !active.closest('[role="dialog"]')) {
			dialogReturnFocus = active;
		}
	}

	// Per-instance task surfaces; a sibling TasksApp must never steal focus.
	const taskNodes: Record<string, HTMLElement> = Object.create(null);

	function trackTaskNode(node: HTMLElement, taskId: string) {
		taskNodes[taskId] = node;
		return {
			destroy() {
				if (taskNodes[taskId] === node) delete taskNodes[taskId];
			}
		};
	}

	function taskElement(taskId: string): HTMLElement | null {
		return taskNodes[taskId] ?? null;
	}

	function focusTaskTrigger(taskId: string): boolean {
		const trigger = taskElement(taskId)?.querySelector<HTMLElement>('.task-open');
		if (!trigger) return false;
		trigger.focus();
		return document.activeElement === trigger;
	}

	function focusStatusFilterFallback(): boolean {
		const controls = [
			statusFilterHost?.querySelector<HTMLSelectElement>('select') ?? null,
			compactScopeHost?.querySelector<HTMLSelectElement>('select[data-compact-status-filter="status"]') ?? null,
		];
		for (const control of controls) {
			if (!control) continue;
			control.focus();
			if (document.activeElement === control) return true;
		}
		return false;
	}

	// Use rendered order, including indented subtasks and locally filtered lists.
	function followingTasks(id: string): string[] {
		const ids: string[] = [];
		let next = taskElement(id)?.nextElementSibling;
		while (next instanceof HTMLElement) {
			if (next.dataset.taskId) ids.push(next.dataset.taskId);
			next = next.nextElementSibling;
		}
		return ids;
	}

	function focusStatusAction(ids: string[]): void {
		for (const id of ids) {
			const control = taskElement(id)?.querySelector<HTMLElement>(
				'input[type="checkbox"], .card-actions button, select'
			);
			if (!control || control.matches(':disabled, [aria-disabled="true"]')) continue;
			control.focus();
			if (document.activeElement === control) return;
		}
		focusStatusFilterFallback();
	}

	// Transfer focus before the keyed row is detached, including optimistic
	// assigned moves. Keep the post-render recovery for newly mounted controls.
	$effect.pre(() => {
		const rows = $activeView.kind === 'assigned' ? visibleAssignedTasks : visibleBoardTasks;
		const active = document.activeElement;
		const row = active?.closest<HTMLElement>('.list-row, .assigned-row');
		const id = row?.dataset.taskId;
		if (!id || taskPrivacy.locked || taskElement(id) !== row || rows.some(item => item.id === id)) return;
		const surviving = new SvelteSet(rows.map(item => item.id));
		focusStatusAction(followingTasks(id).filter(next => surviving.has(next)));
	});

	function restoreFocusAfterStatusMove(taskId: string, following: string[] = []): void {
		const active = document.activeElement;
		if (active instanceof HTMLElement && active.isConnected && active !== document.body) return;
		focusStatusAction([taskId, ...following]);
	}

	// ── Shared task lists (Phase 1): sidebar nav + list CRUD dialog ──
	const assignedOpenCount = $derived(
		$assignedTasks.filter((t) => t.status !== 'completed' && t.status !== 'cancelled').length
	);

	const listMenuItems = $derived<MenuItem[]>([
		{ id: 'rename', label: t('tasks.lists.rename') },
		{ id: 'members', label: t('tasks.lists.members') },
		{ id: 'delete', label: t('tasks.lists.delete'), destructive: true }
	]);

	const compactListPrefix = 'list:';
	const compactScopeOptions = $derived([
		{ value: 'personal', label: t('tasks.title') },
		{ value: 'assigned', label: t('tasks.assigned.title') },
		...$taskLists.map((list) => ({ value: `${compactListPrefix}${list.id}`, label: list.name }))
	]);
	const compactScopeValue = $derived(
		$activeView.kind === 'personal'
			? 'personal'
			: $activeView.kind === 'assigned'
				? 'assigned'
				: `${compactListPrefix}${$activeView.listId}`
	);
	$effect(() => {
		void compactScopeValue;
		localStatusFilter = null;
		statusReceipt = null;
	});
	const compactManageList = $derived(
		$activeView.kind === 'list'
			? ($taskLists.find((list) => list.id === currentListId && list.role === 'owner') ?? null)
			: null
	);

	function onCompactScopeChange(value: string) {
		if (value === 'personal') setActiveView({ kind: 'personal' });
		else if (value === 'assigned') setActiveView({ kind: 'assigned' });
		else if (value.startsWith(compactListPrefix)) {
			const listId = value.slice(compactListPrefix.length);
			if ($taskLists.some((list) => list.id === listId)) setActiveView({ kind: 'list', listId });
		}
	}

	function onListMenuSelect(id: string, list: TaskList) {
		if (id === 'rename') openRenameListDialog(list);
		else if (id === 'members') membersDialogList = list;
		else if (id === 'delete') confirmDeleteList(list);
	}

	function openNewListDialog() {
		if (showListDialog && listDialogDirty) {
			openUnsavedGuard({ surface: 'list', action: 'new' });
			return;
		}
		openNewListDialogNow();
	}

	function openNewListDialogNow() {
		listDialogEpoch++;
		listDialogSaving = false;
		listDialogError = '';
		listDialogMode = 'create';
		listDialogListId = null;
		listDialogName = '';
		listDialogBaseline = '';
		showListDialog = true;
	}

	function openRenameListDialog(list: TaskList) {
		listDialogEpoch++;
		listDialogSaving = false;
		listDialogError = '';
		listDialogMode = 'rename';
		listDialogListId = list.id;
		listDialogName = list.name;
		listDialogBaseline = list.name;
		showListDialog = true;
	}

	function closeListDialog() {
		listDialogEpoch++;
		listDialogSaving = false;
		listDialogError = '';
		showListDialog = false;
		listDialogName = '';
		listDialogListId = null;
		listDialogBaseline = '';
		if (pendingUnsaved?.surface === 'list') {
			pendingUnsaved = null;
			unsavedReturnFocus = null;
		}
	}

	function requestCloseListDialog() {
		if (listDialogDirty) {
			openUnsavedGuard({ surface: 'list', action: 'close' });
			return;
		}
		closeListDialog();
	}

	async function saveListDialog() {
		const name = listDialogName.trim();
		if (!name || listDialogSaving) return;
		listDialogSaving = true;
		listDialogError = '';
		const epoch = listDialogEpoch;
		const stillOpen = () => alive && listDialogEpoch === epoch;
		const current = () => stillOpen() && listDialogName.trim() === name;
		try {
			if (listDialogMode === 'create') {
				const id = await createTaskList(name);
				if (id && stillOpen()) {
					setActiveView({ kind: 'list', listId: id });
					if (!current()) {
						// Adopt the created list so a follow-up Save renames it
						// instead of creating a duplicate shared list.
						listDialogMode = 'rename';
						listDialogListId = id;
						listDialogBaseline = name;
					}
				}
			} else if (listDialogListId) {
				await renameTaskList(listDialogListId, name);
				if (stillOpen() && !current()) {
					// Advance baseline to the saved name so typing the old name
					// back mid-save remains dirty instead of discarding silently.
					listDialogBaseline = name;
				}
			}
			if (current()) closeListDialog();
		} catch {
			if (stillOpen()) listDialogError = t('tasks.receipt.unconfirmed');
		} finally {
			if (listDialogEpoch === epoch) listDialogSaving = false;
		}
	}

	let pendingDeleteList = $state<TaskList | null>(null);
	let deletingList = $state(false);
	type PendingTaskDelete = {
		task: Task;
		target: ActionTarget;
		access: number | null;
		scopeKey: string;
		sessionGeneration: number;
		returnFocus: HTMLElement | null;
	};
	let pendingDeleteTask = $state.raw<PendingTaskDelete | null>(null);
	let deletingTask = $state(false);

	function confirmDeleteList(list: TaskList) {
		// Dialog-gated (not act-then-undo): deleting a shared list removes
		// every member's access and re-personalizes its tasks.
		pendingDeleteList = list;
	}

	async function executeDeleteList() {
		if (!pendingDeleteList || deletingList) return;
		deletingList = true;
		const target = pendingDeleteList;
		const epoch = taskPrivacy.epoch;
		try {
			await deleteTaskList(target.id);
			if (pendingDeleteList === target) pendingDeleteList = null;
		} catch (e) {
			if (!alive || epoch !== taskPrivacy.epoch) return;
			error = parseError(e).message;
			pendingDeleteList = null;
		} finally {
			deletingList = false;
		}
	}

	function openCreateModal() {
		if (modalDirty) {
			openUnsavedGuard({ surface: 'task', action: 'new' });
			return;
		}
		openCreateModalNow();
	}

	function openCreateModalNow() {
		formErrors = {};
		checklistDraft = '';
		modalEpoch += 1;
		modalActionTarget = currentActionTarget();
		dialogReturnFocus = null;
		modalMode = 'create';
		editingTask = null;
		formServerError = '';
		form = {
			title: '',
			description: '',
			status: 'needs-action',
			priority: 0,
			startAt: '',
			dueAt: '',
			reminderAt: '',
			categories: [],
			assignee: '',
			assigneeName: '',
			recurrenceRule: '',
			parentId: '',
			checklist: []
		};
		closeAssigneeSuggestions();
		closeMentionSuggestions();
		commentSaving = false;
		modalBaseline = JSON.stringify(form);
		showModal = true;
	}

	function openEditModal(task: Task) {
		formErrors = {};
		checklistDraft = '';
		modalEpoch += 1;
		modalActionTarget = currentActionTarget();
		captureDialogOpener();
		modalMode = 'edit';
		editingTask = task;
		formServerError = '';
		form = {
			title: task.title || '',
			description: task.description || '',
			status: task.status || 'needs-action',
			priority: task.priority || 0,
			startAt: task.startAt ? localMinute(new Date(task.startAt)) : '',
			dueAt: task.dueAt ? localMinute(new Date(task.dueAt)) : '',
			reminderAt: task.reminderAt ? localMinute(new Date(task.reminderAt)) : '',
			categories: task.categories || [],
			assignee: task.assigneeEmail || '',
			assigneeName: task.assigneeName || '',
			recurrenceRule: task.recurrenceRule || '',
			parentId: task.parentId || '',
			// Clone so edits don't mutate the store's task object in place.
			checklist: (task.checklist || []).map((c) => ({ ...c }))
		};
		closeAssigneeSuggestions();
		closeMentionSuggestions();
		commentSaving = false;
		modalBaseline = JSON.stringify(form);
		showModal = true;
	}

	function openDetailModal(task: Task) {
		modalEpoch += 1;
		modalActionTarget = currentActionTarget();
		captureDialogOpener();
		modalMode = 'detail';
		editingTask = task;
		showModal = true;
		activity = [];
		commentBody = '';
		commentMentions = [];
		commentSaving = false;
		closeAssigneeSuggestions();
		closeMentionSuggestions();
		loadActivity(task.id);
	}

	async function closeModal() {
		modalEpoch += 1;
		const closingTaskId = editingTask?.id ?? null;
		const restoreTarget = dialogReturnFocus;
		dialogReturnFocus = null;
		showModal = false;
		editingTask = null;
		checklistDraft = '';
		closeAssigneeSuggestions();
		closeMentionSuggestions();
		formServerError = '';
		modalActionTarget = null;
		commentSaving = false;
		modalBaseline = '';
		if (pendingUnsaved?.surface === 'task') {
			pendingUnsaved = null;
			unsavedReturnFocus = null;
		}
		if (pendingDeleteTask !== null) {
			await tick();
			return;
		}
		await tick();
		if (!alive || pendingDeleteTask !== null) return;
		if (restoreTarget?.isConnected) {
			restoreTarget.focus();
			if (document.activeElement === restoreTarget) return;
		}
		if (closingTaskId && focusTaskTrigger(closingTaskId)) return;
		if (closingTaskId) focusStatusFilterFallback();
	}

	function requestCloseModal() {
		if (modalDirty) {
			openUnsavedGuard({ surface: 'task', action: 'close' });
			return;
		}
		closeModal();
	}

	function openUnsavedGuard(guard: UnsavedGuard) {
		const active = typeof document === 'undefined' ? null : document.activeElement;
		unsavedReturnFocus = active instanceof HTMLElement ? active : null;
		pendingUnsaved = guard;
	}

	async function keepEditing() {
		pendingUnsaved = null;
		const returnFocus = unsavedReturnFocus;
		unsavedReturnFocus = null;
		await tick();
		if (returnFocus?.isConnected) returnFocus.focus();
	}

	function discardUnsaved() {
		const guard = pendingUnsaved;
		pendingUnsaved = null;
		unsavedReturnFocus = null;
		if (!guard) return;
		if (guard.surface === 'task') {
			if (guard.action === 'new') openCreateModalNow();
			else closeModal();
		} else {
			if (guard.action === 'new') openNewListDialogNow();
			else closeListDialog();
		}
	}

	/** Jump from a task to the email it was created from (email→task linkage).
	 *  ?t= also accepts a message id (selectionFromUrl); resolution happens
	 *  against the loaded inbox view, so a message outside it opens the inbox
	 *  without a selection rather than erroring. */
	const linkedMessageId = $derived(editingTask?.linkedMessageId &&
		boardTasks.find(row => row.id === editingTask?.id)?.linkedMessageId);

	function openLinkedEmail() {
		const id = linkedMessageId;
		if (!id) return;
		closeModal();
		goto(`/inbox?t=${id}`);
	}

	// A partial native date reports value="" while the other segments are
	// still present. Don't let Input echo that empty value back and erase
	// the browser's badInput flag (or the user's remaining segments).
	function preservePartialDate(event: Event) {
		const field = event.target;
		if (field instanceof HTMLInputElement && field.type === 'datetime-local' && field.validity.badInput) {
			event.stopPropagation();
			formErrors[field.name] = t('tasks.form.invalidDate');
		}
	}

	async function saveTask() {
		const target = modalActionTarget;
		if (!target || taskActions.isTaskBusy(target, modalTaskId)) return;
		const targetAccess = captureTargetAccess(target);
		const operationEpoch = modalEpoch;
		formErrors = {};
		formServerError = '';
		const result = validate({
			title: [required(t('tasks.form.titleRequired')), maxLength(255)],
			description: [maxLength(5000)],
		}, { title: normalize(form.title), description: normalize(form.description) });
		// Partial datetime-local entries expose an empty value AND badInput.
		// A genuinely empty optional field remains valid.
		const errors: Record<string, string> = result.valid ? {} : result.errors;
		const dates: Partial<Task> = {};
		for (const field of ['startAt', 'dueAt', 'reminderAt'] as const) {
			const input = taskFormElement?.elements.namedItem(field);
			const original = editingTask?.[field];
			const date = readLocalMinute(form[field], original ?? undefined);
			if ((input instanceof HTMLInputElement && !input.validity.valid) || (form[field] && !date)) {
				errors[field] = t('tasks.form.invalidDate');
			} else if (date) {
				// Retain original offset, fold and sub-second precision on unrelated edits.
				dates[field] = original && localMinute(new Date(original)) === form[field] ? original : date.toISOString();
			} else if (original) {
				dates[field] = null;
			}
		}
		if (Object.keys(errors).length) {
			formErrors = errors;
			await tick();
			if (alive) taskFormElement?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
			return;
		}
		const submitted = JSON.stringify(form);
		const session = getWebmailSyncCoordinator('member');
		const generation = session.sessionGeneration;
		const ownsRead = () => alive && !session.disposed && session.sessionGeneration === generation && isTargetAccessible(target, targetAccess);
		const ownsDialog = () => ownsRead() && modalEpoch === operationEpoch && actionTargetEquals(target, currentActionTarget());
		try {
			const data: Partial<Task> = {
				title: form.title,
				// Omitting the description on update keeps the stored text.
				description: modalMode === 'edit' ? form.description : form.description || undefined,
				status: form.status,
				priority: form.priority,
				...dates,
				// An empty array clears the last category. Omission keeps the stored array.
				categories: modalMode === 'edit' || form.categories.length > 0 ? form.categories : undefined,
				// Sent present-but-empty (not undefined) so an edit can UNASSIGN / clear the
				// rule: the reducer treats a present blank assigneeEmail as unassign and a
				// blank recurrenceRule as "no recurrence"; an omitted key would keep the old
				// value. On create both blanks are harmless no-ops. assigneeUserId is never sent.
				assigneeEmail: form.assignee,
				recurrenceRule: form.recurrenceRule,
				// Whole-array replace (QoL #21) — the reducer validates + (re)assigns ids.
				checklist: form.checklist
			};
			if (modalMode === 'create') {
				// Create path parses parentId as BIGINT with no NULLIF — omit when empty
				// (an empty string would error); a present id nests the new subtask.
				if (form.parentId) data.parentId = form.parentId;
				const created = await taskActions.create(target, data, ownsRead);
				if (ownsDialog()) {
					if (JSON.stringify(form) === submitted) closeModal();
					else {
						// The draft changed while create was in flight. Adopt the confirmed
						// task so the next Save updates it instead of duplicating the create.
						editingTask = {
							id: created.value,
							title: data.title ?? '',
							description: data.description,
							status: data.status ?? 'needs-action',
							priority: data.priority ?? 0,
							startAt: data.startAt,
							dueAt: data.dueAt,
							reminderAt: data.reminderAt,
							categories: data.categories ? [...data.categories] : undefined,
							assigneeEmail: data.assigneeEmail,
							recurrenceRule: data.recurrenceRule,
							parentId: data.parentId,
							checklist: data.checklist ? data.checklist.map((item) => ({ ...item })) : undefined,
						};
						modalMode = 'edit';
						modalBaseline = submitted;
					}
				}
				// A later dialog owns its own form, while the board still owns this read.
				const issue = await created.refresh;
				if (ownsRead()) reportRefreshErrorIfCurrent(created.target, issue, targetAccess);
			} else if (modalMode === 'edit' && editingTask) {
				// Update path uses NULLIF(...,'') so a present '' clears the parent
				// (back to top-level); the reducer rejects self/cross-tenant parents.
				data.parentId = form.parentId;
				const taskId = editingTask.id;
				const updated = await taskActions.update(target, taskId, data, 'update', ownsRead);
				if (ownsRead() && actionTargetEquals(target, currentActionTarget())) retireStatus(taskId);
				if (ownsDialog()) {
					if (JSON.stringify(form) === submitted) closeModal();
					else {
						// A later edit must compare against the confirmed schedule, even if
						// the board refresh failed. Keep the newer draft and store row intact.
						editingTask = { ...editingTask, ...dates };
						modalBaseline = submitted;
					}
					reportRefreshErrorIfCurrent(target, updated.refreshError, targetAccess);
				}
			}
		} catch (e) {
			if (e instanceof TasksActionConflictError) return;
			if (ownsDialog()) {
				formServerError = parseError(e).message;
				await tick();
				if (ownsDialog()) formServerErrorElement?.focus();
			}
		}
	}

	function taskDeleteScopeKey(task: Task): string {
		return JSON.stringify(task) ?? '';
	}

	function taskDeleteScopeLabel(target: ActionTarget): string {
		if (target.kind === 'list') {
			const listId = target.listId;
			const list = $taskLists.find((candidate) => candidate.id === listId);
			return list?.name || t('tasks.lists.title');
		}
		return t('tasks.assigned.personalTask');
	}

	function taskDeleteScopeIsCurrent(pending: PendingTaskDelete): boolean {
		if (!alive) return false;
		const coordinator = getWebmailSyncCoordinator('member');
		if (coordinator.disposed || coordinator.sessionGeneration !== pending.sessionGeneration) return false;
		if (!isTargetAccessible(pending.target, pending.access)) return false;
		const target = currentActionTarget();
		if (!target || !actionTargetEquals(pending.target, target)) return false;
		const current = boardTasks.find((task) => task.id === pending.task.id);
		return !!current && taskDeleteScopeKey(current) === pending.scopeKey;
	}

	function requestTaskDelete(task: Task, returnFocus: HTMLElement | null) {
		const target = currentActionTarget();
		if (!target || pendingDeleteTask || deletingTask || taskActions.isTaskBusy(target, task.id)) return;
		const current = boardTasks.find((candidate) => candidate.id === task.id);
		if (!current) return;
		const scopeKey = taskDeleteScopeKey(task);
		if (taskDeleteScopeKey(current) !== scopeKey) return;
		const coordinator = getWebmailSyncCoordinator('member');
		taskDeleteReadFailed = false;
		pendingDeleteTask = {
			task,
			target,
			access: captureTargetAccess(target),
			scopeKey,
			sessionGeneration: coordinator.sessionGeneration,
			returnFocus: returnFocus && returnFocus.isConnected ? returnFocus : null,
		};
	}

	function cancelTaskDelete() {
		const pending = pendingDeleteTask;
		if (!pending || deletingTask) return;
		const restoreFocus = taskDeleteScopeIsCurrent(pending)
			? pending.returnFocus?.isConnected
				? pending.returnFocus
				: null
			: null;
		pendingDeleteTask = null;
		if (restoreFocus) {
			void tick().then(() => {
				if (alive && restoreFocus.isConnected) restoreFocus.focus();
			});
		}
	}

	// A failed or unreadable write needs a fresh read before the user can
	// confirm that same task again. Closing the dialog never drops this lock.
	const uncertainDeletes = new SvelteSet<string>();
	let checkingTaskDelete = $state(false);
	let taskDeleteReadFailed = $state(false);
	function deleteKey(pending: PendingTaskDelete) {
		return JSON.stringify([pending.target, pending.task.id, pending.access, pending.sessionGeneration]);
	}
	const taskDeleteUncertain = $derived(pendingDeleteTask !== null && uncertainDeletes.has(deleteKey(pendingDeleteTask)));

	async function checkTaskDelete() {
		const pending = pendingDeleteTask;
		if (!pending || !taskDeleteUncertain || deletingTask || checkingTaskDelete || !taskDeleteScopeIsCurrent(pending)) return;
		const current = () => pendingDeleteTask === pending && taskDeleteScopeIsCurrent(pending);
		checkingTaskDelete = true;
		taskDeleteReadFailed = false;
		try {
			const published = pending.target.kind === 'list'
				? await refreshListTaskTarget(pending.target.listId, current)
				: await runPersonalRefresh(undefined, true, current);
			if (!published) {
				if (current()) taskDeleteReadFailed = true;
				return;
			}
			if (!current()) return;
			uncertainDeletes.delete(deleteKey(pending));
			cancelTaskDelete();
		} catch {
			if (current()) taskDeleteReadFailed = true;
		} finally {
			checkingTaskDelete = false;
		}
	}

	function restoreFocusAfterTaskDelete(returnFocus: HTMLElement | null): void {
		void tick().then(() => {
			if (!alive) return;
			const active = document.activeElement;
			if (active instanceof HTMLElement && active.isConnected && active !== document.body) return;
			if (returnFocus?.isConnected) {
				returnFocus.focus();
				if (document.activeElement === returnFocus) return;
			}
			focusStatusFilterFallback();
		});
	}

	async function executeTaskDelete() {
		const pending = pendingDeleteTask;
		if (!pending || deletingTask || taskDeleteUncertain || checkingTaskDelete) return;
		if (!taskDeleteScopeIsCurrent(pending) || taskActions.isTaskBusy(pending.target, pending.task.id)) {
			pendingDeleteTask = null;
			restoreFocusAfterTaskDelete(pending.returnFocus);
			return;
		}
		deletingTask = true;
		const target = pending.target;
		const task = pending.task;
		const access = pending.access;
		// The restore action belongs to this session, even after leaving Tasks.
		const coordinator = getWebmailSyncCoordinator('member');
		const generation = coordinator.sessionGeneration;
		const epoch = taskPrivacy.epoch;
		const sameSession = () => epoch === taskPrivacy.epoch && get(taskLifetime) === lifetime && !coordinator.disposed && coordinator.sessionGeneration === generation;
		const belongsToTarget = () => sameSession() && isTargetAccessible(target, access);
		try {
			const completion = await taskActions.remove(target, task, belongsToTarget);
			if (!belongsToTarget()) return;
			const recipe = completion.value;
			if (actionTargetEquals(target, currentActionTarget())) retireStatus(task.id);
			reportRefreshErrorIfCurrent(target, completion.refreshError, access);
			let consumed = false;
			showTaskReceipt(t('tasks.receipt.deleted'), {
				actionLabel: t('tasks.receipt.restore'),
				onAction: async () => {
					if (consumed || !belongsToTarget()) return;
					consumed = true;
					try {
						const restored = await taskActions.restoreCopy(recipe, belongsToTarget);
						if (!belongsToTarget()) return;
						reportRefreshErrorIfCurrent(recipe.target, restored.refreshError, access);
						showTaskReceipt(t('tasks.receipt.restored'), { variant: 'success' });
					} catch {
						if (!belongsToTarget()) return;
						showTaskReceipt(t('tasks.receipt.unconfirmed'), { variant: 'danger', durationMs: 8000 });
					}
				}
			});
		} catch (e) {
			if (e instanceof TasksActionConflictError) return;
			if (alive && belongsToTarget()) uncertainDeletes.add(deleteKey(pending));
		} finally {
			const cleared = pendingDeleteTask === pending && !uncertainDeletes.has(deleteKey(pending));
			if (cleared) pendingDeleteTask = null;
			deletingTask = false;
			if (cleared) restoreFocusAfterTaskDelete(pending.returnFocus);
		}
	}

	$effect(() => {
		const pending = pendingDeleteTask;
		if (!pending || deletingTask) return;
		if (!taskDeleteScopeIsCurrent(pending)) {
			pendingDeleteTask = null;
			restoreFocusAfterTaskDelete(pending.returnFocus);
		}
	});

	type StatusReceipt = {
		id: string;
		status: Task['status'];
		message: string;
		undo?: () => void;
	};
	let statusReceipt = $state.raw<StatusReceipt | null>(null);

	function retireStatus(id: string) {
		if (statusReceipt?.id === id) statusReceipt = null;
	}

	// A personal query may omit a just-completed row by design. Shared and
	// assigned filters are local, so an absent source row means access is gone.
	$effect(() => {
		const receipt = statusReceipt;
		if (!receipt) return;
		const rows = $activeView.kind === 'assigned' ? $assignedTasks : boardTasks;
		const row = rows.find(item => item.id === receipt.id);
		if (row ? row.status !== receipt.status : $activeView.kind !== 'personal' || (!$statusFilter && !$searchText)) {
			retireStatus(receipt.id);
		}
	});

	function announceStatus(id: string, title: string, status: Task['status'], undo?: () => void) {
		const message = title + ' — ' + statusLabel(status);
		if (statusReceipt?.id === id && statusReceipt.status === status) return;
		statusReceipt = { id, status, message, undo };
	}

	async function moveStatus(task: Task, newStatus: Task['status']) {
		const target = currentActionTarget();
		if (!target || task.status === newStatus || taskActions.isTaskBusy(target, task.id)) return;
		const following = followingTasks(task.id);
		const access = captureTargetAccess(target);
		const coordinator = getWebmailSyncCoordinator('member');
		const generation = coordinator.sessionGeneration;
		const isCurrent = () => alive && !coordinator.disposed && coordinator.sessionGeneration === generation && isTargetAccessible(target, access);
		const onBoard = () => isCurrent() && actionTargetEquals(target, currentActionTarget());
		error = '';
		try {
			const completion = await taskActions.update(target, task.id, { status: newStatus }, 'move', isCurrent);
			if (!onBoard()) return;
			reportRefreshErrorIfCurrent(target, completion.refreshError, access);
			// Completing a recurring task can create another occurrence. Reopening
			// the original would not undo that side effect.
			const undo = newStatus === 'completed' && !task.recurrenceRule && !completion.refreshError
				? () => {
					if (!onBoard() || statusReceipt?.undo !== undo) return;
					void moveStatus({ ...task, status: newStatus }, task.status);
				}
				: undefined;
			announceStatus(task.id, task.title, newStatus, undo);
		} catch (e) {
			if (e instanceof TasksActionConflictError || !onBoard()) return;
			error = parseError(e).message;
		} finally {
			await tick();
			if (onBoard()) restoreFocusAfterStatusMove(task.id, following);
		}
	}

	// ── Drag-and-drop reorder / kanban move (QoL #20) ──
	// Native HTML5 DnD (no drag lib — the browser API covers a simple list/kanban).
	// The Start/Done buttons stay the keyboard/a11y fallback.
	let draggingId = $state<string | null>(null);

	type InsertBefore = { nextId: string; previousId?: string };

	function dropOrder(rows: Task[], id: string, position?: InsertBefore): number {
		if (!rows.some(row => row.id === id)) throw new Error(t('tasks.read.failed'));
		if (!position) return rows.reduce((max, row) => Math.max(max, row.sortOrder ?? 0), 0) + 1;

		const next = rows.find(row => row.id === position.nextId);
		const prev = position.previousId ? rows.find(row => row.id === position.previousId) : undefined;
		if (!next || (position.previousId && !prev)) throw new Error(t('tasks.read.failed'));

		const lower = prev?.sortOrder;
		const upper = next.sortOrder;
		// A child rendered before the next parent can have a later manual key.
		// In that case insert just after the last sibling in the child group.
		if (lower !== undefined && upper !== undefined && lower >= upper) {
			const following = rows.find(row => row.id !== id && row.sortOrder !== undefined && row.sortOrder > lower);
			return computeReorderSortOrder(lower, following?.sortOrder);
		}

		// A filtered-out row or another column may already occupy the midpoint.
		// Use the last free interval immediately before the drop target.
		let start = lower;
		for (const row of rows) {
			const key = row.sortOrder;
			if (row.id === id || key === undefined || upper === undefined || key >= upper) continue;
			if (start === undefined || key > start) start = key;
		}
		return computeReorderSortOrder(start, upper);
	}

	async function applyReorder(dragged: Task, status?: Task['status'], position?: InsertBefore) {
		const id = dragged.id;
		const target = currentActionTarget();
		if (!target || taskActions.isTaskBusy(target, id)) return;
		const access = captureTargetAccess(target);
		const coordinator = getWebmailSyncCoordinator('member');
		const generation = coordinator.sessionGeneration;
		const isCurrent = () => alive && !coordinator.disposed && coordinator.sessionGeneration === generation && isTargetAccessible(target, access);
		const changesStatus = status !== undefined && dragged.status !== status;
		const patchFor = (rows: Task[]): Partial<Task> => ({
			sortOrder: dropOrder(rows, id, position),
			...(changesStatus ? { status } : {}),
		});
		const filteredPatch = async () => {
			try {
				return patchFor(await fetchTaskOrder(isCurrent));
			} catch (e) {
				if (isCurrent() && isTaskAccessLoss(e)) {
					retirePersonalAccess();
					personalRefreshError = t('tasks.read.failed');
				}
				if ((e as Error)?.name === 'AbortError') throw e;
				throw new Error(t('tasks.read.failed'), { cause: e });
			}
		};
		error = '';
		try {
			const patch = target.kind === 'personal' && ($statusFilter || $searchText) ? filteredPatch : patchFor(boardTasks);
			const completion = await taskActions.update(target, id, patch, 'reorder', isCurrent);
			if (changesStatus && isCurrent() && actionTargetEquals(target, currentActionTarget())) retireStatus(id);
			reportRefreshErrorIfCurrent(target, completion.refreshError, access);
		} catch (e) {
			if (e instanceof TasksActionConflictError || (e as Error)?.name === 'AbortError') return;
			if (isCurrent() && actionTargetEquals(target, currentActionTarget())) error = parseError(e).message;
		}
	}

	// The rendered siblings determine which rows bracket a drop.
	function reorderBefore(target: Task, siblings: Task[], status?: Task['status']) {
		const id = draggingId;
		draggingId = null;
		if (!id || id === target.id) return;
		const dragged = boardTasks.find((t) => t.id === id);
		if (!dragged) return;
		const idx = siblings.findIndex((t) => t.id === target.id);
		if (idx < 0) return;
		let prev = siblings[idx - 1];
		// Dropping a child on the following parent means placing it last
		// among its siblings, without changing the parent link.
		if (!status && prev && prev.id === dragged.parentId) {
			prev = visibleChildrenByParent[prev.id]?.at(-1) ?? prev;
		}
		if (prev?.id === id) return;
		void applyReorder(dragged, status, { previousId: prev?.id, nextId: target.id });
	}

	// A drop on the column itself appends to the global manual order.
	function dropOnColumn(status: Task['status']) {
		const id = draggingId;
		draggingId = null;
		if (!id) return;
		const dragged = boardTasks.find((t) => t.id === id);
		if (dragged) void applyReorder(dragged, status);
	}

	function addCategory() {
		form.categories = [...form.categories, ''];
	}

	function removeCategory(idx: number) {
		form.categories = form.categories.filter((_, i) => i !== idx);
	}

	function updateCategory(idx: number, value: string) {
		form.categories = form.categories.map((c, i) => (i === idx ? value : c));
	}

	// — Checklist (QoL #21) — local edits to form.checklist; the server assigns a
	// real id on save, so a client-only item uses a temporary one just for keying.
	let checklistDraft = $state('');

	function addChecklistItem() {
		const text = checklistDraft.trim();
		if (!text) return;
		form.checklist = [...form.checklist, { id: `new-${Date.now()}-${form.checklist.length}`, text, done: false }];
		checklistDraft = '';
	}

	function toggleChecklistItem(idx: number) {
		form.checklist = form.checklist.map((c, i) => (i === idx ? { ...c, done: !c.done } : c));
	}

	function updateChecklistText(idx: number, value: string) {
		form.checklist = form.checklist.map((c, i) => (i === idx ? { ...c, text: value } : c));
	}

	function removeChecklistItem(idx: number) {
		form.checklist = form.checklist.filter((_, i) => i !== idx);
	}

	function checklistProgress(task: Task): { done: number; total: number } {
		const items = task.checklist || [];
		return { done: items.filter((i) => i.done).length, total: items.length };
	}

	function captureTargetAccess(target: ActionTarget): number | null {
		return target.kind === 'list' ? listEpoch(target.listId) : personalAccess;
	}

	function isTargetAccessible(target: ActionTarget, access: number | null): boolean {
		if (taskPrivacy.locked || verifying || get(taskLifetime) !== lifetime) return false;
		if (target.kind !== 'list') return access === personalAccess;
		if (access === null || listEpoch(target.listId) !== access) return false;
		return get(taskLists).some((list) => list.id === target.listId);
	}

	function retireTaskModal(): void {
		closeModal();
		form = {
			title: '',
			description: '',
			status: 'needs-action',
			priority: 0,
			startAt: '',
			dueAt: '',
			reminderAt: '',
			categories: [],
			assignee: '',
			assigneeName: '',
			recurrenceRule: '',
			parentId: '',
			checklist: []
		};
		formErrors = {};
		formServerError = '';
		formServerErrorElement = null;
		activity = [];
		activityLoading = false;
		commentBody = '';
		commentMentions = [];
		commentSaving = false;
	}

	function retireListScope(listId: string): void {
		nextListRefreshSeq(listId);
		if (listRefreshError?.listId === listId) listRefreshError = null;
		const modalTarget = modalActionTarget;
		if (modalTarget?.kind === 'list' && modalTarget.listId === listId) retireTaskModal();
		const pendingTask = pendingDeleteTask;
		if (pendingTask && pendingTask.target.kind === 'list' && pendingTask.target.listId === listId) {
			pendingDeleteTask = null;
			restoreFocusAfterTaskDelete(pendingTask.returnFocus);
		}
		if (pendingDeleteList?.id === listId) pendingDeleteList = null;
		if (membersDialogList?.id === listId) membersDialogList = null;
		if (showListDialog && listDialogMode === 'rename' && listDialogListId === listId) closeListDialog();
		const active = captureActionTarget($activeView);
		if (active?.kind === 'list' && active.listId === listId) draggingId = null;
	}
	const statusColumns: Task['status'][] = ['needs-action', 'in-progress', 'completed', 'cancelled'];

	function onStatusFilterChange(value: string) {
		if ($activeView.kind === 'personal') {
			statusFilter.set(value || null);
		} else {
			localStatusFilter = value ? (value as Task['status']) : null;
		}
	}

	function clearStatusFilter() {
		if ($activeView.kind === 'personal') statusFilter.set(null);
		else localStatusFilter = null;
	}

	function clearFilters() {
		searchText.set('');
		statusFilter.set(null);
	}

	function taskLabel(action: string, task: Task) {
		return action + ' — ' + task.title;
	}

	function schedule(value: string) {
		return Number.isNaN(Date.parse(value)) ? t('tasks.form.invalidDate') : formatDateTime(value);
	}

	function taskDescription(task: Task) {
		return [
			statusLabel(task.status),
			task.dueAt && t('tasks.form.due') + ' ' + schedule(task.dueAt),
			task.reminderAt && t('tasks.form.reminder') + ' ' + schedule(task.reminderAt),
		].filter(Boolean).join(' · ');
	}

	const statusFilterOptions = $derived([
		{ value: '', label: t('tasks.board.allStatuses') },
		...statusColumns.map((s) => ({ value: s, label: statusLabel(s) }))
	]);

	// — Subtasks (ONE level of nesting, Outlook/Gmail parity) —
	// Parent→children grouping over the already-loaded $tasks store (mirrors
	// groupByStatus; no fetch — taskQuery already pulls up to 500). One level only,
	// so a child (parentId set) is never itself a valid parent → no cycle possible.
	const childrenByParent = $derived.by(() => {
		const map: Record<string, Task[]> = {};
		for (const tk of boardTasks) {
			if (tk.parentId) (map[tk.parentId] ||= []).push(tk);
		}
		return map;
	});
	const topLevelTasks = $derived(boardTasks.filter((tk) => !tk.parentId));
	const visibleChildrenByParent = $derived(Object.groupBy(visibleBoardTasks, (task) => task.parentId ?? ''));
	const visibleTopLevelTasks = $derived.by(() => {
		const visibleIds = new SvelteSet(visibleBoardTasks.map((tk) => tk.id));
		return visibleBoardTasks.filter((tk) => !tk.parentId || !visibleIds.has(tk.parentId));
	});

	// Parent picker options: top-level tasks only (excludes self + all children →
	// keeps nesting flat and acyclic). A task that already HAS children can't be
	// re-parented (that would create a 2nd level), so its picker is empty.
	const selfHasChildren = $derived(
		!!editingTask && boardTasks.some((tk) => tk.parentId === editingTask!.id)
	);
	const parentOptions = $derived([
		{ value: '', label: t('tasks.parent_none') },
		...(selfHasChildren
			? []
			: topLevelTasks
					.filter((tk) => tk.id !== editingTask?.id)
					.map((tk) => ({ value: tk.id, label: tk.title || '(untitled)' })))
	]);

	function childProgress(parentId: string): { done: number; total: number } {
		const kids = childrenByParent[parentId] || [];
		return { done: kids.filter((k) => k.status === 'completed').length, total: kids.length };
	}

	function statusBadgeClass(status: string): string {
		if (status === 'in-progress') return 'status-in-progress';
		if (status === 'completed') return 'status-completed';
		if (status === 'cancelled') return 'status-cancelled';
		return 'status-needs-action';
	}

	function statusColumnBorderColor(status: string): string {
		switch (status) {
			case 'in-progress': return 'var(--link)';
			case 'completed': return 'var(--success-fg)';
			case 'cancelled': return 'var(--text-secondary)';
			default: return 'var(--info-fg)';
		}
	}
</script>

{#if !retired && taskPrivacy.locked}
	{#if offline.needsUnlock}
		<BiometricUnlock />
	{:else}
		<div class="task-receipt">
			<span role="alert" aria-live="assertive">{t(offline.lockState === 'failed' ? 'offline.unlock.failed' : 'offline.status.locked')}</span>
			<Button disabled={unlocking} onclick={unlockOnline}>{t('offline.unlock.cta')}</Button>
		</div>
	{/if}
{:else if !retired && verifying}
	{#if verificationFailed}
		<div class="error-banner" bind:this={retryHost}>
			<span role="alert" aria-live="assertive">{t('tasks.keyboard.verifyFailed')}</span>
			<Button variant="secondary" onclick={() => initialize(taskPrivacy.epoch)}>{t('common.retry')}</Button>
		</div>
	{:else}
		<ListSkeleton rows={5} variant="list" label={t('loading.tasks')} />
	{/if}
{:else if !retired}
	<div class="task-surface">
	<div class="task-receipt">
		<div role={loading && !statusReceipt ? undefined : 'status'} aria-live="polite" aria-atomic="true">{#key statusReceipt?.id}{statusReceipt?.message ?? ''}{/key}</div>
		{#if statusReceipt?.undo}
			<Button variant="secondary" size="sm" aria-disabled={isTaskBusy(statusReceipt.id)} onclick={statusReceipt.undo}>{t('common.undo')}</Button>
		{/if}
	</div>
	{#if viewError}
		<div class="error-banner" role="alert" aria-live="assertive">
			{viewError}
			{#if refreshError && $activeView.kind !== 'personal'}
				<Button variant="secondary" disabled={loading} onclick={() => setActiveView($activeView)}>{t('common.retry')}</Button>
			{/if}
		</div>
	{/if}

	<PimShell title={t('tasks.title')}>
		{#snippet topbarActions()}
			<div class="compact-scope" bind:this={compactScopeHost}>
				<Select
					aria-label={t('tasks.compact.scope')}
					value={compactScopeValue}
					onchange={(e) => onCompactScopeChange((e.currentTarget as HTMLSelectElement).value)}
					options={compactScopeOptions}
				/>
				<Select
					aria-label={t('tasks.board.filter')}
					data-compact-status-filter="status"
					value={activeStatusFilter ?? ''}
					onchange={(e) => onStatusFilterChange((e.currentTarget as HTMLSelectElement).value)}
					options={statusFilterOptions}
				/>
				{#if compactManageList}
					<Menu
						label={t('tasks.lists.manageMenu', { name: compactManageList.name })}
						align="end"
						items={listMenuItems}
						onSelect={(id) => { if (compactManageList) onListMenuSelect(id, compactManageList); }}
					>
						{#snippet children()}
							<Icon name="MoreHorizontal" size={14} />
						{/snippet}
					</Menu>
				{/if}
			</div>
			{#if $activeView.kind === 'personal'}
				<Input bind:value={$searchText} placeholder={t('tasks.form.search')} aria-label={t('tasks.form.search')} maxlength={255} size="md" />
			{/if}
			{#if $activeView.kind !== 'assigned'}
				<div class="view-toggle">
					<IconButton label={t('tasks.form.kanban')} variant="ghost" size="sm" active={$viewMode === 'kanban'} onclick={() => viewMode.set('kanban')}>
						<Icon name="Kanban" size={18} />
					</IconButton>
					<IconButton label={t('tasks.form.list')} variant="ghost" size="sm" active={$viewMode === 'list'} onclick={() => viewMode.set('list')}>
						<Icon name="List" size={18} />
					</IconButton>
				</div>
				<Button variant="primary" size="md" onclick={openCreateModal}>{t('tasks.form.new')}</Button>
			{/if}
		{/snippet}

		{#snippet sidebar()}
			<nav class="task-views" aria-label={t('tasks.lists.title')}>
				<button
					class="task-view-row"
					class:is-active={$activeView.kind === 'personal'}
					aria-current={$activeView.kind === 'personal' ? 'page' : undefined}
					onclick={() => setActiveView({ kind: 'personal' })}
				>
					<Icon name="ListChecks" size={16} strokeWidth={1.75} />
					<span>{t('tasks.title')}</span>
				</button>
				{#if sharedListsEnabled}
					<button
						class="task-view-row"
						class:is-active={$activeView.kind === 'assigned'}
						aria-current={$activeView.kind === 'assigned' ? 'page' : undefined}
						onclick={() => setActiveView({ kind: 'assigned' })}
					>
						<Icon name="UserCheck" size={16} strokeWidth={1.75} />
						<span>{t('tasks.assigned.title')}</span>
						{#if assignedOpenCount > 0}<span class="task-view-badge">{assignedOpenCount}</span>{/if}
					</button>

					<div class="task-view-section-header">
						<span>{t('tasks.lists.title')}</span>
						<IconButton label={t('tasks.lists.new')} variant="ghost" size="sm" onclick={openNewListDialog}>
							<Icon name="Plus" size={14} />
						</IconButton>
					</div>
					{#if $taskLists.length === 0}
						<p class="task-view-empty">{t('tasks.lists.empty')}</p>
					{/if}
					{#each $taskLists as list (list.id)}
						<div class="task-view-row task-list-row" class:is-active={$activeView.kind === 'list' && $activeView.listId === list.id}>
							<button
								class="task-view-row-btn"
								aria-current={$activeView.kind === 'list' && $activeView.listId === list.id ? 'page' : undefined}
								onclick={() => setActiveView({ kind: 'list', listId: list.id })}
							>
								<span class="list-color-dot" style="background: {list.color || 'var(--text-tertiary)'}"></span>
								<span class="list-name">{list.name}</span>
								{#if (list.openCount ?? 0) > 0}<span class="task-view-badge">{list.openCount}</span>{/if}
							</button>
							{#if list.role === 'owner'}
								<Menu
									label={t('tasks.lists.manageMenu', { name: list.name })}
									align="end"
									items={listMenuItems}
									onSelect={(id) => onListMenuSelect(id, list)}
								>
									{#snippet children()}
										<Icon name="MoreHorizontal" size={14} />
									{/snippet}
								</Menu>
							{/if}
						</div>
					{/each}
				{/if}
			</nav>
			<div class="sidebar-filter" bind:this={statusFilterHost}>
				<Select
					label={t('tasks.board.filter')}
					value={activeStatusFilter ?? ''}
					onchange={(e) => onStatusFilterChange((e.currentTarget as HTMLSelectElement).value)}
					options={statusFilterOptions}
				/>
			</div>
		{/snippet}

		{#snippet main()}
			{#if loading && ($activeView.kind === 'assigned' ? !$assignedTasks.length : !boardTasks.length)}
				<div class="loading-wrap">
					<ListSkeleton rows={5} variant="list" label={t('loading.tasks')} />
				</div>
			{:else if $activeView.kind === 'assigned'}
				<!-- Assigned-to-me: list-mode only (ponytail: a kanban here would
				     imply drag = full edit, but the only legal mutation is status —
				     add a kanban if users ask for one). -->
				{#if $assignedTasks.length === 0}
					{#if !refreshError}<EmptyState title={t('tasks.assigned.empty')} />{/if}
				{:else if visibleAssignedTasks.length === 0}
					<EmptyState title={t('tasks.board.noResults')}>
						{#snippet action()}
							<Button variant="secondary" onclick={clearStatusFilter}>{t('tasks.board.clear')}</Button>
						{/snippet}
					</EmptyState>
				{:else}
					<ul class="assigned-list">
						{#each visibleAssignedTasks as row (row.id)}
							<li class="assigned-row" data-task-id={row.id} use:trackTaskNode={row.id}>
								<div class="assigned-row-main">
									<span class="list-title" class:done={row.status === 'completed'}>{row.title}</span>
									<span class="assigned-provenance">
										{t('tasks.assigned.from', { name: row.ownerName || row.ownerEmail })}
										{row.listName ? ' · ' + row.listName : ' · ' + t('tasks.assigned.personalTask')}
									</span>
								</div>
								{#if row.dueAt}
									<span class="due-date" class:overdue={isOverdue(row.dueAt)}>{formatDateShort(row.dueAt)}</span>
								{/if}
								<Select
									aria-label={t('tasks.assigned.title') + ': ' + row.title}
									value={row.status}
									onchange={async (e) => {
										const status = (e.currentTarget as HTMLSelectElement).value as Task['status'];
										if (status === row.status) return;
										const epoch = taskPrivacy.epoch;
										const current = () => alive && epoch === taskPrivacy.epoch && !taskPrivacy.locked && $activeView.kind === 'assigned';
										const following = followingTasks(row.id);
										try {
											await setAssignedStatus(row.id, status);
											const confirmed = $assignedTasks.find(item => item.id === row.id);
											if (current() && confirmed?.status === status) announceStatus(row.id, confirmed.title, status);
											if (current() && assignedErrors[row.id]) {
												const next = { ...assignedErrors };
												delete next[row.id];
												assignedErrors = next;
											}
										} catch (err) {
											if (current()) {
												assignedErrors = {
													...assignedErrors,
													[row.id]: { taskTitle: row.title, message: parseError(err).message },
												};
											}
										} finally {
											await tick();
											if (current()) restoreFocusAfterStatusMove(row.id, following);
										}
									}}
									options={statusColumns.map((s) => ({ value: s, label: statusLabel(s) }))}
								/>
							</li>
						{/each}
					</ul>
				{/if}
			{:else if !boardTasks.length && refreshError}
				{#if $activeView.kind === 'personal'}
					<Button variant="secondary" onclick={() => void refreshTasks()}>{t('common.retry')}</Button>
				{/if}
			{:else if !boardTasks.length && $activeView.kind === 'personal' && ($searchText || $statusFilter)}
				<EmptyState title={t('tasks.board.noResults')}>
					{#snippet action()}
						<Button variant="secondary" onclick={clearFilters}>{t('tasks.board.clear')}</Button>
					{/snippet}
				</EmptyState>
			{:else if boardTasks.length === 0}
				<EmptyState title={t('tasks.board.empty')} />
			{:else if visibleBoardTasks.length === 0 && $activeView.kind === 'list' && localStatusFilter}
				<EmptyState title={t('tasks.board.noResults')}>
					{#snippet action()}
						<Button variant="secondary" onclick={clearStatusFilter}>{t('tasks.board.clear')}</Button>
					{/snippet}
				</EmptyState>
			{:else if $viewMode === 'kanban'}
				{@const grouped = groupByStatus(visibleBoardTasks)}
				<div class="kanban" aria-busy={loading}>
					{#each statusColumns as status (status)}
						<div
							class="kanban-column"
							role={grouped[status]?.length ? 'list' : 'group'}
							aria-label={statusLabel(status)}
							ondragover={(e) => e.preventDefault()}
							ondrop={(e) => { e.preventDefault(); dropOnColumn(status); }}
						>
							<div class="column-header" style="border-color: {statusColumnBorderColor(status)}">
								<span class="column-title">{statusLabel(status)}</span>
								<span class="column-count">{(grouped[status] || []).length}</span>
							</div>
							<div class="column-cards">
								{#each grouped[status] || [] as task (task.id)}
									<div
										class="task-card"
										class:dragging={draggingId === task.id}
										data-task-id={task.id}
										use:trackTaskNode={task.id}
										role="listitem"
										draggable={!isTaskBusy(task.id)}
										ondragstart={(e) => { if (isTaskBusy(task.id)) { e.preventDefault(); return; } draggingId = task.id; e.dataTransfer?.setData('text/plain', task.id); }}
										ondragend={() => { draggingId = null; }}
										ondragover={(e) => e.preventDefault()}
										ondrop={(e) => { e.preventDefault(); e.stopPropagation(); reorderBefore(task, grouped[status] || [], status); }}
									>
										<div class="card-header">
											<span class="card-priority">
												<span class="priority-dot" aria-hidden="true" style="background: {priorityColor(task.priority)}"></span>
												<span class="sr-only">{t('tasks.priority')} </span>
												<span>{priorityLabel(task.priority)}</span>
											</span>
											{#if task.dueAt}
												<span class="due-date" class:overdue={isOverdue(task.dueAt)}>{formatDateShort(task.dueAt)}</span>
											{/if}
										</div>
										<h4 class="card-title" aria-label={task.title}>
											<button type="button" class="task-open" aria-label={taskLabel(t('tasks.board.view'), task)}
												aria-describedby="{uid}-schedule-{task.id}"
												onclick={() => openDetailModal(task)}>{task.title}</button>
										</h4>
										<span id="{uid}-schedule-{task.id}" hidden>{taskDescription(task)}</span>
										{#if checklistProgress(task).total > 0}
											{@const clp = checklistProgress(task)}
											<span class="checklist-badge">
												<Icon name="SquareCheck" size={12} />
												{t('tasks.checklist_progress', { done: String(clp.done), total: String(clp.total) })}
											</span>
										{/if}
										{#if task.description}
											<p class="card-desc">{task.description.slice(0, 80)}{task.description.length > 80 ? '...' : ''}</p>
										{/if}
										{#if task.assigneeName || task.assigneeEmail}
											<div class="card-assignee">{task.assigneeName || task.assigneeEmail}</div>
										{/if}
										<div class="card-actions">
											{#if status !== 'in-progress'}
												{@const action = t(status === 'completed' ? 'tasks.board.reopen' : 'tasks.board.start')}
												<button type="button" class="action-btn" aria-label={taskLabel(action, task)}
													disabled={isTaskBusy(task.id)} onclick={() => moveStatus(task, 'in-progress')}>{action}</button>
											{/if}
											{#if status !== 'completed'}
												<button type="button" class="action-btn" aria-label={taskLabel(t('tasks.board.done'), task)}
													disabled={isTaskBusy(task.id)} onclick={() => moveStatus(task, 'completed')}>{t('tasks.board.done')}</button>
											{/if}
										</div>
									</div>
								{/each}
							</div>
						</div>
					{/each}
				</div>
			{:else}
				<!-- The table can overflow horizontally. Its named scroll region needs a keyboard stop (DESIGN_PATTERNS §2.4). -->
				<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
				<div class="list-view" aria-busy={loading} role="region" tabindex="0" aria-label={t('tasks.board.table')}>
					<table>
						<thead>
							<tr>
								<th scope="col" class="check-col"><span class="sr-only">{t('tasks.board.done')}</span></th>
								<th scope="col">{t('tasks.board.task')}</th>
								<th scope="col">{t('tasks.board.status')}</th>
								<th scope="col">{t('tasks.priority')}</th>
								<th scope="col">{t('tasks.due')}</th>
								<th scope="col">{t('tasks.assignee')}</th>
								<th scope="col">{t('tasks.board.actions')}</th>
							</tr>
						</thead>
						<tbody>
							{#snippet taskRow(task: Task, isChild: boolean, siblings: Task[])}
								<tr
									data-task-id={task.id}
									use:trackTaskNode={task.id}
									draggable={!isTaskBusy(task.id)}
									ondragstart={(e) => { if (isTaskBusy(task.id)) { e.preventDefault(); return; } draggingId = task.id; e.dataTransfer?.setData('text/plain', task.id); }}
									ondragend={() => { draggingId = null; }}
									ondragover={(e) => e.preventDefault()}
									ondrop={(e) => { e.preventDefault(); reorderBefore(task, siblings); }}
									class="list-row"
									class:dragging={draggingId === task.id}
									class:sub-row={isChild}
								>
									<td class="check-col">
										<label class="check-target">
											<input
												type="checkbox"
												aria-label={taskLabel(t(task.status === 'completed' ? 'tasks.board.reopenTask' : 'tasks.board.complete'), task)}
												checked={task.status === 'completed'}
												aria-disabled={isTaskBusy(task.id)}
												onclick={(event) => {
													event.preventDefault();
													void moveStatus(task, task.status === 'completed' ? 'needs-action' : 'completed');
												}}
											/>
										</label>
									</td>
									<td>
										<div class="list-title" class:done={task.status === 'completed'} class:sub-title={isChild}>
											<button type="button" class="task-open" aria-label={taskLabel(t('tasks.board.view'), task)}
												aria-describedby="{uid}-schedule-{task.id}"
												onclick={() => openDetailModal(task)}>{task.title}</button>
											<span id="{uid}-schedule-{task.id}" hidden>{taskDescription(task)}</span>
											{#if !isChild}
												{@const prog = childProgress(task.id)}
												{#if prog.total > 0}
													<span class="subtask-count">{t('tasks.subtasks_progress', { done: String(prog.done), total: String(prog.total) })}</span>
												{/if}
												{#if checklistProgress(task).total > 0}
													{@const clp = checklistProgress(task)}
													<span class="checklist-badge">
														<Icon name="SquareCheck" size={12} />
														{t('tasks.checklist_progress', { done: String(clp.done), total: String(clp.total) })}
													</span>
												{/if}
											{/if}
										</div>
										{#if task.description}
											<div class="list-desc">{task.description.slice(0, 60)}{task.description.length > 60 ? '...' : ''}</div>
										{/if}
									</td>
									<td>
										<span class="status-badge {statusBadgeClass(task.status)}">
											{statusLabel(task.status)}
										</span>
									</td>
									<td>
										<span class="priority-badge">
											{priorityLabel(task.priority)}
										</span>
									</td>
									<td class:overdue={isOverdue(task.dueAt ?? undefined)}>{formatDateShort(task.dueAt ?? undefined)}</td>
									<td>{task.assigneeName || task.assigneeEmail || '-'}</td>
									<td>
										<div class="actions-cell">
											<IconButton label={taskLabel(t('tasks.board.edit'), task)} variant="ghost" size="md"
												disabled={isTaskBusy(task.id)} onclick={() => openEditModal(task)}>
												<Icon name="Pencil" size={16} />
											</IconButton>
											<IconButton label={taskLabel(t('tasks.board.delete'), task)} variant="ghost" size="md"
												disabled={isTaskBusy(task.id)} onclick={(e) => requestTaskDelete(task, e.currentTarget instanceof HTMLElement ? e.currentTarget : null)}>
												<Icon name="Trash2" size={16} />
											</IconButton>
										</div>
									</td>
								</tr>
							{/snippet}
							<!-- Use each visible sibling group for drops. An indented child can sort after the next parent. -->
							{#each visibleTopLevelTasks as task (task.id)}
								{@const subtasks = visibleChildrenByParent[task.id] ?? []}
								{@render taskRow(task, false, visibleTopLevelTasks)}
								{#each subtasks as child (child.id)}
									{@render taskRow(child, true, subtasks)}
								{/each}
							{/each}
						</tbody>
					</table>
				</div>
			{/if}
		{/snippet}
	</PimShell>
	</div>

	<!-- Create / Edit modal -->
	<Dialog
		open={showModal && modalMode !== 'detail'}
		title={modalMode === 'create' ? t('tasks.form.new') : t('tasks.form.edit')}
		onClose={requestCloseModal}
	>
		{#snippet children()}
			<form id={uid} class="tasks-form" novalidate bind:this={taskFormElement} oninputcapture={preservePartialDate}
				onsubmit={(e) => { e.preventDefault(); void saveTask(); }}>
				{#if formServerError}
					<div class="error-banner" role="alert" aria-live="assertive" tabindex="-1" bind:this={formServerErrorElement}>{formServerError}</div>
				{/if}
				<div class="form-group">
					<Input label={t('tasks.form.title')} bind:value={form.title} placeholder={t('tasks.form.titlePlaceholder')} maxlength={255} required error={formErrors.title} />
				</div>
				<div class="form-row">
					<div class="form-group">
						<Select label={t('tasks.board.status')} bind:value={form.status} options={[
							{value: 'needs-action', label: t('tasks.board.needsAction')},
							{value: 'in-progress', label: t('tasks.board.inProgress')},
							{value: 'completed', label: t('tasks.board.completed')},
							{value: 'cancelled', label: t('tasks.board.cancelled')}
						]} />
					</div>
					<div class="form-group">
						<Select label={t('tasks.priority')} value={String(form.priority)} onchange={(e) => form.priority = parseInt((e.target as HTMLSelectElement).value)} options={[
							{value: '0', label: t('tasks.board.priorityNone')},
							{value: '1', label: t('tasks.board.priorityLow')},
							{value: '5', label: t('tasks.board.priorityMedium')},
							{value: '9', label: t('tasks.board.priorityHigh')}
						]} />
					</div>
				</div>
				<div class="form-row">
					<div class="form-group">
						<Input label={t('tasks.form.start')} name="startAt" type="datetime-local" bind:value={form.startAt}
							error={formErrors.startAt} oninput={() => delete formErrors.startAt} />
						<Input label={t('tasks.form.due')} name="dueAt" type="datetime-local" bind:value={form.dueAt}
							error={formErrors.dueAt} oninput={() => delete formErrors.dueAt} />
					</div>
					<div class="form-group">
						<Input label={t('tasks.form.reminder')} name="reminderAt" type="datetime-local" bind:value={form.reminderAt}
							error={formErrors.reminderAt} oninput={() => delete formErrors.reminderAt} />
					</div>
				</div>
				<div class="form-row">
					<div class="form-group assignee-picker">
						{#if currentListId}
							<!-- Shared list: assignment must land on a list member (server-
							     enforced, BZ133) — a free-text email invites a mismatch the
							     reducer would reject anyway, so pick from the roster instead. -->
							<Select
								label={t('tasks.assignee')}
								value={form.assignee}
								onchange={(e) => (form.assignee = (e.currentTarget as HTMLSelectElement).value)}
								options={[
									{ value: '', label: t('tasks.unassigned') },
									...(currentListMembers?.map((m) => ({ value: m.email, label: m.displayName || m.email })) ?? [])
								]}
							/>
						{:else}
							<Input
								label={t('tasks.assignee')}
								value={form.assignee}
								oninput={(e) => onAssigneeInput(e.currentTarget.value)}
								onkeydown={onAssigneeKeydown}
								role="combobox"
								aria-autocomplete="list"
								aria-haspopup="listbox"
								aria-expanded={assigneeOpen}
								aria-controls={assigneeOpen ? assigneeListboxId : undefined}
								aria-activedescendant={assigneeOpen && assigneeActiveIndex >= 0 ? assigneeOptionId(assigneeActiveIndex) : undefined}
								placeholder={t('tasks.assignee_placeholder')}
								maxlength={320}
							/>
							{#if form.assigneeName}
								<span class="assignee-name">{form.assigneeName}</span>
							{/if}
							{#if assigneeOpen}
								<div id={assigneeListboxId} class="assignee-dropdown" role="listbox" aria-label={t('tasks.assignee')}>
									{#each assigneeResults as c, idx (c.id)}
										{@const addr = c.email || c.emails?.[0]?.address || ''}
										<button
											id={assigneeOptionId(idx)}
											type="button"
											class="assignee-item"
											role="option"
											aria-selected={assigneeActiveIndex === idx}
											onclick={() => pickAssignee(c)}
										>
											<strong>{c.displayName || addr}</strong>
											{#if c.displayName}<span>{addr}</span>{/if}
										</button>
									{/each}
								</div>
							{/if}
						{/if}
					</div>
					<div class="form-group">
						<Select
							label={t('tasks.recurrence')}
							value={recurrencePreset}
							onchange={(e) => onRecurrenceChange((e.target as HTMLSelectElement).value)}
							options={recurrenceOptions}
						/>
					</div>
				</div>
				<div class="form-group">
					<Select label={t('tasks.parent')} bind:value={form.parentId} options={parentOptions} />
				</div>
				<div class="form-group">
					<Textarea label={t('tasks.form.description')} bind:value={form.description} rows={3} placeholder={t('tasks.form.details')} maxlength={5000} error={formErrors.description} />
				</div>
				<div class="form-group">
					<span class="field-label">{t('tasks.form.categories')}</span>
					<div class="categories-list">
						{#each form.categories as cat, idx (idx)}
							<div class="category-row">
								<Input value={cat} oninput={(e) => updateCategory(idx, e.currentTarget.value)} placeholder={t('tasks.form.category')} maxlength={100} />
								<IconButton label={t('tasks.form.removeCategory')} variant="ghost" size="sm" onclick={() => removeCategory(idx)}>
									<Icon name="X" size={14} />
								</IconButton>
							</div>
						{/each}
						<Button variant="ghost" size="sm" onclick={addCategory}>{t('tasks.form.addCategory')}</Button>
					</div>
				</div>
				<div class="form-group">
					<span class="field-label">{t('tasks.checklist')}</span>
					<div class="checklist-list">
						{#each form.checklist as item, idx (item.id)}
							<div class="checklist-row">
								<Checkbox checked={item.done} ariaLabel={item.text} onchange={() => toggleChecklistItem(idx)} />
								<Input value={item.text} oninput={(e) => updateChecklistText(idx, e.currentTarget.value)} maxlength={500} />
								<IconButton label={t('tasks.form.removeItem')} variant="ghost" size="sm" onclick={() => removeChecklistItem(idx)}>
									<Icon name="X" size={14} />
								</IconButton>
							</div>
						{/each}
						<div class="checklist-add">
							<Input
								value={checklistDraft}
								oninput={(e) => (checklistDraft = e.currentTarget.value)}
								onkeydown={(e) => {
									if (e.key !== 'Enter' || e.isComposing || e.keyCode === 229) return;
									e.preventDefault();
									addChecklistItem();
								}}
								placeholder={t('tasks.checklist_add_placeholder')}
								maxlength={500}
							/>
							<Button variant="ghost" size="sm" onclick={addChecklistItem}>+</Button>
						</div>
					</div>
				</div>
			</form>
		{/snippet}
		{#snippet footer()}
			<div class="form-actions">
				<Button variant="primary" type="submit" form={uid} disabled={modalSaving}>
					{modalSaving ? t('tasks.form.saving') : t('tasks.form.save')}
				</Button>
				<Button variant="secondary" onclick={requestCloseModal}>{t('common.cancel')}</Button>
			</div>
		{/snippet}
	</Dialog>

	<!-- Detail modal -->
	<Dialog
		open={showModal && modalMode === 'detail'}
		title={editingTask?.title ?? ''}
		onClose={closeModal}
	>
		{#snippet children()}
			{#if editingTask}
				<div class="detail-content">
					<div class="detail-grid">
						<div class="detail-field">
							<span class="field-label">{t('tasks.board.status')}</span>
							<span class="status-badge {statusBadgeClass(editingTask.status)}">{statusLabel(editingTask.status)}</span>
						</div>
						<div class="detail-field">
							<span class="field-label">{t('tasks.priority')}</span>
							<span style="color: {priorityColor(editingTask.priority)}">{priorityLabel(editingTask.priority)}</span>
						</div>
						{#if editingTask.dueAt}
							<div class="detail-field">
								<span class="field-label">{t('tasks.due')}</span>
								<span class:overdue={isOverdue(editingTask.dueAt)}>{schedule(editingTask.dueAt)}</span>
							</div>
						{/if}
						{#if editingTask.reminderAt}
							<div class="detail-field">
								<span class="field-label">{t('tasks.form.reminder')}</span>
								<span>{schedule(editingTask.reminderAt)}</span>
							</div>
						{/if}
						{#if editingTask.assigneeName || editingTask.assigneeEmail}
							<div class="detail-field">
								<span class="field-label">{t('tasks.assignee')}</span>
								<span>{editingTask.assigneeName || editingTask.assigneeEmail}</span>
							</div>
						{/if}
						{#if editingTask.recurrenceRule}
							<div class="detail-field">
								<span class="field-label">{t('tasks.recurrence')}</span>
								<span>{recurrenceLabel(editingTask.recurrenceRule)}</span>
							</div>
						{/if}
						{#if linkedMessageId}
							<div class="detail-field">
								<span class="field-label">{t('tasks.linked_email')}</span>
								<Button variant="secondary" size="sm" onclick={openLinkedEmail}>
									{t('tasks.open_linked_email')}
								</Button>
							</div>
						{/if}
					</div>
					{#if editingTask.description}
						<div class="detail-description">
							<span class="field-label">{t('tasks.form.description')}</span>
							<p>{editingTask.description}</p>
						</div>
					{/if}
					{#if editingTask.categories && editingTask.categories.length > 0}
						<div class="detail-tags">
							{#each editingTask.categories as cat, i (`${cat}-${i}`)}
								<span class="tag-chip">{cat}</span>
							{/each}
						</div>
					{/if}

					<!-- Activity feed + comments (QoL #17) -->
					<details class="activity" open>
						<summary class="activity-summary">{t('tasks.activity')}</summary>
						{#if activityLoading}
							<div class="activity-loading"><Spinner size={16} label={t('tasks.activity')} /></div>
						{:else if activity.length === 0}
							<p class="activity-empty">{t('tasks.activity_empty')}</p>
						{:else}
							<ul class="activity-list">
								{#each activity as a (a.id)}
									<li class="activity-item">
										{#if a.kind === 'comment'}
											<div class="activity-head">
												<span class="activity-author">{t('tasks.activity_commented', { name: a.authorName || a.authorEmail })}</span>
												<span class="activity-time">{formatDateTime(a.createdAt)}</span>
											</div>
											<p class="activity-body">{a.body}</p>
										{:else}
											<div class="activity-head">
												<span class="activity-system">{activitySystemText(a)}</span>
												<span class="activity-time">{formatDateTime(a.createdAt)}</span>
											</div>
										{/if}
									</li>
								{/each}
							</ul>
						{/if}

						<div class="comment-box">
							<label class="field-label comment-label" for={commentEditorId}>{t('tasks.comment_submit')}</label>
							<textarea
								id={commentEditorId}
								class="comment-textarea"
								value={commentBody}
								rows={2}
								maxlength={5000}
								placeholder={t('tasks.comment_placeholder')}
								aria-describedby={mentionStatusId}
								aria-controls={mentionOpen ? mentionListboxId : undefined}
								aria-activedescendant={mentionOpen && mentionActiveIndex >= 0 ? mentionOptionId(mentionActiveIndex) : undefined}
								aria-autocomplete="list"
								bind:this={commentTextarea}
								oninput={onCommentInput}
								onkeydown={onMentionKeydown}
								onkeyup={onMentionCaretMove}
								onpointerup={onMentionCaretMove}
								onselect={onMentionCaretMove}
							></textarea>
							<span id={mentionStatusId} class="sr-only" role="status" aria-live="polite" aria-atomic="true">{mentionStatusText}</span>
							{#if mentionOpen}
								<div id={mentionListboxId} class="assignee-dropdown" role="listbox" aria-label={t('tasks.keyboard.mention_toggle')}>
									{#each mentionResults as c, idx (c.id)}
										{@const addr = c.email || c.emails?.[0]?.address || ''}
										<button
											id={mentionOptionId(idx)}
											type="button"
											class="assignee-item"
											role="option"
											aria-selected={mentionActiveIndex === idx}
											onclick={() => pickMention(c)}
										>
											<strong>{c.displayName || addr}</strong>
											{#if c.displayName}<span>{addr}</span>{/if}
										</button>
									{/each}
								</div>
							{/if}
							<div class="comment-actions">
								<button
									type="button"
									class="comment-mention-toggle"
									aria-label={t('tasks.keyboard.mention_toggle')}
									aria-expanded={mentionOpen}
									aria-controls={mentionOpen ? mentionListboxId : undefined}
									onclick={toggleMentionSuggestions}
								>{t('tasks.comment_mention_hint')}</button>
								<Button variant="primary" size="sm" disabled={commentSaving || !commentBody.trim()} onclick={submitComment}>
									{t('tasks.comment_submit')}
								</Button>
							</div>
						</div>
					</details>
				</div>
			{/if}
		{/snippet}
		{#snippet footer()}
			<div class="detail-actions">
				<Button variant="secondary" size="sm" onclick={() => editingTask && openEditModal(editingTask)}>{t('common.edit')}</Button>
				<Button variant="danger" size="sm" disabled={editingTask ? isTaskBusy(editingTask.id) : false} onclick={() => { if (editingTask) { const task = editingTask; requestTaskDelete(task, dialogReturnFocus); closeModal(); } }}>
					{editingTask && isTaskBusy(editingTask.id) ? t('tasks.form.deleting') : t('common.delete')}
				</Button>
			</div>
		{/snippet}
	</Dialog>

	<!-- Shared task lists (Phase 1): new/rename list dialog -->
	<Dialog
		open={showListDialog}
		title={listDialogMode === 'create' ? t('tasks.lists.new') : t('tasks.lists.rename')}
		onClose={requestCloseListDialog}
	>
		{#snippet children()}
			{#if listDialogError}<p role="alert">{listDialogError}</p>{/if}
			<form class="tasks-form" onsubmit={(e) => { e.preventDefault(); saveListDialog(); }}>
				<Input
					label={t('tasks.lists.title')}
					bind:value={listDialogName}
					placeholder={t('tasks.lists.new')}
					maxlength={200}
					required
				/>
			</form>
		{/snippet}
		{#snippet footer()}
			<div class="form-actions">
				<Button variant="primary" type="submit" disabled={listDialogSaving || !listDialogName.trim()} onclick={saveListDialog}>
					{listDialogSaving ? t('tasks.form.saving') : t('tasks.form.save')}
				</Button>
				<Button variant="secondary" onclick={requestCloseListDialog}>{t('common.cancel')}</Button>
			</div>
		{/snippet}
	</Dialog>
	<!-- Unsaved changes confirmation -->
	<Dialog
		open={pendingUnsaved !== null}
		title={t('common.unsaved_title')}
		onClose={keepEditing}
	>
		{#snippet children()}
			<p>{t('tasks.form.discardBody')}</p>
		{/snippet}
		{#snippet footer()}
			<div class="form-actions">
				<Button variant="ghost" onclick={keepEditing}>{t('tasks.form.keep')}</Button>
				<Button variant="danger" onclick={discardUnsaved}>{t('common.unsaved_leave')}</Button>
			</div>
		{/snippet}
	</Dialog>

	<!-- Shared task lists (Phase 1): member management -->
	{#if membersDialogList}
		<TaskListMembersDialog list={membersDialogList} onClose={() => (membersDialogList = null)} />
	{/if}

	<!-- Shared task lists: irreversible delete confirmation -->
	<Dialog
		open={pendingDeleteList !== null}
		title={t('common.confirm_delete_title')}
		onClose={() => { if (!deletingList) pendingDeleteList = null; }}
	>
		{#snippet children()}
			<p>{pendingDeleteList ? t('tasks.lists.deleteConfirm', { name: pendingDeleteList.name }) : ''}</p>
		{/snippet}
		{#snippet footer()}
			<Button variant="ghost" disabled={deletingList} onclick={() => (pendingDeleteList = null)}>
				{t('common.cancel')}
			</Button>
			<Button variant="danger" disabled={deletingList} onclick={executeDeleteList}>
				{t('common.delete')}
			</Button>
		{/snippet}
	</Dialog>
	<!-- Task delete confirmation -->
	<Dialog
		open={pendingDeleteTask !== null}
		title={pendingDeleteTask ? taskLabel(t('tasks.board.delete'), pendingDeleteTask.task) : ''}
		onClose={cancelTaskDelete}
	>
		{#snippet children()}
			{#if pendingDeleteTask}
				<p>{t('tasks.deleteConfirmBody')}</p>
				<p>{taskDeleteScopeLabel(pendingDeleteTask.target)}</p>
				{#if taskDeleteUncertain}
					<p role="alert">{taskDeleteReadFailed ? t('tasks.read.failed') : t('tasks.receipt.unconfirmed')}</p>
				{/if}
			{/if}
		{/snippet}
		{#snippet footer()}
			<Button variant="ghost" disabled={deletingTask} onclick={cancelTaskDelete}>
				{t('common.cancel')}
			</Button>
			{#if taskDeleteUncertain}
				<Button variant="secondary" disabled={checkingTaskDelete} onclick={checkTaskDelete}>
					{t('tasks.receipt.check')}
				</Button>
			{/if}
			<Button variant="danger" disabled={deletingTask || taskDeleteUncertain || checkingTaskDelete} onclick={executeTaskDelete}>
				{t('common.delete')}
			</Button>
		{/snippet}
	</Dialog>

{/if}

<style>

	.task-surface {
		display: flex;
		flex-direction: column;
		height: 100%;
		min-height: 0;
	}
	.task-surface :global(.pim-shell) { min-height: 0; }

	.task-receipt {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
		color: var(--text-primary);
		background: var(--surface-card);
		overflow-wrap: anywhere;
	}
	.task-receipt:has([role="status"]:not(:empty)) {
		padding: var(--space-2) var(--space-4);
	}

	@container (max-width: 767px) {
		.task-surface :global(.pim-topbar) {
			height: auto;
			padding: var(--space-2) var(--space-3);
		}
		.task-surface :global(.pim-topbar__title) { display: none; }
		.task-surface :global(.pim-topbar__actions) {
			min-width: 0;
			width: 100%;
			flex-wrap: wrap;
		}
		.compact-scope { flex: 1 0 100%; }
		.compact-scope :global(.sj-select-wrap) { flex: 1 1 0; }
		.task-surface :global(.pim-topbar__actions > .sj-field) { flex: 1 1 35%; min-width: 0; }
	}

	@media (max-width: 767px), (pointer: coarse) {
		.task-surface :global(.pim-topbar button),
		.task-surface :global(.pim-topbar input),
		.task-surface :global(.assigned-row select) {
			min-height: var(--touch-target-min);
			min-width: var(--touch-target-min);
		}
		.assigned-row { flex-wrap: wrap; }
		.assigned-row-main { flex-basis: 50%; }
	}

	/* — Error — */
	.error-banner {
		background: var(--danger-bg);
		color: var(--danger-fg);
		padding: 0.75rem;
		border-radius: var(--radius-sm);
		margin: 0.5rem 1rem;
	}

	/* — Sidebar filter — */
	.sidebar-filter {
		padding: 1rem;
	}

	/* — Shared task lists (Phase 1): sidebar nav — */
	.task-views {
		display: flex;
		flex-direction: column;
		padding: 0.5rem 0;
	}

	.task-view-row,
	.task-view-row-btn {
		display: flex;
		align-items: center;
		gap: 0.5rem;
		width: 100%;
		padding: 0.5rem 1rem;
		background: none;
		border: none;
		text-align: left;
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		color: var(--text-secondary);
		cursor: pointer;
		border-radius: var(--radius-sm);
	}

	.task-view-row-btn {
		flex: 1;
		padding: 0.5rem 0;
		border-radius: 0;
	}

	.task-view-row:hover,
	.task-view-row-btn:hover {
		background: var(--surface-hover);
	}

	.task-view-row.is-active,
	.task-view-row-btn[aria-current='page'] {
		background: var(--surface-hover);
		color: var(--text-primary);
		font-weight: var(--weight-semibold);
	}

	.task-list-row {
		padding-right: 0.5rem;
	}

	.task-view-badge {
		margin-left: auto;
		background: var(--surface-sunken);
		color: var(--text-secondary);
		padding: 0.05rem 0.4rem;
		border-radius: 10px;
		font-size: var(--text-xs);
		font-weight: var(--weight-medium);
	}

	.task-view-section-header {
		display: flex;
		align-items: center;
		justify-content: space-between;
		padding: 0.75rem 1rem 0.25rem;
		font-size: var(--text-xs);
		font-weight: var(--weight-semibold);
		color: var(--text-caption);
		text-transform: uppercase;
		letter-spacing: 0.05em;
	}

	.task-view-empty {
		padding: 0.25rem 1rem 0.5rem;
		font-size: var(--text-xs);
		color: var(--text-caption);
	}

	.list-color-dot {
		width: 8px;
		height: 8px;
		border-radius: 50%;
		flex: none;
	}

	.list-name {
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}

	/* — Assigned-to-me view — */
	.assigned-list {
		list-style: none;
		margin: 0;
		padding: 1rem;
		display: flex;
		flex-direction: column;
		gap: 0.5rem;
	}

	.assigned-row {
		display: flex;
		align-items: center;
		gap: 0.75rem;
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		padding: 0.6rem 0.75rem;
	}

	.assigned-row-main {
		flex: 1;
		display: flex;
		flex-direction: column;
		gap: 0.1rem;
		min-width: 0;
	}

	.assigned-provenance {
		font-size: var(--text-sm);
		color: var(--text-secondary);
		overflow-wrap: anywhere;
	}

	/* — View toggle — */
	.view-toggle {
		display: flex;
		gap: 2px;
	}

	.compact-scope {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		min-width: 0;
	}

	.compact-scope :global(.sj-select-wrap) {
		min-width: 0;
		max-width: min(100%, 24ch);
	}

	.compact-scope :global(select),
	.sidebar-filter :global(select) {
		min-height: var(--touch-target-min);
	}

	@container (min-width: 768px) {
		.compact-scope {
			display: none;
		}
	}

	@media (forced-colors: active) {
		.compact-scope :global(select),
		.sidebar-filter :global(select) {
			border-color: CanvasText;
		}
	}

	/* — Loading / empty — */
	.loading-wrap {
		display: flex;
		align-items: center;
		justify-content: center;
		padding: 3rem;
	}

	/* — Kanban — */
	.kanban {
		display: grid;
		grid-template-columns: 1fr;
		gap: 1rem;
		flex: 1;
		overflow-x: auto;
		min-height: 0;
		padding: 1rem;
	}

	@container (min-width: 640px) {
		.kanban {
			grid-template-columns: repeat(2, 1fr);
		}
	}

	@container (min-width: 1024px) {
		.kanban {
			grid-template-columns: repeat(4, 1fr);
		}
	}

	.kanban-column {
		background: var(--surface-sunken);
		border-radius: var(--radius-md);
		display: flex;
		flex-direction: column;
		min-height: 200px;
	}

	.column-header {
		display: flex;
		justify-content: space-between;
		align-items: center;
		padding: 0.75rem;
		border-bottom: 3px solid;
		font-weight: var(--weight-semibold);
		color: var(--text-primary);
	}

	.column-count {
		background: var(--surface-hover);
		color: var(--text-secondary);
		padding: 0.1rem 0.5rem;
		border-radius: 12px;
		font-size: var(--text-xs);
		font-weight: var(--weight-medium);
	}

	.column-cards {
		padding: 0.5rem;
		display: flex;
		flex-direction: column;
		gap: 0.5rem;
		overflow-y: auto;
		flex: 1;
	}

	.task-card {
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		padding: 0.75rem;
		box-shadow: var(--shadow-sm, 0 1px 3px rgb(20,21,29,0.08));
		transition: box-shadow var(--duration-fast, 0.15s) var(--ease-out);
	}

	.task-card:hover {
		box-shadow: var(--shadow-md, 0 3px 8px rgb(20,21,29,0.12));
	}

	/* — Drag-and-drop reorder (QoL #20) — */
	.task-card[draggable='true'] {
		cursor: grab;
	}

	.task-open {
		display: block;
		width: 100%;
		min-height: var(--sidebar-item-height);
		padding: 0;
		border: 0;
		border-radius: var(--radius-sm);
		background: transparent;
		color: inherit;
		font: inherit;
		text-align: start;
		overflow-wrap: anywhere;
		cursor: pointer;
	}

	.task-open:hover {
		color: var(--text-accent);
		text-decoration: underline;
		text-underline-offset: var(--space-1);
	}

	.check-target, .card-priority {
		display: inline-flex;
		align-items: center;
		justify-content: center;
		gap: var(--space-2);
	}

	.check-target {
		min-height: var(--row-height);
		min-width: var(--row-height);
		cursor: pointer;
	}

	.check-target input { margin: 0; cursor: pointer; accent-color: var(--accent); }
	.card-priority { color: var(--text-secondary); font-size: var(--text-sm); }
	.task-open:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}
	.action-btn:focus-visible, .check-target:has(input:focus-visible), .list-view:focus-visible {
		outline: var(--space-0-5) solid var(--text-accent);
		outline-offset: var(--space-0-5);
	}

	@media (pointer: coarse), (max-width: 767px) {
		.task-open, .check-target, .action-btn {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		.task-view-row.is-active, .task-view-row-btn[aria-current='page'] {
			background: Highlight;
			color: HighlightText;
		}
		.task-open:focus-visible {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
		}
		.action-btn:focus-visible, .check-target:has(input:focus-visible), .list-view:focus-visible {
			outline-color: Highlight;
		}
		.action-btn { border-color: ButtonBorder; }
	}

	.task-card.dragging,
	.list-row.dragging {
		opacity: 0.5;
	}

	.card-header {
		display: flex;
		justify-content: space-between;
		align-items: center;
		margin-bottom: 0.4rem;
	}

	.priority-dot {
		width: 10px;
		height: 10px;
		border-radius: 50%;
		display: inline-block;
		flex: none;
	}

	.due-date {
		font-size: var(--text-xs);
		color: var(--text-secondary);
	}

	.due-date.overdue,
	.overdue {
		color: var(--danger-fg);
		font-weight: var(--weight-semibold);
	}

	.card-title {
		margin: 0 0 0.3rem;
		font-size: var(--text-md);
		font-weight: var(--weight-semibold);
		color: var(--text-primary);
	}

	.card-desc {
		margin: 0 0 0.5rem;
		font-size: var(--text-sm);
		color: var(--text-secondary);
		overflow-wrap: anywhere;
		line-height: 1.4;
	}

	.card-assignee {
		font-size: var(--text-xs);
		color: var(--text-secondary);
		margin-bottom: 0.5rem;
		overflow-wrap: anywhere;
	}

	.card-actions {
		display: flex;
		gap: 0.3rem;
		flex-wrap: wrap;
	}

	.action-btn {
		background: var(--surface-sunken);
		color: var(--text-primary);
		border: 1px solid var(--border-default);
		padding: 0.2rem 0.5rem;
		border-radius: var(--radius-sm);
		font-size: var(--text-sm);
		font-family: var(--font-sans);
		cursor: pointer;
		transition: background var(--duration-fast, 0.15s);
	}

	.action-btn:hover {
		background: var(--surface-hover);
		color: var(--text-primary);
	}

	/* — List view — */
	.list-view {
		overflow: auto;
		flex: 1;
	}

	.list-view table {
		width: 100%;
		border-collapse: collapse;
		background: var(--surface-card);
		border-radius: var(--radius-md);
		overflow: hidden;
		font-size: var(--text-sm);
	}

	.list-view th {
		background: var(--surface-inverse);
		color: var(--text-inverse);
		padding: 0.6rem;
		text-align: left;
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
	}

	.list-view td {
		padding: 0.6rem;
		border-bottom: 1px solid var(--border-subtle);
		font-size: var(--text-sm);
		color: var(--text-primary);
	}

	.list-row:hover {
		background: var(--surface-hover);
	}

	.list-title-btn {
		display: inline-flex;
		align-items: center;
		max-width: 100%;
		padding: 0;
		border: 0;
		background: none;
		color: inherit;
		font: inherit;
		text-align: left;
		cursor: pointer;
	}

	.list-title {
		font-weight: var(--weight-semibold);
		color: var(--text-primary);
	}

	.list-title.done {
		text-decoration: line-through;
		color: var(--text-secondary);
	}

	.list-title.done .task-open { text-decoration: line-through; }

	/* — Subtasks (one level) — */
	.sub-row td:first-child {
		border-left: 2px solid var(--border-default);
	}

	.sub-title {
		padding-left: 1.25rem;
		font-weight: var(--weight-regular);
	}

	.subtask-count {
		margin-left: 0.5rem;
		font-size: var(--text-xs);
		font-weight: var(--weight-medium);
		color: var(--text-secondary);
	}

	.check-col {
		width: 2rem;
		text-align: center;
	}

	.sr-only {
		position: absolute;
		width: 1px;
		height: 1px;
		padding: 0;
		margin: -1px;
		overflow: hidden;
		clip-path: inset(50%);
		white-space: nowrap;
		border: 0;
	}

	.list-desc {
		font-size: var(--text-xs);
		color: var(--text-secondary);
		overflow-wrap: anywhere;
	}

	/* — Status badges — */
	.status-badge {
		padding: 0.2rem 0.5rem;
		border-radius: var(--radius-sm);
		font-size: var(--text-xs);
		font-weight: var(--weight-semibold);
	}

	.status-needs-action {
		background: var(--surface-sunken);
		color: var(--text-secondary);
	}

	.status-in-progress {
		background: var(--accent-subtle);
		color: var(--accent-fg-on-subtle);
	}

	.status-completed {
		background: var(--success-bg);
		color: var(--success-fg);
	}

	.status-cancelled {
		background: var(--surface-sunken);
		color: var(--text-secondary);
	}

	.priority-badge {
		font-size: var(--text-sm);
		font-weight: var(--weight-semibold);
	}

	.actions-cell {
		display: flex;
		gap: 2px;
	}

	/* — Form (inside Dialog) — */
	.tasks-form {
		display: flex;
		flex-direction: column;
		gap: 0.75rem;
	}

	.form-group {
		display: flex;
		flex-direction: column;
		gap: 0.3rem;
	}

	.form-row {
		display: grid;
		grid-template-columns: 1fr 1fr;
		gap: 0.75rem;
	}

	.field-label {
		font-size: var(--text-xs);
		font-weight: var(--weight-semibold);
		color: var(--text-secondary);
		text-transform: uppercase;
		letter-spacing: 0.05em;
	}

	.categories-list {
		display: flex;
		flex-direction: column;
		gap: 0.3rem;
	}

	.category-row {
		display: flex;
		gap: 0.3rem;
		align-items: center;
	}

	.category-row :global(.sj-input) {
		flex: 1;
	}

	/* — Checklist (QoL #21) — */
	.checklist-list {
		display: flex;
		flex-direction: column;
		gap: 0.3rem;
	}

	.checklist-row,
	.checklist-add {
		display: flex;
		gap: 0.4rem;
		align-items: center;
	}

	.checklist-row :global(.sj-field),
	.checklist-add :global(.sj-field) {
		flex: 1;
	}

	.checklist-badge {
		display: inline-flex;
		align-items: center;
		gap: 0.2rem;
		margin-left: 0.5rem;
		font-size: var(--text-xs);
		font-weight: var(--weight-medium);
		color: var(--text-secondary);
		vertical-align: middle;
	}

	/* — Assignee picker — */
	.assignee-picker {
		position: relative;
	}

	.assignee-name {
		font-size: var(--text-xs);
		color: var(--text-secondary);
	}

	.assignee-dropdown {
		position: absolute;
		top: 100%;
		left: 0;
		right: 0;
		z-index: 20;
		margin-top: 2px;
		max-height: 220px;
		overflow-y: auto;
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		box-shadow: var(--shadow-md, 0 3px 8px rgb(20,21,29,0.12));
	}

	.assignee-item {
		display: flex;
		flex-direction: column;
		gap: 1px;
		width: 100%;
		padding: 0.4rem 0.6rem;
		text-align: left;
		background: none;
		border: none;
		cursor: pointer;
		font-family: var(--font-sans);
	}

	.assignee-item:hover,
	.assignee-item:focus-visible {
		background: var(--surface-hover);
	}

	.assignee-item strong {
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
		color: var(--text-primary);
	}

	.assignee-item span {
		font-size: var(--text-xs);
		color: var(--text-secondary);
	}

	.form-actions {
		display: flex;
		gap: 0.5rem;
	}

	/* — Detail view — */
	.detail-content {
		padding: 0;
	}

	.detail-grid {
		display: grid;
		grid-template-columns: 1fr 1fr;
		gap: 0.75rem;
		margin-bottom: 1rem;
	}

	.detail-field {
		display: flex;
		flex-direction: column;
		gap: 0.2rem;
	}

	.detail-field .field-label,
	.detail-description .field-label {
		font-size: var(--text-xs);
		color: var(--text-secondary);
		font-weight: var(--weight-semibold);
		display: block;
		margin-bottom: 0.2rem;
	}

	.detail-description {
		margin-bottom: 1rem;
	}

	.detail-description p {
		margin: 0;
		white-space: pre-wrap;
		color: var(--text-primary);
		font-size: var(--text-sm);
		line-height: 1.5;
	}

	.detail-tags {
		display: flex;
		gap: 0.3rem;
		flex-wrap: wrap;
	}

	.tag-chip {
		background: var(--surface-sunken);
		color: var(--text-secondary);
		padding: 0.2rem 0.5rem;
		border-radius: var(--radius-sm);
		font-size: var(--text-xs);
		font-weight: var(--weight-medium);
	}

	.detail-actions {
		display: flex;
		gap: 0.5rem;
	}

	/* — Activity feed + comments (QoL #17) — */
	.activity {
		margin-top: 1rem;
		border-top: 1px solid var(--border-subtle);
		padding-top: 0.75rem;
	}

	.activity-summary {
		font-size: var(--text-xs);
		font-weight: var(--weight-semibold);
		color: var(--text-secondary);
		text-transform: uppercase;
		letter-spacing: 0.05em;
		cursor: pointer;
	}

	.activity-loading,
	.activity-empty {
		font-size: var(--text-sm);
		color: var(--text-secondary);
		padding: 0.5rem 0;
	}

	.activity-list {
		list-style: none;
		margin: 0.5rem 0;
		padding: 0;
		display: flex;
		flex-direction: column;
		gap: 0.6rem;
	}

	.activity-item {
		border-left: 2px solid var(--border-default);
		padding-left: 0.6rem;
	}

	.activity-head {
		display: flex;
		justify-content: space-between;
		align-items: baseline;
		gap: 0.5rem;
	}

	.activity-author {
		font-size: var(--text-sm);
		font-weight: var(--weight-semibold);
		color: var(--text-primary);
	}

	.activity-system {
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}

	.activity-time {
		font-size: var(--text-xs);
		color: var(--text-secondary);
		white-space: nowrap;
	}

	.activity-body {
		margin: 0.2rem 0 0;
		font-size: var(--text-sm);
		color: var(--text-primary);
		white-space: pre-wrap;
		line-height: 1.5;
	}

	.comment-box {
		position: relative;
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
		margin-top: var(--space-2);
	}

	.comment-label {
		display: block;
	}

	.comment-textarea {
		width: 100%;
		box-sizing: border-box;
		min-height: calc(var(--control-height) * 2);
		padding: var(--space-2);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
		color: var(--text-primary);
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		line-height: 1.5;
		resize: vertical;
	}

	.comment-textarea:focus-visible {
		outline: var(--space-0-5) solid var(--text-accent);
		outline-offset: var(--space-0-5);
		border-color: var(--accent);
	}

	.comment-actions {
		display: flex;
		justify-content: space-between;
		align-items: center;
		gap: var(--space-2);
		margin-top: var(--space-1);
	}

	.comment-mention-toggle {
		min-width: var(--touch-target-min);
		min-height: var(--touch-target-min);
		padding: var(--space-1) var(--space-2);
		border: 0;
		border-radius: var(--radius-sm);
		background: transparent;
		color: var(--text-secondary);
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		text-align: start;
		cursor: pointer;
	}

	.comment-mention-toggle:hover {
		background: var(--surface-hover);
		color: var(--text-primary);
	}

	.comment-mention-toggle:focus-visible {
		outline: var(--space-0-5) solid var(--text-accent);
		outline-offset: var(--space-0-5);
	}

	@media (forced-colors: active) {
		.comment-mention-toggle:focus-visible,
		.comment-textarea:focus-visible {
			outline-color: Highlight;
		}
	}
</style>
