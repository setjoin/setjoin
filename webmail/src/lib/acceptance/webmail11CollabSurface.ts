import { SvelteSet } from 'svelte/reactivity';
import type { Task } from '../types/jmap';
import { canIncrement, hasMissingEntry } from './evidenceBounds';

/** #901. Synthetic observations only. No session, transport or storage access. */
export const webmail11CollabSurface = Object.freeze({
	stage: 0,
	enabled: false,
	syntheticOnly: true,
	pending: Object.freeze(['live-server', 'ui', 'e2e'] as const),
});

export type CollabScope = Readonly<{
	organizationId: string;
	accountId: string;
	userId: number;
	sessionId: string;
}>;

function positive(id: number) {
	return Number.isSafeInteger(id) && id > 0;
}

function validId(id: string) {
	return typeof id === 'string' && id.length > 0 && !/[\s\p{Cc}]/u.test(id);
}

// Opaque IDs are exact. Neither an address nor an alias is an account boundary.
function owner(scope: CollabScope): string | null {
	if (!scope) return null;
	const { organizationId, accountId, userId, sessionId } = scope;
	return positive(userId) && [organizationId, accountId, sessionId].every(validId)
		? JSON.stringify([organizationId, accountId, userId, sessionId]) : null;
}

// T18. A snapshot contains complete synthetic lists before search and status filtering.
type TaskList = 'personal' | 'assigned' | `shared:${string}`;
type TaskRow = Readonly<Pick<Task, 'id' | 'title' | 'status' | 'priority'> & { list: TaskList }>;
type TaskFilter = Readonly<{
	list: TaskList;
	status: Task['status'] | 'all';
	search: string;
	view: 'board' | 'table';
}>;
type TaskAction = 'details' | 'start' | 'complete' | 'reopen' | 'edit' | 'delete';
type TaskText = TaskAction | Task['status'] | 'all' | 'title' | 'form' | 'priority'
	| 'first-task' | 'no-results' | 'loading' | 'failed' | 'deleted' | 'restored-copy';

export function projectTasks(
	current: CollabScope,
	snapshot: Readonly<{ scope: CollabScope; read: 'loading' | 'failed' | 'ready'; rows: readonly TaskRow[] }>,
	filter: TaskFilter,
	text: (key: TaskText) => string,
) {
	const key = owner(current);
	if (!key || key !== owner(snapshot.scope)) return null;
	const { list, status, search } = filter;
	const view = list === 'assigned' ? 'table' : filter.view;
	if (list.startsWith('shared:') && !validId(list.slice(7))) return null;
	const complete = snapshot.read === 'ready' && !hasMissingEntry(snapshot.rows);
	const source = complete ? snapshot.rows.filter(row => row.list === list) : [];
	const read = snapshot.read === 'ready' && (!complete || source.some(row => !validId(row.id))
		|| new SvelteSet(source.map(row => row.id)).size !== source.length) ? 'failed' : snapshot.read;
	const query = search.trim().toLowerCase();
	const rows = (read === 'ready' ? source : []).filter(row => (status === 'all' || row.status === status)
		&& row.title.toLowerCase().includes(query)).map(row => {
		const actions: TaskAction[] = list === 'assigned' ? [] : ['details'];
		if (view === 'board' && row.status === 'needs-action') actions.push('start');
		actions.push(row.status === 'completed' ? 'reopen' : 'complete');
		if (view === 'table' && list !== 'assigned') actions.push('edit', 'delete');
		const controls = actions.map(action => Object.freeze({
			action,
			role: view === 'table' && (action === 'complete' || action === 'reopen') ? 'checkbox' : 'button',
			name: `${text(action)} — ${row.title}`,
		}));
		return Object.freeze({
			owner: key, list, id: row.id, title: row.title, status: text(row.status),
			role: view === 'table' ? 'row' : 'listitem',
			priority: `${text('priority')} ${row.priority}`,
			controls: Object.freeze(controls),
		});
	});
	const empty = source.length || query || status !== 'all' ? 'no-results' : 'first-task';
	return Object.freeze({
		list, view, status, search, title: text('title'), form: text('form'), statusLabel: text(status),
		message: read !== 'ready' ? text(read) : rows.length ? null : text(empty),
		clear: Object.freeze({ list, view, status: 'all', search: '' } as const),
		rows: Object.freeze(rows),
		columns: Object.freeze(view === 'table' ? ['title', 'status', 'priority', 'actions'] : []),
	});
}

type TaskTarget = NonNullable<ReturnType<typeof projectTasks>>['rows'][number];

/** One focused target consumes the activation, including the native default on keydown. */
export function activateTask(
	current: CollabScope, row: TaskTarget, action: TaskAction,
	input: 'Enter' | ' ' | 'click' | 'repeat',
) {
	if (owner(current) !== row.owner || input === 'repeat'
		|| (row.list === 'assigned' && action !== 'complete' && action !== 'reopen')
		|| !row.controls.some(control => control.action === action)) return null;
	return Object.freeze({
		owner: row.owner, id: row.id, list: row.list, title: row.title,
		action: action === 'delete' ? 'review-delete' : action,
		preventDefault: input !== 'click', stopPropagation: true,
	} as const);
}

export function confirmTaskDelete(
	current: CollabScope, review: NonNullable<ReturnType<typeof activateTask>>, confirm: boolean,
) {
	return confirm === true && review.list !== 'assigned'
		&& review.action === 'review-delete' && review.owner === owner(current)
		? Object.freeze({ owner: review.owner, id: review.id, list: review.list, action: 'delete' }) : null;
}

export function taskReceipt(
	current: CollabScope, removal: NonNullable<ReturnType<typeof confirmTaskDelete>>,
	receipt: Readonly<{ scope: CollabScope; list: TaskList; deletedId: string }> & (
		| Readonly<{ kind: 'delete' }>
		| Readonly<{ kind: 'restore'; copyId: string }>
	),
	text: (key: TaskText) => string,
) {
	if (owner(current) !== removal.owner || owner(receipt.scope) !== removal.owner
		|| receipt.list !== removal.list || receipt.deletedId !== removal.id) return null;
	if (receipt.kind === 'delete') return text('deleted');
	return receipt.kind === 'restore' && validId(receipt.copyId) && receipt.copyId !== removal.id ? text('restored-copy') : null;
}

export function taskSuggestion(
	choices: readonly string[], active: string | null, key: 'ArrowDown' | 'ArrowUp' | 'Enter' | 'Escape',
) {
	if (hasMissingEntry(choices)) return Object.freeze({ expanded: false, active: null, selected: null });
	const index = active === null ? -1 : choices.indexOf(active);
	const expanded = choices.length > 0 && (key === 'ArrowDown' || key === 'ArrowUp');
	const next = key === 'ArrowDown' ? index + 1 : (index < 0 ? 0 : index) + choices.length - 1;
	return Object.freeze({
		expanded, active: expanded ? choices[next % choices.length] : null,
		selected: key === 'Enter' && index >= 0 ? active : null,
	});
}

export function taskEditorExit(
	dirty: boolean, intent: 'escape' | 'backdrop' | 'close' | 'new' | 'keep' | 'discard',
) {
	if (intent === 'keep') return 'editing';
	return dirty && intent !== 'discard' ? 'confirm-discard' : 'closed';
}

// T21. A revision identifies one request incarnation (including its grant revision).
type Queue = 'pendingForMe' | 'myRequests';
type Decision = 'approve' | 'deny' | 'cancel';
type Outcome = 'applied' | 'denied' | 'cancelled' | 'failed' | 'unknown';
export type Approval = Readonly<{ id: string; revision: string; queue: Queue; label: string }>;
type ApprovalRow = Approval & Readonly<{
	visible: boolean;
	comment: string;
	pending: Readonly<{ decision: Decision; token: number }> | null;
	outcome: Outcome | null;
	checkRequired: boolean;
}>;
type ApprovalState = Readonly<{
	owner: string;
	version: number;
	poll: number | null;
	rows: readonly ApprovalRow[];
	queue: Queue;
	selected: string | null;
	focus: 'detail' | 'row' | 'tab';
	listChanged: boolean;
	pendingCount: number;
}>;
type ApprovalEvent = Readonly<{ scope: CollabScope }> & (
	| Readonly<{ type: 'poll' | 'back' }>
	| Readonly<{ type: 'loaded'; token: number; requests: readonly Approval[] | null }>
	| Readonly<{ type: 'queue'; queue: Queue }>
	| Readonly<{ type: 'select'; id: string }>
	| Readonly<{ type: 'write'; target: string; comment: string }>
	| Readonly<{ type: 'submit'; target: string; decision: Decision }>
	| Readonly<{ type: 'receipt'; token: number; outcome: Outcome }>
);

const expected = Object.freeze({ approve: 'applied', deny: 'denied', cancel: 'cancelled' } as const);

function requestKey({ queue, id, revision }: Approval) {
	return JSON.stringify([queue, id, revision]);
}

function reconcile(rows: readonly ApprovalRow[], requests: readonly Approval[] | null) {
	if (!requests || hasMissingEntry(requests)) return null;
	const next: ApprovalRow[] = [];
	for (const request of requests) {
		const { id, revision, queue, label } = request;
		if (!validId(id) || !validId(revision) || typeof label !== 'string' || !label.trim()
			|| (queue !== 'pendingForMe' && queue !== 'myRequests')
			|| next.some(row => row.queue === queue && row.id === id)) return null;
		const old = rows.find(row => requestKey(row) === requestKey(request));
		if (old) {
			const done = old.outcome === 'applied' || old.outcome === 'denied' || old.outcome === 'cancelled';
			next.push(Object.freeze({ ...old, visible: !done, checkRequired: false }));
		} else {
			next.push(Object.freeze({
				id, revision, queue, label, visible: true, comment: '', pending: null,
				outcome: null, checkRequired: false,
			}));
		}
	}
	// Keep named receipts and in-flight decisions even after a row leaves the queue.
	for (const row of rows) {
		if (!next.some(item => requestKey(item) === requestKey(row))) {
			next.push(Object.freeze({ ...row, visible: false }));
		}
	}
	return Object.freeze(next);
}

export function approvalStep(
	current: CollabScope, previous: ApprovalState | null, event: ApprovalEvent,
): ApprovalState | null {
	const key = owner(current);
	if (!key || (previous && previous.owner !== key)) return null;
	if (key !== owner(event.scope)) return previous;
	const state: ApprovalState = previous ?? Object.freeze({
		owner: key, version: 0, poll: null, rows: Object.freeze([]), queue: 'pendingForMe',
		selected: null, focus: 'tab', listChanged: false, pendingCount: 0,
	});
	const advance = canIncrement(state.version);
	if (!advance && (event.type === 'poll' || event.type === 'submit')) return state;
	const version = advance ? state.version + 1 : state.version;
	if (event.type === 'poll') return Object.freeze({ ...state, version, poll: version });
	if (event.type === 'queue' || event.type === 'back') {
		if (event.type === 'queue' && event.queue !== 'pendingForMe' && event.queue !== 'myRequests') return state;
		return Object.freeze({
			...state, queue: event.type === 'queue' ? event.queue : state.queue,
			selected: null, focus: 'tab', listChanged: false,
		});
	}
	if (event.type === 'select') {
		const row = state.rows.find(r => r.visible && r.queue === state.queue && r.id === event.id);
		return row ? Object.freeze({ ...state, selected: requestKey(row), focus: 'detail', listChanged: false }) : state;
	}

	let rows: readonly ApprovalRow[];
	if (event.type === 'loaded') {
		if (state.poll === null || event.token !== state.poll) return state;
		const loaded = reconcile(state.rows, event.requests);
		if (!loaded) return Object.freeze({ ...state, poll: null });
		rows = loaded;
	} else {
		const row = state.rows.find(r => event.type === 'receipt'
			? r.pending?.token === event.token : r.visible && requestKey(r) === state.selected);
		if (!row) return state;
		let update: ApprovalRow;
		if (event.type === 'receipt') {
			if (!row.pending) return state;
			const success = event.outcome === expected[row.pending.decision];
			update = Object.freeze({
				...row, pending: null, visible: row.visible && !success, checkRequired: !success,
				comment: success ? '' : row.comment,
				outcome: success || event.outcome === 'failed' ? event.outcome : 'unknown',
			});
		} else {
			if (!('target' in event) || event.target !== state.selected || row.pending || row.checkRequired) return state;
			if (event.type === 'write') {
				if (typeof event.comment !== 'string') return state;
				return Object.freeze({ ...state, rows: Object.freeze(state.rows.map(r =>
					r === row ? Object.freeze({ ...row, comment: event.comment }) : r)) });
			}
			if (event.type !== 'submit' || typeof event.decision !== 'string' || !Object.hasOwn(expected, event.decision)
				|| (event.decision === 'cancel') !== (row.queue === 'myRequests')
				|| (event.decision === 'deny' && !row.comment.trim())) return state;
			update = Object.freeze({
				...row, pending: Object.freeze({ decision: event.decision, token: version }), outcome: null,
			});
		}
		rows = Object.freeze(state.rows.map(r => r === row ? update : r));
	}
	const lost = state.selected !== null && !rows.some(r => r.visible && requestKey(r) === state.selected);
	const fallback = rows.some(r => r.visible && r.queue === state.queue) ? 'row' : 'tab';
	return Object.freeze({
		...state, rows, version, poll: null,
		pendingCount: rows.filter(r => r.visible && r.queue === 'pendingForMe').length,
		selected: lost ? null : state.selected, focus: lost ? fallback : state.focus,
		listChanged: state.listChanged || (lost && event.type === 'loaded'),
	});
}

// T22. Permissions and directory rows are observations supplied by synthetic fixtures.
export type ChatAccess = CollabScope & Readonly<{
	member: boolean;
	directory: boolean;
	external: boolean;
}>;
export type DirectoryMember = Readonly<{
	id: number;
	organizationId: string;
	name: string;
	primary: string;
	aliases: readonly string[];
	upn?: string;
	visible: boolean;
	activeLocalMember: boolean;
}>;
type Directory = Readonly<{ scope: CollabScope; people: readonly DirectoryMember[] }>;
type Participant = Readonly<{ id: number; name: string; email: string }>;
type ChatDraft = Readonly<{ scope: CollabScope }> & (
	| Readonly<{ action: 'local'; entries: readonly string[] }>
	| Readonly<{ action: 'add'; entries: readonly string[]; existing: readonly number[] }>
	| Readonly<{ action: 'external' | 'create'; value: string }>
);

function address(raw: string) {
	const value = raw.trim().toLowerCase();
	return !/\p{Cc}/u.test(raw) && /^[^@\s,;<>]+@[^@\s,;<>]+$/.test(value) ? value : '';
}

function candidates(current: ChatAccess, directory: Directory) {
	const key = owner(current);
	if (!key || current.member !== true || current.directory !== true || key !== owner(directory.scope)) return [];
	if (hasMissingEntry(directory.people) || directory.people.some(person => hasMissingEntry(person.aliases))) return [];
	return directory.people.flatMap(person => {
		const { id, name, primary, aliases, upn } = person;
		const email = address(primary);
		if (person.organizationId !== current.organizationId || person.visible !== true
			|| person.activeLocalMember !== true || !positive(id) || id === current.userId
			|| !email || !name.trim()) return [];
		const addresses = [email, ...aliases.map(address), address(upn ?? '')].filter(Boolean);
		return [{ target: Object.freeze({ id, name, email }), addresses }];
	});
}

export function searchMembers(current: ChatAccess, directory: Directory, query: string) {
	const term = query.trim().toLowerCase();
	return Object.freeze(candidates(current, directory)
		.filter(({ target, addresses }) => term && (target.name.toLowerCase().includes(term)
			|| addresses.some(email => email.includes(term))))
		.map(({ target }) => target));
}

type Issue = 'unavailable' | 'duplicate' | 'already-present' | 'invalid';

/** Resolve only exact, unambiguous directory addresses. Never submit a valid subset. */
export function reviewChat(current: ChatAccess, directory: Directory, draft: ChatDraft) {
	const key = owner(current);
	if (!key || key !== owner(directory.scope) || key !== owner(draft.scope) || current.member !== true) return null;
	const { action } = draft;
	if (action === 'add' ? !Array.isArray(draft.existing) : 'existing' in draft) return null;
	const issues: Issue[] = [];
	const targets: Participant[] = [];
	let inputs: string[];
	let destination = '';
	if (action === 'external' || action === 'create') {
		if ('entries' in draft || typeof draft.value !== 'string') return null;
		if (action === 'external' && current.external !== true) return null;
		inputs = [draft.value];
		destination = action === 'external' ? address(draft.value) : draft.value.trim();
		if (!destination) issues.push('invalid');
	} else if (action === 'local' || action === 'add') {
		if ('value' in draft || current.directory !== true || !Array.isArray(draft.entries) ||
			hasMissingEntry(draft.entries)) return null;
		inputs = [...draft.entries];
		const people = candidates(current, directory);
		const ambiguous = (match: (typeof people)[number]) => people.some(person =>
			person !== match && (person.target.id === match.target.id || person.addresses.includes(match.target.email)));
		const existing: readonly number[] = draft.action === 'add' ? draft.existing : [];
		if (action === 'add' && !existing.length) issues.push('unavailable');
		for (const id of existing) {
			const matches = people.filter(person => person.target.id === id);
			if (matches.length !== 1 || ambiguous(matches[0]) || targets.some(person => person.id === id)) issues.push('unavailable');
			else targets.push(matches[0].target);
		}
		if (!inputs.length) issues.push('invalid');
		for (const input of inputs) {
			const email = address(input);
			const matches = people.filter(person => person.addresses.includes(email));
			if (matches.length !== 1 || ambiguous(matches[0])) {
				issues.push('unavailable');
				continue;
			}
			const { target } = matches[0];
			if (existing.includes(target.id)) issues.push('already-present');
			else if (targets.some(person => person.id === target.id)) issues.push('duplicate');
			else targets.push(target);
		}
	} else return null;
	return Object.freeze({
		owner: key, action, inputs: Object.freeze(inputs), destination,
		targets: Object.freeze(issues.length ? [] : targets), issues: Object.freeze(issues),
	});
}

type Review = NonNullable<ReturnType<typeof reviewChat>>;
type Channel = Readonly<{ id: number; name: string }>;
type Join = Readonly<{ id: number; token: number; status: 'pending' | 'joined' | 'failed' | 'unknown' }>;
type ChatState = Readonly<{
	owner: string;
	version: number;
	review: Review | null;
	sending: number | null;
	check: number | null;
	alert: 'forbidden' | 'failed' | 'check-result' | null;
	createdId: number | null;
	browse: 'closed' | 'loading' | 'failed' | 'empty' | 'results';
	query: number | null;
	channels: readonly Channel[];
	joins: readonly Join[];
}>;
type ChatEvent = Readonly<{ scope: CollabScope }> & (
	| Readonly<{ type: 'edit'; review: Review }>
	| Readonly<{ type: 'send' | 'browse' | 'close' }>
	| Readonly<{ type: 'sent'; token: number; status: number; channelId?: number }>
	| Readonly<{ type: 'reconciled'; token: number }>
	| Readonly<{ type: 'loaded'; token: number; channels: readonly Channel[] | null }>
	| Readonly<{ type: 'join'; id: number }>
	| Readonly<{ type: 'joined'; token: number; id: number; status: number }>
);

function refused(status: number) {
	return Number.isInteger(status) && status >= 400 && status < 500;
}

function canReview(current: ChatAccess, key: string, review: Review) {
	if (review.owner !== key) return false;
	if (review.action === 'external') return current.external === true;
	return review.action === 'create' || current.directory === true;
}

export function chatStep(current: ChatAccess, previous: ChatState | null, event: ChatEvent): ChatState | null {
	const key = owner(current);
	if (!key || current.member !== true || (previous && previous.owner !== key)) return null;
	if (previous?.review && !canReview(current, key, previous.review)) return null;
	if (key !== owner(event.scope)) return previous;
	if (event.type === 'edit' && !canReview(current, key, event.review)) return null;
	const state: ChatState = previous ?? Object.freeze({
		owner: key, version: 0, review: null, sending: null, check: null, alert: null, createdId: null,
		browse: 'closed', query: null, channels: Object.freeze([]), joins: Object.freeze([]),
	});
	const advance = canIncrement(state.version);
	if (!advance && (event.type === 'send' || event.type === 'browse' || event.type === 'join')) return state;
	const version = advance ? state.version + 1 : state.version;
	switch (event.type) {
		case 'edit':
			return state.sending === null ? Object.freeze({
				...state, review: event.review, createdId: null,
				alert: state.alert === 'check-result' ? state.alert : null,
			}) : state;
		case 'send':
			if (!state.review || state.review.issues.length || state.sending !== null
				|| state.alert === 'check-result') return state;
			return Object.freeze({ ...state, version, sending: version, alert: null });
		case 'sent': {
			if (state.sending === null || state.sending !== event.token || !state.review) return state;
			const success = event.status === (state.review.action === 'create' ? 201 : 200)
				&& event.channelId !== undefined && positive(event.channelId);
			if (success) return Object.freeze({
				...state, sending: null, review: null, createdId: event.channelId ?? null,
			});
			const alert = event.status === 403 ? 'forbidden' : refused(event.status) ? 'failed' : 'check-result';
			if (alert === 'check-result') {
				// Only a confirmed read started after this receipt can release the send lock.
				return Object.freeze({ ...state, version, sending: null, alert, check: advance ? version : null });
			}
			return Object.freeze({ ...state, sending: null, alert });
		}
		case 'reconciled':
			if (state.check === null || state.check !== event.token) return state;
			return Object.freeze({ ...state, check: null, alert: null });
		case 'close':
		case 'browse':
			return Object.freeze({
				...state, version, query: event.type === 'close' ? null : version,
				browse: event.type === 'close' ? 'closed' : 'loading', channels: Object.freeze([]),
			});
		case 'loaded': {
			if (state.query === null || state.query !== event.token) return state;
			const channels = event.channels;
			if (!channels || hasMissingEntry(channels) || channels.some((c, i) => !positive(c.id) || !c.name.trim()
				|| channels.findIndex(other => other.id === c.id) !== i)) {
				return Object.freeze({ ...state, query: null, browse: 'failed' });
			}
			return Object.freeze({
				...state, query: null, browse: channels.length ? 'results' : 'empty',
				channels: Object.freeze(channels.map(({ id, name }) => Object.freeze({ id, name }))),
			});
		}
		case 'join': {
			const prior = state.joins.find(join => join.id === event.id);
			if (!state.channels.some(c => c.id === event.id) || (prior && prior.status !== 'failed')) return state;
			const join = Object.freeze({ id: event.id, token: version, status: 'pending' } as const);
			return Object.freeze({
				...state, version, joins: Object.freeze([...state.joins.filter(j => j !== prior), join]),
			});
		}
		case 'joined': {
			const prior = state.joins.find(j => j.id === event.id && j.token === event.token);
			if (prior?.status !== 'pending') return state;
			const status = event.status === 204 ? 'joined' : refused(event.status) ? 'failed' : 'unknown';
			const result: Join = Object.freeze({ ...prior, status });
			return Object.freeze({ ...state, joins: Object.freeze(state.joins.map(j => j === prior ? result : j)) });
		}
	}
}
