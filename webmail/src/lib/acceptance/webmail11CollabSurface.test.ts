import { describe, expect, it } from 'vitest';
import {
	activateTask, approvalStep, chatStep, confirmTaskDelete, projectTasks, reviewChat,
	searchMembers, taskEditorExit, taskReceipt, taskSuggestion, webmail11CollabSurface,
	type Approval, type ChatAccess, type CollabScope, type DirectoryMember,
} from './webmail11CollabSurface';

const scope: CollabScope = {
	organizationId: 'org-a', accountId: 'account-a', userId: 1, sessionId: 'session-a',
};
const other = { ...scope, accountId: 'account-b' };
const access: ChatAccess = { ...scope, member: true, directory: true, external: true };

function required<T>(value: T | null | undefined): T {
	if (value === null || value === undefined) throw new Error('Expected a synthetic result');
	return value;
}

function expectFrozen(value: unknown) {
	if (typeof value !== 'object' || value === null) return;
	expect(Object.isFrozen(value)).toBe(true);
	for (const child of Object.values(value)) expectFrozen(child);
}

it('leaves live acceptance and rollout open', () => {
	expect(webmail11CollabSurface).toEqual({
		stage: 0, syntheticOnly: true, enabled: false, pending: ['live-server', 'ui', 'e2e'],
	});
	expectFrozen(webmail11CollabSurface);
});

const tasks = {
	scope, read: 'ready',
	rows: [
		{ list: 'personal', id: '1', title: 'Plan', status: 'needs-action', priority: 3 },
		{ list: 'personal', id: '2', title: 'Ship', status: 'completed', priority: 1 },
		{ list: 'assigned', id: '3', title: 'Review', status: 'in-progress', priority: 5 },
		{ list: 'shared:ops', id: '4', title: 'Check', status: 'completed', priority: 2 },
	],
} as const;
const filter = { list: 'personal', view: 'table', status: 'all', search: '' } as const;
const text = (key: string) => key;

describe('T18 task controls', () => {
	it('keeps scope when clearing filters and reserves first use for a verified empty list', () => {
		for (const list of ['personal', 'assigned', 'shared:ops'] as const) {
			const view = required(projectTasks(scope, tasks, { ...filter, list, search: 'missing' }, text));
			expect(view.message).toBe('no-results');
			const cleared = required(projectTasks(scope, tasks, view.clear, text));
			expect(cleared.rows.length).toBeGreaterThan(0);
			expect(cleared.rows.every(row => row.list === list)).toBe(true);
		}
		const assigned = { ...filter, list: 'assigned', status: 'completed' } as const;
		expect(projectTasks(scope, tasks, assigned, text)?.message).toBe('no-results');
		expect(projectTasks(scope, { ...tasks, rows: [] }, filter, text)?.message).toBe('first-task');
		const rows = new Array<typeof tasks.rows[number]>(1);
		expect(projectTasks(scope, { ...tasks, rows }, filter, text)).toMatchObject({ message: 'failed', rows: [] });
		for (const read of ['failed', 'loading'] as const) {
			expect(projectTasks(scope, { ...tasks, read }, filter, text)).toMatchObject({ message: read, rows: [] });
		}
	});

	it('rejects ambiguous task IDs before filtering within the selected list', () => {
		const [plan, ship, assigned] = tasks.rows;
		const selected = { ...filter, search: 'Plan', status: plan.status };
		for (const rows of [[plan, { ...ship, id: plan.id }], [{ ...plan, id: '' }]]) {
			expect(projectTasks(scope, { ...tasks, rows }, selected, text))
				.toMatchObject({ message: 'failed', rows: [] });
		}
		const rows = [plan, { ...assigned, id: plan.id }];
		expect(projectTasks(scope, { ...tasks, rows }, selected, text))
			.toMatchObject({ message: null, rows: [{ id: plan.id, list: plan.list }] });
	});

	it('names each table control, exposes priority and binds delete review to the original task', () => {
		const view = required(projectTasks(scope, tasks, filter, text));
		expectFrozen(view);
		const [first, second] = view.rows;
		expect(view.columns).toEqual(['title', 'status', 'priority', 'actions']);
		expect(first).toMatchObject({ role: 'row', priority: 'priority 3' });
		expect(first.controls.map(c => c.name)).toEqual(['details — Plan', 'complete — Plan', 'edit — Plan', 'delete — Plan']);
		expect(second.controls).toContainEqual({ role: 'checkbox', action: 'reopen', name: 'reopen — Ship' });
		expect(activateTask(scope, second, 'reopen', ' ')?.action).toBe('reopen');
		expect(activateTask(scope, first, 'edit', 'Enter')?.action).toBe('edit');
		const review = required(activateTask(scope, first, 'delete', 'click'));
		expect(review.action).toBe('review-delete');
		expect(confirmTaskDelete(scope, review, false)).toBeNull();
		expect(confirmTaskDelete(scope, review, 'false' as unknown as boolean)).toBeNull();
		expect(confirmTaskDelete(other, review, true)).toBeNull();
		expect(confirmTaskDelete(scope, review, true)).toMatchObject({ list: 'personal', id: '1', action: 'delete' });
	});

	it('limits assigned tasks to table status changes even when the requested view is a board', () => {
		const assigned = { ...tasks.rows[2], status: 'needs-action' } as const;
		const rows = [assigned, { ...assigned, id: '5', status: 'completed' }] as const;
		for (const view of ['table', 'board'] as const) {
			const projected = required(projectTasks(scope, { ...tasks, rows }, { ...filter, list: 'assigned', view }, text));
			expect(projected.view).toBe('table');
			expect(projected.clear.view).toBe('table');
			const [open, done] = projected.rows;
			for (const [row, action] of [[open, 'complete'], [done, 'reopen']] as const) {
				expect(row.role).toBe('row');
				expect(row.controls).toMatchObject([{ action, role: 'checkbox' }]);
				expect(activateTask(scope, row, action, ' ')?.action).toBe(action);
				for (const blocked of ['start', 'edit', 'delete'] as const) {
					expect(activateTask(scope, row, blocked, 'click')).toBeNull();
				}
			}
		}
	});

	it('rejects assigned deletion even with controls or a review copied from a personal task', () => {
		const row = required(projectTasks(scope, tasks, filter, text)).rows[0];
		expect(activateTask(scope, { ...row, list: 'assigned' }, 'delete', 'click')).toBeNull();
		const review = required(activateTask(scope, row, 'delete', 'click'));
		expect(confirmTaskDelete(scope, { ...review, list: 'assigned' }, true)).toBeNull();
	});

	it('consumes one board activation without opening details or accepting repeats', () => {
		const board = required(projectTasks(scope, tasks, { ...filter, view: 'board' }, text));
		const row = board.rows[0];
		expect(row.controls.map(c => c.action)).toEqual(['details', 'start', 'complete']);
		for (const key of ['Enter', ' '] as const) {
			for (const action of ['start', 'complete'] as const) {
				expect(activateTask(scope, row, action, key)).toMatchObject({
					action, stopPropagation: true, preventDefault: true,
				});
				expect(activateTask(scope, row, action, 'repeat')).toBeNull();
			}
		}
		expect(activateTask(scope, row, 'edit', 'Enter')).toBeNull();
		expect(activateTask(scope, row, 'details', 'click')?.action).toBe('details');
	});

	it('closes incomplete suggestions without activating or selecting a choice', () => {
		const choices = ['owner-a'];
		choices.length = 2;
		for (const key of ['ArrowDown', 'Enter'] as const) {
			expect(taskSuggestion(choices, 'owner-a', key)).toEqual({ expanded: false, active: null, selected: null });
		}
	});

	it('cycles suggestions, dismisses before closing and protects dirty task and list editors', () => {
		for (const choices of [['owner-a', 'owner-b'], ['mention-a', 'mention-b']]) {
			const first = taskSuggestion(choices, null, 'ArrowDown');
			expect(first).toMatchObject({ expanded: true, active: choices[0] });
			const last = taskSuggestion(choices, first.active, 'ArrowUp');
			expect(taskSuggestion(choices, last.active, 'Enter').selected).toBe(choices[1]);
			expect(taskSuggestion(choices, last.active, 'Escape')).toEqual({ expanded: false, active: null, selected: null });
		}
		for (const intent of ['escape', 'backdrop', 'close', 'new'] as const) {
			expect(taskEditorExit(true, intent)).toBe('confirm-discard');
			expect(taskEditorExit(false, intent)).toBe('closed');
		}
		expect(taskEditorExit(true, 'keep')).toBe('editing');
		expect(taskEditorExit(true, 'discard')).toBe('closed');
	});

	it('reprojects localized text including a distinct copy receipt', () => {
		const row = required(projectTasks(scope, tasks, filter, text)).rows[0];
		const review = required(activateTask(scope, row, 'delete', 'click'));
		const removal = required(confirmTaskDelete(scope, review, true));
		const receipt = { scope, list: row.list, deletedId: row.id, kind: 'restore', copyId: 'copy' } as const;
		expect(taskReceipt(scope, removal, { ...receipt, copyId: row.id }, text)).toBeNull();
		expect(taskReceipt(scope, removal, { ...receipt, kind: 'failed' as unknown as 'restore' }, text)).toBeNull();
		expect(taskReceipt(scope, removal, { ...receipt, scope: other }, text)).toBeNull();
		expect(taskReceipt(scope, removal, { ...receipt, list: 'assigned' }, text)).toBeNull();
		for (const language of ['zh', 'en']) {
			const translate = (key: string) => `${language}/${key}`;
			const view = projectTasks(scope, tasks, { ...filter, search: 'absent' }, translate);
			expect(view).toMatchObject({
				title: translate('title'), form: translate('form'), statusLabel: translate('all'),
				message: translate('no-results'),
			});
			expect(taskReceipt(scope, removal, { ...receipt, kind: 'delete' }, translate)).toBe(translate('deleted'));
			expect(taskReceipt(scope, removal, receipt, translate)).toBe(translate('restored-copy'));
		}
	});
});

const a: Approval = { id: 'a', label: 'Budget', queue: 'pendingForMe', revision: '2024-06-15' };
const b: Approval = { ...a, id: 'b', label: 'Schedule' };
const own: Approval = { ...a, label: 'My request', queue: 'myRequests' };
const requests = [a, b, own];
type Inbox = NonNullable<ReturnType<typeof approvalStep>>;

function refresh(previous: Inbox | null, rows = requests) {
	const polling = required(approvalStep(scope, previous, { scope, type: 'poll' }));
	return required(approvalStep(scope, polling, {
		scope, type: 'loaded', token: required(polling.poll), requests: rows,
	}));
}

function select(state: Inbox, id: string) {
	return required(approvalStep(scope, state, { scope, type: 'select', id }));
}

function write(state: Inbox, comment: string) {
	return required(approvalStep(scope, state, { scope, type: 'write', target: required(state.selected), comment }));
}

function submit(state: Inbox, decision: 'approve' | 'deny' | 'cancel') {
	return required(approvalStep(scope, state, { scope, type: 'submit', target: required(state.selected), decision }));
}

describe('T21 personal approvals', () => {
	it('consumes the last representable poll without reusing its token', () => {
		const last = refresh({ ...refresh(null), version: Number.MAX_SAFE_INTEGER - 1 });
		expect(last).toMatchObject({ version: Number.MAX_SAFE_INTEGER, poll: null });
		expect(approvalStep(scope, last, { scope, type: 'poll' })).toBe(last);
		const selected = select(last, 'a');
		expect(submit(selected, 'approve')).toBe(selected);
	});

	it('consumes a malformed poll once and preserves the selected draft until a fresh read', () => {
		const selected = write(select(refresh(null), 'a'), 'keep');
		const polling = required(approvalStep(scope, selected, { scope, type: 'poll' }));
		const loaded = { scope, type: 'loaded', token: required(polling.poll), requests: [] } as const;
		for (const malformed of [
			null, new Array<Approval>(1), [a, a], [{ ...a, label: ' ' }], {} as unknown as Approval[],
			[{ ...a, label: null as unknown as string }], [{ ...a, queue: 'unknown' as Approval['queue'] }]
		]) {
			const rejected = required(approvalStep(scope, polling, { ...loaded, requests: malformed }));
			expect(rejected.poll).toBeNull();
			expect(rejected.rows).toBe(selected.rows);
			expect(rejected.selected).toBe(selected.selected);
			expect(approvalStep(scope, rejected, loaded)).toBe(rejected);
			expect(refresh(rejected, []).pendingCount).toBe(0);
		}
	});

	it('isolates drafts across reselection, queues, polls and a reused ID with a new revision', () => {
		const first = write(select(refresh(null), 'a'), 'first');
		const second = write(select(select(first, 'a'), 'b'), 'second');
		expect(approvalStep(scope, second, {
			scope, type: 'write', target: required(first.selected), comment: 'late',
		})).toBe(second);
		const mine = required(approvalStep(scope, second, { scope, type: 'queue', queue: 'myRequests' }));
		const polled = refresh(write(select(mine, 'a'), 'own'));
		expect(polled.rows.map(r => r.comment)).toEqual(['first', 'second', 'own']);
		const replaced = refresh(polled, [a, b, { ...own, revision: '2024-06-16' }]);
		expect(replaced.rows.find(r => r.visible && r.queue === 'myRequests')?.comment).toBe('');
		expect(replaced.selected).toBeNull();
		expectFrozen(replaced);
	});

	it('locks only A, keeps B editable and ignores old polls and duplicate receipts', () => {
		const first = write(select(refresh(null), 'a'), 'agreed');
		const polling = required(approvalStep(scope, first, { scope, type: 'poll' }));
		const sent = submit(polling, 'approve');
		const token = required(sent.rows[0].pending).token;
		expect(submit(sent, 'approve')).toBe(sent);
		const second = write(select(sent, 'b'), 'still typing');
		expect(second.rows[1].pending).toBeNull();
		const receipt = { scope, type: 'receipt', token, outcome: 'applied' } as const;
		const done = required(approvalStep(scope, second, receipt));
		expect(done.selected).toBe(second.selected);
		expect(done.rows[0]).toMatchObject({ label: 'Budget', outcome: 'applied', visible: false, comment: '' });
		expect(done.rows[1]).toMatchObject({ comment: 'still typing', outcome: null, visible: true });
		expect(done.pendingCount).toBe(1);
		expect(approvalStep(scope, done, receipt)).toBe(done);
		expect(approvalStep(scope, done, {
			scope, type: 'loaded', token: required(polling.poll), requests,
		})).toBe(done);
		expect(refresh(done).pendingCount).toBe(1);
	});

	it('matches denial and cancellation to the requested operation and queue', () => {
		const selected = select(refresh(null), 'a');
		expect(approvalStep(scope, selected, { scope, type: 'queue', queue: 'unknown' as Approval['queue'] })).toBe(selected);
		expect(submit(selected, 'unknown' as 'approve')).toBe(selected);
		expect(write(selected, null as unknown as string)).toBe(selected);
		expect(approvalStep(scope, selected, {
			scope, type: 'unknown' as 'submit', target: required(selected.selected), decision: 'approve',
		})).toBe(selected);
		expect(submit(selected, 'deny')).toBe(selected);
		expect(submit(selected, 'cancel')).toBe(selected);
		const denied = submit(write(selected, 'reason'), 'deny');
		const result = required(approvalStep(scope, denied, {
			scope, type: 'receipt', token: required(denied.rows[0].pending).token, outcome: 'denied',
		}));
		expect(result.rows[0]).toMatchObject({ outcome: 'denied', comment: '' });
		const mine = required(approvalStep(scope, result, { scope, type: 'queue', queue: 'myRequests' }));
		const cancelling = submit(select(mine, 'a'), 'cancel');
		const cancelled = required(approvalStep(scope, cancelling, {
			scope, type: 'receipt', token: required(cancelling.rows[2].pending).token, outcome: 'cancelled',
		}));
		expect(cancelled.rows[2]).toMatchObject({ label: 'My request', outcome: 'cancelled', visible: false });
		expect(cancelled.pendingCount).toBe(1);
	});

	it('requires a fresh check before retrying failures, uncertain or mismatched receipts', () => {
		for (const outcome of ['failed', 'unknown', 'denied'] as const) {
			const sent = submit(write(select(refresh(null), 'a'), 'keep'), 'approve');
			const result = required(approvalStep(scope, sent, {
				scope, type: 'receipt', token: required(sent.rows[0].pending).token, outcome,
			}));
			expect(result.rows[0]).toMatchObject({
				checkRequired: true, comment: 'keep', outcome: outcome === 'failed' ? 'failed' : 'unknown',
			});
			expect(submit(result, 'approve')).toBe(result);
			expect(approvalStep(scope, result, {
				scope, type: 'loaded', token: null as unknown as number, requests,
			})).toBe(result);
			expect(submit(refresh(result), 'approve').rows[0].pending).not.toBeNull();
		}
	});

	it('preserves Back and moves focus to a surviving row or the queue tab after poll removal', () => {
		const selected = select(refresh(null), 'a');
		expect(approvalStep(scope, selected, { scope, type: 'back' })).toMatchObject({ focus: 'tab', selected: null });
		expect(refresh(selected, [b])).toMatchObject({ focus: 'row', selected: null, listChanged: true });
		expect(refresh(selected, [])).toMatchObject({ focus: 'tab', selected: null, listChanged: true });
	});
});

const lee: DirectoryMember = {
	id: 2, organizationId: scope.organizationId, name: 'Lee', primary: 'Lee@example.test',
	aliases: ['team@example.test'], upn: 'lee@corp.local', activeLocalMember: true, visible: true,
};
const peer: DirectoryMember = {
	...lee, id: 3, primary: 'peer@example.test', aliases: [], upn: 'peer@corp.local',
};
const directory = {
	scope,
	people: [
		lee, peer,
		{ ...peer, id: 1, primary: 'self@example.test' },
		{ ...peer, id: 4, primary: 'hidden@example.test', visible: false },
		{ ...peer, id: 5, primary: 'away@example.test', organizationId: 'org-b' },
		{ ...peer, id: 6, primary: 'guest@example.test', activeLocalMember: false },
	],
};
const local = { scope, action: 'local', entries: [' TEAM@EXAMPLE.TEST '] } as const;
const channels = [{ id: 10, name: 'General' }, { id: 11, name: 'Design' }];

describe('T22 reviewed conversations', () => {
	it('rejects mixed drafts that could bypass participant review after switching actions', () => {
		const mixed = { ...local, entries: ['missing@example.test'], value: 'peer@remote.test' };
		const add = { ...mixed, action: 'add', existing: [lee.id] } as const;
		const external = { ...mixed, action: 'external' } as const;
		const stale = { ...local, existing: [peer.id] };
		const switched = { scope, action: 'external', value: mixed.value, existing: [peer.id] } as const;
		const incomplete = { ...local, action: 'add', existing: undefined as unknown as number[] } as const;
		const unknown = { ...local, action: 'unknown' as 'local' };
		for (const draft of [mixed, add, external, stale, switched, incomplete, unknown]) {
			expect(reviewChat(access, directory, draft)).toBeNull();
		}
	});

	it('ignores null receipt tokens when no send, reconciliation or channel query is pending', () => {
		const review = required(reviewChat(access, directory, local));
		const edited = required(chatStep(access, null, { scope, type: 'edit', review }));
		const token = null as unknown as number;
		expect(chatStep(access, edited, { scope, type: 'sent', token, status: 200, channelId: 12 })).toBe(edited);
		expect(chatStep(access, edited, { scope, type: 'reconciled', token })).toBe(edited);
		expect(chatStep(access, edited, { scope, type: 'loaded', token, channels })).toBe(edited);
	});

	it('requires complete directory and participant lists before resolving an address', () => {
		const people = [lee];
		people.length = 2;
		expect(reviewChat(access, { scope, people }, local)?.issues).toEqual(['unavailable']);
		expect(reviewChat(access, directory, { ...local, entries: new Array<string>(1) })).toBeNull();
	});

	it('ignores foreign edits while still checking the active review and same-scope edits', () => {
		const review = required(reviewChat(access, directory, local));
		const active = required(chatStep(access, null, { scope, type: 'edit', review }));
		const foreign = required(reviewChat({ ...access, ...other }, { ...directory, scope: other }, {
			...local, scope: other,
		}));
		const edit = { scope: other, type: 'edit', review: foreign } as const;
		expect(chatStep(access, active, edit)).toBe(active);
		expect(chatStep({ ...access, directory: false }, active, edit)).toBeNull();
		expect(chatStep(access, active, { ...edit, scope })).toBeNull();
	});

	it('disambiguates names and resolves aliases and UPNs to one primary address and stable ID', () => {
		const results = searchMembers(access, directory, 'lee');
		expect(results.map(person => person.email)).toEqual(['lee@example.test', peer.primary]);
		expectFrozen(results);
		for (const entry of [' TEAM@EXAMPLE.TEST ', 'Lee@CORP.local', lee.primary]) {
			expect(searchMembers(access, directory, entry)).toEqual([results[0]]);
			const review = required(reviewChat(access, directory, { ...local, entries: [entry] }));
			expect(review.targets).toEqual([{ id: 2, name: 'Lee', email: 'lee@example.test' }]);
			expectFrozen(review);
		}
		const ambiguous = { scope, people: [lee, { ...peer, aliases: ['team@example.test'] }] };
		expect(reviewChat(access, ambiguous, local)?.issues).toEqual(['unavailable']);
	});

	it('blocks a unique address when its member ID identifies two people', () => {
		const conflicting = { scope, people: [lee, { ...peer, id: lee.id }] };
		const review = required(reviewChat(access, conflicting, { ...local, entries: [lee.primary] }));
		expect(review.issues).toEqual(['unavailable']);
		expect(review.targets).toEqual([]);
		const edited = required(chatStep(access, null, { scope, type: 'edit', review }));
		expect(chatStep(access, edited, { scope, type: 'send' })).toBe(edited);
	});

	it('blocks a unique alias or existing ID when the resolved primary address is ambiguous', () => {
		const conflicting = { scope, people: [lee, { ...peer, aliases: [lee.primary.toLowerCase()] }] };
		const add = { scope, action: 'add', existing: [lee.id], entries: [peer.primary] } as const;
		for (const draft of [local, add]) {
			expect(reviewChat(access, conflicting, draft)).toMatchObject({ issues: ['unavailable'], targets: [] });
		}
	});

	it('refuses mixed or restricted selections without exposing the unavailable record', () => {
		for (const entry of ['self', 'hidden', 'away', 'guest', 'missing', '123']) {
			const input = entry === '123' ? entry : entry + '@example.test';
			const review = required(reviewChat(access, directory, { ...local, entries: [lee.primary, input] }));
			expect(review.issues).toEqual(['unavailable']);
			expect(review.targets).toEqual([]);
			const edited = required(chatStep(access, null, { scope, type: 'edit', review }));
			expect(chatStep(access, edited, { scope, type: 'send' })).toBe(edited);
		}
		for (const restricted of [{ ...access, member: false }, { ...access, directory: false }]) {
			expect(searchMembers(restricted, directory, 'Lee')).toEqual([]);
			expect(reviewChat(restricted, directory, local)).toBeNull();
		}
	});

	it('deduplicates by member identity and reviews the entire enlarged conversation', () => {
		expect(reviewChat(access, directory, {
			...local, entries: [lee.primary, 'LEE@corp.local'],
		})?.issues).toEqual(['duplicate']);
		const add = { ...local, action: 'add', existing: [2] } as const;
		expect(reviewChat(access, directory, add)?.issues).toEqual(['already-present']);
		const enlarged = required(reviewChat(access, directory, { ...add, entries: [peer.primary] }));
		expect(enlarged.targets.map(target => target.id)).toEqual([2, 3]);
		expect(enlarged.issues).toEqual([]);
	});

	it('replaces local choices with a single gated external destination', () => {
		const review = required(reviewChat(access, directory, local));
		const edited = chatStep(access, null, { scope, type: 'edit', review });
		expect(chatStep({ ...access, directory: false }, edited, { scope, type: 'send' })).toBeNull();
		const draft = { scope, action: 'external', value: ' Peer@remote.test ' } as const;
		expect(reviewChat({ ...access, external: false }, directory, draft)).toBeNull();
		expect(reviewChat(access, directory, { ...draft, value: 'a@x.test,b@x.test' })?.issues).toEqual(['invalid']);
		const external = required(reviewChat(access, directory, draft));
		const switched = required(chatStep(access, edited, { scope, type: 'edit', review: external }));
		expect(switched.review).toMatchObject({
			action: 'external', targets: [], destination: 'peer@remote.test', inputs: [draft.value],
		});
		expect(chatStep({ ...access, external: false }, switched, { scope, type: 'send' })).toBeNull();
	});

	it('retains editable input on refusal, suppresses duplicate sends and checks exact receipts', () => {
		for (const draft of [
			local,
			{ ...local, action: 'add', existing: [3] },
			{ scope, action: 'create', value: 'Operations' },
			{ scope, action: 'external', value: 'peer@remote.test' },
		] as const) {
			const review = required(reviewChat(access, directory, draft));
			const edited = chatStep(access, null, { scope, type: 'edit', review });
			const sent = required(chatStep(access, edited, { scope, type: 'send' }));
			const token = required(sent.sending);
			expect(chatStep(access, sent, { scope, type: 'send' })).toBe(sent);
			const refused = required(chatStep(access, sent, { scope, type: 'sent', token, status: 403 }));
			expect(refused).toMatchObject({ review, alert: 'forbidden', sending: null });
			const retry = required(chatStep(access, refused, { scope, type: 'send' }));
			const result = {
				scope, type: 'sent', token: required(retry.sending), status: draft.action === 'create' ? 201 : 200,
			} as const;
			expect(chatStep(access, retry, { ...result, token, channelId: 12 })).toBe(retry);
			const uncertain = required(chatStep(access, retry, result));
			expect(uncertain.alert).toBe('check-result');
			expect(chatStep(access, uncertain, { scope, type: 'send' })).toBe(uncertain);
			const changed = required(chatStep(access, uncertain, { scope, type: 'edit', review }));
			expect(changed.alert).toBe('check-result');
			expect(chatStep(access, changed, { scope, type: 'send' })).toBe(changed);
			expect(chatStep(access, retry, { ...result, channelId: 12 })).toMatchObject({ createdId: 12, review: null });
			expectFrozen(retry);
		}
	});

	it('requires a fresh check after a fractional 4xx even if the reviewed recipient changes', () => {
		const review = required(reviewChat(access, directory, local));
		const edited = chatStep(access, null, { scope, type: 'edit', review });
		const sent = required(chatStep(access, edited, { scope, type: 'send' }));
		const token = required(sent.sending);
		const result = required(chatStep(access, sent, { scope, type: 'sent', token, status: 403.5 }));
		expect(result.alert).toBe('check-result');
		const revised = required(reviewChat(access, directory, { ...local, entries: [peer.primary] }));
		const changed = required(chatStep(access, result, { scope, type: 'edit', review: revised }));
		expect(changed.review).toBe(revised);
		expect(changed.alert).toBe('check-result');
		expect(chatStep(access, changed, { scope, type: 'send' })).toBe(changed);
		const checked = { scope, type: 'reconciled', token: required(result.check) } as const;
		expect(checked.token).toBeGreaterThan(token);
		expect(chatStep(access, changed, { ...checked, token })).toBe(changed);
		expect(chatStep(access, changed, { ...checked, scope: other })).toBe(changed);
		const reconciled = required(chatStep(access, changed, checked));
		expect(reconciled).toMatchObject({ check: null, alert: null });
		expect(required(chatStep(access, reconciled, { scope, type: 'send' })).sending).not.toBeNull();
	});
});

describe('T22 channel browser', () => {
	it('discards previous results on reopen, distinguishes error from empty and ignores late reads', () => {
		const first = required(chatStep(access, null, { scope, type: 'browse' }));
		const loaded = { scope, type: 'loaded', token: required(first.query), channels } as const;
		const incomplete = new Array<typeof channels[number]>(1);
		expect(chatStep(access, first, { ...loaded, channels: incomplete })?.browse).toBe('failed');
		expect(chatStep(access, first, { ...loaded, channels: [...incomplete] })?.browse).toBe('failed');
		const results = required(chatStep(access, first, loaded));
		const last = { ...results, version: Number.MAX_SAFE_INTEGER };
		expect(chatStep(access, last, { scope, type: 'browse' })).toBe(last);
		expect(chatStep(access, last, { scope, type: 'join', id: channels[0].id })).toBe(last);
		expect(results.browse).toBe('results');
		const closed = chatStep(access, results, { scope, type: 'close' });
		const next = required(chatStep(access, closed, { scope, type: 'browse' }));
		expect(next).toMatchObject({ channels: [], browse: 'loading' });
		expect(chatStep(access, next, loaded)).toBe(next);
		const failed = required(chatStep(access, next, { ...loaded, token: required(next.query), channels: null }));
		expect(failed.browse).toBe('failed');
		const retry = required(chatStep(access, failed, { scope, type: 'browse' }));
		expect(chatStep(access, retry, { ...loaded, token: required(retry.query), channels: [] })?.browse).toBe('empty');
	});

	it('keeps one pending join per channel across close and retry and accepts only a matching 204', () => {
		const first = required(chatStep(access, null, { scope, type: 'browse' }));
		const results = chatStep(access, first, { scope, type: 'loaded', token: required(first.query), channels });
		const join = { scope, type: 'join', id: 10 } as const;
		const pending = required(chatStep(access, results, join));
		expect(pending.joins).toMatchObject([{ id: 10, status: 'pending' }]);
		expect(chatStep(access, pending, join)).toBe(pending);
		const both = required(chatStep(access, pending, { ...join, id: 11 }));
		const closed = chatStep(access, both, { scope, type: 'close' });
		const next = required(chatStep(access, closed, { scope, type: 'browse' }));
		const reopened = required(chatStep(access, next, { scope, type: 'loaded', token: required(next.query), channels }));
		expect(chatStep(access, reopened, join)).toBe(reopened);
		const receipt = { scope, type: 'joined', id: 10, token: pending.joins[0].token, status: 204 } as const;
		expect(chatStep(access, reopened, { ...receipt, id: 11 })).toBe(reopened);
		const uncertain = required(chatStep(access, reopened, { ...receipt, status: 400.5 }));
		expect(uncertain.joins[0].status).toBe('unknown');
		expect(chatStep(access, uncertain, join)).toBe(uncertain);
		const failed = required(chatStep(access, reopened, { ...receipt, status: 403 }));
		expect(failed.joins.map(j => j.status)).toEqual(['failed', 'pending']);
		const retry = required(chatStep(access, failed, join));
		expect(chatStep(access, retry, receipt)).toBe(retry);
		const token = required(retry.joins.find(j => j.id === 10)).token;
		expect(chatStep(access, retry, { ...receipt, token, status: 200 })?.joins[1].status).toBe('unknown');
		const done = required(chatStep(access, retry, { ...receipt, token }));
		expect(done.joins.map(j => j.status)).toEqual(['pending', 'joined']);
		expect(chatStep(access, done, join)).toBe(done);
		expectFrozen(done);
	});
});

it('fails closed across accounts, organizations, users and replacement sessions despite identical IDs and aliases', () => {
	const selected = write(select(refresh(null), 'a'), 'private');
	const sent = submit(selected, 'approve');
	const token = required(sent.rows[0].pending).token;
	const review = required(reviewChat(access, directory, local));
	const edited = chatStep(access, null, { scope, type: 'edit', review });
	const sending = required(chatStep(access, edited, { scope, type: 'send' }));
	const row = required(projectTasks(scope, tasks, filter, text)).rows[0];
	for (const foreign of [
		other, { ...scope, organizationId: 'org-b' }, { ...scope, sessionId: 'session-b' },
		{ ...scope, userId: 9 }, { ...scope, accountId: '' }, { ...scope, sessionId: ' ' },
	]) {
		const switched = { ...access, ...foreign };
		expect(projectTasks(foreign, tasks, filter, text)).toBeNull();
		expect(activateTask(foreign, row, 'edit', 'Enter')).toBeNull();
		expect(approvalStep(foreign, sent, { scope: foreign, type: 'poll' })).toBeNull();
		expect(approvalStep(scope, sent, { scope: foreign, type: 'receipt', token, outcome: 'applied' })).toBe(sent);
		expect(searchMembers(switched, directory, 'Lee')).toEqual([]);
		expect(reviewChat(switched, directory, local)).toBeNull();
		expect(reviewChat(access, directory, { ...local, scope: foreign })).toBeNull();
		expect(chatStep(switched, sending, { scope: foreign, type: 'send' })).toBeNull();
		expect(chatStep(access, sending, {
			scope: foreign, type: 'sent', status: 200, token: required(sending.sending), channelId: 10,
		})).toBe(sending);
	}
});
