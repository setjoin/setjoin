import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, screen, waitFor } from '@testing-library/svelte/svelte5';
import { settled } from 'svelte';
import { get } from 'svelte/store';
import { renderAsUser, resetStores, stubFetchRoutes } from '$lib/test-utils';
import { assignedTasks, loadActiveView, reset, setActiveView } from '$lib/stores/taskLists';
import { approvalsCount } from '$lib/stores/approvals.svelte';
import { sessionResolved } from '$lib/stores/session';
import type { AssignedTask } from '$lib/types/jmap';
import type { ApprovalRequest } from '$lib/types/approvals';
import TasksApp from './TasksApp.svelte';
import ApprovalsApp from './ApprovalsApp.svelte';

const email = 'reviewer@example.org';

beforeEach(() => {
	resetStores();
	reset();
	approvalsCount.reset();
});

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
	sessionResolved.set(false);
	reset();
	resetStores();
	approvalsCount.reset();
});

describe('Assigned task status', () => {
	const original: AssignedTask = {
		id: '41', title: 'Review proposal', status: 'needs-action', priority: 1,
		listId: null, listName: null, ownerName: 'Owner', ownerEmail: 'owner@example.org',
	};

	async function startEdit() {
		const reply = Promise.withResolvers<Response>();
		const writes: unknown[] = [];
		let row = original;
		stubFetchRoutes([
			['/.well-known/jmap', {
				apiUrl: '/jmap', username: email, accounts: { a1: { name: email } },
				primaryAccounts: { 'urn:ietf:params:jmap:mail': 'a1' },
			}],
			[/\/jmap$/, (_url: string, init: RequestInit) => {
				const { methodCalls } = JSON.parse(String(init.body));
				const [[method, , id]] = methodCalls;
				if (method === 'TaskAssigned/setStatus') {
					writes.push(...methodCalls);
					return reply.promise;
				}
				const reads: Record<string, unknown> = {
					'TaskList/get': { lists: [] },
					'Task/query': { ids: [], total: 0, position: 0 },
					'Task/get': { list: [], state: '1' },
					'TaskAssigned/get': { list: [row] },
				};
				if (!(method in reads)) throw new Error(`Unexpected task method ${method}`);
				return Response.json({ methodResponses: [[method, reads[method], id]] });
			}],
		]);
		await renderAsUser(TasksApp, {}, { email });
		setActiveView({ kind: 'assigned' });
		const control = await screen.findByLabelText('Assigned to me: Review proposal');
		await fireEvent.change(control, { target: { value: 'completed' } });
		await waitFor(() => expect(writes).toEqual([
			['TaskAssigned/setStatus', { taskId: original.id, status: 'completed' }, '0'],
		]));
		expect(get(assignedTasks)).toEqual([{ ...original, status: 'completed' }]);
		return {
			control, reply, writes,
			async refresh(next: AssignedTask) {
				row = next;
				await loadActiveView();
			},
		};
	}

	it('keeps a newer server revision when an older status edit conflicts', async () => {
		const { refresh, reply, writes } = await startEdit();
		const latest: AssignedTask = { ...original, title: 'Revised proposal', status: 'in-progress' };
		await refresh(latest);
		reply.resolve(Response.json({ methodResponses: [['error', { type: 'stateMismatch' }, '0']] }));
		await screen.findByRole('alert');
		expect(get(assignedTasks)).toEqual([latest]);
		expect(screen.getByLabelText('Assigned to me: Revised proposal')).toHaveValue('in-progress');
		expect(writes).toHaveLength(1);
	});

	it.each([
		['forbidden', 'error', { type: 'forbidden' }],
		['wrong task', 'TaskAssigned/setStatus', { id: '42', status: 'completed' }],
		['wrong status', 'TaskAssigned/setStatus', { id: '41', status: 'in-progress' }],
	])('rolls back an unconfirmed edit (%s)', async (_reason, method, result) => {
		const { control, reply, writes } = await startEdit();
		reply.resolve(Response.json({ methodResponses: [[method, result, '0']] }));
		expect(await screen.findByRole('alert')).toHaveTextContent(original.title);
		expect(get(assignedTasks)).toEqual([original]);
		expect(control).toHaveValue(original.status);
		expect(writes).toHaveLength(1);
	});
});

describe('Guest invitation approvals', () => {
	const invitation: ApprovalRequest = {
		id: 71, consumerType: 'guest.invite', requesterUserId: 19, subject: 'Invite reviewer',
		status: 'pending', approverKind: 'user', approverRef: 44,
		createdAt: new Date().toISOString(), expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
		payload: { requester_name: 'Taylor', invited_email: 'invitee@example.org' },
	};

	async function openQueue(accountType: 'guest' | 'member', isGuest: boolean) {
		sessionResolved.set(true);
		await renderAsUser(ApprovalsApp, {}, { email, userId: 44, accountType }, {
			username: email, isGuest, effectiveCapabilities: { apps: { approvals: true }, features: {} },
		});
		await settled();
	}

	it.each([
		['guest', false],
		['member', true],
	] as const)('blocks queue reads for account %s with isGuest=%s despite the grant', async (actor, guest) => {
		const requests = stubFetchRoutes([[/\/api\/me\/approvals$/, { pendingForMe: [invitation], myRequests: [] }]]);
		await openQueue(actor, guest);
		expect(requests).not.toHaveBeenCalled();
		expect(screen.queryByRole('option')).toBeNull();
		expect(approvalsCount.count).toBe(0);
	});

	it('excludes self-invites and preserves the pending invitation and draft on refusal', async () => {
		const decision = Promise.withResolvers<Response>();
		const self = {
			...invitation, id: 72, requesterUserId: 44,
			payload: { invited_email: 'private@example.org' },
		};
		const requests = stubFetchRoutes([
			[/\/api\/me\/approvals$/, { pendingForMe: [self, invitation], myRequests: [] }],
			[/\/api\/me\/approvals\/71\/decide$/, () => decision.promise],
		]);
		await openQueue('member', false);
		await fireEvent.click(await screen.findByRole('option', { name: /invitee@example.org/ }));
		expect(screen.queryByText('private@example.org')).toBeNull();
		await fireEvent.input(screen.getByLabelText('Comment'), { target: { value: 'Reviewed scope' } });
		await fireEvent.click(screen.getByRole('button', { name: /^Approve:/ }));
		await waitFor(() => expect(requests).toHaveBeenCalledTimes(2));
		expect(requests.mock.calls[1][1]?.method).toBe('POST');
		expect(screen.getByRole('option', { selected: true })).toHaveTextContent('Pending');
		expect(approvalsCount.count).toBe(1);

		decision.resolve(Response.json({ code: 'BZ107' }, { status: 403 }));
		expect(await screen.findByRole('alert')).toHaveTextContent('You are not authorized');
		expect(screen.getByRole('option', { selected: true })).toHaveTextContent('Pending');
		expect(screen.getByLabelText('Comment')).toHaveValue('Reviewed scope');
		expect(screen.queryByText('Request approved')).toBeNull();
		expect(approvalsCount.count).toBe(1);
		expect(requests).toHaveBeenCalledTimes(2);
	});
});
