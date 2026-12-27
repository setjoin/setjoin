import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, screen, within } from '@testing-library/svelte/svelte5';
import {
	confirmDirectoryChange, reviewDirectoryChange, type DirectoryOperator
} from '$lib/acceptance/webmail18DirectoryAdmin';
import { transitionInput, transitionReview, type Preview } from '$lib/acceptance/webmail20IdentitySources';
import type { AdminUser, IdentityTransitionPreview, IdentityUpgradeStatus } from '$lib/admin/client';
import { renderAsUser, resetStores, stubFetchRoutes } from '$lib/test-utils';
import Users from './(mail)/users/+page.svelte';
import Simulate from './(identity)/conditional-access/simulate/+page.svelte';
import Transitions from './(identity)/identity/transitions/+page.svelte';

const actor = { email: 'operator@example.test', isAdmin: true };

function session(...permissions: string[]) {
	return {
		capabilities: {
			'urn:setjoin:params:jmap:mail': { admin: { consoles: ['mail', 'auth'], permissions } }
		}
	};
}

function writes(requests: ReturnType<typeof stubFetchRoutes>) {
	return requests.mock.calls.filter(([, init]) => (init?.method ?? 'GET') !== 'GET');
}

beforeEach(resetStores);
afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
	resetStores();
});

describe('Directory privileges (#908)', () => {
	const target: AdminUser = {
		id: 42, email: 'alex@example.test', displayName: 'Alex', enabled: true,
		isLocalAdmin: false, manageable: true, isSelf: false, createdAt: '2026-01-01T00:00:00Z'
	};

	async function openGrant() {
		const requests = stubFetchRoutes([
			['/api/admin/users?', [target, {
				...target, id: 43, email: 'sam@example.org', displayName: 'Sam', manageable: false
			}]],
			['/api/admin/departments/tree', []],
			['/api/admin/mailboxes/retained', []],
			['/api/admin/users/42', Response.json({ detail: 'Outside delegated scope' }, { status: 403 })]
		]);
		await renderAsUser(Users, {}, actor, session('users.read', 'users.suspend'));
		const toggle = await screen.findByRole('switch', { name: 'Local administrator access for alex@example.test' });
		expect(screen.getByRole('switch', { name: 'Local administrator access for sam@example.org' })).toBeDisabled();
		await fireEvent.click(toggle);
		const dialog = await screen.findByRole('dialog', { name: 'Grant local administrator access' });
		expect(dialog).toHaveTextContent(target.email);
		expect(toggle).not.toBeChecked();
		expect(writes(requests)).toHaveLength(0);
		return { requests, toggle, dialog };
	}

	it('blocks a reviewed role edit when the delegated domain is withdrawn before confirmation', () => {
		const operator: DirectoryOperator = {
			tenantId: 1, actorId: 8, session: 'session-8', gate: 'available',
			permissions: ['roles.manage', 'users.read', 'users.create'],
			domains: [{ tenantId: 1, id: 3, permissions: ['users.read', 'users.create'] }]
		};
		const change = {
			action: 'edit-role', tenantId: 1, id: 7, name: 'Support', builtin: false, affectsActor: false,
			domain: 3, proposedDomain: 3, before: ['users.read'], after: ['users.read', 'users.create']
		} as const;
		const reviewed = reviewDirectoryChange(operator, change);
		if (reviewed.state !== 'review') throw new Error('Expected an in-scope role review');
		const decision = { state: 'confirm', reviewed, reasonRef: 'ticket-908', requestRef: 'edit-7' } as const;
		expect(confirmDirectoryChange(operator, change, decision).state).toBe('confirmed');
		expect(confirmDirectoryChange({ ...operator, domains: [] }, change, decision).state).toBe('blocked');
	});

	it('cancels a grant without changing the switch or sending an update', async () => {
		const { requests, toggle, dialog } = await openGrant();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
		expect(dialog).not.toBeInTheDocument();
		expect(toggle).not.toBeChecked();
		expect(writes(requests)).toHaveLength(0);
	});

	it('keeps the committed privilege when the server denies the selected account', async () => {
		const { requests, toggle, dialog } = await openGrant();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Grant administrator access' }));
		expect(await within(dialog).findByRole('alert')).toHaveTextContent('Admin access required');
		expect(writes(requests)).toEqual([['/api/admin/users/42', expect.objectContaining({
			method: 'PUT', body: JSON.stringify({ isLocalAdmin: true })
		})]]);
		expect(toggle).not.toBeChecked();
	});
});

it('simulates a report-only block without sending a live policy change (#909)', async () => {
	const requests = stubFetchRoutes([['/api/admin/conditional-access/simulate', {
		matched_policy: null, decision: 'applied',
		evaluated: [{ policy_id: 7, name: 'Travel review', priority: 1, scope: 'user', outcome: 'would_block' }]
	}]]);
	await renderAsUser(Simulate, {}, actor);
	await fireEvent.input(screen.getByLabelText('User ID (numeric)'), { target: { value: '42' } });
	await fireEvent.click(screen.getByTestId('run-btn'));
	expect(await screen.findByTestId('report-only-name')).toHaveTextContent('Travel review');
	expect(screen.getByTestId('report-only-outcome')).toHaveTextContent('Would block');
	expect(screen.queryByTestId('decision-badge')).not.toBeInTheDocument();
	expect(requests.mock.calls).toEqual([['/api/admin/conditional-access/simulate', expect.objectContaining({
		method: 'POST', body: JSON.stringify({ user_id: 42 })
	})]]);
});

describe('Identity transition previews (#910)', () => {
	const endpoint = '/api/admin/identity/v2/transitions/preview';
	const status: IdentityUpgradeStatus = {
		schemaVersion: 2, masterEnabled: true, normalizedReadsEnabled: true, transitionsEnabled: true,
		sources: { total: 1, shadow: 0, canary: 0, normalized: 1, cohortMembers: 0 },
		blockers: { criticalDivergences: 0, pendingCandidates: 0, pendingEffects: 0 }
	};

	async function runPreview(response: IdentityTransitionPreview | Response) {
		const requests = stubFetchRoutes([
			['/api/admin/identity/v2/upgrade/status', status],
			[endpoint, response],
			['/api/admin/identity/v2/transitions', { items: [] }]
		]);
		await renderAsUser(Transitions, {}, actor, session('identity.write'));
		const person = await screen.findByLabelText('Person ID for new preview');
		await fireEvent.input(person, { target: { value: '42' } });
		await fireEvent.input(screen.getByLabelText('Audited reason'), { target: { value: 'Directory migration' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Preview' }));
		return { requests, person };
	}

	it('invalidates a reviewed preview even if the operator restores the original person ID', async () => {
		const { requests, person } = await runPreview({
			preview: { personId: '42', type: 'directory_to_local' },
			transitionId: '17', state: 'previewed', transitionGeneration: '2', previewDigest: 'digest-17',
			previewExpiresAt: '2099-01-01T00:00:00Z', protected: false, recoveryReady: true,
			sourceGeneration: '3', linkGeneration: '4', lifecycleGeneration: '5', replayed: false
		});
		expect(await screen.findByRole('button', { name: 'Authorize exact preview' })).toBeEnabled();
		expect(screen.getByText('digest-17')).toBeInTheDocument();
		await fireEvent.input(person, { target: { value: '43' } });
		await fireEvent.input(person, { target: { value: '42' } });
		expect(screen.queryByText('digest-17')).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Authorize exact preview' })).not.toBeInTheDocument();
		expect(writes(requests)).toEqual([[endpoint, expect.objectContaining({ method: 'POST' })]]);
	});

	it('rejects a changed preview digest on recheck after successful verification', () => {
		const person = {
			userId: '42', sourceKey: 'west', displayName: 'Alex',
			email: 'alex@example.test', upn: 'alex@example.test'
		};
		const request = transitionInput([person], person.userId, 'Directory migration');
		if (!request) throw new Error('Expected a source-owned person');
		const now = Date.parse('2026-01-01T10:00:00Z');
		const target = {
			transitionId: '17', transitionGeneration: '2', state: 'previewed', previewDigest: 'a'.repeat(64)
		} as const;
		const preview: Preview = {
			...target, request, targetLinkId: null, impact: 'Move to local management',
			previewExpiresAt: '2026-01-01T10:15:00Z'
		};
		const live = { ...target, personId: person.userId };
		const handoff = {
			preview, live, completed: true, invalidated: false, consumed: false, replayed: false,
			expiresAt: '2026-01-01T10:05:00Z'
		};
		expect(transitionReview(request, preview, handoff, true, now)).toBe('reviewed');
		expect(transitionReview(request, preview, {
			...handoff, live: { ...live, previewDigest: 'b'.repeat(64) }
		}, true, now)).toBe('recheck-failed');
	});

	it('surfaces BZ234 for a person without source ownership and offers no authorization', async () => {
		const { requests } = await runPreview(Response.json({
			code: 'BZ234', detail: 'Person is not source-owned', retryable: false
		}, { status: 409 }));
		expect(await screen.findByRole('alert')).toHaveTextContent('BZ234');
		expect(screen.queryByRole('button', { name: 'Authorize exact preview' })).not.toBeInTheDocument();
		expect(writes(requests)).toEqual([[endpoint, expect.objectContaining({ method: 'POST' })]]);
	});
});
