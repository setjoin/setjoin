import { describe, expect, it } from 'vitest';
import {
	planAppAction,
	type AppAccessSnapshot,
	type AppAction,
	type AppBinding,
	type AppGrant,
	type AppManifest,
} from './appsBotsAccess';

const tab = { surface: 'tab', exit: 'close-tab', actions: ['open', 'read', 'write'] } as const;
const bot = {
	surface: 'bot', exit: 'remove-bot', actions: ['open', 'read', 'post', 'subscribe', 'deliver'],
} as const;
const meeting = {
	surface: 'meeting-extension', exit: 'leave-extension', actions: ['open', 'read', 'write'],
} as const;
const manifest: AppManifest = {
	source: 'self-hosted', organizationId: 7, appId: 'agenda', revision: 3, entries: [tab, bot, meeting],
};
const user = { organizationId: 7, userId: 11, resourceId: 42, surface: bot.surface } as const;
const binding: AppBinding = { ...user, appId: manifest.appId, generation: 5 };
const grant: AppGrant = {
	...binding, ...bot, manifestRevision: manifest.revision, status: 'approved',
};
const current: AppAccessSnapshot = {
	spDApproved: true, manifest, adminGrant: grant,
	currentUser: { ...user, actions: bot.actions }, subscription: null,
};

function plan(action: AppAction, changes: Partial<AppAccessSnapshot> = {}) {
	return planAppAction({ ...binding, action }, { ...current, ...changes });
}

describe('G20 synthetic collaboration app access', () => {
	it('requires independent SP-D and per-app approval even with all user permissions', () => {
		const { adminGrant, currentUser, subscription } = current;
		expect(planAppAction({ ...binding, action: 'open' }, {
			manifest, adminGrant, currentUser, subscription,
		})).toMatchObject({ reason: 'sp-d-required' });
		expect(plan('read', { spDApproved: false })).toMatchObject({ reason: 'sp-d-required' });
		expect(plan('read', { adminGrant: null })).toMatchObject({ reason: 'approval-required' });
		expect(plan('open', { adminGrant: { ...grant, status: 'pending' } }))
			.toMatchObject({ reason: 'approval-required' });
	});

	it('rejects public sources, ambiguous entries, wildcards and malformed capabilities', () => {
		expect(plan('open', { manifest: null })).toMatchObject({ reason: 'invalid-manifest' });
		for (const change of [
			{ source: 'marketplace' }, { appId: '*' }, { appId: 'agenda\nadmin' }, { organizationId: 0 },
			{ entries: [] }, { entries: [bot, bot] }, { entries: [{ ...bot, exit: 'close-tab' }] },
			{ entries: [{ ...bot, surface: 'constructor' }] }, { entries: [{ ...bot, actions: [] }] },
			{ entries: [{ ...bot, actions: ['read', 'read'] }] },
			{ entries: [{ ...bot, actions: ['read', '*'] }] },
			{ entries: [bot, { ...meeting, actions: ['post'] }] },
		]) {
			const invalid = { ...manifest, ...change } as unknown as AppManifest;
			expect(plan('read', { manifest: invalid })).toMatchObject({ reason: 'invalid-manifest' });
		}
	});

	it('binds the approved entry and exit to one manifest revision', () => {
		for (const entry of [tab, meeting]) {
			const { surface, exit, actions } = entry;
			const snapshot = {
				...current, adminGrant: { ...grant, ...entry }, currentUser: { ...user, surface, actions },
			};
			for (const action of actions) {
				expect(planAppAction({ ...binding, surface, action }, snapshot))
					.toMatchObject({ kind: 'ready', action, exit, source: { surface, appId: 'agenda' } });
			}
			expect(planAppAction({ ...binding, surface, action: 'post' }, snapshot))
				.toMatchObject({ reason: 'permission-denied' });
		}
		expect(plan('open', { adminGrant: { ...grant, exit: 'close-tab' } }))
			.toMatchObject({ reason: 'permission-denied' });
		expect(plan('open', { manifest: { ...manifest, revision: 4 } }))
			.toMatchObject({ reason: 'stale-grant' });
	});

	it('checks the app, organization, user, surface and resource on reads and writes', () => {
		for (const action of ['read', 'post'] as const) {
			for (const change of [
				{ organizationId: 8 }, { userId: 12 }, { resourceId: 43 }, { surface: tab.surface },
			] as const) {
				expect(planAppAction({ ...binding, action, ...change }, current))
					.toMatchObject({ reason: 'scope-mismatch' });
				expect(plan(action, { currentUser: { ...current.currentUser, ...change } }))
					.toMatchObject({ reason: 'scope-mismatch' });
			}
			expect(planAppAction({ ...binding, action, appId: 'other' }, current))
				.toMatchObject({ reason: 'scope-mismatch' });
			expect(plan(action, { manifest: { ...manifest, organizationId: 8 } }))
				.toMatchObject({ reason: 'scope-mismatch' });
		}
	});

	it('rejects organization-wide or anonymous grants even when all scopes agree', () => {
		for (const scope of [{ resourceId: 0 }, { userId: 0 }, { userId: Number.POSITIVE_INFINITY }]) {
			expect(planAppAction({ ...binding, ...scope, action: 'read' }, {
				...current,
				adminGrant: { ...grant, ...scope },
				currentUser: { ...current.currentUser, ...scope },
			})).toMatchObject({ reason: 'scope-mismatch' });
		}
	});

	it('intersects manifest, administrator and current user permissions without implied actions', () => {
		const readOnly = { actions: ['read'] } as const;
		expect(plan('read', { adminGrant: { ...grant, ...readOnly } })).toMatchObject({ kind: 'ready' });
		expect(plan('post', { adminGrant: { ...grant, ...readOnly } }))
			.toMatchObject({ reason: 'permission-denied' });
		expect(plan('post', { currentUser: { ...user, ...readOnly } }))
			.toMatchObject({ reason: 'permission-denied' });
		expect(plan('post', { manifest: { ...manifest, entries: [{ ...bot, ...readOnly }] } }))
			.toMatchObject({ reason: 'permission-denied' });
		expect(plan('subscribe', { adminGrant: { ...grant, actions: ['subscribe'] } }))
			.toMatchObject({ reason: 'permission-denied' });
	});

	it('attributes speech to the approved bot and never copies a claimed speaker', () => {
		const request = { ...binding, action: 'post', source: { surface: 'user', userId: 11 } } as const;
		const result = planAppAction(request, current);
		if (result.kind !== 'ready') throw new Error('Expected an attributed bot post');
		expect(result.source).toEqual({ surface: 'bot', appId: 'agenda' });
		expect(result.binding).toEqual(binding);
		expect(Object.isFrozen(result)).toBe(true);
		expect(Object.isFrozen(result.source)).toBe(true);
		expect(Object.isFrozen(result.binding)).toBe(true);
	});

	it('requires a matching subscription and checks read, subscribe and deliver again at dispatch', () => {
		const { subscription } = plan('subscribe');
		expect(subscription).toEqual(binding);
		expect(Object.isFrozen(subscription)).toBe(true);
		expect(plan('deliver', { subscription })).toMatchObject({ kind: 'ready', subscription: binding });
		for (const invalid of [null, { ...binding, userId: 12 }, { ...binding, appId: 'other' }]) {
			expect(plan('deliver', { subscription: invalid })).toMatchObject({ reason: 'no-subscription' });
		}
		for (const removed of ['read', 'subscribe', 'deliver']) {
			const actions = bot.actions.filter(action => action !== removed);
			expect(plan('deliver', { subscription, currentUser: { ...user, actions } }))
				.toEqual({ kind: 'blocked', reason: 'permission-denied', subscription: null });
		}
	});

	it('drops subscriptions and blocks queued work on denial, revocation, exit or SP-D withdrawal', () => {
		const { subscription } = plan('subscribe');
		for (const action of bot.actions) {
			for (const status of ['denied', 'revoked', 'exited'] as const) {
				const result = plan(action, { subscription, adminGrant: { ...grant, status } });
				expect(result).toEqual({ kind: 'blocked', reason: status, subscription: null });
				expect(Object.isFrozen(result)).toBe(true);
			}
			expect(plan(action, { subscription, spDApproved: false }))
				.toEqual({ kind: 'blocked', reason: 'sp-d-required', subscription: null });
		}
	});

	it('does not resume an old subscription or queued delivery after reapproval', () => {
		const renewed = { ...current, adminGrant: { ...grant, generation: 6 }, subscription: binding };
		expect(plan('deliver', renewed)).toMatchObject({ reason: 'stale-grant' });
		expect(planAppAction({ ...binding, generation: 6, action: 'deliver' }, renewed))
			.toMatchObject({ reason: 'no-subscription' });
	});
});
