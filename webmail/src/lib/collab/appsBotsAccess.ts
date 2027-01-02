// G20 Stage 0. Synthetic observations only. No installation, I/O or live authority.
import { SvelteSet } from 'svelte/reactivity';

const surfaces = {
	tab: { exit: 'close-tab', actions: ['open', 'read', 'write'] },
	bot: { exit: 'remove-bot', actions: ['open', 'read', 'post', 'subscribe', 'deliver'] },
	'meeting-extension': { exit: 'leave-extension', actions: ['open', 'read', 'write'] },
} as const;

type Policies = typeof surfaces;
type Surface = keyof Policies;
export type AppAction = Policies[Surface]['actions'][number];

type AppEntry = {
	readonly [S in Surface]: {
		readonly surface: S;
		readonly exit: Policies[S]['exit'];
		readonly actions: ReadonlyArray<Policies[S]['actions'][number]>;
	};
}[Surface];

export interface AppManifest {
	readonly source: 'self-hosted';
	readonly organizationId: number;
	readonly appId: string;
	readonly revision: number;
	readonly entries: readonly AppEntry[];
}

interface UserScope {
	readonly organizationId: number;
	readonly userId: number;
	readonly surface: Surface;
	/** One tab, conversation or meeting, never the whole organization. */
	readonly resourceId: number;
}

export interface AppBinding extends UserScope {
	readonly appId: string;
	/** Replaced on every new approval, including reinstallation. */
	readonly generation: number;
}

export interface AppGrant extends AppBinding {
	readonly manifestRevision: number;
	readonly exit: AppEntry['exit'];
	readonly actions: readonly AppAction[];
	readonly status: 'pending' | 'approved' | 'denied' | 'revoked' | 'exited';
}

/** Refresh independently of the request, including on every queued delivery. */
export interface AppAccessSnapshot {
	readonly spDApproved?: boolean;
	readonly manifest: AppManifest | null;
	readonly adminGrant: AppGrant | null;
	readonly currentUser: UserScope & { readonly actions: readonly AppAction[] };
	readonly subscription: AppBinding | null;
}

export interface AppRequest extends AppBinding {
	readonly action: AppAction;
}

type Refusal = 'sp-d-required' | 'invalid-manifest' | 'approval-required' | 'denied' | 'revoked'
	| 'exited' | 'scope-mismatch' | 'stale-grant' | 'permission-denied' | 'no-subscription';

function blocked(reason: Refusal) {
	return Object.freeze({ kind: 'blocked' as const, reason, subscription: null });
}

function positive(id: number): boolean {
	return Number.isSafeInteger(id) && id > 0;
}

function boundedList(items: readonly unknown[], limit: number): boolean {
	return Array.isArray(items) && items.length > 0 && items.length <= limit;
}

function validActions(actions: readonly AppAction[], allowed: readonly AppAction[]): boolean {
	if (!boundedList(actions, allowed.length)) return false;
	for (const action of actions) {
		if (!allowed.includes(action)) return false;
	}
	return new SvelteSet(actions).size === actions.length;
}

function validManifest(manifest: AppManifest): boolean {
	if (manifest.source !== 'self-hosted' || !positive(manifest.organizationId)
		|| typeof manifest.appId !== 'string' || !/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/.test(manifest.appId)
		|| !positive(manifest.revision) || !boundedList(manifest.entries, Object.keys(surfaces).length)) {
		return false;
	}

	const seen = new SvelteSet<Surface>();
	for (const entry of manifest.entries) {
		if (!entry || typeof entry.surface !== 'string' || !Object.hasOwn(surfaces, entry.surface)
			|| seen.has(entry.surface)) return false;
		const policy = surfaces[entry.surface];
		if (entry.exit !== policy.exit || !validActions(entry.actions, policy.actions)) return false;
		seen.add(entry.surface);
	}
	return true;
}

function sameScope(a: UserScope, b: UserScope): boolean {
	return a.organizationId === b.organizationId && a.userId === b.userId
		&& a.resourceId === b.resourceId && a.surface === b.surface;
}

/** A blocked subscription refresh or delivery drops the binding and emits nothing. */
export function planAppAction(request: AppRequest, current: AppAccessSnapshot) {
	if (current.spDApproved !== true) return blocked('sp-d-required');
	const { manifest, adminGrant: grant, currentUser, subscription } = current;
	if (!manifest || !validManifest(manifest)) return blocked('invalid-manifest');
	if (!grant || !currentUser) return blocked('approval-required');
	if (!positive(grant.userId) || !positive(grant.resourceId)
		|| grant.organizationId !== manifest.organizationId || grant.appId !== manifest.appId
		|| request.appId !== grant.appId || !sameScope(request, grant) || !sameScope(currentUser, grant)) {
		return blocked('scope-mismatch');
	}
	if (grant.status === 'denied' || grant.status === 'revoked' || grant.status === 'exited') {
		return blocked(grant.status);
	}
	if (grant.status !== 'approved') return blocked('approval-required');
	if (grant.manifestRevision !== manifest.revision || !positive(grant.generation)
		|| request.generation !== grant.generation) return blocked('stale-grant');

	const entry = manifest.entries.find(item => item.surface === grant.surface);
	if (!entry || grant.exit !== entry.exit || !validActions(grant.actions, entry.actions)
		|| !validActions(currentUser.actions, surfaces[grant.surface].actions)) {
		return blocked('permission-denied');
	}
	const { action } = request;
	const permits = (capability: AppAction) =>
		grant.actions.includes(capability) && currentUser.actions.includes(capability);
	const stream = action === 'subscribe' || action === 'deliver';
	if (!permits(action) || (stream && (!permits('read') || !permits('subscribe')))) {
		return blocked('permission-denied');
	}
	if (action === 'deliver' && (!subscription || !sameScope(subscription, grant)
		|| subscription.appId !== grant.appId || subscription.generation !== grant.generation)) {
		return blocked('no-subscription');
	}

	const { organizationId, userId, resourceId, surface, appId, generation } = grant;
	const binding = Object.freeze({ organizationId, userId, resourceId, surface, appId, generation });
	return Object.freeze({
		kind: 'ready' as const,
		action,
		exit: entry.exit,
		binding,
		source: Object.freeze({ surface, appId }),
		subscription: stream ? binding : null,
	});
}
