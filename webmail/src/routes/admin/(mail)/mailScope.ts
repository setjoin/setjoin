import { derived } from 'svelte/store';
import { adminConsoles, adminPermissions, authenticated, authGeneration, authInitializing, impersonating, user } from '$lib/stores/auth';
import { discoveryRevision, isGuestSession, sessionResolved } from '$lib/stores/session';

export interface MailScope {
	signal: AbortSignal;
	stillCurrent: () => boolean;
	can: (permission: string) => boolean;
	deny: () => void;
}

export function canListMailboxes(scope: MailScope) {
	return ['domains.read', 'queue.read', 'reports.read', 'mail.pipeline', 'mail.security'].some(scope.can);
}

export function canChooseOwner(scope: MailScope) {
	// GET /admin/users and mailbox creation have separate permission proofs.
	return scope.can('users.create') && ['users.read', 'identity.write', 'access.policy_read', 'access.policy_write'].some(scope.can);
}

const identity = derived(
	[authenticated, authInitializing, authGeneration, user, impersonating, isGuestSession, sessionResolved, adminConsoles, adminPermissions, discoveryRevision],
	([signedIn, loading, generation, actor, delegated, guest, settled, consoles, grants, revision]) => ({
		ready: !loading && signedIn && !!actor && actor.accountType !== 'guest' && !guest && settled && consoles.includes('mail'),
		key: JSON.stringify([signedIn, loading, generation, actor?.userId, actor?.email, actor?.accountType, actor?.isAdmin,
			delegated, guest, settled, revision, [...consoles].sort(), [...grants].sort()]),
		grants
	})
);

// Synchronous retirement catches a same-turn revocation and restoration before
// a component effect could observe the intermediate identity.
export function bindMailScope(set: (current: MailScope | null) => void) {
	let previous = '';
	let active: AbortController | undefined;
	const stop = identity.subscribe(({ ready, key, grants }) => {
		if (previous === key) return;
		previous = key;
		active?.abort();
		active = undefined;
		if (!ready) { set(null); return; }
		const current = new AbortController();
		active = current;
		const stillCurrent = () => active === current && !current.signal.aborted;
		set({
			signal: current.signal,
			stillCurrent,
			can: (permission) => stillCurrent() && grants.includes(permission),
			deny() {
				if (!stillCurrent()) return;
				current.abort();
				set(null);
			}
		});
	});
	return () => { stop(); active?.abort(); active = undefined; };
}
