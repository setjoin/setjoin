import { derived } from 'svelte/store';
import {
	adminConsoles,
	authGeneration,
	authInitializing,
	authenticated,
	impersonating,
	user,
} from '$lib/stores/auth';
import { isGuestSession, jmapSession, sessionResolved } from '$lib/stores/session';
import type { ReviewOwner } from './migrationStatus';

type MigrationAccess = {
	key: string;
	ready: boolean;
	denied: boolean;
	adminDefaults: boolean;
	reviewOwner?: ReviewOwner;
};

export const migrationAccess = derived(
	[
		authenticated,
		user,
		authInitializing,
		impersonating,
		authGeneration,
		isGuestSession,
		sessionResolved,
		adminConsoles,
		jmapSession,
	],
	([
		$authenticated,
		$user,
		$authInitializing,
		$impersonating,
		$authGeneration,
		$isGuestSession,
		$sessionResolved,
		$adminConsoles,
		$session,
	]): MigrationAccess => {
		const member = $authenticated && $user !== null && $user.accountType !== 'guest' && !$isGuestSession;
		const ready = !$authInitializing && (!member || $sessionResolved);
		const denied = ready && (!member || $user?.hasMailbox !== true || $session?.effectiveCapabilities?.apps?.mail !== true);
		const adminDefaults = ready && !denied && $user?.isAdmin === true && $adminConsoles.includes('mail');
		const mailboxId = $session?.primaryAccounts?.['urn:ietf:params:jmap:mail'];
		const reviewOwner = ready && !denied && $user?.userId
			&& typeof mailboxId === 'string' && mailboxId.trim() && $session?.accounts
			&& Object.prototype.hasOwnProperty.call($session.accounts, mailboxId) && $session.accounts[mailboxId]
			? { userId: $user.userId, mailboxId } : undefined;
		const key = JSON.stringify([
			$authGeneration, $authenticated, $authInitializing, $user?.userId, $user?.email,
			$user?.accountType, $isGuestSession, $sessionResolved, $impersonating, denied, adminDefaults, reviewOwner
		]);
		return { key, ready, denied, adminDefaults, reviewOwner };
	}
);
