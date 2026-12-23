import { derived } from 'svelte/store';
import {
	adminConsoles,
	authGeneration,
	authInitializing,
	authenticated,
	impersonating,
	user,
} from '$lib/stores/auth';
import { isGuestSession, sessionResolved } from '$lib/stores/session';

type MigrationAccess = {
	key: string;
	ready: boolean;
	denied: boolean;
	adminDefaults: boolean;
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
	]): MigrationAccess => {
		const member = $authenticated && $user !== null && $user.accountType !== 'guest' && !$isGuestSession;
		const ready = !$authInitializing && (!member || $sessionResolved);
		const denied = !$authInitializing && !member;
		const adminDefaults = ready && !denied && $user?.isAdmin === true && $adminConsoles.includes('mail');
		const key = JSON.stringify([
			$authGeneration, $authenticated, $authInitializing, $user?.userId, $user?.email,
			$user?.accountType, $isGuestSession, $sessionResolved, $impersonating, adminDefaults
		]);
		return { key, ready, denied, adminDefaults };
	}
);
