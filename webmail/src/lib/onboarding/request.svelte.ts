// The signed-in shell and the deferred tour share one pending request.
export const tourRequest = $state<{
	pending: boolean;
	force: boolean;
	trigger: HTMLElement | null;
}>({ pending: false, force: false, trigger: null });

export function requestTour(force = false): void {
	// A first Inbox landing can occur between choosing Replay and the
	// deferred host mounting. It must not downgrade the user's request.
	if (!force && tourRequest.pending && tourRequest.force) return;
	tourRequest.force = force;
	tourRequest.trigger =
		force && typeof document !== 'undefined' && document.activeElement instanceof HTMLElement
			? document.activeElement
			: null;
	tourRequest.pending = true;
}

export function consumeRequest(): void {
	tourRequest.pending = false;
	tourRequest.force = false;
	tourRequest.trigger = null;
}

export function shouldAutoRequestTour(o: {
	authInitializing: boolean;
	authenticated: boolean;
	pathname: string;
	email: string | undefined;
	alreadyRequested: boolean;
}): boolean {
	return (
		!o.alreadyRequested &&
		!o.authInitializing &&
		o.authenticated &&
		(o.pathname === '/inbox' || o.pathname.startsWith('/inbox/')) &&
		!!o.email?.trim()
	);
}
