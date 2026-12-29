// The signed-in shell and the deferred tour share one pending request.
export const tourRequest = $state<{
	pending: boolean;
	force: boolean;
	trigger: HTMLElement | null;
}>({ pending: false, force: false, trigger: null });

export function requestTour(force = false): void {
	tourRequest.force = force;
	tourRequest.trigger =
		force && typeof document !== 'undefined' && document.activeElement instanceof HTMLElement
			? document.activeElement
			: null;
	tourRequest.pending = true;
}

export function consumeRequest(): void {
	tourRequest.pending = false;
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
		o.pathname.startsWith('/inbox') &&
		!!o.email
	);
}
