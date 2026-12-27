// Kept dependency-free of HTTP and draft recovery so both can observe the
// personalSession lifetime without importing their own initialization path.
import { readonly, writable } from 'svelte/store';

const login = writable(0);
export const mailLoginGeneration = readonly(login);
let activity = new AbortController();

export function mailLoginSignal(): AbortSignal {
	return activity.signal;
}

// Only personalSession.endMailLogin rotates this signal. Publish once the
// previous owner's leases and control listeners have been withdrawn.
export function rotateLoginActivity() {
	const expired = activity;
	activity = new AbortController();
	return (generation: number) => {
		login.set(generation);
		expired.abort();
	};
}
