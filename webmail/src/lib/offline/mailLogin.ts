// Kept dependency-free of HTTP and draft recovery so both can observe the
// personalSession lifetime without importing their own initialization path.
import { readonly, writable } from 'svelte/store';

const generationKey = 'setjoin.mail.loginGeneration';
export function savedLoginGeneration(): number {
	try {
		const saved = Number(sessionStorage.getItem(generationKey));
		return Number.isSafeInteger(saved) && saved > 0 ? saved : 0;
	} catch { return 0; }
}
const login = writable(savedLoginGeneration());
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
		try { sessionStorage.setItem(generationKey, String(generation)); } catch { /* tab storage unavailable */ }
		login.set(generation);
		expired.abort();
	};
}
