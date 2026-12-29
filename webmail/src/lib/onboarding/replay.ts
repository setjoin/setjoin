import { goto } from '$app/navigation';
import { resolve } from '$app/paths';
import { consumeRequest, requestTour, tourRequest } from './request.svelte';

let latest = 0;

// Capture the trigger before navigation. A late navigation completion must
// never enqueue a replay in a different shell or cancel a newer request.
export async function replayTour(): Promise<void> {
	const attempt = ++latest;
	requestTour(true);
	try {
		await goto(resolve('/inbox', {}));
	} catch {
		if (attempt === latest && tourRequest.force) consumeRequest();
	}
}
