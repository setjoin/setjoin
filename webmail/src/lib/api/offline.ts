// Offline storage API client. Size estimate is its own (platform-independent)
// endpoint — the server-side "needed on disk" preview; the window preference
// lives in users.view_prefs (key `offlineWindow`), reached via the existing
// canonical /api/settings/view GET/PUT pair (read-modify-write to preserve siblings). The
// on-DEVICE store/free sizes come from the native offline-core bridge ('mail'
// store), not here — see lib/offline/storeFacade.ts (native-offline pivot).
import { createEdgeClient } from '$lib/edge/client';
import type { SizeEstimate } from '$lib/offline/sizeFit';
import { DEFAULT_OFFLINE_WINDOW, isOfflineWindow, type OfflineWindow } from '$lib/offline/window';

const offlineEdge = createEdgeClient({
	loginRedirect: null
});

async function runOffline<T>(
	call: () => Promise<{ data?: T; error?: unknown; response: Response }>,
	errorMessage: string,
	requireData = true
): Promise<T> {
	let result: { data?: T; error?: unknown; response: Response };
	try {
		result = await call();
	} catch (err) {
		if (err instanceof Error && err.message.startsWith('Request failed (')) {
			throw new Error(errorMessage, { cause: err });
		}
		throw err;
	}
	const { data, error, response } = result;
	if (!response.ok || error !== undefined || (requireData && data === undefined)) {
		throw new Error(errorMessage);
	}
	return data as T;
}

export function getOfflineSizeEstimate(): Promise<SizeEstimate> {
	return runOffline(
		() => offlineEdge.GET('/api/offline/size-estimate'),
		'Failed to load offline size estimate'
	);
}

// getMailboxQuota returns this user's own mailbox storage total (used/quota,
// summed across their mailboxes) for the Settings Cloud storage bar. Server
// scopes by user_id from auth (GET /user/quota).
export function getMailboxQuota(): Promise<{ usedBytes: number; quotaBytes: number }> {
	return runOffline(
		() => offlineEdge.GET('/api/user/quota'),
		'Failed to load mailbox quota'
	);
}

export async function getOfflineWindow(): Promise<OfflineWindow> {
	const data = await runOffline(
		() => offlineEdge.GET('/api/settings/view'),
		'Failed to load view preferences'
	);
	const w = data.offlineWindow;
	return isOfflineWindow(w) ? w : DEFAULT_OFFLINE_WINDOW;
}

export async function saveOfflineWindow(w: OfflineWindow): Promise<void> {
	const prefs = await runOffline(
		() => offlineEdge.GET('/api/settings/view'),
		'Failed to load view preferences'
	);
	await runOffline(
		() =>
			offlineEdge.PUT('/api/settings/view', {
				body: { ...prefs, offlineWindow: w },
				parseAs: 'text'
			}),
		'Failed to save offline window',
		false
	);
}
