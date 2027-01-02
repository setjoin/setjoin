// Offline storage API client. Size estimate is its own (platform-independent)
// endpoint — the server-side "needed on disk" preview; the window preference
// lives in users.view_prefs (key `offlineWindow`), reached via the existing
// canonical /api/settings/view GET/PUT pair (read-modify-write to preserve siblings). The
// on-DEVICE store/free sizes come from the native offline-core bridge ('mail'
// store), not here — see lib/offline/storeFacade.ts (native-offline pivot).
import { ProblemError, problemFromPayload } from '$lib/http';
import { createEdgeClient } from '$lib/edge/client';
import type { SizeEstimate } from '$lib/offline/sizeFit';
import { DEFAULT_OFFLINE_WINDOW, isOfflineWindow, type OfflineWindow } from '$lib/offline/window';

const offlineEdge = createEdgeClient({
	loginRedirect: null,
	onError: (res) => problemFromPayload(null, res)
});

type OfflineResult<T> = { data?: T; error?: unknown; response: Response };

async function offlineResponse<T>(request: Promise<OfflineResult<T>>, message: string): Promise<OfflineResult<T>> {
	let result: OfflineResult<T>;
	try {
		result = await request;
	} catch (err) {
		if (err instanceof ProblemError) throw new ProblemError({ ...err, detail: message });
		throw err;
	}
	if (!result.response.ok || result.error !== undefined) {
		throw problemFromPayload(null, result.response, message);
	}
	return result;
}

async function offlineData<T>(request: Promise<OfflineResult<T>>, message: string): Promise<T> {
	const { data, response } = await offlineResponse(request, message);
	if (response.status !== 200 || data == null) throw problemFromPayload(null, response, message);
	return data;
}

export function getOfflineSizeEstimate(): Promise<SizeEstimate> {
	return offlineData(offlineEdge.GET('/api/offline/size-estimate'), 'Failed to load offline size estimate');
}

export function getMailboxQuota(): Promise<{ usedBytes: number; quotaBytes: number }> {
	return offlineData(offlineEdge.GET('/api/user/quota'), 'Failed to load mailbox quota');
}

async function getViewPreferences() {
	const message = 'Failed to load view preferences';
	const { data, response } = await offlineResponse(offlineEdge.GET('/api/settings/view'), message);
	// PUT replaces the entire document, so never merge a partial response.
	if (response.status !== 200 || !data || typeof data !== 'object' || Array.isArray(data)) {
		throw problemFromPayload(null, response, message);
	}
	return data;
}

export async function getOfflineWindow(): Promise<OfflineWindow> {
	const { offlineWindow } = await getViewPreferences();
	return isOfflineWindow(offlineWindow) ? offlineWindow : DEFAULT_OFFLINE_WINDOW;
}

export async function saveOfflineWindow(w: OfflineWindow, current: () => boolean): Promise<void> {
	if (!isOfflineWindow(w)) throw new TypeError('Invalid offline window');
	function requireCurrent() {
		if (current() !== true) throw new DOMException('Offline preference request expired', 'AbortError');
	}
	requireCurrent();
	try {
		const prefs = await getViewPreferences();
		requireCurrent();
		const message = 'Failed to save offline window';
		const { response } = await offlineResponse(
			offlineEdge.PUT('/api/settings/view', { body: { ...prefs, offlineWindow: w }, parseAs: 'text' }),
			message
		);
		if (![200, 201, 204].includes(response.status)) throw problemFromPayload(null, response, message);
	} catch (err) {
		requireCurrent();
		throw err;
	}
	requireCurrent();
}
