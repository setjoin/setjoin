import { httpRequest } from '$lib/http';
import type { E5PreviewTarget } from '$lib/offline/e5AdminPreview';
import { isPreviewRefusal, previewIdentifier } from './previewInput';

const PREVIEW_URL = '/api/admin/offline/policy-preview';
const JSON_TYPE = 'application/json';
const PROBLEM_TYPE = 'application/problem+json';
const STALE_MESSAGE = 'Offline preview request is no longer current';
const DENIED_MESSAGE = 'Offline preview is not available for this session';

function mediaType(res: Response): string {
	const raw = res.headers.get('content-type');
	if (raw === null) return '';
	const [type = ''] = raw.split(';');
	return type.trim().toLowerCase();
}

function statusOf(error: unknown): number | null {
	if (typeof error !== 'object' || error === null || !('status' in error)) return null;
	const status = error.status;
	return typeof status === 'number' ? status : null;
}

async function isDedicatedRefusal(res: Response): Promise<boolean> {
	if (mediaType(res) !== PROBLEM_TYPE) return false;
	try {
		return isPreviewRefusal(await res.json());
	} catch {
		return false;
	}
}

export async function loadOfflinePreview(
	target: E5PreviewTarget,
	signal: AbortSignal,
	current: () => boolean,
	deny: () => void,
): Promise<unknown> {
	const active = () => !signal.aborted && current();
	const requireCurrent = () => {
		if (!active()) throw new DOMException(STALE_MESSAGE, 'AbortError');
	};
	requireCurrent();
	if (!previewIdentifier(target.targetUserId) || !previewIdentifier(target.deviceId)) {
		throw { invalidTarget: true };
	}
	let targetDenied = false;
	let res: Response;
	try {
		res = await httpRequest(PREVIEW_URL, {
			method: 'POST',
			headers: { 'Content-Type': JSON_TYPE },
			body: JSON.stringify({ targetUserId: target.targetUserId, deviceId: target.deviceId }),
			cache: 'no-store',
			signal,
			stillCurrent: active,
			loginRedirect: '/login',
			// Only examine a current non-remediation response. The common HTTP
			// handler runs session expiry, terms and risk checks first.
			onError: async (response) => {
				requireCurrent();
				if (response.status === 403) {
					const refused = await isDedicatedRefusal(response);
					requireCurrent();
					targetDenied = refused;
				}
				return DENIED_MESSAGE;
			},
		});
	} catch (error) {
		requireCurrent();
		const status = statusOf(error);
		if (status === 400) throw { invalidTarget: true };
		if (status === 403 && targetDenied) throw { forbidden: true };
		if (status === 401 || status === 403) {
			deny();
			throw new Error(DENIED_MESSAGE, { cause: error });
		}
		throw error;
	}

	requireCurrent();
	if (res.status !== 200 || mediaType(res) !== JSON_TYPE) return null;
	const value: unknown = await res.json().catch(() => null);
	requireCurrent();
	return value !== null && typeof value === 'object' && !Array.isArray(value) ? value : null;
}
