// Shared driveErrorMessage — one blind BZ-code→i18n mapping used by every
// Drive surface (was 11 near-duplicate local copies with 3 divergent
// behaviors: no localization / a narrow per-site allow-list / the
// BZ139-BZ148 allow-list — see retired-docs:superpowers/sdd/task-9-report.md for the
// prior-attempt divergence analysis and the controller's full-convergence
// decision). `en.ts` defines drive.errors.BZ139-BZ150; any code with a key
// localizes here, everything else falls back to the server's raw `detail`
// (or the fallback translation if there's no detail either).
import { t } from '$lib/i18n';
import { DriveError } from '$lib/drive/api';

export function driveErrorMessage(e: unknown, fallbackKey = 'common.error'): string {
	if (e instanceof DriveError) {
		if (/^BZ\d{3}$/.test(e.code)) {
			const key = 'drive.errors.' + e.code;
			const msg = t(key);
			return msg !== key ? msg : (e.detail ?? t(fallbackKey));
		}
		if (e.status === 404) return t('drive.errors.BZ139');
		if (e.status === 503) return t('admin.unavailable.service_unavailable.title');
	}
	return t(fallbackKey);
}

/** Localize editor and version failures without reading provider diagnostics aloud. */
export function editorErrorKey(error: unknown, fallback = 'common.error'): string {
	if (error instanceof DriveError) {
		const { code } = error;
		if (/^BZ(?:139|14[0-8]|150)$/.test(code)) return `drive.errors.${code}`;
		if (code === 'BZ149') return 'drive.errors.BZ145';
		if (/^BZ32[1-7]$/.test(code)) return `drive.errors.${code}`;
	}
	const status = (error as { status?: number } | null)?.status;
	if (status === 401 || status === 410) return 'drive.errors.sessionExpired';
	if (status === 403) return 'drive.errors.BZ140';
	if (status === 404) return 'drive.errors.BZ139';
	if (status === 409 || status === 412) return 'drive.office.conflict';
	if (status === 423) return 'drive.errors.BZ145';
	if (status === 503) return 'admin.unavailable.service_unavailable.title';
	return fallback;
}

/** True when a write failed with an ambiguous outcome (abort, timeout, 502, 504)
 *  after the server may already have committed it. */
export function isUnknownOutcomeError(e: unknown): boolean {
	if (e && typeof e === 'object') {
		const status = (e as { status?: unknown }).status;
		if (status === 502 || status === 504) return true;
		if (status === 503 && (e as { detail?: string }).detail === 'commit outcome unknown') return true;
		const name = (e as { name?: unknown }).name;
		if (name === 'AbortError' || name === 'TimeoutError') return true;
	}
	return false;
}

export function isAccessLostError(error: unknown): boolean {
	const status = (error as { status?: unknown } | null)?.status;
	return status === 403 || status === 404;
}

/** True when a response indicates the session expired / is unauthorized (401). */
export function isUnauthorizedError(e: unknown): boolean {
	return Boolean(e && typeof e === 'object' && (e as { status?: unknown }).status === 401);
}
