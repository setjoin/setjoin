import { describe, it, expect, afterEach } from 'vitest';
import { driveErrorMessage, editorErrorKey, isUnauthorizedError, isUnknownOutcomeError } from './errors';
import { DriveError } from './api';
import { setLocale, t } from '$lib/i18n';
import { extractSafeErrorDetails } from '$lib/errors';

afterEach(() => {
	setLocale('en');
});

function err(code: string, detail: string | undefined = 'server detail text'): DriveError {
	// detail is typed as required `string` on DriveErrorShape/DriveError — the
	// real server always sends one (problemOnError defaults it) — but the
	// `?? t(fallbackKey)` branch in driveErrorMessage only exists for the
	// theoretical case where it's missing, so the "no detail" test below casts
	// through `unknown` to construct that otherwise-unreachable shape.
	return new DriveError({ status: 400, code, detail: detail as unknown as string });
}

describe('driveErrorMessage', () => {
	it('localizes a BZ code that has a drive.errors.* key', () => {
		expect(driveErrorMessage(err('BZ145'))).toBe(t('drive.errors.BZ145'));
		expect(driveErrorMessage(err('BZ145'))).not.toBe('drive.errors.BZ145');
	});

	it('falls back to e.detail for a BZ-shaped code with no key', () => {
		expect(driveErrorMessage(err('BZ999', 'unmapped detail'))).toBe('unmapped detail');
	});

	it('falls back to the fallback translation when detail is missing and the code has no key', () => {
		// JS default params trigger on an explicit `undefined` too, so err()'s
		// default would mask this case — construct directly instead.
		const noDetail = new DriveError({ status: 400, code: 'BZ999' } as unknown as ConstructorParameters<typeof DriveError>[0]);
		expect(driveErrorMessage(noDetail)).toBe(t('common.error'));
	});

	it('falls back to the fallback translation for a plain Error', () => {
		expect(driveErrorMessage(new Error('boom'))).toBe(t('common.error'));
	});

	it('maps non-BZ 404/503 DriveError to localized unavailable copy instead of collapsing to common.error and preserves status/requestId', () => {
		const err404 = new DriveError({ status: 404, code: '', detail: 'not found', requestId: 'req-drv-404' });
		const msg404 = driveErrorMessage(err404);
		expect(msg404).not.toBe(t('common.error'));
		expect(msg404).toBe(t('drive.errors.BZ139'));
		expect(extractSafeErrorDetails(err404, { surface: 'admin' })).toEqual({
			status: 404,
			requestId: 'req-drv-404',
		});

		setLocale('zh');
		const err503 = new DriveError({ status: 503, code: '', detail: 'unavailable', requestId: 'req-drv-503' });
		const msg503 = driveErrorMessage(err503);
		expect(msg503).not.toBe(t('common.error'));
		expect(msg503).toBe(t('admin.unavailable.service_unavailable.title'));
		expect(extractSafeErrorDetails(err503, { surface: 'admin' })).toEqual({
			status: 503,
			requestId: 'req-drv-503',
		});
	});
});

describe('editorErrorKey', () => {
	it.each([
		['BZ139', 404], ['BZ140', 409], ['BZ141', 403], ['BZ142', 409],
		['BZ143', 409], ['BZ144', 412], ['BZ145', 409], ['BZ146', 410],
		['BZ147', 409], ['BZ148', 423], ['BZ150', 409],
	] as const)('keeps %s on HTTP %i', (code, status) => {
		expect(editorErrorKey(new DriveError({ code, status, detail: 'private' }))).toBe(`drive.errors.${code}`);
	});

	it.each([
		['BZ149', 409, 'drive.errors.BZ145'],
		['BZ321', 404, 'drive.errors.BZ321'],
		['BZ322', 400, 'drive.errors.BZ322'],
		['BZ323', 403, 'drive.errors.BZ323'],
		['BZ324', 409, 'drive.errors.BZ324'],
		['BZ325', 423, 'drive.errors.BZ325'],
		['BZ326', 409, 'drive.errors.BZ326'],
		['BZ327', 409, 'drive.errors.BZ327'],
	] as const)('maps %s before HTTP %i', (code, status, key) => {
		expect(editorErrorKey(new DriveError({ code, status, detail: 'private' }))).toBe(key);
	});

	it.each([
		[401, 'drive.errors.sessionExpired'], [410, 'drive.errors.sessionExpired'],
		[403, 'drive.errors.BZ140'], [404, 'drive.errors.BZ139'],
		[409, 'drive.office.conflict'], [412, 'drive.office.conflict'],
		[423, 'drive.errors.BZ145'], [503, 'admin.unavailable.service_unavailable.title'],
	] as const)('falls back to HTTP %i for an unknown code', (status, key) => {
		expect(editorErrorKey(new DriveError({ code: 'BZ999', status, detail: 'private' }))).toBe(key);
	});

	it('never returns raw detail for an unmapped failure', () => {
		expect(editorErrorKey(err('BZ999'))).toBe('common.error');
		expect(editorErrorKey(err('BZ999'), 'drive.upload.failed')).toBe('drive.upload.failed');
	});
});

describe('isUnknownOutcomeError / isUnauthorizedError', () => {
	it('classifies 502, 504, AbortError, and TimeoutError as unknown-outcome', () => {
		expect(isUnknownOutcomeError(new DriveError({ status: 503, code: '', detail: 'commit outcome unknown' }))).toBe(true);
		expect(isUnknownOutcomeError(new DriveError({ status: 502, code: '', detail: 'bad gateway' }))).toBe(true);
		expect(isUnknownOutcomeError(new DriveError({ status: 504, code: '', detail: 'timeout' }))).toBe(true);
		expect(isUnknownOutcomeError(new DOMException('aborted', 'AbortError'))).toBe(true);
		expect(isUnknownOutcomeError(new DOMException('timed out', 'TimeoutError'))).toBe(true);
		expect(isUnknownOutcomeError(new DriveError({ status: 500, code: '', detail: 'internal' }))).toBe(false);
		expect(isUnknownOutcomeError(new DriveError({ status: 503, code: '', detail: 'unavailable' }))).toBe(false);
		expect(isUnknownOutcomeError(new DriveError({ status: 400, code: 'BZ145', detail: 'bad' }))).toBe(false);
	});

	it('classifies only 401 as unauthorized', () => {
		expect(isUnauthorizedError(new DriveError({ status: 401, code: '', detail: 'expired' }))).toBe(true);
		expect(isUnauthorizedError(new DriveError({ status: 403, code: 'BZ140', detail: 'denied' }))).toBe(false);
	});
});
