import { describe, it, expect, afterEach } from 'vitest';
import {
	parseError,
	problemDetail,
	extractSafeErrorDetails,
	formatSafeErrorDetails,
} from './errors';
import { setLocale } from '$lib/i18n';

afterEach(() => {
	setLocale('en');
});

describe('parseError', () => {
	// 1. Network TypeError → user-friendly message, not raw "Failed to fetch"
	it('returns user-friendly message for network TypeError', () => {
		const result = parseError(new TypeError('Failed to fetch'));
		expect(result.message).not.toContain('Failed to fetch');
		expect(result.message).toContain('Network');
		expect(result.technical).toBe('Failed to fetch');
	});

	// 2. AbortError → user-friendly message, not raw DOMException
	it('returns user-friendly message for AbortError', () => {
		const result = parseError(new DOMException('The operation was aborted', 'AbortError'));
		expect(result.message).not.toContain('The operation was aborted');
		expect(result.message).toContain('cancelled');
	});

	// 3. Regular Error passes message through (these are authored by us)
	it('returns message from regular Error', () => {
		const result = parseError(new Error('Session expired — please log in again'));
		expect(result.message).toBe('Session expired — please log in again');
	});

	// 4. String input returns as-is
	it('returns string as message', () => {
		const result = parseError('something broke');
		expect(result.message).toBe('something broke');
	});

	// 5. null/undefined → fallback message
	it('returns fallback for null/undefined', () => {
		expect(parseError(null).message).toBe('Something went wrong');
		expect(parseError(undefined).message).toBe('Something went wrong');
	});

	// 6. Non-Error object → fallback
	it('returns fallback for non-Error objects', () => {
		const result = parseError({ code: 500 });
		expect(result.message).toBe('Something went wrong');
	});

	// 7. Number → fallback
	it('returns fallback for numbers', () => {
		const result = parseError(42);
		expect(result.message).toBe('Something went wrong');
	});

	// 8. Does not expose stack traces to end-user message
	it('does not expose stack traces to the user-facing message', () => {
		const err = new Error('Internal failure');
		err.stack = 'Error: Internal failure\n    at foo (bar.ts:1:2)';
		const result = parseError(err);
		expect(result.message).not.toContain('bar.ts');
		expect(result.message).not.toContain('stack');
	});

	// 9. Auth-related error strings pass through for server-authored messages
	it('passes through auth-related error strings from server', () => {
		const result = parseError('Session expired — please log in again');
		expect(result.message).toBe('Session expired — please log in again');
	});

	// 10. TypeError for any fetch failure returns network message, not raw TypeError
	it('returns network message for any TypeError (not just "Failed to fetch")', () => {
		const result = parseError(new TypeError('Load failed'));
		expect(result.message).not.toContain('Load failed');
		expect(result.message).toContain('Network');
		expect(result.technical).toBe('Load failed');
	});

	// 11. AbortError → special message (not an error per se)
	it('returns cancellation message for AbortError with any message text', () => {
		const result = parseError(new DOMException('User aborted', 'AbortError'));
		expect(result.message).not.toContain('User aborted');
		expect(result.message).toContain('cancelled');
	});

	// 12. Boolean thrown (defensive — should never happen but must not crash)
	it('returns fallback for boolean values', () => {
		const result = parseError(true);
		expect(result.message).toBe('Something went wrong');
	});

	// 13. Symbol thrown (defensive)
	it('returns fallback for symbols', () => {
		const result = parseError(Symbol('err'));
		expect(result.message).toBe('Something went wrong');
	});

	// 14. Localization across EN/ZH/DE
	it('localizes network, abort, generic, and problemDetail fallback messages in zh and de', async () => {
		const nonJsonRes = { json: async () => { throw new SyntaxError('bad'); } } as unknown as Response;

		setLocale('zh');
		const zhNet = parseError(new TypeError('Failed to fetch')).message;
		const zhAbort = parseError(new DOMException('Aborted', 'AbortError')).message;
		const zhGeneric = parseError(null).message;
		const zhProblem = await problemDetail(nonJsonRes);
		expect(zhNet).not.toBe('Network error — please check your connection');
		expect(zhNet).not.toContain('errors.');
		expect(zhAbort).not.toBe('Request cancelled');
		expect(zhGeneric).not.toBe('Something went wrong');
		expect(zhProblem).not.toBe('Request failed');

		setLocale('de');
		const deNet = parseError(new TypeError('Failed to fetch')).message;
		const deAbort = parseError(new DOMException('Aborted', 'AbortError')).message;
		const deGeneric = parseError(null).message;
		const deProblem = await problemDetail(nonJsonRes);
		expect(deNet).not.toBe('Network error — please check your connection');
		expect(deNet).not.toBe(zhNet);
		expect(deAbort).not.toBe('Request cancelled');
		expect(deGeneric).not.toBe('Something went wrong');
		expect(deProblem).not.toBe('Request failed');
	});

	it('trims 4xx detail and falls back when detail/title are missing or blank', async () => {
		const trimmed = new Response(JSON.stringify({ detail: '  Password is too weak  ' }), { status: 400 });
		await expect(
			problemDetail(trimmed, 'Fallback'),
		).resolves.toBe('Password is too weak');

		const titleFallback = new Response(
			JSON.stringify({ detail: '   ', title: '  Invalid template  ' }),
			{ status: 400 },
		);
		await expect(problemDetail(titleFallback)).resolves.toBe('Invalid template');

		const blank = new Response(JSON.stringify({ detail: '\t\n', title: '  ' }), { status: 422 });
		await expect(problemDetail(blank, '  Custom fallback  ')).resolves.toBe('Custom fallback');

		const noFallback = new Response(JSON.stringify({ detail: '   ' }), { status: 400 });
		await expect(problemDetail(noFallback)).resolves.toBe('Request failed');
	});

	it('never echoes 5xx detail/title from a problem response', async () => {
		for (const [status, detail] of [
			[500, 'database error'],
			[503, 'password hashing failed'],
		] as const) {
			const res = new Response(
				JSON.stringify({ title: 'Internal Server Error', detail }),
				{ status },
			);
			const message = await problemDetail(res);
			expect(message).toBe('Request failed');
			expect(message).not.toContain(detail);
			expect(message).not.toContain('Internal Server Error');
		}
	});
});

describe('extractSafeErrorDetails', () => {
	it('includes only x-request-id on user surfaces (omits status, BZ code, stack, SQL, legal-hold)', () => {
		const err = Object.assign(new Error('SELECT * FROM mail WHERE legal_hold = true\n    at foo (bar.ts:1:2)'), {
			requestId: 'req-user-123',
			status: 500,
			code: 'BZ140',
			extensions: { legalHold: true, holdId: 99 },
		});

		const details = extractSafeErrorDetails(err, { surface: 'user' });
		expect(details).toEqual({ requestId: 'req-user-123' });

		const formatted = formatSafeErrorDetails(details);
		expect(formatted).toBe('x-request-id: req-user-123');
		expect(formatted).not.toContain('500');
		expect(formatted).not.toContain('BZ140');
		expect(formatted).not.toContain('SELECT');
		expect(formatted).not.toContain('legal_hold');
		expect(formatted).not.toContain('bar.ts');
	});

	it('includes x-request-id, status, and BZ* code only when surface === "admin"', () => {
		const err = Object.assign(new Error('Admin failure'), {
			requestId: 'req-admin-456',
			status: 503,
			code: 'BZ080',
			extensions: { legalHold: true, sql: 'DELETE FROM users' },
		});

		const details = extractSafeErrorDetails(err, { surface: 'admin' });
		expect(details).toEqual({
			requestId: 'req-admin-456',
			status: 503,
			code: 'BZ080',
		});

		const formatted = formatSafeErrorDetails(details);
		expect(formatted).toContain('x-request-id: req-admin-456');
		expect(formatted).toContain('status: 503');
		expect(formatted).toContain('code: BZ080');
		expect(formatted).not.toContain('legalHold');
		expect(formatted).not.toContain('DELETE FROM');
	});

	it('ignores non-BZ error codes and strips multiline/unsafe characters from requestId', () => {
		const err = Object.assign(new Error('Internal'), {
			requestId: 'req-789\nSELECT * FROM secrets',
			status: 500,
			code: 'SQLSTATE_42P01',
		});

		const details = extractSafeErrorDetails(err, { surface: 'admin' });
		expect(details.requestId).toBe('req-789');
		expect(details.status).toBe(500);
		expect(details.code).toBeUndefined();
	});
});
