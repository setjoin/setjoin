import { describe, it, expect } from 'vitest';
import { classifyAdminUnavailable, getUnavailableStatus, isUnavailableError } from './unavailable';
import { ProblemError } from '$lib/http';

describe('admin unavailable error classification', () => {
	it('classifies HTTP 404 TransportError / ProblemError as feature-off', () => {
		const err = Object.assign(new Error('Request failed (404)'), {
			status: 404,
			requestId: 'req-404-a',
		});
		expect(classifyAdminUnavailable(err)).toBe('feature-off');
		expect(isUnavailableError(err)).toBe(true);
		expect(getUnavailableStatus(err)).toBe(404);

		const pe = new ProblemError({ status: 404, code: '', detail: 'not found', requestId: 'req-404-b' });
		expect(classifyAdminUnavailable(pe)).toBe('feature-off');
		expect(getUnavailableStatus(pe)).toBe(404);
	});

	it('classifies HTTP 503 TransportError / ProblemError as service-unavailable', () => {
		const err = Object.assign(new Error('Request failed (503)'), {
			status: 503,
			requestId: 'req-503-a',
		});
		expect(classifyAdminUnavailable(err)).toBe('service-unavailable');
		expect(isUnavailableError(err)).toBe(true);
		expect(getUnavailableStatus(err)).toBe(503);

		const pe = new ProblemError({ status: 503, code: 'BZ100', detail: 'degraded', requestId: 'req-503-b' });
		expect(classifyAdminUnavailable(pe)).toBe('service-unavailable');
		expect(getUnavailableStatus(pe)).toBe(503);
	});

	it('infers 404/503 from unannotated Request failed (404|503) Error messages', () => {
		expect(classifyAdminUnavailable(new Error('Request failed (404)'))).toBe('feature-off');
		expect(getUnavailableStatus(new Error('Request failed (404)'))).toBe(404);
		expect(classifyAdminUnavailable(new Error('Request failed (503)'))).toBe('service-unavailable');
		expect(getUnavailableStatus(new Error('Request failed (503)'))).toBe(503);
	});

	it('returns null / false for other statuses and ordinary errors', () => {
		const err500 = Object.assign(new Error('Internal error'), { status: 500 });
		expect(classifyAdminUnavailable(err500)).toBeNull();
		expect(isUnavailableError(err500)).toBe(false);
		expect(getUnavailableStatus(err500)).toBe(500);

		expect(classifyAdminUnavailable(new Error('scan unavailable'))).toBeNull();
		expect(isUnavailableError(new Error('scan unavailable'))).toBe(false);
		expect(classifyAdminUnavailable(null)).toBeNull();
		expect(isUnavailableError(undefined)).toBe(false);
	});
});
