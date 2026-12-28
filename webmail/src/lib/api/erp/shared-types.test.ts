import { describe, expect, it } from 'vitest';
import {
	assertErpEnabled,
	buildCompanyHeaders,
	clampPagination,
	redactProblemDetails,
	sanitizeExportFilename,
	validateCompanyId,
	validateIdempotencyKey,
	validateTenantId
} from './shared-types';

describe('ERP scope', () => {
	it.each([1, 42, Number.MAX_SAFE_INTEGER])('accepts %i and its canonical decimal form', (id) => {
		for (const input of [id, String(id)]) {
			expect(validateCompanyId(input)).toBe(id);
			expect(validateTenantId(input)).toBe(id);
			expect(buildCompanyHeaders(input)).toStrictEqual({ 'X-Company-Id': String(id) });
		}
	});

	it.each(['9007199254740992', '9007199254740993', '9223372036854775807'])(
		'preserves large signed 64-bit ID %s exactly',
		(id) => {
			expect(validateCompanyId(id)).toBe(id);
			expect(validateTenantId(id)).toBe(id);
			expect(buildCompanyHeaders(id)).toStrictEqual({ 'X-Company-Id': id });
		}
	);

	it('rejects non-positive, fractional, non-finite and imprecise numbers', () => {
		for (const value of [0, -0, -1, 1.5, NaN, Infinity, -Infinity, Number.MAX_SAFE_INTEGER + 1]) {
			expect(() => validateCompanyId(value)).toThrow('companyId');
			expect(() => validateTenantId(value)).toThrow('tenantId');
			expect(() => buildCompanyHeaders(value)).toThrow(TypeError);
		}
	});

	it.each([
		'', '0', '00', '01', '-1', '+1', '1.0', '1e2', '0x10', ' 1', '1 ', '１',
		'1\n', '1\r\nX-Other: 2', '9223372036854775808', '1'.repeat(100)
	])('rejects noncanonical and out-of-range text %j before building a header', (input) => {
		expect(() => validateCompanyId(input)).toThrow(TypeError);
		expect(() => validateTenantId(input)).toThrow(TypeError);
		expect(() => buildCompanyHeaders(input)).toThrow(TypeError);
	});

	it('does not coerce untrusted values', () => {
		for (const value of [undefined, null, true, [1], { valueOf: () => 1, toString: () => '1' }]) {
			expect(() => validateCompanyId(value)).toThrow(TypeError);
			expect(() => validateTenantId(value)).toThrow(TypeError);
		}
	});

	it('requires an explicit boolean capability on every call', () => {
		expect(() => assertErpEnabled()).toThrow('ERP is disabled');
		expect(() => assertErpEnabled(true)).not.toThrow();
		for (const value of [undefined, null, false, 1, 'true', 'false', { enabled: true }, [true]]) {
			expect(() => assertErpEnabled(value)).toThrow('ERP is disabled');
		}
	});
});

describe('redactProblemDetails', () => {
	it('projects only validated machine fields without modifying the response', () => {
		const trace = 'Error: failed\n    at postInvoice (ledger.ts:12:3)';
		const dsn = 'postgresql://db.example.invalid/ledger';
		const problem = Object.freeze({
			status: 409,
			code: 'revision_conflict',
			retryable: false,
			title: trace,
			detail: 'Connection failed at ' + dsn,
			type: dsn,
			instance: dsn,
			stack: trace,
			stackTrace: [trace],
			extensions: { cause: { dsn, trace } }
		});
		expect(redactProblemDetails(problem)).toStrictEqual({
			status: 409, code: 'revision_conflict', retryable: false
		});
		expect(problem.title).toBe(trace);
	});

	it('preserves error status boundaries and explicit retry advice', () => {
		for (const status of [400, 503, 599]) {
			const fields = { status, retryable: true, code: 'BZ121' };
			expect(redactProblemDetails(fields)).toStrictEqual(fields);
		}
	});

	it('drops free text, connection parameters and traces disguised as codes', () => {
		for (const code of [
			'host=db.example.invalid dbname=ledger', 'redis://cache.example.invalid',
			'Error\n at write', 'at write (ledger.ts:1:2)', 'a'.repeat(65), '', 42, ['error']
		]) {
			expect(redactProblemDetails({ status: 422, code, retryable: 'true' }))
				.toStrictEqual({ status: 422 });
		}
	});

	it('returns a generic error for malformed bodies and invalid status codes', () => {
		for (const input of [null, undefined, [], 'error', new Error('failed'), {}]) {
			expect(redactProblemDetails(input)).toStrictEqual({ status: 500 });
		}
		for (const status of ['403', 399, 400.5, 600, NaN, Infinity]) {
			expect(redactProblemDetails({ status })).toStrictEqual({ status: 500 });
		}
	});
});

describe('clampPagination', () => {
	it('defaults missing and non-finite fields independently', () => {
		expect(clampPagination()).toEqual({ limit: 50, offset: 0 });
		expect(clampPagination({ limit: 25 })).toEqual({ limit: 25, offset: 0 });
		expect(clampPagination({ offset: 60 })).toEqual({ limit: 50, offset: 60 });
		for (const value of [NaN, Infinity, -Infinity]) {
			expect(clampPagination({ limit: value, offset: 2 })).toEqual({ limit: 50, offset: 2 });
			expect(clampPagination({ limit: 10, offset: value })).toEqual({ limit: 10, offset: 0 });
		}
	});

	it('truncates fractions and clamps both bounds without mutating the request', () => {
		const input = Object.freeze({ limit: 5.9, offset: 9.8 });
		expect(clampPagination(input)).toEqual({ limit: 5, offset: 9 });
		expect(clampPagination({ limit: -5, offset: -3 })).toEqual({ limit: 1, offset: 0 });
		expect(clampPagination({ limit: 0, offset: 4 })).toEqual({ limit: 1, offset: 4 });
		expect(clampPagination({ limit: 101, offset: 7 })).toEqual({ limit: 100, offset: 7 });
	});

	it('keeps the next offset exact even for very large inputs', () => {
		const page = clampPagination({ limit: Number.MAX_VALUE, offset: Number.MAX_VALUE });
		expect(page.limit).toBe(100);
		expect(page.limit + page.offset).toBe(Number.MAX_SAFE_INTEGER);
		expect(clampPagination(page)).toEqual(page);
	});
});

describe('validateIdempotencyKey', () => {
	it.each(['!', '~', 'invoice:Q4_42-v2.1', 'Ab'.repeat(64)])('preserves %s exactly', (key) => {
		expect(validateIdempotencyKey(key)).toBe(key);
	});

	it('rejects empty, oversized, non-ASCII, whitespace and header injection inputs', () => {
		for (const value of [
			'', 'a'.repeat(129), 'é', ' a', 'a ', 'a b', 'a\tb', 'a\n', 'a\r\nX-Other: b',
			'a\0b', 'a\u007f', 'a\u200b', 123, null, undefined, ['key']
		]) {
			expect(() => validateIdempotencyKey(value)).toThrow(TypeError);
		}
	});
});

describe('sanitizeExportFilename', () => {
	it('preserves readable names and uses only the selected extension', () => {
		expect(sanitizeExportFilename('  账簿 Q4-2026.CSV  ')).toBe('账簿 Q4-2026.csv');
		expect(sanitizeExportFilename('Résumé.csv', 'pdf')).toBe('Résumé.pdf');
		expect(sanitizeExportFilename('reports', 'xlsx')).toBe('reports.xlsx');
		expect(sanitizeExportFilename('balances.csv.exe')).toBe('balances_csv_exe.csv');
	});

	it('removes directories, control characters, bidi overrides and punctuation', () => {
		expect(sanitizeExportFilename('../old\\Q4.csv')).toBe('Q4.csv');
		expect(sanitizeExportFilename('old／Q4.csv')).toBe('Q4.csv');
		expect(sanitizeExportFilename('=Q4\r\n"<>:*?|\0totals.csv')).toBe('Q4_totals.csv');
		expect(sanitizeExportFilename('Q4\u202efdp.csv')).toBe('Q4_fdp.csv');
		expect(sanitizeExportFilename('...--@summary...')).toBe('summary.csv');
	});

	it('falls back for empty, non-string and reserved device names', () => {
		for (const name of [
			undefined, null, 123, {}, '', '  ', '../', '..', '.csv', '---', 'CON.csv',
			'aux', 'PrN', 'NUL.', 'COM1', 'Lpt9.csv', 'COM¹.csv'
		]) {
			expect(sanitizeExportFilename(name)).toBe('export.csv');
		}
		expect(sanitizeExportFilename('', 'pdf')).toBe('export.pdf');
	});

	it('bounds multibyte names without splitting code points or clipping the extension', () => {
		const letter = '\u{20000}';
		const result = sanitizeExportFilename(letter.repeat(100), 'xlsx');
		expect(result).toBe(letter.repeat(60) + '.xlsx');
		expect(sanitizeExportFilename(result, 'xlsx')).toBe(result);
	});
});
