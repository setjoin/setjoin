import { cleanup, render, screen } from '@testing-library/svelte/svelte5';
import { afterEach, describe, expect, it } from 'vitest';
import type { ErpShellSnapshot } from '$lib/components/erp/shell-gate/shellGate';
import Page from '../../../routes/erp/shell/+page.svelte';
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

const maxId = '9223372036854775807';
const adjacentId = '9223372036854775806';
const scope = { tenantId: '9007199254740993', companyId: maxId, subjectId: 'member' };
const snapshot: ErpShellSnapshot = {
	enabled: true,
	asOf: '2026-04-01T00:05:00Z',
	session: { ...scope, companyName: 'North', guest: false },
	bindings: [
		{ ...scope, active: true, role: 'accountant' },
		{ ...scope, companyId: adjacentId, active: true, role: 'sales' },
		{ ...scope, tenantId: '9007199254740992', active: true, role: 'buyer' }
	]
};

describe('ERP shell and session capability', () => {
	afterEach(() => cleanup());

	function expectHidden(container: HTMLElement) {
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
	}

	it('defaults to OFF and hides a valid snapshot without explicit boolean enablement', async () => {
		const { container, rerender } = render(Page, { props: {} });
		expect(() => assertErpEnabled()).toThrow('ERP is disabled');
		expectHidden(container);

		for (const enabled of [undefined, null, false, 1, 'true', { enabled: true }]) {
			expect(() => assertErpEnabled(enabled)).toThrow('ERP is disabled');
			await rerender({ data: { enabled, snapshot } });
			expectHidden(container);
		}
	});

	it('withholds modules when only the route is enabled', () => {
		const data = { enabled: true, snapshot: { ...snapshot, enabled: false } };
		render(Page, { props: { data } });
		expect(screen.getByRole('status')).toHaveTextContent('ERP is turned off.');
		expect(screen.queryByRole('navigation')).toBeNull();
		expect(screen.queryByText('North')).toBeNull();
	});

	it('keeps adjacent company and tenant grants distinct through a company switch and revocation', async () => {
		const data = { enabled: true, snapshot };
		expect(() => assertErpEnabled(data.enabled)).not.toThrow();
		const { container, rerender } = render(Page, { props: { data } });
		expect(screen.getByRole('button', { name: 'Accounting' })).toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Sales' })).toBeNull();
		expect(screen.queryByRole('button', { name: 'Purchasing' })).toBeNull();

		const session = {
			...snapshot.session,
			tenantId: String(validateTenantId(scope.tenantId)),
			companyId: buildCompanyHeaders(adjacentId)['X-Company-Id'],
			companyName: 'South'
		};
		const switched = { ...snapshot, session };
		await rerender({ data: { enabled: true, snapshot: switched } });
		expect(screen.getByRole('button', { name: 'Sales' })).toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Accounting' })).toBeNull();
		expect(screen.queryByText('North')).toBeNull();

		await rerender({ data: { enabled: false, snapshot: switched } });
		expectHidden(container);
	});
});

describe('ERP company and tenant IDs', () => {
	it.each([
		{ decimal: '1', expected: 1 },
		{ decimal: '9007199254740991', expected: Number.MAX_SAFE_INTEGER },
		{ decimal: '9007199254740992', expected: '9007199254740992' },
		{ decimal: scope.tenantId, expected: scope.tenantId },
		{ decimal: maxId, expected: maxId }
	])('round-trips canonical signed i64 decimal $decimal through the company header', ({ decimal, expected }) => {
		const companyId = validateCompanyId(decimal);
		expect(companyId).toBe(expected);
		expect(validateTenantId(decimal)).toBe(expected);
		expect(buildCompanyHeaders(companyId)).toStrictEqual({ 'X-Company-Id': decimal });
	});

	it.each([
		'0', '01', '+1', '-1', ' 1', '1.0', '1e2', '１', '1\r\n',
		'9223372036854775808', '10000000000000000000', Number.MAX_SAFE_INTEGER + 1
	])('rejects noncanonical, imprecise or overflowing ID %j before header creation', (value) => {
		expect(() => validateCompanyId(value)).toThrow('Invalid companyId');
		expect(() => validateTenantId(value)).toThrow('Invalid tenantId');
		expect(() => buildCompanyHeaders(value)).toThrow(TypeError);
	});
});

describe('ERP request and export boundaries', () => {
	it('retains only validated ProblemDetails fields for a retry', () => {
		const problem = {
			status: 503,
			code: 'Ledger_busy-2',
			retryable: true,
			title: 'Ledger unavailable',
			detail: 'Report generation failed',
			type: 'urn:problem:ledger',
			instance: 'urn:request:42',
			extensions: { trace: 'report generation', companyId: maxId }
		};
		expect(redactProblemDetails(problem)).toStrictEqual({
			status: 503, code: 'Ledger_busy-2', retryable: true
		});
		expect(redactProblemDetails({ ...problem, status: 600, code: 'failed\nat report', retryable: 'true' }))
			.toStrictEqual({ status: 500 });
	});

	it('clamps pagination using the final page size so the next offset stays exact', () => {
		expect(clampPagination()).toStrictEqual({ limit: 50, offset: 0 });
		expect(clampPagination({ limit: 0, offset: -1 })).toStrictEqual({ limit: 1, offset: 0 });
		expect(clampPagination({ limit: 12.9, offset: 7.8 })).toStrictEqual({ limit: 12, offset: 7 });
		for (const [limit, size] of [[-1, 1], [12.9, 12], [Infinity, 50], [101, 100]]) {
			const page = clampPagination({ limit, offset: Number.MAX_SAFE_INTEGER });
			expect(page).toStrictEqual({ limit: size, offset: Number.MAX_SAFE_INTEGER - size });
		}
	});

	it('preserves case and punctuation in visible ASCII idempotency keys of 1 to 128 bytes', () => {
		const key = 'Ab!~'.repeat(32);
		expect(validateIdempotencyKey('!')).toBe('!');
		expect(validateIdempotencyKey(key)).toBe(key);
		for (const invalid of ['', key + 'x', 'a b', 'a\r\nb', 'a\u007f', 'é', 42]) {
			expect(() => validateIdempotencyKey(invalid)).toThrow(TypeError);
		}
	});

	it('keeps the exact company ID in a sanitized basename and applies the selected format', () => {
		const id = buildCompanyHeaders(maxId)['X-Company-Id'];
		const suggestion = '../drafts\\old／Ledger\u202e\r\n' + id + '.PDF';
		expect(sanitizeExportFilename(suggestion, 'xlsx')).toBe('Ledger_' + maxId + '.xlsx');
		expect(sanitizeExportFilename('../COM¹.csv', 'pdf')).toBe('export.pdf');
		expect(sanitizeExportFilename('balances.csv.exe')).toBe('balances_csv_exe.csv');
		const letter = '\u{20000}';
		expect(sanitizeExportFilename(letter.repeat(61))).toBe(letter.repeat(60) + '.csv');
	});
});
