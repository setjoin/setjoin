import { describe, expect, it } from 'vitest';
import {
	evaluateApplicabilityEvidence,
	type ApplicabilityEvidence,
	type ApplicabilityScope,
	type EvidenceColumn
} from './applicabilityEvidence';

const viewer = { tenantId: 'tenant-a', canReadEvidence: true };
const today = '2024-06-15';
const current: ApplicabilityScope = {
	tenantId: viewer.tenantId,
	appId: 'sheets',
	featureId: 'tables',
	platform: 'windows',
	workflow: 'edit-save-reopen',
	version: '1.2.0',
	buildHash: 'a'.repeat(64),
	configDigest: 'b'.repeat(64),
	policyRevision: 1,
	roleRevision: 2,
	keyRevision: 3
};

const columns: readonly EvidenceColumn[] = [
	'businessOutcome', 'fileRoundTrip', 'legacyClient', 'permissions', 'history'
];

// Synthetic fixtures exercise the contract for a future server-attested live source.
function receipts(scope = current, firstId = 1): ApplicabilityEvidence[] {
	return columns.map((column, index) => ({
		scope,
		column,
		evidenceId: firstId + index,
		source: 'live',
		approval: 'approved',
		expected: 'available',
		actual: 'available',
		observedAt: '2024-06-01',
		expiresAt: '2024-07-01'
	}));
}

function withHistory(change: Partial<ApplicabilityEvidence>, asOf = today) {
	const evidence = receipts().map((entry) =>
		entry.column === 'history' ? { ...entry, ...change } : entry
	);
	return evaluateApplicabilityEvidence(viewer, [{ current, evidence }], asOf)[0];
}

describe('admin workflow applicability', () => {
	it('requires all five independent columns and freezes only the projected results', () => {
		const evidence = receipts();
		const rows = evaluateApplicabilityEvidence(viewer, [{ current, evidence }], today);
		const [row] = rows;
		expect(row).toMatchObject({
			appId: 'sheets', featureId: 'tables', platform: 'windows',
			version: '1.2.0', workflow: 'edit-save-reopen', state: 'available'
		});
		expect(Object.keys(row.columns)).toEqual(columns);
		for (const column of columns) {
			expect(row.columns[column]).toMatchObject({ state: 'available', reason: 'verified' });
			expect(Object.isFrozen(row.columns[column])).toBe(true);
		}
		expect([rows, row, row.columns].every(Object.isFrozen)).toBe(true);
		expect(Object.isFrozen(evidence[0])).toBe(false);
	});

	it.each(columns)('keeps a missing %s unknown even when every other check passes', (column) => {
		const evidence = receipts().filter((entry) => entry.column !== column);
		const [row] = evaluateApplicabilityEvidence(viewer, [{ current, evidence }], today);
		expect(row.state).toBe('unknown');
		expect(row.columns[column]).toEqual({
			state: 'unknown', reason: 'missing', evidenceId: null, expected: null, actual: null
		});
	});

	// J04 admin_applicability::report rejects DuplicateReceipt across the entire report.
	const ambiguous = {
		state: 'pending', reason: 'ambiguous', evidenceId: null, expected: null, actual: null
	};

	it('holds both claims for review when one receipt backs two columns in either order', () => {
		const evidence = receipts().map((entry) =>
			entry.column === 'history' ? { ...entry, evidenceId: 1 } : entry
		);
		for (const entries of [evidence, [...evidence].reverse()]) {
			const [row] = evaluateApplicabilityEvidence(viewer, [{ current, evidence: entries }], today);
			expect(row.state).toBe('pending');
			expect(row.columns.businessOutcome).toEqual(ambiguous);
			expect(row.columns.history).toEqual(ambiguous);
			expect(Object.isFrozen(row.columns.history)).toBe(true);
			expect(row.columns.permissions).toMatchObject({ state: 'available', evidenceId: 4 });
		}
	});

	it('counts a competing incomplete receipt even if its own column is already ambiguous', () => {
		const evidence = receipts();
		evidence.push({ ...evidence[0], evidenceId: 5, approval: 'pending', actual: null });
		const [row] = evaluateApplicabilityEvidence(viewer, [{ current, evidence }], today);
		expect(row.columns.businessOutcome).toEqual(ambiguous);
		expect(row.columns.history).toEqual(ambiguous);
	});

	it.each(['businessOutcome', 'history'] as const)(
		'checks %s across apps and clears the conflict on a fresh report',
		(column) => {
			const other = { ...current, appId: 'docs' };
			const first = { current, evidence: receipts() };
			const second = {
				current: other,
				evidence: receipts(other, 6).map((entry) =>
					entry.column === column ? { ...entry, evidenceId: 1 } : entry
				)
			};
			const [sheets, docs] = evaluateApplicabilityEvidence(viewer, [first, second], today);
			expect(sheets.columns.businessOutcome).toEqual(ambiguous);
			expect(docs.columns[column]).toEqual(ambiguous);
			expect(evaluateApplicabilityEvidence(viewer, [first], today)[0].state).toBe('available');
		}
	);

	it('keeps repeated invalid IDs unknown', () => {
		const evidence = receipts().map((entry) => ({ ...entry, evidenceId: 0 }));
		const [row] = evaluateApplicabilityEvidence(viewer, [{ current, evidence }], today);
		for (const cell of Object.values(row.columns)) {
			expect(cell).toEqual({
				state: 'unknown', reason: 'invalid_receipt', evidenceId: null, expected: null, actual: null
			});
		}
	});

	it.each([
		{ change: { version: '1.3.0' }, reason: 'version_changed' },
		{ change: { buildHash: 'c'.repeat(64) }, reason: 'build_changed' },
		{ change: { configDigest: 'd'.repeat(64) }, reason: 'config_changed' },
		{ change: { policyRevision: 2 }, reason: 'policy_changed' },
		{ change: { roleRevision: 3 }, reason: 'role_changed' },
		{ change: { keyRevision: 4 }, reason: 'key_changed' }
	])('invalidates only the changed target on $reason', ({ change, reason }) => {
		const other = { ...current, appId: 'docs', featureId: 'paragraphs' };
		const [changed, unchanged] = evaluateApplicabilityEvidence(viewer, [
			{ current: { ...current, ...change }, evidence: receipts() },
			{ current: other, evidence: receipts(other, 6) }
		], today);
		expect(changed.state).toBe('stale');
		for (const cell of Object.values(changed.columns)) {
			expect(cell).toMatchObject({ state: 'stale', reason });
		}
		expect(unchanged.state).toBe('available');
	});

	it.each(['tenantId', 'appId', 'platform', 'workflow', 'featureId'] as const)(
		'never borrows evidence or exposes references across %s boundaries',
		(field) => {
			const row = withHistory({ scope: { ...current, [field]: 'other' }, evidenceId: 98765 });
			expect(row.columns.history).toMatchObject({ reason: 'missing', evidenceId: null });
			expect(row.state).toBe('unknown');
			expect(row.columns.permissions.state).toBe('available');
			const overlap = withHistory({ scope: { ...current, [field]: 'other' }, evidenceId: 4 });
			expect(overlap.columns.permissions).toMatchObject({ state: 'available', evidenceId: 4 });
		}
	);

	it('omits foreign rows, denies unauthorized viewers and projects only safe fields', () => {
		const foreign = { ...current, tenantId: 'tenant-b', appId: 'other' };
		const targets = [
			{ current: foreign, evidence: receipts(foreign) },
			{
				current: { ...current, secret: 'private' },
				evidence: receipts().map((entry) => ({ ...entry, rawMaterial: 'private' }))
			}
		];
		expect(evaluateApplicabilityEvidence({ ...viewer, canReadEvidence: false }, targets, today)).toEqual([]);
		expect(evaluateApplicabilityEvidence({ ...viewer, tenantId: '' }, targets, today)).toEqual([]);
		const rows = evaluateApplicabilityEvidence(viewer, targets, today);
		expect(rows).toHaveLength(1);
		expect(rows[0].columns.history.evidenceId).toBe(5);
		expect(JSON.stringify(rows)).not.toContain('private');
		expect(JSON.stringify(rows)).not.toContain(current.buildHash);
		expect(JSON.stringify(rows)).not.toContain(current.configDigest);
	});

	it.each(['synthetic', 'installation', 'screenshot', 'simulation'] as const)(
		'keeps %s pending despite a matching outcome and approval',
		(source) => {
			const row = withHistory({ source });
			expect(row.state).toBe('pending');
			expect(row.columns.history.reason).toBe('unverified');
		}
	);

	it('distinguishes unapproved, incomplete, withdrawn and conflicting evidence', () => {
		expect(withHistory({ approval: null }).columns.history.reason).toBe('approval_required');
		expect(withHistory({ approval: 'pending' }).state).toBe('pending');
		expect(withHistory({ actual: null }).columns.history.reason).toBe('missing_outcome');
		expect(withHistory({ expected: null }).state).toBe('pending');
		expect(withHistory({ approval: 'withdrawn' }).columns.history).toMatchObject({
			state: 'stale', reason: 'withdrawn'
		});
		const evidence = receipts();
		const withdrawn = { ...evidence[0], approval: 'withdrawn' } as const;
		for (const entries of [[withdrawn, ...evidence], [...evidence, withdrawn]]) {
			const [row] = evaluateApplicabilityEvidence(viewer, [{ current, evidence: entries }], today);
			expect(row.columns.businessOutcome).toMatchObject({ state: 'pending', reason: 'ambiguous' });
			expect(row.state).toBe('pending');
		}
	});

	it('retains a reviewable discrepancy and never treats an expected limit as available', () => {
		const row = withHistory({ actual: 'unavailable' });
		expect(row.state).toBe('restricted');
		expect(row.columns.history).toEqual({
			evidenceId: 5, expected: 'available', actual: 'unavailable',
			state: 'restricted', reason: 'outcome_mismatch'
		});
		expect(withHistory({ expected: 'restricted', actual: 'restricted' }).columns.history.reason)
			.toBe('limited');
	});

	it('expires at the exact UTC boundary and never promotes an exception to full availability', () => {
		const before = '2024-06-14T23:59:59.999Z';
		expect(withHistory({ expiresAt: today }, before).state).toBe('available');
		expect(withHistory({ expiresAt: today }).columns.history).toMatchObject({
			state: 'stale', reason: 'expired'
		});
		const exception = { approval: 'exception', exceptionExpiresAt: today } as const;
		expect(withHistory(exception, before).columns.history).toMatchObject({
			state: 'restricted', reason: 'active_exception'
		});
		expect(withHistory(exception).columns.history).toMatchObject({
			state: 'stale', reason: 'exception_expired'
		});
		expect(withHistory({ approval: 'exception' }).state).toBe('unknown');
	});

	it('fails closed on malformed bindings, invalid references and uncertain times', () => {
		for (const scope of [
			{ ...current, buildHash: '' }, { ...current, configDigest: 'wrong' },
			{ ...current, roleRevision: -1 }
		]) {
			expect(withHistory({ scope }).columns.history.reason).toBe('invalid_scope');
			const [row] = evaluateApplicabilityEvidence(viewer, [
				{ current: scope, evidence: receipts(scope) }
			], today);
			expect(row.state).toBe('unknown');
		}
		expect(withHistory({ evidenceId: 0 }).columns.history.evidenceId).toBeNull();
		expect(withHistory({}, 'invalid').state).toBe('unknown');
		expect(withHistory({ observedAt: '2024-06-16' }).state).toBe('unknown');
		expect(withHistory({ expiresAt: '2024-06-31' }).state).toBe('unknown');
		expect(withHistory({ exceptionExpiresAt: 'invalid' }).state).toBe('unknown');
	});
});
