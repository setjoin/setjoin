import { SvelteSet } from 'svelte/reactivity';
import { describe, expect, it } from 'vitest';
import {
	buildZeroLegacyCutoverChecklist,
	ZERO_LEGACY_CHECKS,
	type ZeroLegacyCheckId,
	type ZeroLegacyEvidence,
	type ZeroLegacyTarget
} from './zeroLegacyCutoverChecklist';

const target: ZeroLegacyTarget = {
	candidateSha256: 'a'.repeat(64),
	v001Sha256: 'b'.repeat(64)
};
const complete: readonly ZeroLegacyEvidence[] = ZERO_LEGACY_CHECKS.map(({ id, expected, wave }) => ({
	id,
	observed: expected,
	candidateSha256: target.candidateSha256,
	...(wave === 4 ? { v001Sha256: target.v001Sha256 } : {})
}));

function replace(id: ZeroLegacyCheckId, patch: Partial<ZeroLegacyEvidence>) {
	return complete.map((item) => item.id === id ? { ...item, ...patch } : item);
}

describe('zero-legacy cutover Stage 0', () => {
	it('starts with every check pending, in local wave order', () => {
		const report = buildZeroLegacyCutoverChecklist(target);
		const ids = ZERO_LEGACY_CHECKS.map((check) => check.id);
		expect(new SvelteSet(ids).size).toBe(ids.length);
		expect([...new SvelteSet(report.rows.map((row) => row.wave))]).toEqual([1, 2, 3, 4]);
		expect(report.pendingChecks).toEqual(ids);
		expect(report.blockers).toEqual(ids);
		expect(report.stage0Ready).toBe(false);
		const enabled: false = report.enabled;
		expect(enabled).toBe(false);
	});

	it('accepts complete evidence in either order without authorizing cutover', () => {
		const reversed = Object.freeze([...complete].reverse());
		const report = buildZeroLegacyCutoverChecklist(target, reversed);
		expect(report).toEqual(buildZeroLegacyCutoverChecklist(target, complete));
		expect(report).toMatchObject({ ...target, stage0Ready: true, enabled: false, blockers: [] });
		expect(report.rows.every((row) => row.result === 'passed')).toBe(true);
		for (const value of [ZERO_LEGACY_CHECKS, ...ZERO_LEGACY_CHECKS, report, report.rows,
			...report.rows, report.pendingChecks, report.blockers]) {
			expect(Object.isFrozen(value)).toBe(true);
		}
	});

	it('requires each check even when all other waves pass', () => {
		for (const { id } of ZERO_LEGACY_CHECKS) {
			const missing = complete.filter((item) => item.id !== id);
			const pending = replace(id, { observed: 'pending' });
			for (const evidence of [missing, pending]) {
				const report = buildZeroLegacyCutoverChecklist(target, evidence);
				expect(report.stage0Ready).toBe(false);
				expect(report.pendingChecks).toEqual([id]);
				expect(report.blockers).toEqual([id]);
			}
		}
	});

	it('distinguishes residual scaffolding, lost infrastructure and failed verification', () => {
		const cases: readonly [ZeroLegacyCheckId, ZeroLegacyEvidence['observed']][] = [
			['frozen-go', 'present'], ['legacy-jwt', 'pass'], ['old-sync', 'present'],
			['active-signing', 'absent'], ['rust-infrastructure', 'absent'], ['live-schema', 'absent'],
			['contract-drift', 'fail'], ['signed-delivery', 'fail'], ['model-m', 'fail'],
			['shadow-rails', 'present'], ['pre-cut-history', 'present'], ['schema-parity', 'fail']
		];
		for (const [id, observed] of cases) {
			const report = buildZeroLegacyCutoverChecklist(target, replace(id, { observed }));
			expect(report.stage0Ready).toBe(false);
			expect(report.blockers).toEqual([id]);
			expect(report.rows.find((row) => row.id === id)?.result).toBe('failed');
		}
	});

	it('rejects duplicate observations in either order and unknown extra checks', () => {
		const extra: ZeroLegacyEvidence = { ...target, id: 'wire-shims', observed: 'present' };
		for (const evidence of [[extra, ...complete], [...complete, extra], [...complete, ...complete]]) {
			const report = buildZeroLegacyCutoverChecklist(target, evidence);
			expect(report.stage0Ready).toBe(false);
			expect(report.rows.find((row) => row.id === 'wire-shims')?.result).toBe('duplicate');
		}
		const unknown = buildZeroLegacyCutoverChecklist(target, [...complete, { ...extra, id: 'unknown' }]);
		expect(unknown.invalidEvidence).toBe(true);
		expect(unknown.stage0Ready).toBe(false);
	});

	it('binds observations to the candidate and every schema check to the raw V001 bytes', () => {
		const stale = replace('single-server', { candidateSha256: 'c'.repeat(64) });
		const report = buildZeroLegacyCutoverChecklist(target, stale);
		expect(report.blockers).toEqual(['single-server']);
		expect(report.rows.find((row) => row.id === 'single-server')?.result).toBe('candidate-mismatch');

		const schemaIds = ZERO_LEGACY_CHECKS.filter((check) => check.wave === 4).map((check) => check.id);
		const changed = buildZeroLegacyCutoverChecklist({ ...target, v001Sha256: 'd'.repeat(64) }, complete);
		expect(changed.blockers).toEqual(schemaIds);
		expect(changed.stage0Ready).toBe(false);
		const unbound = complete.map(({ id, observed, candidateSha256 }) => ({ id, observed, candidateSha256 }));
		const missing = buildZeroLegacyCutoverChecklist(target, unbound);
		expect(missing.blockers).toEqual(schemaIds);
		expect(missing.rows.find((row) => row.id === 'v001-bootstrap')?.result).toBe('baseline-mismatch');
	});

	it('rejects even matching malformed digests', () => {
		for (const invalid of ['', 'a'.repeat(63), 'A'.repeat(64), 'g'.repeat(64), target.v001Sha256 + '\n']) {
			for (const field of ['candidateSha256', 'v001Sha256'] as const) {
				const badTarget = { ...target, [field]: invalid };
				const matching = complete.map((item) => ({ ...item, [field]: invalid }));
				expect(buildZeroLegacyCutoverChecklist(badTarget, matching).stage0Ready).toBe(false);
			}
		}
	});
});
