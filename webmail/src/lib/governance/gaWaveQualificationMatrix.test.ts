import { describe, expect, it } from 'vitest';
import {
	coreGates, exchangeGates, gaScope, gaWaveQualificationMatrix, gaWaves,
	type ExchangeScope, type QualificationInput
} from './gaWaveQualificationMatrix';

const media = { baselineIndex: 'a'.repeat(64), patchIndex: 'b'.repeat(64) };
const legacyScope = {
	estate: 'lab-estate', deployment: 'single-node', windowsBuild: 'win-1', macBuild: '16.11.12345678',
	adSetup: 'forest-3', migrationPlan: 'sample-4', recoveryPlan: 'checkpoint-5'
};
const scope: ExchangeScope = { ...legacyScope, macChannel: 'current' };

type CoreReceipt = NonNullable<QualificationInput['core']>[number];
function coreReceipt(gate: CoreReceipt['gate']): CoreReceipt {
	return { gate, status: 'passed', reference: 'fixture-' + gate, media };
}

const core = [
	...gaWaves.flatMap(wave => wave.gates.map(coreReceipt)),
	...coreGates.map(coreReceipt)
];
const exchange = exchangeGates.map(({ id }) => ({
	gate: id, status: 'passed' as const, reference: 'fixture-' + id, scope
}));
const complete = { core, media, scope, exchange };

describe('First Core GA delivery (#796)', () => {
	it('keeps the recorded wave verdicts separate from a fresh checklist', () => {
		const report = gaWaveQualificationMatrix();
		expect(report.core.waves.map(w => [w.id, w.issue, w.recorded])).toEqual([
			['W0', 797, 'open'], ['W1', 798, 'accepted'], ['W2', 799, 'accepted'],
			['W3', 800, 'accepted'], ['W4', 801, 'accepted'], ['W5', 802, 'accepted'], ['W6', 803, 'open']
		]);
		for (const wave of report.core.waves) {
			expect(wave.missing).toEqual(wave.gates);
			expect(wave.checklistComplete).toBe(false);
		}
		expect(report.core.missing).toEqual(coreGates);
		expect(report.exchange.gates.find(g => g.issue === 5)?.recorded).toBe('closed');
		expect(report.exchange.gates.find(g => g.issue === 8)?.recorded).toBe('needs-info');
		expect(report.exchange.gates.find(g => g.issue === 2)?.recorded).toBe('pending');
		expect(gaScope.office).toEqual({ maturity: 'Beta', defaultEnabled: false });
		expect(gaScope.meet).toEqual({ maturity: 'Beta or Experimental', defaultEnabled: false });
	});

	it('never turns complete synthetic checklists into release or customer approval', () => {
		expect(gaWaveQualificationMatrix(complete)).toMatchObject({
			stage: 0, defaultEnabled: false, rolloutAuthorized: false,
			core: { release: 'hold', checklistComplete: true },
			exchange: { liveLab: 'pending', signedOff: false, checklistComplete: true }
		});
		expect(gaWaveQualificationMatrix({ core, media }).core.checklistComplete).toBe(true);
		expect(gaWaveQualificationMatrix({ scope, exchange }).exchange.checklistComplete).toBe(true);
	});

	it('requires every wave exit and Core release gate exactly once', () => {
		for (const row of core) {
			const rest = core.filter(item => item.gate !== row.gate);
			for (const rows of [rest, [...rest, { ...row, status: 'skipped' as const }], [...core, row]]) {
				expect(gaWaveQualificationMatrix({ core: rows, media }).core.checklistComplete, row.gate).toBe(false);
			}
		}
	});

	it('keeps parallel work independent and propagates missing prerequisites to W6', () => {
		for (const [gate, blockers] of [
			['administrator-decision', []], ['policy-gate', ['W3']], ['single-setjoind', ['W3']],
			['signed-v340', ['W4']], ['personal-replay', ['W5']]
		] as const) {
			const rows = core.filter(row => row.gate !== gate);
			const result = gaWaveQualificationMatrix({ core: rows, media }).core;
			expect(result.checklistComplete).toBe(false);
			expect(result.waves.find(w => w.id === 'W6')?.blockedBy).toEqual(blockers);
		}
	});

	it('requires distinct post-cut indices and operator evidence for that exact pair', () => {
		for (const baselineIndex of [gaScope.v340Index, media.patchIndex, 'unsigned', '']) {
			const pair = { ...media, baselineIndex };
			const rows = core.map(row => ({ ...row, media: pair }));
			expect(gaWaveQualificationMatrix({ core: rows, media: pair }).core.checklistComplete).toBe(false);
		}
		const rows = core.map(row => row.gate === 'isolated-restore'
			? { ...row, media: { ...media, patchIndex: 'c'.repeat(64) } } : row);
		const result = gaWaveQualificationMatrix({ core: rows, media }).core;
		expect(result.waves.find(w => w.id === 'W6')?.missing).toEqual(['isolated-restore']);
		expect(gaWaveQualificationMatrix({ core }).core.checklistComplete).toBe(false);
	});

	it('rejects array-wrapped legacy or repeated indices even when all receipts share the pair', () => {
		for (const pair of [
			{ ...media, baselineIndex: [gaScope.v340Index] as unknown as string },
			{ ...media, patchIndex: [media.baselineIndex] as unknown as string }
		]) {
			const rows = core.map(row => ({ ...row, media: pair }));
			const report = gaWaveQualificationMatrix({ ...complete, core: rows, media: pair });
			expect(report.core.checklistComplete).toBe(false);
			expect(report.core.waves.find(w => w.id === 'W6')?.missing).toContain('signed-baseline');
			expect(report.exchange.checklistComplete).toBe(true);
		}
	});
});

describe('Exchange lab preconditions (#1)', () => {
	it('keeps the two Outlook builds independent and enforces the lab, AD and migration chains', () => {
		for (const [source, dependents] of [
			[2, [11, 14]], [5, [8]], [11, []], [14, []], [16, [17]], [19, [20]]
		] as const) {
			const id = exchangeGates.find(g => g.issue === source)?.id;
			const rows = exchange.filter(row => row.gate !== id);
			const result = gaWaveQualificationMatrix({ scope, exchange: rows }).exchange;
			const incomplete = result.gates.filter(g => !g.checklistComplete).map(g => g.issue);
			expect(incomplete).toEqual([source, ...dependents, 1]);
		}
	});

	it('rejects skipped, pending, failed, conflicting and blank evidence for every lab gate', () => {
		for (const row of exchange) {
			const rest = exchange.filter(item => item.gate !== row.gate);
			const failed = { ...row, status: 'failed' as const };
			for (const rows of [
				rest, [...rest, failed], [...exchange, failed], [failed, ...exchange],
				[...rest, { ...row, status: 'pending' as const }],
				[...rest, { ...row, status: 'skipped' as const }], [...rest, { ...row, reference: '  ' }]
			]) {
				expect(gaWaveQualificationMatrix({ scope, exchange: rows }).exchange.checklistComplete, row.gate)
					.toBe(false);
			}
		}
	});

	it('binds the decision to the exact estate, deployment, builds, directory and migration plans', () => {
		for (const field of Object.keys(scope)) {
			const changed = { ...scope, [field]: 'changed' };
			expect(gaWaveQualificationMatrix({ ...complete, scope: changed }).exchange.checklistComplete).toBe(false);
		}
		const changed = { ...scope, windowsBuild: 'win-2' };
		const lab = gaWaveQualificationMatrix({ ...complete, scope: changed }).exchange.gates;
		expect(lab.filter(g => !g.checklistComplete).map(g => g.issue)).toEqual([11, 1]);
		const blank = { ...scope, adSetup: ' ' };
		const rows = exchange.map(row => ({ ...row, scope: blank }));
		expect(gaWaveQualificationMatrix({ scope: blank, exchange: rows }).exchange.checklistComplete).toBe(false);
	});

	// #14 pins both the Mac build and channel independently of Windows (mailboxes/DOX.md).
	it('rejects stale Mac samples and requires the customer decision to match the same build and channel', () => {
		for (const previous of [
			legacyScope, { ...scope, macBuild: '16.11.12345679' }, { ...scope, macChannel: 'current_preview' }
		]) {
			const stale = (gate: 'mac-outlook' | 'customer-decision') =>
				exchange.map(row => row.gate === gate ? { ...row, scope: previous } : row);
			const sample = gaWaveQualificationMatrix({ ...complete, exchange: stale('mac-outlook') });
			expect(sample.core.checklistComplete).toBe(true);
			expect(sample.exchange.gates.filter(g => !g.checklistComplete).map(g => g.issue)).toEqual([14, 1]);
			expect(sample.exchange.gates.find(g => g.issue === 1)).toMatchObject({
				scopedEvidence: true, blockedBy: [14]
			});

			const decision = gaWaveQualificationMatrix({ scope, exchange: stale('customer-decision') }).exchange;
			expect(decision.gates.find(g => g.issue === 1)).toMatchObject({
				scopedEvidence: false, blockedBy: []
			});
			expect(decision.checklistComplete).toBe(false);
		}
		expect(gaWaveQualificationMatrix(complete).exchange.checklistComplete).toBe(true);
	});

	it('keeps Mac evidence pending when the scope and every receipt lack a channel', () => {
		for (const incomplete of [legacyScope, { ...scope, macChannel: '  ' }]) {
			const rows = exchange.map(row => ({ ...row, scope: incomplete }));
			const result = gaWaveQualificationMatrix({ scope: incomplete, exchange: rows }).exchange;
			expect(result.gates.filter(g => !g.scopedEvidence).map(g => g.issue)).toEqual([14, 1]);
			expect(result.checklistComplete).toBe(false);
		}
	});

	it('freezes nested results and omits customer values and receipt references', () => {
		function checkFrozen(value: unknown): void {
			if (value === null || typeof value !== 'object') return;
			expect(Object.isFrozen(value)).toBe(true);
			for (const child of Object.values(value)) checkFrozen(child);
		}
		const report = gaWaveQualificationMatrix(complete);
		checkFrozen(report);
		checkFrozen(gaScope);
		expect(JSON.stringify(report)).not.toContain(scope.estate);
		expect(JSON.stringify(report)).not.toContain('fixture-');
	});
});
