import { describe, expect, it } from 'vitest';
import { CLIENTS, JOURNEYS, PROBE, PROTOCOLS, validateScorecard, type ScorecardCell } from './scorecard';

const evidence = {
	referenceLabVerified: true,
	cleanRoom: true,
	execution: 'live_client',
	artifactSha256: 'a'.repeat(64)
} as const;

const pass: ScorecardCell = {
	client: 'Outlook2024Ltsc',
	journey: 'AutodiscoverSignIn',
	outcome: 'pass',
	evidence
};

function result(cell: ScorecardCell) {
	const row = validateScorecard([cell]).rows.find((entry) => entry.journey === cell.journey);
	return row?.cells.find((entry) => entry.client === cell.client);
}

describe('Exchange clean-room scorecard', () => {
	it('keeps the full baseline pending when no results are supplied', () => {
		const score = validateScorecard();
		expect(score.required).toEqual({ verified: 0, pending: 21, failed: 0 });
		expect(score.probe).toEqual({ verified: 0, pending: 7, failed: 0 });
		expect(score.rows).toHaveLength(7);
		for (const row of score.rows) {
			expect(row.cells.map((cell) => cell.client)).toEqual([
				'Outlook2024Ltsc', 'AndroidOutlook', 'IosOutlook', 'IosMailProbe'
			]);
			expect(row.cells.every((cell) => cell.status === 'pending')).toBe(true);
		}
	});

	it('counts exactly 21 Outlook passes independently of all seven probe outcomes', () => {
		const cells = CLIENTS.flatMap((client, i) =>
			JOURNEYS.map((journey, j): ScorecardCell => ({
				client,
				journey,
				outcome: client === PROBE ? 'fail' : 'pass',
				evidence: { ...evidence, artifactSha256: (i * 7 + j + 1).toString(16).padStart(64, '0') },
				revokedProtocols: PROTOCOLS,
				migration: { messagesLost: 0, messagesDuplicated: 0 }
			}))
		);
		const score = validateScorecard(Object.freeze(cells));
		expect(score.required).toEqual({ verified: 21, pending: 0, failed: 0 });
		expect(score.probe).toEqual({ verified: 0, pending: 0, failed: 7 });
		expect(validateScorecard(cells.filter((cell) => cell.client !== PROBE)).required).toEqual(score.required);
		expect(validateScorecard([...cells].reverse())).toEqual(score);
	});

	it('requires a verified live clean-room observation and a nonblank artifact fingerprint', () => {
		for (const proof of [
			undefined,
			{ ...evidence, referenceLabVerified: false },
			{ ...evidence, cleanRoom: false },
			{ ...evidence, execution: 'synthetic' as const },
			...['', '   ', '0'.repeat(64), 'a'.repeat(63), 'g'.repeat(64)].map((artifactSha256) =>
				({ ...evidence, artifactSha256 }))
		]) {
			expect(result({ ...pass, evidence: proof })?.status).toBe('pending');
		}
		expect(result({ ...pass, outcome: 'unverified' })?.status).toBe('pending');
		expect(result({ ...pass, outcome: 'fail', evidence: undefined })?.status).toBe('failed');
	});

	it('rejects duplicate cells and reused evidence regardless of record order', () => {
		const failure: ScorecardCell = { ...pass, outcome: 'fail' };
		const repeated: ScorecardCell = { ...pass, client: 'AndroidOutlook' };
		for (const cells of [[pass, failure], [failure, pass]]) {
			const score = validateScorecard(cells);
			expect(score.required).toEqual({ verified: 0, pending: 20, failed: 1 });
			expect(score.rows[0].cells[0].reason).toBe('duplicate');
		}
		const score = validateScorecard([pass, repeated]);
		expect(score.required).toEqual({ verified: 0, pending: 19, failed: 2 });
		expect(score.rows[0].cells[0].reason).toBe('reused');
		expect(validateScorecard([repeated, pass])).toEqual(score);
	});

	it('keeps probe evidence separate and rejects a probe copying an Outlook artifact', () => {
		const probe: ScorecardCell = { ...pass, client: PROBE };
		const alone = validateScorecard([probe]);
		expect(alone.required.verified).toBe(0);
		expect(alone.probe.verified).toBe(1);
		const shared = validateScorecard([probe, pass]);
		expect(shared.required).toEqual({ verified: 1, pending: 20, failed: 0 });
		expect(shared.probe).toEqual({ verified: 0, pending: 6, failed: 1 });
	});

	it('requires six distinct denials including NSPI as well as MAPI/HTTP', () => {
		const disable: ScorecardCell = { ...pass, journey: 'AdDisableCrossProtocolRevocation' };
		expect(result(disable)?.status).toBe('pending');
		for (const omitted of PROTOCOLS) {
			const partial = PROTOCOLS.filter((protocol) => protocol !== omitted);
			expect(result({ ...disable, revokedProtocols: [...partial, partial[0]] })).toMatchObject({
				status: 'pending', reason: 'revocation'
			});
		}
		expect(result({ ...disable, revokedProtocols: PROTOCOLS })?.status).toBe('verified');
	});

	it('requires explicit zeros and distinguishes incomplete reconciliation from observed loss', () => {
		const cutover: ScorecardCell = { ...pass, journey: 'MigrationCutoverZeroLossZeroDup' };
		expect(result(cutover)?.status).toBe('pending');
		for (const messagesLost of [NaN, -1, 0.5, Infinity]) {
			expect(result({ ...cutover, migration: { messagesLost, messagesDuplicated: 0 } })?.status)
				.toBe('pending');
		}
		for (const [messagesLost, messagesDuplicated] of [[1, 0], [0, 1]]) {
			expect(result({ ...cutover, migration: { messagesLost, messagesDuplicated } })).toMatchObject({
				status: 'failed', reason: 'discrepancy'
			});
		}
		expect(result({ ...cutover, migration: { messagesLost: 0, messagesDuplicated: 0 } })?.status)
			.toBe('verified');
	});
});
