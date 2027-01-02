import { describe, expect, it } from 'vitest';
import {
	previewRecordingComplianceMigration,
	type RecordingMigrationItem,
} from './recordingComplianceMigration';

const asOf = '2024-06-15';
const abc = 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';
const hello = '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824';
const kinds = ['recording', 'transcript', 'captions', 'investigation'] as const;

function fixture(kind: RecordingMigrationItem['source']['kind'], operation: RecordingMigrationItem['operation'] = 'archive') {
	const ref = { meetingId: 7, kind, artifactId: 4, revision: 2 };
	const policy = {
		consentRecordId: 39, expiresOn: '2024-06-30', holdIds: [81, 82],
		audience: { playback: [1, 2], search: [2, 3], export: [3] },
	};
	const converted = operation === 'convert';
	return {
		source: {
			...ref, ...policy, custodianId: 9, consent: 'granted',
			bytes: new TextEncoder().encode('abc'), sha256: abc,
		},
		operation,
		approval: {
			...ref, custodianId: 9, operation, approved: true,
			sourceSha256: abc, targetSha256: converted ? hello : abc,
		},
		candidate: {
			...ref, ...policy, holdIds: [82, 81], expirySuspended: true,
			audience: { playback: [1], search: [2], export: [] },
			sourceSha256: abc, bytes: new TextEncoder().encode(converted ? 'hello' : 'abc'),
			custodyVerified: true, conversionVerified: converted,
		},
		sourceReview: { ...ref, locationId: 44, approved: true, readOnly: true },
	} satisfies RecordingMigrationItem;
}

function preview(items: readonly RecordingMigrationItem[], day = asOf) {
	return previewRecordingComplianceMigration({ syntheticEnabled: true, asOf: day, items });
}

function decision(item: RecordingMigrationItem, day = asOf) {
	const [row] = preview([item], day).decisions;
	if (!row) throw new Error('Expected one decision for the source');
	return row;
}

describe('H13 synthetic migration preview', () => {
	it('defaults off and never reports an empty inventory as ready', () => {
		expect(previewRecordingComplianceMigration({ asOf, items: [fixture('recording')] })).toEqual({
			enabled: false, decisions: [], allReady: false, targetWrites: 0, migrationComplete: false,
		});
		expect(preview([]).allReady).toBe(false);
	});

	it('accepts narrower audiences and reordered holds without writing or claiming completion', () => {
		const items = [fixture('recording'), fixture('transcript', 'convert'), fixture('captions'), fixture('investigation')];
		const report = preview(items);
		expect(report).toMatchObject({ allReady: true, migrationComplete: false, targetWrites: 0 });
		expect(report.decisions.map(row => row.kind)).toEqual(kinds);
		expect(report.decisions.every(row => row.issues.length === 0)).toBe(true);
		expect(Object.isFrozen(report)).toBe(true);
		expect(Object.isFrozen(report.decisions)).toBe(true);
		for (const row of report.decisions) {
			expect(Object.isFrozen(row)).toBe(true);
			expect(Object.isFrozen(row.issues)).toBe(true);
			expect(row).not.toHaveProperty('bytes');
			expect(row).not.toHaveProperty('audience');
		}
	});

	it('keeps failures local even when all four artifact types share a numeric ID', () => {
		const transcript = fixture('transcript');
		const captions = fixture('captions');
		const investigation = fixture('investigation');
		const report = preview([
			fixture('recording'),
			{ ...transcript, source: { ...transcript.source, consent: 'withdrawn' } },
			{ ...captions, candidate: { ...captions.candidate, expiresOn: '2024-06-29' } },
			{ ...investigation, candidate: { ...investigation.candidate, holdIds: [81] } },
		]);
		expect(report.allReady).toBe(false);
		expect(report.decisions.map(row => row.issues)).toEqual([[], ['consent'], ['retention-changed'], ['hold-changed']]);
		expect(report.decisions.map(row => row.disposition)).toEqual([
			'ready', 'source-read-only', 'source-read-only', 'source-read-only',
		]);
	});

	it('requires a current custodian approval for the exact source and operation', () => {
		const item = fixture('transcript');
		const { approval } = item;
		for (const receipt of [
			null, fixture('recording').approval, { ...approval, approved: false },
			{ ...approval, custodianId: 1 }, { ...approval, revision: 1 }, { ...approval, meetingId: 8 },
			{ ...approval, artifactId: 5 }, { ...approval, sourceSha256: hello },
		]) {
			expect(decision({ ...item, approval: receipt }).issues).toContain('approval');
		}
		expect(decision({ ...item, operation: 'convert' }).issues).toContain('approval');
	});

	it('rejects unknown operations and artifact kinds even when receipts agree', () => {
		const item = fixture('recording', 'convert');
		Reflect.set(item, 'operation', 'copy');
		Reflect.set(item.approval, 'operation', 'copy');
		Reflect.set(item.candidate, 'conversionVerified', false);
		expect(decision(item)).toMatchObject({ disposition: 'source-read-only', issues: ['approval'] });

		const unknown = fixture('recording');
		for (const ref of [unknown.source, unknown.approval, unknown.candidate, unknown.sourceReview]) {
			Reflect.set(ref, 'kind', 'unknown');
		}
		expect(decision(unknown)).toMatchObject({
			disposition: 'blocked', issues: ['invalid-reference', 'no-controlled-source'],
		});
	});

	it('checks consent evidence and due dates for every kind, including held records', () => {
		for (const kind of kinds) {
			const item = fixture(kind);
			const { source, candidate } = item;
			for (const consent of ['unknown', 'refused', 'withdrawn'] as const) {
				expect(decision({ ...item, source: { ...source, consent } }).issues).toContain('consent');
			}
			expect(decision({ ...item, source: { ...source, consentRecordId: null } }).issues).toContain('consent');
			expect(decision({ ...item, candidate: { ...candidate, consentRecordId: 40 } }).issues).toContain('consent');
			for (const day of ['2024-06-30', '2024-07-01']) {
				expect(decision(item, day)).toMatchObject({
					disposition: 'source-read-only', issues: ['expiry-due'], sourceReviewLocationId: 44,
				});
			}
		}
	});

	it('distinguishes indefinite retention from unknown, malformed and changed schedules', () => {
		const item = fixture('recording');
		const { source, candidate } = item;
		expect(decision(item, '2024-02-30').issues).toContain('retention-unknown');
		for (const expiresOn of [null, '2024-02-30', '2024-6-30']) {
			expect(decision({
				...item, source: { ...source, expiresOn }, candidate: { ...candidate, expiresOn },
			}).issues).toContain('retention-unknown');
		}
		expect(decision({ ...item, candidate: { ...candidate, expiresOn: '2024-07-31' } }).issues)
			.toContain('retention-changed');
		expect(decision({
			...item, source: { ...source, expiresOn: 'indefinite', holdIds: [] },
			candidate: { ...candidate, expiresOn: 'indefinite', holdIds: [], expirySuspended: false },
		}).disposition).toBe('ready');
	});

	it('rejects unknown, substituted or duplicated holds and unsuspended expiry', () => {
		const item = fixture('investigation');
		const { source, candidate } = item;
		expect(decision({ ...item, source: { ...source, holdIds: null } }).issues).toContain('hold-unknown');
		for (const holdIds of [null, [], [81, 83], [81, 81]]) {
			expect(decision({ ...item, candidate: { ...candidate, holdIds } }).issues).toContain('hold-changed');
		}
		expect(decision({ ...item, candidate: { ...candidate, expirySuspended: false } }).issues)
			.toContain('hold-changed');
	});

	it('does not count missing slots as preserved holds or verified audiences', () => {
		const item = fixture('investigation');
		const holdIds = [81];
		holdIds.length = 2;
		const audience = { ...item.candidate.audience, playback: Array<number>(1) };
		expect(decision({ ...item, candidate: { ...item.candidate, holdIds, audience } })).toMatchObject({
			disposition: 'source-read-only', issues: ['hold-changed', 'playback-audience'],
		});
		Reflect.deleteProperty(item.source, 'audience');
		expect(decision(item).issues).toStrictEqual(['playback-audience', 'search-audience', 'export-audience']);
	});

	it('forbids borrowing playback, search or export rights from another operation', () => {
		const item = fixture('recording');
		const { candidate } = item;
		const audience = { playback: [3], search: [1], export: [2] };
		expect(decision({ ...item, candidate: { ...candidate, audience } }).issues).toEqual([
			'playback-audience', 'search-audience', 'export-audience',
		]);
	});

	it('hashes both byte arrays and requires identical archives even with an approved new digest', () => {
		const item = fixture('recording');
		const { source, candidate } = item;
		const bytes = new TextEncoder().encode('hello');
		expect(decision({ ...item, source: { ...source, bytes } }).issues).toContain('source-digest');
		expect(decision({ ...item, candidate: { ...candidate, bytes } }).issues).toContain('target-digest');
		expect(decision({
			...item, candidate: { ...candidate, bytes }, approval: { ...item.approval, targetSha256: hello },
		}).issues).toEqual(['target-digest']);
	});

	it('checks conversion fidelity and custody independently of matching hashes', () => {
		const item = fixture('captions', 'convert');
		const { candidate } = item;
		expect(decision({ ...item, candidate: { ...candidate, bytes: item.source.bytes } }).issues)
			.toContain('target-digest');
		expect(decision({ ...item, candidate: { ...candidate, conversionVerified: false } }).issues)
			.toEqual(['conversion']);
		for (const evidence of [{ custodyVerified: false }, { sourceSha256: hello }, { revision: 1 }]) {
			const report = preview([{ ...item, candidate: { ...candidate, ...evidence } }]);
			expect(report).toMatchObject({ allReady: false, migrationComplete: false, decisions: [
				{ disposition: 'source-read-only', issues: ['custody'], sourceReviewLocationId: 44 },
			] });
		}
	});

	it('blocks missing candidates without a matching approved read-only source destination', () => {
		const item = fixture('investigation');
		const { sourceReview } = item;
		for (const receipt of [
			null, { ...sourceReview, approved: false }, { ...sourceReview, readOnly: false },
			{ ...sourceReview, revision: 1 }, { ...sourceReview, locationId: 0 }, fixture('recording').sourceReview,
		]) {
			expect(decision({ ...item, candidate: null, sourceReview: receipt })).toMatchObject({
				disposition: 'blocked', sourceReviewLocationId: null, issues: ['missing-candidate', 'no-controlled-source'],
			});
		}
	});

	it('accounts for both duplicate rows without choosing a winning revision', () => {
		const item = fixture('recording');
		const report = preview([item, { ...item, source: { ...item.source, revision: 1 } }]);
		expect(report.decisions).toHaveLength(2);
		for (const row of report.decisions) {
			expect(row.issues).toContain('duplicate-source');
			expect(row.disposition).toBe('blocked');
		}
	});
});
