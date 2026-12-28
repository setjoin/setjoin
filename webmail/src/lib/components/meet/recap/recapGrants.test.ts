import { describe, expect, it, vi } from 'vitest';
import { recapView, type RecapGrants, type RecapSnapshot } from './recapGrants';

const scope = { organizationId: 11, meetingId: 22, memberId: 33 };
const summary = {
	citation: { kind: 'recording', sourceId: 41, versionId: 3 },
	excerpt: 'Summary only',
} as const;
const transcript = {
	citation: { kind: 'transcript', sourceId: 42, versionId: 2 },
	excerpt: 'Transcript only',
} as const;
const snapshot = {
	...scope,
	session: 'active',
	legalHold: 'clear',
	retainUntilMs: 100,
	grants: { playback: true, transcript: true, summary: true, export: true },
	summary,
	transcript,
} as const satisfies RecapSnapshot;

describe('recap grants', () => {
	it.each(Array.from({ length: 16 }, (_, mask) => mask))(
		'reads exactly the permitted excerpts for grant mask %i',
		(mask) => {
			const grants: RecapGrants = {
				playback: Boolean(mask & 1),
				transcript: Boolean(mask & 2),
				summary: Boolean(mask & 4),
				export: Boolean(mask & 8),
			};
			const readSummary = vi.fn(() => summary);
			const readTranscript = vi.fn(() => transcript);
			const view = recapView(scope, {
				...snapshot,
				grants,
				get summary() { return readSummary(); },
				get transcript() { return readTranscript(); },
			}, 99);
			expect(readSummary).toHaveBeenCalledTimes(Number(grants.summary));
			expect(readTranscript).toHaveBeenCalledTimes(Number(grants.transcript));
			expect(view).toStrictEqual({
				state: 'active',
				grants,
				summary: grants.summary ? summary : null,
				transcript: grants.transcript ? transcript : null,
			});
		},
	);

	it('checks the viewer and session before revealing even a hold', () => {
		const held = { ...snapshot, legalHold: 'active' } as const;
		for (const key of ['organizationId', 'meetingId', 'memberId'] as const) {
			expect(recapView({ ...scope, [key]: 44 }, held, 1)).toStrictEqual({ state: 'unavailable' });
			for (const id of [0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
				const invalid = { ...scope, [key]: id };
				expect(recapView(invalid, { ...held, ...invalid }, 1)).toStrictEqual({ state: 'unavailable' });
			}
		}
		for (const session of ['deleted', 'revoked'] as const) {
			expect(recapView(scope, { ...held, session }, 1)).toStrictEqual({ state: 'unavailable' });
		}
		expect(recapView(null, held, 1)).toStrictEqual({ state: 'unavailable' });
		expect(recapView(scope, null, 1)).toStrictEqual({ state: 'unavailable' });
	});

	it('blocks every operation before reading grants or excerpts on hold or expiry', () => {
		function forbidden(): never {
			throw new Error('Accessed protected data');
		}
		const blocked = (legalHold: RecapSnapshot['legalHold'], now: number) => recapView(scope, {
			...snapshot,
			legalHold,
			get grants() { return forbidden(); },
			get transcript() { return forbidden(); },
			get summary() { return forbidden(); },
		}, now);
		expect(blocked('active', 99)).toStrictEqual({ state: 'hold' });
		expect(blocked('active', 100)).toStrictEqual({ state: 'hold' });
		expect(blocked('clear', 100)).toStrictEqual({ state: 'expired' });
		expect(blocked('clear', 101)).toStrictEqual({ state: 'expired' });
		expect(blocked('unknown', 99)).toStrictEqual({ state: 'unavailable' });
	});

	it('rejects malformed clocks and retention deadlines', () => {
		for (const time of [NaN, Infinity, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
			expect(recapView(scope, snapshot, time)).toStrictEqual({ state: 'unavailable' });
			expect(recapView(scope, { ...snapshot, retainUntilMs: time }, 0))
				.toStrictEqual({ state: 'unavailable' });
		}
		expect(recapView(scope, snapshot, -1)).toStrictEqual({ state: 'unavailable' });
	});

	it('requires literal grants even for malformed runtime responses', () => {
		const grants = { playback: 1, summary: 'true', transcript: {}, export: [] } as unknown as RecapGrants;
		expect(recapView(scope, { ...snapshot, grants }, 1)).toStrictEqual({
			state: 'active',
			grants: { playback: false, summary: false, transcript: false, export: false },
			summary: null,
			transcript: null,
		});
	});

	it('omits invalid citations, blank excerpts and unrelated metadata', () => {
		const invalid = { ...summary, citation: { ...summary.citation, versionId: 0 } };
		expect(recapView(scope, { ...snapshot, summary: invalid, transcript: summary }, 1))
			.toMatchObject({ summary: null, transcript: null });
		const extra = {
			excerpt: '  Summary only  ',
			citation: { ...summary.citation, otherText: transcript.excerpt },
			raw: transcript.excerpt,
		};
		expect(recapView(scope, {
			...snapshot, summary: extra, transcript: { ...transcript, excerpt: '   ' },
		}, 1)).toStrictEqual({ state: 'active', grants: snapshot.grants, summary, transcript: null });
	});
});
