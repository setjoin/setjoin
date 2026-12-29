import { describe, expect, it } from 'vitest';
import {
	assessNativeNotesRoundtrip as assess,
	nativeNotesFidelity,
	type NativeNotesRoundtripInput
} from './nativeNotesRoundtrip';

const stepsSha256 = 'b'.repeat(64);
const savedSha256 = 'c'.repeat(64);
const changed = 'd'.repeat(64);
const ink = { kind: 'ink', objectId: 'stroke-1', sha256: '1'.repeat(64) } as const;
const otherObjects = [
	{ kind: 'ink', objectId: 'stroke-2', sha256: '2'.repeat(64) },
	{ kind: 'media', objectId: 'audio-1', sha256: '3'.repeat(64) },
	{ kind: 'attachment', objectId: 'file-1', sha256: '4'.repeat(64) },
	{ kind: 'pageVersion', objectId: 'page-1', sha256: '5'.repeat(64) },
	{ kind: 'sectionProtection', objectId: 'section-1', sha256: '6'.repeat(64) }
] as const;

function fixture(source: keyof NativeNotesRoundtripInput['access'] = 'privateOriginal') {
	const sample = { source, sampleId: 'synthetic-2024-06-15', sha256: 'a'.repeat(64) };
	const context = {
		...sample, environmentId: 'lab-1', notebookId: 'book-1',
		authorizationId: 'permit-1', reviewerId: 'reviewer-1', role: 'editor',
		language: 'zh', region: 'CN', configurationId: 'config-1', stepsSha256,
		cloudApprovalId: 'permit-2', cloudEnvironmentId: 'cloud-lab'
	};
	return {
		access: { [source]: true },
		original: { ...sample, objects: [ink, ...otherObjects] },
		approval: { ...context, isolatedSynthetic: true },
		run: {
			reference: { ...sample, stepsSha256, copyId: 'copy-1', build: 'OneNote-16.0' },
			candidate: { ...sample, stepsSha256, copyId: 'copy-2', build: 'candidate-1' },
			savedSha256,
			evidence: {
				...context, savedSha256, reviewId: 'review-1', reviewAccepted: true,
				referenceCopyId: 'copy-1', referenceBuild: 'OneNote-16.0',
				candidateCopyId: 'copy-2', candidateBuild: 'candidate-1',
				importEditSave: true, reopen: true, reedit: true, nativeSync: true,
				unknownObjectsPreserved: true, permissionsPreserved: true,
				objects: [...otherObjects, ink]
			}
		}
	} satisfies NativeNotesRoundtripInput;
}

const input = fixture();
const { original, approval, run } = input;
const { candidate, evidence } = run;
type Evidence = NonNullable<NonNullable<NativeNotesRoundtripInput['run']>['evidence']>;

function observe(patch: Partial<Evidence>) {
	return assess({ ...input, run: { ...run, evidence: { ...evidence, ...patch } } });
}

describe('E12 native notes synthetic round trip', () => {
	it('keeps complete, reordered object evidence unverified and immutable', () => {
		const report = assess(input);
		expect(report.scope).toBe('synthetic');
		expect(report.status).toBe('unverified');
		expect(report.overwriteAllowed).toBe(false);
		expect(report.blockers).toEqual([]);
		expect(report.steps).toEqual({
			importEditSave: 'recorded', reopen: 'recorded', reedit: 'recorded', nativeSync: 'recorded'
		});
		expect(report.fidelity).toHaveLength(6);
		expect(report.fidelity.every((row) => row.result === 'match')).toBe(true);
		expect(report.originalLookup).toEqual({
			source: 'privateOriginal', sampleId: original.sampleId, sha256: original.sha256
		});
		expect(report.binding).toMatchObject({
			sha256: original.sha256, stepsSha256, savedSha256, reviewId: evidence.reviewId,
			referenceBuild: run.reference.build, candidateBuild: candidate.build,
			authorizationId: approval.authorizationId, reviewerId: approval.reviewerId
		});
		for (const item of [nativeNotesFidelity, report, report.steps, report.originalLookup, report.binding,
			report.blockers, report.fidelity, ...report.fidelity]) {
			expect(Object.isFrozen(item)).toBe(true);
		}
		expect(Object.isFrozen(original)).toBe(false);
	});

	it('lists every pending category without an original or observations', () => {
		const report = assess({ access: {} });
		expect(report.blockers).toEqual(['missing-original']);
		expect(report.originalLookup).toBeNull();
		expect(report.fidelity.map((row) => row.kind)).toEqual([
			'ink', 'media', 'attachment', 'pageVersion', 'sectionProtection'
		]);
		expect(report.fidelity.every((row) => row.result === 'unverified')).toBe(true);
		expect(Object.values(report.steps).every((step) => step === 'unverified')).toBe(true);
		expect(assess({ access: input.access, original, approval }).blockers).toEqual(['missing-run']);
	});

	it.each(['privateOriginal', 'sharedCopy', 'mailReference'] as const)(
		'cannot substitute other permissions for %s', (source) => {
			const scoped = fixture(source);
			const access = { privateOriginal: true, sharedCopy: true, mailReference: true, [source]: false };
			const denied = assess({ ...scoped, access });
			expect(denied.blockers).toEqual(['source-denied']);
			expect(denied.originalLookup).toBeNull();
			for (const value of [original.sampleId, original.sha256, ink.objectId, ink.sha256, savedSha256]) {
				expect(JSON.stringify(denied)).not.toContain(value);
			}
			const allowed = assess(scoped);
			expect(allowed.blockers).toEqual([]);
			expect(allowed.originalLookup !== null).toBe(source === 'privateOriginal');
		}
	);

	it.each(['sharedCopy', 'mailReference'] as const)(
		'does not return a %s as the original when private access is also granted', (source) => {
			const scoped = fixture(source);
			const report = assess({ ...scoped, access: { ...scoped.access, privateOriginal: true } });
			expect(report.blockers).toEqual([]);
			expect(report.binding?.source).toBe(source);
			expect(report.originalLookup).toBeNull();
		}
	);

	it('requires an isolated approved notebook, operator context and reviewer bound to the sample', () => {
		for (const patch of [
			{ isolatedSynthetic: false }, { environmentId: '' }, { notebookId: '' }, { reviewerId: ' ' },
			{ authorizationId: '' }, { configurationId: '' }, { language: '' }, { region: '' },
			{ role: '' }, { sha256: changed }, { stepsSha256: 'short' }
		]) {
			const report = assess({ ...input, approval: { ...approval, ...patch } });
			expect(report.blockers).toEqual(['missing-approval']);
			expect(report.steps.reopen).toBe('unverified');
		}
		expect(observe({ reviewId: '' }).blockers).toContain('missing-review');
		expect(observe({ reviewAccepted: false }).blockers).toContain('review-rejected');
	});

	it('withholds private lookup without access evidence and discards runs missing either copy', () => {
		const denied = assess({ ...input, access: null as unknown as NativeNotesRoundtripInput['access'] });
		expect(denied).toMatchObject({ blockers: ['source-denied'], originalLookup: null, binding: null });
		for (const key of ['reference', 'candidate'] as const) {
			const report = assess({ ...input, run: { ...run, [key]: null } });
			expect(report).toMatchObject({ blockers: ['invalid-copies'], binding: null });
			expect(Object.values(report.steps).every(step => step === 'unverified')).toBe(true);
		}
	});

	it('requires independent copies with builds, the same input and the approved operations', () => {
		for (const patch of [
			{ copyId: run.reference.copyId }, { build: '' }, { sampleId: 'other' },
			{ sha256: changed }, { stepsSha256: changed }
		]) {
			const report = assess({ ...input, run: { ...run, candidate: { ...candidate, ...patch } } });
			expect(report.blockers).toEqual(['invalid-copies']);
			expect(report.steps.reedit).toBe('unverified');
		}
	});

	it('discards observations when a copy, build or approved review context changes', () => {
		const { reference } = run;
		const changes = [
			{ environmentId: 'lab-2' }, { notebookId: 'book-2' }, { authorizationId: 'permit-3' },
			{ reviewerId: 'reviewer-2' }, { role: 'owner' }, { language: 'en' }, { region: 'US' },
			{ configurationId: 'config-2' }
		];
		for (const report of [
			assess({ ...input, run: { ...run, reference: { ...reference, copyId: 'copy-3' } } }),
			assess({ ...input, run: { ...run, reference: { ...reference, build: 'OneNote-16.1' } } }),
			assess({ ...input, run: { ...run, candidate: { ...candidate, copyId: 'copy-3' } } }),
			assess({ ...input, run: { ...run, candidate: { ...candidate, build: 'candidate-2' } } }),
			...changes.map((patch) => assess({ ...input, approval: { ...approval, ...patch } }))
		]) {
			expect(report.blockers).toEqual(['unbound-evidence']);
			expect(report.binding).toBeNull();
			expect(report.fidelity.every((row) => row.observedSha256 === null)).toBe(true);
			expect(Object.values(report.steps).every((step) => step === 'unverified')).toBe(true);
			expect(report.overwriteAllowed).toBe(false);
		}
	});

	it('discards evidence for a different source, sample, operation or unchanged or mismatched save', () => {
		function withSavedDigest(sha256: string) {
			return assess({
				...input,
				run: { ...run, savedSha256: sha256, evidence: { ...evidence, savedSha256: sha256 } }
			});
		}
		for (const report of [
			observe({ source: 'sharedCopy' }), observe({ sampleId: 'other' }), observe({ sha256: changed }),
			observe({ stepsSha256: changed }), observe({ savedSha256: changed }),
			withSavedDigest('invalid'), withSavedDigest(original.sha256)
		]) {
			expect(report.blockers).toEqual(['unbound-evidence']);
			expect(report.binding).toBeNull();
			expect(report.fidelity.every((row) => row.observedSha256 === null)).toBe(true);
			expect(report.steps.reopen).toBe('unverified');
		}
	});

	it('separates reopen, further editing and separately approved cloud sync', () => {
		const report = assess({
			...input, approval: { ...approval, cloudApprovalId: '' },
			run: { ...run, evidence: { ...evidence, reedit: false } }
		});
		expect(report.steps).toMatchObject({ reopen: 'recorded', reedit: 'failed', nativeSync: 'unverified' });
		expect(report.blockers).toEqual(['missing-cloud-approval', 'incomplete-roundtrip']);
		expect(observe({ nativeSync: false }).steps.nativeSync).toBe('failed');
	});

	it('keeps local observations but discards sync evidence from a different cloud approval or environment', () => {
		for (const patch of [{ cloudApprovalId: 'permit-3' }, { cloudEnvironmentId: 'new-cloud' }]) {
			const report = assess({ ...input, approval: { ...approval, ...patch } });
			expect(report.steps).toMatchObject({ reopen: 'recorded', reedit: 'recorded', nativeSync: 'unverified' });
			expect(report.blockers).toEqual(['missing-cloud-approval', 'incomplete-roundtrip']);
		}
	});

	it('blocks fidelity for a malformed reference or observed object list', () => {
		const objects = {} as unknown as typeof original.objects;
		for (const report of [observe({ objects }), assess({ ...input, original: { ...original, objects } })]) {
			expect(report.blockers).toContain('fidelity');
			expect(report.fidelity.some(row => row.result === 'match')).toBe(false);
		}
	});

	it('blocks an empty object slot even when all identifiable objects match', () => {
		const objects = [...original.objects];
		objects.length += 1;
		expect(observe({ objects }).blockers).toEqual(['unknown-objects']);
		expect(assess({ ...input, original: { ...original, objects } }).blockers).toEqual(['unknown-objects']);
	});

	it('never infers a missing stroke from its sibling or accepts duplicate and extra objects', () => {
		const extra = { ...ink, objectId: 'stroke-3' };
		const report = observe({ objects: [...otherObjects, otherObjects[0], extra] });
		expect(report.fidelity.slice(0, 3)).toMatchObject([
			{ objectId: 'stroke-1', result: 'unverified' },
			{ objectId: 'stroke-2', result: 'duplicate' },
			{ objectId: 'stroke-3', result: 'unexpected' }
		]);
		expect(report.blockers).toContain('fidelity');
	});

	it('allows only the exact documented difference for the specified object', () => {
		const approvedDifference = { decisionId: 'decision-1', observedSha256: changed };
		const manifest = { ...original, objects: [{ ...ink, approvedDifference }, ...otherObjects] };
		const objects = [{ ...ink, sha256: changed }, ...otherObjects];
		expect(observe({ objects }).blockers).toContain('fidelity');
		const report = assess({ ...input, original: manifest, run: { ...run, evidence: { ...evidence, objects } } });
		expect(report.fidelity[0]).toMatchObject({ result: 'approved-difference', decisionId: 'decision-1' });
		expect(report.status).toBe('unverified');
		const drift = assess({ ...input, original: manifest, run: {
			...run, evidence: { ...evidence, objects: [{ ...ink, sha256: 'e'.repeat(64) }, ...otherObjects] }
		} });
		expect(drift.fidelity[0]).toMatchObject({ result: 'difference', decisionId: null });
		expect(drift.blockers).toContain('fidelity');
	});

	it('blocks destructive loss and retains the authorized original for lookup', () => {
		const report = observe({ unknownObjectsPreserved: false, permissionsPreserved: false });
		expect(report.blockers).toEqual(['unknown-objects', 'permissions']);
		expect(report.overwriteAllowed).toBe(false);
		expect(report.originalLookup?.sha256).toBe(original.sha256);
	});

	it.each([
		{ field: 'unknownObjectsPreserved', value: false, blocker: 'unknown-objects' },
		{ field: 'unknownObjectsPreserved', value: 'missing', blocker: 'unknown-objects' },
		{ field: 'permissionsPreserved', value: false, blocker: 'permissions' },
		{ field: 'permissionsPreserved', value: 'missing', blocker: 'permissions' }
	] as const)(
		'blocks each preservation loss independently and keeps the private original ($field = $value)',
		({ field, value, blocker }) => {
			const baseline = fixture('privateOriginal');
			const baselineBefore = structuredClone(baseline);
			const { source, sampleId, sha256 } = baselineBefore.original;
			const lookup = { source, sampleId, sha256 };
			const { [field]: preserved, ...rest } = baseline.run.evidence;
			expect(preserved).toBe(true);
			const partial = value === 'missing' ? rest : { ...rest, [field]: value };
			const loss = { ...baseline, run: { ...baseline.run, evidence: partial } };
			const lossBefore = structuredClone(loss);

			const report = assess(loss);
			expect(report.blockers).toStrictEqual([blocker]);
			expect(report.fidelity).toHaveLength(6);
			expect(report.fidelity.every((row) => row.result === 'match')).toBe(true);
			expect(report.steps).toStrictEqual({
				importEditSave: 'recorded', reopen: 'recorded', reedit: 'recorded', nativeSync: 'recorded'
			});
			expect(report.status).toBe('unverified');
			expect(report.overwriteAllowed).toBe(false);
			expect(report.originalLookup).toStrictEqual(lookup);
			expect(loss).toStrictEqual(lossBefore);
			expect(baseline).toStrictEqual(baselineBefore);

			const retry = assess(baseline);
			expect(retry.blockers).toStrictEqual([]);
			expect(retry.originalLookup).toStrictEqual(lookup);
			expect(retry.overwriteAllowed).toBe(false);
			expect(report.blockers).toStrictEqual([blocker]);
			expect(baseline).toStrictEqual(baselineBefore);
			expect(loss).toStrictEqual(lossBefore);
		}
	);

	it('requires explicit preservation evidence even with matching object digests', () => {
		const { unknownObjectsPreserved, permissionsPreserved, ...partial } = evidence;
		expect([unknownObjectsPreserved, permissionsPreserved]).toEqual([true, true]);
		const report = assess({ ...input, run: { ...run, evidence: partial } });
		expect(report.blockers).toEqual(['unknown-objects', 'permissions']);
		expect(report.overwriteAllowed).toBe(false);
	});
});
