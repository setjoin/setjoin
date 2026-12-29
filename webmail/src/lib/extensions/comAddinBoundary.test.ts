import { describe, expect, it, vi } from 'vitest';
import {
	inspectComAddinBoundary, type ComAddinContext, type ComAddinPackage, type ComAddinStep, type ComAddinTrace
} from './comAddinBoundary';
import { inspectOfficeJsManifest } from './officeJsHost';

const original: ComAddinPackage = {
	kind: 'com', progId: 'Fixture.Titles', sha256: 'a'.repeat(64), signer: 'fixture-publisher',
	application: 'PowerPoint', bitness: 64
};
const capabilities = {
	commands: ['ReadTitle'], lifecycleHooks: ['SelectionChanged'], taskPanes: [],
	requirements: { PowerPointApi: '1.1' }, permissions: ['ReadDocument']
};
const web = inspectOfficeJsManifest({
	kind: 'office-js', id: 'fixture.web', source: 'https://example.org/title', host: 'PowerPoint',
	version: '1', minHostVersion: '16', ...capabilities
}, { host: 'PowerPoint', version: '16', matrix: { PowerPoint: { '16': capabilities } } });
const rule: ComAddinContext['allowlist'][number] = {
	original,
	operations: [
		{ phase: 'command', member: 'Inspect', web: { addinId: 'fixture.web', entry: 'ReadTitle' } },
		{ phase: 'property-get', member: 'Slide.Name' },
		{ phase: 'method', member: 'Slide.Select' },
		{ phase: 'event', member: 'Selection', web: { addinId: 'fixture.web', entry: 'SelectionChanged' } },
		{ phase: 'event', member: 'Changed' }
	]
};
const context: ComAddinContext = {
	host: 'windows-office', application: 'PowerPoint', officeBitness: 64,
	isolated: true, signature: 'verified', allowlist: [rule], web
};

function step(
	phase: ComAddinStep['phase'], sessionAfter: string, member: string | null = null,
	input: string | null = null, output: string | null = null
): ComAddinStep {
	return { phase, member, input, output, outcome: 'ok', sessionAfter };
}

const steps = [
	step('discovery', 'found'),
	step('load', 'loaded'),
	step('command', 'active', 'Inspect'),
	step('property-get', 'active', 'Slide.Name', 'slide-1', 'Title'),
	step('method', 'active', 'Slide.Select', 'slide-1'),
	step('event', 'active', 'Selection'),
	step('event', 'active', 'Changed'),
	step('release', 'released'),
	step('unload', 'closed')
];
const reference: ComAddinTrace = {
	sampleId: 'titles-01', inputSha256: 'b'.repeat(64), build: '16.0.1', original,
	role: 'editor', language: 'en', region: 'US', configurationId: 'isolated-01', steps
};
const candidate: ComAddinTrace = {
	...reference, build: '16.0.2', original: { ...original }, steps: steps.map(item => ({ ...item }))
};

function review(policy: Partial<ComAddinContext> = {}, changes: Partial<ComAddinTrace> = {}) {
	return inspectComAddinBoundary(reference, { ...candidate, ...changes }, { ...context, ...policy });
}

describe('synthetic original COM boundary', () => {
	it('keeps every stage separate and never certifies or executes an exact match', () => {
		const result = review();
		expect(result).toMatchObject({
			reference: { build: '16.0.1' }, candidate: { build: '16.0.2' },
			session: 'unloaded', stop: null, traceComparison: 'identical',
			nativeExecution: 'blocked', originalCompatibility: 'unverified'
		});
		expect(result.rows.map(row => row.actual)).toEqual(steps);
		expect(result.rows.every(row => row.status === 'compared' && !row.differences.length)).toBe(true);
		expect(result.rows[3].referenceWebEquivalent).toBeNull();
	});

	for (const host of ['browser', 'electron'] as const) {
		it('keeps supported web commands and hooks separate on ' + host, () => {
			const result = review({ host });
			expect(result).toMatchObject({
				stop: 'unsupported-host', session: 'stopped', nativeExecution: 'blocked',
				originalCompatibility: 'unverified'
			});
			expect(result.rows.every(row => row.status === 'skipped')).toBe(true);
			expect(result.rows[2].referenceWebEquivalent).toEqual({ addinId: 'fixture.web', entry: 'ReadTitle' });
			expect(result.rows[5].referenceWebEquivalent?.entry).toBe('SelectionChanged');
		});
	}

	it('requires exact web identity, application, support and declared entries', () => {
		for (const manifest of [
			{ ...web.manifest, id: 'other' }, { ...web.manifest, host: 'Word' as const },
			{ ...web.manifest, commands: [] }
		]) {
			expect(review({ web: { ...web, manifest } }).rows[2].referenceWebEquivalent).toBeNull();
		}
		expect(review({ web: { ...web, status: 'partial' } }).rows[2].referenceWebEquivalent).toBeNull();
	});

	const denials: readonly [string, Partial<ComAddinContext>, string][] = [
		['missing host', { host: 'missing' }, 'host-missing'],
		['crashed host', { host: 'crashed' }, 'host-crashed'],
		['wrong application', { application: 'Excel' }, 'unsupported-host'],
		['wrong bitness', { officeBitness: 32 }, 'bitness-mismatch'],
		['missing isolation', { isolated: false }, 'isolation-required'],
		['unknown signature', { signature: 'unknown' }, 'signature-required'],
		['unsigned package', { signature: 'unsigned' }, 'signature-required'],
		['invalid signature', { signature: 'invalid' }, 'signature-required'],
		['no approval', { allowlist: [] }, 'not-allowlisted'],
		['ambiguous approval', { allowlist: [rule, rule] }, 'not-allowlisted'],
		['other signer', { allowlist: [{ ...rule, original: { ...original, signer: 'other' } }] }, 'not-allowlisted']
	];
	for (const [name, policy, reason] of denials) {
		it('stops before discovery for ' + name, () => {
			const result = review(policy);
			expect(result.stop).toBe(reason);
			expect(result.rows.every(row => row.status === 'skipped')).toBe(true);
		});
	}

	it('requires the original binary and the same synthetic input and configuration', () => {
		expect(review({}, { original: null }).stop).toBe('package-missing');
		for (const change of [{ sha256: 'c'.repeat(64) }, { progId: 'Other' }, { signer: 'other' }, { bitness: 32 }] as const) {
			expect(review({}, { original: { ...original, ...change } }).stop).toBe('package-mismatch');
		}
		for (const change of [{ sampleId: 'other' }, { inputSha256: 'c'.repeat(64) }, { region: 'DE' }, { build: '' }]) {
			expect(review({}, change).stop).toBe('sample-mismatch');
		}
	});

	it('does not extend a property read grant to a write even when both traces request it', () => {
		const write = steps.slice();
		write[3] = step('property-set', 'active', 'Slide.Name', 'Title');
		const result = inspectComAddinBoundary({ ...reference, steps: write }, { ...candidate, steps: write }, context);
		expect(result.stop).toBe('access-denied');
		expect(result.rows[3].status).toBe('stopped');
		expect(result.rows.slice(4).every(row => row.status === 'skipped')).toBe(true);
	});

	it('detects changed inputs, outputs and reordered events at their original positions', () => {
		const changed = steps.slice();
		changed[3] = { ...steps[3], output: 'Other' };
		expect(review({}, { steps: changed }).traceComparison).toBe('different');
		changed[5] = steps[6];
		changed[6] = steps[5];
		const result = review({}, { steps: changed });
		expect(result.rows[3].differences).toEqual(['output']);
		expect(result.rows[5].differences).toEqual(['member']);
		expect(result.rows[5].status).toBe('stopped');
		expect(result.stop).toBe('unexpected-operation');
		changed[3] = { ...steps[3], input: 'slide-2' };
		expect(review({}, { steps: changed }).rows[3]).toMatchObject({ status: 'stopped', differences: ['input'] });
	});

	for (const outcome of ['host-missing', 'host-crashed', 'access-denied', 'call-failed'] as const) {
		it('retains the observed session and rejects later success after ' + outcome, () => {
			const failed = steps.slice();
			failed[3] = { ...steps[3], outcome, output: null, sessionAfter: 'disconnected' };
			const result = review({}, { steps: failed });
			expect(result).toMatchObject({ session: 'stopped', stop: outcome, originalCompatibility: 'unverified' });
			expect(result.rows[3]).toMatchObject({
				expected: { sessionAfter: 'active' }, actual: { sessionAfter: 'disconnected' },
				differences: ['output', 'outcome', 'sessionAfter'], status: 'stopped'
			});
			expect(result.rows.slice(4).every(row => row.status === 'skipped')).toBe(true);
			const referenceFailure = inspectComAddinBoundary({ ...reference, steps: failed }, candidate, context);
			expect(referenceFailure).toMatchObject({ session: 'stopped', stop: outcome, traceComparison: 'stopped' });
			expect(referenceFailure.rows[3]).toMatchObject({
				status: 'stopped', expected: { sessionAfter: 'disconnected' }, actual: { sessionAfter: 'active' }
			});
			expect(referenceFailure.rows.slice(4).every(row => row.status === 'skipped')).toBe(true);
		});
	}

	it('requires a complete ordered lifecycle even when both traces have the same omission', () => {
		for (const index of [0, 1, 2, 7, 8]) {
			const partial = steps.filter((_, i) => i !== index);
			const result = inspectComAddinBoundary({ ...reference, steps: partial }, { ...candidate, steps: partial }, context);
			expect(result.stop).toBe(index === 8 ? 'incomplete-trace' : 'invalid-order');
		}
		expect(review({}, { steps: [] }).stop).toBe('incomplete-trace');
		expect(review({}, { steps: [...steps, steps[3]] }).stop).toBe('invalid-order');
	});

	it('rejects accessor-backed metadata and step slots without invoking them', () => {
		const read = vi.fn(() => steps[3]);
		const build = vi.fn(() => candidate.build);
		const copy = Object.defineProperty(steps.slice(), 3, { get: read });
		expect(() => review({}, { steps: copy })).toThrow(TypeError);
		expect(() => inspectComAddinBoundary({ ...reference, steps: copy }, candidate, context)).toThrow(TypeError);
		const trace = Object.defineProperty({ ...candidate }, 'build', { get: build });
		expect(() => inspectComAddinBoundary(reference, trace, context)).toThrow(TypeError);
		expect(read).not.toHaveBeenCalled();
		expect(build).not.toHaveBeenCalled();
	});

	it('compares the recorded step values even when property reads differ', () => {
		const copy = steps.slice();
		copy[3] = new Proxy({ ...steps[3], output: 'Other' }, {
			get: (_, key) => Reflect.get(steps[3], key)
		});
		const result = review({}, { steps: copy });
		expect(result.traceComparison).toBe('different');
		expect(result.rows[3]).toMatchObject({ differences: ['output'], actual: { output: 'Other' } });
	});

	it('freezes detached records and refuses accessor-backed observations', () => {
		const copy = steps.map(item => ({ ...item }));
		const result = review({}, { steps: copy });
		copy[3].output = 'later';
		expect(result.rows[3].actual?.output).toBe('Title');
		for (const value of [result, result.candidate, result.candidate.original, result.rows, result.rows[3],
			result.rows[3].actual, result.rows[3].differences, result.rows[2].referenceWebEquivalent]) {
			expect(Object.isFrozen(value)).toBe(true);
		}
		Object.defineProperty(copy[3], 'output', { get() { throw new Error('unexpected getter'); } });
		expect(() => review({}, { steps: copy })).toThrow(TypeError);
	});
});
