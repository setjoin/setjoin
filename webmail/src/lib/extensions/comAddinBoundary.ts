import type { OfficeJsInspection } from './officeJsHost';

type Bitness = 32 | 64;
type Operation = 'command' | 'property-get' | 'property-set' | 'method' | 'event';
type Phase = 'discovery' | 'load' | Operation | 'release' | 'unload';
type Failure = 'host-missing' | 'host-crashed' | 'access-denied' | 'call-failed';

export interface ComAddinPackage {
	readonly kind: 'com';
	readonly progId: string;
	readonly sha256: string;
	readonly signer: string;
	readonly application: OfficeJsInspection['manifest']['host'];
	readonly bitness: Bitness;
}

/** Redacted fixture values only. Session state is observed separately from the call outcome. */
export interface ComAddinStep {
	readonly phase: Phase;
	readonly member: string | null;
	readonly input: string | null;
	readonly output: string | null;
	readonly outcome: 'ok' | Failure;
	readonly sessionAfter: string;
}

export interface ComAddinTrace {
	readonly sampleId: string;
	readonly inputSha256: string;
	readonly build: string;
	readonly role: string;
	readonly language: string;
	readonly region: string;
	readonly configurationId: string;
	readonly original: ComAddinPackage | null;
	readonly steps: readonly ComAddinStep[];
}

interface Grant {
	readonly phase: Operation;
	readonly member: string;
	readonly web?: { readonly addinId: string; readonly entry: string };
}

/** Separate trusted fixture policy. Signature evidence belongs to the candidate package. */
export interface ComAddinContext {
	readonly host: 'browser' | 'electron' | 'windows-office' | 'missing' | 'crashed';
	readonly application: ComAddinPackage['application'] | null;
	readonly officeBitness: Bitness | null;
	readonly isolated: boolean;
	readonly signature: 'verified' | 'unsigned' | 'invalid' | 'unknown';
	readonly allowlist: readonly {
		readonly original: ComAddinPackage;
		readonly operations: readonly Grant[];
	}[];
	readonly web?: OfficeJsInspection;
}

type StopReason = Failure | 'unsupported-host' | 'isolation-required' | 'signature-required'
	| 'package-missing' | 'package-mismatch' | 'bitness-mismatch' | 'not-allowlisted'
	| 'sample-mismatch' | 'invalid-order' | 'incomplete-trace' | 'unexpected-operation';

const identity = ['kind', 'progId', 'sha256', 'signer', 'application', 'bitness'] as const;
const sampleFields = ['sampleId', 'inputSha256', 'role', 'language', 'region', 'configurationId'] as const;
const fields = ['phase', 'member', 'input', 'output', 'outcome', 'sessionAfter'] as const;

function identifier(value: unknown): value is string {
	return typeof value === 'string' && /^[A-Za-z0-9_][A-Za-z0-9_.:-]*$/.test(value);
}

function digest(value: unknown): boolean {
	return typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
}

function samePackage(a: ComAddinPackage, b: ComAddinPackage): boolean {
	return identity.every(key => Object.hasOwn(a, key) && Object.hasOwn(b, key) && a[key] === b[key]);
}

function metadata(trace: ComAddinTrace) {
	const { sampleId, inputSha256, build, role, language, region, configurationId, original } = trace;
	const packageInfo = original && Object.freeze({
		kind: original.kind, progId: original.progId, sha256: original.sha256, signer: original.signer,
		application: original.application, bitness: original.bitness
	});
	return Object.freeze({ sampleId, inputSha256, build, role, language, region, configurationId, original: packageInfo });
}

function preflight(
	reference: ComAddinTrace, candidate: ComAddinTrace, context: ComAddinContext, approved: boolean
): StopReason | null {
	if (context.host === 'missing') return 'host-missing';
	if (context.host === 'crashed') return 'host-crashed';
	if (context.host !== 'windows-office') return 'unsupported-host';
	if (context.isolated !== true) return 'isolation-required';
	const { original } = candidate;
	if (!original || !reference.original) return 'package-missing';
	if (!context.application || !['Word', 'Excel', 'PowerPoint', 'Outlook'].includes(context.application) ||
		context.application !== original.application) return 'unsupported-host';
	if (original.kind !== 'com' || !identifier(original.progId) || !digest(original.sha256) ||
		!identifier(original.signer) || !samePackage(reference.original, original)) return 'package-mismatch';
	if ((original.bitness !== 32 && original.bitness !== 64) ||
		original.bitness !== context.officeBitness) return 'bitness-mismatch';
	if (context.signature !== 'verified') return 'signature-required';
	if (!approved) return 'not-allowlisted';
	if (!sampleFields.every(key => identifier(candidate[key]) && candidate[key] === reference[key]) ||
		!digest(candidate.inputSha256) ||
		!identifier(reference.build) || !identifier(candidate.build)) return 'sample-mismatch';
	return null;
}

function grantFor(step: ComAddinStep, grants: readonly Grant[]): Grant | null {
	if (!identifier(step.member)) return null;
	const matches = grants.filter(g => g.phase === step.phase && g.member === step.member);
	return matches.length === 1 ? matches[0] : null;
}

// Web support is descriptive only. It never enters the native state transitions.
function webEquivalent(grant: Grant | null, web: OfficeJsInspection | undefined, original: ComAddinPackage | null) {
	if (!grant?.web || web?.status !== 'supported' || web.manifest.kind !== 'office-js' ||
		web.manifest.host !== original?.application || web.manifest.id !== grant.web.addinId) return null;
	const list = grant.phase === 'event' ? 'lifecycleHooks' : 'commands';
	const { addinId, entry } = grant.web;
	return web.manifest[list].includes(entry) ? Object.freeze({ addinId, entry }) : null;
}

type State = 'initial' | 'discovered' | 'loaded' | 'commanded' | 'called' | 'released' | 'unloaded';

function advance(state: State, phase: Phase): State | null {
	switch (phase) {
		case 'discovery': return state === 'initial' ? 'discovered' : null;
		case 'load': return state === 'discovered' ? 'loaded' : null;
		case 'command': return state === 'loaded' ? 'commanded' : null;
		case 'property-get':
		case 'property-set':
		case 'method': return state === 'commanded' || state === 'called' ? 'called' : null;
		case 'event': return state === 'loaded' || state === 'commanded' || state === 'called' ? state : null;
		case 'release': return state === 'called' ? 'released' : null;
		case 'unload': return state === 'released' ? 'unloaded' : null;
		default: return null;
	}
}

function snapshot(step: ComAddinStep | undefined): ComAddinStep | null {
	if (!step) return null;
	for (const key of fields) {
		const field = Object.getOwnPropertyDescriptor(step, key);
		if (!field || !Object.hasOwn(field, 'value') ||
			(typeof field.value !== 'string' && field.value !== null)) throw new TypeError('Invalid COM trace');
	}
	const { phase, member, input, output, outcome, sessionAfter } = step;
	if (!identifier(sessionAfter) || !identifier(phase) ||
		!['ok', 'host-missing', 'host-crashed', 'access-denied', 'call-failed'].includes(outcome)) {
		throw new TypeError('Invalid COM observation');
	}
	return Object.freeze({ phase, member, input, output, outcome, sessionAfter });
}

/** Compare one synthetic command session. Even an exact trace cannot authorize native execution. */
export function inspectComAddinBoundary(
	reference: ComAddinTrace, candidate: ComAddinTrace, context: ComAddinContext
) {
	const original = reference.original;
	const matches = original && Array.isArray(context.allowlist)
		? context.allowlist.filter(rule => samePackage(rule.original, original)) : [];
	const grants: readonly Grant[] | null = matches.length === 1 && Array.isArray(matches[0].operations)
		? matches[0].operations : null;
	let stop = preflight(reference, candidate, context, grants !== null);
	let state: State = 'initial';
	const rows = [];
	const count = Math.max(reference.steps.length, candidate.steps.length);
	for (let index = 0; index < count; index++) {
		const expected = snapshot(reference.steps[index]);
		const actual = snapshot(candidate.steps[index]);
		const differences = fields.filter(key => expected?.[key] !== actual?.[key]);
		const grant = expected && grants ? grantFor(expected, grants) : null;
		const skipped: boolean = stop !== null;
		if (!skipped) {
			const next: State | null = actual && advance(state, actual.phase);
			if (!actual) stop = 'incomplete-trace';
			else if (!next) stop = 'invalid-order';
			else if (!expected || actual.phase !== expected.phase || actual.member !== expected.member ||
				actual.input !== expected.input) stop = 'unexpected-operation';
			else if (['discovery', 'load', 'release', 'unload'].includes(actual.phase)
				? actual.member !== null : !grant) stop = 'access-denied';
			else if (actual.outcome !== 'ok') stop = actual.outcome;
			else state = next;
		}
		rows.push(Object.freeze({
			expected, actual, differences: Object.freeze(differences),
			referenceWebEquivalent: webEquivalent(grant, context.web, original),
			status: skipped ? 'skipped' : stop ? 'stopped' : 'compared'
		} as const));
	}
	if (!stop && state !== 'unloaded') stop = 'incomplete-trace';
	const different = rows.some(row => row.differences.length > 0);
	return Object.freeze({
		reference: metadata(reference), candidate: metadata(candidate),
		rows: Object.freeze(rows), stop, session: stop ? 'stopped' : 'unloaded',
		traceComparison: stop ? 'stopped' : different ? 'different' : 'identical',
		nativeExecution: 'blocked', originalCompatibility: 'unverified'
	} as const);
}
