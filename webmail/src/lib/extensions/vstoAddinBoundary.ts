import { SvelteSet } from 'svelte/reactivity';
import type { ExtensionIdentity } from './extensionApproval';

const hosts = ['Word', 'Excel', 'PowerPoint', 'Outlook'] as const;
const opening = ['startup', 'document-open'] as const;
const closing = ['document-close', 'shutdown'] as const;

interface VstoPackage {
	readonly kind: 'vsto';
	readonly id: string;
	readonly version: string;
	readonly packageSha256: string;
}

/** Synthetic declaration for one pinned document scenario, never an executable manifest. */
export interface VstoManifest extends VstoPackage {
	readonly host: (typeof hosts)[number];
	readonly officeBuild: string;
	readonly clrVersion: string;
	readonly vstoRuntimeVersion: string;
	readonly events: readonly string[];
	readonly capabilities: readonly string[];
}

/** Independent facts supplied by the trusted shell for this package and user. */
export interface VstoTarget {
	readonly platform: string;
	readonly managed: boolean;
	readonly isolated: boolean;
	readonly host: string;
	readonly officeBuild: string;
	readonly deploymentManifestValid: boolean;
	readonly applicationManifestValid: boolean;
	readonly approvedPackage: VstoPackage | null;
	readonly signatureValid: boolean;
	readonly publisherTrusted: boolean;
	readonly clrVersion: string | null;
	readonly vstoRuntimeVersion: string | null;
	readonly supportedEvents: readonly string[] | null;
	readonly allowedCapabilities: readonly string[] | null;
}

function field(source: object, key: string | number): unknown {
	const descriptor = Object.getOwnPropertyDescriptor(source, key);
	if (!descriptor || !Object.hasOwn(descriptor, 'value')) throw new TypeError('Expected static VSTO data');
	return descriptor.value;
}

function identifier(value: unknown): string {
	if (typeof value !== 'string' || !/^[a-zA-Z0-9_][a-zA-Z0-9_.:@-]*$/.test(value)) {
		throw new TypeError('Invalid VSTO identifier');
	}
	return value;
}

function version(value: unknown): string {
	if (typeof value !== 'string' || !/^\d{1,9}(?:\.\d{1,9}){0,3}$/.test(value)) {
		throw new TypeError('Invalid VSTO version');
	}
	return value;
}

function identifiers(value: unknown): readonly string[] {
	if (!Array.isArray(value)) throw new TypeError('Expected a VSTO list');
	const result: string[] = [];
	for (let i = 0; i < value.length; i++) result.push(identifier(field(value, i)));
	return Object.freeze(result);
}

export function parseVstoManifest(input: unknown): VstoManifest {
	const keys = [
		'kind', 'id', 'version', 'packageSha256', 'host', 'officeBuild',
		'clrVersion', 'vstoRuntimeVersion', 'events', 'capabilities'
	];
	if (!input || typeof input !== 'object' || Array.isArray(input) ||
		Reflect.ownKeys(input).length !== keys.length || !keys.every(key => Object.hasOwn(input, key)) ||
		field(input, 'kind') !== 'vsto') throw new TypeError('Expected a VSTO declaration');

	const host = hosts.find(name => name === field(input, 'host'));
	const packageSha256 = field(input, 'packageSha256');
	if (!host || typeof packageSha256 !== 'string' || !/^[a-f0-9]{64}$/.test(packageSha256)) {
		throw new TypeError('Invalid VSTO host or package digest');
	}
	const events = identifiers(field(input, 'events'));
	const capabilities = identifiers(field(input, 'capabilities'));
	if (!events.length || [...opening, ...closing].some(name => events.includes(name)) ||
		new SvelteSet(capabilities).size !== capabilities.length) throw new TypeError('Invalid VSTO scenario');

	return Object.freeze({
		kind: 'vsto', id: identifier(field(input, 'id')), version: version(field(input, 'version')),
		packageSha256, host, officeBuild: version(field(input, 'officeBuild')),
		clrVersion: version(field(input, 'clrVersion')), vstoRuntimeVersion: version(field(input, 'vstoRuntimeVersion')),
		events, capabilities
	} as const);
}

export function inspectVstoAddin(input: unknown, target: VstoTarget) {
	const manifest = parseVstoManifest(input);
	const { platform, host, officeBuild, clrVersion, vstoRuntimeVersion, approvedPackage } = target;
	const sequence = Object.freeze([...opening, ...manifest.events, ...closing]);
	const supported = new SvelteSet(identifiers(target.supportedEvents ?? []));
	const allowed = new SvelteSet(identifiers(target.allowedCapabilities ?? []));
	const missingEvents = Object.freeze([...new SvelteSet(sequence)].filter(name => !supported.has(name)));
	const restrictedCapabilities = Object.freeze(manifest.capabilities.filter(name => !allowed.has(name)));
	const checks = {
		windows: platform === 'windows',
		managed: target.managed === true,
		isolated: target.isolated === true,
		office: host === manifest.host && officeBuild === manifest.officeBuild,
		deploymentManifest: target.deploymentManifestValid === true,
		applicationManifest: target.applicationManifestValid === true,
		approval: approvedPackage?.kind === 'vsto' && approvedPackage.id === manifest.id &&
			approvedPackage.version === manifest.version && approvedPackage.packageSha256 === manifest.packageSha256,
		signature: target.signatureValid === true,
		publisher: target.publisherTrusted === true,
		clr: clrVersion === manifest.clrVersion,
		vstoRuntime: vstoRuntimeVersion === manifest.vstoRuntimeVersion,
		events: missingEvents.length === 0,
		capabilities: restrictedCapabilities.length === 0
	};
	const prerequisites = Object.keys(checks) as (keyof typeof checks)[];
	const blockers = Object.freeze(prerequisites.filter(key => !checks[key]));
	return Object.freeze({
		manifest, sequence, blockers, missingEvents, restrictedCapabilities,
		environment: Object.freeze({ platform, host, officeBuild, clrVersion, vstoRuntimeVersion }),
		status: blockers.length ? 'blocked' : 'ready',
		originalOfficeParity: 'pending'
	} as const);
}

export type VstoReview = ReturnType<typeof inspectVstoAddin>;
type Exit = 'completed' | 'revoked' | 'torn-down' | 'crashed' | 'uninstalled' | 'identity-changed';
type Status = VstoReview['status'] | 'running' | Exit;
type Recovery = 'not-requested' | 'pending' | 'recovered' | 'failed';

export interface VstoSession {
	/** Zero-based position distinguishes repeated occurrences of the same event. */
	dispatch(who: ExtensionIdentity, position: number, event: string,
		deliver: (signal: AbortSignal) => void | Promise<void>): Promise<boolean>;
}

/** Single-use trusted-shell simulation. A new package, approval or run needs a fresh boundary. */
export function createVstoAddinBoundary(input: unknown, target: VstoTarget, owner: ExtensionIdentity) {
	const orgId = identifier(owner.orgId);
	const accountId = identifier(owner.accountId);
	const review = inspectVstoAddin(input, target);
	let status: Status = review.status;
	let recovery: Recovery = 'not-requested';
	let delivered = 0;
	let active: AbortController | null = null;

	function stop(reason: Exit) {
		if (status !== 'running' && status !== 'ready') return;
		const retiring = active;
		active = null;
		status = reason;
		// Even synchronous abort listeners must see a terminal session.
		retiring?.abort();
	}

	function changeIdentity(who: ExtensionIdentity | null) {
		if (who?.orgId !== orgId || who.accountId !== accountId) stop('identity-changed');
	}

	function start(who: ExtensionIdentity, inspected: VstoReview): VstoSession | null {
		changeIdentity(who);
		if (status !== 'ready' || inspected !== review) return null;
		status = 'running';
		const lifetime = new AbortController();
		active = lifetime;
		let busy = false;
		return Object.freeze<VstoSession>({
			async dispatch(identity, position, event, deliver) {
				changeIdentity(identity);
				if (active !== lifetime || busy || position !== delivered || event !== review.sequence[delivered]) {
					return false;
				}
				busy = true;
				try {
					await deliver(lifetime.signal);
					if (active !== lifetime) return false;
					delivered++;
					if (delivered === review.sequence.length) stop('completed');
					return true;
				} catch {
					stop('crashed');
					return false;
				} finally {
					busy = false;
				}
			}
		});
	}

	return Object.freeze({
		review, start, changeIdentity,
		get receipt() {
			return Object.freeze({
				status, recovery, delivered: Object.freeze(review.sequence.slice(0, delivered)),
				originalOfficeParity: review.originalOfficeParity
			});
		},
		revoke() { stop('revoked'); },
		teardown() { stop('torn-down'); },
		crash() { stop('crashed'); },
		uninstall() {
			if (recovery !== 'not-requested') return;
			recovery = 'pending';
			stop('uninstalled');
		},
		recordRecovery(result: 'recovered' | 'failed') {
			if (recovery !== 'pending' || (result !== 'recovered' && result !== 'failed')) return false;
			recovery = result;
			return true;
		}
	});
}
