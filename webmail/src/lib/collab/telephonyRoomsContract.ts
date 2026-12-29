import { SvelteSet } from 'svelte/reactivity';

/** G23 Stage 0. A declaration describes responsibility only. Nothing here can dispatch. */
const capabilities = Object.freeze(['telephony', 'emergency-calling', 'meeting-room'] as const);
export type Capability = (typeof capabilities)[number];

export interface VirtualProvider {
	readonly kind: 'virtual';
	readonly siteRef: string;
	readonly providerRef: string;
	readonly scope: readonly Capability[];
	/** Local to this site and provider. */
	readonly roomDeviceRefs: readonly string[];
}

export type SiteCapabilities = Readonly<{
	siteRef: string | null;
	available: false;
	scope: readonly Capability[];
	roomDeviceRefs: readonly string[];
}> & (
	| Readonly<{ status: 'unconfigured'; providerRef: null }>
	| Readonly<{ status: 'declared'; providerRef: string }>
);

// Only synthetic labels are in scope. Never trim or reinterpret destinations as references.
function isRef(value: string, kind: 'site' | 'provider' | 'device' | 'request'): boolean {
	return typeof value === 'string'
		&& value.startsWith(kind + '-')
		&& /^[a-z]+-[a-z]{1,32}$/.test(value);
}

export function querySiteCapabilities(
	siteRef: string,
	provider?: VirtualProvider | null
): SiteCapabilities {
	const site = isRef(siteRef, 'site') ? siteRef : null;
	if (
		!site ||
		provider?.kind !== 'virtual' ||
		provider.siteRef !== site ||
		!isRef(provider.providerRef, 'provider') ||
		!Array.isArray(provider.scope) ||
		!provider.scope.length ||
		![...provider.scope].every((item) => capabilities.includes(item)) ||
		!Array.isArray(provider.roomDeviceRefs) ||
		![...provider.roomDeviceRefs].every((ref) => isRef(ref, 'device'))
	) {
		return Object.freeze<SiteCapabilities>({
			siteRef: site,
			status: 'unconfigured',
			available: false,
			providerRef: null,
			scope: Object.freeze([]),
			roomDeviceRefs: Object.freeze([])
		});
	}

	const scope = capabilities.filter((item) => provider.scope.includes(item));
	const devices = scope.includes('meeting-room') ? [...new SvelteSet(provider.roomDeviceRefs)] : [];
	return Object.freeze<SiteCapabilities>({
		siteRef: site,
		status: 'declared',
		available: false,
		providerRef: provider.providerRef,
		scope: Object.freeze(scope),
		roomDeviceRefs: Object.freeze(devices)
	});
}

export type HandoffRequest = Readonly<{
	requestRef: string;
	siteRef: string;
	providerRef: string;
}> & (
	| Readonly<{ capability: 'telephony' | 'emergency-calling'; deviceRef?: never }>
	| Readonly<{ capability: 'meeting-room'; deviceRef: string }>
);

/** Inert fixture data. There is no callback, transport or success result. */
export interface VirtualAdapter {
	readonly provider: VirtualProvider;
	readonly failure: 'rejected' | 'timeout';
}

type Refusal = 'invalid-request' | 'unconfigured' | 'provider-mismatch' | 'outside-scope'
	| 'emergency-disabled' | 'unknown-device';

export type HandoffReceipt = Readonly<{
	requestRef: string | null;
	fallback: 'contact-site-admin' | 'use-independent-emergency-service';
}> & (
	| Readonly<{ status: 'refused'; reason: Refusal }>
	| Readonly<{ status: 'failed'; reason: VirtualAdapter['failure'] | 'invalid-response' }>
);

export function previewHandoff(
	request: HandoffRequest,
	adapter?: VirtualAdapter | null
): HandoffReceipt {
	const emergency = request.capability === 'emergency-calling';
	const requestRef = isRef(request.requestRef, 'request') ? request.requestRef : null;
	const refuse = (reason: Refusal): HandoffReceipt => Object.freeze<HandoffReceipt>({
		requestRef,
		status: 'refused',
		reason,
		fallback: emergency ? 'use-independent-emergency-service' : 'contact-site-admin'
	});

	if (!requestRef || !capabilities.includes(request.capability)) return refuse('invalid-request');
	const site = querySiteCapabilities(request.siteRef, adapter?.provider);
	if (!adapter || site.status === 'unconfigured') return refuse('unconfigured');
	if (request.providerRef !== site.providerRef) return refuse('provider-mismatch');
	if (!site.scope.includes(request.capability)) return refuse('outside-scope');
	if (emergency) return refuse('emergency-disabled');
	if (request.capability === 'meeting-room' && !site.roomDeviceRefs.includes(request.deviceRef)) {
		return refuse('unknown-device');
	}

	const { failure } = adapter;
	return Object.freeze<HandoffReceipt>({
		requestRef,
		status: 'failed',
		fallback: 'contact-site-admin',
		reason: failure === 'rejected' || failure === 'timeout' ? failure : 'invalid-response'
	});
}
