import { writable, derived, get, readonly, type Readable, type Writable } from 'svelte/store';
import { httpRequest } from '$lib/http';
import { hasCapability, isNative } from '$lib/native';
import {
	captureMailLogin, captureMailRequest, captureMetadataMember, hasMailMember,
	discoverDesktopSession, mailLoginGeneration, mailLoginSignal, metadataAdmission, metadataCredentialRevision
} from '$lib/offline/personalSession';
import { metadataOnlyHost } from '$lib/offline/metadataBridge';
import type { E5PreviewProjection } from '$lib/offline/e5AdminPreview';
import { projectMetadataDiscovery } from '$lib/offline/metadataDiscovery';
import { explicitlyEnabledApps } from '$lib/types/jmap';
import type { AppId, EffectiveCapabilities, JmapSession } from '$lib/types/jmap';
import { APP_ORDER, APP_PATHS } from '$lib/nav/navConfig';

const uiSession = writable<JmapSession | null>(null);

export type MetadataSession = Readonly<{
	session: JmapSession;
	mailboxId: string;
	policy: E5PreviewProjection;
	current: () => boolean;
}>;

const metadata = writable<MetadataSession | null>(null);
export const metadataSession: Readable<MetadataSession | null> = readonly(metadata);
let published: MetadataSession | null = null;
let sessionRevision = 0;
let publicationRevision = 0;
let stopCredentials: (() => void) | undefined;

// Native discovery publishes without retiring its own request or metadata proof.
// Consumers still need to observe every replacement, even with identical grants.
function publishSession(next: JmapSession | null) {
	publicationRevision++;
	uiSession.set(next);
}

function invalidateMetadata() {
	if (!published) return;
	published = null;
	stopCredentials?.();
	stopCredentials = undefined;
	metadata.set(null);
}

// Writes from settings, logout or another consumer may retire a ticket but
// cannot recreate one, even when re-publishing the original object.
function replaceSession(next: JmapSession | null) {
	sessionRevision++;
	invalidateMetadata();
	publishSession(next);
}

export const jmapSession: Writable<JmapSession | null> = {
	subscribe: uiSession.subscribe,
	set: replaceSession,
	update: updater => replaceSession(updater(get(uiSession)))
};

// Read-only generation for consumers whose permissions can remain identical
// across a session replacement. Do not copy discovery data into an access key.
export const discoveryRevision = derived(jmapSession, () => publicationRevision);

// Strict fail-closed app entitlements (ARCH-041): only apps explicitly
// asserted true by the server's effectiveCapabilities.apps map are enabled.
export const appsCapsStrict = writable<boolean>(true);

// True once loadSessionStore has finished (success OR failure). The admin layout
// gates its "no live consoles → bounce to my-roles" redirect on this so a fresh
// load / refresh of a deep admin link doesn't bounce before capabilities resolve
// (checkAuth fires loadSessionStore fire-and-forget, so authInitializing flips
// false first). Stays false only while the very first load is in flight.
export const sessionResolved = writable<boolean>(false);

let discoveryRequest = 0;
if (metadataOnlyHost) metadataAdmission.subscribe(invalidateMetadata);
mailLoginGeneration.subscribe(() => {
	discoveryRequest++;
	invalidateMetadata();
	jmapSession.set(null);
	sessionResolved.set(false);
});

export const effectiveCaps = derived([jmapSession], ([$s]): EffectiveCapabilities => {
	const payload = $s?.effectiveCapabilities;
	if (!payload) {
		return {
			enabledApps: [],
			deviceLockdown: false,
			externalLabels: false,
			guestAccounts: false,
			guestInvite: false,
			agentAccess: false,
			allowMeetCreate: false,
			allowMeetHost: false,
			allowDownload: false,
		};
	}
	return {
		enabledApps: payload.apps
			? explicitlyEnabledApps(payload).filter(app => app !== 'notes' || !$s?.isGuest)
			: ([] as AppId[]),
		deviceLockdown: payload.features?.device_lockdown ?? false,
		externalLabels: payload.features?.external_labels === true,
		guestAccounts: payload.features?.guest_accounts === true,
		guestInvite: payload.features?.guest_accounts === true && payload.features?.guest_invite === true,
		agentAccess: $s?.isGuest !== true && payload.features?.agent_access === true,
		allowMeetCreate: payload.guest?.allowMeetCreate === true,
		allowMeetHost: payload.guest?.allowMeetHost === true,
		allowDownload: payload.guest?.allowDownload === true,
	};
});

export const isGuestSession = derived(jmapSession, ($s): boolean => $s?.isGuest === true);

export const firstEnabledApp = derived(effectiveCaps, ($c): string => {
	const first = APP_ORDER.find((app) => $c.enabledApps.includes(app));
	// Fallback to the unguarded launcher, NOT '/inbox': with zero enabled apps the
	// '/inbox' fallback is itself a guarded-app route, so the layout's route guard
	// would goto('/inbox') → still disabled → re-fire → infinite redirect loop.
	return first ? APP_PATHS[first] : '/apps';
});

export const sodMode = derived(jmapSession, ($s): boolean => $s?.dengbao?.sodMode ?? false);

function metadataProof(
	session: JmapSession, member: (username?: unknown) => boolean, latest: () => boolean
): MetadataSession | null {
	if (!member(session.username)) return null;
	const origin = location.origin;
	const projection = projectMetadataDiscovery(session, location, Date.now());
	if (!projection) return null;
	const { mailboxId, policy, intact } = projection;

	function current(): boolean {
		if (published !== proof) return false;
		try {
			if (latest() && get(jmapSession) === session && member(session.username) &&
				location.origin === origin && intact()) return true;
		} catch {
			// A malformed or replaced projection must never be reused.
		}
		if (published === proof) invalidateMetadata();
		return false;
	}
	const proof: MetadataSession = Object.freeze({ session, mailboxId, policy, current });
	return proof;
}

export async function loadSessionStore(): Promise<void> {
	await discoverSession(true);
}

export async function refreshMetadataSession(live: () => boolean): Promise<void> {
	if (!metadataOnlyHost || !live()) return;
	if (!captureMetadataMember()) {
		invalidateMetadata();
		return;
	}
	await discoverSession(true, live);
}

async function discoverSession(replaceRotatedRequest: boolean, live: () => boolean = () => true): Promise<void> {
	const ticket = ++discoveryRequest;
	const sameLogin = captureMailLogin();
	const sameRequest = captureMailRequest();
	const member = metadataOnlyHost ? captureMetadataMember() : null;
	const desktop = !member && hasMailMember() && isNative() && hasCapability('mailDb');
	const expectedSession = sessionRevision;
	const owner = () => ticket === discoveryRequest && sameLogin() && live();
	const eligible = () => owner() && (!member || member()) &&
		(!(member || desktop) || expectedSession === sessionRevision);
	const current = () => sameRequest() && eligible();
	let didPublish = false;
	let replaceDesktop = () => false;
	invalidateMetadata();
	try {
		// loginRedirect:null so a 401 throws (caught below) instead of redirecting —
		// this is a fire-and-forget capability load; on any failure the FALLBACK_CAPS
		// remain active and the store is left untouched (no throw escapes).
		//
		// The session resource is /.well-known/jmap (the JMAP standard discovery doc,
		// same one jmap/client.ts loadSession uses) — it carries `effectiveCapabilities`
		// + the admin `capabilities` block. There is no /jmap/session route, so the old
		// path silently fell back to the SPA index.html and left every derived
		// capability (apps/assist/bundles/deviceLockdown, admin consoles) stuck on
		// FALLBACK_CAPS — i.e. server-side capability gating never took effect.
		const path = '/.well-known/jmap';
		if (desktop) {
			await discoverDesktopSession({
				current, latest: eligible,
				async load(stillCurrent, hosted) {
					const res = await httpRequest(path, {
						loginRedirect: null, cache: 'no-store', signal: mailLoginSignal(), stillCurrent,
						...(hosted && { mode: 'same-origin', redirect: 'error' })
					});
					if (!stillCurrent() || !res.ok ||
						(hosted && (res.redirected !== false || res.url !== hosted + path))) {
						throw new Error('Mail discovery unavailable');
					}
					return await res.json() as JmapSession;
				},
				publish(session) {
					// A synchronous caps observer can replace this UI object. Its
					// publication must win without stranding the readiness gate.
					didPublish = true;
					publishSession(session);
				},
				allowReplacement(check) { replaceDesktop = check; }
			});
			return;
		}
		// Only the initial metadata-only bridge takes this path. No pairing,
		// foreground controls or access to the personal queue is conferred.
		if (member) {
			if (!current()) return;
			const res = await httpRequest('/.well-known/jmap', {
				loginRedirect: null, cache: 'no-store', signal: mailLoginSignal(), stillCurrent: current
			});
			if (!current() || !res.ok) return;
			const session = await res.json() as JmapSession;
			if (!current() || !session || typeof session !== 'object' || Array.isArray(session)) return;
			const proof = metadataProof(session, member, current);
			if (!current()) return;
			didPublish = true;
			publishSession(session);
			if (proof && current() && get(jmapSession) === session) {
				stopCredentials = metadataCredentialRevision.subscribe(invalidateMetadata);
				published = proof;
				if (proof.current()) metadata.set(proof);
			}
			return;
		}
		const browserCurrent = () => current() && expectedSession === sessionRevision;
		const res = await httpRequest(path, { loginRedirect: null, signal: mailLoginSignal(), stillCurrent: browserCurrent, cache: 'no-store' });
		if (!browserCurrent()) return;
		const session = await res.json() as JmapSession;
		if (browserCurrent() && session) jmapSession.set(session);
	} catch {
		// non-ok / network error — strict fail-closed defaults remain active
	} finally {
		// Capabilities are now resolved (loaded or known-failed) — release the
		// admin-layout redirect gate either way (never strand on a caps failure).
		if (current() || (didPublish && owner() && sameRequest())) {
			sessionResolved.set(true);
		} else if (!didPublish && replaceRotatedRequest && !sameRequest() && eligible() &&
			(member || (!get(jmapSession) && (desktop ? replaceDesktop() : hasMailMember())))) {
			// A reconnect can rotate credentials while older UI data is still
			// visible. Replace the obsolete request once, never revive old proof.
			if (expectedSession === sessionRevision) await discoverSession(false, live);
			else sessionResolved.set(true); // Explicit browser withdrawal already settled the grants.
		}
	}
}
