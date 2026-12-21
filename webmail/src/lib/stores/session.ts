import { writable, derived, get, readonly, type Readable, type Writable } from 'svelte/store';
import { httpRequest } from '$lib/http';
import { hasCapability, isNative } from '$lib/native';
import {
	captureMailLogin, captureMailRequest, captureMetadataMember, hasMailMember,
	discoverDesktopSession, mailLoginGeneration, metadataCredentialRevision
} from '$lib/offline/personalSession';
import { metadataOnlyHost } from '$lib/offline/metadataBridge';
import { parsePreviewProjection, type E5PreviewProjection } from '$lib/offline/e5AdminPreview';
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
let stopCredentials: (() => void) | undefined;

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
	uiSession.set(next);
}

export const jmapSession: Writable<JmapSession | null> = {
	subscribe: uiSession.subscribe,
	set: replaceSession,
	update: updater => replaceSession(updater(get(uiSession)))
};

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
		enabledApps: payload.apps ? explicitlyEnabledApps(payload) : ([] as AppId[]),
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

const MAIL = 'urn:ietf:params:jmap:mail';
const MAX_DAYS = 100_000_000;

function personalPrimary(session: JmapSession): string | null {
	const id = session.primaryAccounts?.[MAIL];
	if (typeof id !== 'string' || id.length > 19 || !/^[1-9][0-9]*$/.test(id) ||
		BigInt(id) > 9223372036854775807n || !Object.hasOwn(session, 'primaryAccounts') ||
		!Object.hasOwn(session.primaryAccounts, MAIL) || !Object.hasOwn(session, 'accounts') ||
		!session.accounts || !Object.hasOwn(session.accounts, id) ||
		session.accounts[id]?.isPersonal !== true || !Object.hasOwn(session.accounts[id], 'isPersonal')) return null;
	return id;
}

// Only the response returned by this module's authenticated request reaches
// this function. Reject aliases rather than normalizing an untrusted endpoint.
function metadataProof(
	session: JmapSession, member: (username?: unknown) => boolean, latest: () => boolean
): MetadataSession | null {
	const { apiUrl, username, primaryAccounts, accounts, isGuest, effectiveCapabilities: caps } = session;
	const origin = location.origin;
	if (apiUrl !== '/jmap' && !(location.protocol === 'https:' && apiUrl === origin + '/jmap')) return null;
	const hasUsername = Object.hasOwn(session, 'username');
	if (hasUsername && typeof username !== 'string') return null;
	const primary = personalPrimary(session);
	if (!primary || !member(username) || (isGuest !== undefined && isGuest !== false) ||
		caps?.apps?.mail !== true || !Object.hasOwn(caps.apps, 'mail')) return null;
	const raw = caps.offline;
	const policy = parsePreviewProjection(raw);
	if (!policy?.allowed || policy.approvalState !== 'approved' ||
		!Number.isSafeInteger(policy.maxOfflineDays) || policy.maxOfflineDays <= 0 ||
		policy.maxOfflineDays > MAX_DAYS ||
		!Number.isFinite(new Date(Date.now() - policy.maxOfflineDays * 86_400_000).getTime())) return null;
	const mailboxId = primary;
	const account = accounts[mailboxId];
	const apps = caps.apps;
	const policyBytes = JSON.stringify(raw);
	Object.freeze(policy.requested);
	Object.freeze(policy.effective);
	for (const source of Object.values(policy.sources)) Object.freeze(source);
	Object.freeze(policy.sources);
	Object.freeze(policy);

	function current(): boolean {
		if (published !== proof) return false;
		try {
			if (latest() && get(jmapSession) === session && member(session.username) &&
				location.origin === origin && session.apiUrl === apiUrl && session.username === username &&
				session.isGuest === isGuest && Object.hasOwn(session, 'username') === hasUsername &&
				session.primaryAccounts === primaryAccounts && session.accounts === accounts &&
				accounts[mailboxId] === account && personalPrimary(session) === mailboxId &&
				session.effectiveCapabilities === caps && caps?.apps === apps && apps.mail === true &&
				session.effectiveCapabilities?.offline === raw && JSON.stringify(raw) === policyBytes) return true;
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
						loginRedirect: null, cache: 'no-store', stillCurrent,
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
					uiSession.set(session);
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
				loginRedirect: null, cache: 'no-store', stillCurrent: current
			});
			if (!current() || !res.ok) return;
			const session = await res.json() as JmapSession;
			if (!current() || !session || typeof session !== 'object' || Array.isArray(session)) return;
			const proof = metadataProof(session, member, current);
			if (!current()) return;
			uiSession.set(session);
			if (proof && current() && get(jmapSession) === session) {
				stopCredentials = metadataCredentialRevision.subscribe(invalidateMetadata);
				published = proof;
				metadata.set(proof);
			}
			return;
		}
		const res = await httpRequest(path, { loginRedirect: null });
		const session = await res.json() as JmapSession;
		if (current() && session) jmapSession.set(session);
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
			await discoverSession(false, live);
		}
	}
}
