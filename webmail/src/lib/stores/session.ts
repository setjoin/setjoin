import { writable, derived, get } from 'svelte/store';
import { httpRequest } from '$lib/http';
import { hasCapability, isNative } from '$lib/native';
import {
	captureMailLogin, captureMailRequest, hasMailMember, mailLoginGeneration, pairedDiscovery
} from '$lib/offline/personalSession';
import { explicitlyEnabledApps } from '$lib/types/jmap';
import type { AppId, EffectiveCapabilities, JmapSession } from '$lib/types/jmap';
import { APP_ORDER, APP_PATHS } from '$lib/nav/navConfig';

export const jmapSession = writable<JmapSession | null>(null);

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

export async function loadSessionStore(): Promise<void> {
	await discoverSession(true);
}

async function discoverSession(replaceRotatedRequest: boolean): Promise<void> {
	const ticket = ++discoveryRequest;
	const sameLogin = captureMailLogin();
	const sameRequest = captureMailRequest();
	const current = () => sameRequest() && ticket === discoveryRequest;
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
		const load = async (): Promise<JmapSession> => {
			const res = await httpRequest('/.well-known/jmap', { loginRedirect: null });
			return await res.json() as JmapSession;
		};
		// A shell without mail storage still needs ordinary online discovery.
		// Only a paired discovery can issue authority to the mail cache.
		const session = hasMailMember() && isNative() && hasCapability('mailDb')
			? await pairedDiscovery(load, current)
			: await load();
		if (current() && session) jmapSession.set(session);
	} catch {
		// non-ok / network error — strict fail-closed defaults remain active
	} finally {
		// Capabilities are now resolved (loaded or known-failed) — release the
		// admin-layout redirect gate either way (never strand on a caps failure).
		if (current()) {
			sessionResolved.set(true);
		} else if (replaceRotatedRequest && ticket === discoveryRequest && sameLogin() &&
			hasMailMember() && !get(jmapSession)) {
			// Login can rotate credentials during the first protected discovery.
			// Replacing just this obsolete fetch does not create a new login.
			await discoverSession(false);
		}
	}
}
