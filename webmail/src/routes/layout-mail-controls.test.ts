// #756, ARCH-032. Authentication controls outlive cache permission, but
// cannot outlive the login. Use the real Layout effects and lifecycle stores.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { render } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { get } from 'svelte/store';
import { page } from '$app/state';
import {
	authenticated, authInitializing, authResolution, impersonating, user, type AuthUser
} from '$lib/stores/auth';
import {
	captureMailLogin, captureMetadataMember, endMailLogin, revokeMailPolicy, updateMailIdentity
} from '$lib/offline/personalSession';
import { RemindersStore } from '$lib/stores/reminders.svelte';
import Layout from './+layout.svelte';

const listeners = vi.hoisted(() => {
	const subscribe = () => vi.fn((_input: unknown) => vi.fn());
	const coordinator = () => ({ onScopeRevoked: subscribe(), register: subscribe() });
	return {
		member: coordinator(), guest: coordinator(), cache: subscribe(), wipe: subscribe(),
		caps: subscribe(), full: subscribe()
	};
});

vi.mock('$lib/offline/metadataBridge', () => ({
	metadataOnlyHost: true, metadataHostCurrent: () => true
}));
vi.mock('$lib/offline/metadataSync', () => ({ installMetadataSync: listeners.cache }));
vi.mock('$lib/offline/boot', () => ({ registerOfflineMail: listeners.full }));
vi.mock('$lib/offline/wipe', () => ({
	installWipeHandler: listeners.wipe, installCapsHandler: listeners.caps
}));
vi.mock('$lib/sync/webmail/runtime.svelte', () => ({
	getWebmailSyncCoordinator: (mode: 'member' | 'guest' = 'member') => listeners[mode]
}));
vi.mock('$lib/jmap/websocket', async original => ({
	...await original<typeof import('$lib/jmap/websocket')>(),
	setPushSessionReady: vi.fn()
}));

const member: AuthUser = {
	userId: 7, email: 'member@example.test', isAdmin: false, hasMailbox: true, accountType: 'member'
};

function admit(profile: AuthUser) {
	updateMailIdentity(profile, true, false);
	authResolution.set({ state: 'authenticated', attempt: 1, user: profile });
	user.set(profile);
	authenticated.set(true);
	authInitializing.set(false);
}

function expectBindings(install: typeof listeners.cache, total: number, live: boolean) {
	expect(install).toHaveBeenCalledTimes(total);
	for (const [index, result] of install.mock.results.entries()) {
		expect(result.value).toHaveBeenCalledTimes(live && index === total - 1 ? 0 : 1);
	}
}

function expectMemberControls(installs: number, live = true) {
	expectBindings(listeners.wipe, installs, live);
	expectBindings(listeners.member.onScopeRevoked, installs, live);
	expect(listeners.full).not.toHaveBeenCalled();
	expect(listeners.caps).not.toHaveBeenCalled();
}

async function mount(profile = member) {
	admit(profile);
	const view = render(Layout);
	await tick();
	expectMemberControls(1);
	if (profile.hasMailbox) expect(listeners.cache).toHaveBeenCalledExactlyOnceWith(listeners.member);
	return view;
}

beforeEach(() => {
	vi.clearAllMocks();
	vi.spyOn(RemindersStore.prototype, 'load').mockResolvedValue(undefined);
	const url = page.url as { pathname: string; searchParams: URLSearchParams; hash: string };
	url.pathname = '/inbox';
	url.searchParams = new URLSearchParams();
	url.hash = '';
	impersonating.set(false);
});

afterEach(() => {
	authenticated.set(false);
	user.set(null);
	authResolution.set({ state: 'anonymous', attempt: 2, status: 401 });
	endMailLogin();
	vi.restoreAllMocks();
});

describe('Layout mail and revocation listeners on a metadata-only host', () => {
	it('detaches on teardown before the authenticated UI flag clears and waits for a real sign-in', async () => {
		const view = await mount();
		endMailLogin();
		await tick();
		expect(get(authenticated)).toBe(true);
		expectBindings(listeners.cache, 1, false);
		expectMemberControls(1, false);
		endMailLogin();
		await tick();
		expectBindings(listeners.cache, 1, false);
		expectMemberControls(1, false);
		admit(member);
		await tick();
		expectBindings(listeners.cache, 2, true);
		expectMemberControls(2);
		view.unmount();
		await tick();
		expectBindings(listeners.cache, 2, false);
		expectMemberControls(2, false);
	});

	it('removes only the cache listener on policy loss and accepts a new same-member admission', async () => {
		await mount();
		const sameLogin = captureMailLogin();
		revokeMailPolicy();
		expect(captureMetadataMember()).toBeNull();
		await tick();
		expectBindings(listeners.cache, 1, false);
		expectMemberControls(1);
		expect(sameLogin()).toBe(true);
		updateMailIdentity(member, true, false);
		await tick();
		expectBindings(listeners.cache, 2, true);
		expectMemberControls(1);
		expect(sameLogin()).toBe(true);
	});

	it('replaces a retired cache subscription even when the same profile returns in the same tick', async () => {
		await mount();
		const original = captureMetadataMember()!;
		revokeMailPolicy();
		updateMailIdentity(member, true, false);
		await tick();
		expect(original()).toBe(false);
		expectBindings(listeners.cache, 2, true);
		expectMemberControls(1);
	});

	it('replaces member ownership on a direct account switch without a signed-out render', async () => {
		await mount();
		const original = captureMailLogin();
		admit({ ...member, userId: 8, email: 'next@example.test' });
		await tick();
		expect(original()).toBe(false);
		expectBindings(listeners.cache, 2, true);
		expectMemberControls(2);
		expect(listeners.guest.onScopeRevoked).not.toHaveBeenCalled();
	});

	it('keeps guest scope revocation active without member wipe or cache access', async () => {
		const view = await mount();
		admit({ ...member, userId: 9, email: 'guest@example.test', hasMailbox: false, accountType: 'guest' });
		await tick();
		expectBindings(listeners.cache, 1, false);
		expectMemberControls(1, false);
		expectBindings(listeners.guest.onScopeRevoked, 1, true);
		view.unmount();
		await tick();
		expectBindings(listeners.guest.onScopeRevoked, 1, false);
	});

	it('preserves ordinary device and scope controls for a signed-in member without a mailbox', async () => {
		await mount({ ...member, hasMailbox: false });
		expect(listeners.cache).not.toHaveBeenCalled();
		expect(listeners.guest.onScopeRevoked).not.toHaveBeenCalled();
	});
});
