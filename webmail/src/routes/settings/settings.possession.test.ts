import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { tick } from 'svelte';
import { t } from '$lib/i18n';
import type { AuthUser } from '$lib/stores/auth';

// Possession scheme v7 §3.1: the /settings general page routes passkey
// registration AND TOTP setup/confirm through the shared method-aware handoff
// — every gated call carries the grant and the 403 reauth_required contract
// drives the handoff; confirm calls carry the setup-issued enrollment_id;
// an account identity change drops displayed secrets (§4.3).

const mocks = await vi.hoisted(async () => {
	const { writable } = await import('svelte/store');
	return {
		checkAuth: vi.fn(),
		setupTOTP: vi.fn(),
		confirmTOTP: vi.fn(),
		beginTOTPRemoval: vi.fn(),
		removeTOTP: vi.fn(),
		enrollPasskey: vi.fn(),
		fetchPasskeyCredentials: vi.fn(),
		beginMFAReauth: vi.fn(),
		possessionTOTPProof: vi.fn(),
		provePossessionWebAuthn: vi.fn(),
		user: writable<AuthUser | null>({ email: 'alice@example.com', isAdmin: false, hasMailbox: true }),
		authGeneration: writable(0),
		authIdentity: (v: Pick<AuthUser, 'email' | 'userId'>): string =>
			v.userId != null ? `user:${v.userId}` : `email:${v.email.toLowerCase()}`
	};
});

const ReauthRequiredError = vi.hoisted(
	() =>
		class ReauthRequiredError extends Error {
			challengePath = '/auth/mfa/reauth';
			constructor() {
				super('reauth_required');
				this.name = 'ReauthRequiredError';
			}
		}
);

vi.mock('$lib/stores/auth', async (importOriginal) => ({
	...await importOriginal<typeof import('$lib/stores/auth')>(),
	user: mocks.user,
	checkAuth: mocks.checkAuth,
	authIdentity: mocks.authIdentity,
	authGeneration: mocks.authGeneration,
	setupTOTP: mocks.setupTOTP,
	confirmTOTP: mocks.confirmTOTP,
	beginTOTPRemoval: mocks.beginTOTPRemoval,
	removeTOTP: mocks.removeTOTP,
	enrollPasskey: mocks.enrollPasskey,
	fetchPasskeyCredentials: mocks.fetchPasskeyCredentials,
	beginMFAReauth: mocks.beginMFAReauth,
	possessionTOTPProof: mocks.possessionTOTPProof,
	provePossessionWebAuthn: mocks.provePossessionWebAuthn,
	ReauthRequiredError
}));

import Page from './+page.svelte';

describe('settings page — v7 §3.1 possession handoff', () => {
	beforeEach(() => {
		mocks.checkAuth.mockReset();
		mocks.setupTOTP.mockReset();
		mocks.confirmTOTP.mockReset();
		mocks.beginTOTPRemoval.mockReset();
		mocks.removeTOTP.mockReset();
		mocks.enrollPasskey.mockReset();
		mocks.beginMFAReauth.mockReset();
		mocks.possessionTOTPProof.mockReset();
		mocks.provePossessionWebAuthn.mockReset();
		mocks.fetchPasskeyCredentials.mockReset();
		mocks.fetchPasskeyCredentials.mockResolvedValue([]);
		mocks.user.set({ email: 'alice@example.com', isAdmin: false, hasMailbox: true, totp_enabled: false });
		mocks.authGeneration.set(0);
		vi.stubGlobal('fetch', vi.fn(async () =>
			new Response(JSON.stringify({}), { status: 200, headers: { 'content-type': 'application/json' } })
		));
	});

	afterEach(() => vi.unstubAllGlobals());

	it('keeps newer profile edits across the save refresh and clears them on account change', async () => {
		const refresh = Promise.withResolvers<void>();
		mocks.checkAuth.mockImplementationOnce(async () => {
			await refresh.promise;
			mocks.user.update((account) => account && { ...account, displayName: 'Submitted' });
		});
		render(Page);
		const name = screen.getByLabelText('Display name');
		const unload = () => window.dispatchEvent(new Event('beforeunload', { cancelable: true }));
		await fireEvent.input(name, { target: { value: 'Submitted' } });
		await fireEvent.click(screen.getByRole('button', { name: /Save changes/ }));
		await waitFor(() => expect(mocks.checkAuth).toHaveBeenCalledTimes(1));
		await fireEvent.input(name, { target: { value: 'alice' } });
		expect(unload()).toBe(false);
		await fireEvent.input(name, { target: { value: 'Later draft' } });
		refresh.resolve();
		await screen.findByRole('button', { name: /Save changes/ });
		expect(name).toHaveValue('Later draft');
		expect(unload()).toBe(false);
		await fireEvent.input(name, { target: { value: 'Submitted' } });
		expect(unload()).toBe(true);

		await fireEvent.input(name, { target: { value: 'Local draft' } });
		mocks.user.update((account) => account && { ...account, totp_enabled: true });
		await tick();
		expect(name).toHaveValue('Local draft');
		mocks.user.set({ email: 'other@example.test', isAdmin: false, hasMailbox: true });
		await waitFor(() => expect(name).toHaveValue('other'));
		expect(unload()).toBe(true);
	});

	it('cancels a pending profile save on account change and ignores a late error', async () => {
		const pending = Promise.withResolvers<Response>();
		const signals: AbortSignal[] = [];
		vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
			if (url === '/api/user/profile' && init?.signal) {
				signals.push(init.signal);
				return pending.promise;
			}
			return Response.json({});
		}));
		render(Page);
		await fireEvent.input(screen.getByLabelText('Display name'), { target: { value: 'Old draft' } });
		const save = screen.getByRole('button', { name: /Save changes/ });
		await fireEvent.click(save);
		await waitFor(() => expect(signals).toHaveLength(1));
		expect(save).toBeDisabled();
		mocks.user.set({ email: 'other@example.test', isAdmin: false, hasMailbox: true });
		await waitFor(() => expect(screen.getByLabelText('Display name')).toHaveValue('other'));
		expect(signals[0].aborted).toBe(true);
		expect(save).toBeEnabled();
		pending.resolve(Response.json({ error: 'Previous profile error' }, { status: 503 }));
		await new Promise((resolve) => setTimeout(resolve, 0));
		expect(screen.queryByText('Previous profile error')).toBeNull();
		expect(mocks.checkAuth).not.toHaveBeenCalled();
	});

	it('retries the failed passkey list without starting a new enrollment', async () => {
		mocks.fetchPasskeyCredentials.mockRejectedValueOnce(new Error('Unavailable'));
		render(Page);
		expect(await screen.findByText(/could not load passkeys/i)).toBeVisible();
		expect(screen.queryByText(/no passkeys/i)).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByText(/no passkeys/i)).toBeVisible();
		expect(mocks.fetchPasskeyCredentials).toHaveBeenCalledTimes(2);
		expect(mocks.enrollPasskey).not.toHaveBeenCalled();
	});

	it('waits for a confirmed passkey list and never treats an unresolved read as a password fallback', async () => {
		const pending = Promise.withResolvers<unknown[]>();
		mocks.fetchPasskeyCredentials.mockReturnValueOnce(pending.promise);
		render(Page);
		expect(await screen.findByText(/loading passkeys/i)).toBeVisible();
		expect(screen.queryByText(/no passkeys/i)).toBeNull();
		expect(screen.getByText('Add passkey').closest('button')).toBeDisabled();
		pending.reject(new Error('offline'));
		expect(await screen.findByText(/could not load passkeys/i)).toBeVisible();
		expect(screen.getByText('Add passkey').closest('button')).toBeDisabled();
		expect(screen.queryByLabelText('Account password')).toBeNull();
		expect(mocks.fetchPasskeyCredentials).toHaveBeenCalledExactlyOnceWith({ requireList: true });
		expect(mocks.enrollPasskey).not.toHaveBeenCalled();
	});

	it('does not infer that the authenticator is absent when account metadata is missing', async () => {
		mocks.user.update((user) => user && { ...user, totp_enabled: undefined });
		render(Page);
		expect(await screen.findByText(/no passkeys/i)).toBeVisible();
		expect(screen.getByText(/could not confirm.*authenticator/i)).toBeVisible();
		expect(screen.queryByText('Set up authenticator')).toBeNull();
		expect(screen.queryByText('Disable authenticator')).toBeNull();
		expect(screen.getByText('Add passkey').closest('button')).toBeDisabled();
		expect(mocks.setupTOTP).not.toHaveBeenCalled();
		expect(mocks.beginMFAReauth).not.toHaveBeenCalled();
	});

	it('does not repeat a successful enrollment when only its list refresh failed', async () => {
		mocks.fetchPasskeyCredentials.mockResolvedValueOnce([])
			.mockRejectedValueOnce(new Error('Unavailable'))
			.mockResolvedValueOnce([{ id: 'fixture', device_name: 'Office laptop', created_at: '2026-05-01T12:00:00Z' }]);
		mocks.enrollPasskey.mockResolvedValueOnce(undefined);
		render(Page);
		const add = await screen.findByText('Add passkey');
		await waitFor(() => expect(add.closest('button')).toBeEnabled());
		await fireEvent.click(add);
		expect(await screen.findByText(/could not load passkeys/i)).toBeVisible();
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByText(/Office laptop/)).toBeVisible();
		expect(mocks.enrollPasskey).toHaveBeenCalledTimes(1);
		expect(mocks.fetchPasskeyCredentials).toHaveBeenCalledTimes(3);
	});

	it('discards an old identity’s delayed passkey metadata', async () => {
		const pending = Promise.withResolvers<unknown[]>();
		mocks.fetchPasskeyCredentials.mockReturnValueOnce(pending.promise);
		render(Page);
		await waitFor(() => expect(mocks.fetchPasskeyCredentials).toHaveBeenCalledTimes(1));
		mocks.user.update((user) => user && { ...user, userId: 83 });
		await waitFor(() => expect(mocks.fetchPasskeyCredentials).toHaveBeenCalledTimes(2));
		pending.resolve([{ id: 'old', device_name: 'Retired laptop', created_at: '2026-05-01T12:00:00Z' }]);
		await pending.promise;
		await waitFor(() => expect(screen.getByText(/no passkeys/i)).toBeVisible());
		expect(screen.queryByText(/Retired laptop/)).toBeNull();
	});

	it('blocks authenticator setup until a pending passkey registration settles', async () => {
		const pending = Promise.withResolvers<void>();
		mocks.enrollPasskey.mockReturnValueOnce(pending.promise);
		render(Page);
		const add = await screen.findByRole('button', { name: 'Add passkey' });
		await waitFor(() => expect(add).toBeEnabled());
		await fireEvent.click(add);
		const setup = screen.getByRole('button', { name: 'Set up authenticator' });
		expect(setup).toBeDisabled();
		pending.resolve();
		await waitFor(() => expect(setup).toBeEnabled());
		expect(mocks.setupTOTP).not.toHaveBeenCalled();
	});

	it('keeps authenticator removal and passkey registration mutually exclusive through reauthentication', async () => {
		mocks.user.update((user) => user && { ...user, totp_enabled: true });
		const pending = Promise.withResolvers<void>();
		mocks.enrollPasskey.mockReturnValueOnce(pending.promise);
		render(Page);
		const add = await screen.findByRole('button', { name: 'Add passkey' });
		await waitFor(() => expect(add).toBeEnabled());
		const remove = screen.getByRole('button', { name: t('settings.authenticator.disable') });
		await fireEvent.click(remove);
		expect(screen.getByTestId('totp-remove-form')).toBeVisible();
		expect(add).toBeDisabled();
		await fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
		expect(add).toBeEnabled();

		await fireEvent.click(add);
		expect(remove).toBeDisabled();
		pending.reject(new ReauthRequiredError());
		await screen.findByLabelText('Authenticator code');
		expect(remove).toBeDisabled();
		expect(screen.queryByTestId('totp-remove-form')).toBeNull();
	});

	it('PASSKEY REGISTRATION: a gated begin opens the handoff, and the fresh proof retries with the token', async () => {
		mocks.enrollPasskey
			.mockRejectedValueOnce(new ReauthRequiredError())
			.mockResolvedValueOnce(undefined);
		mocks.beginMFAReauth.mockResolvedValue({ reauthToken: 'tok-1', expiresIn: 300 });
		render(Page);
		await fireEvent.click(await screen.findByText('Add passkey'));
		const form = await waitFor(() => screen.getByTestId('mfa-reauth-form'));
		expect(form).toBeInTheDocument();
		await fireEvent.input(screen.getByLabelText('Account password'), { target: { value: 'pw' } });
		await fireEvent.click(screen.getByTestId('mfa-reauth-confirm'));
		// First call: no token (the 403 drove the handoff). Retry: the minted
		// proof rides the gated registration call.
		await waitFor(() => expect(mocks.enrollPasskey).toHaveBeenNthCalledWith(2, 'tok-1'));
		expect(mocks.enrollPasskey).toHaveBeenNthCalledWith(1, undefined);
	});

	it('discards the proof after passkey registration fails so a new attempt starts without it', async () => {
		mocks.enrollPasskey
			.mockRejectedValueOnce(new ReauthRequiredError())
			.mockRejectedValueOnce(new Error('Registration cancelled'))
			.mockRejectedValueOnce(new ReauthRequiredError());
		mocks.beginMFAReauth.mockResolvedValueOnce({ reauthToken: 'tok-1', expiresIn: 300 });
		render(Page);
		const add = await screen.findByRole('button', { name: 'Add passkey' });
		await waitFor(() => expect(add).toBeEnabled());
		await fireEvent.click(add);
		await fireEvent.input(await screen.findByLabelText('Account password'), { target: { value: 'pw' } });
		await fireEvent.click(screen.getByTestId('mfa-reauth-confirm'));
		expect(await screen.findByText(t('settings.passkeys.add_failed'))).toBeVisible();
		expect(mocks.enrollPasskey).toHaveBeenNthCalledWith(2, 'tok-1');
		expect(add).toBeEnabled();

		await fireEvent.click(add);
		expect(mocks.enrollPasskey).toHaveBeenNthCalledWith(3, undefined);
		expect(await screen.findByTestId('mfa-reauth-form')).toBeVisible();
	});

	it('TOTP SETUP: reauth_required opens the handoff; the retry mints the pending secret', async () => {
		mocks.setupTOTP
			.mockRejectedValueOnce(new ReauthRequiredError())
			.mockResolvedValueOnce({ secret: 'SECRET', provisioningUri: 'otpauth://setjoin' });
		mocks.beginMFAReauth.mockResolvedValue({ reauthToken: 'tok-1', expiresIn: 300 });
		render(Page);
		await fireEvent.click(await screen.findByText('Set up authenticator'));
		await waitFor(() => expect(screen.getByTestId('mfa-reauth-form')).toBeInTheDocument());
		await fireEvent.input(screen.getByLabelText('Account password'), { target: { value: 'pw' } });
		await fireEvent.click(screen.getByTestId('mfa-reauth-confirm'));
		await waitFor(() => expect(mocks.setupTOTP).toHaveBeenNthCalledWith(2, 'tok-1'));
		await waitFor(() => expect(screen.getByText('SECRET')).toBeInTheDocument());
	});

	it('TOTP CONFIRM: carries the grant and the setup-issued enrollment_id (v7 §1.6)', async () => {
		mocks.setupTOTP
			.mockRejectedValueOnce(new ReauthRequiredError())
			.mockResolvedValueOnce({ secret: 'SECRET', provisioningUri: 'otpauth://setjoin', enrollmentId: 'e-uuid-7' });
		mocks.beginMFAReauth.mockResolvedValue({ reauthToken: 'tok-1', expiresIn: 300 });
		mocks.confirmTOTP.mockResolvedValueOnce(undefined);
		render(Page);
		await fireEvent.click(await screen.findByText('Set up authenticator'));
		await waitFor(() => expect(screen.getByTestId('mfa-reauth-form')).toBeInTheDocument());
		await fireEvent.input(screen.getByLabelText('Account password'), { target: { value: 'pw' } });
		await fireEvent.click(screen.getByTestId('mfa-reauth-confirm'));
		await waitFor(() => expect(screen.getByText('SECRET')).toBeInTheDocument());
		expect(screen.getByRole('button', { name: 'Add passkey' })).toBeDisabled();
		await fireEvent.input(screen.getByLabelText('Verification code'), { target: { value: '123456' } });
		await fireEvent.click(screen.getByText('Verify & enable'));
		await waitFor(() =>
			expect(mocks.confirmTOTP).toHaveBeenCalledWith('123456', { reauthToken: 'tok-1', enrollmentId: 'e-uuid-7' })
		);
		await waitFor(() => expect(screen.getByRole('button', { name: 'Add passkey' })).toBeEnabled());
	});

	it('requires a new code for the new enrollment after confirmation loses its proof', async () => {
		mocks.setupTOTP
			.mockResolvedValueOnce({ secret: 'First setup', provisioningUri: '', enrollmentId: 'first' })
			.mockResolvedValueOnce({ secret: 'Second setup', provisioningUri: '', enrollmentId: 'second' });
		mocks.confirmTOTP.mockRejectedValueOnce(new ReauthRequiredError()).mockResolvedValueOnce(undefined);
		mocks.beginMFAReauth.mockResolvedValueOnce({ reauthToken: 'renewed', expiresIn: 300 });
		render(Page);
		const setup = await screen.findByText('Set up authenticator');
		await waitFor(() => expect(setup.closest('button')).toBeEnabled());
		await fireEvent.click(setup);
		await fireEvent.input(await screen.findByLabelText('Verification code'), { target: { value: '123456' } });
		await fireEvent.click(screen.getByText('Verify & enable'));
		await screen.findByTestId('mfa-reauth-form');
		expect(screen.queryByText('First setup')).toBeNull();
		await fireEvent.input(screen.getByLabelText('Account password'), { target: { value: 'pw' } });
		await fireEvent.click(screen.getByTestId('mfa-reauth-confirm'));
		await screen.findByText('Second setup');
		expect(mocks.setupTOTP).toHaveBeenNthCalledWith(2, 'renewed');
		expect(mocks.confirmTOTP).toHaveBeenCalledTimes(1);
		const code = screen.getByLabelText('Verification code');
		expect(code).toHaveValue('');
		expect(screen.getByText('Verify & enable').closest('button')).toBeDisabled();
		await fireEvent.input(code, { target: { value: '654321' } });
		await fireEvent.click(screen.getByText('Verify & enable'));
		expect(mocks.confirmTOTP).toHaveBeenNthCalledWith(2, '654321', {
			reauthToken: 'renewed', enrollmentId: 'second'
		});
	});

	it('AUTH-GENERATION FENCING: a SAME-ACCOUNT session change (refresh/rotation) drops the displayed secret and pending handoff (§3.1, r2 defect 10)', async () => {
		mocks.setupTOTP.mockResolvedValue({ secret: 'STALE-SESSION', provisioningUri: 'otpauth://setjoin' });
		render(Page);
		await fireEvent.click(await screen.findByText('Set up authenticator'));
		await waitFor(() => expect(screen.getByText('STALE-SESSION')).toBeInTheDocument());

		// The account identity is UNCHANGED — the session underneath it is not:
		// logout → login as the same user, or a /auth/refresh rotation. Grants
		// bind the access JTI, so pending state pointing at the old session is
		// dead and the secret must drop even though identity never moved.
		mocks.authGeneration.update((n) => n + 1);
		await waitFor(() => expect(screen.queryByText('STALE-SESSION')).toBeNull());
		expect(screen.queryByTestId('mfa-reauth-form')).toBeNull();
	});

	it('AUTH-GENERATION FENCING: an account identity change drops the displayed secret and pending handoff (§3.1)', async () => {
		mocks.setupTOTP.mockResolvedValue({ secret: 'MINE-ONLY', provisioningUri: 'otpauth://setjoin' });
		mocks.beginMFAReauth.mockResolvedValue({ reauthToken: 'tok-1', expiresIn: 300 });
		render(Page);
		await fireEvent.click(await screen.findByText('Set up authenticator'));
		await waitFor(() => expect(screen.getByText('MINE-ONLY')).toBeInTheDocument());

		// checkAuth observes a different account identity mid-enrollment.
		mocks.user.set({ email: 'mallory@example.com', isAdmin: false, hasMailbox: true });
		await waitFor(() => expect(screen.queryByText('MINE-ONLY')).toBeNull());
		expect(screen.queryByTestId('mfa-reauth-form')).toBeNull();
	});

	it('does not let a stale passkey metadata success overwrite a remounted session', async () => {
		const stale = Promise.withResolvers<unknown[]>();
		mocks.fetchPasskeyCredentials.mockReturnValueOnce(stale.promise).mockResolvedValueOnce([]);
		const first = render(Page);
		await waitFor(() => expect(mocks.fetchPasskeyCredentials).toHaveBeenCalledTimes(1));
		first.unmount();

		render(Page);
		expect(await screen.findByText(/no passkeys/i)).toBeVisible();
		await waitFor(() => expect(screen.getByText('Add passkey').closest('button')).toBeEnabled());

		stale.resolve([{ id: 'retired-fixture', device_name: 'Retired fixture', created_at: '2026-05-01T12:00:00Z' }]);
		await stale.promise;

		await waitFor(() => {
			expect(screen.getByText(/no passkeys/i)).toBeVisible();
			expect(screen.queryByText(/Retired fixture/)).toBeNull();
			expect(screen.queryByText(/could not load passkeys/i)).toBeNull();
			expect(screen.queryByText(/loading passkeys/i)).toBeNull();
			expect(screen.queryByTestId('mfa-reauth-form')).toBeNull();
			expect(screen.getByText('Add passkey').closest('button')).toBeEnabled();
			expect(screen.getByText('Set up authenticator')).toBeVisible();
			expect(mocks.fetchPasskeyCredentials).toHaveBeenCalledTimes(2);
		});
		expect(mocks.fetchPasskeyCredentials).toHaveBeenNthCalledWith(1, { requireList: true });
		expect(mocks.fetchPasskeyCredentials).toHaveBeenNthCalledWith(2, { requireList: true });
		expect(mocks.enrollPasskey).not.toHaveBeenCalled();
		expect(mocks.setupTOTP).not.toHaveBeenCalled();
		expect(mocks.confirmTOTP).not.toHaveBeenCalled();
		expect(mocks.beginMFAReauth).not.toHaveBeenCalled();
		expect(mocks.beginTOTPRemoval).not.toHaveBeenCalled();
		expect(mocks.removeTOTP).not.toHaveBeenCalled();
		expect(mocks.provePossessionWebAuthn).not.toHaveBeenCalled();
		expect(mocks.possessionTOTPProof).not.toHaveBeenCalled();
	});

	it('does not let a stale passkey metadata rejection overwrite a remounted session', async () => {
		const stale = Promise.withResolvers<unknown[]>();
		mocks.fetchPasskeyCredentials.mockReturnValueOnce(stale.promise).mockResolvedValueOnce([]);
		const first = render(Page);
		await waitFor(() => expect(mocks.fetchPasskeyCredentials).toHaveBeenCalledTimes(1));
		first.unmount();

		render(Page);
		expect(await screen.findByText(/no passkeys/i)).toBeVisible();
		await waitFor(() => expect(screen.getByText('Add passkey').closest('button')).toBeEnabled());

		stale.reject(new Error('stale offline metadata'));
		await expect(stale.promise).rejects.toThrow('stale offline metadata');

		await waitFor(() => {
			expect(screen.getByText(/no passkeys/i)).toBeVisible();
			expect(screen.queryByText(/could not load passkeys/i)).toBeNull();
			expect(screen.queryByText(/loading passkeys/i)).toBeNull();
			expect(screen.queryByRole('button', { name: 'Retry' })).toBeNull();
			expect(screen.queryByTestId('mfa-reauth-form')).toBeNull();
			expect(screen.getByText('Add passkey').closest('button')).toBeEnabled();
			expect(screen.getByText('Set up authenticator')).toBeVisible();
			expect(mocks.fetchPasskeyCredentials).toHaveBeenCalledTimes(2);
		});
		expect(mocks.fetchPasskeyCredentials).toHaveBeenNthCalledWith(1, { requireList: true });
		expect(mocks.fetchPasskeyCredentials).toHaveBeenNthCalledWith(2, { requireList: true });
		expect(mocks.enrollPasskey).not.toHaveBeenCalled();
		expect(mocks.setupTOTP).not.toHaveBeenCalled();
		expect(mocks.confirmTOTP).not.toHaveBeenCalled();
		expect(mocks.beginMFAReauth).not.toHaveBeenCalled();
		expect(mocks.beginTOTPRemoval).not.toHaveBeenCalled();
		expect(mocks.removeTOTP).not.toHaveBeenCalled();
		expect(mocks.provePossessionWebAuthn).not.toHaveBeenCalled();
		expect(mocks.possessionTOTPProof).not.toHaveBeenCalled();
	});

	it('keeps Retry reachable for an HTTP 200 malformed passkey list until a valid empty read confirms zero', async () => {
		let responseBody: unknown = {};
		const fetchMock = vi.fn(async () =>
			new Response(JSON.stringify(responseBody), {
				status: 200,
				headers: { 'content-type': 'application/json' }
			})
		);
		vi.stubGlobal('fetch', fetchMock);
		const actualAuth = await vi.importActual<typeof import('$lib/stores/auth')>('$lib/stores/auth');
		mocks.fetchPasskeyCredentials.mockImplementation(actualAuth.fetchPasskeyCredentials);

		render(Page);

		expect(await screen.findByText(/could not load passkeys/i)).toBeVisible();
		expect(screen.queryByText(/no passkeys/i)).toBeNull();
		expect(screen.getByText('Add passkey').closest('button')).toBeDisabled();
		expect(screen.queryByTestId('mfa-reauth-form')).toBeNull();
		const retry = screen.getByRole('button', { name: 'Retry' });
		expect(retry).toBeVisible();

		responseBody = { credentials: [] };
		await fireEvent.click(retry);

		expect(await screen.findByText(/no passkeys/i)).toBeVisible();
		expect(screen.queryByText(/could not load passkeys/i)).toBeNull();
		expect(screen.queryByRole('button', { name: 'Retry' })).toBeNull();
		await waitFor(() => expect(screen.getByText('Add passkey').closest('button')).toBeEnabled());
		expect(screen.getByText('Set up authenticator')).toBeVisible();
		expect(mocks.fetchPasskeyCredentials).toHaveBeenCalledTimes(2);
		expect(mocks.fetchPasskeyCredentials).toHaveBeenNthCalledWith(1, { requireList: true });
		expect(mocks.fetchPasskeyCredentials).toHaveBeenNthCalledWith(2, { requireList: true });
		expect(mocks.enrollPasskey).not.toHaveBeenCalled();
		expect(mocks.setupTOTP).not.toHaveBeenCalled();
		expect(mocks.confirmTOTP).not.toHaveBeenCalled();
		expect(mocks.beginMFAReauth).not.toHaveBeenCalled();
		expect(mocks.beginTOTPRemoval).not.toHaveBeenCalled();
		expect(mocks.removeTOTP).not.toHaveBeenCalled();
		expect(mocks.provePossessionWebAuthn).not.toHaveBeenCalled();
		expect(mocks.possessionTOTPProof).not.toHaveBeenCalled();
	});
});
