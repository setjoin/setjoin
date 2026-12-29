import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import { SvelteDate } from 'svelte/reactivity';
import GuestInviteAcceptPage from './+page.svelte';

const { mockGoto, mockState } = vi.hoisted(() => ({
	mockGoto: vi.fn(),
	mockState: {
		url: new URL('https://mail.example.com/guest-invite/accept?token=secret-invite-token')
	}
}));

vi.mock('$app/navigation', () => ({ goto: mockGoto }));
vi.mock('$app/state', () => ({
	get page() {
		return { url: mockState.url };
	}
}));

function response(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'Content-Type': 'application/json' }
	});
}

const disclosure = {
	org_name: 'Example Org',
	invited_email: 'guest@partner.test',
	channels: ['Project Alpha'],
	disclosure_text: 'Your content is retained and may be reviewed by authorized administrators.',
	disclosure_version: 'v1',
	expires_at: '2026-08-05T12:00:00Z'
};

const passwordPolicy = {
	minLength: 12,
	maxBytes: 72,
	requireUppercase: true,
	requireLowercase: true,
	requireDigit: true,
	requireSpecial: true
};

function successfulLoadFetch(postBody?: unknown) {
	return vi.fn()
		.mockResolvedValueOnce(response(disclosure))
		.mockResolvedValueOnce(response(passwordPolicy))
		.mockResolvedValueOnce(response(postBody ?? {
			message: 'Account activated. You may now sign in.',
			invited_email: disclosure.invited_email
		}));
}

describe('Guest invite acceptance page', () => {
	beforeEach(() => {
		mockState.url = new URL('https://mail.example.com/guest-invite/accept?token=secret-invite-token');
		mockGoto.mockReset();
		vi.spyOn(history, 'replaceState');
	});

	afterEach(() => {
		vi.restoreAllMocks();
		vi.unstubAllGlobals();
	});

	it('loads the server disclosure, strips the credential from history, and never renders it', async () => {
		const fetchMock = successfulLoadFetch();
		vi.stubGlobal('fetch', fetchMock);

		const { container } = render(GuestInviteAcceptPage);

		await waitFor(() => expect(screen.getByRole('heading', { name: 'Join Example Org' })).toBeTruthy());
		expect(fetchMock).toHaveBeenCalledWith(
			'/auth/guest-invite/accept?token=secret-invite-token',
			expect.objectContaining({ credentials: 'include' })
		);
		expect(fetchMock).toHaveBeenCalledWith(
			'/auth/password-policy',
			expect.objectContaining({ credentials: 'include' })
		);
		expect(history.replaceState).toHaveBeenCalledWith(history.state, '', '/guest-invite/accept');
		expect(screen.getByText('External guest')).toBeTruthy();
		expect(screen.getByText(/You were invited as guest@partner\.test/)).toBeTruthy();
		expect(screen.getByText('Project Alpha')).toBeTruthy();
		expect(container.textContent).not.toContain('secret-invite-token');
	});

	it('posts explicit disclosure acceptance and the password, then clears the form', async () => {
		const fetchMock = successfulLoadFetch();
		vi.stubGlobal('fetch', fetchMock);
		render(GuestInviteAcceptPage);

		await waitFor(() => expect(screen.getByLabelText('Create password')).toBeTruthy());
		await fireEvent.input(screen.getByLabelText('Create password'), {
			target: { value: 'StrongGuestPassword1!' }
		});
		await fireEvent.input(screen.getByLabelText('Confirm password'), {
			target: { value: 'StrongGuestPassword1!' }
		});
		await fireEvent.click(screen.getByLabelText(
			'I understand and accept the data retention and monitoring disclosure.'
		));
		await fireEvent.click(screen.getByRole('button', { name: 'Activate guest account' }));

		await waitFor(() => expect(screen.getByRole('heading', { name: 'Guest account activated' })).toBeTruthy());
		const post = fetchMock.mock.calls[2];
		expect(post[0]).toBe('/auth/guest-invite/accept');
		expect(JSON.parse((post[1] as RequestInit).body as string)).toEqual({
			token: 'secret-invite-token',
			disclosure_accepted: true,
			new_password: 'StrongGuestPassword1!'
		});
		expect(document.querySelector('input[type="password"]')).toBeNull();
	});

	it('keeps activation disabled until passwords match and disclosure is accepted', async () => {
		vi.stubGlobal('fetch', successfulLoadFetch());
		render(GuestInviteAcceptPage);

		await waitFor(() => expect(screen.getByRole('button', { name: 'Activate guest account' })).toBeTruthy());
		const button = screen.getByRole('button', { name: 'Activate guest account' }) as HTMLButtonElement;
		expect(button.disabled).toBe(true);

		await fireEvent.input(screen.getByLabelText('Create password'), {
			target: { value: 'StrongGuestPassword1!' }
		});
		await fireEvent.input(screen.getByLabelText('Confirm password'), {
			target: { value: 'different' }
		});
		await fireEvent.click(screen.getByLabelText(
			'I understand and accept the data retention and monitoring disclosure.'
		));
		expect(screen.getByText('Passwords do not match')).toBeTruthy();
		expect(button.disabled).toBe(true);
	});

	it('mirrors the configured password policy before activation', async () => {
		vi.stubGlobal('fetch', successfulLoadFetch());
		render(GuestInviteAcceptPage);

		await waitFor(() => expect(screen.getByLabelText('Create password')).toBeTruthy());
		await fireEvent.input(screen.getByLabelText('Create password'), {
			target: { value: 'lowercase-only' }
		});
		await fireEvent.input(screen.getByLabelText('Confirm password'), {
			target: { value: 'lowercase-only' }
		});
		await fireEvent.click(screen.getByLabelText(
			'I understand and accept the data retention and monitoring disclosure.'
		));

		expect(screen.getByText('Password must contain an uppercase letter')).toBeTruthy();
		expect((screen.getByLabelText('Create password') as HTMLInputElement).minLength).toBe(12);
		expect((screen.getByRole('button', { name: 'Activate guest account' }) as HTMLButtonElement).disabled).toBe(true);
	});

	it('blocks a multibyte password beyond the configured byte boundary', async () => {
		vi.stubGlobal('fetch', successfulLoadFetch());
		render(GuestInviteAcceptPage);

		await waitFor(() => expect(screen.getByLabelText('Create password')).toBeTruthy());
		const tooLong = `${'好'.repeat(25)}Aa1!`;
		await fireEvent.input(screen.getByLabelText('Create password'), {
			target: { value: tooLong }
		});
		await fireEvent.input(screen.getByLabelText('Confirm password'), {
			target: { value: tooLong }
		});
		await fireEvent.click(screen.getByLabelText(
			'I understand and accept the data retention and monitoring disclosure.'
		));

		expect(screen.getByText('Password is too long for this installation (maximum 72 UTF-8 bytes)')).toBeTruthy();
		expect((screen.getByRole('button', { name: 'Activate guest account' }) as HTMLButtonElement).disabled).toBe(true);
	});

	it('labels the invitation while loading and offers retry when offline', async () => {
		const fetchMock = vi.fn().mockRejectedValueOnce(new TypeError('offline'));
		vi.stubGlobal('fetch', fetchMock);
		render(GuestInviteAcceptPage);

		const heading = screen.getByRole('heading', { level: 1 });
		expect(heading).toHaveTextContent(/\S/);
		expect(screen.getByRole('region')).toHaveAttribute('aria-labelledby', heading.id);
		expect(await screen.findByRole('button', { name: 'Try again' })).toBeEnabled();
		expect(screen.queryByLabelText('Create password')).toBeNull();
		expect(fetchMock).toHaveBeenCalledTimes(1);
	});

	it.each([
		{ org_name: null },
		{ org_name: '   ' },
		{ invited_email: '   ' },
		{ channels: ['Project Alpha', {}] }
	])('rejects malformed disclosure fields %j before requesting policy', async (fields) => {
		const fetchMock = vi.fn().mockResolvedValueOnce(response({ ...disclosure, ...fields }));
		vi.stubGlobal('fetch', fetchMock);
		render(GuestInviteAcceptPage);

		expect(await screen.findByRole('button', { name: 'Try again' })).toBeEnabled();
		expect(screen.queryByLabelText('Create password')).toBeNull();
		expect(fetchMock).toHaveBeenCalledTimes(1);
	});

	it('offers a retry for transient disclosure failures without exposing the credential', async () => {
		const fetchMock = vi.fn()
			.mockResolvedValueOnce(response({ error: 'temporary failure' }, 503))
			.mockResolvedValueOnce(response(disclosure))
			.mockResolvedValueOnce(response(passwordPolicy));
		vi.stubGlobal('fetch', fetchMock);
		const { container } = render(GuestInviteAcceptPage);

		await waitFor(() => expect(screen.getByRole('heading', { name: 'Invitation could not be loaded' })).toBeTruthy());
		expect(container.textContent).not.toContain('secret-invite-token');
		await fireEvent.click(screen.getByRole('button', { name: 'Try again' }));

		await waitFor(() => expect(screen.getByRole('heading', { name: 'Join Example Org' })).toBeTruthy());
		expect(container.textContent).not.toContain('secret-invite-token');
	});

	it.each(['token=&token=second', 'token=first&token=second', 'token=%20%20'])(
		'scrubs and rejects ambiguous or blank credentials without a request (%s)',
		async (query) => {
			mockState.url.search = query;
			const fetchMock = vi.fn();
			vi.stubGlobal('fetch', fetchMock);
			render(GuestInviteAcceptPage);

			expect(await screen.findByRole('heading', { name: 'Invitation unavailable' })).toBeVisible();
			expect(history.replaceState).toHaveBeenCalledWith(history.state, '', '/guest-invite/accept');
			expect(fetchMock).not.toHaveBeenCalled();
			expect(screen.queryByRole('button', { name: 'Try again' })).toBeNull();
		}
	);

	it('shows the same terminal message for a missing or rejected credential', async () => {
		mockState.url = new URL('https://mail.example.com/guest-invite/accept');
		vi.stubGlobal('fetch', vi.fn());
		const first = render(GuestInviteAcceptPage);
		await waitFor(() => expect(screen.getByRole('heading', { name: 'Invitation unavailable' })).toBeTruthy());
		expect(screen.getByText('This invitation link is invalid, expired, or has already been used.')).toBeTruthy();
		first.unmount();

		mockState.url = new URL('https://mail.example.com/guest-invite/accept?token=rejected');
		vi.stubGlobal('fetch', vi.fn().mockResolvedValue(response({ error: 'different server detail' }, 401)));
		render(GuestInviteAcceptPage);
		await waitFor(() => expect(screen.getByRole('heading', { name: 'Invitation unavailable' })).toBeTruthy());
		expect(screen.getByText('This invitation link is invalid, expired, or has already been used.')).toBeTruthy();
		expect(screen.queryByText('different server detail')).toBeNull();
	});

	async function enterMatching(value: string) {
		for (const label of ['Create password', 'Confirm password']) {
			await fireEvent.input(screen.getByLabelText(label), { target: { value } });
		}
	}

	const activate = () => screen.getByRole('button', { name: 'Activate guest account' });
	const consent = () => screen.getByRole('checkbox', { name: /understand and accept/i });

	it('shows each active policy requirement before typing and one field error while the list updates', async () => {
		const fetchMock = successfulLoadFetch();
		vi.stubGlobal('fetch', fetchMock);
		render(GuestInviteAcceptPage);
		await screen.findByLabelText('Create password');
		const rules = screen.getByRole('list', { name: 'Password requirements' });
		expect(rules).toHaveTextContent(/12 characters/i);
		expect(rules).toHaveTextContent(/72 UTF-8 bytes/i);
		expect(rules).toHaveTextContent(/A.Z/);
		expect(rules).toHaveTextContent(/a.z/);
		expect(rules).toHaveTextContent(/0.9/);
		expect(rules).toHaveTextContent(/punctuation/i);
		await enterMatching('a'.repeat(12));
		expect(screen.getByText('Password must contain an uppercase letter')).toBeVisible();
		expect(rules).toHaveTextContent(/still needed/i);
		expect(activate()).toBeDisabled();
		await enterMatching('a'.repeat(12) + 'Z7!');
		expect(rules).not.toHaveTextContent(/still needed/i);
		expect(activate()).toBeDisabled();
		await fireEvent.submit(activate().closest('form')!);
		expect(fetchMock).toHaveBeenCalledTimes(2);
		await fireEvent.click(consent());
		expect(activate()).toBeEnabled();
	});

	it('displays a permissive policy without fabricated classes and enforces the exact UTF-8 limit', async () => {
		const policy = {
			...passwordPolicy, minLength: 8,
			requireUppercase: false, requireLowercase: false, requireDigit: false, requireSpecial: false,
		};
		const fetchMock = vi.fn()
			.mockResolvedValueOnce(response(disclosure))
			.mockResolvedValueOnce(response(policy));
		vi.stubGlobal('fetch', fetchMock);
		render(GuestInviteAcceptPage);
		await screen.findByLabelText('Create password');
		const rules = screen.getByRole('list', { name: 'Password requirements' });
		expect(rules).toHaveTextContent(/8 characters/i);
		expect(rules).toHaveTextContent(/72 UTF-8 bytes/i);
		expect(rules).not.toHaveTextContent(/uppercase|lowercase|digit|punctuation/i);
		await fireEvent.click(consent());
		await enterMatching('好'.repeat(24));
		expect(activate()).toBeEnabled();
		await enterMatching('好'.repeat(24) + 'a');
		expect(activate()).toBeDisabled();
		expect(screen.getByText('Password is too long for this installation (maximum 72 UTF-8 bytes)')).toBeVisible();
		expect(fetchMock).toHaveBeenCalledTimes(2);
	});

	it.each([
		['uppercase', 'Ä' + 'a'.repeat(10) + '1!', 'uppercase letter'],
		['lowercase', 'ä' + 'A'.repeat(10) + '1!', 'lowercase letter'],
		['digit', 'A' + 'a'.repeat(10) + '１!', 'number'],
		['punctuation', 'A' + 'a'.repeat(10) + '1。', 'symbol'],
	])('mirrors the service character class for %s', async (_kind, value, requirement) => {
		const fetchMock = successfulLoadFetch();
		vi.stubGlobal('fetch', fetchMock);
		render(GuestInviteAcceptPage);
		await screen.findByLabelText('Create password');
		await fireEvent.click(consent());
		await enterMatching(value);
		expect(activate()).toBeDisabled();
		expect(screen.getByLabelText('Create password')).toHaveAccessibleDescription(new RegExp(requirement, 'i'));
		await fireEvent.submit(activate().closest('form')!);
		expect(fetchMock).toHaveBeenCalledTimes(2);
	});

	it('keeps an invitation expiry in the local year with an explicit zone and the original disclosure', async () => {
		const expiresAt = '2026-12-31T18:30:00Z';
		const text = disclosure.disclosure_text.repeat(20);
		vi.stubGlobal('fetch', vi.fn()
			.mockResolvedValueOnce(response({ ...disclosure, expires_at: expiresAt, disclosure_text: text }))
			.mockResolvedValueOnce(response(passwordPolicy)));
		render(GuestInviteAcceptPage);
		await screen.findByLabelText('Create password');
		const time = screen.getByText('Invitation expires').parentElement!;
		const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
		expect(time).toHaveTextContent(zone);
		expect(time).toHaveTextContent(String(new SvelteDate(expiresAt).getFullYear()));
		if (zone === 'Asia/Shanghai') expect(time).toHaveTextContent(/Jan 1, 2027.*02:30/);
		if (zone === 'America/Los_Angeles') expect(time).toHaveTextContent(/Dec 31, 2026.*10:30/);
		expect(screen.getByText(text)).toBeVisible();
		expect(consent()).not.toBeChecked();
	});

	it.each([{ maxBytes: 73 }, { minLength: 13, maxBytes: 12 }])(
		'keeps the form closed for invalid password bounds %j',
		async (bounds) => {
			const fetchMock = vi.fn()
				.mockResolvedValueOnce(response(disclosure))
				.mockResolvedValueOnce(response({ ...passwordPolicy, ...bounds }));
			vi.stubGlobal('fetch', fetchMock);
			render(GuestInviteAcceptPage);

			expect(await screen.findByRole('button', { name: 'Try again' })).toBeEnabled();
			expect(screen.queryByLabelText('Create password')).toBeNull();
			expect(fetchMock).toHaveBeenCalledTimes(2);
		}
	);

	it('fails closed when policy is unavailable and retries just the read path', async () => {
		const fetchMock = vi.fn()
			.mockResolvedValueOnce(response(disclosure))
			.mockResolvedValueOnce(response({ minLength: 12 }))
			.mockResolvedValueOnce(response(disclosure))
			.mockResolvedValueOnce(response(passwordPolicy));
		vi.stubGlobal('fetch', fetchMock);
		render(GuestInviteAcceptPage);
		const retry = await screen.findByRole('button', { name: 'Try again' });
		expect(screen.queryByLabelText('Create password')).toBeNull();
		await fireEvent.click(retry);
		await screen.findByLabelText('Create password');
		expect(activate()).toBeDisabled();
		expect(fetchMock).toHaveBeenCalledTimes(4);
		expect(fetchMock.mock.calls.every(([, init]) => (init as RequestInit).method === 'GET')).toBe(true);
	});

	it('directs an uncertain activation to verification without replaying or leaking the response', async () => {
		const fetchMock = vi.fn()
			.mockResolvedValueOnce(response(disclosure))
			.mockResolvedValueOnce(response(passwordPolicy))
			.mockResolvedValueOnce(response({ error: 'private response detail' }, 500));
		vi.stubGlobal('fetch', fetchMock);
		render(GuestInviteAcceptPage);
		await screen.findByLabelText('Create password');
		await enterMatching('a'.repeat(12) + 'Z7!');
		await fireEvent.click(consent());
		await fireEvent.click(activate());
		await waitFor(() => expect(document.body).toHaveTextContent(/could not verify/i));
		expect(document.body).not.toHaveTextContent(/private response detail|guest account activated/i);
		expect(screen.queryByRole('button', { name: 'Activate guest account' })).toBeNull();
		expect(screen.getByRole('button', { name: /sign in/i })).toBeEnabled();
		expect(fetchMock).toHaveBeenCalledTimes(3);
	});
});
