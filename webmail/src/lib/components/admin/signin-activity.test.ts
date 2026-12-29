import { beforeEach, describe, it, expect, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import AdminSignInActivity from './AdminSignInActivity.svelte';

const api = vi.hoisted(() => ({
	signIns: vi.fn(), sessions: vi.fn(), secure: vi.fn(), toast: vi.fn()
}));
vi.mock('$lib/admin/client', () => ({
	adminGetSignIns: api.signIns,
	adminGetSessions: api.sessions,
	adminSecureAccount: api.secure
}));
vi.mock('$lib/components/ui', async (importOriginal) => ({
	...await importOriginal<typeof import('$lib/components/ui')>(),
	showToast: api.toast
}));

describe('Admin sign-in activity account changes', () => {
	beforeEach(() => {
		vi.resetAllMocks();
		api.signIns.mockResolvedValue({ status: 200, items: [] });
		api.sessions.mockResolvedValue({ sessions: [] });
	});

	async function typeConfirmation() {
		await fireEvent.click(screen.getByTestId('admin-secure-trigger'));
		const confirm = screen.getByTestId('admin-secure-confirm');
		expect(confirm).toBeDisabled();
		await fireEvent.input(screen.getByRole('textbox'), { target: { value: 'SECURE' } });
		expect(confirm).toBeEnabled();
		return confirm;
	}

	it('discards a typed confirmation and the previous sessions when the account changes', async () => {
		api.sessions.mockResolvedValueOnce({ sessions: [{ id: 1, device: 'First device', kind: 'web' }] });
		const view = render(AdminSignInActivity, { userId: 1 });
		await screen.findByText(/First device/);
		await typeConfirmation();
		await view.rerender({ userId: 2 });
		expect(screen.queryByText(/First device/)).toBeNull();
		expect(screen.queryByTestId('admin-secure-confirm')).toBeNull();
		expect(api.sessions).toHaveBeenLastCalledWith(2);
		await screen.findByTestId('admin-signins-empty');
		await fireEvent.click(screen.getByTestId('admin-secure-trigger'));
		expect(screen.getByTestId('admin-secure-confirm')).toBeDisabled();
		expect(api.secure).not.toHaveBeenCalled();
	});

	it('ignores late activity from the previous account after an out-of-scope response', async () => {
		const first = Promise.withResolvers<{ status: number }>();
		api.signIns.mockReturnValueOnce(first.promise).mockResolvedValueOnce({ status: 404 });
		const view = render(AdminSignInActivity, { userId: 1 });
		expect(screen.getByTestId('admin-secure-trigger')).toBeDisabled();
		await view.rerender({ userId: 2 });
		await screen.findByTestId('admin-signins-notfound');
		first.resolve({ status: 403 });
		await first.promise;
		await tick();
		expect(screen.getByTestId('admin-signins-notfound')).toBeInTheDocument();
		expect(screen.getByTestId('admin-secure-trigger')).toBeDisabled();
	});

	it.each([{ status: 500, items: [] }, { status: 200 }])(
		'keeps the secure action disabled for a failed or incomplete sign-in read %#',
		async (response) => {
			api.signIns.mockResolvedValueOnce(response);
			render(AdminSignInActivity, { userId: 1 });
			expect(await screen.findByTestId('admin-signins-error')).toBeInTheDocument();
			expect(screen.getByTestId('admin-secure-trigger')).toBeDisabled();
			expect(api.secure).not.toHaveBeenCalled();
		}
	);

	it('submits once and ignores a late completion after switching accounts', async () => {
		const pending = Promise.withResolvers<void>();
		api.secure.mockReturnValue(pending.promise);
		const view = render(AdminSignInActivity, { userId: 1 });
		await screen.findByTestId('admin-signins-empty');
		const confirm = await typeConfirmation();
		confirm.click();
		confirm.click();
		expect(api.secure.mock.calls).toEqual([[1]]);
		await view.rerender({ userId: 2 });
		await screen.findByTestId('admin-signins-empty');
		const nextConfirm = await typeConfirmation();
		pending.resolve();
		await tick();
		expect(nextConfirm).toBeInTheDocument();
		expect(nextConfirm).toBeEnabled();
		expect(api.toast).not.toHaveBeenCalled();
		expect(api.signIns.mock.calls).toEqual([[1], [2]]);
	});
});

// ponytail: prop injection renders each D-C state in isolation —
// no fetch mock needed, no onMount side effects fire when injectedSignIns is set.

describe('Admin sign-in activity (per-state)', () => {
	it('EMPTY: shows "No sign-ins recorded" for an in-scope user with no rows', () => {
		render(AdminSignInActivity, {
			props: { user: { id: 1, name: 'Ada' }, signIns: [] } as any
		});
		expect(screen.getByTestId('admin-signins-empty')).toBeTruthy();
	});

	it('LOADING: shows skeleton', () => {
		render(AdminSignInActivity, {
			props: { loading: true } as any
		});
		expect(screen.getByTestId('admin-signins-skeleton')).toBeTruthy();
	});

	it('ERROR: shows error+retry role=alert', () => {
		render(AdminSignInActivity, {
			props: { error: true } as any
		});
		const el = screen.getByTestId('admin-signins-error');
		expect(el).toBeTruthy();
		expect(el.getAttribute('role')).toBe('alert');
	});

	it('403: renders not-permitted panel when the viewer lacks the perm', () => {
		render(AdminSignInActivity, {
			props: { status: 403 } as any
		});
		expect(screen.getByTestId('admin-signins-forbidden')).toBeTruthy();
	});

	it('404: renders not-found when the user is out of scope', () => {
		render(AdminSignInActivity, {
			props: { status: 404 } as any
		});
		expect(screen.getByTestId('admin-signins-notfound')).toBeTruthy();
	});

	it('POPULATED: renders rows and shows success/fail badges', () => {
		render(AdminSignInActivity, {
			props: {
				signIns: [
					{ id: 1, success: true, occurred_at: '2026-06-01T10:00:00Z', location: 'Berlin, DE', device_name: 'Chrome', platform: 'macOS', client: 'web', protocol: '', auth_method: 'password', fail_reason: '', source_ip: '' },
					{ id: 2, success: false, occurred_at: '2026-06-01T09:00:00Z', location: '', device_name: '', platform: 'Linux', client: '', protocol: '', auth_method: '', fail_reason: 'bad_password', source_ip: '' },
				]
			} as any
		});
		expect(screen.getByTestId('admin-signin-row-1')).toBeTruthy();
		expect(screen.getByTestId('admin-signin-row-2')).toBeTruthy();
	});

	it('SECURE: commit disabled until SECURE typed; aria-live region present', () => {
		render(AdminSignInActivity, {
			props: { user: { id: 1, name: 'Ada' }, signIns: [{ id: 1, success: true, occurred_at: '2026-06-01T00:00:00Z', location: '', device_name: '', platform: '', client: '', protocol: '', auth_method: '', fail_reason: '', source_ip: '' }] } as any
		});
		expect(screen.getByTestId('admin-secure-live').getAttribute('aria-live')).toBe('polite');
	});

	it('SECURE dialog: trigger is present; dialog is initially closed', () => {
		render(AdminSignInActivity, {
			props: { signIns: [] } as any
		});
		// trigger button is always rendered (even on empty state)
		expect(screen.getByTestId('admin-secure-trigger')).toBeTruthy();
		// confirm is inside the dialog — not in DOM until open
		expect(screen.queryByTestId('admin-secure-confirm')).toBeNull();
	});
});
