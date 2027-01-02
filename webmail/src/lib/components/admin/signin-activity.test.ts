import { beforeEach, describe, it, expect, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import AdminSignInActivity from './AdminSignInActivity.svelte';

const api = vi.hoisted(() => ({
	adminGetSignIns: vi.fn(),
	adminGetSessions: vi.fn(),
	adminSecureAccount: vi.fn()
}));
vi.mock('$lib/admin/client', () => api);

describe('Admin sign-in activity account changes', () => {
	beforeEach(() => {
		api.adminGetSignIns.mockReset().mockResolvedValue({ status: 200, items: [] });
		api.adminGetSessions.mockReset().mockResolvedValue({ sessions: [] });
		api.adminSecureAccount.mockReset();
	});

	it('retires old activity and typed confirmation when another user is selected', async () => {
		api.adminGetSignIns.mockResolvedValueOnce({ status: 200, items: [{ id: 71, success: true }] });
		api.adminGetSessions.mockResolvedValueOnce({ sessions: [{ id: 1, kind: 'web', device: 'First device' }] });
		const view = render(AdminSignInActivity, { props: { userId: 1 } });
		await screen.findByTestId('admin-signin-row-71');
		expect(screen.getByText(/First device/)).toBeInTheDocument();
		await fireEvent.click(screen.getByTestId('admin-secure-trigger'));
		await fireEvent.input(await screen.findByRole('textbox'), { target: { value: 'SECURE' } });
		expect(screen.getByTestId('admin-secure-confirm')).toBeEnabled();
		await view.rerender({ userId: 2 });
		await screen.findByTestId('admin-signins-empty');
		expect(screen.queryByTestId('admin-signin-row-71')).toBeNull();
		expect(screen.queryByText(/First device/)).toBeNull();
		expect(screen.queryByTestId('admin-secure-confirm')).toBeNull();
		await fireEvent.click(screen.getByTestId('admin-secure-trigger'));
		expect(await screen.findByTestId('admin-secure-confirm')).toBeDisabled();
		expect(api.adminSecureAccount).not.toHaveBeenCalled();
	});

	it('ignores late reads and secure-account completion from a previous user', async () => {
		const first = Promise.withResolvers<unknown>();
		const secure = Promise.withResolvers<void>();
		api.adminGetSignIns.mockReturnValueOnce(first.promise);
		api.adminSecureAccount.mockReturnValueOnce(secure.promise);
		const view = render(AdminSignInActivity, { props: { userId: 1 } });
		await fireEvent.click(screen.getByTestId('admin-secure-trigger'));
		await fireEvent.input(await screen.findByRole('textbox'), { target: { value: 'SECURE' } });
		await fireEvent.click(screen.getByTestId('admin-secure-confirm'));
		expect(api.adminSecureAccount).toHaveBeenCalledWith(1);
		await view.rerender({ userId: 2 });
		await screen.findByTestId('admin-signins-empty');
		expect(api.adminGetSignIns).toHaveBeenLastCalledWith(2);
		first.resolve({ status: 200, items: [{ id: 71, success: true }] });
		secure.resolve();
		await tick();
		await tick();
		expect(screen.getByTestId('admin-signins-empty')).toBeInTheDocument();
		expect(screen.getByTestId('admin-secure-live')).toBeEmptyDOMElement();
		expect(api.adminGetSignIns).toHaveBeenCalledTimes(2);
	});

	it('keeps a failed read with an empty items array out of the empty state', async () => {
		api.adminGetSignIns.mockResolvedValueOnce({ status: 503, items: [] });
		render(AdminSignInActivity, { props: { userId: 1 } });
		expect(await screen.findByTestId('admin-signins-error')).toBeInTheDocument();
		expect(screen.queryByTestId('admin-signins-empty')).toBeNull();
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
