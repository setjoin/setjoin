import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor, within } from '@testing-library/svelte/svelte5';
import { user } from '$lib/stores/auth';
import ShareMailboxDialog from './ShareMailboxDialog.svelte';

const getSharingOverview = vi.fn();
const grantDelegate = vi.fn(async () => {});
const revokeDelegate = vi.fn(async () => {});

vi.mock('$lib/api/sharing', () => ({
	getSharingOverview: (...a: unknown[]) => getSharingOverview(...(a as [])),
	grantDelegate: (...a: unknown[]) => grantDelegate(...(a as [])),
	revokeDelegate: (...a: unknown[]) => revokeDelegate(...(a as []))
}));

const OVERVIEW = {
	delegates: [
		{ userId: 2, email: 'bob@test.local', name: 'Bob', permission: 'send_on_behalf', grantedAt: '2026-07-01' }
	],
	calendarGrants: [],
	myDefaults: [],
	inheritedDefaults: [],
	defaultsEnabled: false
};

describe('ShareMailboxDialog', () => {
	beforeEach(() => {
		vi.clearAllMocks();
		user.set({ email: 'alice@example.test', isAdmin: false, hasMailbox: true });
		getSharingOverview.mockResolvedValue(OVERVIEW);
	});

	it('lists current delegates with email and permission label', async () => {
		render(ShareMailboxDialog, { open: true, onClose: () => {} });
		await waitFor(() => expect(screen.getByText('bob@test.local')).toBeTruthy());
		const row = screen.getByText('bob@test.local').closest('li')!;
		expect(row.textContent).toContain('Send on behalf');
	});

	it('shows the empty state with the add-delegate row still visible', async () => {
		getSharingOverview.mockResolvedValue({ ...OVERVIEW, delegates: [] });
		render(ShareMailboxDialog, { open: true, onClose: () => {} });
		await waitFor(() => expect(screen.getByText('No one else has access')).toBeTruthy());
		expect(screen.getByLabelText('Person (email)')).toBeTruthy();
	});

	it('grants a delegate at the picked permission and announces it', async () => {
		render(ShareMailboxDialog, { open: true, onClose: () => {} });
		await waitFor(() => expect(getSharingOverview).toHaveBeenCalled());

		await fireEvent.input(screen.getByLabelText('Person (email)'), {
			target: { value: 'carol@test.local' }
		});
		await fireEvent.change(screen.getByLabelText('Access level'), {
			target: { value: 'send_as' }
		});
		await fireEvent.click(screen.getByText('Grant access').closest('button')!);

		await waitFor(() => {
			expect(grantDelegate).toHaveBeenCalledWith('carol@test.local', 'send_as');
		});
	});

	it('shows the permission helper for the selected level', async () => {
		render(ShareMailboxDialog, { open: true, onClose: () => {} });
		await waitFor(() => expect(getSharingOverview).toHaveBeenCalled());
		expect(screen.getByText('Can read mail in your mailbox')).toBeTruthy();
		await fireEvent.change(screen.getByLabelText('Access level'), {
			target: { value: 'full_access' }
		});
		expect(screen.getByText('Can read and manage everything in your mailbox')).toBeTruthy();
	});

	it('confirms removal even when the delegate has one listed permission', async () => {
		render(ShareMailboxDialog, { open: true, onClose: () => {} });
		await waitFor(() => expect(screen.getByText('bob@test.local')).toBeTruthy());
		await fireEvent.click(screen.getByText('Remove access').closest('button')!);
		const dialog = await screen.findByRole('dialog', { name: 'Remove access' });
		expect(dialog).toHaveTextContent(/all delegate permissions for bob.*primary mailbox/i);
		expect(revokeDelegate).not.toHaveBeenCalled();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Remove access' }));
		await waitFor(() => expect(revokeDelegate).toHaveBeenCalledExactlyOnceWith(2));
	});

	it('names each revoke control for the delegate, permission, and affected mailbox it removes', async () => {
		getSharingOverview.mockResolvedValue({
			...OVERVIEW,
			delegates: [
				...OVERVIEW.delegates,
				{ userId: 3, email: 'dave@test.local', name: 'Dave', permission: 'read', grantedAt: '2026-07-02' }
			]
		});
		render(ShareMailboxDialog, { open: true, onClose: () => {} });
		await waitFor(() => expect(screen.getByText('dave@test.local')).toBeTruthy());

		expect(
			screen.getByRole('button', {
				name: /remove access — bob@test[.]local — send on behalf — mailbox alice@example[.]test/i,
			})
		).toBeTruthy();
		expect(
			screen.getByRole('button', {
				name: /remove access — dave@test[.]local — read — mailbox alice@example[.]test/i,
			})
		).toBeTruthy();
		expect(revokeDelegate).not.toHaveBeenCalled();
	});

	it('renders a rejected grant inline as role=alert (BZ115 detail)', async () => {
		grantDelegate.mockRejectedValueOnce(new Error('Invalid delegate permission level'));
		render(ShareMailboxDialog, { open: true, onClose: () => {} });
		await waitFor(() => expect(getSharingOverview).toHaveBeenCalled());

		await fireEvent.input(screen.getByLabelText('Person (email)'), {
			target: { value: 'carol@test.local' }
		});
		await fireEvent.click(screen.getByText('Grant access').closest('button')!);

		await waitFor(() => {
			const alert = screen.getByRole('alert');
			expect(alert.textContent).toContain('Invalid delegate permission level');
		});
	});

	it('shows the raw permission id beside the localized label and helper, without inventing unknown permissions', async () => {
		getSharingOverview.mockResolvedValue({
			...OVERVIEW,
			delegates: [
				...OVERVIEW.delegates,
				{ userId: 4, email: 'eve@test.local', name: 'Eve', permission: 'custom_level', grantedAt: '2026-07-03' }
			]
		});
		render(ShareMailboxDialog, { open: true, onClose: () => {} });
		await waitFor(() => expect(screen.getByText('eve@test.local')).toBeTruthy());

		const bobRow = screen.getByText('bob@test.local').closest('li')!;
		expect(bobRow.textContent).toContain('send_on_behalf');
		const eveRow = screen.getByText('eve@test.local').closest('li')!;
		expect(eveRow.textContent).toContain('custom_level');
		expect(eveRow.textContent).not.toContain('sharing.perm.custom_level');

		const helper = screen.getByTestId('smd-permission-helper');
		expect(helper.textContent).toContain('Can read mail in your mailbox');
		expect(helper.textContent).toContain('read');
	});
});
