import { describe, it, expect, vi, beforeEach } from 'vitest';
import { tick } from 'svelte';
import { render, screen, fireEvent } from '@testing-library/svelte/svelte5';
import FolderAdminsSheet from './FolderAdminsSheet.svelte';
import type { DriveFolderAdmin } from '$lib/drive/api';

const listFolderAdmins = vi.fn();
const grantFolderAdmin = vi.fn();
const revokeFolderAdmin = vi.fn();

vi.mock('$lib/drive/api', async () => {
	const actual = await vi.importActual<typeof import('$lib/drive/api')>('$lib/drive/api');
	return {
		...actual,
		listFolderAdmins: (...a: unknown[]) => listFolderAdmins(...a),
		grantFolderAdmin: (...a: unknown[]) => grantFolderAdmin(...a),
		revokeFolderAdmin: (...a: unknown[]) => revokeFolderAdmin(...a),
	};
});

function admin(overrides: Partial<DriveFolderAdmin> = {}): DriveFolderAdmin {
	return { userId: 7, displayName: 'Bob', grantedBy: 1, grantedAt: '2026-07-01T00:00:00Z', ...overrides };
}

describe('FolderAdminsSheet', () => {
	beforeEach(() => {
		listFolderAdmins.mockReset();
		grantFolderAdmin.mockReset();
		revokeFolderAdmin.mockReset();
	});

	it('lists admins and shows the delegate powers line', async () => {
		listFolderAdmins.mockResolvedValue([admin()]);
		render(FolderAdminsSheet, { open: true, nodeId: 601, onClose: vi.fn() });
		await vi.waitFor(() => expect(screen.getByText('Bob')).toBeTruthy());
		expect(screen.getByText(/Can add editors\/viewers/)).toBeTruthy();
	});

	it('grants a new folder admin by user id', async () => {
		listFolderAdmins.mockResolvedValue([]);
		grantFolderAdmin.mockResolvedValue(undefined);
		render(FolderAdminsSheet, { open: true, nodeId: 601, onClose: vi.fn() });
		await vi.waitFor(() => expect(listFolderAdmins).toHaveBeenCalledWith(601));
		const input = screen.getByPlaceholderText('12345');
		await fireEvent.input(input, { target: { value: '9' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Add folder admin' }));
		await vi.waitFor(() => expect(grantFolderAdmin).toHaveBeenCalledWith(601, 9));
	});

	it('never grants a coerced or rounded user ID', async () => {
		listFolderAdmins.mockResolvedValue([admin()]);
		render(FolderAdminsSheet, { open: true, nodeId: 601, onClose: vi.fn() });
		await screen.findByText('Bob');
		const input = screen.getByPlaceholderText('12345');
		const add = screen.getByRole('button', { name: 'Add folder admin' });
		for (const value of ['0', '-1', '+2', '1e2', '0x10', '3.0', '9007199254740993']) {
			await fireEvent.input(input, { target: { value } });
			expect(add).toBeDisabled();
			await fireEvent.click(add);
		}
		expect(grantFolderAdmin).not.toHaveBeenCalled();
	});

	it('clears the invite and ignores a late admin list from another folder', async () => {
		const old = Promise.withResolvers<DriveFolderAdmin[]>();
		listFolderAdmins.mockReturnValueOnce(old.promise).mockResolvedValueOnce([admin({ displayName: 'Current' })]);
		const props = { open: true, nodeId: 601, onClose: vi.fn() };
		const { rerender } = render(FolderAdminsSheet, props);
		await fireEvent.input(screen.getByPlaceholderText('12345'), { target: { value: '9' } });
		await rerender({ ...props, nodeId: 602 });
		await screen.findByText('Current');
		old.resolve([admin()]);
		await tick();
		expect(screen.queryByText('Bob')).toBeNull();
		expect(screen.getByText('Current')).toBeTruthy();
		expect(screen.getByPlaceholderText('12345')).toHaveValue('');
	});

	it('leaves grants and revocations unavailable when the new folder list fails', async () => {
		listFolderAdmins.mockResolvedValueOnce([admin()]).mockRejectedValueOnce(new Error('offline'));
		const props = { open: true, nodeId: 601, onClose: vi.fn() };
		const { rerender } = render(FolderAdminsSheet, props);
		await screen.findByText('Bob');
		await rerender({ ...props, nodeId: 602 });
		await screen.findByRole('alert');
		await fireEvent.input(screen.getByPlaceholderText('12345'), { target: { value: '9' } });
		expect(screen.queryByRole('button', { name: /Remove/ })).toBeNull();
		expect(screen.getByRole('button', { name: 'Add folder admin' })).toBeDisabled();
	});

	it('submits a pending grant once and never refreshes another folder on completion', async () => {
		const grant = Promise.withResolvers<void>();
		listFolderAdmins.mockResolvedValue([admin()]);
		grantFolderAdmin.mockReturnValue(grant.promise);
		const props = { open: true, nodeId: 601, onClose: vi.fn() };
		const { rerender } = render(FolderAdminsSheet, props);
		await screen.findByText('Bob');
		await fireEvent.input(screen.getByPlaceholderText('12345'), { target: { value: '9' } });
		const add = screen.getByRole('button', { name: 'Add folder admin' });
		await fireEvent.click(add);
		await fireEvent.click(add);
		expect(grantFolderAdmin).toHaveBeenCalledOnce();
		expect(grantFolderAdmin).toHaveBeenCalledWith(601, 9);
		await rerender({ ...props, nodeId: 602 });
		await fireEvent.input(screen.getByPlaceholderText('12345'), { target: { value: '11' } });
		grant.resolve();
		await tick();
		expect(screen.getByPlaceholderText('12345')).toHaveValue('11');
		expect(listFolderAdmins).toHaveBeenCalledTimes(2);
	});

	it('revokes an admin', async () => {
		listFolderAdmins.mockResolvedValue([admin()]);
		revokeFolderAdmin.mockResolvedValue(undefined);
		render(FolderAdminsSheet, { open: true, nodeId: 601, onClose: vi.fn() });
		await vi.waitFor(() => expect(screen.getByText('Bob')).toBeTruthy());
		await fireEvent.click(screen.getByRole('button', { name: /Remove/ }));
		await vi.waitFor(() => expect(revokeFolderAdmin).toHaveBeenCalledWith(601, 7));
	});
});
