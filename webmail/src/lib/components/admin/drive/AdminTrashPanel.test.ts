import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import AdminTrashPanel from './AdminTrashPanel.svelte';

const api = vi.hoisted(() => ({
	trashAdminList: vi.fn(),
	purgeRestore: vi.fn(),
}));

vi.mock('$lib/drive/api', async () => ({
	...(await vi.importActual<typeof import('$lib/drive/api')>('$lib/drive/api')),
	trashAdminList: api.trashAdminList,
	purgeRestore: api.purgeRestore,
}));

const item = {
	id: 41,
	name: 'Quarterly evidence.pdf',
	kind: 'file' as const,
	purgedAt: '2026-07-20T10:00:00Z',
	purgedBy: 'admin@example.test',
	deletedAt: '2026-07-19T10:00:00Z',
	sizeBytes: 2048,
};

describe('AdminTrashPanel', () => {
	beforeEach(() => {
		api.trashAdminList.mockReset().mockResolvedValue({ items: [item] });
		api.purgeRestore.mockReset().mockResolvedValue(undefined);
	});

	it('loads the selected space and hides restore from read-only admins', async () => {
		render(AdminTrashPanel, { spaceId: 7, canManage: false });
		await vi.waitFor(() => expect(screen.getByText(item.name)).toBeTruthy());
		expect(api.trashAdminList).toHaveBeenCalledWith(7);
		expect(screen.queryByRole('button', { name: 'Restore' })).toBeNull();
	});

	it('confirms restore, calls the product API, and refreshes the list', async () => {
		render(AdminTrashPanel, { spaceId: 7, canManage: true });
		await vi.waitFor(() => expect(screen.getByText(item.name)).toBeTruthy());
		await fireEvent.click(screen.getByRole('button', { name: 'Restore' }));
		expect(screen.getAllByText(/Quarterly evidence\.pdf/)).toHaveLength(2);
		const restoreButtons = screen.getAllByRole('button', { name: 'Restore' });
		await fireEvent.click(restoreButtons.at(-1)!);
		await vi.waitFor(() => expect(api.purgeRestore).toHaveBeenCalledWith(41));
		expect(api.trashAdminList).toHaveBeenCalledTimes(2);
	});

	it('shows an empty state and surfaces a failed refresh', async () => {
		api.trashAdminList.mockResolvedValueOnce({ items: [] });
		const view = render(AdminTrashPanel, { spaceId: 7, canManage: true });
		await vi.waitFor(() => expect(document.body.textContent).toContain('The admin trash is empty.'));
		view.unmount();

		api.trashAdminList.mockRejectedValueOnce(new Error('trash unavailable'));
		render(AdminTrashPanel, { spaceId: 9, canManage: true });
		await vi.waitFor(() => expect(screen.getByRole('alert').textContent).toContain('An error occurred'));
	});

	it('clears items and restoreTarget on space switch and drops late responses from the previous space', async () => {
		const space1 = Promise.withResolvers<{ items: typeof item[] }>();
		const space2 = Promise.withResolvers<{ items: typeof item[] }>();
		api.trashAdminList.mockReturnValueOnce(space1.promise).mockReturnValueOnce(space2.promise);
		const view = render(AdminTrashPanel, { spaceId: 7, canManage: true });
		await vi.waitFor(() => expect(api.trashAdminList).toHaveBeenCalledWith(7));
		await view.rerender({ spaceId: 8, canManage: true });
		await vi.waitFor(() => expect(api.trashAdminList).toHaveBeenCalledWith(8));
		space2.resolve({ items: [{ ...item, id: 82, name: 'Space8.pdf' }] });
		await vi.waitFor(() => expect(screen.getByText('Space8.pdf')).toBeTruthy());
		space1.resolve({ items: [{ ...item, id: 71, name: 'StaleSpace7.pdf' }] });
		await new Promise((r) => setTimeout(r, 10));
		expect(screen.getByText('Space8.pdf')).toBeTruthy();
		expect(screen.queryByText('StaleSpace7.pdf')).toBeNull();
	});

	it('closes an open restore confirmation when switching spaces', async () => {
		api.trashAdminList
			.mockResolvedValueOnce({ items: [item] })
			.mockResolvedValueOnce({ items: [] });
		const view = render(AdminTrashPanel, { spaceId: 7, canManage: true });
		await vi.waitFor(() => expect(screen.getByText(item.name)).toBeTruthy());
		await fireEvent.click(screen.getByRole('button', { name: 'Restore' }));
		expect(screen.getByRole('dialog')).toBeTruthy();
		await view.rerender({ spaceId: 9, canManage: true });
		await vi.waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		expect(screen.queryByText(item.name)).toBeNull();
	});

	it('retires a pending confirmation when management access is lost', async () => {
		const view = render(AdminTrashPanel, { spaceId: 7, canManage: true });
		await fireEvent.click(await screen.findByRole('button', { name: 'Restore' }));
		expect(screen.getByRole('dialog')).toBeTruthy();
		await view.rerender({ spaceId: 7, canManage: false });
		expect(screen.queryByRole('dialog')).toBeNull();
		await view.rerender({ spaceId: 7, canManage: true });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(api.purgeRestore).not.toHaveBeenCalled();
	});

	it('prevents another restore confirmation while the first write is pending', async () => {
		const pending = Promise.withResolvers<void>();
		api.purgeRestore.mockReturnValueOnce(pending.promise);
		render(AdminTrashPanel, { spaceId: 7, canManage: true });
		await fireEvent.click(await screen.findByRole('button', { name: 'Restore' }));
		await fireEvent.click(screen.getAllByRole('button', { name: 'Restore' }).at(-1)!);
		expect(screen.getByRole('button', { name: 'Restore' })).toBeDisabled();
		pending.resolve();
		await vi.waitFor(() => expect(api.trashAdminList).toHaveBeenCalledTimes(2));
		expect(api.purgeRestore).toHaveBeenCalledTimes(1);
	});

	it('re-reads authoritative trash list on unknown-outcome restore error', async () => {
		api.trashAdminList.mockResolvedValue({ items: [item] });
		api.purgeRestore.mockRejectedValueOnce(new DOMException('aborted', 'AbortError'));
		render(AdminTrashPanel, { spaceId: 7, canManage: true });
		await vi.waitFor(() => expect(screen.getByText(item.name)).toBeTruthy());
		await fireEvent.click(screen.getByRole('button', { name: 'Restore' }));
		await fireEvent.click(screen.getAllByRole('button', { name: 'Restore' }).at(-1)!);
		await vi.waitFor(() => expect(api.trashAdminList).toHaveBeenCalledTimes(2));
		await vi.waitFor(() => expect(screen.getByRole('alert').textContent).toContain('timed out'));
	});

	it('drops a late restore warning after leaving and returning to the same space', async () => {
		const refresh = Promise.withResolvers<{ items: typeof item[] }>();
		api.purgeRestore.mockRejectedValueOnce(new DOMException('aborted', 'AbortError'));
		const view = render(AdminTrashPanel, { spaceId: 7, canManage: true });
		await fireEvent.click(await screen.findByRole('button', { name: 'Restore' }));
		api.trashAdminList.mockReturnValueOnce(refresh.promise);
		await fireEvent.click(screen.getAllByRole('button', { name: 'Restore' }).at(-1)!);
		await vi.waitFor(() => expect(api.trashAdminList).toHaveBeenCalledTimes(2));

		api.trashAdminList.mockResolvedValueOnce({ items: [] })
			.mockResolvedValueOnce({ items: [{ ...item, id: 42, name: 'Current.pdf' }] });
		await view.rerender({ spaceId: 8, canManage: true });
		await view.rerender({ spaceId: 7, canManage: true });
		expect(await screen.findByText('Current.pdf')).toBeInTheDocument();
		refresh.resolve({ items: [item] });
		await refresh.promise;
		await tick();
		expect(screen.getByText('Current.pdf')).toBeInTheDocument();
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it('resets restoring after a successful restore refresh so a second restore remains enabled', async () => {
		const secondItem = { ...item, id: 42, name: 'Second.pdf' };
		api.trashAdminList
			.mockResolvedValueOnce({ items: [item, secondItem] })
			.mockResolvedValueOnce({ items: [secondItem] })
			.mockResolvedValueOnce({ items: [] });
		render(AdminTrashPanel, { spaceId: 7, canManage: true });
		await vi.waitFor(() => expect(screen.getByText(item.name)).toBeTruthy());
		await fireEvent.click(screen.getAllByRole('button', { name: 'Restore' })[0]);
		await fireEvent.click(screen.getAllByRole('button', { name: 'Restore' }).at(-1)!);
		await vi.waitFor(() => expect(api.purgeRestore).toHaveBeenCalledWith(41));
		await vi.waitFor(() => expect(api.trashAdminList).toHaveBeenCalledTimes(2));
		const nextBtn = screen.getByRole('button', { name: 'Restore' });
		expect(nextBtn).toBeEnabled();
		await fireEvent.click(nextBtn);
		await fireEvent.click(screen.getAllByRole('button', { name: 'Restore' }).at(-1)!);
		await vi.waitFor(() => expect(api.purgeRestore).toHaveBeenCalledWith(42));
	});
});
