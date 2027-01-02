import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { t } from '$lib/i18n';
import SubscriptionsSheet from './SubscriptionsSheet.svelte';

const watches = vi.hoisted(() => ({
	load: vi.fn(), list: vi.fn(), watch: vi.fn(), unwatch: vi.fn(),
}));
vi.mock('$lib/drive/watches.svelte', () => ({ driveWatches: watches }));

describe('SubscriptionsSheet', () => {
	const row = { nodeId: 12, nodeName: 'Plans', kind: 'folder', ops: null };
	beforeEach(() => {
		vi.clearAllMocks();
		watches.load.mockResolvedValue(undefined);
		watches.list.mockReturnValue([row]);
	});

	it('keeps the confirmed filter and blocks overlapping changes until a failed edit settles', async () => {
		const pending = Promise.withResolvers<void>();
		watches.watch.mockReturnValueOnce(pending.promise);
		const { rerender } = render(SubscriptionsSheet, { open: true, onClose: vi.fn() });
		const create = await screen.findByRole('checkbox', { name: t('drive.watch.op.create') });
		await fireEvent.click(create);
		await rerender({ onClose: vi.fn() });
		expect(create).toBeDisabled();
		expect(screen.getByRole('checkbox', { name: t('drive.watch.op.move') })).toBeDisabled();
		expect(screen.getByRole('button', { name: t('drive.watch.remove') })).toBeDisabled();
		expect(watches.watch).toHaveBeenCalledOnce();
		pending.reject(new Error('offline'));
		await screen.findByRole('alert');
		expect(create).toBeChecked();
		expect(create).toBeEnabled();
	});

	it('allows edits after reopening and keeps the new save locked when the old edit fails', async () => {
		const old = Promise.withResolvers<void>();
		const current = Promise.withResolvers<void>();
		watches.watch.mockReturnValueOnce(old.promise).mockReturnValueOnce(current.promise);
		const { rerender } = render(SubscriptionsSheet, { open: true, onClose: vi.fn() });
		await fireEvent.click(await screen.findByRole('checkbox', { name: t('drive.watch.op.create') }));
		await rerender({ open: false });
		await rerender({ open: true });

		const move = await screen.findByRole('checkbox', { name: t('drive.watch.op.move') });
		const remove = screen.getByRole('button', { name: t('drive.watch.remove') });
		expect(move).toBeEnabled();
		expect(remove).toBeEnabled();
		await fireEvent.click(move);
		expect(watches.watch).toHaveBeenCalledTimes(2);

		old.reject(new Error('offline'));
		await tick();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(move).toBeDisabled();
		expect(remove).toBeDisabled();

		current.resolve();
		await current.promise;
		await tick();
		expect(move).toBeEnabled();
		expect(remove).toBeEnabled();
	});

	it('hides cached subscriptions after a failed reopen even if an earlier load settles later', async () => {
		const old = Promise.withResolvers<void>();
		watches.load.mockReturnValueOnce(old.promise).mockRejectedValueOnce(new Error('offline'));
		const { rerender } = render(SubscriptionsSheet, { open: true, onClose: vi.fn() });
		await rerender({ open: false });
		await rerender({ open: true });
		await screen.findByRole('alert');
		old.resolve();
		await old.promise;
		await tick();
		expect(screen.getByRole('alert')).toBeInTheDocument();
		expect(screen.queryByText(row.nodeName)).toBeNull();
		expect(screen.queryByRole('checkbox')).toBeNull();
	});

	it('does not expand a partial filter to all events when an extra operation is present', async () => {
		const ops = ['update', 'rename', 'trash', 'restore', 'destroy', 'member', 'branch', 'lock', 'extra'];
		watches.list.mockReturnValue([{ ...row, ops }]);
		watches.watch.mockResolvedValueOnce(undefined);
		render(SubscriptionsSheet, { open: true, onClose: vi.fn() });
		await fireEvent.click(await screen.findByRole('checkbox', { name: t('drive.watch.op.create') }));
		expect(watches.watch).toHaveBeenCalledWith(row.nodeId, [...ops, 'create']);
	});
});
