import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import { jmapSession } from '$lib/stores/session';
import { resetStores } from '$lib/test-utils';
const api = vi.hoisted(() => ({ list: vi.fn(), create: vi.fn(), remove: vi.fn(), toast: vi.fn() }));
vi.mock('$lib/components/ui', async (importOriginal) => ({
	...await importOriginal<typeof import('$lib/components/ui')>(),
	showToast: api.toast
}));
vi.mock('$lib/admin/client', () => ({ listIPRules: api.list, createIPRule: api.create, deleteIPRule: api.remove }));
import IPRulesDialog from './IPRulesDialog.svelte';

const rule = { id: 7, cidr: '198.51.100.0/24', action: 'block', description: 'example', expiresAt: null };
function grant() { jmapSession.set({ accounts: {}, primaryAccounts: {}, capabilities: { 'urn:setjoin:params:jmap:mail': { admin: { consoles: ['auth'], permissions: ['security.write'] } } } } as never); }

describe('IPRulesDialog', () => {
	beforeEach(() => { resetStores(); vi.clearAllMocks(); api.list.mockResolvedValue({ rows: [rule] }); api.create.mockResolvedValue({}); api.remove.mockResolvedValue({}); });
	afterEach(() => resetStores());
	it('loads, validates, creates, and confirms deletion of a rule', async () => {
		render(IPRulesDialog, { open: true, onClose: vi.fn() }); grant();
		await waitFor(() => expect(screen.getByText(rule.cidr)).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: 'Add rule' }));
		await fireEvent.input(screen.getByLabelText('CIDR'), { target: { value: 'invalid' } });
		await fireEvent.click(screen.getAllByRole('button', { name: 'Add rule' }).at(-1)!);
		expect(screen.getByText(/CIDR must include a prefix/)).toBeInTheDocument();
		await fireEvent.input(screen.getByLabelText('CIDR'), { target: { value: '192.0.2.0/24' } });
		await fireEvent.change(screen.getByLabelText('Action'), { target: { value: 'allow' } });
		await fireEvent.input(screen.getByLabelText('Description'), { target: { value: ' Office ' } });
		await fireEvent.click(screen.getAllByRole('button', { name: 'Add rule' }).at(-1)!);
		await waitFor(() => expect(api.create).toHaveBeenCalledWith({ cidr: '192.0.2.0/24', action: 'allow', description: 'Office' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Delete rule' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Yes, delete' }));
		await waitFor(() => expect(api.remove).toHaveBeenCalledWith(7));
	});

	it('consumes a delete confirmation once while the request is pending', async () => {
		const pending = Promise.withResolvers<void>();
		api.remove.mockReturnValueOnce(pending.promise);
		grant();
		render(IPRulesDialog, { open: true });
		await fireEvent.click(await screen.findByRole('button', { name: 'Delete rule' }));
		const confirm = screen.getByRole('button', { name: 'Yes, delete' });
		confirm.click();
		confirm.click();
		expect(api.remove).toHaveBeenCalledTimes(1);
		pending.reject(new Error('delete failed'));
		expect(await screen.findByText('delete failed')).toBeInTheDocument();
	});

	it('does not carry a delete confirmation across sessions with the same permission', async () => {
		grant();
		render(IPRulesDialog, { open: true });
		await fireEvent.click(await screen.findByRole('button', { name: 'Delete rule' }));
		grant();
		await fireEvent.click(screen.getByRole('button', { name: 'Yes, delete' }));
		expect(api.remove).not.toHaveBeenCalled();
		expect(screen.queryByRole('button', { name: 'Yes, delete' })).toBeNull();
	});

	it('does not restore a deleted rule from a previous session even with the same permission', async () => {
		grant();
		render(IPRulesDialog, { open: true });
		await fireEvent.click(await screen.findByRole('button', { name: 'Delete rule' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Yes, delete' }));
		await waitFor(() => expect(api.toast).toHaveBeenCalledWith(
			expect.any(String), expect.objectContaining({ actionLabel: 'Undo' })
		));
		const action: { onAction: () => Promise<void> } = api.toast.mock.calls[0][1];
		grant();
		await action.onAction();
		expect(api.create).not.toHaveBeenCalled();
	});

	it('reports a failed undo instead of silently leaving the rule deleted', async () => {
		api.create.mockRejectedValueOnce(new Error('restore failed'));
		grant();
		render(IPRulesDialog, { open: true });
		await fireEvent.click(await screen.findByRole('button', { name: 'Delete rule' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Yes, delete' }));
		await waitFor(() => expect(api.toast).toHaveBeenCalledWith(
			expect.any(String), expect.objectContaining({ actionLabel: 'Undo' })
		));
		const action: { onAction: () => Promise<void> } = api.toast.mock.calls[0][1];
		await action.onAction();
		expect(api.toast).toHaveBeenCalledWith('restore failed');
	});

	it('discards a confirmation on close and ignores a stale list after reopening', async () => {
		const stale = Promise.withResolvers<{ rows: typeof rule[] }>();
		api.list.mockReturnValueOnce(stale.promise);
		grant();
		const view = render(IPRulesDialog, { open: true });
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(1));
		await view.rerender({ open: false });
		await view.rerender({ open: true });
		await fireEvent.click(await screen.findByRole('button', { name: 'Delete rule' }));
		stale.resolve({ rows: [] });
		await stale.promise;
		expect(await screen.findByRole('button', { name: 'Yes, delete' })).toBeInTheDocument();
		await view.rerender({ open: false });
		await view.rerender({ open: true });
		expect(await screen.findByRole('button', { name: 'Delete rule' })).toBeEnabled();
		expect(screen.queryByRole('button', { name: 'Yes, delete' })).toBeNull();
		expect(api.remove).not.toHaveBeenCalled();
	});

	it('shows a bounded loading failure and remains closed when requested', async () => {
		api.list.mockRejectedValueOnce(new Error('rules unavailable'));
		const { rerender } = render(IPRulesDialog, { open: true, onClose: vi.fn() });
		await waitFor(() => expect(screen.getByText('rules unavailable')).toBeInTheDocument());
		await rerender({ open: false, onClose: vi.fn() });
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
	});
});
