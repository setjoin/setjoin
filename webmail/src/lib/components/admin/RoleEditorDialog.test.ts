import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import { t } from '$lib/i18n';
import RoleEditorDialog from './RoleEditorDialog.svelte';

const api = vi.hoisted(() => ({ catalog: vi.fn(), create: vi.fn(), update: vi.fn() }));
vi.mock('$lib/admin/roles', () => ({
	adminPermissionCatalog: api.catalog,
	adminCreateRole: api.create,
	adminUpdateRole: api.update
}));
vi.mock('$lib/admin/client', () => ({
	getAuditPolicy: async () => ({ reasonRequiredAreas: [] })
}));

const role = {
	id: 1, name: 'Operators', description: '', permissions: ['roles.manage'],
	isBuiltin: false, memberCount: 0, createdAt: '2026-01-01T00:00:00Z', updatedAt: '2026-01-01T00:00:00Z'
};
const entry = { key: 'roles.manage', category: 'roles', description: 'Manage roles', isSensitive: true };
const props = { open: true, mode: 'edit' as const, role };

describe('RoleEditorDialog permission confirmation', () => {
	beforeEach(() => {
		vi.resetAllMocks();
		api.catalog.mockResolvedValue([entry]);
	});

	it.each(['rejected', 'incomplete'])('blocks an existing grant with a %s catalog', async (state) => {
		if (state === 'rejected') api.catalog.mockRejectedValueOnce(new Error('catalog unavailable'));
		else api.catalog.mockResolvedValueOnce([{ ...entry, key: 'users.manage' }]);
		render(RoleEditorDialog, props);
		await screen.findByRole('alert');
		const save = screen.getByRole('button', { name: t('common.save') });
		expect(save).toBeDisabled();
		await fireEvent.click(save);
		expect(api.update).not.toHaveBeenCalled();
		expect(api.create).not.toHaveBeenCalled();
	});

	it('preserves edits and a single pending update across equivalent role refreshes', async () => {
		const pending = Promise.withResolvers<void>();
		api.update.mockReturnValueOnce(pending.promise);
		api.catalog.mockResolvedValue([{ ...entry, key: 'users.read', isSensitive: false }]);
		const current = { ...role, permissions: ['users.read'] };
		const onSaved = vi.fn();
		const view = render(RoleEditorDialog, { ...props, role: current, onSaved });
		await fireEvent.input(await screen.findByDisplayValue(role.name), { target: { value: 'Edited' } });
		await view.rerender({ role: { ...current, memberCount: 2 } });
		expect(screen.getByDisplayValue('Edited')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: t('common.save') }));
		await view.rerender({ role: { ...current, permissions: [...current.permissions] } });
		expect(screen.getByRole('button', { name: t('common.save') })).toBeDisabled();
		expect(api.catalog).toHaveBeenCalledOnce();
		expect(api.update).toHaveBeenCalledOnce();
		pending.resolve();
		await waitFor(() => expect(onSaved).toHaveBeenCalledOnce());
	});

	it('discards a pending sensitive grant when the edited role changes', async () => {
		const view = render(RoleEditorDialog, props);
		await screen.findByDisplayValue(role.name);
		await fireEvent.click(screen.getByRole('button', { name: t('common.save') }));
		const grant = t('admin.roles.grant_anyway');
		expect(await screen.findByRole('button', { name: grant })).toBeDisabled();
		await view.rerender({ ...props, role: { ...role, id: 2, name: 'Reviewers', permissions: [] } });
		await screen.findByDisplayValue('Reviewers');
		expect(screen.queryByRole('button', { name: grant })).toBeNull();
		expect(api.update).not.toHaveBeenCalled();
	});
});
