import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { t } from '$lib/i18n';
import ScopeSetEditor from './ScopeSetEditor.svelte';

const api = vi.hoisted(() => ({
	get: vi.fn(), create: vi.fn(), update: vi.fn(), add: vi.fn(), remove: vi.fn(), users: vi.fn()
}));
vi.mock('$lib/admin/client', () => ({
	adminGetScopeSet: api.get,
	adminCreateScopeSet: api.create,
	adminUpdateScopeSet: api.update,
	adminAddScopeSetMember: api.add,
	adminRemoveScopeSetMember: api.remove,
	adminUserList: api.users,
	adminDeptTree: async () => [],
	adminListDirectoryGroups: async () => ['East', 'West'].map((name, index) => ({
		id: index + 1, name, memberCount: 10, scimSynced: true, isDynamic: false
	})),
	getAuditPolicy: async () => ({ reasonRequiredAreas: [] })
}));

const set = { id: 4, name: 'Teams', description: '' };
const member = { memberType: 'group', memberId: 1 };
const props = { onSaved: vi.fn(), onClose: vi.fn() };
const save = { name: 'Save scope-set' };

describe('ScopeSetEditor', () => {
	beforeEach(() => { vi.resetAllMocks(); });

	it.each([
		{ id: 5, members: [member] },
		{ id: 4, members: [{ ...member, memberType: 'unknown' }] },
		{ id: 4, members: [{ ...member, memberId: 0 }] },
		{ id: 4, members: [member, member] }
	])('blocks editing without a valid membership baseline %j', async (detail) => {
		const pending = Promise.withResolvers<typeof detail>();
		api.get.mockReturnValueOnce(pending.promise);
		render(ScopeSetEditor, { ...props, set });
		expect(screen.getByDisplayValue(set.name)).toBeDisabled();
		expect(screen.queryByRole('button', save)).toBeNull();
		pending.resolve(detail);
		await screen.findByRole('alert');
		expect(screen.queryByRole('button', save)).toBeNull();
		expect(api.update).not.toHaveBeenCalled();
		expect(api.remove).not.toHaveBeenCalled();
	});

	it('submits all initial members once and retries the whole create after rejection', async () => {
		const pending = Promise.withResolvers<{ id: number }>();
		api.create.mockReturnValueOnce(pending.promise).mockResolvedValueOnce({ id: set.id });
		render(ScopeSetEditor, props);
		await fireEvent.input(screen.getByRole('textbox', { name: /name/i }), { target: { value: set.name } });
		await fireEvent.click(screen.getByRole('tab', { name: t('admin.scope_sets.tab_groups') }));
		const add = await screen.findAllByRole('button', { name: t('admin.scope_sets.add') });
		await fireEvent.click(add[0]);
		await fireEvent.click(add[1]);
		const submit = screen.getByRole('button', save);
		submit.click();
		submit.click();
		await tick();
		expect(api.create).toHaveBeenCalledOnce();
		const request = {
			name: set.name, description: undefined,
			members: [member, { ...member, memberId: 2 }]
		};
		expect(api.create.mock.calls).toStrictEqual([[request, undefined]]);
		expect(screen.getByRole('button', { name: 'Remove East' })).toBeDisabled();
		pending.reject(new Error('West unavailable'));
		await screen.findByText('West unavailable');
		expect(props.onSaved).not.toHaveBeenCalled();
		expect(props.onClose).not.toHaveBeenCalled();
		await fireEvent.click(screen.getByRole('button', save));
		await waitFor(() => expect(props.onSaved).toHaveBeenCalledOnce());
		expect(props.onClose).toHaveBeenCalledOnce();
		expect(api.create.mock.calls).toStrictEqual([[request, undefined], [request, undefined]]);
		expect(api.update).not.toHaveBeenCalled();
		expect(api.add).not.toHaveBeenCalled();
		expect(api.remove).not.toHaveBeenCalled();
	});

	it('applies membership changes separately when editing an existing set', async () => {
		api.get.mockResolvedValueOnce({ ...set, members: [member] });
		render(ScopeSetEditor, { ...props, set });
		await fireEvent.click(await screen.findByRole('tab', { name: t('admin.scope_sets.tab_groups') }));
		await fireEvent.click(await screen.findByRole('button', { name: t('admin.scope_sets.add') }));
		await fireEvent.click(screen.getByRole('button', { name: 'Remove East' }));
		await fireEvent.click(screen.getByRole('button', save));
		await waitFor(() => expect(props.onSaved).toHaveBeenCalledOnce());
		expect(api.create).not.toHaveBeenCalled();
		expect(api.update).toHaveBeenCalledWith(set.id, { name: set.name, description: '' }, undefined);
		expect(api.add.mock.calls).toEqual([[set.id, { ...member, memberId: 2 }, undefined]]);
		expect(api.remove.mock.calls).toEqual([[set.id, member, undefined]]);
	});

	it('never offers a late people result for a newer search', async () => {
		const stale = Promise.withResolvers<unknown[]>();
		api.users.mockReturnValueOnce(stale.promise)
			.mockResolvedValueOnce([{ id: 2, email: 'new@example.org', manageable: true }]);
		render(ScopeSetEditor, props);
		await fireEvent.click(screen.getByRole('tab', { name: t('admin.scope_sets.tab_people') }));
		const input = screen.getByRole('searchbox');
		await fireEvent.input(input, { target: { value: 'old' } });
		await waitFor(() => expect(api.users).toHaveBeenCalledWith('old'));
		await fireEvent.input(input, { target: { value: 'new' } });
		await screen.findByText('new@example.org');
		stale.resolve([{ id: 1, email: 'old@example.org', manageable: true }]);
		await stale.promise;
		await tick();
		expect(screen.queryByText('old@example.org')).toBeNull();
		expect(screen.getByText('new@example.org')).toBeInTheDocument();
	});
});
