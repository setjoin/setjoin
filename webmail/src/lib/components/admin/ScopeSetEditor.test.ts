import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import ScopeSetEditor from './ScopeSetEditor.svelte';

const api = vi.hoisted(() => ({
	get: vi.fn(), update: vi.fn(), add: vi.fn(), remove: vi.fn(), toast: vi.fn()
}));
vi.mock('$lib/admin/client', () => ({
	adminGetScopeSet: api.get,
	adminUpdateScopeSet: api.update,
	adminAddScopeSetMember: api.add,
	adminRemoveScopeSetMember: api.remove,
	adminDeptTree: async () => [],
	adminListDirectoryGroups: async () => [],
	getAuditPolicy: async () => ({ reasonRequiredAreas: [] })
}));
vi.mock('$lib/components/ui', async (importOriginal) => ({
	...await importOriginal<typeof import('$lib/components/ui')>(),
	showToast: api.toast
}));

const set = { id: 4, name: 'East', description: '' };
const members = [
	{ memberType: 'user', memberId: 7, label: 'Ada' },
	{ memberType: 'user', memberId: 8, label: 'Bo' }
];

describe('ScopeSetEditor membership', () => {
	beforeEach(() => {
		vi.resetAllMocks();
		api.get.mockResolvedValue({ ...set, members });
	});

	it('withholds the editor while loading and after a failed membership read', async () => {
		const pending = Promise.withResolvers<void>();
		api.get.mockReturnValueOnce(pending.promise);
		render(ScopeSetEditor, { set, onSaved: vi.fn(), onClose: vi.fn() });
		expect(api.get).toHaveBeenCalledWith(set.id);
		expect(screen.queryAllByRole('tab')).toHaveLength(0);
		pending.reject(new Error('Membership unavailable'));
		expect(await screen.findByRole('alert')).toHaveTextContent('Membership unavailable');
		expect(screen.queryByRole('button', { name: 'Save scope-set' })).toBeNull();
		expect(api.update).not.toHaveBeenCalled();
	});

	it.each([
		{ ...set, id: 5, members },
		{ ...set, members: [{ memberType: 'domain', memberId: 7 }] },
		{ ...set, members: [members[0], members[0]] }
	])('rejects a mismatched or invalid membership baseline %#', async (detail) => {
		api.get.mockResolvedValueOnce(detail);
		render(ScopeSetEditor, { set, onSaved: vi.fn(), onClose: vi.fn() });
		expect(await screen.findByRole('alert')).toHaveTextContent('Composition unavailable');
		expect(screen.queryByRole('button', { name: 'Save scope-set' })).toBeNull();
	});

	it('saves the submitted membership once even if a chip removal is undone during the update', async () => {
		const pending = Promise.withResolvers<void>();
		api.update.mockReturnValue(pending.promise);
		const onSaved = vi.fn();
		render(ScopeSetEditor, { set, onSaved, onClose: vi.fn() });
		await fireEvent.click(await screen.findByRole('button', { name: 'Remove Ada' }));
		const undo: { onAction: () => void } = api.toast.mock.calls[0][1];
		const save = screen.getByRole('button', { name: 'Save scope-set' });
		save.click();
		save.click();
		expect(api.update).toHaveBeenCalledTimes(1);
		undo.onAction();
		pending.resolve();
		await waitFor(() => expect(onSaved).toHaveBeenCalledTimes(1));
		expect(api.remove.mock.calls).toEqual([[set.id, { memberType: 'user', memberId: 7 }, undefined]]);
		expect(api.add).not.toHaveBeenCalled();
	});
});
