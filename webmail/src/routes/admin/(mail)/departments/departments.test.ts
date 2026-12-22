import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores, mockSessionLoad } from '$lib/test-utils';
import { jmapSession } from '$lib/stores/session';

const api = vi.hoisted(() => ({
	tree: vi.fn(), users: vi.fn(), create: vi.fn(), update: vi.fn(), remove: vi.fn(), assign: vi.fn(),
}));
vi.mock('$lib/admin/client', () => ({
	adminDeptTree: api.tree, adminUserList: api.users, adminDeptCreate: api.create,
	adminDeptUpdate: api.update, adminDeptDelete: api.remove, adminDeptAssignUser: api.assign,
}));
import Page from './+page.svelte';

const tree = [{ id: 1, name: 'Engineering', path: '/Engineering', ldapOu: 'OU=Engineering', userCount: 1, children: [
	{ id: 2, name: 'Platform', path: '/Engineering/Platform', ldapOu: 'OU=Platform', userCount: 0, children: [] },
]}];
const users = [{ id: 9, email: 'dev@example.test', displayName: 'Dev User', departmentId: 1 }];

function allowWrite() {
	jmapSession.set({
		accounts: { a1: { name: 'admin@example.test', isPrimary: true } },
		primaryAccounts: { 'urn:ietf:params:jmap:mail': 'a1' },
		capabilities: { 'urn:ietf:params:jmap:core': {}, 'urn:setjoin:params:jmap:mail': { admin: { consoles: ['mail'], permissions: ['users.create'] } } },
	} as never);
}

describe('admin department workflows', () => {
	beforeEach(() => {
		vi.clearAllMocks(); resetStores(); mockSessionLoad();
		api.tree.mockResolvedValue(tree); api.users.mockResolvedValue(users);
		api.create.mockResolvedValue({}); api.update.mockResolvedValue({}); api.remove.mockResolvedValue({}); api.assign.mockResolvedValue({});
	});
	afterEach(() => vi.unstubAllGlobals());

	it('renders a nested tree and supports create, edit, assignment, and delete', async () => {
		await renderAsUser(Page, {}, { isAdmin: true }); allowWrite();
		await waitFor(() => expect(screen.getAllByText('Engineering')).toHaveLength(2));
		expect(screen.getByText('Platform')).toBeInTheDocument();
		expect(screen.getByText('Dev User')).toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'New department' }));
		await fireEvent.input(screen.getByLabelText('Department name'), { target: { value: ' Sales ' } });
		await fireEvent.input(screen.getByLabelText('LDAP OU'), { target: { value: '' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
		await waitFor(() => expect(api.create).toHaveBeenCalledWith({ name: 'Sales', parentId: null, ldapOu: 'Sales' }));

		await fireEvent.click(screen.getAllByRole('button', { name: 'Edit' })[0]);
		await fireEvent.input(screen.getByPlaceholderText('Name'), { target: { value: 'Engineering 2' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		await waitFor(() => expect(api.update).toHaveBeenCalledWith(1, expect.objectContaining({ name: 'Engineering 2' })));

		await fireEvent.change(screen.getByRole('combobox'), { target: { value: '2' } });
		await waitFor(() => expect(api.assign).toHaveBeenCalledWith(9, 2));

		await fireEvent.click(screen.getAllByRole('button', { name: 'Delete' })[0]);
		await fireEvent.click(screen.getAllByRole('button', { name: 'Delete' }).at(-1)!);
		await waitFor(() => expect(api.remove).toHaveBeenCalledWith(1));
	});

	it('surfaces independent tree and user-directory failures', async () => {
		api.tree.mockRejectedValueOnce(new Error('tree unavailable'));
		api.users.mockRejectedValueOnce(new Error('directory unavailable'));
		await renderAsUser(Page, {}, { isAdmin: true });
		await waitFor(() => expect(screen.getByText('tree unavailable')).toBeInTheDocument());
		expect(screen.getByText('directory unavailable')).toBeInTheDocument();
	});

	it('reverts a failed assignment for the intended member without affecting another member', async () => {
		api.users.mockResolvedValue([
			...users,
			{ id: 10, email: 'second.member@example.test', displayName: 'Second Member', departmentId: 2 },
		]);
		api.assign.mockRejectedValueOnce(new Error('assignment rejected'));
		await renderAsUser(Page, {}, { isAdmin: true }); allowWrite();
		await waitFor(() => expect(screen.getByText('Second Member')).toBeInTheDocument());

		const selects = screen.getAllByRole('combobox');
		expect(selects).toHaveLength(2);
		expect(selects[0]).toHaveValue('1');
		expect(selects[1]).toHaveValue('2');

		await fireEvent.change(selects[0], { target: { value: '2' } });

		await waitFor(() => {
			expect(screen.getByText('assignment rejected')).toBeInTheDocument();
			const memberSelects = screen.getAllByRole('combobox');
			expect(memberSelects[0]).toHaveValue('1');
			expect(memberSelects[1]).toHaveValue('2');
		});
		expect(api.assign).toHaveBeenCalledTimes(1);
		expect(api.assign).toHaveBeenCalledWith(9, 2);
	});

	function mockMemberDirectory() {
		const directory = Array.from({ length: 520 }, (_, index) => ({
			id: index + 1,
			email: `member-${index + 1}@example.test`,
			displayName: `Member ${String(index + 1).padStart(3, '0')}`,
			enabled: true,
			isLocalAdmin: false,
			departmentId: null,
			createdAt: '2026-01-01T00:00:00Z',
			manageable: true,
			isSelf: false,
		}));
		api.users.mockImplementation(async (q?: string, limit?: number, offset?: number) => {
			const effectiveLimit = limit === undefined || limit <= 0 || limit > 100 ? 50 : limit;
			const start = Math.max(0, offset ?? 0);
			const needle = (q ?? '').trim().toLowerCase();
			const matches = needle
				? directory.filter((user) => user.displayName.toLowerCase().includes(needle) || user.email.toLowerCase().includes(needle))
				: directory;
			return matches.slice(start, start + effectiveLimit);
		});
	}

	it('pages the member directory by 100 and searches for a member beyond the first 500', async () => {
		mockMemberDirectory();

		await renderAsUser(Page, {}, { isAdmin: true });
		await waitFor(() => expect(screen.getByText('Member 001')).toBeInTheDocument());
		expect(api.users).toHaveBeenNthCalledWith(1, undefined, 100, 0);
		expect(screen.getByText('Member 100')).toBeInTheDocument();
		expect(screen.queryByText('Member 101')).not.toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'Next' }));
		await waitFor(() => expect(screen.getByText('Member 101')).toBeInTheDocument());
		expect(api.users).toHaveBeenLastCalledWith(undefined, 100, 100);
		expect(screen.queryByText('Member 001')).not.toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'Previous' }));
		await waitFor(() => expect(screen.getByText('Member 001')).toBeInTheDocument());
		expect(api.users).toHaveBeenLastCalledWith(undefined, 100, 0);

		await fireEvent.input(screen.getByLabelText('Search members'), { target: { value: 'Member 520' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Search' }));
		await waitFor(() => expect(screen.getByText('Member 520')).toBeInTheDocument());
		expect(api.users).toHaveBeenLastCalledWith('Member 520', 100, 0);
		expect(screen.queryByText('Member 001')).not.toBeInTheDocument();
	});

	it('keeps the loaded directory and offers Retry when a paged member read fails', async () => {
		mockMemberDirectory();

		await renderAsUser(Page, {}, { isAdmin: true });
		await waitFor(() => expect(screen.getByText('Member 001')).toBeInTheDocument());
		expect(api.users).toHaveBeenCalledWith(undefined, 100, 0);
		expect(screen.getByText('Member 100')).toBeInTheDocument();

		api.users.mockRejectedValueOnce(new Error('member page unavailable'));
		await fireEvent.click(screen.getByRole('button', { name: 'Next' }));
		await waitFor(() => expect(screen.getByText('member page unavailable')).toBeInTheDocument());
		expect(screen.getByText('Member 001')).toBeInTheDocument();
		expect(screen.getByText('Member 100')).toBeInTheDocument();
		expect(screen.queryByText('Member 101')).not.toBeInTheDocument();

		const retry = screen.getByRole('button', { name: 'Retry' });
		await fireEvent.click(retry);
		await waitFor(() => expect(screen.getByText('Member 101')).toBeInTheDocument());
		expect(api.users).toHaveBeenLastCalledWith(undefined, 100, 100);
		expect(screen.queryByText('member page unavailable')).not.toBeInTheDocument();
	});
});
