import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores, mockSessionLoad } from '$lib/test-utils';
import { jmapSession } from '$lib/stores/session';
import { setLocale } from '$lib/i18n';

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

function revokeWrite() {
	jmapSession.set({
		accounts: { a1: { name: 'admin@example.test', isPrimary: true } },
		primaryAccounts: { 'urn:ietf:params:jmap:mail': 'a1' },
		capabilities: { 'urn:ietf:params:jmap:core': {}, 'urn:setjoin:params:jmap:mail': { admin: { consoles: ['mail'], permissions: [] } } },
	} as never);
}

function deferred<T>() {
	let resolve!: (value: T) => void;
	let reject!: (reason?: unknown) => void;
	const promise = new Promise<T>((res, rej) => {
		resolve = res;
		reject = rej;
	});
	return { promise, resolve, reject };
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
		await waitFor(() => expect(screen.getByText('Engineering')).toBeInTheDocument());
		expect(screen.getByText('Platform')).toBeInTheDocument();
		// The directory shows the full department path, not just a possibly
		// duplicated leaf name.
		expect(screen.getAllByText('/Engineering').length).toBeGreaterThanOrEqual(2);
		expect(screen.getByText('Dev User')).toBeInTheDocument();
		expect(screen.getByText('dev@example.test')).toBeInTheDocument();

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

	it('distinguishes same-name members and departments in accessible names and current departments', async () => {
		const sameNameTree = [
			{ id: 1, name: 'Operations', path: '/Operations', ldapOu: 'OU=Operations', userCount: 2, children: [] },
			{ id: 2, name: 'North', path: '/North', ldapOu: 'OU=North', userCount: 0, children: [
				{ id: 3, name: 'Operations', path: '/North/Operations', ldapOu: 'OU=North Operations', userCount: 0, children: [] },
			]},
		];
		const sameNameUsers = [
			{ id: 21, email: 'alex.one@example.test', displayName: 'Alex Kim', departmentId: 1 },
			{ id: 22, email: 'alex.two@example.test', displayName: 'Alex Kim', departmentId: 3 },
		];
		api.tree.mockResolvedValue(sameNameTree);
		api.users.mockImplementation(async () => sameNameUsers.map((user) => ({ ...user })));
		api.assign.mockImplementation(async (userId: number, departmentId: number | null) => {
			const target = sameNameUsers.find((user) => user.id === userId);
			if (target) target.departmentId = departmentId as number;
		});

		const { container } = await renderAsUser(Page, {}, { isAdmin: true }); allowWrite();
		await waitFor(() => expect(screen.getAllByText('Alex Kim')).toHaveLength(2));

		// Same display names are told apart by their emails, both visually and
		// in the accessible name of the assignment control.
		expect(screen.getByText('alex.one@example.test')).toBeInTheDocument();
		expect(screen.getByText('alex.two@example.test')).toBeInTheDocument();
		const selects = screen.getAllByRole('combobox');
		expect(selects).toHaveLength(2);
		const firstLabel = selects[0].getAttribute('aria-label') ?? '';
		const secondLabel = selects[1].getAttribute('aria-label') ?? '';
		expect(firstLabel).toContain('Alex Kim');
		expect(firstLabel).toContain('alex.one@example.test');
		expect(firstLabel).toContain('/Operations');
		expect(secondLabel).toContain('Alex Kim');
		expect(secondLabel).toContain('alex.two@example.test');
		expect(secondLabel).toContain('/North/Operations');
		expect(firstLabel).not.toBe(secondLabel);

		// Both same-name departments are distinct options by full path.
		expect(within(selects[0] as HTMLElement).getByRole('option', { name: '/Operations' })).toBeInTheDocument();
		expect(within(selects[0] as HTMLElement).getByRole('option', { name: '/North/Operations' })).toBeInTheDocument();

		// The current-department column reads the full path, so the two
		// departments sharing the name “Operations” are distinguishable.
		const rows = container.querySelectorAll('.sj-members-table tbody tr');
		expect(rows).toHaveLength(2);
		expect(rows[0].querySelector('.sj-current-dept')?.textContent?.trim()).toBe('/Operations');
		expect(rows[1].querySelector('.sj-current-dept')?.textContent?.trim()).toBe('/North/Operations');

		// Choosing by option value still sends the department id, not its name.
		await fireEvent.change(selects[0], { target: { value: '3' } });
		await waitFor(() => expect(api.assign).toHaveBeenCalledWith(21, 3));
		await waitFor(() => {
			const updated = screen.getAllByRole('combobox')[0];
			expect(updated).toHaveValue('3');
			expect(updated.getAttribute('aria-label')).toContain('/North/Operations');
		});
		expect([...container.querySelectorAll('.sj-current-dept')].map((cell) => cell.textContent?.trim())).toEqual([
			'/North/Operations',
			'/North/Operations',
		]);
	});

	it('marks the department name as required and keeps create errors inside the dialog', async () => {
		await renderAsUser(Page, {}, { isAdmin: true }); allowWrite();
		await screen.findByText('Dev User');
		await fireEvent.click(screen.getByRole('button', { name: 'New department' }));

		const dialog = screen.getByRole('dialog', { name: 'Create department' });
		const nameInput = within(dialog).getByLabelText('Department name');
		expect(nameInput).toBeRequired();
		expect(within(dialog).getByText('Required')).toBeInTheDocument();
		expect(nameInput).toHaveAccessibleDescription('Required');

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Create' }));
		expect(api.create).not.toHaveBeenCalled();
		expect(within(dialog).getByText('Department name is required.')).toBeInTheDocument();
		expect(nameInput).toHaveAttribute('aria-invalid', 'true');

		api.create.mockRejectedValueOnce(new Error('department name already exists'));
		await fireEvent.input(nameInput, { target: { value: 'Operations' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Create' }));
		expect(await within(dialog).findByRole('alert')).toHaveTextContent('department name already exists');
		expect(api.create).toHaveBeenCalledTimes(1);
		expect(screen.getByRole('dialog', { name: 'Create department' })).toBeInTheDocument();
		expect(within(dialog).getByRole('button', { name: 'Create' })).toBeEnabled();

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Create' }));
		await waitFor(() => expect(api.create).toHaveBeenCalledTimes(2));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
	});

	it('keeps edit and delete failures in place with the target department path', async () => {
		await renderAsUser(Page, {}, { isAdmin: true }); allowWrite();
		await screen.findByText('Dev User');

		// Empty edit names are rejected locally with a visible field error.
		await fireEvent.click(screen.getAllByRole('button', { name: 'Edit' })[0]);
		const editInput = screen.getByPlaceholderText('Name');
		await fireEvent.input(editInput, { target: { value: '   ' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		expect(api.update).not.toHaveBeenCalled();
		const editError = await screen.findByRole('alert');
		expect(editError).toHaveTextContent('Department name is required.');
		expect(editError.closest('tr')).not.toBeNull();

		// A server-side edit failure stays in the row instead of becoming a
		// page-level banner behind a dialog.
		api.update.mockRejectedValueOnce(new Error('duplicate department name'));
		await fireEvent.input(editInput, { target: { value: 'Engineering' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		expect(await screen.findByRole('alert')).toHaveTextContent('duplicate department name');
		expect(screen.getByRole('alert').closest('tr')).not.toBeNull();

		await fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));

		// Deletion names the complete target path and its empty precondition.
		await fireEvent.click(screen.getAllByRole('button', { name: 'Delete' })[0]);
		const dialog = screen.getByRole('dialog', { name: 'Delete department' });
		expect(dialog).toHaveTextContent('Delete /Engineering? It must be empty.');
		api.remove.mockRejectedValueOnce(new Error('department is not empty'));
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Delete' }));
		expect(await within(dialog).findByRole('alert')).toHaveTextContent('department is not empty');
		expect(screen.getByRole('dialog', { name: 'Delete department' })).toBeInTheDocument();
		expect(api.remove).toHaveBeenCalledTimes(1);

		// Retry in the same dialog succeeds, closes it, and keeps the target
		// deletion limited to the confirmed department.
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Delete' }));
		await waitFor(() => expect(api.remove).toHaveBeenCalledTimes(2));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(api.remove).toHaveBeenLastCalledWith(1);
	});

	it('disables and guards other-row Edit actions during a pending save and fences save results', async () => {
		const firstSave = deferred<void>();
		api.update.mockReturnValueOnce(firstSave.promise);
		const { container } = await renderAsUser(Page, {}, { isAdmin: true }); allowWrite();
		await waitFor(() => expect(screen.getByText('Platform')).toBeInTheDocument());

		await fireEvent.click(screen.getAllByRole('button', { name: 'Edit' })[0]);
		await fireEvent.input(screen.getByPlaceholderText('Name'), { target: { value: 'Engineering 2' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		expect(api.update).toHaveBeenCalledWith(1, expect.objectContaining({ name: 'Engineering 2' }));

		const rows = [...container.querySelectorAll('table.sj-table tbody tr')];
		const platformRow = rows.find((row) => row.textContent?.includes('Platform')) as HTMLElement;
		const engineeringRow = rows.find((row) => row.textContent?.includes('Engineering')) as HTMLElement;
		const otherEdit = within(platformRow).getByRole('button', { name: 'Edit' }) as HTMLButtonElement;
		expect(otherEdit).toBeDisabled();
		// Even bypassing the disabled attribute, the click handler refuses to switch editors.
		otherEdit.disabled = false;
		otherEdit.dispatchEvent(new MouseEvent('click', { bubbles: true }));
		await Promise.resolve();
		expect(within(platformRow).queryByPlaceholderText('Name')).not.toBeInTheDocument();
		expect(within(engineeringRow).getByDisplayValue('Engineering 2')).toBeInTheDocument();

		firstSave.reject(new Error('edit save rejected'));
		const error = await screen.findByRole('alert');
		expect(error).toHaveTextContent('edit save rejected');
		expect(within(engineeringRow).getByRole('alert')).toBe(error);
		expect(within(platformRow).queryByRole('alert')).not.toBeInTheDocument();
		expect(within(platformRow).queryByPlaceholderText('Name')).not.toBeInTheDocument();
		expect(within(engineeringRow).getByDisplayValue('Engineering 2')).toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
		const secondSave = deferred<void>();
		api.update.mockReturnValueOnce(secondSave.promise);
		await fireEvent.click(screen.getAllByRole('button', { name: 'Edit' })[0]);
		await fireEvent.input(screen.getByPlaceholderText('Name'), { target: { value: 'Engineering 3' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		const platformEdit = within(platformRow).getByRole('button', { name: 'Edit' }) as HTMLButtonElement;
		expect(platformEdit).toBeDisabled();
		platformEdit.disabled = false;
		platformEdit.dispatchEvent(new MouseEvent('click', { bubbles: true }));
		await Promise.resolve();
		expect(within(platformRow).queryByPlaceholderText('Name')).not.toBeInTheDocument();

		secondSave.resolve();
		await waitFor(() => expect(screen.queryByPlaceholderText('Name')).not.toBeInTheDocument());
		expect(within(platformRow).queryByPlaceholderText('Name')).not.toBeInTheDocument();
		expect(within(platformRow).getByRole('button', { name: 'Edit' })).toBeEnabled();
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

	it('keeps a pending assignment single-flight, exposes a busy state, and retries the same target', async () => {
		const first = deferred<void>();
		api.users.mockResolvedValue([
			...users,
			{ id: 10, email: 'second.member@example.test', displayName: 'Second Member', departmentId: 2 },
		]);
		api.assign.mockReturnValueOnce(first.promise).mockResolvedValueOnce({});
		await renderAsUser(Page, {}, { isAdmin: true }); allowWrite();
		await waitFor(() => expect(screen.getByText('Second Member')).toBeInTheDocument());

		const selects = screen.getAllByRole('combobox');
		await fireEvent.change(selects[0], { target: { value: '2' } });
		expect(screen.getByRole('status')).toHaveTextContent('Saving department assignment…');
		expect(selects[0]).toHaveAttribute('aria-busy', 'true');
		expect(selects.every((select) => (select as HTMLSelectElement).disabled)).toBe(true);
		// Duplicate selections while the request is in flight must not send a
		// second mutation.
		await fireEvent.change(selects[1], { target: { value: '1' } });
		expect(api.assign).toHaveBeenCalledTimes(1);
		expect(api.assign).toHaveBeenCalledWith(9, 2);

		first.reject(new Error('assignment rejected'));
		await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('assignment rejected'));
		await waitFor(() => expect(screen.getAllByRole('combobox').every((select) => !(select as HTMLSelectElement).disabled)).toBe(true));
		expect(screen.getAllByRole('combobox')[0]).toHaveValue('1');

		// Re-selecting the same target from the restored committed value retries
		// the original row only; the follow-up directory refresh confirms it.
		api.users.mockResolvedValue([
			{ ...users[0], departmentId: 2 },
			{ id: 10, email: 'second.member@example.test', displayName: 'Second Member', departmentId: 2 },
		]);
		await fireEvent.change(screen.getAllByRole('combobox')[0], { target: { value: '2' } });
		await waitFor(() => expect(api.assign).toHaveBeenCalledTimes(2));
		expect(api.assign).toHaveBeenLastCalledWith(9, 2);
		await waitFor(() => expect(screen.getByText(/Department assigned\./)).toBeInTheDocument());
	});

	it('flags a saved assignment for review when the refreshed directory disagrees', async () => {
		const { container } = await renderAsUser(Page, {}, { isAdmin: true }); allowWrite();
		await waitFor(() => expect(screen.getByText('Dev User')).toBeInTheDocument());

		await fireEvent.change(screen.getByRole('combobox'), { target: { value: '2' } });
		await waitFor(() => expect(api.assign).toHaveBeenCalledWith(9, 2));
		// The server keeps returning department 1 on the follow-up refresh even
		// though the save reported department 2.
		await waitFor(() => expect(screen.getByText(/The directory returned a different department/)).toBeInTheDocument());
		expect(screen.getByRole('alert')).toHaveTextContent('The directory returned a different department');
		expect(screen.getByRole('combobox')).toHaveValue('1');
		expect(container.querySelector('.sj-current-dept')?.textContent?.trim()).toBe('/Engineering');
		expect(api.users).toHaveBeenCalledTimes(2);
	});

	it('preserves assignment receipts when retrying a failed post-assignment refresh and flags divergence', async () => {
		const retryRefresh = deferred<typeof users>();
		api.users
			.mockResolvedValueOnce(users)
			.mockRejectedValueOnce(new Error('directory refresh unavailable'))
			.mockReturnValueOnce(retryRefresh.promise);
		await renderAsUser(Page, {}, { isAdmin: true }); allowWrite();
		await waitFor(() => expect(screen.getByText('Dev User')).toBeInTheDocument());

		await fireEvent.change(screen.getByRole('combobox'), { target: { value: '2' } });
		expect(await screen.findByText('directory refresh unavailable')).toBeInTheDocument();
		expect(screen.getByText(/Department assigned\./)).toBeInTheDocument();
		expect(api.users).toHaveBeenCalledTimes(2);

		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(api.users).toHaveBeenCalledTimes(3);
		expect(api.users).toHaveBeenLastCalledWith(undefined, 100, 0);
		// The saved receipt survives the retry fetch; replacement mode would
		// clear it before reconciliation and miss the divergence below.
		expect(screen.getByText(/Department assigned\./)).toBeInTheDocument();

		// The server still reports the original department after the retry.
		retryRefresh.resolve([{ ...users[0], departmentId: 1 }]);
		await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('The directory returned a different department'));
		expect(screen.getByText('The directory returned a different department. Check the current assignment.')).toBeInTheDocument();
		expect(screen.getByRole('combobox')).toHaveValue('1');
	});

	it.each([401, 403])('surfaces a %i during assignment refresh without claiming no members match', async (status) => {
		const authError = Object.assign(new Error('directory authorization failed'), { status });
		api.users
			.mockResolvedValueOnce(users)
			.mockRejectedValueOnce(authError);
		await renderAsUser(Page, {}, { isAdmin: true }); allowWrite();
		await waitFor(() => expect(screen.getByText('Dev User')).toBeInTheDocument());

		await fireEvent.change(screen.getByRole('combobox'), { target: { value: '2' } });
		expect(await screen.findByText('directory authorization failed')).toBeInTheDocument();
		expect(screen.queryByText('No matching members.')).not.toBeInTheDocument();
		expect(screen.getByText('Members could not be loaded.')).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Retry' })).toBeInTheDocument();
	});

	it('clears pending mutation state instead of committing a late response after write permission is revoked', async () => {
		const pending = deferred<void>();
		api.assign.mockReturnValueOnce(pending.promise);
		const { container } = await renderAsUser(Page, {}, { isAdmin: true }); allowWrite();
		await waitFor(() => expect(screen.getByText('Dev User')).toBeInTheDocument());

		await fireEvent.change(screen.getByRole('combobox'), { target: { value: '2' } });
		expect(api.assign).toHaveBeenCalledTimes(1);
		revokeWrite();
		await waitFor(() => expect(screen.getByRole('combobox')).toBeDisabled());

		pending.resolve();
		await waitFor(() => expect(screen.queryByText('Saving department assignment…')).not.toBeInTheDocument());
		expect(screen.queryByText(/Department assigned\./)).not.toBeInTheDocument();
		expect(screen.getByRole('combobox')).toHaveValue('1');
		expect(screen.getByRole('combobox')).toBeDisabled();
		expect(container.querySelector('.sj-current-dept')?.textContent?.trim()).toBe('/Engineering');
	});

	it('hides all write controls from read-only administrators', async () => {
		await renderAsUser(Page, {}, { isAdmin: true });
		await waitFor(() => expect(screen.getByText('Dev User')).toBeInTheDocument());

		expect(screen.getByRole('button', { name: 'New department' })).toBeDisabled();
		for (const name of ['Edit', 'Add sub', 'Delete']) {
			const buttons = screen.getAllByRole('button', { name });
			expect(buttons.length).toBeGreaterThan(0);
			expect(buttons.every((button) => (button as HTMLButtonElement).disabled)).toBe(true);
		}
		const select = screen.getByRole('combobox');
		expect(select).toBeDisabled();
		await fireEvent.change(select, { target: { value: '2' } });
		expect(api.assign).not.toHaveBeenCalled();
	});

	it('keeps the tree error visible with a retry that recovers the department tree', async () => {
		api.tree.mockRejectedValueOnce(new Error('tree unavailable'));
		await renderAsUser(Page, {}, { isAdmin: true }); allowWrite();
		await waitFor(() => expect(screen.getByText('tree unavailable')).toBeInTheDocument());

		const errorSection = screen.getByText('tree unavailable').closest('.sj-tree-error');
		expect(errorSection).not.toBeNull();
		await fireEvent.click(within(errorSection as HTMLElement).getByRole('button', { name: 'Retry' }));
		await waitFor(() => expect(screen.getByText('Engineering')).toBeInTheDocument());
		expect(screen.queryByText('tree unavailable')).not.toBeInTheDocument();
		expect(screen.getByText('Dev User')).toBeInTheDocument();
	});

	it('refuses create, edit and delete handlers when write permission is revoked after the controls render', async () => {
		await renderAsUser(Page, {}, { isAdmin: true }); allowWrite();
		await waitFor(() => expect(screen.getByText('Engineering')).toBeInTheDocument());

		await fireEvent.click(screen.getByRole('button', { name: 'New department' }));
		const createDialog = screen.getByRole('dialog', { name: 'Create department' });
		await fireEvent.input(screen.getByLabelText('Department name'), { target: { value: 'Blocked' } });
		const createButton = within(createDialog).getByRole('button', { name: 'Create' }) as HTMLButtonElement;
		revokeWrite();
		createButton.dispatchEvent(new MouseEvent('click', { bubbles: true }));
		await Promise.resolve();
		expect(api.create).not.toHaveBeenCalled();
		await waitFor(() => expect(createButton).toBeDisabled());
		await fireEvent.click(within(createDialog).getByRole('button', { name: 'Cancel' }));

		allowWrite();
		await waitFor(() => expect(screen.getAllByRole('button', { name: 'Edit' })[0]).toBeEnabled());
		await fireEvent.click(screen.getAllByRole('button', { name: 'Edit' })[0]);
		await fireEvent.input(screen.getByPlaceholderText('Name'), { target: { value: 'Blocked Edit' } });
		const saveButton = screen.getByRole('button', { name: 'Save' }) as HTMLButtonElement;
		revokeWrite();
		saveButton.dispatchEvent(new MouseEvent('click', { bubbles: true }));
		await Promise.resolve();
		expect(api.update).not.toHaveBeenCalled();
		await waitFor(() => expect(saveButton).toBeDisabled());
		await fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));

		allowWrite();
		await waitFor(() => expect(screen.getAllByRole('button', { name: 'Delete' })[0]).toBeEnabled());
		await fireEvent.click(screen.getAllByRole('button', { name: 'Delete' })[0]);
		const deleteDialog = screen.getByRole('dialog', { name: 'Delete department' });
		const deleteButton = within(deleteDialog).getByRole('button', { name: 'Delete' }) as HTMLButtonElement;
		revokeWrite();
		deleteButton.dispatchEvent(new MouseEvent('click', { bubbles: true }));
		await Promise.resolve();
		expect(api.remove).not.toHaveBeenCalled();
		await waitFor(() => expect(deleteButton).toBeDisabled());
	});

	it.each([
		['en', 'Departments', 'Assign users', 'Actions', 'Assign to'],
		['zh', '部门', '分配用户', '操作', '分配至'],
		['de', 'Abteilungen', 'Benutzer zuweisen', 'Aktionen', 'Zuweisen an'],
	] as const)('localizes table regions and the actions column in %s', async (lang, departments, assignUsers, actions, assignTo) => {
		setLocale(lang);
		try {
			await renderAsUser(Page, {}, { isAdmin: true });
			await waitFor(() => expect(screen.getByText('Dev User')).toBeInTheDocument());
			expect(screen.getByRole('region', { name: departments })).toBeInTheDocument();
			expect(screen.getByRole('region', { name: assignUsers })).toBeInTheDocument();
			expect(screen.getByRole('columnheader', { name: actions })).toBeInTheDocument();
			expect(screen.getByRole('columnheader', { name: assignTo })).toBeInTheDocument();
		} finally {
			setLocale('en');
		}
	});
});
