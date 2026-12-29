import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { jmapSession } from '$lib/stores/session';

const api = vi.hoisted(() => ({
	list: vi.fn(), create: vi.fn(), update: vi.fn(), remove: vi.fn(), reorder: vi.fn(),
	preview: vi.fn(), apply: vi.fn(), status: vi.fn(), match: vi.fn(), domains: vi.fn(),
	users: vi.fn(), mailboxes: vi.fn(), departments: vi.fn(),
}));
vi.mock('$lib/admin/client', () => ({
	adminListEAPolicies: api.list,
	adminCreateEAPolicy: api.create,
	adminUpdateEAPolicy: api.update,
	adminDeleteEAPolicy: api.remove,
	adminReorderEAPolicies: api.reorder,
	adminPreviewEAPolicy: api.preview,
	adminApplyEAPolicy: api.apply,
	adminApplyStatusEAPolicy: api.status,
	adminMatchCountEAPolicy: api.match,
	adminDomainList: api.domains,
	adminUserList: api.users,
	adminMailboxList: api.mailboxes,
	adminDeptTree: api.departments,
}));

import Page from './+page.svelte';

const policies = [
	{
		id: 11, name: 'Engineering', priority: 10, enabled: true,
		overwriteDirectoryAddress: false, primaryTemplate: '{first_initial}{surname}@{domain}',
		additionalTemplates: ['{user_name}@{domain}'], duplicateResolution: 'numeric_suffix',
		condDepartment: ['Engineering'], condDomainIds: [3], condMailboxType: ['personal'],
		condAdOu: ['OU=Engineering'],
	},
	{
		id: 12, name: 'Everyone', priority: 20, enabled: false,
		overwriteDirectoryAddress: false, primaryTemplate: '{user_name}@{domain}',
		additionalTemplates: [], duplicateResolution: 'numeric_suffix',
		condDepartment: null, condDomainIds: null, condMailboxType: null, condAdOu: null,
	},
];

function grant() {
	jmapSession.set({ accounts: {}, primaryAccounts: {}, capabilities: {
		'urn:setjoin:params:jmap:mail': { admin: { consoles: ['mail'], permissions: ['identity.write'] } }
	} } as never);
}

function revoke() {
	jmapSession.set({ accounts: {}, primaryAccounts: {}, capabilities: {
		'urn:setjoin:params:jmap:mail': { admin: { consoles: ['mail'], permissions: [] } }
	} } as never);
}

function deferred<T>() {
	let resolve!: (value: T) => void;
	let reject!: (reason?: unknown) => void;
	const promise = new Promise<T>((res, rej) => { resolve = res; reject = rej; });
	return { promise, resolve, reject };
}

async function renderPage(write = true) {
	const result = await renderAsUser(Page, {}, { isAdmin: true });
	if (write) grant();
	await waitFor(() => expect(screen.queryByText('Loading…')).not.toBeInTheDocument());
	return result;
}

async function confirmApplyAll() {
	await fireEvent.click(screen.getByRole('button', { name: 'Apply Now' }));
	const dialog = await screen.findByRole('dialog', { name: 'Apply all email address policies' });
	await fireEvent.click(within(dialog).getByRole('button', { name: 'Confirm apply' }));
}

describe('email address policy workflows', () => {
	beforeEach(() => {
		resetStores();
		sessionStorage.clear();
		vi.clearAllMocks();
		api.list.mockResolvedValue(policies);
		api.create.mockResolvedValue({ id: 13 });
		api.update.mockResolvedValue(undefined);
		api.remove.mockResolvedValue(undefined);
		api.reorder.mockResolvedValue(undefined);
		api.domains.mockResolvedValue([{ id: 3, name: 'example.test' }, { id: 4, name: 'secondary.test' }]);
		api.departments.mockResolvedValue([{ id: 1, name: 'Company', children: [{ id: 2, name: 'Engineering', children: [] }, { id: 3, name: 'Engineering', children: [] }] }]);
		api.match.mockResolvedValue({ count: 2 });
		api.users.mockResolvedValue([{ id: 5, email: 'alice@example.test', displayName: 'Alice' }]);
		api.mailboxes.mockResolvedValue([{ id: 9, isPrimary: true }]);
		api.preview.mockResolvedValue({ primary: 'aengineer2@example.test', additionals: ['alice@example.test'], collided: true, suffix: '2' });
		api.apply.mockResolvedValue({ jobId: 42 });
		api.status.mockResolvedValue({ status: 'done', applied: 2, total: 2 });
	});
	afterEach(() => resetStores());

	it('loads summaries, reorders policies, and confirms deletion', async () => {
		await renderPage();
		expect(screen.getByText('dept: Engineering · domain: example.test · type: personal · OU: OU=Engineering')).toBeInTheDocument();
		expect(screen.getByText('all mailboxes')).toBeInTheDocument();
		expect(screen.getByText('Off')).toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'Move Engineering down' }));
		await waitFor(() => expect(api.reorder).toHaveBeenCalledWith([12, 11]));

		await fireEvent.click(screen.getByRole('button', { name: 'Delete Engineering' }));
		const dialog = screen.getByRole('dialog', { name: /Delete this email address policy/ });
		expect(within(dialog).getByText('Engineering')).toBeInTheDocument();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Delete' }));
		await waitFor(() => expect(api.remove).toHaveBeenCalledWith(11));
	});

	it('validates and creates a scoped policy without dropping selected conditions', async () => {
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'New Policy' }));
		const dialog = screen.getByRole('dialog', { name: 'New Policy' });
		await fireEvent.input(within(dialog).getByLabelText('Primary Template'), { target: { value: '' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
		expect(within(dialog).getByRole('alert')).toHaveTextContent('Name — required');

		await fireEvent.input(within(dialog).getByLabelText('Name'), { target: { value: ' New staff ' } });
		await fireEvent.input(within(dialog).getByLabelText('Primary Template'), { target: { value: '{user_name}@{domain}' } });
		await fireEvent.input(within(dialog).getByLabelText('Additional Templates'), { target: { value: ' {surname}@{domain} \n\n {given_name}@{domain} ' } });
		await fireEvent.click(within(dialog).getByLabelText('Engineering'));
		await fireEvent.click(within(dialog).getByLabelText('secondary.test'));
		await fireEvent.click(within(dialog).getByLabelText('shared'));
		await fireEvent.input(within(dialog).getByLabelText('AD Organizational Unit Condition'), { target: { value: ' OU=Staff, OU=People ' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
		await waitFor(() => expect(api.create).toHaveBeenCalledWith(expect.objectContaining({
			name: 'New staff', primaryTemplate: '{user_name}@{domain}',
			additionalTemplates: ['{surname}@{domain}', '{given_name}@{domain}'],
			condDepartment: ['Engineering'], condDomainIds: [4], condMailboxType: ['shared'],
			condAdOu: ['OU=Staff', 'OU=People'],
		})));
	});

	it('requires an exact integer priority before saving a policy', async () => {
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'Edit Engineering' }));
		const editor = within(screen.getByRole('dialog', { name: 'Edit Policy' }));
		const priority = editor.getByRole('spinbutton');
		const save = editor.getByRole('button', { name: 'Save' });
		for (const value of ['', '1.5', '1e2', '9007199254740993']) {
			await fireEvent.input(priority, { target: { value } });
			expect(save).toBeDisabled();
			await fireEvent.click(save);
		}
		expect(api.update).not.toHaveBeenCalled();
		await fireEvent.input(priority, { target: { value: '15' } });
		await fireEvent.click(save);
		expect(api.update).toHaveBeenCalledWith(11, expect.objectContaining({ priority: 15 }));
	});

	it('preserves commas inside saved OU names for match counts and name-only edits', async () => {
		const condAdOu = ['OU=Engineering,DC=example,DC=test', 'OU=Staff'];
		api.list.mockResolvedValueOnce([{ ...policies[0], condAdOu }]);
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'Edit Engineering' }));
		const editor = within(screen.getByRole('dialog', { name: 'Edit Policy' }));
		expect(api.match).toHaveBeenCalledWith(expect.objectContaining({ condAdOu }));
		await fireEvent.input(editor.getByLabelText('Name'), { target: { value: 'Renamed' } });
		await fireEvent.click(editor.getByRole('button', { name: 'Save' }));
		expect(api.update).toHaveBeenCalledWith(11, expect.objectContaining({ name: 'Renamed', condAdOu }));
	});

	it('offers the mailbox types supported by match count, including room and equipment', async () => {
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'New Policy' }));
		const editor = within(screen.getByRole('dialog', { name: 'New Policy' }));
		await fireEvent.click(editor.getByLabelText('room'));
		await fireEvent.click(editor.getByLabelText('equipment'));
		expect(editor.queryByLabelText('resource')).not.toBeInTheDocument();
		await waitFor(() => expect(api.match).toHaveBeenLastCalledWith(expect.objectContaining({
			condMailboxType: ['room', 'equipment'],
		})));
		await fireEvent.input(editor.getByLabelText('Name'), { target: { value: 'Meeting spaces' } });
		await fireEvent.click(editor.getByRole('button', { name: 'Save' }));
		await waitFor(() => expect(api.create).toHaveBeenCalledWith(expect.objectContaining({
			condMailboxType: ['room', 'equipment'],
		})));
	});

	it('edits, previews, confirms overwrite, and applies a saved policy', async () => {
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'Edit Engineering' }));
		const dialog = screen.getByRole('dialog', { name: 'Edit Policy' });
		expect(within(dialog).getByLabelText('Name')).toHaveValue('Engineering');

		await fireEvent.input(within(dialog).getByRole('textbox', { name: 'Search a sample user…' }), { target: { value: 'ali' } });
		await waitFor(() => expect(api.users).toHaveBeenCalledWith('ali', 8), { timeout: 1200 });
		await fireEvent.click(within(dialog).getByRole('button', { name: /Alice/ }));
		await waitFor(() => expect(within(dialog).getByText('aengineer2@example.test')).toBeInTheDocument());
		expect(within(dialog).getByText('collision → 2')).toBeInTheDocument();

		await fireEvent.click(within(dialog).getByLabelText('Overwrite Directory Address'));
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
		expect(within(dialog).getByText('This will overwrite existing directory addresses for matched mailboxes.')).toBeInTheDocument();
		await fireEvent.click(within(dialog).getByLabelText(/I understand this overrides/));
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
		await waitFor(() => expect(api.update).toHaveBeenCalledWith(11, expect.objectContaining({ overwriteDirectoryAddress: true })));

		await confirmApplyAll();
		await waitFor(() => expect(api.status).toHaveBeenCalledWith(42), { timeout: 2500 });
		expect(await screen.findByText(/Applied to 2/)).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Dismiss' }));
	});

	it('surfaces primary and optional source failures without silently saving', async () => {
		api.list.mockRejectedValueOnce(new Error('policy list unavailable'));
		api.domains.mockRejectedValueOnce(new Error('domains unavailable'));
		api.departments.mockRejectedValueOnce(new Error('departments unavailable'));
		await renderPage();
		expect(screen.getByRole('alert')).toHaveTextContent('policy list unavailable');
		await fireEvent.click(screen.getByRole('button', { name: 'New Policy' }));
		const dialog = screen.getByRole('dialog');
		expect(dialog).toHaveTextContent("Couldn't load domains");
		const deptGroup = within(dialog).getByRole('group', { name: 'Department Condition' });
		expect(deptGroup).toHaveTextContent("Couldn't load departments — department condition unavailable");
		expect(deptGroup).toHaveTextContent('departments unavailable');
		expect(within(deptGroup).getByRole('alert')).toHaveTextContent('departments unavailable');
		await fireEvent.click(within(deptGroup).getByRole('button', { name: 'Retry' }));
		expect(await within(dialog).findByLabelText('Engineering')).toBeInTheDocument();
	});

	it('uses the saved domain ids for match count and save across a failed domain load and retry', async () => {
		api.domains.mockRejectedValueOnce(new Error('domains unavailable'));
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'Edit Engineering' }));
		const editor = within(screen.getByRole('dialog', { name: 'Edit Policy' }));
		expect(await editor.findByText('Matches 2 recipients')).toBeInTheDocument();
		expect(api.match).toHaveBeenLastCalledWith(expect.objectContaining({ condDomainIds: [3] }));
		await fireEvent.click(editor.getByRole('button', { name: 'Retry' }));
		expect(await editor.findByLabelText('example.test')).toBeChecked();
		await fireEvent.click(editor.getByRole('button', { name: 'Save' }));
		await waitFor(() => expect(api.update).toHaveBeenCalledWith(11, expect.objectContaining({
			condDomainIds: [3],
		})));
	});

	it('preserves saved domain ids and surfaces reorder, delete, and update failures', async () => {
		api.domains.mockRejectedValue(new Error('domains unavailable'));
		api.reorder.mockRejectedValueOnce(new Error('reorder denied'));
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'Move Engineering down' }));
		expect(await screen.findByRole('alert')).toHaveTextContent('reorder denied');

		api.remove.mockRejectedValueOnce(new Error('delete denied'));
		await fireEvent.click(screen.getByRole('button', { name: 'Delete Engineering' }));
		let dialog = screen.getByRole('dialog', { name: /Delete this email address policy/ });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Delete' }));
		expect(await within(dialog).findByRole('alert')).toHaveTextContent('delete denied');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));

		await fireEvent.click(screen.getByRole('button', { name: 'Edit Engineering' }));
		dialog = screen.getByRole('dialog', { name: 'Edit Policy' });
		expect(dialog).toHaveTextContent("Couldn't load domains");
		await fireEvent.click(within(dialog).getByLabelText('Engineering'));
		await fireEvent.click(within(dialog).getByLabelText('personal'));
		await fireEvent.click(within(dialog).getByLabelText('Overwrite Directory Address'));
		await fireEvent.click(within(dialog).getByLabelText('Overwrite Directory Address'));

		api.update.mockRejectedValueOnce(new Error('update denied'));
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
		expect(await within(dialog).findByRole('alert')).toHaveTextContent('update denied');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
		await waitFor(() => expect(api.update).toHaveBeenLastCalledWith(11, expect.objectContaining({
			condDepartment: null,
			condDomainIds: [3],
			condMailboxType: null,
		})));
	});

	it('handles empty sample searches, missing mailboxes, and preview failures', async () => {
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'Edit Engineering' }));
		const dialog = screen.getByRole('dialog', { name: 'Edit Policy' });
		const search = within(dialog).getByRole('textbox', { name: 'Search a sample user…' });
		await fireEvent.input(search, { target: { value: '   ' } });
		await new Promise((resolve) => setTimeout(resolve, 400));
		expect(api.users).not.toHaveBeenCalled();

		api.mailboxes.mockResolvedValueOnce([]);
		await fireEvent.input(search, { target: { value: 'alice' } });
		await waitFor(() => expect(api.users).toHaveBeenCalledWith('alice', 8), { timeout: 1200 });
		await fireEvent.click(within(dialog).getByRole('button', { name: /Alice/ }));
		expect(await within(dialog).findByRole('alert')).toHaveTextContent('User has no mailbox');

		api.mailboxes.mockResolvedValueOnce([{ id: 10, isPrimary: false }]);
		api.preview.mockRejectedValueOnce(new Error('preview denied'));
		await fireEvent.input(search, { target: { value: 'alice again' } });
		await waitFor(() => expect(api.users).toHaveBeenCalledWith('alice again', 8), { timeout: 1200 });
		await fireEvent.click(within(dialog).getByRole('button', { name: /Alice/ }));
		expect(await within(dialog).findByRole('alert')).toHaveTextContent('preview denied');
	});

	it('surfaces enqueue and terminal apply-job failures', async () => {
		api.apply.mockRejectedValueOnce(Object.assign(new Error('queue unavailable'), { status: 400 }));
		await renderPage();
		await confirmApplyAll();
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not start apply');
		expect(screen.getByRole('alert')).toHaveTextContent('queue unavailable');
		await fireEvent.click(screen.getByRole('button', { name: 'Dismiss' }));

		api.status.mockResolvedValueOnce({ status: 'failed', applied: 1, total: 2, error: 'worker rejected policy' });
		await confirmApplyAll();
		expect(await screen.findByRole('alert', {}, { timeout: 2500 })).toHaveTextContent('Apply job failed');
		expect(screen.getByRole('alert')).toHaveTextContent('worker rejected policy');
		await fireEvent.click(screen.getByRole('button', { name: 'Dismiss' }));

		api.status
			.mockResolvedValueOnce({ status: 'running', applied: 1, total: 2 })
			.mockResolvedValueOnce({ status: 'completed', applied: 2, total: 2 });
		await confirmApplyAll();
		expect(await screen.findByText(/Applied to 2/, {}, { timeout: 4000 })).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Dismiss' }));

		api.status.mockResolvedValueOnce({ status: 'failed', applied: 0, total: 2 });
		await confirmApplyAll();
		expect(await screen.findByText('Apply job failed', {}, { timeout: 2500 })).toBeInTheDocument();
	}, 10000);

	it('surfaces a policy-list load failure with Retry instead of the success empty state', async () => {
		api.list.mockRejectedValueOnce(new Error('policy list unavailable')).mockResolvedValueOnce(policies);
		await renderPage();
		const alert = screen.getByRole('alert');
		expect(alert).toHaveTextContent('policy list unavailable');
		expect(screen.queryByText('No email address policies configured')).not.toBeInTheDocument();
		expect(screen.queryByRole('table')).not.toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Apply Now' })).toBeDisabled();
		await fireEvent.click(within(alert).getByRole('button', { name: 'Retry' }));
		expect(await screen.findByRole('table')).toBeInTheDocument();
		expect(api.list).toHaveBeenCalledTimes(2);
		expect(screen.getByRole('button', { name: 'Delete Engineering' })).toBeInTheDocument();
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
	});

	it('restores the confirmed order when reorder fails and its reload also fails', async () => {
		api.list
			.mockResolvedValueOnce(policies)
			.mockRejectedValueOnce(new Error('reload unavailable'))
			.mockResolvedValueOnce([policies[1], policies[0]]);
		api.reorder.mockRejectedValueOnce(new Error('reorder denied'));
		await renderPage();
		const rowNames = () => screen.getAllByRole('row').slice(1).map((row) => row.textContent);
		expect(rowNames()).toEqual([
			expect.stringContaining('Engineering'),
			expect.stringContaining('Everyone'),
		]);
		await fireEvent.click(screen.getByRole('button', { name: 'Move Engineering down' }));
		await waitFor(() => {
			const alert = screen.getByRole('alert');
			expect(alert).toHaveTextContent('reorder denied');
			expect(alert).toHaveTextContent('reload unavailable');
		});
		expect(rowNames()).toEqual([
			expect.stringContaining('Engineering'),
			expect.stringContaining('Everyone'),
		]);
		await fireEvent.click(within(screen.getByRole('alert')).getByRole('button', { name: 'Retry' }));
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(3));
		await waitFor(() => expect(screen.queryByRole('alert')).not.toBeInTheDocument());
		expect(rowNames()).toEqual([
			expect.stringContaining('Everyone'),
			expect.stringContaining('Engineering'),
		]);
	});

	it('guards dirty editor close on Cancel and Escape and preserves unsaved edits when staying', async () => {
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'Edit Engineering' }));
		let dialog = screen.getByRole('dialog', { name: 'Edit Policy' });
		await fireEvent.input(within(dialog).getByLabelText('Name'), { target: { value: 'Engineering Updated' } });

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
		const discard = await screen.findByRole('dialog', { name: 'Unsaved changes' });
		expect(discard).toHaveTextContent('You have unsaved changes.');
		await fireEvent.click(within(discard).getByRole('button', { name: 'Stay on page' }));
		expect(screen.queryByRole('dialog', { name: 'Unsaved changes' })).not.toBeInTheDocument();
		dialog = screen.getByRole('dialog', { name: 'Edit Policy' });
		expect(within(dialog).getByLabelText('Name')).toHaveValue('Engineering Updated');

		await fireEvent.keyDown(document, { key: 'Escape' });
		const discardAgain = await screen.findByRole('dialog', { name: 'Unsaved changes' });
		await fireEvent.click(within(discardAgain).getByRole('button', { name: 'Discard changes' }));
		await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Edit Policy' })).not.toBeInTheDocument());
		expect(screen.queryByRole('dialog', { name: 'Unsaved changes' })).not.toBeInTheDocument();
		expect(api.update).not.toHaveBeenCalled();
		expect(api.create).not.toHaveBeenCalled();
	});

	it('cancels pending sample and match timers when the editor closes', async () => {
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'Edit Engineering' }));
		const dialog = screen.getByRole('dialog', { name: 'Edit Policy' });
		expect(await within(dialog).findByText('Matches 2 recipients')).toBeInTheDocument();
		const initialMatchCalls = api.match.mock.calls.length;
		vi.useFakeTimers();
		try {
			await fireEvent.input(within(dialog).getByRole('textbox', { name: 'Search a sample user…' }), { target: { value: 'ali' } });
			await fireEvent.click(within(dialog).getByLabelText('personal'));
			await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
			const discard = screen.getByRole('dialog', { name: 'Unsaved changes' });
			await fireEvent.click(within(discard).getByRole('button', { name: 'Discard changes' }));
			expect(screen.queryByRole('dialog', { name: 'Edit Policy' })).not.toBeInTheDocument();
			await vi.advanceTimersByTimeAsync(1000);
			expect(api.match).toHaveBeenCalledTimes(initialMatchCalls);
			expect(api.users).not.toHaveBeenCalled();
			expect(api.preview).not.toHaveBeenCalled();
		} finally {
			vi.useRealTimers();
		}
	});

	it('single-flights save on synchronous double invocation for create and update', async () => {
		const createPending = deferred<{ id: number }>();
		api.create.mockReturnValueOnce(createPending.promise);
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'New Policy' }));
		let dialog = screen.getByRole('dialog', { name: 'New Policy' });
		await fireEvent.input(within(dialog).getByLabelText('Name'), { target: { value: 'New staff' } });
		let saveButton = within(dialog).getByRole('button', { name: 'Save' });
		const createFirst = fireEvent.click(saveButton);
		const createSecond = fireEvent.click(saveButton);
		await Promise.all([createFirst, createSecond]);
		expect(api.create).toHaveBeenCalledTimes(1);
		expect(saveButton).toBeDisabled();
		expect(within(dialog).getByLabelText('Name')).toBeDisabled();
		createPending.resolve({ id: 13 });
		await waitFor(() => expect(screen.queryByRole('dialog', { name: 'New Policy' })).not.toBeInTheDocument());
		expect(api.create).toHaveBeenCalledTimes(1);

		const updatePending = deferred<void>();
		api.update.mockReturnValueOnce(updatePending.promise);
		await fireEvent.click(screen.getByRole('button', { name: 'Edit Engineering' }));
		dialog = screen.getByRole('dialog', { name: 'Edit Policy' });
		saveButton = within(dialog).getByRole('button', { name: 'Save' });
		const updateFirst = fireEvent.click(saveButton);
		const updateSecond = fireEvent.click(saveButton);
		await Promise.all([updateFirst, updateSecond]);
		expect(api.update).toHaveBeenCalledTimes(1);
		expect(saveButton).toBeDisabled();
		expect(within(dialog).getByLabelText('Name')).toBeDisabled();
		expect(within(dialog).getByRole('button', { name: 'Apply Now' })).toBeDisabled();
		updatePending.resolve();
		await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Edit Policy' })).not.toBeInTheDocument());
		expect(api.update).toHaveBeenCalledTimes(1);
	});

	it('single-flights delete and keeps delete failures inside the dialog for retry', async () => {
		const removePending = deferred<void>();
		api.remove.mockReturnValueOnce(removePending.promise);
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'Delete Engineering' }));
		let dialog = screen.getByRole('dialog', { name: /Delete this email address policy/ });
		const confirmButton = within(dialog).getByRole('button', { name: 'Delete' });
		const first = fireEvent.click(confirmButton);
		const second = fireEvent.click(confirmButton);
		await Promise.all([first, second]);
		expect(api.remove).toHaveBeenCalledTimes(1);
		expect(confirmButton).toBeDisabled();
		removePending.resolve();
		await waitFor(() => expect(screen.queryByRole('dialog', { name: /Delete this email address policy/ })).not.toBeInTheDocument());
		expect(api.remove).toHaveBeenCalledTimes(1);

		api.remove.mockRejectedValueOnce(new Error('delete denied')).mockResolvedValueOnce(undefined);
		await fireEvent.click(screen.getByRole('button', { name: 'Delete Everyone' }));
		dialog = screen.getByRole('dialog', { name: /Delete this email address policy/ });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Delete' }));
		expect(await within(dialog).findByRole('alert')).toHaveTextContent('delete denied');
		expect(screen.getAllByRole('alert')).toHaveLength(1);
		expect(dialog).toHaveTextContent('Everyone');
		const retryDelete = within(dialog).getByRole('button', { name: 'Delete' });
		expect(retryDelete).toBeEnabled();
		await fireEvent.click(retryDelete);
		await waitFor(() => expect(api.remove).toHaveBeenCalledTimes(3));
		await waitFor(() => expect(screen.queryByRole('dialog', { name: /Delete this email address policy/ })).not.toBeInTheDocument());
	});

	it('returns focus from the editor and nested apply confirmation on Escape and cancel', async () => {
		await renderPage();
		const editButton = screen.getByRole('button', { name: 'Edit Engineering' });
		editButton.focus();
		await fireEvent.click(editButton);
		const dialog = await screen.findByRole('dialog', { name: 'Edit Policy' });
		await within(dialog).findByText('Matches 2 recipients');

		const footerApply = within(dialog).getByRole('button', { name: 'Apply Now' });
		footerApply.focus();
		await fireEvent.click(footerApply);
		await screen.findByRole('dialog', { name: 'Apply email address policy' });
		await fireEvent.keyDown(document, { key: 'Escape' });
		await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Apply email address policy' })).not.toBeInTheDocument());
		expect(document.activeElement).toBe(footerApply);
		expect(screen.getByRole('dialog', { name: 'Edit Policy' })).toBeInTheDocument();

		footerApply.focus();
		await fireEvent.click(footerApply);
		const confirmAgain = await screen.findByRole('dialog', { name: 'Apply email address policy' });
		await fireEvent.click(within(confirmAgain).getByRole('button', { name: 'Cancel' }));
		await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Apply email address policy' })).not.toBeInTheDocument());
		expect(document.activeElement).toBe(footerApply);

		await fireEvent.keyDown(document, { key: 'Escape' });
		await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Edit Policy' })).not.toBeInTheDocument());
		expect(document.activeElement).toBe(editButton);
	});

	it('returns focus from the delete confirmation on Escape and cancel', async () => {
		await renderPage();
		const deleteButton = screen.getByRole('button', { name: 'Delete Engineering' });
		deleteButton.focus();
		await fireEvent.click(deleteButton);
		let dialog = await screen.findByRole('dialog', { name: /Delete this email address policy/ });
		await fireEvent.keyDown(document, { key: 'Escape' });
		await waitFor(() => expect(screen.queryByRole('dialog', { name: /Delete this email address policy/ })).not.toBeInTheDocument());
		expect(document.activeElement).toBe(deleteButton);

		deleteButton.focus();
		await fireEvent.click(deleteButton);
		dialog = await screen.findByRole('dialog', { name: /Delete this email address policy/ });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
		await waitFor(() => expect(screen.queryByRole('dialog', { name: /Delete this email address policy/ })).not.toBeInTheDocument());
		expect(document.activeElement).toBe(deleteButton);
	});

	it('disables every write action without identity.write and makes no write API calls', async () => {
		await renderPage(false);
		const applyNow = screen.getByRole('button', { name: 'Apply Now' });
		const newPolicy = screen.getByRole('button', { name: 'New Policy' });
		const edit = screen.getByRole('button', { name: 'Edit Engineering' });
		const remove = screen.getByRole('button', { name: 'Delete Engineering' });
		const moveUp = screen.getByRole('button', { name: 'Move Engineering up' });
		const moveDown = screen.getByRole('button', { name: 'Move Engineering down' });
		for (const button of [applyNow, newPolicy, edit, remove, moveUp, moveDown]) {
			expect(button).toBeDisabled();
			await fireEvent.click(button);
		}
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(api.create).not.toHaveBeenCalled();
		expect(api.update).not.toHaveBeenCalled();
		expect(api.remove).not.toHaveBeenCalled();
		expect(api.reorder).not.toHaveBeenCalled();
		expect(api.apply).not.toHaveBeenCalled();
		expect(api.match).not.toHaveBeenCalled();
	});

	it('disables write actions when identity.write is revoked while editing', async () => {
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'Edit Engineering' }));
		const dialog = await screen.findByRole('dialog', { name: 'Edit Policy' });
		await within(dialog).findByText('Matches 2 recipients');
		revoke();
		const saveButton = within(dialog).getByRole('button', { name: 'Save' });
		const applyButton = within(dialog).getByRole('button', { name: 'Apply Now' });
		await waitFor(() => expect(saveButton).toBeDisabled());
		expect(applyButton).toBeDisabled();
		await fireEvent.click(saveButton);
		await fireEvent.click(applyButton);
		expect(api.update).not.toHaveBeenCalled();
		expect(api.apply).not.toHaveBeenCalled();
		expect(screen.queryByRole('dialog', { name: 'Apply email address policy' })).not.toBeInTheDocument();
	});

	it('disables confirm apply and delete when permission is revoked while a confirmation is open', async () => {
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'Apply Now' }));
		const applyConfirm = await screen.findByRole('dialog', { name: 'Apply all email address policies' });
		revoke();
		const confirmApply = within(applyConfirm).getByRole('button', { name: 'Confirm apply' });
		await waitFor(() => expect(confirmApply).toBeDisabled());
		await fireEvent.click(confirmApply);
		expect(api.apply).not.toHaveBeenCalled();
		await fireEvent.click(within(applyConfirm).getByRole('button', { name: 'Cancel' }));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());

		grant();
		const deleteButton = await waitFor(() => {
			const button = screen.getByRole('button', { name: 'Delete Engineering' });
			expect(button).toBeEnabled();
			return button;
		});
		await fireEvent.click(deleteButton);
		const deleteDialog = await screen.findByRole('dialog', { name: /Delete this email address policy/ });
		revoke();
		const confirmDelete = within(deleteDialog).getByRole('button', { name: 'Delete' });
		await waitFor(() => expect(confirmDelete).toBeDisabled());
		await fireEvent.click(confirmDelete);
		expect(api.remove).not.toHaveBeenCalled();
	});

	it('ignores a late apply enqueue response after unmount', async () => {
		const pending = deferred<{ jobId: number }>();
		api.apply.mockReturnValueOnce(pending.promise);
		const { unmount } = await renderPage();
		await confirmApplyAll();
		await waitFor(() => expect(api.apply).toHaveBeenCalledTimes(1));
		vi.useFakeTimers();
		try {
			unmount();
			pending.resolve({ jobId: 55 });
			await vi.advanceTimersByTimeAsync(2000);
			expect(api.status).not.toHaveBeenCalled();
			const keys = Object.keys(sessionStorage).filter((k) => k.startsWith('setjoin:eap-apply:'));
			expect(keys.length).toBe(1);
			expect(JSON.parse(sessionStorage.getItem(keys[0])!)).toMatchObject({ jobId: 55, status: 'running' });
		} finally {
			vi.useRealTimers();
		}
	});
});
