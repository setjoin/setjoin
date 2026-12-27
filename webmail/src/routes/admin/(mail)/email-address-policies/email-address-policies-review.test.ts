/**
 * #908 T49-4..7 email-address-policy review.
 *
 * Synthetic jsdom coverage for sample search states, saved-version preview
 * invalidation, overwrite/apply confirmation withdrawal, unknown match counts
 * and the apply-job status/retry state machine.
 */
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

const UPDATED_AT = '2026-01-15T10:00:00Z';

function policy(overrides: Record<string, unknown> = {}) {
	return {
		id: 11, name: 'Engineering', priority: 10, enabled: true,
		overwriteDirectoryAddress: false, primaryTemplate: '{first_initial}{surname}@{domain}',
		additionalTemplates: ['{user_name}@{domain}'], duplicateResolution: 'numeric_suffix',
		condDepartment: ['Engineering'], condDomainIds: [3], condMailboxType: ['personal'],
		condAdOu: ['OU=Engineering'], createdAt: '2026-01-01T00:00:00Z', updatedAt: UPDATED_AT,
		...overrides,
	};
}

const everyPolicy = {
	id: 12, name: 'Everyone', priority: 20, enabled: false,
	overwriteDirectoryAddress: false, primaryTemplate: '{user_name}@{domain}',
	additionalTemplates: [], duplicateResolution: 'numeric_suffix',
	condDepartment: null, condDomainIds: null, condMailboxType: null, condAdOu: null,
	createdAt: '2026-01-01T00:00:00Z', updatedAt: '2026-01-02T00:00:00Z',
};

const alice = { id: 5, email: 'alice@example.test', displayName: 'Alice' };
const bob = { id: 6, email: 'bob@example.test', displayName: 'Bob' };

function deferred<T>() {
	let resolve!: (value: T) => void;
	let reject!: (reason?: unknown) => void;
	const promise = new Promise<T>((res, rej) => { resolve = res; reject = rej; });
	return { promise, resolve, reject };
}

async function flushPromises() {
	for (let i = 0; i < 6; i += 1) await Promise.resolve();
}

function grant() {
	jmapSession.set({ accounts: {}, primaryAccounts: {}, capabilities: {
		'urn:setjoin:params:jmap:mail': { admin: { consoles: ['mail'], permissions: ['identity.write'] } },
	} } as never);
}

function revoke() {
	jmapSession.set({ accounts: {}, primaryAccounts: {}, capabilities: {
		'urn:setjoin:params:jmap:mail': { admin: { consoles: ['mail'], permissions: [] } },
	} } as never);
}

async function renderPage(write = true) {
	const result = await renderAsUser(Page, {}, { isAdmin: true });
	if (write) grant();
	await waitFor(() => expect(screen.queryByText('Loading…')).not.toBeInTheDocument());
	return result;
}

async function openEditor() {
	await fireEvent.click(screen.getByRole('button', { name: 'Edit Engineering' }));
	return screen.findByRole('dialog', { name: 'Edit Policy' });
}

async function confirmApplyAll() {
	await fireEvent.click(screen.getByRole('button', { name: 'Apply Now' }));
	const dialog = await screen.findByRole('dialog', { name: 'Apply all email address policies' });
	await fireEvent.click(within(dialog).getByRole('button', { name: 'Confirm apply' }));
}

async function applyWithStatusPayload(payload: unknown) {
	api.status.mockResolvedValueOnce(payload);
	await renderPage();
	await fireEvent.click(screen.getByRole('button', { name: 'Apply Now' }));
	const dialog = await screen.findByRole('dialog', { name: 'Apply all email address policies' });
	vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
	try {
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Confirm apply' }));
		await flushPromises();
		await vi.advanceTimersByTimeAsync(1500);
		await flushPromises();
		expect(api.status).toHaveBeenCalledTimes(1);
		await vi.advanceTimersByTimeAsync(10000);
		await flushPromises();
		expect(api.status).toHaveBeenCalledTimes(1);
	} finally {
		vi.useRealTimers();
	}
	expect(await screen.findByText('Apply status unavailable')).toBeInTheDocument();
}

function sampleSearch(dialog: HTMLElement) {
	return within(dialog).getByRole('textbox', { name: 'Search a sample user…' });
}

describe('T49 email address policy review', () => {
	beforeEach(() => {
		resetStores();
		if (typeof sessionStorage !== 'undefined') sessionStorage.clear();
		vi.clearAllMocks();
		api.list.mockResolvedValue([policy(), everyPolicy]);
		api.create.mockResolvedValue({ id: 13 });
		api.update.mockResolvedValue(undefined);
		api.remove.mockResolvedValue(undefined);
		api.reorder.mockResolvedValue(undefined);
		api.domains.mockResolvedValue([{ id: 3, name: 'example.test' }, { id: 4, name: 'secondary.test' }]);
		api.departments.mockResolvedValue([{ id: 1, name: 'Company', children: [{ id: 2, name: 'Engineering', children: [] }] }]);
		api.match.mockResolvedValue({ count: 2 });
		api.users.mockResolvedValue([alice]);
		api.mailboxes.mockResolvedValue([{ id: 9, isPrimary: true }]);
		api.preview.mockResolvedValue({ primary: 'aengineer2@example.test', additionals: ['alice@example.test'], collided: true, suffix: '2' });
		api.apply.mockResolvedValue({ jobId: 42 });
		api.status.mockResolvedValue({ status: 'done', applied: 2, total: 2 });
	});
	afterEach(() => resetStores());

	it('shows a clear empty state with a template description and a new-policy entry', async () => {
		api.list.mockResolvedValue([]);
		await renderPage();
		const title = screen.getByText('No email address policies configured');
		const empty = title.closest('.sj-empty');
		expect(empty).not.toBeNull();
		expect(within(empty as HTMLElement).getByText(/Automatically generate and assign email addresses/)).toBeInTheDocument();
		expect(within(empty as HTMLElement).getByRole('button', { name: 'New Policy' })).toBeEnabled();
		expect(screen.getAllByRole('button', { name: 'New Policy' })).toHaveLength(2);
	});

	it('disables the empty-state and header New Policy entries without identity.write', async () => {
		api.list.mockResolvedValue([]);
		await renderPage(false);
		const title = screen.getByText('No email address policies configured');
		const empty = title.closest('.sj-empty') as HTMLElement;
		expect(within(empty).getByRole('button', { name: 'New Policy' })).toBeDisabled();
		const newButtons = screen.getAllByRole('button', { name: 'New Policy' });
		expect(newButtons).toHaveLength(2);
		expect(newButtons.every((button) => (button as HTMLButtonElement).disabled)).toBe(true);
		expect(screen.getByRole('button', { name: 'Apply Now' })).toBeDisabled();
	});

	it('distinguishes loading, no match and failure in sample search, keeps the keyword, retries and ignores stale results', async () => {
		const aliceSearch = deferred<typeof alice[]>();
		let offlineCalls = 0;
		api.users.mockImplementation((q: string) => {
			if (q === 'ali') return aliceSearch.promise;
			if (q === 'bob') return Promise.resolve([bob]);
			if (q === 'nobody') return Promise.resolve([]);
			if (q === 'offline') {
				offlineCalls += 1;
				return offlineCalls === 1 ? Promise.reject(new Error('member search offline')) : Promise.resolve([bob]);
			}
			return Promise.resolve([]);
		});
		await renderPage();
		const dialog = await openEditor();
		const search = sampleSearch(dialog);

		await fireEvent.input(search, { target: { value: 'ali' } });
		await waitFor(() => expect(api.users).toHaveBeenCalledWith('ali', 8), { timeout: 1200 });
		expect(within(dialog).getByText('Searching members…')).toBeInTheDocument();

		await fireEvent.input(search, { target: { value: 'bob' } });
		await waitFor(() => expect(api.users).toHaveBeenCalledWith('bob', 8), { timeout: 1200 });
		expect(await within(dialog).findByRole('button', { name: /Bob/ })).toBeInTheDocument();
		aliceSearch.resolve([{ id: 99, email: 'alice-old@example.test', displayName: 'Alice Stale' }]);
		await new Promise((resolve) => setTimeout(resolve, 20));
		expect(within(dialog).queryByRole('button', { name: /Alice Stale/ })).not.toBeInTheDocument();
		expect(within(dialog).getByRole('button', { name: /Bob/ })).toBeInTheDocument();

		await fireEvent.input(search, { target: { value: 'nobody' } });
		await waitFor(() => expect(api.users).toHaveBeenCalledWith('nobody', 8), { timeout: 1200 });
		const noMatch = await within(dialog).findByText(/No members match/);
		expect(noMatch).toHaveTextContent('nobody');
		expect(within(dialog).queryByText('Searching members…')).not.toBeInTheDocument();

		await fireEvent.input(search, { target: { value: 'offline' } });
		await waitFor(() => expect(api.users).toHaveBeenCalledWith('offline', 8), { timeout: 1200 });
		const alert = await within(dialog).findByRole('alert');
		expect(alert).toHaveTextContent(/Could not search members/);
		expect(alert).toHaveTextContent('member search offline');
		expect(search).toHaveValue('offline');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Retry' }));
		expect(await within(dialog).findByRole('button', { name: /Bob/ })).toBeInTheDocument();
		expect(api.users.mock.calls.filter(([q]) => q === 'offline')).toHaveLength(2);
		expect(within(dialog).queryByText('member search offline')).not.toBeInTheDocument();
		expect(search).toHaveValue('offline');
	});

	it('shows saved-version preview metadata, invalidates old preview after edits, and withdraws overwrite confirmation on condition changes', async () => {
		await renderPage();
		const dialog = await openEditor();
		await within(dialog).findByText('Matches 2 recipients');
		await fireEvent.input(sampleSearch(dialog), { target: { value: 'ali' } });
		await waitFor(() => expect(api.users).toHaveBeenCalledWith('ali', 8), { timeout: 1200 });
		await fireEvent.click(within(dialog).getByRole('button', { name: /Alice/ }));
		expect(await within(dialog).findByText('aengineer2@example.test')).toBeInTheDocument();
		expect(dialog).toHaveTextContent(/Sample member: Alice \(alice@example\.test\)/);
		expect(dialog).toHaveTextContent(/Saved policy version/);
		const expectedVersion = `Saved policy version · last updated ${new Date(UPDATED_AT).toLocaleString()}`;
		expect(within(dialog).getByText(expectedVersion)).toBeInTheDocument();

		await fireEvent.input(within(dialog).getByLabelText('Additional Templates'), { target: { value: '{surname}@{domain}' } });
		expect(within(dialog).queryByText('aengineer2@example.test')).not.toBeInTheDocument();
		expect(within(dialog).getByText('Save your changes before applying this policy.')).toBeInTheDocument();
		expect(within(dialog).getByText('Preview is unavailable while you have unsaved changes. Save the policy to preview the current settings.')).toBeInTheDocument();
		expect(within(dialog).getByRole('button', { name: 'Apply Now' })).toBeDisabled();

		await fireEvent.click(within(dialog).getByLabelText('Overwrite Directory Address'));
		await fireEvent.click(within(dialog).getByLabelText(/I understand this overrides/));
		await fireEvent.click(within(dialog).getByLabelText('Engineering'));
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
		await waitFor(() => {
			const alerts = within(dialog).getAllByRole('alert');
			expect(alerts.some((alert) => alert.textContent?.includes('This will overwrite existing directory addresses for matched mailboxes.'))).toBe(true);
		});
		expect(api.update).not.toHaveBeenCalled();
	});

	it('ignores an earlier sample preview that resolves after a newer sample preview', async () => {
		const alicePreview = deferred<{ primary: string; additionals: string[]; collided: boolean; suffix: string }>();
		api.users.mockImplementation((q: string) => q === 'ali' ? Promise.resolve([alice]) : q === 'bob' ? Promise.resolve([bob]) : Promise.resolve([]));
		api.preview.mockImplementation((_id: number, userId: number) => userId === 5
			? alicePreview.promise
			: Promise.resolve({ primary: 'bob.unique@example.test', additionals: ['bob.alias@example.test'], collided: false, suffix: '' }));
		await renderPage();
		const dialog = await openEditor();
		await fireEvent.input(sampleSearch(dialog), { target: { value: 'ali' } });
		await waitFor(() => expect(api.users).toHaveBeenCalledWith('ali', 8), { timeout: 1200 });
		await fireEvent.click(within(dialog).getByRole('button', { name: /Alice/ }));
		expect(await within(dialog).findByText('Generating…')).toBeInTheDocument();

		await fireEvent.input(sampleSearch(dialog), { target: { value: 'bob' } });
		await waitFor(() => expect(api.users).toHaveBeenCalledWith('bob', 8), { timeout: 1200 });
		await fireEvent.click(await within(dialog).findByRole('button', { name: /Bob/ }));
		expect(await within(dialog).findByText('bob.unique@example.test')).toBeInTheDocument();
		expect(dialog).toHaveTextContent(/Sample member: Bob \(bob@example\.test\)/);

		alicePreview.resolve({ primary: 'alice.stale@example.test', additionals: ['alice.stale.alias@example.test'], collided: false, suffix: '' });
		await new Promise((resolve) => setTimeout(resolve, 20));
		expect(within(dialog).queryByText('alice.stale@example.test')).not.toBeInTheDocument();
		expect(within(dialog).getByText('bob.unique@example.test')).toBeInTheDocument();
		expect(within(dialog).queryByText('Generating…')).not.toBeInTheDocument();
	});

	it('marks an unavailable match count as unknown and retries the count', async () => {
		api.match.mockRejectedValueOnce(new Error('count service offline')).mockResolvedValueOnce({ count: 3 });
		await renderPage();
		const dialog = await openEditor();
		expect(await within(dialog).findByText('Affected user count is unknown')).toBeInTheDocument();
		expect(within(dialog).getByText('count service offline')).toBeInTheDocument();
		expect(within(dialog).queryByText('Matches 2 recipients')).not.toBeInTheDocument();

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Retry' }));
		expect(await within(dialog).findByText('Matches 3 recipients')).toBeInTheDocument();
		expect(within(dialog).queryByText('Affected user count is unknown')).not.toBeInTheDocument();
		expect(api.match).toHaveBeenCalledTimes(2);
	});

	it('clears the old match count immediately and ignores a late count from an earlier condition set', async () => {
		const slowCount = deferred<{ count: number }>();
		let calls = 0;
		api.match.mockImplementation(() => {
			calls += 1;
			return calls === 1 ? slowCount.promise : Promise.resolve({ count: 1 });
		});
		await renderPage();
		const dialog = await openEditor();
		expect(api.match).toHaveBeenCalledTimes(1);
		expect(within(dialog).getByText('Counting affected users…')).toBeInTheDocument();

		await fireEvent.click(within(dialog).getByLabelText('Engineering'));
		expect(within(dialog).queryByText('Matches 1 recipients')).not.toBeInTheDocument();
		await waitFor(() => expect(api.match).toHaveBeenCalledTimes(2), { timeout: 1200 });
		expect(await within(dialog).findByText('Matches 1 recipients')).toBeInTheDocument();
		slowCount.resolve({ count: 9 });
		await new Promise((resolve) => setTimeout(resolve, 20));
		expect(within(dialog).queryByText('Matches 9 recipients')).not.toBeInTheDocument();
		expect(within(dialog).getByText('Matches 1 recipients')).toBeInTheDocument();
	});

	it('requires a saved-version apply confirmation with known impact, cancels without a POST, and blocks apply while dirty', async () => {
		await renderPage();
		const dialog = await openEditor();
		await within(dialog).findByText('Matches 2 recipients');
		expect(within(dialog).getByRole('button', { name: 'Apply Now' })).toBeEnabled();

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Apply Now' }));
		const confirm = await screen.findByRole('dialog', { name: 'Apply email address policy' });
		expect(confirm).toHaveTextContent('Engineering');
		expect(confirm).toHaveTextContent(/Saved policy version/);
		expect(confirm).toHaveTextContent(`Saved policy version · last updated ${new Date(UPDATED_AT).toLocaleString()}`);
		expect(confirm).toHaveTextContent('Affected users: 2');
		expect(api.apply).not.toHaveBeenCalled();
		await fireEvent.click(within(confirm).getByRole('button', { name: 'Cancel' }));
		await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Apply email address policy' })).not.toBeInTheDocument());
		expect(api.apply).not.toHaveBeenCalled();

		await fireEvent.input(within(dialog).getByLabelText('Name'), { target: { value: 'Engineering Updated' } });
		expect(within(dialog).getByRole('button', { name: 'Apply Now' })).toBeDisabled();
		expect(within(dialog).getByText('Save your changes before applying this policy.')).toBeInTheDocument();
	});

	it('confirms apply-all with an explicit unknown recipient count, keeps the job id, distinguishes status-query failure and retries only the status read', async () => {
		api.status
			.mockRejectedValueOnce(new Error('status endpoint down'))
			.mockResolvedValueOnce({ status: 'done', applied: 2, total: 2 });
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'Apply Now' }));
		const confirm = await screen.findByRole('dialog', { name: 'Apply all email address policies' });
		expect(confirm).toHaveTextContent('2 currently listed');
		expect(confirm).toHaveTextContent('Affected users: unknown');
		await fireEvent.click(within(confirm).getByRole('button', { name: 'Cancel' }));
		await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Apply all email address policies' })).not.toBeInTheDocument());
		expect(api.apply).not.toHaveBeenCalled();

		await confirmApplyAll();
		await waitFor(() => expect(api.apply).toHaveBeenCalledTimes(1));
		expect(api.apply).toHaveBeenCalledWith(undefined);
		expect(await screen.findByText('Job #42')).toBeInTheDocument();

		expect(await screen.findByText('Apply status unavailable', {}, { timeout: 3000 })).toBeInTheDocument();
		expect(screen.getByText('status endpoint down')).toBeInTheDocument();
		expect(screen.getByText('Job #42')).toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Dismiss' })).not.toBeInTheDocument();
		const applyButtons = screen.getAllByRole('button', { name: 'Apply Now' }) as HTMLButtonElement[];
		expect(applyButtons.every((button) => button.disabled)).toBe(true);

		await fireEvent.click(screen.getByRole('button', { name: 'Retry status check' }));
		await waitFor(() => expect(api.status).toHaveBeenCalledTimes(2));
		expect(api.status).toHaveBeenLastCalledWith(42);
		expect(api.apply).toHaveBeenCalledTimes(1);
		expect(await screen.findByText(/Applied to 2/, {}, { timeout: 2500 })).toBeInTheDocument();
		expect(screen.getByText('Job #42')).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Dismiss' })).toBeEnabled();
	});

	it('reports a terminal execution failure separately and only submits a new job after that terminal state', async () => {
		api.apply.mockResolvedValueOnce({ jobId: 43 }).mockResolvedValueOnce({ jobId: 44 });
		api.status
			.mockResolvedValueOnce({ status: 'failed', applied: 1, total: 2, error: 'worker rejected policy' })
			.mockResolvedValueOnce({ status: 'done', applied: 2, total: 2 });
		await renderPage();
		await confirmApplyAll();
		expect(await screen.findByText('Apply job failed', {}, { timeout: 3000 })).toBeInTheDocument();
		expect(screen.getByText('worker rejected policy')).toBeInTheDocument();
		expect(screen.getByText('Job #43')).toBeInTheDocument();
		expect(screen.queryByText('Apply status unavailable')).not.toBeInTheDocument();
		expect(api.apply).toHaveBeenCalledTimes(1);

		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		const retryConfirm = await screen.findByRole('dialog', { name: 'Apply all email address policies' });
		await fireEvent.click(within(retryConfirm).getByRole('button', { name: 'Confirm apply' }));
		await waitFor(() => expect(api.apply).toHaveBeenCalledTimes(2));
		expect(await screen.findByText('Job #44')).toBeInTheDocument();
		expect(await screen.findByText(/Applied to 2/, {}, { timeout: 3000 })).toBeInTheDocument();
	});

	it('blocks duplicate apply submissions while an enqueue is pending', async () => {
		const pending = deferred<{ jobId: number }>();
		api.apply.mockReturnValueOnce(pending.promise);
		await renderPage();
		await confirmApplyAll();
		await waitFor(() => expect(api.apply).toHaveBeenCalledTimes(1));
		const applyNow = screen.getByRole('button', { name: 'Apply Now' }) as HTMLButtonElement;
		expect(applyNow).toBeDisabled();
		await fireEvent.click(applyNow);
		expect(screen.queryByRole('dialog', { name: 'Apply all email address policies' })).not.toBeInTheDocument();
		expect(api.apply).toHaveBeenCalledTimes(1);
		pending.resolve({ jobId: 50 });
		expect(await screen.findByText('Job #50')).toBeInTheDocument();
		expect(await screen.findByText(/Applied to 2/, {}, { timeout: 3000 })).toBeInTheDocument();
		expect(api.apply).toHaveBeenCalledTimes(1);
	});

	it('ignores a stale sample-search failure from an older query', async () => {
		const lateFailure = deferred<typeof alice[]>();
		api.users.mockImplementation((q: string) => {
			if (q === 'ali') return lateFailure.promise;
			if (q === 'bob') return Promise.resolve([bob]);
			return Promise.resolve([]);
		});
		await renderPage();
		const dialog = await openEditor();
		const search = sampleSearch(dialog);
		await fireEvent.input(search, { target: { value: 'ali' } });
		await waitFor(() => expect(api.users).toHaveBeenCalledWith('ali', 8), { timeout: 1200 });
		await fireEvent.input(search, { target: { value: 'bob' } });
		await waitFor(() => expect(api.users).toHaveBeenCalledWith('bob', 8), { timeout: 1200 });
		expect(await within(dialog).findByRole('button', { name: /Bob/ })).toBeInTheDocument();

		lateFailure.reject(new Error('stale member search failed'));
		await new Promise((resolve) => setTimeout(resolve, 20));
		expect(within(dialog).queryByText('stale member search failed')).not.toBeInTheDocument();
		expect(within(dialog).queryByRole('alert')).not.toBeInTheDocument();
		expect(within(dialog).getByRole('button', { name: /Bob/ })).toBeInTheDocument();
		expect(search).toHaveValue('bob');
	});

	it('keeps sample-search retry failures visible and retryable until a later success', async () => {
		let offlineCalls = 0;
		api.users.mockImplementation((q: string) => {
			if (q === 'offline') {
				offlineCalls += 1;
				if (offlineCalls === 1) return Promise.reject(new Error('first failure'));
				if (offlineCalls === 2) return Promise.reject(new Error('second failure'));
				return Promise.resolve([bob]);
			}
			return Promise.resolve([]);
		});
		await renderPage();
		const dialog = await openEditor();
		const search = sampleSearch(dialog);
		await fireEvent.input(search, { target: { value: 'offline' } });
		const firstAlert = await within(dialog).findByRole('alert', {}, { timeout: 1200 });
		expect(firstAlert).toHaveTextContent('Could not search members.');
		expect(firstAlert).toHaveTextContent('first failure');

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Retry' }));
		await waitFor(() => expect(within(dialog).getByRole('alert')).toHaveTextContent('second failure'));
		expect(within(dialog).queryByText('first failure')).not.toBeInTheDocument();
		expect(search).toHaveValue('offline');
		expect(within(dialog).getByRole('button', { name: 'Retry' })).toBeInTheDocument();

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Retry' }));
		expect(await within(dialog).findByRole('button', { name: /Bob/ })).toBeInTheDocument();
		expect(within(dialog).queryByRole('alert')).not.toBeInTheDocument();
		expect(search).toHaveValue('offline');
		expect(offlineCalls).toBe(3);
	});

	it('invalidates the preview and shows the dirty notice when the primary template changes', async () => {
		await renderPage();
		const dialog = await openEditor();
		await fireEvent.input(sampleSearch(dialog), { target: { value: 'ali' } });
		await waitFor(() => expect(api.users).toHaveBeenCalledWith('ali', 8), { timeout: 1200 });
		await fireEvent.click(within(dialog).getByRole('button', { name: /Alice/ }));
		expect(await within(dialog).findByText('aengineer2@example.test')).toBeInTheDocument();

		await fireEvent.input(within(dialog).getByLabelText('Primary Template'), { target: { value: '{given_name}@{domain}' } });
		expect(within(dialog).queryByText('aengineer2@example.test')).not.toBeInTheDocument();
		expect(within(dialog).getByText('Preview is unavailable while you have unsaved changes. Save the policy to preview the current settings.')).toBeInTheDocument();
		expect(within(dialog).getByRole('button', { name: 'Apply Now' })).toBeDisabled();
	});

	it('shows the saved-version-unknown fallback for missing and invalid update timestamps', async () => {
		const invalid = { ...everyPolicy, updatedAt: 'not-a-date' };
		api.list.mockResolvedValue([policy({ updatedAt: undefined }), invalid]);
		await renderPage();
		let dialog = await openEditor();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Apply Now' }));
		const confirm = await screen.findByRole('dialog', { name: 'Apply email address policy' });
		expect(within(confirm).getByText('Saved policy version · update time unavailable')).toBeInTheDocument();
		await fireEvent.click(within(confirm).getByRole('button', { name: 'Cancel' }));
		await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Apply email address policy' })).not.toBeInTheDocument());

		await fireEvent.input(sampleSearch(dialog), { target: { value: 'ali' } });
		await waitFor(() => expect(api.users).toHaveBeenCalledWith('ali', 8), { timeout: 1200 });
		await fireEvent.click(within(dialog).getByRole('button', { name: /Alice/ }));
		expect(await within(dialog).findByText('Saved policy version · update time unavailable')).toBeInTheDocument();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
		await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Edit Policy' })).not.toBeInTheDocument());

		await fireEvent.click(screen.getByRole('button', { name: 'Edit Everyone' }));
		dialog = await screen.findByRole('dialog', { name: 'Edit Policy' });
		await fireEvent.input(sampleSearch(dialog), { target: { value: 'ali' } });
		await waitFor(() => expect(api.users.mock.calls.filter(([q]) => q === 'ali')).toHaveLength(2), { timeout: 1200 });
		await fireEvent.click(await within(dialog).findByRole('button', { name: /Alice/ }));
		expect(await within(dialog).findByText('Saved policy version · update time unavailable')).toBeInTheDocument();
	});

	it('shows counting and then the resolved match count in the single-policy apply confirmation', async () => {
		const pendingCount = deferred<{ count: number }>();
		api.match.mockReturnValueOnce(pendingCount.promise);
		await renderPage();
		const dialog = await openEditor();
		const counting = within(dialog).getByText('Counting affected users…');
		expect(counting.closest('[role="status"]')).not.toBeNull();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Apply Now' }));
		const confirm = await screen.findByRole('dialog', { name: 'Apply email address policy' });
		expect(confirm).toHaveTextContent('Affected users: counting…');
		pendingCount.resolve({ count: 4 });
		await waitFor(() => expect(confirm).toHaveTextContent('Affected users: 4'));
		expect(within(dialog).getByText('Matches 4 recipients').closest('[role="status"]')).not.toBeNull();
		await fireEvent.click(within(confirm).getByRole('button', { name: 'Cancel' }));
	});

	it('shows unknown count and count error in the single-policy apply confirmation after a failed count', async () => {
		api.match.mockRejectedValueOnce(new Error('count service offline'));
		await renderPage();
		const dialog = await openEditor();
		expect(await within(dialog).findByText('Affected user count is unknown')).toBeInTheDocument();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Apply Now' }));
		const confirm = await screen.findByRole('dialog', { name: 'Apply email address policy' });
		expect(confirm).toHaveTextContent('Affected users: unknown');
		expect(within(confirm).getByRole('alert')).toHaveTextContent('count service offline');
		expect(confirm).not.toHaveTextContent('Affected users: counting');
	});

	it('submits and polls a single-policy apply, retries only status when unknown, and re-posts the same policy id after terminal failure', async () => {
		api.apply.mockResolvedValueOnce({ jobId: 61 }).mockResolvedValueOnce({ jobId: 62 });
		api.status
			.mockRejectedValueOnce(new Error('status endpoint down'))
			.mockResolvedValueOnce({ status: 'failed', applied: 0, total: 1, error: 'single failed' })
			.mockResolvedValueOnce({ status: 'done', applied: 1, total: 1 });
		await renderPage();
		const dialog = await openEditor();
		await within(dialog).findByText('Matches 2 recipients');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Apply Now' }));
		const confirm = await screen.findByRole('dialog', { name: 'Apply email address policy' });
		expect(confirm).toHaveTextContent('Engineering');
		expect(confirm).toHaveTextContent(`Saved policy version · last updated ${new Date(UPDATED_AT).toLocaleString()}`);
		expect(confirm).toHaveTextContent('Affected users: 2');
		await fireEvent.click(within(confirm).getByRole('button', { name: 'Confirm apply' }));
		await waitFor(() => expect(api.apply).toHaveBeenCalledWith(11));
		expect(await screen.findByText('Job #61')).toBeInTheDocument();
		await fireEvent.keyDown(document, { key: 'Escape' });
		await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Edit Policy' })).not.toBeInTheDocument());

		expect(await screen.findByText('Apply status unavailable', {}, { timeout: 3000 })).toBeInTheDocument();
		expect(screen.getByRole('alert')).toHaveTextContent('status endpoint down');
		expect(screen.getByRole('button', { name: 'Retry status check' })).toBeEnabled();
		expect(screen.queryByRole('button', { name: 'Dismiss' })).not.toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Retry status check' }));
		await waitFor(() => expect(api.status).toHaveBeenCalledTimes(2));
		expect(api.status).toHaveBeenLastCalledWith(61);
		expect(api.apply).toHaveBeenCalledTimes(1);
		expect(await screen.findByText('Apply job failed', {}, { timeout: 3000 })).toBeInTheDocument();
		expect(screen.getByText('single failed')).toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		const singleRetryConfirm = await screen.findByRole('dialog', { name: 'Apply email address policy' });
		expect(singleRetryConfirm).toHaveTextContent('Engineering');
		await fireEvent.click(within(singleRetryConfirm).getByRole('button', { name: 'Confirm apply' }));
		await waitFor(() => expect(api.apply).toHaveBeenCalledTimes(2));
		expect(api.apply).toHaveBeenLastCalledWith(11);
		expect(await screen.findByText('Job #62')).toBeInTheDocument();
		expect(await screen.findByText('Applied to 1 mailboxes', {}, { timeout: 3000 })).toBeInTheDocument();
		expect(api.apply).toHaveBeenCalledTimes(2);
		expect(api.status).toHaveBeenLastCalledWith(62);
	}, 12000);

	it.each([
		['missing jobId', {}],
		['malformed jobId', { jobId: 'not-a-number' }],
	])('fails closed to statusUnknown for %s receipt without polling or permitting resubmission', async (_label, response) => {
		api.apply.mockResolvedValueOnce(response);
		await renderPage();
		await confirmApplyAll();
		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent('Apply status unavailable');
		expect(screen.queryByRole('button', { name: 'Dismiss' })).not.toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Retry status check' })).toBeDisabled();
		expect(screen.getByRole('button', { name: 'Apply Now' })).toBeDisabled();
		expect(api.apply).toHaveBeenCalledTimes(1);
		expect(api.status).not.toHaveBeenCalled();
	});

	it('re-posts from enqueueFailed on definite 4xx rejection and clears the panel, job id and status on Dismiss', async () => {
		const definite400 = Object.assign(new Error('queue unavailable'), { status: 400 });
		api.apply.mockRejectedValueOnce(definite400).mockResolvedValueOnce({ jobId: 70 });
		api.status.mockResolvedValueOnce({ status: 'done', applied: 2, total: 2 });
		await renderPage();
		await confirmApplyAll();
		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent('Could not start apply');
		expect(alert).toHaveTextContent('queue unavailable');
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		const retryConfirm = await screen.findByRole('dialog', { name: 'Apply all email address policies' });
		await fireEvent.click(within(retryConfirm).getByRole('button', { name: 'Confirm apply' }));
		await waitFor(() => expect(api.apply).toHaveBeenCalledTimes(2));
		expect(api.apply).toHaveBeenLastCalledWith(undefined);
		expect(await screen.findByText('Job #70')).toBeInTheDocument();
		expect(await screen.findByText(/Applied to 2/, {}, { timeout: 3000 })).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Dismiss' })).toBeEnabled();
		await fireEvent.click(screen.getByRole('button', { name: 'Dismiss' }));
		expect(screen.queryByText('Job #70')).not.toBeInTheDocument();
		expect(screen.queryByText(/Applied to 2/)).not.toBeInTheDocument();
		expect(screen.queryByRole('status')).not.toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Apply Now' })).toBeEnabled();
	}, 10000);

	it('repeated status-unknown retries only re-read the same job and never re-post', async () => {
		api.status
			.mockRejectedValueOnce(new Error('status one'))
			.mockRejectedValueOnce(new Error('status two'))
			.mockResolvedValueOnce({ status: 'done', applied: 2, total: 2 });
		await renderPage();
		await confirmApplyAll();
		expect(await screen.findByText('Apply status unavailable', {}, { timeout: 3000 })).toBeInTheDocument();
		expect(screen.getByText('status one')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Retry status check' }));
		await waitFor(() => expect(api.status).toHaveBeenCalledTimes(2));
		expect(await screen.findByText('status two', {}, { timeout: 3000 })).toBeInTheDocument();
		expect(screen.getByText('Apply status unavailable')).toBeInTheDocument();
		expect(api.apply).toHaveBeenCalledTimes(1);
		await fireEvent.click(screen.getByRole('button', { name: 'Retry status check' }));
		expect(await screen.findByText(/Applied to 2/, {}, { timeout: 3000 })).toBeInTheDocument();
		expect(api.status).toHaveBeenCalledTimes(3);
		expect(api.status).toHaveBeenNthCalledWith(1, 42);
		expect(api.status).toHaveBeenNthCalledWith(2, 42);
		expect(api.status).toHaveBeenNthCalledWith(3, 42);
		expect(api.apply).toHaveBeenCalledTimes(1);
	}, 10000);

	it('blocks a synchronous double click on Confirm apply', async () => {
		const pending = deferred<{ jobId: number }>();
		api.apply.mockReturnValueOnce(pending.promise);
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'Apply Now' }));
		const confirm = await screen.findByRole('dialog', { name: 'Apply all email address policies' });
		const confirmButton = within(confirm).getByRole('button', { name: 'Confirm apply' });
		const first = fireEvent.click(confirmButton);
		const second = fireEvent.click(confirmButton);
		await Promise.all([first, second]);
		await waitFor(() => expect(api.apply).toHaveBeenCalledTimes(1));
		expect(api.apply).toHaveBeenCalledWith(undefined);
		pending.resolve({ jobId: 80 });
		expect(await screen.findByText('Job #80')).toBeInTheDocument();
		expect(await screen.findByText(/Applied to 2/, {}, { timeout: 3000 })).toBeInTheDocument();
		expect(api.apply).toHaveBeenCalledTimes(1);
	}, 10000);

	it('keeps a status-unknown apply panel locked when identity.write is lost so resubmission stays blocked', async () => {
		api.status.mockRejectedValueOnce(new Error('status endpoint down'));
		await renderPage();
		await confirmApplyAll();
		expect(await screen.findByText('Apply status unavailable', {}, { timeout: 3000 })).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Retry status check' })).toBeEnabled();
		expect(screen.queryByRole('button', { name: 'Dismiss' })).not.toBeInTheDocument();

		revoke();
		await waitFor(() => expect(screen.getByRole('button', { name: 'Retry status check' })).toBeDisabled());
		expect(screen.getByRole('button', { name: 'Apply Now' })).toBeDisabled();
		expect(screen.queryByRole('button', { name: 'Dismiss' })).not.toBeInTheDocument();
		expect(screen.getByText('Apply status unavailable')).toBeInTheDocument();
		expect(screen.getByText('Job #42')).toBeInTheDocument();
		expect(api.apply).toHaveBeenCalledTimes(1);
		expect(api.status).toHaveBeenCalledTimes(1);
	}, 10000);

	it.each([
		['unknown status', { status: 'mystery', applied: 1, total: 2 }],
		['missing status', { applied: 1, total: 2 }],
		['non-integer applied', { status: 'running', applied: '1', total: 2 }],
		['negative total', { status: 'queued', applied: 0, total: -1 }],
		['missing payload', null],
	])('fails closed to status unknown for %s payload and stops polling', async (_name, payload) => {
		await applyWithStatusPayload(payload);
	});

	it.each([
		['zero', { jobId: 0 }],
		['negative', { jobId: -5 }],
		['fractional', { jobId: 1.5 }],
		['unsafe integer', { jobId: Number.MAX_SAFE_INTEGER + 1 }],
	])('fails closed to statusUnknown for %s job id without polling', async (_label, response) => {
		api.apply.mockResolvedValueOnce(response);
		await renderPage();
		await confirmApplyAll();
		expect(await screen.findByRole('alert')).toHaveTextContent('Apply status unavailable');
		expect(screen.queryByRole('button', { name: 'Dismiss' })).not.toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Retry status check' })).toBeDisabled();
		expect(screen.getByRole('button', { name: 'Apply Now' })).toBeDisabled();
		expect(api.apply).toHaveBeenCalledTimes(1);
		expect(api.status).not.toHaveBeenCalled();
	});

	it('keeps polling queued, pending and running statuses until done', async () => {
		api.status
			.mockResolvedValueOnce({ status: 'queued', applied: 0, total: null, error: null })
			.mockResolvedValueOnce({ status: 'pending', applied: 0, total: 2, error: null })
			.mockResolvedValueOnce({ status: 'running', applied: 1, total: 2, error: null })
			.mockResolvedValueOnce({ status: 'done', applied: 2, total: 2, error: null });
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'Apply Now' }));
		const dialog = await screen.findByRole('dialog', { name: 'Apply all email address policies' });
		vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
		try {
			await fireEvent.click(within(dialog).getByRole('button', { name: 'Confirm apply' }));
			await flushPromises();
			for (let poll = 0; poll < 4; poll += 1) {
				await vi.advanceTimersByTimeAsync(1500);
				await flushPromises();
				expect(api.status).toHaveBeenCalledTimes(poll + 1);
			}
			await vi.advanceTimersByTimeAsync(10000);
			await flushPromises();
			expect(api.status).toHaveBeenCalledTimes(4);
		} finally {
			vi.useRealTimers();
		}
		expect(await screen.findByText(/Applied to 2/)).toBeInTheDocument();
	});

	it('blocks closing the editor while a save is pending', async () => {
		const pending = deferred<unknown>();
		api.update.mockReturnValueOnce(pending.promise);
		await renderPage();
		const dialog = await openEditor();
		await within(dialog).findByText('Matches 2 recipients');
		await fireEvent.input(within(dialog).getByLabelText('Name'), { target: { value: 'Engineering Updated' } });
		const save = within(dialog).getByRole('button', { name: 'Save' });
		await fireEvent.click(save);
		expect(api.update).toHaveBeenCalledTimes(1);
		expect(save).toBeDisabled();
		const cancel = within(dialog).getByRole('button', { name: 'Cancel' });
		expect(cancel).toBeDisabled();
		await fireEvent.click(cancel);
		await fireEvent.keyDown(document, { key: 'Escape' });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Close' }));
		expect(screen.queryByRole('dialog', { name: 'Unsaved changes' })).not.toBeInTheDocument();
		expect(screen.getByRole('dialog', { name: 'Edit Policy' })).toBeInTheDocument();

		pending.resolve(undefined);
		await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Edit Policy' })).not.toBeInTheDocument());
	});

	it('blocks closing the delete confirmation while deletion is pending', async () => {
		const pending = deferred<void>();
		api.remove.mockReturnValueOnce(pending.promise);
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'Delete Engineering' }));
		const dialog = await screen.findByRole('dialog', { name: /Delete this email address policy/ });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Delete' }));
		expect(api.remove).toHaveBeenCalledTimes(1);
		const cancel = within(dialog).getByRole('button', { name: 'Cancel' });
		expect(cancel).toBeDisabled();
		await fireEvent.click(cancel);
		await fireEvent.keyDown(document, { key: 'Escape' });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Close' }));
		expect(screen.getByRole('dialog', { name: /Delete this email address policy/ })).toBeInTheDocument();

		pending.resolve();
		await waitFor(() => expect(screen.queryByRole('dialog', { name: /Delete this email address policy/ })).not.toBeInTheDocument());
	});

	it('preserves a status-unknown apply lock and job ID across unmount and remount for the same account', async () => {
		api.status.mockRejectedValueOnce(new Error('status endpoint down'));
		const view = await renderPage();
		await confirmApplyAll();
		expect(await screen.findByText('Apply status unavailable', {}, { timeout: 3000 })).toBeInTheDocument();
		expect(screen.getByText('Job #42')).toBeInTheDocument();
		view.unmount();

		await renderPage();
		expect(await screen.findByText('Apply status unavailable')).toBeInTheDocument();
		expect(screen.getByText('Job #42')).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Apply Now' })).toBeDisabled();
		expect(screen.queryByRole('button', { name: 'Dismiss' })).not.toBeInTheDocument();
	}, 10000);

	it('refuses to open Apply All when retrying a failed single-policy apply whose policy was deleted', async () => {
		api.apply.mockResolvedValueOnce({ jobId: 91 });
		api.status.mockResolvedValueOnce({ status: 'failed', applied: 0, total: 1, error: 'single failed' });
		await renderPage();
		const dialog = await openEditor();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Apply Now' }));
		const confirm = await screen.findByRole('dialog', { name: 'Apply email address policy' });
		await fireEvent.click(within(confirm).getByRole('button', { name: 'Confirm apply' }));
		await fireEvent.keyDown(document, { key: 'Escape' });
		expect(await screen.findByText('Apply job failed', {}, { timeout: 3000 })).toBeInTheDocument();

		// Simulate policy deletion before Retry
		api.list.mockResolvedValueOnce([everyPolicy]);
		await fireEvent.click(screen.getByRole('button', { name: 'Delete Engineering' }));
		const del = await screen.findByRole('dialog', { name: /Delete this email address policy/ });
		await fireEvent.click(within(del).getByRole('button', { name: 'Delete' }));
		await waitFor(() => expect(screen.queryByText('Engineering')).not.toBeInTheDocument());

		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(screen.queryByRole('dialog', { name: 'Apply all email address policies' })).not.toBeInTheDocument();
		expect(await screen.findByText(/no longer available/i)).toBeInTheDocument();
		expect(api.apply).toHaveBeenCalledTimes(1);
	}, 10000);
});
