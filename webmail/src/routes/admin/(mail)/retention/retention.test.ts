import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { tick } from 'svelte';
import { user } from '$lib/stores/auth';
import { jmapSession } from '$lib/stores/session';

const api = vi.hoisted(() => ({
	policies: vi.fn(), create: vi.fn(), update: vi.fn(), remove: vi.fn(),
	logs: vi.fn(), setLogs: vi.fn(), prune: vi.fn(), getConfig: vi.fn(), setConfig: vi.fn(),
}));
vi.mock('$lib/admin/client', () => ({
	adminRetentionPolicies: api.policies,
	adminRetentionCreate: api.create,
	adminRetentionUpdate: api.update,
	adminRetentionDelete: api.remove,
	adminLogRetention: api.logs,
	adminLogRetentionSet: api.setLogs,
	adminRetentionPrune: api.prune,
	adminConfigGet: api.getConfig,
	adminConfigSet: api.setConfig,
}));
import Page from './+page.svelte';

const policies = [
	{ id: 1, name: 'Finance', description: 'Seven years', retainDays: 2555, action: 'delete', isDefault: true, createdAt: '2026-09-08T00:00:00Z' },
	{ id: 2, name: 'Legal hold', retainDays: null, action: 'hold', isDefault: false, domainId: 8, createdAt: '2026-09-08T00:00:00Z' },
];
const originalLogs = { messageTraceDays: 30, mailboxAuditLogDays: 90, authEventDays: 30, webhookDeliveryDays: 61 };
const deletedKey = 'deleted_items_purge_days';
const spamKey = 'spam_purge_days';
const setting = (key: string, value: unknown) => ({ key, value, encrypted: false });
const denied = Object.assign(new Error('Request failed (400)'), { status: 400 });
const region = (name: string) => screen.getByRole('region', { name });
const inCard = (name: string) => within(region(name));
const action = (scope: HTMLElement, name: string | RegExp) => within(scope).getByRole('button', { name });
const row = (name: RegExp) => screen.getByRole('row', { name });

function grant(permissions = ['compliance.write', 'system.config']) {
	jmapSession.update((current) => current && ({
		...current, capabilities: { 'urn:setjoin:params:jmap:mail': { admin: { consoles: ['mail'], permissions } } }
	}));
}

async function renderPage(permissions?: string[]) {
	const view = await renderAsUser(Page, {}, { isAdmin: true, userId: 77 });
	grant(permissions);
	await screen.findByText('Finance');
	return view;
}

function delay() {
	let resolve!: (value: unknown) => void;
	let reject!: (error: Error) => void;
	const response = new Promise<unknown>((yes, no) => { resolve = yes; reject = no; });
	return { response, resolve, reject };
}

describe('admin retention workflows', () => {
	let saved: Record<string, unknown>;
	let logs: Record<string, number | null>;
	beforeEach(() => {
		resetStores();
		vi.resetAllMocks();
		saved = { [deletedKey]: 60, [spamKey]: '45' };
		logs = { ...originalLogs };
		api.policies.mockResolvedValue(policies);
		api.logs.mockImplementation(async () => ({ ...logs }));
		api.getConfig.mockImplementation(async (key: string) => setting(key, saved[key]));
		api.create.mockResolvedValue({ id: 3 });
		api.update.mockResolvedValue(undefined);
		api.remove.mockResolvedValue(undefined);
		api.setLogs.mockImplementation(async (value: typeof logs) => { logs = value; });
		api.setConfig.mockImplementation(async (key: string, value: string) => { saved[key] = value; });
		api.prune.mockResolvedValue([{ table: 'message_trace', deleted: 4 }, { table: 'auth_event_log', deleted: 0 }]);
	});
	afterEach(() => {
		cleanup();
		resetStores();
	});

	it('names the page and each retention section without empty headings', async () => {
		await renderPage();
		expect(screen.getByRole('heading', { level: 1, name: 'Retention' })).toBeVisible();
		for (const name of ['Log retention', 'Deleted items', 'Spam purge', 'Retention policies']) {
			expect(inCard(name).getByRole('heading', { level: 2, name })).toBeVisible();
		}
		expect(screen.queryByRole('heading', { name: '' })).toBeNull();
	});

	it.each([0, '0'])('distinguishes configured off (%s) from failed reads and valid numbers', async (zero) => {
		saved[deletedKey] = zero;
		await renderPage();
		expect(screen.getByLabelText('Auto-purge after (days)')).toHaveValue(0);
		expect(region('Deleted items')).toHaveTextContent(/auto-purge is off/i);
		expect(screen.getByLabelText('Spam auto-purge (days)')).toHaveValue(45);
		expect(screen.getByText('Forever')).toBeVisible();
		expect(screen.getAllByText('Default')).toHaveLength(2);
	});

	it.each([
		{ kind: 'failed', read: async () => { throw new Error('read failed'); } },
		{ kind: 'bad integer', read: async () => setting(deletedKey, '17abc') },
		{ kind: 'missing value', read: async () => setting(deletedKey, null) },
		{ kind: 'wrong setting', read: async () => setting(spamKey, 45) },
		{ kind: 'encrypted', read: async () => ({ ...setting(deletedKey, 12), encrypted: true }) }
	])('locks only the $kind setting and retries that exact read before enabling changes', async ({ read }) => {
		api.getConfig.mockImplementation(async (key: string) => key === deletedKey ? read() : setting(key, 45));
		await renderPage();
		const card = inCard('Deleted items');
		expect(card.getByRole('alert')).toHaveTextContent(/unknown/i);
		expect(card.getByRole('button', { name: 'Save' })).toBeDisabled();
		expect(region('Deleted items')).not.toHaveTextContent(/30 days/);
		expect(screen.getByLabelText('Spam auto-purge (days)')).toBeEnabled();
		api.getConfig.mockResolvedValueOnce(setting(deletedKey, '17'));
		await fireEvent.click(card.getByRole('button', { name: /retry/i }));
		await waitFor(() => expect(screen.getByLabelText('Auto-purge after (days)')).toHaveValue(17));
		expect(api.getConfig.mock.calls.map(([key]) => key).filter((key) => key === spamKey)).toHaveLength(1);
		expect(api.setConfig).not.toHaveBeenCalled();
	});

	it.each([
		{ card: 'Deleted items', key: deletedKey, value: '10', other: 'Spam purge', otherKey: spamKey },
		{ card: 'Spam purge', key: spamKey, value: '20', other: 'Deleted items', otherKey: deletedKey }
	])('saves and verifies only $card while the other draft stays untouched', async ({ card, key, value, other, otherKey }) => {
		await renderPage();
		expect(screen.getByLabelText('Auto-purge after (days)')).toHaveValue(60);
		expect(screen.getByLabelText('Spam auto-purge (days)')).toHaveValue(45);
		await fireEvent.input(screen.getByLabelText('Auto-purge after (days)'), { target: { value: '10' } });
		await fireEvent.input(screen.getByLabelText('Spam auto-purge (days)'), { target: { value: '20' } });
		await fireEvent.click(action(region(card), 'Save'));
		await waitFor(() => expect(inCard(card).getByRole('status')).toHaveTextContent(value + ' days'));
		expect(api.setConfig.mock.calls.map((entry) => entry.slice(0, 2))).toEqual([[key, value]]);
		expect(api.getConfig.mock.calls.map(([name]) => name).filter((name) => name === key)).toHaveLength(2);
		expect(api.getConfig.mock.calls.map(([name]) => name).filter((name) => name === otherKey)).toHaveLength(1);
		expect(region(other)).not.toHaveTextContent(/saved/i);
		expect(screen.getByLabelText('Auto-purge after (days)')).toHaveValue(10);
		expect(screen.getByLabelText('Spam auto-purge (days)')).toHaveValue(20);
	});

	it.each(['', '-1', '1.5', '1e2', '2147483648'])('does not coerce an invalid purge input "%s" to a real change', async (value) => {
		await renderPage();
		await fireEvent.input(screen.getByLabelText('Auto-purge after (days)'), { target: { value } });
		await fireEvent.click(action(region('Deleted items'), 'Save'));
		expect(inCard('Deleted items').getByRole('alert')).toHaveTextContent(/0.*2,147,483,647/);
		expect(api.setConfig).not.toHaveBeenCalled();
	});

	it('distinguishes failed continuation, conflicting readback and verified zero without sending again', async () => {
		await renderPage();
		await fireEvent.input(screen.getByLabelText('Spam auto-purge (days)'), { target: { value: '0' } });
		api.getConfig.mockRejectedValueOnce(new Error('unavailable')).mockResolvedValueOnce(setting(spamKey, '9'));
		await fireEvent.click(action(region('Spam purge'), 'Save'));
		const card = inCard('Spam purge');
		expect(await card.findByRole('alert')).toHaveTextContent(/verify/i);
		await fireEvent.click(card.getByRole('button', { name: /check again/i }));
		await waitFor(() => expect(card.getByRole('alert')).toHaveTextContent(/does not match/i));
		await fireEvent.click(card.getByRole('button', { name: /check again/i }));
		await waitFor(() => expect(card.getByRole('status')).toHaveTextContent(/auto-purge is off/i));
		expect(api.setConfig).toHaveBeenCalledTimes(1);
	});

	it('preserves a hidden webhook value and empty log fields when writing the whole record', async () => {
		logs.authEventDays = null;
		await renderPage();
		expect(screen.getByLabelText('Auth event log (days)')).toHaveValue(null);
		await fireEvent.input(screen.getByLabelText('Message trace (days)'), { target: { value: '14' } });
		await fireEvent.input(screen.getByLabelText('Mailbox audit log (days)'), { target: { value: '' } });
		await fireEvent.click(action(region('Log retention'), 'Save log settings'));
		await waitFor(() => expect(api.setLogs).toHaveBeenCalledTimes(1));
		expect(api.setLogs.mock.calls[0][0]).toEqual({
			messageTraceDays: 14, mailboxAuditLogDays: null, authEventDays: null, webhookDeliveryDays: 61
		});
		const status = await inCard('Log retention').findByRole('status');
		expect(status).toHaveTextContent('14 days');
		expect(status).toHaveTextContent(/forever/i);
		expect(api.getConfig).toHaveBeenCalledTimes(2);
	});

	it('never silently replaces a changed webhook value', async () => {
		await renderPage();
		await fireEvent.input(screen.getByLabelText('Message trace (days)'), { target: { value: '14' } });
		logs.webhookDeliveryDays = 72;
		await fireEvent.click(action(region('Log retention'), 'Save log settings'));
		expect(await inCard('Log retention').findByRole('alert')).toHaveTextContent(/changed/i);
		expect(api.setLogs).not.toHaveBeenCalled();
		expect(screen.getByLabelText('Message trace (days)')).toHaveValue(14);
	});

	it('keeps policy list failures separate from log changes and retains a refused log draft', async () => {
		api.policies.mockRejectedValueOnce(new Error('retention unavailable'));
		api.setLogs.mockRejectedValueOnce(denied);
		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		expect(await inCard('Retention policies').findByRole('alert')).toBeVisible();
		await fireEvent.input(screen.getByLabelText('Message trace (days)'), { target: { value: '14' } });
		await fireEvent.click(action(region('Log retention'), 'Save log settings'));
		expect(await inCard('Log retention').findByRole('alert')).toBeVisible();
		expect(screen.getByLabelText('Message trace (days)')).toHaveValue(14);
		expect(inCard('Retention policies').getByRole('alert')).toBeVisible();
	});

	it('creates from a template and verifies an existing permanent policy edit against the same scope', async () => {
		await renderPage();
		const template = screen.getByRole('combobox', { name: 'Retention template' });
		await fireEvent.change(template, { target: { value: 'HR 1-Year' } });
		expect(template).toHaveAccessibleName('Retention template');
		let dialog = screen.getByRole('dialog');
		expect(within(dialog).getByLabelText('Name')).toHaveValue('HR 1-Year');
		api.policies.mockResolvedValueOnce([...policies, {
			id: 3, name: 'HR 1-Year', retainDays: 365, action: 'delete', isDefault: false,
			description: 'Employment records — 1 year.', createdAt: '2026-09-09T00:00:00Z'
		}]);
		await fireEvent.click(action(dialog, 'Save'));
		await waitFor(() => expect(api.create).toHaveBeenCalledTimes(1));
		expect(api.create.mock.calls[0][0]).toMatchObject({ name: 'HR 1-Year', retainDays: 365 });
		await waitFor(() => expect(inCard('Retention policies').getByRole('status')).toHaveTextContent(/HR 1-Year.*365 days/i));
		await fireEvent.click(action(row(/Legal hold/), 'Edit'));
		dialog = screen.getByRole('dialog');
		expect(within(dialog).getByLabelText('Keep forever')).toBeChecked();
		await fireEvent.input(within(dialog).getByLabelText('Description'), { target: { value: 'Preserve' } });
		api.policies.mockResolvedValueOnce([policies[0], { ...policies[1], description: 'Preserve' }]);
		await fireEvent.click(action(dialog, 'Save'));
		await waitFor(() => expect(api.update).toHaveBeenCalledTimes(1));
		expect(api.update.mock.calls[0][0]).toBe(2);
		expect(api.update.mock.calls[0][1]).toMatchObject({ retainDays: null, description: 'Preserve', domainId: 8 });
		await waitFor(() => expect(inCard('Retention policies').getByRole('status')).toHaveTextContent(/Legal hold.*Forever.*8/i));
	});

	it('keeps name and finite-day feedback beside the fields and permits a corrected permanent create', async () => {
		await renderPage();
		await fireEvent.click(action(document.body, 'New policy'));
		const dialog = screen.getByRole('dialog');
		const name = within(dialog).getByLabelText('Name');
		await fireEvent.input(name, { target: { value: '   ' } });
		await fireEvent.click(action(dialog, 'Save'));
		expect(within(dialog).getByText('Name is required')).toBeVisible();
		expect(name).toHaveFocus();
		await fireEvent.input(name, { target: { value: 'Archive all' } });
		const duration = within(dialog).getByLabelText('Retention (days)');
		for (const value of ['0', '', '1.5', '-2', '1e4', '2147483648']) {
			await fireEvent.input(duration, { target: { value } });
			await fireEvent.click(action(dialog, 'Save'));
			expect(dialog).toHaveTextContent(/Retention days.*1.*2,147,483,647/i);
			expect(duration).toHaveAttribute('aria-invalid', 'true');
			expect(api.create).not.toHaveBeenCalled();
		}
		await fireEvent.click(within(dialog).getByLabelText('Keep forever'));
		expect(duration).toBeDisabled();
		api.policies.mockResolvedValueOnce([...policies, {
			id: 3, name: 'Archive all', retainDays: null, action: 'delete', isDefault: false, createdAt: '2026-09-09T00:00:00Z'
		}]);
		await fireEvent.click(action(dialog, 'Save'));
		await waitFor(() => expect(api.create).toHaveBeenCalledTimes(1));
		expect(api.create.mock.calls[0][0]).toMatchObject({ name: 'Archive all', retainDays: null });
		expect(await inCard('Retention policies').findByRole('status')).toHaveTextContent(/Archive all.*Forever.*Global/i);
	});

	it('explains unsupported finite-to-permanent changes without deleting or re-creating the policy', async () => {
		await renderPage();
		await fireEvent.click(action(row(/Finance/), 'Edit'));
		const dialog = screen.getByRole('dialog');
		await fireEvent.click(within(dialog).getByLabelText('Keep forever'));
		await fireEvent.click(action(dialog, 'Save'));
		expect(dialog).toHaveTextContent(/cannot.*forever/i);
		expect(api.update).not.toHaveBeenCalled();
		expect(api.create).not.toHaveBeenCalled();
		expect(api.remove).not.toHaveBeenCalled();
	});

	it('blocks clearing a domain, then accepts a valid permanent-to-finite edit for the original domain', async () => {
		await renderPage();
		await fireEvent.click(action(row(/Legal hold/), 'Edit'));
		const dialog = screen.getByRole('dialog');
		const field = within(dialog).getByLabelText('Domain ID (optional)');
		await fireEvent.input(field, { target: { value: '' } });
		await fireEvent.click(action(dialog, 'Save'));
		expect(dialog).toHaveTextContent(/cannot.*global/i);
		expect(api.update).not.toHaveBeenCalled();
		await fireEvent.input(field, { target: { value: '8' } });
		await fireEvent.click(within(dialog).getByLabelText('Keep forever'));
		await fireEvent.input(within(dialog).getByLabelText('Retention (days)'), { target: { value: '35' } });
		api.policies.mockResolvedValueOnce([policies[0], { ...policies[1], retainDays: 35 }]);
		await fireEvent.click(action(dialog, 'Save'));
		await waitFor(() => expect(api.update).toHaveBeenCalledTimes(1));
		expect(api.update.mock.calls[0][1]).toMatchObject({ domainId: 8, retainDays: 35 });
		expect(await inCard('Retention policies').findByRole('status')).toHaveTextContent(/Legal hold.*35 days.*8/i);
	});

	it('never reports an unverified creation as confirmed and retries only the read', async () => {
		await renderPage();
		await fireEvent.change(screen.getByRole('combobox', { name: 'Retention template' }), { target: { value: 'HR 1-Year' } });
		const dialog = screen.getByRole('dialog');
		await fireEvent.click(action(dialog, 'Save'));
		const area = inCard('Retention policies');
		expect(await area.findByRole('alert')).toHaveTextContent(/verify|match/i);
		await fireEvent.click(area.getByRole('button', { name: /check again/i }));
		await waitFor(() => expect(api.policies).toHaveBeenCalledTimes(3));
		expect(api.create).toHaveBeenCalledTimes(1);
	});

	it.each([
		{ word: 'PRUNE', confirm: 'Run prune', trigger: 'Run prune now' },
		{ word: 'DELETE', confirm: 'Delete policy', trigger: 'Delete' }
	])('requires typed $word and serializes clicks and Enter through failure and retry', async ({ word, confirm, trigger }) => {
		await renderPage();
		const pruning = word === 'PRUNE';
		const operation = pruning ? api.prune : api.remove;
		const pending = delay();
		operation.mockReturnValueOnce(pending.response);
		await fireEvent.click(action(pruning ? document.body : row(/Finance/), trigger));
		const dialog = screen.getByRole('dialog');
		const submit = action(dialog, confirm);
		expect(submit).toBeDisabled();
		const input = within(dialog).getByLabelText('Type ' + word + ' to confirm');
		await fireEvent.input(input, { target: { value: word } });
		await fireEvent.keyDown(input, { key: 'Enter' });
		await fireEvent.keyDown(input, { key: 'Enter' });
		await fireEvent.click(submit);
		await fireEvent.keyDown(dialog, { key: 'Escape' });
		expect(screen.getByRole('dialog')).toBeVisible();
		expect(submit).toBeDisabled();
		expect(operation).toHaveBeenCalledTimes(1);
		pending.reject(denied);
		await within(dialog).findByRole('alert');
		expect(submit).toBeEnabled();
		if (!pruning) {
			expect(dialog).toHaveTextContent('Finance');
			api.policies.mockResolvedValueOnce([policies[1]]);
		}
		await fireEvent.click(submit);
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		expect(operation).toHaveBeenCalledTimes(2);
		if (pruning) {
			expect(await screen.findByText('message_trace: 4 rows deleted')).toBeVisible();
			expect(screen.getByText('auth_event_log: 0 rows deleted')).toBeVisible();
		} else {
			expect(api.remove.mock.calls.map(([id]) => id)).toEqual([1, 1]);
			expect(screen.queryByRole('row', { name: /Finance/ })).toBeNull();
		}
	});

	it('keeps destructive cancellation available after refusal and sends no additional request', async () => {
		await renderPage();
		api.remove.mockRejectedValueOnce(denied);
		await fireEvent.click(action(row(/Finance/), 'Delete'));
		const dialog = screen.getByRole('dialog');
		await fireEvent.input(within(dialog).getByLabelText('Type DELETE to confirm'), { target: { value: 'DELETE' } });
		await fireEvent.click(action(dialog, 'Delete policy'));
		await within(dialog).findByRole('alert');
		await fireEvent.click(action(dialog, 'Cancel'));
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(api.remove).toHaveBeenCalledTimes(1);
		expect(row(/Finance/)).toBeVisible();
	});

	it('never reuses prune results or offers blind replay when the next receipt is invalid', async () => {
		await renderPage();
		api.prune.mockResolvedValueOnce([{ table: 'message_trace', deleted: 5 }])
			.mockResolvedValueOnce([{ table: 'message_trace', deleted: -1 }]);
		for (const attempt of [1, 2]) {
			await fireEvent.click(action(document.body, 'Run prune now'));
			const dialog = screen.getByRole('dialog');
			await fireEvent.input(within(dialog).getByLabelText('Type PRUNE to confirm'), { target: { value: 'PRUNE' } });
			await fireEvent.click(action(dialog, 'Run prune'));
			await waitFor(() => expect(api.prune).toHaveBeenCalledTimes(attempt));
			if (attempt === 1) expect(await screen.findByText('message_trace: 5 rows deleted')).toBeVisible();
		}
		expect(await screen.findByRole('alert')).toHaveTextContent(/unconfirmed/i);
		expect(screen.queryByText('message_trace: 5 rows deleted')).toBeNull();
		expect(api.prune).toHaveBeenCalledTimes(2);
	});

	it('uses separate compliance and system configuration grants and blocks stale confirmation', async () => {
		await renderPage(['system.config']);
		expect(action(document.body, 'New policy')).toBeDisabled();
		expect(action(document.body, 'Run prune now')).toBeDisabled();
		expect(action(row(/Finance/), 'Delete')).toBeDisabled();
		expect(screen.getByLabelText('Auto-purge after (days)')).toBeEnabled();
		grant(['compliance.write']);
		await tick();
		expect(action(region('Deleted items'), 'Save')).toBeDisabled();
		expect(action(region('Spam purge'), 'Save')).toBeDisabled();
		await fireEvent.click(action(row(/Finance/), 'Delete'));
		const dialog = screen.getByRole('dialog');
		await fireEvent.input(within(dialog).getByLabelText('Type DELETE to confirm'), { target: { value: 'DELETE' } });
		const stale = action(dialog, 'Delete policy');
		grant([]);
		await tick();
		await fireEvent.click(stale);
		expect(api.remove).not.toHaveBeenCalled();
	});

	it('does not carry a late log receipt or readback to another user', async () => {
		await renderPage();
		const pending = delay();
		api.setLogs.mockReturnValueOnce(pending.response);
		await fireEvent.input(screen.getByLabelText('Message trace (days)'), { target: { value: '14' } });
		await fireEvent.click(action(region('Log retention'), 'Save log settings'));
		await waitFor(() => expect(api.setLogs).toHaveBeenCalledTimes(1));
		const before = api.logs.mock.calls.length;
		user.set(null);
		jmapSession.set(null);
		pending.resolve(undefined);
		await tick();
		await tick();
		expect(api.logs).toHaveBeenCalledTimes(before);
		expect(document.body.textContent).not.toContain('Finance');
		expect(document.body.textContent).not.toContain('14 days');
	});

	it('withdraws a private draft and the whole console when mail access is revoked', async () => {
		await renderPage();
		await fireEvent.click(action(row(/Finance/), 'Edit'));
		await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'Unsaved sensitive name' } });
		jmapSession.update((session) => session && ({ ...session, capabilities: {} }));
		await tick();
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.queryByDisplayValue('Unsaved sensitive name')).toBeNull();
		expect(screen.queryByRole('region', { name: 'Retention policies' })).toBeNull();
		expect(screen.queryByRole('combobox', { name: 'Retention template' })).toBeNull();
		expect(api.update).not.toHaveBeenCalled();
	});
});
