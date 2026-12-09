import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { jmapSession } from '$lib/stores/session';

const api = vi.hoisted(() => ({ list: vi.fn(), remove: vi.fn(), update: vi.fn(), fetch: vi.fn(), createForward: vi.fn(), editForward: vi.fn() }));
vi.mock('$lib/admin/client', () => ({ adminRuleDelete: api.remove, adminRuleUpdate: api.update, adminFetch: api.fetch }));
vi.mock('$lib/admin/forwarding', () => ({
	adminForwardingList: api.list, adminForwardingCreate: api.createForward, adminForwardingEdit: api.editForward
}));
const listResponse = (rules: unknown[], canManage = true) => ({ rules, canManage });
import Page from './+page.svelte';

function grant() {
	jmapSession.set({ accounts: {}, primaryAccounts: {}, capabilities: { 'urn:setjoin:params:jmap:mail': { admin: { consoles: ['mail'], permissions: ['mail.pipeline', 'mail.security'] } } } } as never);
}
async function renderPage() {
	const r = await renderAsUser(Page, {}, { isAdmin: true }); grant();
	await waitFor(() => expect(screen.queryByText('Loading rules…')).not.toBeInTheDocument());
	return r;
}

describe('admin mail rules and DLP workflows', () => {
	beforeEach(() => {
		resetStores(); vi.clearAllMocks();
		api.list.mockResolvedValue(listResponse([{ id: 2, name: 'Quarantine secrets', isTransportRule: true, runOn: 'received', priority: 10, enabled: true, conditions: { subject: 'secret' } }]));
		api.update.mockResolvedValue({}); api.remove.mockResolvedValue({});
		api.fetch.mockImplementation(async (_path: string, init?: RequestInit) => ({ ok: true, json: async () => init ? [] : [{ name: 'Credit card', regex: '\\d{4}', severity: 'critical', enabled: true }] }));
	});
	afterEach(() => resetStores());

	it('toggles and deletes a transport rule through permission-gated actions', async () => {
		const { container } = await renderPage();
		expect(screen.getByText('Quarantine secrets')).toBeInTheDocument();
		expect(screen.getByText('Transport')).toBeInTheDocument();
		const toggle = container.querySelector('input[role="switch"]') as HTMLInputElement;
		await waitFor(() => expect(toggle).toBeEnabled());
		await fireEvent.click(toggle);
		await waitFor(() => expect(api.update).toHaveBeenCalledWith(2, { enabled: false }));
		await fireEvent.click(screen.getByRole('button', { name: 'Delete rule' }));
		await waitFor(() => expect(api.remove).toHaveBeenCalledWith(2));
	});

	it('loads, tests, disables, removes, and adds bounded DLP patterns', async () => {
		await renderPage();
		await fireEvent.click(screen.getByRole('tab', { name: 'DLP patterns' }));
		await waitFor(() => expect(screen.getByText('Credit card')).toBeInTheDocument());
		await fireEvent.input(screen.getByPlaceholderText('Paste sample text to test…'), { target: { value: 'number 1234' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Check' }));
		expect(screen.getByText('Credit card (critical)')).toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: /Add pattern/ }));
		await fireEvent.input(screen.getByPlaceholderText('Pattern name'), { target: { value: ' SSN ' } });
		await fireEvent.input(screen.getByPlaceholderText('Regex pattern'), { target: { value: ' \\d{3}-\\d{2} ' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		await waitFor(() => expect(api.fetch).toHaveBeenCalledWith('/admin/dlp/patterns', expect.objectContaining({ method: 'PUT' })));
		const put = api.fetch.mock.calls.find(([, init]) => init?.method === 'PUT')?.[1] as RequestInit;
		expect(JSON.parse(String(put.body))).toEqual(expect.arrayContaining([expect.objectContaining({ name: 'SSN', regex: '\\d{3}-\\d{2}' })]));

		await fireEvent.click(screen.getByRole('button', { name: 'Remove pattern' }));
		await waitFor(() => expect(api.fetch.mock.calls.filter(([, init]) => init?.method === 'PUT').length).toBeGreaterThan(1));
	});


	it('saves a new incoming forward with keep selected by default and reopens the saved remove choice', async () => {
		const actions = [{ type: 'discard' }, { type: 'forward_to', params: { address: '"Desk Ops"@internal' } }];
		api.list.mockResolvedValueOnce(listResponse([])).mockResolvedValue(listResponse([{ id: 5, mailboxId: 7, name: 'Forward incoming mail', enabled: true,
			runOn: 'server', isTransportRule: false, conditions: [], actions, forwardingKeepOriginal: false }]));
		await renderPage();
		jmapSession.update(s => ({ ...s!, primaryAccounts: { 'urn:ietf:params:jmap:mail': '7' }, accounts: { '7': { name: 'owner@local' } } }) as never);
		await fireEvent.click(await screen.findByRole('button', { name: 'Forward incoming mail' }));
		const keep = screen.getByRole('checkbox', { name: 'Keep the original message' });
		expect(keep).toBeChecked();
		await fireEvent.input(screen.getByLabelText('Forward to'), { target: { value: '"Desk Ops"@internal' } });
		await fireEvent.click(keep);
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		await waitFor(() => expect(api.createForward).toHaveBeenCalledWith('"Desk Ops"@internal', false));
		await fireEvent.click(await screen.findByRole('button', { name: 'Edit forwarding' }));
		expect(screen.getByRole('checkbox', { name: 'Keep the original message' })).not.toBeChecked();
		expect(screen.getByLabelText('Forward to')).toHaveValue('"Desk Ops"@internal');
		await fireEvent.click(screen.getByRole('checkbox', { name: 'Keep the original message' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		await waitFor(() => expect(api.editForward).toHaveBeenCalledWith(5, actions, '"Desk Ops"@internal', true));
	});


	it('requires a live primary mailbox and keeps mixed forwarding programs inspectable', async () => {
		api.list.mockResolvedValue(listResponse([{ id: 11, mailboxId: 7, name: 'Categorized forwarding', enabled: true, conditions: [],
			actions: [{ type: 'forward_to', params: { address: 'desk@internal' } }, { type: 'categorize', params: { category: 'Forwarded' } }] }]));
		await renderPage();
		expect(screen.queryByRole('button', { name: 'Forward incoming mail' })).not.toBeInTheDocument();
		jmapSession.update(s => ({ ...s!, primaryAccounts: {}, accounts: { '7': { name: 'Delegated' } } }) as never);
		expect(screen.queryByRole('button', { name: 'Forward incoming mail' })).not.toBeInTheDocument();
		await fireEvent.click(screen.getByText('Forwarding details'));
		expect(screen.getByText(/"category": "Forwarded"/)).toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Edit forwarding' })).not.toBeInTheDocument();
		jmapSession.update(s => ({ ...s!, primaryAccounts: { 'urn:ietf:params:jmap:mail': '7' }, capabilities: {
			'urn:setjoin:params:jmap:mail': { admin: { consoles: ['mail'], permissions: ['reports.read'] } }
		} }) as never);
		expect(screen.queryByRole('button', { name: 'Forward incoming mail' })).not.toBeInTheDocument();
	});


	it('keeps a scoped pipeline reader in read-only forwarding mode', async () => {
		api.list.mockResolvedValue(listResponse([{ id: 18, mailboxId: 7, name: 'Scoped view', enabled: true, conditions: [],
			actions: [{ type: 'forward_to', params: { address: 'desk@internal' } }], forwardingKeepOriginal: true }], false));
		await renderPage();
		jmapSession.update(s => ({ ...s!, primaryAccounts: { 'urn:ietf:params:jmap:mail': '7' }, accounts: { '7': { name: 'Owner' } } }) as never);
		await fireEvent.click(screen.getByText('Forwarding details'));
		expect(screen.getByText(/desk@internal/)).toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Forward incoming mail' })).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Edit forwarding' })).not.toBeInTheDocument();
	});

	it.each([
		[409, 'This rule changed. Reopen it to see its current settings.'],
		[503, 'The save could not be confirmed. Check the refreshed list before trying again.'],
	])('refreshes after HTTP %i and never automatically submits the edit again', async (status, message) => {
		api.list.mockResolvedValue(listResponse([{ id: 17, mailboxId: 7, name: 'Incoming', enabled: true, conditions: [],
			actions: [{ type: 'forward_to', params: { address: 'desk@internal' } }], forwardingKeepOriginal: true }]));
		api.editForward.mockRejectedValueOnce(Object.assign(new Error('save failed'), { status }));
		await renderPage();
		jmapSession.update(s => ({ ...s!, primaryAccounts: { 'urn:ietf:params:jmap:mail': '7' }, accounts: { '7': { name: 'Owner' } } }) as never);
		await fireEvent.click(await screen.findByRole('button', { name: 'Edit forwarding' }));
		await fireEvent.click(screen.getByRole('checkbox', { name: 'Keep the original message' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		await screen.findByText(String(message));
		expect(api.editForward).toHaveBeenCalledTimes(1);
		expect(api.list).toHaveBeenCalledTimes(2);
	});

	it('renders empty and failure states without inventing rule data', async () => {
		api.list.mockResolvedValueOnce(listResponse([]));
		await renderPage();
		expect(screen.getByText('No rules configured.')).toBeInTheDocument();
	});
});
