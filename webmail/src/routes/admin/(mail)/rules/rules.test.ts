import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { tick } from 'svelte';
import { fireEvent, screen, waitFor, within } from '@testing-library/svelte/svelte5';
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
		api.list.mockReset();
		api.fetch.mockReset();
		api.list.mockResolvedValue(listResponse([{ id: 2, name: 'Quarantine secrets', isTransportRule: true, runOn: 'server', priority: 10, enabled: true, conditions: { subject: 'secret' } }]));
		api.update.mockResolvedValue({}); api.remove.mockResolvedValue({});
		api.fetch.mockImplementation(async (_path: string, init?: RequestInit) => ({ ok: true, json: async () => init ? [] : [{ name: 'Credit card', regex: '\\d{4}', severity: 'critical', enabled: true }] }));
	});
	afterEach(() => { vi.unstubAllGlobals(); resetStores(); });

	it('previews a new transport draft and clears the results when the candidate changes', async () => {
		const fetch = vi.fn().mockResolvedValue(Response.json({
			totalScanned: 42, matchCount: 3, hurtCount: 1,
			hurtBreakdown: { replied: 1, marked: 0, trusted: 0, rescued: 0 },
			sampleMatches: [{ messageId: 8, fromAddr: 'qa@example.test', subject: 'Announcement', receivedAt: '2026-12-01T14:20:00Z' }],
			hurtMatches: []
		}));
		vi.stubGlobal('fetch', fetch);
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'New transport rule' }));
		await fireEvent.input(screen.getByLabelText('Rule name'), { target: { value: 'Sort notices' } });
		const value = screen.getByLabelText('Match text');
		await fireEvent.input(value, { target: { value: 'Announcement' } });
		await fireEvent.change(screen.getByLabelText('Rule action'), { target: { value: 'archive' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Preview matches' }));
		expect(await screen.findByText('3 of 42 messages matched')).toBeInTheDocument();
		expect(screen.getByText('1 HURT collision')).toBeInTheDocument();
		expect(screen.getByText('Announcement')).toBeInTheDocument();
		expect(fetch).toHaveBeenCalledTimes(1);
		const [url, options] = fetch.mock.calls[0];
		expect(url).toBe('/api/admin/rules/replay');
		expect(JSON.parse(options.body)).toEqual({
			conditions: [{ field: 'subject', op: 'contains', value: 'Announcement' }],
			actions: [{ type: 'archive' }]
		});
		await fireEvent.input(value, { target: { value: 'Updated' } });
		expect(screen.queryByText('Announcement')).not.toBeInTheDocument();
		expect(api.update).not.toHaveBeenCalled();
	});

	it('preserves a nested transport program and permits an explicit save after a warning', async () => {
		const conditions = { operator: 'NOT', conditions: [{ field: 'subject', op: 'equals', value: 'Receipts' }] };
		api.list.mockResolvedValue(listResponse([{
			id: 9, name: 'Mail handling', isTransportRule: true, runOn: 'server', priority: 17, enabled: true,
			conditions, actions: [{ type: 'delete' }]
		}]));
		const fetch = vi.fn().mockResolvedValue(Response.json({
			totalScanned: 10, matchCount: 8, hurtCount: 2, sampleMatches: [], hurtMatches: [],
			hurtBreakdown: { replied: 2, marked: 1, trusted: 0, rescued: 0 }
		}));
		vi.stubGlobal('fetch', fetch);
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'Edit transport rule' }));
		const input = screen.getByLabelText('Conditions (JSON)');
		expect(JSON.parse((input as HTMLTextAreaElement).value)).toEqual(conditions);
		const changed = { ...conditions, conditions: [{ ...conditions.conditions[0], value: 'Invoices' }] };
		await fireEvent.input(input, { target: { value: JSON.stringify(changed) } });
		await fireEvent.click(screen.getByRole('button', { name: 'Preview matches' }));
		expect(await screen.findByText('2 HURT collisions')).toBeInTheDocument();
		expect(JSON.parse(fetch.mock.calls[0][1].body).conditions).toEqual(changed);
		expect(api.update).not.toHaveBeenCalled();
		await fireEvent.click(screen.getByRole('button', { name: 'Save rule' }));
		await waitFor(() => expect(api.update).toHaveBeenCalledWith(9, {
			name: 'Mail handling', conditions: changed, actions: [{ type: 'delete' }]
		}));
	});

	it('previews an edited DLP policy as counts only and clears it on errors and tab changes', async () => {
		const fetch = vi.fn()
			.mockResolvedValueOnce(Response.json({
				totalScanned: 50, matchCount: 6, hurtCount: 1,
				hurtBreakdown: { replied: 0, marked: 1, trusted: 0, rescued: 0 },
				reasons: [{ reasonKind: 'attachment_type', matchCount: 6, hurtCount: 1 }]
			}))
			.mockResolvedValueOnce(Response.json({ status: 400, detail: 'private filename' }, { status: 400 }));
		vi.stubGlobal('fetch', fetch);
		await renderPage();
		await fireEvent.click(screen.getByRole('tab', { name: 'DLP patterns' }));
		await fireEvent.click(await screen.findByRole('button', { name: 'Edit pattern' }));
		const regex = screen.getByLabelText('Regex pattern');
		expect(regex).toHaveValue('\\d{4}');
		await fireEvent.input(regex, { target: { value: 'invoice' } });
		await fireEvent.input(screen.getByLabelText('Keywords'), { target: { value: 'one, two' } });
		await fireEvent.input(screen.getByLabelText('Minimum confidence (%)'), { target: { value: '80' } });
		await fireEvent.input(screen.getByLabelText('Blocked file extensions'), { target: { value: '.bat, exe' } });
		await fireEvent.input(screen.getByLabelText('Maximum attachment size (bytes)'), { target: { value: '4096' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Preview matches' }));
		expect(await screen.findByText('6 of 50 messages matched')).toBeInTheDocument();
		expect(screen.getByText('Attachment type')).toBeInTheDocument();
		const [url, options] = fetch.mock.calls[0];
		expect(url).toBe('/api/admin/dlp/replay');
		expect(JSON.parse(options.body)).toEqual({
			regexPatterns: ['invoice'], keywords: ['one', 'two'], minConfidence: 0.8,
			blockedFileTypes: ['bat', 'exe'], maxAttachmentSize: 4096, action: 'block'
		});
		expect(api.fetch.mock.calls.some(([, init]) => init?.method === 'PUT')).toBe(false);
		await fireEvent.click(screen.getByRole('button', { name: 'Preview matches' }));
		expect(await screen.findByRole('alert')).toHaveTextContent('Preview unavailable');
		expect(screen.queryByText('6 of 50 messages matched')).not.toBeInTheDocument();
		expect(screen.queryByText('private filename')).not.toBeInTheDocument();
		await fireEvent.click(screen.getByRole('tab', { name: 'Mail rules' }));
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
	});

	it('aborts in-flight previews on edits and dismissals, even if responses arrive late', async () => {
		let finish!: (response: Response) => void;
		const fetch = vi.fn().mockImplementation(() => new Promise<Response>(resolve => (finish = resolve)));
		vi.stubGlobal('fetch', fetch);
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'New transport rule' }));
		const input = screen.getByLabelText('Match text');
		await fireEvent.input(input, { target: { value: 'first draft' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Preview matches' }));
		await waitFor(() => expect(fetch).toHaveBeenCalledTimes(1));
		const first = fetch.mock.calls[0][1].signal as AbortSignal;
		expect(first.aborted).toBe(false);
		await fireEvent.input(input, { target: { value: 'second draft' } });
		expect(first.aborted).toBe(true);
		finish(Response.json({
			totalScanned: 1, matchCount: 1, hurtCount: 0, sampleMatches: [], hurtMatches: [],
			hurtBreakdown: { replied: 0, marked: 0, trusted: 0, rescued: 0 }
		}));
		await fireEvent.click(screen.getByRole('button', { name: 'Preview matches' }));
		await waitFor(() => expect(fetch).toHaveBeenCalledTimes(2));
		expect(screen.queryByText('1 of 1 messages matched')).not.toBeInTheDocument();
		await fireEvent.click(screen.getByRole('tab', { name: 'DLP patterns' }));
		expect(fetch.mock.calls[1][1].signal.aborted).toBe(true);
		finish(Response.json({ status: 400, detail: 'old draft' }, { status: 400 }));
		await fireEvent.click(screen.getByRole('tab', { name: 'Mail rules' }));
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
	});

	it('previews a custom transport action before the rule has an ID', async () => {
		const fetch = vi.fn().mockResolvedValue(Response.json({
			totalScanned: 5, matchCount: 5, hurtCount: 0, sampleMatches: [], hurtMatches: [],
			hurtBreakdown: { replied: 0, marked: 0, trusted: 0, rescued: 0 }
		}));
		vi.stubGlobal('fetch', fetch);
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'New transport rule' }));
		await fireEvent.input(screen.getByLabelText('Match text'), { target: { value: 'Existing match' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Edit as JSON' }));
		const conditions = [{ field: 'subject', op: 'contains', value: 'Existing match' }];
		expect(JSON.parse((screen.getByLabelText('Conditions (JSON)') as HTMLTextAreaElement).value)).toEqual(conditions);
		const actions = [{ type: 'append_footer', params: { text: 'Notice' } }];
		await fireEvent.input(screen.getByLabelText('Actions (JSON)'), { target: { value: JSON.stringify(actions) } });
		await fireEvent.click(screen.getByRole('button', { name: 'Preview matches' }));
		expect(await screen.findByText('5 of 5 messages matched')).toBeInTheDocument();
		expect(JSON.parse(fetch.mock.calls[0][1].body)).toEqual({ conditions, actions });
	});

	it('toggles and deletes a transport rule through permission-gated actions', async () => {
		const { container } = await renderPage();
		expect(screen.getByText('Quarantine secrets')).toBeInTheDocument();
		expect(screen.getByText('Transport')).toBeInTheDocument();
		const toggle = container.querySelector('input[role="switch"]') as HTMLInputElement;
		await waitFor(() => expect(toggle).toBeEnabled());
		await fireEvent.click(toggle);
		await waitFor(() => expect(api.update).toHaveBeenCalledWith(2, { enabled: false }));
		await fireEvent.click(screen.getByRole('button', { name: 'Delete rule' }));
		await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Delete' }));
		await waitFor(() => expect(api.remove).toHaveBeenCalledWith(2));
	});

	it('requires a successful read and fresh confirmation after a 503 rule delete', async () => {
		await renderPage();
		api.remove.mockRejectedValueOnce(Object.assign(new Error('Unavailable'), { status: 503 }));
		api.list.mockRejectedValueOnce(new Error('Read failed'));
		await fireEvent.click(screen.getByRole('button', { name: 'Delete rule' }));
		await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Delete' }));

		const retry = await screen.findByRole('button', { name: 'Retry' });
		expect(screen.queryByRole('button', { name: 'Delete rule' })).toBeNull();
		expect(api.list).toHaveBeenCalledTimes(2);
		await fireEvent.click(retry);
		await fireEvent.click(await screen.findByRole('button', { name: 'Delete rule' }));
		expect(api.list).toHaveBeenCalledTimes(3);
		expect(api.remove).toHaveBeenCalledTimes(1);
		await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Delete' }));
		expect(api.remove).toHaveBeenCalledTimes(2);
	});

	it('requires a successful pattern load before replacing the list, including after a failed refresh', async () => {
		api.fetch.mockRejectedValueOnce(new Error('Offline'));
		await renderPage();
		await fireEvent.click(screen.getByRole('tab', { name: 'DLP patterns' }));
		expect(await screen.findByRole('alert')).toBeInTheDocument();
		const add = screen.getByRole('button', { name: /Add pattern/ });
		expect(add).toBeDisabled();
		expect(screen.queryByText('No DLP patterns configured.')).not.toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		await fireEvent.click(await screen.findByRole('button', { name: 'Edit pattern' }));
		await fireEvent.input(screen.getByLabelText('Pattern name'), { target: { value: 'Updated card' } });
		api.fetch.mockResolvedValueOnce(new Response(null, { status: 204 }))
			.mockRejectedValueOnce(new Error('Offline after update'));
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		await waitFor(() => expect(screen.queryByLabelText('Pattern name')).not.toBeInTheDocument());
		expect(screen.getByRole('button', { name: 'Retry' })).toBeEnabled();
		expect(add).toBeDisabled();
		expect(screen.queryByRole('button', { name: 'Remove pattern' })).not.toBeInTheDocument();
		expect(api.fetch.mock.calls.filter(([, init]) => init?.method === 'PUT')).toHaveLength(1);
	});

	it.each([
		['non-success status', () => Response.json([], { status: 503 })],
		['incomplete item', () => Response.json([{ name: 'Partial' }])]
	] as const)('blocks a full replacement after a pattern response with %s', async (_, response) => {
		api.fetch.mockResolvedValueOnce(response());
		await renderPage();
		await fireEvent.click(screen.getByRole('tab', { name: 'DLP patterns' }));
		expect(await screen.findByRole('alert')).toBeInTheDocument();
		expect(screen.getByRole('button', { name: /Add pattern/ })).toBeDisabled();
		expect(api.fetch).toHaveBeenCalledTimes(1);
	});

	it.each(['lost response', 'HTTP 408'])('keeps the draft and prevents a second write after a %s', async (failure) => {
		await renderPage();
		await fireEvent.click(screen.getByRole('tab', { name: 'DLP patterns' }));
		await fireEvent.click(await screen.findByRole('button', { name: 'Edit pattern' }));
		await fireEvent.input(screen.getByLabelText('Pattern name'), { target: { value: 'New name' } });
		if (failure === 'HTTP 408') api.fetch.mockResolvedValueOnce(new Response(null, { status: 408 }));
		else api.fetch.mockRejectedValueOnce(new Error('Interrupted'));
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		expect(await screen.findByRole('alert')).toHaveTextContent('Couldn’t confirm');
		expect(screen.getByLabelText('Pattern name')).toHaveValue('New name');
		expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();
		expect(screen.getByRole('button', { name: 'Retry' })).toBeDisabled();
		await fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByText('Credit card')).toBeInTheDocument();
		expect(api.fetch.mock.calls.filter(([, init]) => init?.method === 'PUT')).toHaveLength(1);
	});

	it('serializes DLP list replacements through the confirming refresh', async () => {
		let finishSave!: (response: Response) => void;
		let finishRefresh!: (response: Response) => void;
		const rows = ['First', 'Second'].map(name => ({ name, regex: name, severity: 'high', enabled: true }));
		api.fetch.mockResolvedValueOnce(Response.json(rows))
			.mockImplementationOnce(() => new Promise<Response>(resolve => { finishSave = resolve; }))
			.mockImplementationOnce(() => new Promise<Response>(resolve => { finishRefresh = resolve; }));
		await renderPage();
		await fireEvent.click(screen.getByRole('tab', { name: 'DLP patterns' }));
		await fireEvent.click((await screen.findAllByRole('button', { name: 'Edit pattern' }))[0]);
		await fireEvent.input(screen.getByLabelText('Pattern name'), { target: { value: 'Updated' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		expect(screen.getByRole('button', { name: /Add pattern/ })).toBeDisabled();
		expect(screen.getByLabelText('Pattern name')).toBeDisabled();
		for (const edit of screen.queryAllByRole('button', { name: 'Edit pattern' })) expect(edit).toBeDisabled();
		expect(JSON.parse(api.fetch.mock.calls[1][1].body)).toEqual([{ ...rows[0], name: 'Updated' }, rows[1]]);
		finishSave(new Response(null, { status: 204 }));
		await waitFor(() => expect(api.fetch).toHaveBeenCalledTimes(3));
		expect(screen.getByRole('button', { name: /Add pattern/ })).toBeDisabled();
		finishRefresh(Response.json([{ ...rows[0], name: 'Updated' }, rows[1]]));
		expect(await screen.findByText('Updated')).toBeInTheDocument();
		await waitFor(() => expect(screen.getByRole('button', { name: /Add pattern/ })).toBeEnabled());
		await fireEvent.click(screen.getAllByRole('button', { name: 'Edit pattern' })[1]);
		expect(screen.getByLabelText('Pattern name')).toHaveValue('Second');
		expect(api.fetch).toHaveBeenCalledTimes(3);
	});

	it('keeps significant regex whitespace in a pattern preview and a name-only update', async () => {
		const pattern = { name: 'Key', regex: ' token ', severity: 'high', enabled: true };
		api.fetch.mockResolvedValueOnce(Response.json([pattern]));
		const preview = vi.fn().mockResolvedValue(Response.json({
			totalScanned: 1, matchCount: 0, hurtCount: 0, reasons: [],
			hurtBreakdown: { replied: 0, marked: 0, trusted: 0, rescued: 0 }
		}));
		vi.stubGlobal('fetch', preview);
		await renderPage();
		await fireEvent.click(screen.getByRole('tab', { name: 'DLP patterns' }));
		await fireEvent.click(await screen.findByRole('button', { name: 'Edit pattern' }));
		await fireEvent.input(screen.getByLabelText('Pattern name'), { target: { value: 'Renamed key' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Preview matches' }));
		await waitFor(() => expect(preview).toHaveBeenCalledTimes(1));
		expect(JSON.parse(preview.mock.calls[0][1].body).regexPatterns).toEqual([' token ']);
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		await waitFor(() => expect(api.fetch).toHaveBeenCalledTimes(3));
		expect(JSON.parse(api.fetch.mock.calls[1][1].body)).toEqual([{ ...pattern, name: 'Renamed key' }]);
	});

	it('does not carry an edit index over to a different list when switching tabs', async () => {
		await renderPage();
		await fireEvent.click(screen.getByRole('tab', { name: 'DLP patterns' }));
		await fireEvent.click(await screen.findByRole('button', { name: 'Edit pattern' }));
		await fireEvent.click(screen.getByRole('tab', { name: 'Mail rules' }));
		api.fetch.mockResolvedValueOnce(Response.json([{ name: 'Bank', regex: 'balance', severity: 'high', enabled: true }]));
		await fireEvent.click(screen.getByRole('tab', { name: 'DLP patterns' }));
		expect(await screen.findByText('Bank')).toBeInTheDocument();
		expect(screen.queryByLabelText('Pattern name')).not.toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Edit pattern' }));
		expect(screen.getByLabelText('Pattern name')).toHaveValue('Bank');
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
		expect(JSON.parse(String(put.body))).toEqual(expect.arrayContaining([expect.objectContaining({ name: 'SSN', regex: ' \\d{3}-\\d{2} ' })]));

		await waitFor(() => expect(screen.getByRole('button', { name: 'Remove pattern' })).toBeEnabled());
		await fireEvent.click(screen.getByRole('button', { name: 'Remove pattern' }));
		await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Remove' }));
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

	it('names switches and cancels both removals without writes', async () => {
		const rows = [{ id: 1, name: 'First', enabled: true }, { id: 2, name: 'Second', enabled: false }];
		api.list.mockResolvedValueOnce(listResponse(rows));
		api.fetch.mockResolvedValueOnce({ ok: true, json: async () => rows.map(row => ({ ...row, regex: 'ok', severity: 'low' })) });
		await renderPage();
		for (const name of ['Delete rule', 'Remove pattern']) {
			if (name === 'Remove pattern') await fireEvent.click(screen.getByRole('tab', { name: 'DLP patterns' }));
			expect(await screen.findByRole('switch', { name: 'First' })).toHaveAttribute('aria-checked', 'true');
			expect(screen.getByRole('switch', { name: 'Second' })).toHaveAttribute('aria-checked', 'false');
			await fireEvent.click(screen.getAllByRole('button', { name })[1]);
			const dialog = screen.getByRole('dialog');
			expect(dialog).toHaveTextContent('Second');
			expect(dialog).toHaveTextContent(/no longer/);
			await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
			expect(screen.getAllByRole('switch')).toHaveLength(2);
		}
		expect(api.remove).not.toHaveBeenCalled();
		expect(api.fetch).toHaveBeenCalledTimes(1);
	});

	it('distinguishes zero matches from an untested sample and invalidates on input', async () => {
		await renderPage();
		await fireEvent.click(screen.getByRole('tab', { name: 'DLP patterns' }));
		const sample = await screen.findByLabelText('Sample text');
		await fireEvent.input(sample, { target: { value: 'nothing' } });
		expect(screen.getByText('Not tested')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Check' }));
		expect(screen.getByText('Matches: 0')).toBeInTheDocument();
		await fireEvent.input(sample, { target: { value: '1234' } });
		expect(screen.queryByText('Matches: 0')).toBeNull();
		expect(screen.getByText('Not tested')).toBeInTheDocument();
	});

	it.each(['ok', 'miss'])('omits the total for incomplete checks of "%s" and keeps known matches', async (sample) => {
		api.fetch.mockResolvedValueOnce({ ok: true, json: async () => [
			{ name: 'Good', regex: 'ok', enabled: true, severity: 'high' },
			{ name: 'Broken', regex: '[', enabled: true, severity: 'high' },
			{ name: 'Off', regex: '[', enabled: false, severity: 'high' }
		] });
		await renderPage();
		await fireEvent.click(screen.getByRole('tab', { name: 'DLP patterns' }));
		await fireEvent.input(await screen.findByLabelText('Sample text'), { target: { value: sample } });
		await fireEvent.click(screen.getByRole('button', { name: 'Check' }));
		expect(screen.queryByText(/^Matches:/)).toBeNull();
		if (sample === 'ok') expect(screen.getByText('Good (high)')).toBeInTheDocument();
		expect(screen.getByText('Could not check: Broken')).toBeInTheDocument();
	});

	it('shows an empty list only after a successful retry', async () => {
		api.list.mockRejectedValueOnce(new Error('Rules unavailable'));
		api.list.mockResolvedValueOnce(listResponse([]));
		await renderPage();
		expect(screen.getByRole('alert')).toHaveTextContent('Rules unavailable');
		expect(screen.queryByText('No rules configured.')).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByText('No rules configured.')).toBeInTheDocument();
	});

	it('locks TransportEditor, competing rule controls, forwarding forms, and tabs through PUT and confirming refresh (P1-03)', async () => {
		let finishUpdate!: () => void;
		let finishRefresh!: () => void;
		const ruleRow = {
			id: 9, name: 'Mail handling', isTransportRule: true, runOn: 'server', priority: 17, enabled: true,
			conditions: [{ field: 'subject', op: 'contains', value: 'SecretNotice' }], actions: [{ type: 'flag' }]
		};
		api.list
			.mockResolvedValueOnce(listResponse([ruleRow]))
			.mockImplementationOnce(() => new Promise(resolve => {
				finishRefresh = () => resolve(listResponse([{ ...ruleRow, name: 'Hold notices' }]));
			}));
		api.update.mockImplementationOnce(() => new Promise<unknown>(resolve => { finishUpdate = () => resolve({}); }));
		await renderPage();
		jmapSession.update(s => ({ ...s!, primaryAccounts: { 'urn:ietf:params:jmap:mail': '7' }, accounts: { '7': { name: 'Owner' } } }) as never);

		// Closed forwarding entry point locks while transport save/refresh is pending, and an already-open
		// forwarding form also locks across both PUT and confirming refresh phases.
		const newForwardBtn = await screen.findByRole('button', { name: 'Forward incoming mail' });
		expect(newForwardBtn).toBeEnabled();
		await fireEvent.click(newForwardBtn);
		const forwardAddr = screen.getByLabelText('Forward to') as HTMLInputElement;
		await fireEvent.input(forwardAddr, { target: { value: 'ops@internal' } });

		await fireEvent.click(screen.getByRole('button', { name: 'Edit transport rule' }));
		const nameInput = screen.getByLabelText('Rule name') as HTMLInputElement;
		const matchInput = screen.getByLabelText('Match text') as HTMLInputElement;
		await fireEvent.input(nameInput, { target: { value: 'Hold notices' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Save rule' }));

		await waitFor(() => expect(api.update).toHaveBeenCalledTimes(1));

		const assertAllLocked = async (tableMounted: boolean) => {
			expect(nameInput).toBeDisabled();
			expect(matchInput).toBeDisabled();
			expect(screen.getByRole('button', { name: 'Edit as JSON' })).toBeDisabled();
			expect(forwardAddr).toBeDisabled();
			expect(screen.getByRole('checkbox', { name: 'Keep the original message' })).toBeDisabled();
			const forwardSave = screen.getByRole('button', { name: 'Save' });
			expect(forwardSave).toBeDisabled();
			const cancelBtns = screen.getAllByRole('button', { name: 'Cancel' });
			expect(cancelBtns).toHaveLength(2);
			for (const btn of cancelBtns) expect(btn).toBeDisabled();
			const dlpTab = screen.getByRole('tab', { name: 'DLP patterns' });
			expect(dlpTab).toBeDisabled();
			if (tableMounted) {
				const ruleSwitch = screen.getByRole('switch');
				const deleteBtn = screen.getByRole('button', { name: 'Delete rule' });
				expect(ruleSwitch).toBeDisabled();
				expect(deleteBtn).toBeDisabled();
				await fireEvent.click(ruleSwitch);
				await fireEvent.click(deleteBtn);
			} else {
				expect(screen.getByText('Loading rules…')).toBeInTheDocument();
				expect(screen.queryByRole('switch')).not.toBeInTheDocument();
				expect(screen.queryByRole('button', { name: 'Delete rule' })).not.toBeInTheDocument();
			}

			await fireEvent.click(forwardSave);
			await fireEvent.click(dlpTab);
			await fireEvent.keyDown(dlpTab, { key: 'ArrowRight' });
			await fireEvent.keyDown(dlpTab, { key: 'Enter' });
			expect(api.update).toHaveBeenCalledTimes(1);
			expect(api.remove).not.toHaveBeenCalled();
			expect(api.createForward).not.toHaveBeenCalled();
			expect(screen.getByLabelText('Rule name')).toBeInTheDocument();
		};

		// Phase 1: PUT pending (table mounted and locked)
		await assertAllLocked(true);

		// Phase 2: PUT resolved, confirming refresh still pending (skeleton shown; editor, forwarding form, and tabs remain locked)
		finishUpdate();
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(2));
		await assertAllLocked(false);

		// Only after confirming refresh settles does the editor close and unlock competing controls.
		finishRefresh();
		await waitFor(() => expect(screen.queryByLabelText('Rule name')).not.toBeInTheDocument());
		expect(screen.getByRole('tab', { name: 'DLP patterns' })).toBeEnabled();
		expect(screen.getByRole('button', { name: 'Delete rule' })).toBeEnabled();
		expect(screen.getByLabelText('Forward to')).toBeEnabled();
	});

	it('disables the Forward incoming mail trigger while transport save and refresh are pending (P1-03)', async () => {
		let finishSave!: () => void;
		let finishRefresh!: () => void;
		api.list
			.mockResolvedValueOnce(listResponse([{
				id: 9, name: 'Mail handling', isTransportRule: true, runOn: 'server', priority: 17, enabled: true,
				conditions: [{ field: 'subject', op: 'contains', value: 'SecretNotice' }], actions: [{ type: 'flag' }]
			}]))
			.mockImplementationOnce(() => new Promise(resolve => {
				finishRefresh = () => resolve(listResponse([]));
			}));
		api.update.mockImplementationOnce(() => new Promise<unknown>(resolve => { finishSave = () => resolve({}); }));
		await renderPage();
		jmapSession.update(s => ({ ...s!, primaryAccounts: { 'urn:ietf:params:jmap:mail': '7' }, accounts: { '7': { name: 'Owner' } } }) as never);
		const fwdBtn = await screen.findByRole('button', { name: 'Forward incoming mail' });
		await fireEvent.click(screen.getByRole('button', { name: 'Edit transport rule' }));
		await fireEvent.input(screen.getByLabelText('Rule name'), { target: { value: 'Hold notices' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Save rule' }));
		await waitFor(() => expect(api.update).toHaveBeenCalledTimes(1));
		expect(fwdBtn).toBeDisabled();
		finishSave();
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(2));
		expect(fwdBtn).toBeDisabled();
		finishRefresh();
		await waitFor(() => expect(fwdBtn).toBeEnabled());
	});

	it.each([400, 413, 422])('keeps DLP patterns loaded and allows in-place retry after a rejected HTTP %i error (P2-07)', async (status) => {
		await renderPage();
		await fireEvent.click(screen.getByRole('tab', { name: 'DLP patterns' }));
		await fireEvent.click(await screen.findByRole('button', { name: 'Add pattern' }));
		const nameInput = screen.getByLabelText('Pattern name');
		const regexInput = screen.getByLabelText('Regex pattern');
		await fireEvent.input(nameInput, { target: { value: 'Bad pattern' } });
		await fireEvent.input(regexInput, { target: { value: '[' } });
		api.fetch.mockRejectedValueOnce(Object.assign(new Error('invalid regex'), { status }));
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));

		expect(await screen.findByRole('alert')).toHaveTextContent('The pattern could not be saved.');
		// Existing list remains visible and editor Save remains enabled for in-place fix & retry.
		expect(screen.getByText('Credit card')).toBeInTheDocument();
		const saveBtn = screen.getByRole('button', { name: 'Save' });
		expect(saveBtn).toBeEnabled();
		await fireEvent.input(regexInput, { target: { value: 'fixed-regex' } });
		api.fetch
			.mockResolvedValueOnce(new Response(null, { status: 204 }))
			.mockResolvedValueOnce(Response.json([
				{ name: 'Credit card', regex: '\\d{4}', severity: 'critical', enabled: true },
				{ name: 'Bad pattern', regex: 'fixed-regex', severity: 'medium', enabled: true }
			]));
		await fireEvent.click(saveBtn);
		await waitFor(() => expect(screen.getByText('Bad pattern')).toBeInTheDocument());
	});

	it('invalidates DLP loaded state on 5xx and network interruptions (P2-07)', async () => {
		for (const err of [Object.assign(new Error('Server error'), { status: 500 }), new Error('Network failed')]) {
			api.fetch.mockReset();
			api.fetch.mockResolvedValueOnce(Response.json([{ name: 'Credit card', regex: '\\d{4}', severity: 'critical', enabled: true }]));
			const { unmount } = await renderPage();
			await fireEvent.click(screen.getByRole('tab', { name: 'DLP patterns' }));
			await fireEvent.click(await screen.findByRole('button', { name: 'Add pattern' }));
			await fireEvent.input(screen.getByLabelText('Pattern name'), { target: { value: 'Server drop' } });
			await fireEvent.input(screen.getByLabelText('Regex pattern'), { target: { value: 'abc' } });
			api.fetch.mockRejectedValueOnce(err);
			await fireEvent.click(screen.getByRole('button', { name: 'Save' }));

			expect(await screen.findByRole('alert')).toHaveTextContent('Couldn’t confirm the saved patterns');
			expect(screen.queryByText('Credit card')).not.toBeInTheDocument();
			expect(screen.getByRole('button', { name: 'Retry' })).toBeInTheDocument();
			unmount();
		}
	});

	it('restores confirmed Switch aria-checked state after a rejected 4xx DLP table toggle (P2-09)', async () => {
		const { container } = await renderPage();
		await fireEvent.click(screen.getByRole('tab', { name: 'DLP patterns' }));
		await waitFor(() => expect(screen.getByText('Credit card')).toBeInTheDocument());
		const toggle = () => container.querySelector('input[role="switch"]') as HTMLInputElement;
		expect(toggle()).toHaveAttribute('aria-checked', 'true');
		api.fetch.mockRejectedValueOnce(Object.assign(new Error('invalid policy'), { status: 422 }));
		await fireEvent.click(toggle());
		expect(await screen.findByRole('alert')).toHaveTextContent('The pattern could not be saved.');
		await waitFor(() => expect(toggle()).toHaveAttribute('aria-checked', 'true'));
	});

	it('blocks TransportEditor save when rule toggle or delete starts first (P2-10)', async () => {
		let finishToggle!: () => void;
		let resolveRefresh1!: (value: ReturnType<typeof listResponse>) => void;
		let resolveRefresh2!: (value: ReturnType<typeof listResponse>) => void;
		const ruleRow = {
			id: 9, name: 'Initial rule', isTransportRule: true, runOn: 'server', priority: 17, enabled: true,
			conditions: [{ field: 'subject', op: 'contains', value: 'SecretNotice' }], actions: [{ type: 'flag' }]
		};
		const otherRuleRow = {
			id: 10, name: 'Other rule', isTransportRule: true, runOn: 'server', priority: 18, enabled: false,
			conditions: [{ field: 'subject', op: 'contains', value: 'OtherNotice' }], actions: [{ type: 'flag' }]
		};
		api.list
			.mockResolvedValueOnce(listResponse([ruleRow, otherRuleRow]))
			.mockImplementationOnce(() => new Promise(resolve => { resolveRefresh1 = resolve; }))
			.mockImplementationOnce(() => new Promise(resolve => { resolveRefresh2 = resolve; }));
		api.update.mockImplementationOnce(() => new Promise<unknown>(resolve => { finishToggle = () => resolve({}); }));

		await renderPage();
		const editButtons = await screen.findAllByRole('button', { name: 'Edit transport rule' });
		await fireEvent.click(editButtons[0]);
		await fireEvent.input(screen.getByLabelText('Rule name'), { target: { value: 'Edited transport' } });

		const deleteButtons = screen.getAllByRole('button', { name: 'Delete rule' });
		expect(deleteButtons[0]).toBeDisabled();
		expect(deleteButtons[1]).toBeEnabled();

		const switches = screen.getAllByRole('switch');
		await fireEvent.click(switches[0]);
		await waitFor(() => expect(api.update).toHaveBeenCalledWith(9, { enabled: false }));
		expect(screen.getByRole('button', { name: 'Save rule' })).toBeDisabled();
		await fireEvent.click(screen.getByRole('button', { name: 'Save rule' }));
		expect(api.update).toHaveBeenCalledTimes(1);

		finishToggle();
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(2));
		resolveRefresh1(listResponse([{ ...ruleRow, enabled: false }, otherRuleRow]));
		await waitFor(() => expect(screen.getByRole('button', { name: 'Save rule' })).toBeEnabled());

		let finishDelete!: () => void;
		api.remove.mockImplementationOnce(() => new Promise<unknown>(resolve => { finishDelete = () => resolve({}); }));
		await fireEvent.click(screen.getAllByRole('button', { name: 'Delete rule' })[1]);
		await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Delete' }));
		await waitFor(() => expect(api.remove).toHaveBeenCalledWith(10));
		expect(screen.getByRole('button', { name: 'Save rule' })).toBeDisabled();
		finishDelete();
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(3));
		resolveRefresh2(listResponse([{ ...ruleRow, enabled: false }]));
		await waitFor(() => expect(screen.getByRole('button', { name: 'Save rule' })).toBeEnabled());
	});

	it('discards out-of-order stale adminForwardingList responses (P2-10)', async () => {
		let resolveInitial!: (value: ReturnType<typeof listResponse>) => void;
		const freshRule = {
			id: 41, name: 'Fresh transport rule', isTransportRule: true, runOn: 'server', priority: 1, enabled: false,
			conditions: [{ field: 'subject', op: 'contains', value: 'Fresh' }], actions: [{ type: 'flag' }]
		};
		api.list
			.mockImplementationOnce(() => new Promise(resolve => { resolveInitial = resolve; }))
			.mockResolvedValueOnce(listResponse([freshRule]));
		vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json({ id: 41 }, { status: 201 })));

		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		await fireEvent.click(await screen.findByRole('button', { name: 'New transport rule' }));
		await fireEvent.input(screen.getByLabelText('Rule name'), { target: { value: 'Fresh transport rule' } });
		await fireEvent.input(screen.getByLabelText('Match text'), { target: { value: 'Fresh' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Save rule' }));

		expect(await screen.findByText('Fresh transport rule')).toBeInTheDocument();
		resolveInitial(listResponse([]));
		await tick();
		await tick();
		expect(screen.getByText('Fresh transport rule')).toBeInTheDocument();
	});
});
