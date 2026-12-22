import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { jmapSession } from '$lib/stores/session';

const api = vi.hoisted(() => ({ fetch: vi.fn() }));
vi.mock('$lib/admin/client', () => ({ adminFetch: api.fetch }));
import Page from './+page.svelte';

type Row = { id: number; subject: string; from: string; mailbox: string; receivedAt: string };
const searchUrl = '/admin/content-search/search';
const deleteUrl = '/admin/content-search/delete';
const results: Row[] = [
	{ id: 1, subject: 'Phishing notice', from: 'attacker@test', mailbox: 'alice@test', receivedAt: '2026-01-01T00:00:00Z' },
	{ id: 2, subject: 'Follow-up', from: 'bob@test', mailbox: 'bob@test', receivedAt: '2026-01-02T00:00:00Z' },
	{ id: 3, subject: 'Held invoice', from: 'carol@test', mailbox: 'carol@test', receivedAt: '2026-01-03T00:00:00Z' },
];
function res(body: unknown, status = 200) { return { ok: status >= 200 && status < 300, status, json: async () => body } as Response; }
function searchBody(rows: Row[], total = rows.length) { return { results: rows, total }; }
function transportError(status: number) { return Object.assign(new Error('Request failed'), { status }); }
function rowCheckbox(subject: string, mailbox: string) { return screen.getByRole('checkbox', { name: new RegExp(`${subject}.*${mailbox}`) }); }
function jsonBody(call: unknown[]) { return JSON.parse(String((call[1] as RequestInit).body)) as Record<string, unknown>; }
function deleteCalls() { return api.fetch.mock.calls.filter(([url]) => url === deleteUrl); }
async function renderSearch() { await renderAsUser(Page, {}, { isAdmin: true }); grant(); }
async function runSearch(term: string) {
	await fireEvent.input(screen.getByPlaceholderText('Keywords (body/subject search)'), { target: { value: term } });
	await fireEvent.click(screen.getByRole('button', { name: 'Search' }));
}
const reasonLabel = 'Reason (required, min 10 characters)';

function grant() {
	jmapSession.set({ accounts: {}, primaryAccounts: {}, capabilities: { 'urn:setjoin:params:jmap:mail': { admin: { consoles: ['mail'], permissions: ['compliance.write'] } } } } as never);
}

describe('admin content search', () => {
	beforeEach(() => {
		resetStores();
		api.fetch.mockReset();
		api.fetch.mockResolvedValue(res(searchBody(results)));
	});
	afterEach(() => resetStores());

	it('searches exact filters from Enter and renders results', async () => {
		await renderSearch();
		await fireEvent.input(screen.getByPlaceholderText('Keywords (body/subject search)'), { target: { value: 'phishing' } });
		await fireEvent.input(screen.getByPlaceholderText('From address'), { target: { value: 'attacker@test' } });
		const start = screen.getByLabelText('Start date');
		const end = screen.getByLabelText('End date');
		expect(start).toHaveAttribute('type', 'date');
		expect(end).toHaveAttribute('type', 'date');
		await fireEvent.input(start, { target: { value: '2026-01-01' } });
		await fireEvent.input(end, { target: { value: '2026-01-31' } });
		expect(start).toHaveAccessibleName('Start date');
		expect(end).toHaveAccessibleName('End date');
		await fireEvent.keyDown(screen.getByPlaceholderText('Keywords (body/subject search)'), { key: 'Enter' });
		expect(await screen.findByText('Phishing notice')).toBeInTheDocument();
		expect(screen.getByText('3 results')).toBeInTheDocument();
		const [url, options] = api.fetch.mock.calls[0] as [string, RequestInit];
		expect(url).toBe(searchUrl);
		expect(options.method).toBe('POST');
		expect(jsonBody(api.fetch.mock.calls[0])).toEqual({ keywords: 'phishing', fromAddr: 'attacker@test', dateFrom: '2026-01-01', dateTo: '2026-01-31' });
	});

	it('validates the trimmed reason, reports all purge counts and refreshes the same query with held rows', async () => {
		api.fetch.mockResolvedValueOnce(res(searchBody(results))).mockResolvedValueOnce(res({ deleted: 1, held: 1, notFound: 1 })).mockResolvedValueOnce(res(searchBody([results[2]])));
		await renderSearch();
		await runSearch('needle');
		await screen.findByText('Phishing notice');
		for (const row of results) await fireEvent.click(rowCheckbox(row.subject, row.mailbox));
		await fireEvent.click(screen.getByRole('button', { name: 'Delete selected (3)' }));
		const dialog = screen.getByRole('dialog');
		for (const row of results) { expect(dialog).toHaveTextContent(row.subject); expect(dialog).toHaveTextContent(row.mailbox); }
		const reason = within(dialog).getByLabelText(reasonLabel);
		const confirm = within(dialog).getByRole('button', { name: 'Confirm delete' });
		expect(confirm).toBeDisabled();
		await fireEvent.input(reason, { target: { value: '  cleanup 1  ' } });
		expect(confirm).toBeDisabled();
		await fireEvent.input(reason, { target: { value: 'confirmed phishing cleanup' } });
		await Promise.all([fireEvent.click(confirm), fireEvent.click(confirm)]);
		expect(await within(dialog).findByText(/Deleted 1 message\./)).toBeInTheDocument();
		expect(within(dialog).getByText(/1 message skipped/)).toBeInTheDocument();
		expect(within(dialog).getByText(/1 message.*not found/i)).toBeInTheDocument();
		await waitFor(() => expect(api.fetch).toHaveBeenCalledTimes(3));
		expect(jsonBody(api.fetch.mock.calls[1])).toEqual({ ids: [1, 2, 3], reason: 'confirmed phishing cleanup' });
		expect(jsonBody(api.fetch.mock.calls[2])).toEqual({ keywords: 'needle' });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Done' }));
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		expect(await screen.findByText('Held invoice')).toBeInTheDocument();
		expect(screen.queryByText('Phishing notice')).toBeNull();
		expect(screen.queryByText('Follow-up')).toBeNull();
		expect(screen.getByRole('button', { name: 'Delete selected (0)' })).toBeDisabled();
	});

	it('toggles selection off, surfaces a safe search failure, and keeps a rejected purge blocked', async () => {
		api.fetch.mockResolvedValueOnce(res(searchBody(results))).mockRejectedValueOnce(new Error('network down')).mockResolvedValueOnce(res(searchBody(results))).mockRejectedValueOnce(transportError(400));
		await renderSearch();
		await fireEvent.input(screen.getByPlaceholderText('From address'), { target: { value: 'bob@test' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Search' }));
		await screen.findByText('Follow-up');
		await fireEvent.click(rowCheckbox('Follow-up', 'bob@test'));
		expect(screen.getByRole('button', { name: 'Delete selected (1)' })).toBeEnabled();
		await fireEvent.click(rowCheckbox('Follow-up', 'bob@test'));
		expect(screen.getByRole('button', { name: 'Delete selected (0)' })).toBeDisabled();
		await fireEvent.click(screen.getByRole('button', { name: 'Search' }));
		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent(/\S/); expect(alert).not.toHaveTextContent('network down');
		expect(screen.queryByText('Follow-up')).toBeNull(); expect(screen.queryByRole('button', { name: 'Adjust search' })).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Search' }));
		await screen.findByText('Follow-up');
		await fireEvent.click(rowCheckbox('Follow-up', 'bob@test'));
		await fireEvent.click(screen.getByRole('button', { name: 'Delete selected (1)' }));
		const dialog = screen.getByRole('dialog');
		await fireEvent.input(within(dialog).getByLabelText(reasonLabel), { target: { value: 'authorized cleanup' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Confirm delete' }));
		await waitFor(() => expect(dialog).toHaveTextContent(/rejected/i));
		expect(within(dialog).getByLabelText(reasonLabel)).toHaveValue('authorized cleanup');
		expect(dialog).toHaveTextContent('Follow-up'); expect(dialog).toHaveTextContent('bob@test');
		expect(within(dialog).getByRole('button', { name: 'Confirm delete' })).toBeDisabled();
		expect(within(dialog).getByRole('button', { name: 'Check current status' })).toBeEnabled();
		expect(deleteCalls()).toHaveLength(1);
	});

	it('labels filters, shows pending and verified zero criteria, and focuses the first filter on Adjust search', async () => {
		let resolveSearch!: (value: Response) => void;
		api.fetch.mockReturnValueOnce(new Promise<Response>((resolve) => { resolveSearch = resolve; })).mockResolvedValueOnce(res(searchBody(results)));
		await renderSearch();
		const keywords = screen.getByLabelText(/keywords/i);
		const sender = screen.getByLabelText(/from address/i);
		expect(screen.getByText('Enter keywords and click Search to find messages across all mailboxes.')).toBeInTheDocument();
		await fireEvent.input(keywords, { target: { value: '   ' } });
		await fireEvent.input(sender, { target: { value: '   ' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Search' }));
		expect(api.fetch).not.toHaveBeenCalled();
		expect(screen.getByRole('alert')).toHaveTextContent(/keyword|sender|from address/i);
		await fireEvent.input(sender, { target: { value: '' } });
		await fireEvent.input(keywords, { target: { value: 'needle' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Search' }));
		expect(screen.getByText('Searching…')).toBeInTheDocument(); expect(screen.getByRole('button', { name: 'Search' })).toBeDisabled();
		resolveSearch(res(searchBody([])));
		const adjust = await screen.findByRole('button', { name: 'Adjust search' });
		expect(screen.queryByText('Enter keywords and click Search to find messages across all mailboxes.')).toBeNull();
		expect(screen.getByText(/keywords?.*needle/i)).toBeInTheDocument();
		await fireEvent.input(keywords, { target: { value: 'draft' } });
		expect(screen.queryByText(/draft/)).toBeNull();
		await fireEvent.click(adjust);
		expect(keywords).toHaveFocus();
		await fireEvent.input(keywords, { target: { value: 'mail' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Search' }));
		expect(await screen.findByText('Phishing notice')).toBeInTheDocument();
	});

	it('supports partial select-all, cancel focus, and clears stale checkboxes on replacement and failed replacement', async () => {
		const replacement = [{ ...results[0], subject: 'Inert <notice>', mailbox: 'inert@test' }];
		api.fetch.mockResolvedValueOnce(res(searchBody(results))).mockResolvedValueOnce(res(searchBody(replacement))).mockRejectedValueOnce(transportError(429)).mockResolvedValueOnce(res(searchBody(replacement)));
		await renderSearch();
		await runSearch('first');
		await screen.findByText('Phishing notice');
		const selectAll = screen.getByRole('checkbox', { name: /select all/i }) as HTMLInputElement;
		await fireEvent.click(rowCheckbox('Phishing notice', 'alice@test'));
		expect(selectAll.indeterminate).toBe(true);
		expect(selectAll.checked).toBe(false);
		await fireEvent.click(selectAll);
		expect(selectAll.checked).toBe(true); expect(selectAll.indeterminate).toBe(false); expect(rowCheckbox('Held invoice', 'carol@test')).toBeChecked();
		const trigger = screen.getByRole('button', { name: 'Delete selected (3)' });
		expect(trigger).toBeEnabled();
		trigger.focus();
		await fireEvent.click(trigger);
		const dialog = screen.getByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		await waitFor(() => expect(screen.getByRole('button', { name: 'Delete selected (3)' })).toHaveFocus());
		expect(deleteCalls()).toHaveLength(0);
		await runSearch('second');
		await screen.findByText(/Inert <notice>/);
		expect(screen.queryByText('Phishing notice')).toBeNull(); expect(rowCheckbox('Inert <notice>', 'inert@test')).not.toBeChecked();
		expect(screen.getByRole('button', { name: 'Delete selected (0)' })).toBeDisabled();
		await fireEvent.click(rowCheckbox('Inert <notice>', 'inert@test'));
		await runSearch('broken');
		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent(/\S/); expect(alert).not.toHaveTextContent('Request failed');
		expect(screen.queryByText(/Inert <notice>/)).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Search' }));
		await screen.findByText(/Inert <notice>/);
		expect(rowCheckbox('Inert <notice>', 'inert@test')).not.toBeChecked();
	});

	it.each([
		['inconsistent totals', res({ deleted: 1, held: 1, notFound: 1 })],
		['nonstandard success', res({ deleted: 1, held: 1, notFound: 0 }, 201)],
	] as const)('blocks the dialog on a %s receipt', async (_label, receipt) => {
		api.fetch.mockResolvedValueOnce(res(searchBody(results))).mockResolvedValueOnce(receipt);
		await renderSearch();
		await runSearch('guard');
		await screen.findByText('Phishing notice');
		await fireEvent.click(rowCheckbox('Phishing notice', 'alice@test'));
		await fireEvent.click(rowCheckbox('Follow-up', 'bob@test'));
		await fireEvent.click(screen.getByRole('button', { name: 'Delete selected (2)' }));
		const dialog = screen.getByRole('dialog');
		await fireEvent.input(within(dialog).getByLabelText(reasonLabel), { target: { value: 'guarded cleanup test' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Confirm delete' }));
		await waitFor(() => expect(dialog).toHaveTextContent(/outcome unverified/i));
		expect(within(dialog).queryByText(/Deleted/)).toBeNull(); expect(within(dialog).getByLabelText(reasonLabel)).toHaveValue('guarded cleanup test');
		expect(dialog).toHaveTextContent('Phishing notice');
		expect(within(dialog).getByRole('button', { name: 'Confirm delete' })).toBeDisabled();
		expect(within(dialog).getByRole('button', { name: 'Check current status' })).toBeEnabled();
		expect(deleteCalls()).toHaveLength(1);
	});

	it('reconciles a rejected purge manually, reports visible and unknown selected rows, and requires fresh retry', async () => {
		api.fetch.mockResolvedValueOnce(res(searchBody(results))).mockRejectedValueOnce(transportError(503)).mockRejectedValueOnce(transportError(503)).mockResolvedValueOnce(res(searchBody([results[2], results[1]]))).mockResolvedValueOnce(res({ deleted: 1, held: 0, notFound: 0 })).mockResolvedValueOnce(res(searchBody([results[1]])));
		await renderSearch();
		await runSearch('mail');
		await screen.findByText('Phishing notice');
		await fireEvent.click(rowCheckbox('Phishing notice', 'alice@test'));
		await fireEvent.click(rowCheckbox('Held invoice', 'carol@test'));
		await fireEvent.click(screen.getByRole('button', { name: 'Delete selected (2)' }));
		let dialog = screen.getByRole('dialog');
		await fireEvent.input(within(dialog).getByLabelText(reasonLabel), { target: { value: 'manual review cleanup' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Confirm delete' }));
		await waitFor(() => expect(dialog).toHaveTextContent(/outcome unverified/i));
		expect(within(dialog).getByRole('button', { name: 'Confirm delete' })).toBeDisabled();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Check current status' }));
		await waitFor(() => expect(api.fetch).toHaveBeenCalledTimes(3));
		expect(jsonBody(api.fetch.mock.calls[2])).toEqual({ keywords: 'mail' });
		expect(dialog).toHaveTextContent(/outcome unverified/i); expect(within(dialog).getByLabelText(reasonLabel)).toHaveValue('manual review cleanup');
		expect(dialog).toHaveTextContent('Phishing notice'); expect(dialog).toHaveTextContent('Held invoice'); expect(within(dialog).getByRole('button', { name: 'Confirm delete' })).toBeDisabled();
		expect(deleteCalls()).toHaveLength(1);
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Check current status' }));
		await waitFor(() => expect(api.fetch).toHaveBeenCalledTimes(4));
		expect(jsonBody(api.fetch.mock.calls[3])).toEqual({ keywords: 'mail' });
		await waitFor(() => expect(dialog).toHaveTextContent(/Visible match(?:es)?:\s*1/i));
		expect(dialog).toHaveTextContent(/Unknown\s*\/\s*missing:\s*1/i);
		expect(within(dialog).queryByText(/Deleted/)).toBeNull();
		await fireEvent.click(within(dialog).getByRole('button', { name: /return to .*results/i }));
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		expect(screen.getByRole('button', { name: 'Delete selected (0)' })).toBeDisabled();
		await fireEvent.click(rowCheckbox('Held invoice', 'carol@test'));
		await fireEvent.click(screen.getByRole('button', { name: 'Delete selected (1)' }));
		dialog = screen.getByRole('dialog'); expect(within(dialog).getByRole('button', { name: 'Confirm delete' })).toBeDisabled();
		expect(within(dialog).getByLabelText(reasonLabel)).toHaveValue('');
		await fireEvent.input(within(dialog).getByLabelText(reasonLabel), { target: { value: 'fresh review cleanup' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Confirm delete' }));
		expect(await within(dialog).findByText(/Deleted 1 message\./)).toBeInTheDocument();
		await waitFor(() => expect(api.fetch).toHaveBeenCalledTimes(6));
		expect(jsonBody(api.fetch.mock.calls[4])).toEqual({ ids: [3], reason: 'fresh review cleanup' });
		expect(jsonBody(api.fetch.mock.calls[5])).toEqual({ keywords: 'mail' });
	});

	it('keeps a committed receipt distinct from rows when the follow-up refresh fails', async () => {
		api.fetch.mockResolvedValueOnce(res(searchBody(results))).mockResolvedValueOnce(res({ deleted: 1, held: 1, notFound: 1 })).mockRejectedValueOnce(transportError(503));
		await renderSearch();
		await runSearch('mail');
		await screen.findByText('Phishing notice');
		for (const row of results) await fireEvent.click(rowCheckbox(row.subject, row.mailbox));
		await fireEvent.click(screen.getByRole('button', { name: 'Delete selected (3)' }));
		const dialog = screen.getByRole('dialog');
		await fireEvent.input(within(dialog).getByLabelText(reasonLabel), { target: { value: 'confirmed phishing cleanup' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Confirm delete' }));
		expect(await within(dialog).findByText(/Deleted 1 message\./)).toBeInTheDocument();
		await waitFor(() => expect(api.fetch).toHaveBeenCalledTimes(3));
		await waitFor(() => expect(screen.queryByText('Held invoice')).toBeNull());
		expect(within(dialog).getByText(/1 message skipped/)).toBeInTheDocument();
		expect(within(dialog).getByText(/1 message.*not found/i)).toBeInTheDocument();
		expect(within(dialog).queryByRole('button', { name: 'Confirm delete' })).toBeNull();
		expect(screen.queryByText('Phishing notice')).toBeNull();
		expect(screen.queryByRole('button', { name: 'Adjust search' })).toBeNull();
	});

	it.each([401, 403])('clears results, selection and dialog on %i auth loss', async (status) => {
		api.fetch.mockResolvedValueOnce(res(searchBody(results))).mockRejectedValueOnce(transportError(status));
		await renderSearch();
		await runSearch('mail');
		await screen.findByText('Phishing notice');
		await fireEvent.click(rowCheckbox('Phishing notice', 'alice@test'));
		await fireEvent.click(screen.getByRole('button', { name: 'Delete selected (1)' }));
		const dialog = screen.getByRole('dialog');
		await fireEvent.input(within(dialog).getByLabelText(reasonLabel), { target: { value: 'authorized cleanup' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Confirm delete' }));
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		expect(screen.queryByText('Phishing notice')).toBeNull();
		expect(screen.queryByDisplayValue('authorized cleanup')).toBeNull();
		expect(screen.queryByRole('button', { name: /Delete selected/ })).toBeNull();
	});

	it('disables selected actions when filters change without presenting stale results as the new scope', async () => {
		await renderSearch();
		await runSearch('initial-scope');
		await screen.findByText('Phishing notice');
		await fireEvent.click(rowCheckbox('Phishing notice', 'alice@test'));
		expect(screen.getByRole('button', { name: 'Delete selected (1)' })).toBeEnabled();
		const keywords = screen.getByLabelText(/keywords/i);
		await fireEvent.input(keywords, { target: { value: 'draft-scope' } });
		expect(screen.getByText(/keywords?.*initial-scope/i)).toBeInTheDocument();
		expect(screen.getByText('Phishing notice')).toBeInTheDocument();
		expect(screen.queryByText(/draft-scope/)).toBeNull();
		expect(screen.getByRole('button', { name: /Delete selected/ })).toBeDisabled();
		expect(rowCheckbox('Phishing notice', 'alice@test')).toBeDisabled();
		expect(rowCheckbox('Phishing notice', 'alice@test')).not.toBeChecked();
	});

	it('ignores an earlier in-flight search after permission is lost and restored', async () => {
		let resolveEarlier!: (value: Response) => void;
		const earlier = new Promise<Response>((resolve) => { resolveEarlier = resolve; });
		api.fetch.mockReturnValueOnce(earlier);
		await renderSearch();
		await fireEvent.input(screen.getByLabelText(/keywords/i), { target: { value: 'earlier-scope' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Search' }));
		expect(screen.getByText('Searching…')).toBeInTheDocument();
		jmapSession.set({ accounts: {}, primaryAccounts: {}, capabilities: { 'urn:setjoin:params:jmap:mail': { admin: { consoles: ['mail'], permissions: [] } } } } as never);
		await waitFor(() => expect(screen.getByRole('button', { name: 'Search' })).toBeDisabled());
		expect(screen.getByRole('alert')).toBeInTheDocument();
		grant();
		await waitFor(() => expect(screen.getByRole('button', { name: 'Search' })).toBeEnabled());
		resolveEarlier(res(searchBody(results)));
		await earlier;
		await Promise.resolve();
		expect(screen.queryByText('Phishing notice')).toBeNull();
		expect(screen.queryByText(/keywords?.*earlier-scope/i)).toBeNull();
		expect(screen.queryByRole('button', { name: /Delete selected/ })).toBeNull();
	});

	it('does not publish private rows when permission is lost while deletion is pending', async () => {
		let resolveDelete!: (value: Response) => void;
		const deletion = new Promise<Response>((resolve) => { resolveDelete = resolve; });
		api.fetch.mockResolvedValueOnce(res(searchBody(results))).mockReturnValueOnce(deletion);
		await renderSearch();
		await runSearch('private-scope');
		await screen.findByText('Phishing notice');
		await fireEvent.click(rowCheckbox('Phishing notice', 'alice@test'));
		await fireEvent.click(screen.getByRole('button', { name: 'Delete selected (1)' }));
		const dialog = screen.getByRole('dialog');
		await fireEvent.input(within(dialog).getByLabelText(reasonLabel), { target: { value: 'private cleanup attempt' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Confirm delete' }));
		await waitFor(() => expect(deleteCalls()).toHaveLength(1));
		jmapSession.set({ accounts: {}, primaryAccounts: {}, capabilities: { 'urn:setjoin:params:jmap:mail': { admin: { consoles: ['mail'], permissions: [] } } } } as never);
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		expect(screen.queryByText('Phishing notice')).toBeNull();
		grant();
		await waitFor(() => expect(screen.getByRole('button', { name: 'Search' })).toBeEnabled());
		resolveDelete(res({ deleted: 1, held: 0, notFound: 0 }));
		await deletion;
		await Promise.resolve();
		expect(api.fetch).toHaveBeenCalledTimes(2);
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.queryByText(/Deleted 1 message/)).toBeNull();
		expect(screen.queryByText('Phishing notice')).toBeNull();
	});
});
