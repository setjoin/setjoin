import { get } from 'svelte/store';
import { authenticated, authGeneration, impersonating, user } from '$lib/stores/auth';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { jmapSession } from '$lib/stores/session';
import { toasts, clearToasts } from '$lib/components/ui';

const api = vi.hoisted(() => ({ fetch: vi.fn() }));
vi.mock('$lib/admin/client', () => ({ adminFetch: api.fetch }));
import Page from './+page.svelte';

type Row = { id: number; subject: string; from: string; mailbox: string; receivedAt: string };
type CaseRow = { id: number; name: string; status: string; createdBy: number; searchCount: number; createdAt: string; updatedAt: string };
const PERMISSIONS = ['reports.read', 'compliance.write', 'mail.export'];
const rows: Row[] = [{ id: 4, subject: 'Evidence', from: 'alice@test', mailbox: 'legal@test', receivedAt: '2026-01-01T00:00:00Z' }];
const freshRows: Row[] = [{ id: 5, subject: 'Later evidence', from: 'reporter@example.test', mailbox: 'second@example.test', receivedAt: '2026-01-02T00:00:00Z' }];
const caseFields = { createdBy: 1, searchCount: 0, createdAt: '2026-01-01T00:00:00Z', updatedAt: '2026-01-01T00:00:00Z' };
const cases: CaseRow[] = [
	{ id: 7, name: 'Case Alpha', status: 'active', ...caseFields }, { id: 8, name: 'Closed Case', status: 'closed', ...caseFields },
	{ id: 9, name: 'Case Beta', status: 'active', ...caseFields },
];
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
const failure = (status: number) => Object.assign(new Error('Request failed'), { status });
const accepted = (id = 12) => json({ id, status: 'pending' }, 202);
function job(search: Record<string, unknown> = {}, results: Row[] | null = rows) {
	return json({ search: { id: 12, name: 'Evidence search', keywords: 'evidence', caseId: 7, status: 'complete', resultCount: results?.length, createdAt: '2026-01-02T00:00:00Z', ...search }, results });
}
const mbox = `From custody-chain@mailserver Thu Jan 01 00:00:00 2026\r\nX-Custody-Case-ID: 7\r\nX-Custody-Message-Count: 1\r\nX-Custody-Checksum: sha256:${'0'.repeat(64)}\r\nX-Custody-Requested-At: 2026-01-01T00:00:00Z\r\nX-Custody-Message-IDs: 4\r\n\r\nFrom alice@test Thu Jan 01 00:00:00 2026\r\nSubject: Evidence\r\nX-Custody-Message-ID: 4\r\n\r\nEvidence body\r\n`;
const mboxResponse = () => new Response(new TextEncoder().encode(mbox), { status: 200, headers: { 'content-type': 'application/mbox', 'content-disposition': 'attachment; filename=ediscovery-20260101-000000.mbox' } });
function grant(permissions = PERMISSIONS, consoles = ['mail']) {
	jmapSession.set({ accounts: {}, primaryAccounts: {}, capabilities: { 'urn:setjoin:params:jmap:mail': { admin: { consoles, permissions } } } } as never);
}
const createObjectURLMock = vi.fn((_blob: Blob | MediaSource) => 'blob:ediscovery-handoff');
const revokeObjectURLMock = vi.fn<(url: string) => void>();
let clickedAnchor: HTMLAnchorElement | undefined, restoreAnchorClick: (() => void) | undefined;
async function renderPage() {
	api.fetch.mockResolvedValueOnce(json(cases));
	await renderAsUser(Page, {}, { isAdmin: true });
	grant();
	await waitFor(() => expect(screen.getByRole('button', { name: 'Search' })).toBeEnabled());
}
async function chooseCase(name = 'Case Alpha') {
	const select = await screen.findByRole('combobox', { name: 'Case' });
	const option = await within(select).findByRole('option', { name: new RegExp(name) });
	await fireEvent.change(select, { target: { value: (option as HTMLOptionElement).value } });
}
async function startSearch() {
	let poll: (() => void | Promise<void>) | undefined;
	const realSetTimeout = globalThis.setTimeout;
	const timer = vi.spyOn(globalThis, 'setTimeout').mockImplementation(((callback: (...args: unknown[]) => void, delay?: number, ...args: unknown[]) => {
		if (delay === 2000) { poll = () => callback(...args); return 1; }
		return realSetTimeout(callback, delay, ...args);
	}) as typeof setTimeout);
	try {
		await fireEvent.click(screen.getByRole('button', { name: 'Search' }));
		await waitFor(() => expect(poll).toBeTypeOf('function'));
	} finally { timer.mockRestore(); }
	await poll?.();
}

describe('admin eDiscovery', () => {
	beforeEach(() => {
		resetStores(); clearToasts(); vi.clearAllMocks(); api.fetch.mockReset(); clickedAnchor = undefined;
		vi.stubGlobal('open', vi.fn(() => { throw new Error('window.open must not be called'); }));
		vi.stubGlobal('confirm', vi.fn(() => { throw new Error('confirm() must not be called'); }));
		vi.stubGlobal('alert', vi.fn(() => { throw new Error('alert() must not be called'); }));
		vi.stubGlobal('URL', class extends URL { static createObjectURL = createObjectURLMock; static revokeObjectURL = revokeObjectURLMock; });
		const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) { clickedAnchor = this; });
		restoreAnchorClick = () => click.mockRestore();
	});
	afterEach(() => { restoreAnchorClick?.(); clearToasts(); vi.unstubAllGlobals(); resetStores(); impersonating.set(false); authGeneration.set(0); });

	it('runs and polls a case-bound search with all filters', async () => {
		await renderPage(); await chooseCase();
		expect(api.fetch.mock.calls[0][0]).toBe('/admin/ediscovery/cases');
		expect(within(screen.getByRole('combobox', { name: 'Case' })).queryByRole('option', { name: /Closed Case/ })).not.toBeInTheDocument();
		api.fetch.mockResolvedValueOnce(accepted()).mockResolvedValueOnce(job({ keywords: 'contract', fromAddr: 'alice@test', dateFrom: '2026-01-01', dateTo: '2026-01-31' }));
		await fireEvent.input(screen.getByPlaceholderText('Keywords (body/subject search)'), { target: { value: 'contract' } });
		await fireEvent.input(screen.getByPlaceholderText('From address'), { target: { value: 'alice@test' } });
		const start = screen.getByLabelText('Start date');
		const end = screen.getByLabelText('End date');
		expect(start).toHaveAttribute('type', 'date');
		expect(end).toHaveAttribute('type', 'date');
		await fireEvent.input(start, { target: { value: '2026-01-01' } });
		await fireEvent.input(end, { target: { value: '2026-01-31' } });
		expect(start).toHaveAccessibleName('Start date');
		expect(end).toHaveAccessibleName('End date');
		await startSearch();
		expect(await screen.findByText('Evidence')).toBeInTheDocument();
		expect(screen.getByText('1 results (complete)')).toBeInTheDocument();
		expect(api.fetch.mock.calls[1][0]).toBe('/admin/ediscovery/search');
		expect(api.fetch.mock.calls[1][1]).toEqual(expect.objectContaining({ method: 'POST' }));
		expect(JSON.parse(String((api.fetch.mock.calls[1][1] as RequestInit).body))).toEqual(expect.objectContaining({ keywords: 'contract', fromAddr: 'alice@test', dateFrom: '2026-01-01', dateTo: '2026-01-31', caseId: 7 }));
		expect(api.fetch.mock.calls[2][0]).toBe('/admin/ediscovery/12');
	});

	it('places selected evidence on hold and hands off one binary MBOX', async () => {
		await renderPage(); await chooseCase();
		api.fetch.mockResolvedValueOnce(accepted()).mockResolvedValueOnce(job()).mockResolvedValueOnce(json({ held: 1, total: 1 })).mockResolvedValueOnce(mboxResponse());
		await fireEvent.input(screen.getByPlaceholderText('Keywords (body/subject search)'), { target: { value: 'evidence' } });
		await startSearch();
		await screen.findByText('Evidence');
		await fireEvent.click(screen.getByRole('checkbox', { name: /Evidence.*legal@test/ }));
		await fireEvent.click(screen.getByRole('button', { name: 'Hold (1)' }));
		const holdDialog = await screen.findByRole('dialog');
		expect(holdDialog).toHaveTextContent('Place 1 message(s) on litigation hold?');
		await fireEvent.click(within(holdDialog).getByRole('button', { name: 'Place on hold' }));
		await waitFor(() => expect(toasts.some((item) => item.message === 'Held 1 of 1 messages')).toBe(true));
		expect(api.fetch.mock.calls[3][0]).toBe('/admin/ediscovery/hold');
		expect(JSON.parse(String((api.fetch.mock.calls[3][1] as RequestInit).body))).toEqual({ ids: [4] });
		await fireEvent.click(screen.getByRole('button', { name: 'Export (1)' }));
		const exportDialog = await screen.findByRole('dialog');
		await fireEvent.click(within(exportDialog).getByRole('button', { name: /export/i }));
		await waitFor(() => expect(createObjectURLMock).toHaveBeenCalledTimes(1));
		expect(api.fetch.mock.calls[4][0]).toBe('/admin/ediscovery/export?caseId=7&ids=4');
		const handed = createObjectURLMock.mock.calls[0][0] as Blob;
		expect(handed.type).toBe('application/mbox');
		const bytes = await new Promise<ArrayBuffer>((resolve, reject) => {
			const reader = new FileReader();
			reader.onload = () => resolve(reader.result as ArrayBuffer);
			reader.onerror = () => reject(reader.error);
			reader.readAsArrayBuffer(handed);
		});
		expect(Array.from(new Uint8Array(bytes))).toEqual(Array.from(new TextEncoder().encode(mbox)));
		expect(clickedAnchor?.href).toBe('blob:ediscovery-handoff');
		expect(clickedAnchor?.download).toMatch(/^ediscovery-\d{8}-\d{6}\.mbox$/);
		expect(clickedAnchor?.isConnected).toBe(false);
		await waitFor(() => expect(revokeObjectURLMock).toHaveBeenCalledWith('blob:ediscovery-handoff'));
		expect(open).not.toHaveBeenCalled();
	});

	it('surfaces typed start, poll and hold failures and honors cancellation', async () => {
		await renderPage(); await chooseCase();
		const input = screen.getByPlaceholderText('Keywords (body/subject search)');
		await fireEvent.input(input, { target: { value: 'evidence' } });
		api.fetch.mockRejectedValueOnce(failure(403));
		await fireEvent.click(screen.getByRole('button', { name: 'Search' }));
		expect(await screen.findByRole('alert')).toBeVisible();
		api.fetch.mockResolvedValueOnce(accepted(13)).mockRejectedValueOnce(failure(503));
		await startSearch();
		expect(await screen.findByRole('alert')).toBeVisible();
		api.fetch.mockResolvedValueOnce(accepted(14)).mockResolvedValueOnce(job({ id: 14 }));
		await startSearch();
		await screen.findByText('Evidence');
		await fireEvent.click(screen.getByRole('checkbox', { name: /Evidence.*legal@test/ }));
		await fireEvent.click(screen.getByRole('button', { name: 'Hold (1)' }));
		const cancelDialog = await screen.findByRole('dialog');
		await fireEvent.click(within(cancelDialog).getByRole('button', { name: 'Cancel' }));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(api.fetch).toHaveBeenCalledTimes(6);
		api.fetch.mockRejectedValueOnce(failure(403));
		await fireEvent.click(screen.getByRole('button', { name: 'Hold (1)' }));
		const retryDialog = await screen.findByRole('dialog');
		await fireEvent.click(within(retryDialog).getByRole('button', { name: 'Place on hold' }));
		expect(await screen.findByRole('alert')).toBeVisible();
		expect(toasts.some((item) => item.variant === 'success')).toBe(false);
		expect(api.fetch).toHaveBeenCalledTimes(7);
		api.fetch.mockRejectedValueOnce(failure(503));
		await fireEvent.click(screen.getByRole('button', { name: 'Search' }));
		await waitFor(() => expect(screen.queryByText('Evidence')).not.toBeInTheDocument());
		expect(api.fetch).toHaveBeenCalledTimes(8);
		expect(screen.queryByRole('checkbox')).not.toBeInTheDocument();
		expect(api.fetch.mock.calls[7][0]).toBe('/admin/ediscovery/search');
	});

	it('clears prior selection on case changes and fresh search results', async () => {
		await renderPage(); await chooseCase();
		api.fetch.mockResolvedValueOnce(accepted()).mockResolvedValueOnce(job());
		const input = screen.getByPlaceholderText('Keywords (body/subject search)');
		await fireEvent.input(input, { target: { value: 'evidence' } });
		await startSearch();
		await screen.findByText('Evidence');
		await fireEvent.click(screen.getByRole('checkbox', { name: /Evidence.*legal@test/ }));
		expect(screen.getByRole('button', { name: 'Hold (1)' })).toBeEnabled();
		await chooseCase('Case Beta');
		await waitFor(() => expect(screen.queryByText('Evidence')).not.toBeInTheDocument());
		expect(screen.queryByRole('checkbox')).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Hold (1)' })).not.toBeInTheDocument();
		api.fetch.mockResolvedValueOnce(accepted(13)).mockResolvedValueOnce(job({ id: 13, caseId: 9, keywords: 'later' }, freshRows));
		await fireEvent.input(input, { target: { value: 'later' } });
		await startSearch();
		expect(await screen.findByText('Later evidence')).toBeInTheDocument();
		expect(screen.getByRole('checkbox', { name: /Later evidence.*second@example\.test/ })).not.toBeChecked();
		expect(screen.getByRole('button', { name: 'Hold (0)' })).toBeDisabled();
		expect(screen.getByRole('button', { name: 'Export (0)' })).toBeDisabled();
	});

	it('distinguishes verified zero from unavailable and missing-total evidence', async () => {
		await renderPage(); await chooseCase();
		const input = screen.getByPlaceholderText('Keywords (body/subject search)');
		api.fetch.mockResolvedValueOnce(accepted(12)).mockResolvedValueOnce(job({ keywords: 'none', resultCount: 0 }, null))
			.mockResolvedValueOnce(accepted(13)).mockResolvedValueOnce(job({ id: 13, keywords: 'missing', resultCount: undefined }, rows))
			.mockResolvedValueOnce(accepted(14)).mockResolvedValueOnce(job({ id: 14, keywords: 'positive', resultCount: 2 }, null));
		await fireEvent.input(input, { target: { value: 'none' } });
		await startSearch();
		const adjust = await screen.findByRole('button', { name: 'Adjust search' });
		expect(screen.getAllByText(/none/i).length).toBeGreaterThan(0);
		expect(screen.queryByRole('checkbox')).not.toBeInTheDocument();
		await fireEvent.click(adjust);
		expect(input).toHaveFocus();
		await fireEvent.input(input, { target: { value: 'missing' } });
		await startSearch();
		await waitFor(() => expect(screen.queryByRole('button', { name: 'Adjust search' })).not.toBeInTheDocument());
		expect(screen.queryByText('Evidence')).not.toBeInTheDocument();
		expect(screen.queryByRole('checkbox')).not.toBeInTheDocument();
		await fireEvent.input(input, { target: { value: 'positive' } });
		await startSearch();
		await waitFor(() => expect(screen.getByRole('button', { name: 'Search' })).toBeEnabled());
		expect(screen.queryByText('Evidence')).not.toBeInTheDocument();
		expect(screen.queryByRole('checkbox')).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Adjust search' })).not.toBeInTheDocument();
	});

	it('does not bind polled evidence when the case id does not match', async () => {
		await renderPage(); await chooseCase();
		api.fetch.mockResolvedValueOnce(accepted()).mockResolvedValueOnce(job({ caseId: 9 }));
		await fireEvent.input(screen.getByPlaceholderText('Keywords (body/subject search)'), { target: { value: 'evidence' } });
		await startSearch();
		expect(await screen.findByRole('alert')).toBeVisible();
		expect(screen.queryByText('Evidence')).not.toBeInTheDocument();
		expect(screen.queryByRole('checkbox')).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Hold (1)' })).not.toBeInTheDocument();
	});

	it('reports a partial hold without guessing per-message state or replaying', async () => {
		await renderPage(); await chooseCase();
		const pair = [rows[0], freshRows[0]];
		api.fetch.mockResolvedValueOnce(accepted()).mockResolvedValueOnce(job({}, pair)).mockResolvedValueOnce(json({ held: 1, total: 2 }));
		await fireEvent.input(screen.getByPlaceholderText('Keywords (body/subject search)'), { target: { value: 'evidence' } });
		await startSearch();
		const all = await screen.findByRole('checkbox', { name: /select all/i });
		await fireEvent.click(all);
		await fireEvent.click(screen.getByRole('button', { name: 'Hold (2)' }));
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Place on hold' }));
		await waitFor(() => expect(toasts.some((item) => /held/i.test(item.message) && /1/.test(item.message) && /2/.test(item.message))).toBe(true));
		expect(api.fetch.mock.calls[3][0]).toBe('/admin/ediscovery/hold');
		expect(JSON.parse(String((api.fetch.mock.calls[3][1] as RequestInit).body))).toEqual({ ids: [4, 5] });
		expect(api.fetch).toHaveBeenCalledTimes(4);
	});

	it.each(['compliance.write', 'mail.export'])('withdraws search, hold and export on loss of %s', async (lost) => {
		await renderPage(); await chooseCase();
		const remaining = PERMISSIONS.filter(permission => permission !== lost);
		grant(remaining);
		await waitFor(() => expect(screen.getByRole('button', { name: 'Search' })).toBeDisabled());
		grant();
		await waitFor(() => expect(screen.getByRole('button', { name: 'Search' })).toBeEnabled());
		api.fetch.mockResolvedValueOnce(accepted()).mockResolvedValueOnce(job());
		await fireEvent.input(screen.getByPlaceholderText('Keywords (body/subject search)'), { target: { value: 'evidence' } });
		await startSearch();
		await screen.findByText('Evidence');
		await fireEvent.click(screen.getByRole('checkbox', { name: /Evidence.*legal@test/ }));
		expect(screen.getByRole('button', { name: 'Hold (1)' })).toBeEnabled();
		expect(screen.getByRole('button', { name: 'Export (1)' })).toBeEnabled();
		grant(remaining);
		await waitFor(() => expect(screen.queryByText('Evidence')).not.toBeInTheDocument());
		expect(screen.queryByRole('button', { name: /Export|Hold/ })).not.toBeInTheDocument();
		expect(api.fetch).toHaveBeenCalledTimes(3);
	});

	it.each([[], [cases[1]]].map((entries) => ({ entries })))(
		'shows only an unbound search when no active case is returned ($entries.length records)',
		async ({ entries }) => {
			api.fetch.mockResolvedValueOnce(json(entries));
			await renderAsUser(Page, {}, { isAdmin: true });
			grant();

			expect(await screen.findByText('No active cases available.')).toBeVisible();
			const select = screen.getByRole('combobox', { name: 'Case' });
			expect(within(select).getAllByRole('option')).toHaveLength(1);
			expect(within(select).getByRole('option', { name: 'No case (count only)' })).toBeInTheDocument();
			expect(screen.queryByRole('button', { name: /Export|Hold/ })).toBeNull();
			expect(api.fetch).toHaveBeenCalledTimes(1);
		}
	);

	it('does not list cases without an eligible mail-console grant', async () => {
		await renderAsUser(Page, {}, { isAdmin: true }, {
			capabilities: { 'urn:setjoin:params:jmap:mail': { admin: { consoles: ['mail'], permissions: ['compliance.write', 'mail.export'] } } }
		});
		expect(await screen.findByText(/permission/i)).toBeInTheDocument();
		expect(api.fetch).not.toHaveBeenCalled();
	});

	it('does not hand off an export after a typed 403 rejection', async () => {
		await renderPage(); await chooseCase();
		api.fetch.mockResolvedValueOnce(accepted()).mockResolvedValueOnce(job()).mockRejectedValueOnce(failure(403));
		await fireEvent.input(screen.getByPlaceholderText('Keywords (body/subject search)'), { target: { value: 'evidence' } });
		await startSearch();
		await screen.findByText('Evidence');
		await fireEvent.click(screen.getByRole('checkbox', { name: /Evidence.*legal@test/ }));
		await fireEvent.click(screen.getByRole('button', { name: 'Export (1)' }));
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: /export/i }));
		expect(await screen.findByRole('alert')).toHaveTextContent('You do not have permission to export these messages.');
		expect(createObjectURLMock).not.toHaveBeenCalled();
		expect(revokeObjectURLMock).not.toHaveBeenCalled();
		expect(open).not.toHaveBeenCalled();
		expect(toasts.some((item) => item.variant === 'success')).toBe(false);
	});

	it('offers manual retry of only the interrupted status GET without replaying the search', async () => {
		await renderPage(); await chooseCase();
		await fireEvent.input(screen.getByPlaceholderText('Keywords (body/subject search)'), { target: { value: 'evidence' } });
		api.fetch.mockResolvedValueOnce(accepted(12)).mockRejectedValueOnce(failure(503)).mockResolvedValueOnce(job());
		await startSearch();
		expect(await screen.findByRole('alert')).toBeVisible();
		const retry = await screen.findByRole('button', { name: /retry/i });
		expect(retry).toBeEnabled();
		expect(api.fetch).toHaveBeenCalledTimes(3);
		await fireEvent.click(retry);
		expect(await screen.findByText('Evidence')).toBeInTheDocument();
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
		expect(api.fetch).toHaveBeenCalledTimes(4);
		expect(api.fetch.mock.calls[2][0]).toBe('/admin/ediscovery/12');
		expect(api.fetch.mock.calls[3][0]).toBe('/admin/ediscovery/12');
		expect(api.fetch.mock.calls[3][1]).not.toEqual(expect.objectContaining({ method: 'POST' }));
		expect(api.fetch.mock.calls.filter((call) => call[0] === '/admin/ediscovery/search')).toHaveLength(1);
	});

	it('surfaces failed, cancelled and unavailable terminal reads without retrying', async () => {
		await renderPage(); await chooseCase();
		const input = screen.getByPlaceholderText('Keywords (body/subject search)');
		await fireEvent.input(input, { target: { value: 'evidence' } });
		api.fetch.mockResolvedValueOnce(accepted(12)).mockResolvedValueOnce(job({ status: 'failed' }, null))
			.mockResolvedValueOnce(accepted(13)).mockResolvedValueOnce(job({ id: 13, status: 'cancelled' }, null))
			.mockResolvedValueOnce(accepted(14)).mockResolvedValueOnce(job({ id: 14, status: 'complete', resultCount: undefined }, rows));
		const messages: string[] = [];
		for (let attempt = 0; attempt < 3; attempt += 1) {
			await startSearch();
			let message = '';
			await waitFor(() => {
				const alert = screen.getByRole('alert');
				message = alert.textContent ?? '';
				expect(message.trim()).not.toBe('');
				if (messages.length) expect(message).not.toBe(messages[messages.length - 1]);
			});
			messages.push(message);
			expect(screen.queryByText('Evidence')).not.toBeInTheDocument();
			expect(screen.queryByRole('checkbox')).not.toBeInTheDocument();
			expect(screen.queryByRole('button', { name: /retry/i })).not.toBeInTheDocument();
			expect(screen.getByRole('button', { name: 'Search' })).toBeEnabled();
		}
		expect(new Set(messages).size).toBe(3);
		expect(api.fetch.mock.calls.filter((call) => call[0] === '/admin/ediscovery/search')).toHaveLength(3);
		expect(api.fetch).toHaveBeenCalledTimes(7);
	});

	it('ignores an earlier status response after switching away and back to the same case', async () => {
		await renderPage(); await chooseCase();
		const input = screen.getByPlaceholderText('Keywords (body/subject search)');
		await fireEvent.input(input, { target: { value: 'evidence' } });
		let release!: (response: Response) => void;
		const pending = new Promise<Response>((resolve) => { release = resolve; });
		api.fetch.mockResolvedValueOnce(accepted()).mockReturnValueOnce(pending);
		const search = startSearch();
		await waitFor(() => expect(api.fetch).toHaveBeenCalledTimes(3));
		await chooseCase('Case Beta');
		await chooseCase('Case Alpha');
		release(job());
		await search;
		expect(screen.queryByText('Evidence')).not.toBeInTheDocument();
		expect(screen.queryByRole('checkbox')).not.toBeInTheDocument();
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
		expect(api.fetch).toHaveBeenCalledTimes(3);
		expect(screen.getByRole('button', { name: 'Search' })).toBeEnabled();
	});

	it('ignores an earlier status response after revocation and restoring the same case', async () => {
		await renderPage(); await chooseCase();
		const input = screen.getByPlaceholderText('Keywords (body/subject search)');
		await fireEvent.input(input, { target: { value: 'evidence' } });
		let release!: (response: Response) => void;
		const pending = new Promise<Response>((resolve) => { release = resolve; });
		api.fetch.mockResolvedValueOnce(accepted()).mockReturnValueOnce(pending);
		const search = startSearch();
		await waitFor(() => expect(api.fetch).toHaveBeenCalledTimes(3));
		grant(['compliance.write', 'mail.export']);
		await waitFor(() => expect(screen.queryByRole('combobox', { name: 'Case' })).not.toBeInTheDocument());
		api.fetch.mockResolvedValueOnce(json(cases));
		grant();
		await waitFor(() => expect(screen.getByRole('button', { name: 'Search' })).toBeEnabled());
		await chooseCase('Case Alpha');
		release(job());
		await search;
		expect(screen.queryByText('Evidence')).not.toBeInTheDocument();
		expect(screen.queryByRole('checkbox')).not.toBeInTheDocument();
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
		expect(api.fetch).toHaveBeenCalledTimes(4);
		expect(api.fetch.mock.calls[3][0]).toBe('/admin/ediscovery/cases');
	});

	it('shows the first-open prompt until a completed search replaces it with the zero result', async () => {
		await renderPage();
		const prompt = 'Choose a case to review messages, or search without a case for a count only.';
		expect(screen.getByText(prompt)).toBeVisible();
		expect(screen.queryByText('No messages matched the applied filters.')).not.toBeInTheDocument();
		await chooseCase();
		api.fetch.mockResolvedValueOnce(accepted()).mockResolvedValueOnce(job({ keywords: 'zero-check', resultCount: 0 }, null));
		await fireEvent.input(screen.getByPlaceholderText('Keywords (body/subject search)'), { target: { value: 'zero-check' } });
		await startSearch();
		expect(await screen.findByText('No messages matched the applied filters.')).toBeVisible();
		expect(screen.queryByText(prompt)).not.toBeInTheDocument();
	});

	it('does not claim applied filters when a search start is rejected or malformed', async () => {
		await renderPage(); await chooseCase();
		const input = screen.getByPlaceholderText('Keywords (body/subject search)');
		await fireEvent.input(input, { target: { value: 'rejected-start' } });
		api.fetch.mockRejectedValueOnce(failure(403));
		await fireEvent.click(screen.getByRole('button', { name: 'Search' }));
		expect(await screen.findByRole('alert')).toHaveTextContent('You do not have permission to start this search.');
		expect(screen.queryByText('Applied filters')).not.toBeInTheDocument();
		await fireEvent.input(input, { target: { value: 'malformed-start' } });
		api.fetch.mockResolvedValueOnce(json({ id: 21, status: 'complete' }, 202));
		await fireEvent.click(screen.getByRole('button', { name: 'Search' }));
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not start the search.');
		expect(screen.queryByText('Applied filters')).not.toBeInTheDocument();
		expect(api.fetch.mock.calls.filter((call) => call[0] === '/admin/ediscovery/search')).toHaveLength(2);
	});

	it('does not dispatch empty criteria or inverted dates', async () => {
		await renderPage(); await chooseCase();
		const search = screen.getByRole('button', { name: 'Search' });
		await fireEvent.click(search);
		expect(await screen.findByRole('alert')).toHaveTextContent('Enter keywords or a sender address, and use valid dates.');
		expect(api.fetch).toHaveBeenCalledTimes(1);
		expect(screen.queryByText('Applied filters')).not.toBeInTheDocument();
		await fireEvent.input(screen.getByLabelText('Start date'), { target: { value: '2026-04-10' } });
		await fireEvent.input(screen.getByLabelText('End date'), { target: { value: '2026-04-01' } });
		await fireEvent.input(screen.getByPlaceholderText('Keywords (body/subject search)'), { target: { value: 'inverted-range' } });
		await fireEvent.click(search);
		expect(await screen.findByRole('alert')).toHaveTextContent('The start date must not be after the end date.');
		expect(api.fetch).toHaveBeenCalledTimes(1);
		expect(screen.queryByText('Applied filters')).not.toBeInTheDocument();
	});

	it('retries a failed case list manually without dispatching a search', async () => {
		const retryCase: CaseRow = { id: 41, name: 'Harbor Docket', status: 'active', ...caseFields };
		api.fetch.mockRejectedValueOnce(failure(503)).mockResolvedValueOnce(json([retryCase]));
		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		expect(await screen.findByText('Could not load cases.')).toBeVisible();
		const select = screen.getByRole('combobox', { name: 'Case' });
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await within(select).findByRole('option', { name: /Harbor Docket.*#41/ })).toBeInTheDocument();
		await waitFor(() => expect(screen.queryByText('Could not load cases.')).not.toBeInTheDocument());
		expect(select).toBeEnabled();
		expect(api.fetch).toHaveBeenCalledTimes(2);
		expect(api.fetch.mock.calls[0][0]).toBe('/admin/ediscovery/cases');
		expect(api.fetch.mock.calls[1][0]).toBe('/admin/ediscovery/cases');
		expect(api.fetch.mock.calls.some((call) => call[0] === '/admin/ediscovery/search')).toBe(false);
	});

	it('handles a typed 401 case-list response as an expired session', async () => {
		api.fetch.mockRejectedValueOnce(failure(401));
		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		const alerts = await screen.findAllByRole('alert');
		expect(alerts.some((alert) => alert.textContent?.includes('Your session is no longer authorized.'))).toBe(true);
		expect(screen.queryByRole('combobox', { name: 'Case' })).not.toBeInTheDocument();
	});

	it('shows the case-list 403 denial with the case-specific message', async () => {
		api.fetch.mockRejectedValueOnce(failure(403));
		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		const alerts = await screen.findAllByRole('alert');
		expect(alerts.some((alert) => alert.textContent?.includes('You do not have permission to list cases.'))).toBe(true);
	});

	function defer() {
		let release: (value: Response) => void = () => undefined;
		const pending = new Promise<Response>((resolve) => { release = resolve; });
		return { pending, release };
	}
	async function renderMountedPage() {
		api.fetch.mockResolvedValueOnce(json(cases));
		const view = await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		await waitFor(() => expect(screen.getByRole('button', { name: 'Search' })).toBeEnabled());
		return view;
	}
	it('clears mounted evidence when authentication ends while the user remains', async () => {
		await renderPage(); await chooseCase();
		const actor = get(user);
		api.fetch.mockResolvedValueOnce(accepted()).mockResolvedValueOnce(job());
		await fireEvent.input(screen.getByPlaceholderText('Keywords (body/subject search)'), { target: { value: 'evidence' } });
		await startSearch();
		await screen.findByText('Evidence');
		authenticated.set(false);
		await waitFor(() => expect(screen.queryByText('Evidence')).not.toBeInTheDocument());
		expect(get(user)).toBe(actor);
		expect(screen.getByText('You do not have permission to use mail console eDiscovery.')).toBeVisible();
	});
	it('clears mounted work across an A-B-A actor switch and ignores an earlier poll', async () => {
		await renderPage(); await chooseCase();
		const first = get(user);
		if (!first) throw new Error('Expected an authenticated actor');
		await fireEvent.input(screen.getByPlaceholderText('Keywords (body/subject search)'), { target: { value: 'evidence' } });
		const delayed = defer();
		api.fetch.mockResolvedValueOnce(accepted()).mockReturnValueOnce(delayed.pending);
		const search = startSearch();
		await waitFor(() => expect(api.fetch).toHaveBeenCalledTimes(3));
		api.fetch.mockResolvedValueOnce(json(cases));
		user.update((current) => {
			if (!current) throw new Error('Expected an authenticated actor');
			return { ...current, userId: 902, email: 'bravo@example.test' };
		});
		await waitFor(() => expect(api.fetch).toHaveBeenCalledTimes(4));
		api.fetch.mockResolvedValueOnce(json(cases));
		user.set(first);
		await waitFor(() => expect(screen.getByRole('button', { name: 'Search' })).toBeEnabled());
		delayed.release(job());
		await search;
		expect(screen.queryByText('Evidence')).not.toBeInTheDocument();
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
	});
	it('clears mounted evidence when authGeneration changes for the same principal', async () => {
		await renderPage(); await chooseCase();
		api.fetch.mockResolvedValueOnce(accepted()).mockResolvedValueOnce(job());
		await fireEvent.input(screen.getByPlaceholderText('Keywords (body/subject search)'), { target: { value: 'evidence' } });
		await startSearch();
		await screen.findByText('Evidence');
		api.fetch.mockResolvedValueOnce(json(cases));
		authGeneration.update((generation) => generation + 1);
		await waitFor(() => expect(screen.getByRole('button', { name: 'Search' })).toBeEnabled());
		expect(screen.queryByText('Evidence')).not.toBeInTheDocument();
		expect(api.fetch.mock.calls.filter((call) => call[0] === '/admin/ediscovery/cases')).toHaveLength(2);
	});
	it('discards a pending export across same-turn loss and restoration of compliance.write', async () => {
		await renderPage(); await chooseCase();
		const delayed = defer();
		api.fetch.mockResolvedValueOnce(accepted()).mockResolvedValueOnce(job()).mockReturnValueOnce(delayed.pending);
		await fireEvent.input(screen.getByPlaceholderText('Keywords (body/subject search)'), { target: { value: 'evidence' } });
		await startSearch();
		await fireEvent.click(await screen.findByRole('checkbox', { name: /Evidence.*legal@test/ }));
		await fireEvent.click(screen.getByRole('button', { name: 'Export (1)' }));
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Export' }));
		const signal = (api.fetch.mock.calls[3][1] as RequestInit).signal;
		grant(['reports.read', 'mail.export']);
		grant();
		expect(signal?.aborted).toBe(true);
		delayed.release(mboxResponse());
		await waitFor(() => expect(screen.getByRole('button', { name: 'Search' })).toBeEnabled());
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(screen.queryByText('Evidence')).not.toBeInTheDocument();
		expect(createObjectURLMock).not.toHaveBeenCalled();
		expect(api.fetch).toHaveBeenCalledTimes(4);
	});
	it('clears evidence and cancels a pending export when impersonation changes', async () => {
		await renderPage(); await chooseCase();
		api.fetch.mockResolvedValueOnce(accepted()).mockResolvedValueOnce(job());
		await fireEvent.input(screen.getByPlaceholderText('Keywords (body/subject search)'), { target: { value: 'evidence' } });
		await startSearch(); await screen.findByText('Evidence');
		await fireEvent.click(screen.getByRole('checkbox', { name: /Evidence.*legal@test/ }));
		await fireEvent.click(screen.getByRole('button', { name: 'Export (1)' }));
		const dialog = await screen.findByRole('dialog');
		const delayed = defer();
		api.fetch.mockReturnValueOnce(delayed.pending);
		await fireEvent.click(within(dialog).getByRole('button', { name: /export/i }));
		await waitFor(() => expect(api.fetch).toHaveBeenCalledTimes(4));
		const signal = (api.fetch.mock.calls[3][1] as RequestInit).signal;
		api.fetch.mockResolvedValueOnce(json(cases));
		impersonating.set(true);
		await waitFor(() => expect(screen.getByRole('button', { name: 'Search' })).toBeEnabled());
		expect(screen.queryByText('Evidence')).not.toBeInTheDocument();
		expect(signal?.aborted).toBe(true);
		delayed.release(mboxResponse());
		await Promise.resolve(); await Promise.resolve(); await Promise.resolve();
		expect(createObjectURLMock).not.toHaveBeenCalled();
		expect(screen.queryByText('Browser download requested.')).not.toBeInTheDocument();
	});
	it('aborts a pending hold on unmount and ignores its late receipt', async () => {
		const view = await renderMountedPage(); await chooseCase();
		api.fetch.mockResolvedValueOnce(accepted()).mockResolvedValueOnce(job());
		await fireEvent.input(screen.getByPlaceholderText('Keywords (body/subject search)'), { target: { value: 'evidence' } });
		await startSearch();
		await screen.findByText('Evidence');
		await fireEvent.click(screen.getByRole('checkbox', { name: /Evidence.*legal@test/ }));
		await fireEvent.click(screen.getByRole('button', { name: 'Hold (1)' }));
		const dialog = await screen.findByRole('dialog');
		const delayed = defer();
		api.fetch.mockReturnValueOnce(delayed.pending);
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Place on hold' }));
		await waitFor(() => expect(api.fetch).toHaveBeenCalledTimes(4));
		const signal = (api.fetch.mock.calls[3][1] as RequestInit).signal;
		view.unmount();
		expect(signal?.aborted).toBe(true);
		delayed.release(json({ held: 1, total: 1 }));
		await Promise.resolve(); await Promise.resolve(); await Promise.resolve();
		expect(toasts).toHaveLength(0);
	});
	it('aborts a pending poll on unmount and ignores its late evidence', async () => {
		const view = await renderMountedPage(); await chooseCase();
		await fireEvent.input(screen.getByPlaceholderText('Keywords (body/subject search)'), { target: { value: 'evidence' } });
		const delayed = defer();
		api.fetch.mockResolvedValueOnce(accepted()).mockReturnValueOnce(delayed.pending);
		const search = startSearch();
		await waitFor(() => expect(api.fetch).toHaveBeenCalledTimes(3));
		const signal = (api.fetch.mock.calls[2][1] as RequestInit).signal;
		view.unmount();
		expect(signal?.aborted).toBe(true);
		delayed.release(job());
		await search;
		expect(api.fetch).toHaveBeenCalledTimes(3);
	});

	function capturePolls() {
		let poll: (() => void | Promise<void>) | undefined;
		const realSetTimeout = globalThis.setTimeout;
		const timer = vi.spyOn(globalThis, 'setTimeout').mockImplementation(((callback: (...args: unknown[]) => void, delay?: number, ...args: unknown[]) => {
			if (delay === 2000) { poll = () => callback(...args); return 1; }
			return realSetTimeout(callback, delay, ...args);
		}) as typeof setTimeout);
		return {
			async take() {
				await waitFor(() => expect(poll).toBeTypeOf('function'));
				const run = poll;
				poll = undefined;
				await run?.();
			},
			restore() { timer.mockRestore(); }
		};
	}

	it('shows pending then running progress before complete evidence', async () => {
		await renderPage(); await chooseCase();
		const polls = capturePolls();
		try {
			api.fetch.mockResolvedValueOnce(accepted())
				.mockResolvedValueOnce(job({ status: 'pending', resultCount: undefined }, null))
				.mockResolvedValueOnce(job({ status: 'running', resultCount: undefined }, null))
				.mockResolvedValueOnce(job());
			await fireEvent.input(screen.getByPlaceholderText('Keywords (body/subject search)'), { target: { value: 'evidence' } });
			await fireEvent.click(screen.getByRole('button', { name: 'Search' }));
			await polls.take();
			expect(await screen.findByText('Searching… pending')).toBeVisible();
			await polls.take();
			expect(await screen.findByText('Searching… running')).toBeVisible();
			await polls.take();
			expect(await screen.findByText('Evidence')).toBeVisible();
			expect(screen.getByText('1 results (complete)')).toBeVisible();
		} finally { polls.restore(); }
	});

	it('stops on an unknown poll status and permits a new user search', async () => {
		await renderPage(); await chooseCase();
		const polls = capturePolls();
		try {
			api.fetch.mockResolvedValueOnce(accepted()).mockResolvedValueOnce(job({ status: 'paused' }, null))
				.mockResolvedValueOnce(accepted(13)).mockResolvedValueOnce(job({ id: 13 }));
			await fireEvent.input(screen.getByPlaceholderText('Keywords (body/subject search)'), { target: { value: 'evidence' } });
			await fireEvent.click(screen.getByRole('button', { name: 'Search' }));
			await polls.take();
			expect(await screen.findByRole('alert')).toHaveTextContent('The search status response was invalid.');
			expect(screen.getByRole('button', { name: 'Search' })).toBeEnabled();
			await fireEvent.click(screen.getByRole('button', { name: 'Search' }));
			await polls.take();
			expect(await screen.findByText('Evidence')).toBeVisible();
			expect(screen.queryByRole('alert')).not.toBeInTheDocument();
		} finally { polls.restore(); }
	});

	it('shows unbound count-only and missing-total complete statuses', async () => {
		await renderPage();
		const input = screen.getByPlaceholderText('Keywords (body/subject search)');
		api.fetch.mockResolvedValueOnce(accepted(12)).mockResolvedValueOnce(job({ caseId: null, resultCount: 3 }, null))
			.mockResolvedValueOnce(accepted(13)).mockResolvedValueOnce(job({ id: 13, caseId: null, resultCount: undefined }, null));
		await fireEvent.input(input, { target: { value: 'evidence' } });
		await startSearch();
		expect(await screen.findByText('This query matched 3 messages. Choose an active case and search again to review evidence.')).toBeVisible();
		expect(screen.queryByRole('checkbox')).not.toBeInTheDocument();
		await startSearch();
		expect(await screen.findByText('This search is not bound to a case and no total was returned.')).toBeVisible();
		expect(screen.queryByRole('checkbox')).not.toBeInTheDocument();
	});

	it('withdraws after a 401 poll following an accepted search', async () => {
		await renderPage(); await chooseCase();
		api.fetch.mockResolvedValueOnce(accepted()).mockRejectedValueOnce(failure(401));
		await fireEvent.input(screen.getByPlaceholderText('Keywords (body/subject search)'), { target: { value: 'evidence' } });
		await startSearch();
		expect(await screen.findByText('Your session is no longer authorized.')).toBeVisible();
		expect(screen.queryByRole('combobox', { name: 'Case' })).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: /retry/i })).not.toBeInTheDocument();
	});

	it.each([
		{ label: 'a 503 response', reply: () => Promise.reject(failure(503)) },
		{ label: 'an invalid response', reply: () => Promise.resolve(json({ held: 2, total: 1 })) }
	])('blocks hold replay after $label', async ({ reply }) => {
		await renderPage(); await chooseCase();
		api.fetch.mockResolvedValueOnce(accepted()).mockResolvedValueOnce(job()).mockImplementationOnce(reply);
		await fireEvent.input(screen.getByPlaceholderText('Keywords (body/subject search)'), { target: { value: 'evidence' } });
		await startSearch();
		await screen.findByText('Evidence');
		await fireEvent.click(screen.getByRole('checkbox', { name: /Evidence.*legal@test/ }));
		await fireEvent.click(screen.getByRole('button', { name: 'Hold (1)' }));
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Place on hold' }));
		expect(await screen.findByRole('alert')).toHaveTextContent(/could not be confirmed/);
		expect(screen.getByRole('button', { name: 'Hold (1)' })).toBeDisabled();
		expect(api.fetch).toHaveBeenCalledTimes(4);
		expect(api.fetch.mock.calls[3][0]).toBe('/admin/ediscovery/hold');
		expect(toasts.some((item) => item.variant === 'success')).toBe(false);
	});

	it('deduplicates repeated export confirmation gestures', async () => {
		await renderPage(); await chooseCase();
		let release!: (response: Response) => void;
		const pending = new Promise<Response>((resolve) => { release = resolve; });
		api.fetch.mockResolvedValueOnce(accepted()).mockResolvedValueOnce(job()).mockReturnValueOnce(pending);
		await fireEvent.input(screen.getByPlaceholderText('Keywords (body/subject search)'), { target: { value: 'evidence' } });
		await startSearch();
		await screen.findByText('Evidence');
		await fireEvent.click(screen.getByRole('checkbox', { name: /Evidence.*legal@test/ }));
		await fireEvent.click(screen.getByRole('button', { name: 'Export (1)' }));
		const dialog = await screen.findByRole('dialog');
		const confirm = within(dialog).getByRole('button', { name: /export/i });
		await fireEvent.click(confirm);
		await fireEvent.click(confirm);
		expect(api.fetch).toHaveBeenCalledTimes(4);
		expect(api.fetch.mock.calls.filter((call) => call[0] === '/admin/ediscovery/export?caseId=7&ids=4')).toHaveLength(1);
		release(mboxResponse());
		await waitFor(() => expect(createObjectURLMock).toHaveBeenCalledTimes(1));
	});

	it.each([
		{
			label: 'an interrupted download stream',
			reply: () => new Response(new ReadableStream<Uint8Array>({
				start(controller) {
					controller.enqueue(new TextEncoder().encode(mbox.slice(0, 48)));
					controller.error(new Error('stream interrupted'));
				}
			}), { status: 200, headers: { 'content-type': 'application/mbox', 'content-disposition': 'attachment; filename=ediscovery-20260101-000000.mbox' } })
		},
		{
			label: 'an invalid binary payload',
			reply: () => new Response(new TextEncoder().encode('not an mbox'), { status: 200, headers: { 'content-type': 'application/mbox', 'content-disposition': 'attachment; filename=ediscovery-20260101-000000.mbox' } })
		}
	])('does not hand off $label', async ({ reply }) => {
		await renderPage(); await chooseCase();
		api.fetch.mockResolvedValueOnce(accepted()).mockResolvedValueOnce(job()).mockResolvedValueOnce(reply());
		await fireEvent.input(screen.getByPlaceholderText('Keywords (body/subject search)'), { target: { value: 'evidence' } });
		await startSearch();
		await screen.findByText('Evidence');
		await fireEvent.click(screen.getByRole('checkbox', { name: /Evidence.*legal@test/ }));
		await fireEvent.click(screen.getByRole('button', { name: 'Export (1)' }));
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: /export/i }));
		expect(await screen.findByRole('alert')).toBeVisible();
		expect(createObjectURLMock).not.toHaveBeenCalled();
		expect(clickedAnchor).toBeUndefined();
		expect(open).not.toHaveBeenCalled();
		expect(toasts.some((item) => item.variant === 'success')).toBe(false);
	});

	it('describes partial and capped evidence result sets', async () => {
		await renderPage(); await chooseCase();
		const input = screen.getByPlaceholderText('Keywords (body/subject search)');
		const capped = Array.from({ length: 500 }, (_, index) => ({
			id: 100 + index, subject: `Caps ${index}`, from: `sender${index}@caps.test`,
			mailbox: 'legal@caps.test', receivedAt: '2026-01-01T00:00:00Z'
		}));
		api.fetch.mockResolvedValueOnce(accepted(12)).mockResolvedValueOnce(job({ resultCount: 5 }))
			.mockResolvedValueOnce(accepted(13)).mockResolvedValueOnce(job({ id: 13, keywords: 'capped', resultCount: 501 }, capped));
		await fireEvent.input(input, { target: { value: 'evidence' } });
		await startSearch();
		expect(await screen.findByText('Showing 1 of 5 messages. Actions apply only to visible rows.')).toBeVisible();
		await fireEvent.input(input, { target: { value: 'capped' } });
		await startSearch();
		expect(await screen.findByText('Showing the first 500 of 501 messages. Actions apply only to visible rows.')).toBeVisible();
	});

	it('reflects applied search metadata and clears it when filters are edited', async () => {
		await renderPage(); await chooseCase();
		const input = screen.getByPlaceholderText('Keywords (body/subject search)');
		api.fetch.mockResolvedValueOnce(accepted()).mockResolvedValueOnce(job({ keywords: 'contract', fromAddr: 'sender@caps.test', dateFrom: '2026-01-01', dateTo: '2026-01-31' }));
		await fireEvent.input(input, { target: { value: 'contract' } });
		await fireEvent.input(screen.getByLabelText('From address'), { target: { value: 'sender@caps.test' } });
		await fireEvent.input(screen.getByLabelText('Start date'), { target: { value: '2026-01-01' } });
		await fireEvent.input(screen.getByLabelText('End date'), { target: { value: '2026-01-31' } });
		await startSearch();
		const applied = await screen.findByText('Applied filters');
		expect(applied.parentElement).toHaveTextContent('Case Alpha (#7) · Keywords contract · From address sender@caps.test · From date 2026-01-01 · To date 2026-01-31');
		await fireEvent.input(input, { target: { value: 'contract updated' } });
		expect(screen.queryByText('Applied filters')).not.toBeInTheDocument();
		expect(screen.queryByText('Evidence')).not.toBeInTheDocument();
		expect(screen.queryByRole('checkbox')).not.toBeInTheDocument();
	});

	it.each([
		{ subject: '   ', id: 914, mailbox: 'blank-subject-914-spaces@example.test' },
		{ subject: '\t\n ', id: 915, mailbox: 'blank-subject-914-tabs@example.test' },
	])('labels a whitespace-only subject with (no subject) in evidence and both confirmations for $mailbox', async ({ subject, id, mailbox }) => {
		const keyword = 'blank-subject-914';
		const blankRows: Row[] = [{ id, subject, from: 'custodian@example.test', mailbox, receivedAt: '2026-02-01T00:00:00Z' }];
		await renderPage();
		await chooseCase();
		api.fetch.mockResolvedValueOnce(accepted()).mockResolvedValueOnce(job({ keywords: keyword }, blankRows));
		await fireEvent.input(screen.getByPlaceholderText('Keywords (body/subject search)'), { target: { value: keyword } });
		await startSearch();
		expect(await screen.findByText('(no subject)')).toBeVisible();
		expect(screen.getByText('1 results (complete)')).toBeInTheDocument();
		const applied = await screen.findByText('Applied filters');
		expect(applied.parentElement).toHaveTextContent(`Case Alpha (#7) · Keywords ${keyword}`);
		const checkbox = screen.getByRole('checkbox', {
			name: (accessibleName) => accessibleName.includes('(no subject)') && accessibleName.includes(mailbox),
		});
		expect(checkbox).toBeEnabled();
		await fireEvent.click(checkbox);
		await fireEvent.click(screen.getByRole('button', { name: 'Hold (1)' }));
		const holdDialog = await screen.findByRole('dialog');
		expect(within(holdDialog).getByText(/\(no subject\)/)).toBeVisible();
		await fireEvent.click(within(holdDialog).getByRole('button', { name: 'Cancel' }));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: 'Export (1)' }));
		const exportDialog = await screen.findByRole('dialog');
		expect(within(exportDialog).getByText(/\(no subject\)/)).toBeVisible();
		await fireEvent.click(within(exportDialog).getByRole('button', { name: 'Cancel' }));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(api.fetch).toHaveBeenCalledTimes(3);
	});
	it('restores focus to the export trigger when Cancel closes the dialog without a request', async () => {
		await renderPage(); await chooseCase();
		api.fetch.mockResolvedValueOnce(accepted()).mockResolvedValueOnce(job());
		await fireEvent.input(screen.getByPlaceholderText('Keywords (body/subject search)'), { target: { value: 'evidence' } });
		await startSearch();
		await screen.findByText('Evidence');
		await fireEvent.click(screen.getByRole('checkbox', { name: /Evidence.*legal@test/ }));
		const trigger = screen.getByRole('button', { name: 'Export (1)' });
		await fireEvent.click(trigger);
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		await waitFor(() => expect(trigger).toHaveFocus());
		expect(api.fetch).toHaveBeenCalledTimes(3);
	});

	it('reports an unauthorized export confirmation as a session failure', async () => {
		await renderPage(); await chooseCase();
		api.fetch.mockResolvedValueOnce(accepted()).mockResolvedValueOnce(job()).mockRejectedValueOnce(failure(401));
		await fireEvent.input(screen.getByPlaceholderText('Keywords (body/subject search)'), { target: { value: 'evidence' } });
		await startSearch();
		await screen.findByText('Evidence');
		await fireEvent.click(screen.getByRole('checkbox', { name: /Evidence.*legal@test/ }));
		await fireEvent.click(screen.getByRole('button', { name: 'Export (1)' }));
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Export' }));
		expect(await screen.findByText('Your session is no longer authorized.')).toBeVisible();
		expect(createObjectURLMock).not.toHaveBeenCalled();
	});
});
