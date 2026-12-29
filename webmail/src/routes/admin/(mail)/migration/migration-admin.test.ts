import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { jmapSession } from '$lib/stores/session';
import { setLocale } from '$lib/i18n';

const api = vi.hoisted(() => ({ getConfig: vi.fn(), saveIMAP: vi.fn(), saveEWS: vi.fn(), saveM365: vi.fn(), deleteConfig: vi.fn(), connectUrl: vi.fn() }));
vi.mock('$lib/admin/client', () => ({
	getGlobalSourceConfig: api.getConfig, saveGlobalIMAPConfig: api.saveIMAP,
	saveGlobalEWSConfig: api.saveEWS, saveM365Config: api.saveM365,
	deleteGlobalSourceConfig: api.deleteConfig, getM365ConnectUrl: api.connectUrl
}));
const downloadBlob = vi.hoisted(() => vi.fn());
vi.mock('$lib/utils/downloadBlob', () => ({ downloadBlob }));
import Page from './+page.svelte';

const jobs = [
	{ id: 1, user_id: 5, source_type: 'imap', status: 'pending', conflict_strategy: 'merge', progress: { pct: 25, items_done: 25, items_total: 100, speed: 5, eta: '15m' }, error_log: [], started_at: '2026-07-20T00:00:00Z', completed_at: null, created_at: '2026-07-20T00:00:00Z' },
	{ id: 2, user_id: 6, source_type: 'ews', status: 'failed', conflict_strategy: '', progress: {}, error_log: ['authentication failed'], started_at: null, completed_at: null, created_at: '2026-07-20T00:00:00Z' },
	{ id: 3, user_id: 7, source_type: 'm365', status: 'completed', conflict_strategy: 'skip', progress: { pct: 100, items_done: 10, items_total: 10, speed: 1 }, error_log: [], started_at: '2026-07-20T00:00:00Z', completed_at: '2026-07-20T01:00:00Z', created_at: '2026-07-20T00:00:00Z' }
];

function ok(body: unknown = {}, status = 200, headers: Record<string, string> = {}) {
	return Promise.resolve({ ok: status >= 200 && status < 300, status, headers: new Headers(headers), json: async () => body, text: async () => typeof body === 'string' ? body : JSON.stringify(body) });
}
function deferred<T>() {
	let resolve!: (value: T | PromiseLike<T>) => void;
	let reject!: (reason?: unknown) => void;
	const promise = new Promise<T>((res, rej) => { resolve = res; reject = rej; });
	return { promise, resolve, reject };
}
function grant() {
	jmapSession.set({ accounts: {}, primaryAccounts: {}, capabilities: { 'urn:setjoin:params:jmap:mail': { admin: { consoles: ['mail'], permissions: ['mail.pipeline'] } } } } as never);
}
async function renderPage() {
	const r = await renderAsUser(Page, {}, { isAdmin: true }); grant();
	await waitFor(() => expect(screen.queryAllByText('Loading...')).toHaveLength(0));
	return r;
}

describe('admin migration workflows', () => {
	beforeEach(() => {
		resetStores(); vi.clearAllMocks();
		api.getConfig.mockImplementation(async (type: string) => {
			if (type === 'imap') return { host: 'imap.source.test', port: 993, tls_mode: 'tls' };
			if (type === 'ews') return { serverURL: 'https://exchange.test/EWS/Exchange.asmx', username: 'CORP\\svc', password: 'stored', authMode: 'impersonation' };
			return { client_id: 'client-id', client_secret: 'secret', tenant_id: 'tenant-id', cloud: 'global' };
		});
		api.saveIMAP.mockResolvedValue({}); api.saveEWS.mockResolvedValue({}); api.saveM365.mockResolvedValue({}); api.deleteConfig.mockResolvedValue({}); api.connectUrl.mockReturnValue('/api/admin/migration/m365/connect');
		vi.stubGlobal('fetch', vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
			const url = String(input);
			if (url === '/auth/me') return ok({ id: 1, email: 'admin@test', isAdmin: true, hasMailbox: true });
			if (url === '/api/admin/migration/jobs') return ok(jobs);
			if (url === '/api/admin/migration/test-connection') return ok({});
			if (url === '/api/admin/migration/start') return ok({ ids: ['101'], status: 'pending' }, 201);
			if (/\/api\/admin\/migration\/jobs\/\d+\/(cancel|retry)/.test(url) && init?.method === 'POST') return ok({});
			throw new Error(`Unstubbed fetch: ${url}`);
		}));
	});
	afterEach(() => { setLocale('en'); vi.unstubAllGlobals(); resetStores(); });

	it('loads, edits, saves, tests, and explains an IMAP source', async () => {
		await renderPage();
		expect(screen.getByDisplayValue('imap.source.test')).toBeInTheDocument();
		await fireEvent.input(screen.getByLabelText('IMAP Host'), { target: { value: 'imap.changed.test' } });
		await fireEvent.input(screen.getByLabelText('Port'), { target: { value: '143' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Save IMAP Config' }));
		await waitFor(() => expect(api.saveIMAP).toHaveBeenCalledWith({ host: 'imap.changed.test', port: 143, tls_mode: 'tls' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Test Connection' }));
		await waitFor(() => expect(screen.getByText(/Connected: Connection successful/)).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: 'Show Setup Guide' }));
		expect(screen.getByText('IMAP Connection Requirements')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Download Template' }));
		expect(downloadBlob).toHaveBeenCalledWith(expect.any(Blob), 'migration-template.csv');
	});

	it.each(['CORP\\svc', 'svc@example.test'])('preserves EWS username %s through connection test, save and per-user migration', async (username) => {
		await renderPage();
		api.getConfig.mockResolvedValueOnce({ serverURL: 'https://exchange.test/EWS/Exchange.asmx', username, authMode: 'impersonation' });
		await fireEvent.click(screen.getByRole('button', { name: 'Exchange EWS' }));
		await waitFor(() => expect(screen.getByDisplayValue('https://exchange.test/EWS/Exchange.asmx')).toBeInTheDocument());
		await fireEvent.click(screen.getByLabelText('Per-User Credentials'));
		// S19: saving requires re-entering the service-account password — a blank
		// save would clear the stored credential.
		await fireEvent.input(screen.getByLabelText('Password'), { target: { value: 'svc-pass' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Test Connection' }));
		await waitFor(() => {
			const call = vi.mocked(fetch).mock.calls.find(([url]) => String(url) === '/api/admin/migration/test-connection');
			expect(JSON.parse(String(call?.[1]?.body))).toMatchObject({ source_type: 'ews', username });
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Save EWS Config' }));
		await waitFor(() => expect(api.saveEWS).toHaveBeenCalledWith(expect.objectContaining({ serverURL: 'https://exchange.test/EWS/Exchange.asmx', username, authMode: 'per_user', password: 'svc-pass' })));
		await fireEvent.click(screen.getByRole('button', { name: '+ Add User' }));
		await fireEvent.input(screen.getByLabelText('Source Email'), { target: { value: ' source@test ' } });
		await fireEvent.input(screen.getByLabelText('Target Email'), { target: { value: ' target@test ' } });
		await fireEvent.input(screen.getByPlaceholderText('User password'), { target: { value: 'source password' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Add' }));
		expect(screen.getByText('source@test')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Start Migration (1 user)' }));
		await waitFor(() => {
			const call = (fetch as ReturnType<typeof vi.fn>).mock.calls.find(([url]) => String(url) === '/api/admin/migration/start');
			expect(JSON.parse(String(call?.[1]?.body))).toEqual(expect.objectContaining({ source_type: 'ews', ews_username: username, auth_mode: 'per_user', targets: [{ source_email: 'source@test', target_email: 'target@test', password: 'source password' }] }));
		});
	});

	it('saves and disconnects Microsoft 365 configuration and exposes RBAC guidance', async () => {
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'Microsoft 365' }));
		await waitFor(() => expect(screen.getByDisplayValue('client-id')).toBeInTheDocument());
		// S19: the GET-returned secret is never bound into the form; type it.
		await fireEvent.input(screen.getByLabelText('Client Secret'), { target: { value: 'secret' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		await waitFor(() => expect(api.saveM365).toHaveBeenCalledWith({ client_id: 'client-id', client_secret: 'secret', cloud: 'global' }));
		await fireEvent.click(screen.getByRole('button', { name: /Permission scoping/ }));
		expect(screen.getByText(/New-ApplicationAccessPolicy/)).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Disconnect' }));
		await waitFor(() => expect(api.deleteConfig).toHaveBeenCalledWith('m365'));
	});

	it('imports CSV preview and exercises job detail, retry, cancel, and bulk selection', async () => {
		const { container } = await renderPage();
		const csv = new File(['source_email,target_email,password\na@test,b@test,pw\ninvalid,'], 'targets.csv', { type: 'text/csv' });
		const input = container.querySelector('input[type="file"][accept=".csv"]') as HTMLInputElement;
		Object.defineProperty(input, 'files', { configurable: true, value: [csv] });
		await fireEvent.change(input);
		// T55: the preview reconciles every data row; only valid rows can be imported.
		await waitFor(() => expect(screen.getByText('CSV Preview: targets.csv')).toBeInTheDocument());
		expect(screen.getByText('Total: 2')).toBeInTheDocument();
		expect(screen.getByText('Valid: 1')).toBeInTheDocument();
		expect(screen.getByText('Needs correction: 1')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Import valid (1)' }));
		expect(screen.getByText('a@test')).toBeInTheDocument();

		// T55: details are expanded via an explicit aria-expanded button, not a clickable row.
		const failedRow = screen.getAllByText('Failed').map((el) => el.closest('tr')).find(Boolean);
		expect(failedRow).not.toBeNull();
		expect(failedRow).not.toHaveAttribute('role', 'button');
		await fireEvent.click(screen.getByRole('button', { name: 'Details for job 2' }));
		expect(screen.getAllByText('authentication failed').length).toBeGreaterThan(0);
		await fireEvent.click(screen.getAllByRole('button', { name: 'Retry' })[0]);
		await waitFor(() => expect(fetch).toHaveBeenCalledWith('/api/admin/migration/jobs/2/retry', expect.objectContaining({ method: 'POST', credentials: 'include', signal: expect.any(AbortSignal) })));

		// T55: Cancel opens a confirmation dialog; nothing is POSTed before confirm.
		await fireEvent.click(screen.getByRole('button', { name: 'Cancel job 1' }));
		expect(screen.getByRole('dialog')).toBeInTheDocument();
		const cancelUrl = '/api/admin/migration/jobs/1/cancel';
		expect((fetch as ReturnType<typeof vi.fn>).mock.calls.filter(([url]) => String(url) === cancelUrl)).toHaveLength(0);
		await fireEvent.click(screen.getByRole('button', { name: 'Confirm cancel (1)' }));
		await waitFor(() => expect(fetch).toHaveBeenCalledWith('/api/admin/migration/jobs/1/cancel', expect.objectContaining({ method: 'POST', credentials: 'include', signal: expect.any(AbortSignal) })));
	});

	it('renders Feature-OFF on 404 and Service-Unavailable on 503 for migration jobs (EN & ZH)', async () => {
		vi.stubGlobal('fetch', vi.fn((input: RequestInfo | URL) => {
			const url = String(input);
			if (url === '/auth/me') return ok({ id: 1, email: 'admin@test', isAdmin: true, hasMailbox: true });
			if (url === '/api/admin/migration/jobs') {
				return Promise.resolve({
					ok: false,
					status: 404,
					headers: new Headers({ 'x-request-id': 'req-mig-404' }),
					json: async () => ({}),
					text: async () => ''
				});
			}
			throw new Error(`Unstubbed fetch: ${url}`);
		}));
		api.getConfig.mockResolvedValueOnce(null);

		const { unmount } = await renderAsUser(Page, {}, { isAdmin: true });
		jmapSession.set({ accounts: {}, primaryAccounts: {}, capabilities: { 'urn:setjoin:params:jmap:mail': { admin: { consoles: ['system'], permissions: ['system.config'] } } } } as never);
		await waitFor(() => expect(screen.getByText('Feature disabled')).toBeInTheDocument());
		expect(screen.getByRole('link', { name: 'Open Feature Registry' })).toHaveAttribute('href', '/admin/features');
		expect(screen.queryByText(/Request failed \(404\)/)).not.toBeInTheDocument();
		unmount();

		setLocale('zh');
		vi.stubGlobal('fetch', vi.fn((input: RequestInfo | URL) => {
			const url = String(input);
			if (url === '/auth/me') return ok({ id: 1, email: 'admin@test', isAdmin: true, hasMailbox: true });
			if (url === '/api/admin/migration/jobs') {
				return Promise.resolve({
					ok: false,
					status: 503,
					headers: new Headers({ 'x-request-id': 'req-mig-503' }),
					json: async () => ({}),
					text: async () => ''
				});
			}
			throw new Error(`Unstubbed fetch: ${url}`);
		}));
		api.getConfig.mockRejectedValueOnce(Object.assign(new Error('Request failed (503)'), { status: 503, requestId: 'req-mig-503' }));
		await renderAsUser(Page, {}, { isAdmin: true });
		await waitFor(() => expect(screen.getByText('服务暂时不可用')).toBeInTheDocument());
		expect(screen.getByText('req-mig-503')).toBeInTheDocument();
	});
});

async function addTargetRow(sourceEmail: string, targetEmail: string) {
	await fireEvent.click(screen.getByRole('button', { name: '+ Add User' }));
	await fireEvent.input(screen.getByLabelText('Source Email'), { target: { value: sourceEmail } });
	await fireEvent.input(screen.getByLabelText('Target Email'), { target: { value: targetEmail } });
	await fireEvent.input(screen.getByPlaceholderText('User password'), { target: { value: 'fixture-only' } });
	await fireEvent.click(screen.getByRole('button', { name: 'Add' }));
}

describe('T54 migration source configuration and start result visibility', () => {
	beforeEach(() => {
		resetStores(); vi.clearAllMocks();
		api.getConfig.mockImplementation(async (type: string) => {
			if (type === 'imap') return { host: 'imap.source.test', port: 993, tls_mode: 'tls' };
			if (type === 'ews') return { serverURL: 'https://exchange.test/EWS/Exchange.asmx', username: 'CORP\\svc', password: '', authMode: 'impersonation' };
			return { client_id: 'client-id', client_secret: '', tenant_id: 'tenant-id', cloud: 'global' };
		});
		api.saveIMAP.mockResolvedValue({}); api.saveEWS.mockResolvedValue({}); api.saveM365.mockResolvedValue({});
		api.deleteConfig.mockResolvedValue({}); api.connectUrl.mockReturnValue('/api/admin/migration/m365/connect');
		vi.stubGlobal('fetch', vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
			const url = String(input);
			if (url === '/auth/me') return ok({ id: 1, email: 'admin@test', isAdmin: true, hasMailbox: true });
			if (url === '/api/admin/migration/jobs') return ok(jobs);
			if (url === '/api/admin/migration/start') return ok({ ids: ['101'], status: 'pending' }, 201);
			if (/\/api\/admin\/migration\/jobs\/\d+\/(cancel|retry)/.test(url) && init?.method === 'POST') return ok({});
			throw new Error(`Unstubbed fetch: ${url}`);
		}));
	});
	afterEach(() => { setLocale('en'); vi.unstubAllGlobals(); resetStores(); });

	it('R1/R4: first jobs failure is unread, Retry confirms empty, and the empty CTA focuses source config', async () => {
		let jobsCalls = 0;
		vi.stubGlobal('fetch', vi.fn((input: RequestInfo | URL) => {
			const url = String(input);
			if (url === '/auth/me') return ok({ id: 1, email: 'admin@test', isAdmin: true, hasMailbox: true });
			if (url === '/api/admin/migration/jobs') {
				jobsCalls += 1;
				return jobsCalls === 1 ? ok({}, 500) : ok([]);
			}
			throw new Error(`Unstubbed fetch: ${url}`);
		}));
		const scroll = vi.fn();
		const scrollDescriptor = Object.getOwnPropertyDescriptor(Element.prototype, 'scrollIntoView');
		Object.defineProperty(HTMLElement.prototype, 'scrollIntoView', { configurable: true, value: scroll });
		try {
			await renderPage();
			await waitFor(() => expect(screen.getByText('Migration jobs have not been read yet')).toBeInTheDocument());
			expect(screen.getByText('Last updated: Not yet')).toBeInTheDocument();
			expect(screen.queryByText('No migration jobs yet')).not.toBeInTheDocument();
			expect(screen.queryByText('Total Jobs')).not.toBeInTheDocument();
			expect(screen.queryByText('Set up source configuration')).not.toBeInTheDocument();
			const unreadAlert = screen.getByText('Migration jobs have not been read yet').closest('[role="alert"]') as HTMLElement;
			expect(within(unreadAlert).getByRole('button', { name: 'Retry' })).toBeInTheDocument();

			await fireEvent.click(within(unreadAlert).getByRole('button', { name: 'Retry' }));
			await waitFor(() => expect(screen.getByText('No migration jobs yet')).toBeInTheDocument());
			expect(screen.queryByText('Last updated: Not yet')).not.toBeInTheDocument();
			expect(screen.queryByText('Total Jobs')).not.toBeInTheDocument();
			expect(screen.getByText('Set up source configuration')).toBeInTheDocument();

			await fireEvent.click(screen.getByRole('button', { name: 'Set up source configuration' }));
			expect(scroll).toHaveBeenCalled();
			expect(document.activeElement).toBe(document.getElementById('migration-source-tab-imap'));
		} finally {
			if (scrollDescriptor) Object.defineProperty(Element.prototype, 'scrollIntoView', scrollDescriptor);
			else delete (HTMLElement.prototype as unknown as { scrollIntoView?: unknown }).scrollIntoView;
		}
	});

	it('R2: a failed refresh keeps rows and last-updated time, labels the list stale, and Retry replaces it', async () => {
		let jobsCalls = 0;
		const retry = deferred<unknown>();
		const refresh = deferred<unknown>();
		const retryRequest = vi.fn(() => retry.promise);
		const replacement = {
			...jobs[0], id: 9, user_id: 19, source_type: 'imap', status: 'failed', error_log: ['brand-new-error'],
		};
		vi.stubGlobal('fetch', vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
			const url = String(input);
			if (url === '/auth/me') return ok({ id: 1, email: 'admin@test', isAdmin: true, hasMailbox: true });
			if (url === '/api/admin/migration/jobs') {
				jobsCalls += 1;
				if (jobsCalls === 1) return ok(jobs);
				if (jobsCalls === 2) return refresh.promise;
				return ok([replacement]);
			}
			if (url === '/api/admin/migration/jobs/2/retry' && init?.method === 'POST') return retryRequest();
			throw new Error(`Unstubbed fetch: ${url}`);
		}));
		await renderPage();
		await waitFor(() => expect(screen.getByText('25%')).toBeInTheDocument());
		const updatedBefore = screen.getByText(/^Last updated:/).textContent;
		expect(updatedBefore).not.toBe('Last updated: Not yet');

		// A job action triggers a refresh; that refresh fails.
		const retryJob = screen.getByRole('button', { name: 'Retry' });
		await fireEvent.click(retryJob);
		expect(retryJob).toBeDisabled();
		await fireEvent.click(retryJob);
		expect(retryRequest).toHaveBeenCalledTimes(1);
		retry.resolve(ok({}));
		await waitFor(() => expect(jobsCalls).toBe(2));
		expect(retryJob).toBeDisabled();
		refresh.resolve(ok({}, 500));
		await waitFor(() => expect(screen.getByText('Could not refresh the migration jobs')).toBeInTheDocument());
		expect(retryJob).toBeDisabled();
		expect(screen.getAllByText('Failed').length).toBeGreaterThan(0);
		expect(screen.queryByText('No migration jobs yet')).not.toBeInTheDocument();
		expect(screen.getByText(/^Last updated:/).textContent).toBe(updatedBefore);
		const staleAlert = screen.getByText('Could not refresh the migration jobs').closest('[role="alert"]') as HTMLElement;
		expect(within(staleAlert).getByRole('button', { name: 'Retry' })).toBeInTheDocument();

		await fireEvent.click(within(staleAlert).getByRole('button', { name: 'Retry' }));
		await waitFor(() => expect(screen.queryByText('Could not refresh the migration jobs')).not.toBeInTheDocument());
		await waitFor(() => expect(screen.getByText('9')).toBeInTheDocument());
		expect(screen.getByRole('button', { name: 'Retry' })).toBeEnabled();
		// T55: rows are not clickable buttons; details open through the explicit control.
		await fireEvent.click(screen.getByRole('button', { name: 'Details for job 9' }));
		await waitFor(() => expect(screen.getByText('brand-new-error')).toBeInTheDocument());
	});

	it('S1/S2: save shows no Saved before 2xx, rejects next to the source, keeps input, and retries', async () => {
		const pending = deferred<unknown>();
		api.saveIMAP.mockReturnValueOnce(pending.promise as Promise<void>);
		await renderPage();
		await waitFor(() => expect(screen.getByDisplayValue('imap.source.test')).toBeInTheDocument());
		await fireEvent.input(screen.getByLabelText('IMAP Host'), { target: { value: 'imap.changed.test' } });
		const saveImap = screen.getByRole('button', { name: 'Save IMAP Config' });
		await fireEvent.click(saveImap);
		await fireEvent.click(saveImap);
		expect(api.saveIMAP).toHaveBeenCalledTimes(1);
		expect(screen.queryByText('Saved')).not.toBeInTheDocument();
		const savingButton = screen.getByRole('button', { name: 'Saving...' });
		expect(savingButton).toBeDisabled();

		pending.resolve({});
		await waitFor(() => expect(screen.getByText('Saved')).toBeInTheDocument());
		expect(screen.getByText('Saved')).toHaveAttribute('role', 'status');

		await fireEvent.click(screen.getByRole('button', { name: 'Exchange EWS' }));
		await waitFor(() => expect(screen.getByDisplayValue('https://exchange.test/EWS/Exchange.asmx')).toBeInTheDocument());
		expect(screen.queryByText('Saved')).not.toBeInTheDocument();
		await fireEvent.input(screen.getByLabelText('Password'), { target: { value: 'svc-pass' } });
		api.saveEWS.mockRejectedValueOnce(Object.assign(new Error('Request failed (400): secret-backend-text'), { status: 400 }));
		await fireEvent.click(screen.getByRole('button', { name: 'Save EWS Config' }));
		await waitFor(() => expect(screen.getByText('Rejected — settings were not saved. Check the values and try again.')).toBeInTheDocument());
		expect(screen.queryByText(/secret-backend-text/)).not.toBeInTheDocument();
		expect(screen.queryByText('Saved')).not.toBeInTheDocument();
		expect(screen.getByLabelText('Password')).toHaveValue('svc-pass');
		expect(screen.getByDisplayValue('https://exchange.test/EWS/Exchange.asmx')).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Save EWS Config' })).toBeEnabled();

		api.saveEWS.mockResolvedValueOnce(undefined);
		await fireEvent.click(screen.getByRole('button', { name: 'Save EWS Config' }));
		await waitFor(() => expect(screen.getByText('Saved')).toBeInTheDocument());
	});

	it('D1: disconnect failure keeps Connected and tenant, while Recheck and Retry only clear after confirmation', async () => {
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'Microsoft 365' }));
		await waitFor(() => expect(screen.getByDisplayValue('client-id')).toBeInTheDocument());
		expect(screen.getByText('Connected')).toBeInTheDocument();
		expect(screen.getByText('Tenant: tenant-id')).toBeInTheDocument();

		api.deleteConfig.mockRejectedValueOnce(Object.assign(new Error('Request failed (500)'), { status: 500 }));
		await fireEvent.click(screen.getByRole('button', { name: 'Disconnect' }));
		await waitFor(() => expect(screen.getByText(/Disconnect result unconfirmed/)).toBeInTheDocument());
		expect(api.deleteConfig).toHaveBeenCalledTimes(1);
		expect(screen.getByText('Connected')).toBeInTheDocument();
		expect(screen.getByText('Tenant: tenant-id')).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Recheck' })).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Retry disconnect' })).toBeInTheDocument();

		api.getConfig.mockResolvedValueOnce({ client_id: 'client-id', client_secret: '', tenant_id: 'tenant-id', cloud: 'global' });
		await fireEvent.click(screen.getByRole('button', { name: 'Recheck' }));
		await waitFor(() => expect(screen.getByText(/Still connected/)).toBeInTheDocument());
		expect(screen.getByText('Connected')).toBeInTheDocument();
		expect(screen.getByText('Tenant: tenant-id')).toBeInTheDocument();
		expect(api.deleteConfig).toHaveBeenCalledTimes(1);

		api.deleteConfig.mockResolvedValueOnce(undefined);
		await fireEvent.click(screen.getByRole('button', { name: 'Retry disconnect' }));
		await waitFor(() => expect(screen.getByText('Disconnected.')).toBeInTheDocument());
		expect(screen.queryByText('Connected')).not.toBeInTheDocument();
		expect(screen.queryByText('Tenant: tenant-id')).not.toBeInTheDocument();
		expect(api.deleteConfig).toHaveBeenCalledTimes(2);
	});

	it('D1: Recheck 404 is the only clear path after a failed disconnect', async () => {
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'Microsoft 365' }));
		await waitFor(() => expect(screen.getByDisplayValue('client-id')).toBeInTheDocument());
		api.deleteConfig.mockRejectedValueOnce(Object.assign(new Error('Request failed (503)'), { status: 503 }));
		await fireEvent.click(screen.getByRole('button', { name: 'Disconnect' }));
		await waitFor(() => expect(screen.getByText(/Disconnect result unconfirmed/)).toBeInTheDocument());
		expect(screen.getByText('Connected')).toBeInTheDocument();

		api.getConfig.mockResolvedValueOnce(null);
		await fireEvent.click(screen.getByRole('button', { name: 'Recheck' }));
		await waitFor(() => expect(screen.getByText('Disconnected.')).toBeInTheDocument());
		expect(api.deleteConfig).toHaveBeenCalledTimes(1);
		expect(screen.queryByText('Connected')).not.toBeInTheDocument();
		expect(screen.queryByText('Tenant: tenant-id')).not.toBeInTheDocument();
	});

	it('St1: double Start sends one POST, shows accepted ids/count, clears only on full acceptance and survives refresh failure', async () => {
		let jobsCalls = 0;
		const start = deferred<unknown>();
		const fetchMock = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
			const url = String(input);
			if (url === '/auth/me') return ok({ id: 1, email: 'admin@test', isAdmin: true, hasMailbox: true });
			if (url === '/api/admin/migration/jobs') {
				jobsCalls += 1;
				return jobsCalls === 1 ? ok([jobs[0]]) : ok({}, 500);
			}
			if (url === '/api/admin/migration/start' && init?.method === 'POST') return start.promise;
			throw new Error(`Unstubbed fetch: ${url}`);
		});
		vi.stubGlobal('fetch', fetchMock);
		await renderPage();
		await waitFor(() => expect(screen.getByText('25%')).toBeInTheDocument());
		await addTargetRow('source1@test', 'target1@test');
		await addTargetRow('source2@test', 'target2@test');

		const startButton = screen.getByRole('button', { name: 'Start Migration (2 users)' });
		await fireEvent.click(startButton);
		await fireEvent.click(startButton);
		expect(screen.queryByText(/Accepted/)).not.toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Starting...' })).toBeDisabled();
		const startCalls = fetchMock.mock.calls.filter(([url]) => String(url) === '/api/admin/migration/start');
		expect(startCalls).toHaveLength(1);
		expect(JSON.parse(String(startCalls[0][1]?.body)).targets).toHaveLength(2);

		start.resolve(await ok({ status: 'pending', ids: ['101', '102'] }, 201));
		await waitFor(() => expect(screen.getByText('Accepted 2 of 2 job(s). IDs: 101, 102')).toBeInTheDocument());
		expect(screen.getByText('No targets configured')).toBeInTheDocument();
		await waitFor(() => expect(screen.getByText('Could not refresh the migration jobs')).toBeInTheDocument());
		expect(screen.getByText('Accepted 2 of 2 job(s). IDs: 101, 102')).toBeInTheDocument();
	});

	it('St3: an interrupted start is unconfirmed, Check tasks only GETs, and Start stays blocked until confirmation', async () => {
		let jobsCalls = 0;
		let startCalls = 0;
		const fetchMock = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
			const url = String(input);
			if (url === '/auth/me') return ok({ id: 1, email: 'admin@test', isAdmin: true, hasMailbox: true });
			if (url === '/api/admin/migration/jobs') {
				jobsCalls += 1;
				if (jobsCalls === 1) return ok([jobs[0]]);
				return ok([jobs[0], { ...jobs[0], id: 55, user_id: 155, status: 'pending' }]);
			}
			if (url === '/api/admin/migration/start' && init?.method === 'POST') {
				startCalls += 1;
				if (startCalls === 1) return Promise.reject(new TypeError('Failed to fetch'));
				return ok({ status: 'pending', ids: ['55'] }, 201);
			}
			throw new Error(`Unstubbed fetch: ${url}`);
		});
		vi.stubGlobal('fetch', fetchMock);
		await renderPage();
		await waitFor(() => expect(screen.getByText('25%')).toBeInTheDocument());
		await addTargetRow('source1@test', 'target1@test');

		await fireEvent.click(screen.getByRole('button', { name: 'Start Migration (1 user)' }));
		await waitFor(() => expect(screen.getByText(/Start result unconfirmed/)).toBeInTheDocument());
		expect(startCalls).toBe(1);
		expect(screen.getByText('source1@test')).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Start Migration (1 user)' })).toBeDisabled();
		const jobsBeforeCheck = jobsCalls;

		await fireEvent.click(screen.getByRole('button', { name: 'Check tasks' }));
		await waitFor(() => expect(screen.getByText('New jobs found: 55')).toBeInTheDocument());
		expect(startCalls).toBe(1);
		expect(jobsCalls).toBe(jobsBeforeCheck + 1);
		expect(screen.getByRole('button', { name: 'Start Migration (1 user)' })).toBeDisabled();

		const confirm = screen.getByRole('checkbox', { name: /Retry start/ });
		await fireEvent.click(confirm);
		expect(screen.getByRole('button', { name: 'Start Migration (1 user)' })).toBeEnabled();
		await fireEvent.click(screen.getByRole('button', { name: 'Start Migration (1 user)' }));
		await waitFor(() => expect(screen.getByText('Accepted 1 of 1 job(s). IDs: 55')).toBeInTheDocument());
		expect(startCalls).toBe(2);
		expect(screen.getByText('No targets configured')).toBeInTheDocument();
	});

	it('St4: a partial 201 keeps the target list and receipt, and requires explicit confirmation before another Start', async () => {
		await renderPage();
		await waitFor(() => expect(screen.getByText('25%')).toBeInTheDocument());
		await addTargetRow('source1@test', 'target1@test');
		await addTargetRow('source2@test', 'target2@test');
		await fireEvent.click(screen.getByRole('button', { name: 'Start Migration (2 users)' }));
		await waitFor(() => expect(screen.getByText('Accepted 1 of 2 job(s). IDs: 101')).toBeInTheDocument());
		expect(screen.getByText(/Only 1 of 2 targets were accepted/)).toBeInTheDocument();
		expect(screen.getByText('source1@test')).toBeInTheDocument();
		expect(screen.getByText('source2@test')).toBeInTheDocument();
		const startButton = screen.getByRole('button', { name: 'Start Migration (2 users)' });
		expect(startButton).toBeDisabled();
		await fireEvent.click(screen.getByRole('checkbox', { name: /Allow another start/ }));
		expect(screen.getByRole('button', { name: 'Start Migration (2 users)' })).toBeEnabled();
		expect(screen.getByText('Accepted 1 of 2 job(s). IDs: 101')).toBeInTheDocument();
	});

	it('loads backend tls_mode tls as the TLS Mode control and saves/starts with tls instead of downgrading to plaintext', async () => {
		api.getConfig.mockImplementation(async (type: string) => {
			if (type === 'imap') return { host: 'imap.source.test', port: 993, tls_mode: 'tls' };
			if (type === 'ews') return { serverURL: 'https://exchange.test/EWS/Exchange.asmx', username: 'CORP\\svc', password: '', authMode: 'impersonation' };
			return { client_id: 'client-id', client_secret: '', tenant_id: 'tenant-id', cloud: 'global' };
		});
		await renderPage();
		await waitFor(() => expect(screen.getByDisplayValue('imap.source.test')).toBeInTheDocument());
		const tlsMode = screen.getByRole('combobox', { name: 'TLS Mode' }) as HTMLSelectElement;
		expect(tlsMode.value).toBe('tls');

		await fireEvent.click(screen.getByRole('button', { name: 'Save IMAP Config' }));
		await waitFor(() =>
			expect(api.saveIMAP).toHaveBeenCalledWith({
				host: 'imap.source.test',
				port: 993,
				tls_mode: 'tls',
			}),
		);

		await addTargetRow('source1@test', 'target1@test');
		await fireEvent.click(screen.getByRole('button', { name: 'Start Migration (1 user)' }));
		await waitFor(() => {
			const call = (fetch as ReturnType<typeof vi.fn>).mock.calls.find(([url]) => String(url) === '/api/admin/migration/start');
			expect(JSON.parse(String(call?.[1]?.body))).toEqual(
				expect.objectContaining({ imap_ssl: true, tls_mode: 'tls' }),
			);
		});
	});

	it('loads starttls and saves/starts with starttls instead of downgrading to plaintext', async () => {
		api.getConfig.mockImplementation(async (type: string) => {
			if (type === 'imap') return { host: 'imap.source.test', port: 143, tls_mode: 'starttls' };
			if (type === 'ews') return { serverURL: 'https://exchange.test/EWS/Exchange.asmx', username: 'CORP\\svc', password: '', authMode: 'impersonation' };
			return { client_id: 'client-id', client_secret: '', tenant_id: 'tenant-id', cloud: 'global' };
		});
		await renderPage();
		await waitFor(() => expect(screen.getByDisplayValue('imap.source.test')).toBeInTheDocument());
		expect(screen.getByRole('combobox', { name: 'TLS Mode' })).toHaveValue('starttls');

		await fireEvent.click(screen.getByRole('button', { name: 'Save IMAP Config' }));
		await waitFor(() =>
			expect(api.saveIMAP).toHaveBeenCalledWith({
				host: 'imap.source.test',
				port: 143,
				tls_mode: 'starttls',
			}),
		);

		await addTargetRow('source1@test', 'target1@test');
		await fireEvent.click(screen.getByRole('button', { name: 'Start Migration (1 user)' }));
		await waitFor(() => {
			const call = (fetch as ReturnType<typeof vi.fn>).mock.calls.find(([url]) => String(url) === '/api/admin/migration/start');
			expect(JSON.parse(String(call?.[1]?.body))).toEqual(
				expect.objectContaining({ imap_ssl: true, tls_mode: 'starttls' }),
			);
		});
	});

	it('fails closed on an unknown saved tls_mode: shows an inline error and never saves plaintext', async () => {
		api.getConfig.mockImplementation(async (type: string) => {
			if (type === 'imap') return { host: 'imap.future.test', port: 143, tls_mode: 'future_tls' };
			if (type === 'ews') return { serverURL: 'https://exchange.test/EWS/Exchange.asmx', username: 'CORP\\svc', password: '', authMode: 'impersonation' };
			return { client_id: 'client-id', client_secret: '', tenant_id: 'tenant-id', cloud: 'global' };
		});
		await renderPage();
		await waitFor(() => expect(screen.getByDisplayValue('imap.future.test')).toBeInTheDocument());

		expect(screen.getByRole('button', { name: 'Save IMAP Config' })).toBeDisabled();
		expect(screen.getByRole('alert')).toHaveTextContent('future_tls');
		expect(api.saveIMAP).not.toHaveBeenCalled();
		await addTargetRow('source1@test', 'target1@test');
		expect(screen.getByRole('button', { name: 'Start Migration (1 user)' })).toBeDisabled();
		const startCalls = (fetch as ReturnType<typeof vi.fn>).mock.calls.filter(([url]) => String(url) === '/api/admin/migration/start');
		expect(startCalls).toHaveLength(0);
	});

	it('loads legacy ssl as tls and only sends none after an explicit none selection', async () => {
		api.getConfig.mockImplementation(async (type: string) => {
			if (type === 'imap') return { host: 'imap.legacy.test', port: 993, tls_mode: 'ssl' };
			if (type === 'ews') return { serverURL: 'https://exchange.test/EWS/Exchange.asmx', username: 'CORP\\svc', password: '', authMode: 'impersonation' };
			return { client_id: 'client-id', client_secret: '', tenant_id: 'tenant-id', cloud: 'global' };
		});
		await renderPage();
		await waitFor(() => expect(screen.getByDisplayValue('imap.legacy.test')).toBeInTheDocument());
		const tlsMode = screen.getByRole('combobox', { name: 'TLS Mode' }) as HTMLSelectElement;
		expect(tlsMode.value).toBe('tls');
		await fireEvent.click(screen.getByRole('button', { name: 'Save IMAP Config' }));
		await waitFor(() =>
			expect(api.saveIMAP).toHaveBeenCalledWith({
				host: 'imap.legacy.test',
				port: 993,
				tls_mode: 'tls',
			}),
		);

		await fireEvent.change(tlsMode, { target: { value: 'none' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Save IMAP Config' }));
		await waitFor(() =>
			expect(api.saveIMAP).toHaveBeenLastCalledWith({
				host: 'imap.legacy.test',
				port: 993,
				tls_mode: 'none',
			}),
		);
		await addTargetRow('source1@test', 'target1@test');
		await fireEvent.click(screen.getByRole('button', { name: 'Start Migration (1 user)' }));
		await waitFor(() => {
			const call = (fetch as ReturnType<typeof vi.fn>).mock.calls.find(([url]) => String(url) === '/api/admin/migration/start');
			expect(JSON.parse(String(call?.[1]?.body))).toEqual(
				expect.objectContaining({ imap_ssl: false, tls_mode: 'none' }),
			);
		});
	});

	it('source config: a late IMAP read does not overwrite the EWS tab selected meanwhile', async () => {
		const imapLoad = deferred<unknown>();
		api.getConfig.mockImplementation((type: string) => {
			if (type === 'imap') return imapLoad.promise;
			if (type === 'ews') return Promise.resolve({ serverURL: 'https://exchange.test/EWS/Exchange.asmx', username: 'CORP\\svc', password: '', authMode: 'impersonation' });
			return Promise.resolve({ client_id: 'client-id', client_secret: '', tenant_id: 'tenant-id', cloud: 'global' });
		});
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'Exchange EWS' }));
		await waitFor(() => expect(screen.getByDisplayValue('https://exchange.test/EWS/Exchange.asmx')).toBeInTheDocument());

		imapLoad.resolve({ host: 'imap.late.test', port: 993, tls_mode: 'tls' });
		await new Promise((resolve) => setTimeout(resolve, 0));
		expect(screen.getByDisplayValue('https://exchange.test/EWS/Exchange.asmx')).toBeInTheDocument();
		expect(screen.queryByDisplayValue('imap.late.test')).not.toBeInTheDocument();
	});

	it('localizes the new read-state copy (zh) and keeps it free of raw backend text', async () => {
		setLocale('zh');
		vi.stubGlobal('fetch', vi.fn((input: RequestInfo | URL) => {
			const url = String(input);
			if (url === '/auth/me') return ok({ id: 1, email: 'admin@test', isAdmin: true, hasMailbox: true });
			if (url === '/api/admin/migration/jobs') return ok({}, 500);
			throw new Error(`Unstubbed fetch: ${url}`);
		}));
		await renderAsUser(Page, {}, { isAdmin: true });
		jmapSession.set({ accounts: {}, primaryAccounts: {}, capabilities: { 'urn:setjoin:params:jmap:mail': { admin: { consoles: ['mail'], permissions: ['mail.pipeline'] } } } } as never);
		await waitFor(() => expect(screen.getByText('迁移任务尚未读取')).toBeInTheDocument());
		expect(screen.getByText('最后更新时间：尚未')).toBeInTheDocument();
		expect(screen.queryByText(/Request failed/)).not.toBeInTheDocument();
	});
});
