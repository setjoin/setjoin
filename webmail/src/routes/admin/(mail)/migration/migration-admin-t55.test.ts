import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { jmapSession } from '$lib/stores/session';
import { setLocale } from '$lib/i18n';
import { MAX_CSV_CHARS } from './migrationCsv';

const api = vi.hoisted(() => ({ getConfig: vi.fn(), saveIMAP: vi.fn(), saveEWS: vi.fn(), saveM365: vi.fn(), deleteConfig: vi.fn(), connectUrl: vi.fn() }));
vi.mock('$lib/admin/client', () => ({
	getGlobalSourceConfig: api.getConfig, saveGlobalIMAPConfig: api.saveIMAP,
	saveGlobalEWSConfig: api.saveEWS, saveM365Config: api.saveM365,
	deleteGlobalSourceConfig: api.deleteConfig, getM365ConnectUrl: api.connectUrl,
}));
const downloadBlob = vi.hoisted(() => vi.fn());
vi.mock('$lib/utils/downloadBlob', () => ({ downloadBlob }));
import Page from './+page.svelte';

interface Row {
	id: number;
	user_id: number;
	source_type: string;
	status: string;
	conflict_strategy: string;
	progress: Record<string, unknown>;
	error_log: string[];
	started_at: string | null;
	completed_at: string | null;
	created_at: string;
}

function job(id: number, status: string, user_id = 100 + id, source_type = 'imap'): Row {
	return {
		id,
		user_id,
		source_type,
		status,
		conflict_strategy: 'merge',
		progress: {},
		error_log: [],
		started_at: null,
		completed_at: null,
		created_at: '2026-12-23T00:00:00Z',
	};
}

function ok(body: unknown = {}, status = 200) {
	return Promise.resolve({
		ok: status >= 200 && status < 300,
		status,
		headers: new Headers(),
		json: async () => body,
		text: async () => (typeof body === 'string' ? body : JSON.stringify(body)),
	});
}

function deferred<T>() {
	let resolve!: (value: T | PromiseLike<T>) => void;
	let reject!: (reason?: unknown) => void;
	const promise = new Promise<T>((res, rej) => {
		resolve = res;
		reject = rej;
	});
	return { promise, resolve, reject };
}

function grant(permissions: string[] = ['mail.pipeline']) {
	jmapSession.set({
		accounts: {},
		primaryAccounts: {},
		capabilities: { 'urn:setjoin:params:jmap:mail': { admin: { consoles: ['mail'], permissions } } },
	} as never);
}

interface FetchOptions {
	jobs: () => Row[];
	onJobsGet?: (count: number) => void;
	jobsReply?: (count: number) => Promise<unknown>;
	cancel?: (id: number) => unknown | Promise<unknown>;
	testConnection?: () => Promise<unknown>;
}

function installFetch(options: FetchOptions) {
	let jobsGets = 0;
	const fetchMock = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
		const url = String(input);
		if (url === '/auth/me') return ok({ id: 1, email: 'admin@test', isAdmin: true, hasMailbox: true });
		if (url === '/api/admin/migration/jobs' && (!init?.method || init.method === 'GET')) {
			jobsGets += 1;
			options.onJobsGet?.(jobsGets);
			if (options.jobsReply) return options.jobsReply(jobsGets);
			return ok(options.jobs());
		}
		const cancelMatch = /^\/api\/admin\/migration\/jobs\/(\d+)\/cancel$/.exec(url);
		if (cancelMatch && init?.method === 'POST') {
			const id = Number(cancelMatch[1]);
			if (options.cancel) return Promise.resolve().then(() => options.cancel!(id)).then((value) => value as Response);
			return ok({}, 204);
		}
		if (/^\/api\/admin\/migration\/jobs\/\d+\/retry$/.test(url) && init?.method === 'POST') return ok({});
		if (url === '/api/admin/migration/start') return ok({ ids: ['201'], status: 'pending' }, 201);
		if (url === '/api/admin/migration/test-connection' && init?.method === 'POST') {
			if (options.testConnection) return options.testConnection();
			return ok({});
		}
		throw new Error(`Unstubbed fetch: ${url}`);
	});
	vi.stubGlobal('fetch', fetchMock);
	return fetchMock;
}

function cancelCalls(fetchMock: ReturnType<typeof vi.fn>): number[] {
	return fetchMock.mock.calls
		.filter(([url, init]) => /^\/api\/admin\/migration\/jobs\/\d+\/cancel$/.test(String(url)) && init?.method === 'POST')
		.map(([url]) => Number(/\/(\d+)\/cancel$/.exec(String(url))?.[1]));
}

async function renderPage(permissions: string[] = ['mail.pipeline']) {
	const result = await renderAsUser(Page, {}, { isAdmin: true });
	grant(permissions);
	await waitFor(() => expect(screen.queryAllByText('Loading...')).toHaveLength(0));
	return result;
}

function fileInput(container: HTMLElement): HTMLInputElement {
	return container.querySelector('input[type="file"][accept=".csv"]') as HTMLInputElement;
}

async function uploadCsv(container: HTMLElement, content: string, name = 'targets.csv') {
	const file = new File([content], name, { type: 'text/csv' });
	const input = fileInput(container);
	Object.defineProperty(input, 'files', { configurable: true, value: [file] });
	await fireEvent.change(input);
	return { file, input };
}

async function addTargetRow(sourceEmail: string, targetEmail: string) {
	await fireEvent.click(screen.getByRole('button', { name: '+ Add User' }));
	await fireEvent.input(screen.getByLabelText('Source Email'), { target: { value: sourceEmail } });
	await fireEvent.input(screen.getByLabelText('Target Email'), { target: { value: targetEmail } });
	await fireEvent.input(screen.getByPlaceholderText('User password'), { target: { value: 'fixture-only' } });
	await fireEvent.click(screen.getByRole('button', { name: 'Add' }));
}

function selectAllBox(): HTMLInputElement {
	return screen.getByRole('checkbox', { name: /^Select all cancellable migration jobs/ }) as HTMLInputElement;
}

function rowBox(id: number): HTMLInputElement {
	return screen.getByRole('checkbox', { name: new RegExp(`^Select job ${id} \\(`) }) as HTMLInputElement;
}

const mixedJobs = [
	job(1, 'pending', 5, 'imap'),
	job(2, 'fetching', 6, 'ews'),
	job(3, 'paused', 7, 'm365'),
	job(4, 'failed', 8, 'imap'),
	job(5, 'completed', 9, 'ews'),
	job(6, 'cancelled', 10, 'm365'),
];

const threeCancellable = [job(1, 'pending', 5, 'imap'), job(2, 'fetching', 6, 'ews'), job(3, 'paused', 7, 'm365')];

describe('T55 CSV validation and confirmation', () => {
	beforeEach(() => {
		resetStores();
		vi.clearAllMocks();
		api.getConfig.mockImplementation(async (type: string) => {
			if (type === 'imap') return { host: 'imap.source.test', port: 993, tls_mode: 'tls' };
			if (type === 'ews') return { serverURL: 'https://exchange.test/EWS/Exchange.asmx', username: 'CORP\\svc', password: '', authMode: 'impersonation' };
			return { client_id: 'client-id', client_secret: '', tenant_id: 'tenant-id', cloud: 'global' };
		});
		api.saveIMAP.mockResolvedValue({});
		api.saveEWS.mockResolvedValue({});
		api.saveM365.mockResolvedValue({});
		api.deleteConfig.mockResolvedValue({});
		api.connectUrl.mockReturnValue('/api/admin/migration/m365/connect');
	});
	afterEach(() => {
		setLocale('en');
		vi.unstubAllGlobals();
		resetStores();
	});

	it('requires IMAP credentials before any EWS tab visit and accounts for missing passwords', async () => {
		const fetchMock = installFetch({ jobs: () => [] });
		const { container } = await renderPage();
		await uploadCsv(container, 'source_email,target_email\na@x.test,b@x.test\n');
		await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('missing required columns: password'));
		await uploadCsv(container, 'source_email,target_email,password\na@x.test,b@x.test,"fixture,only"\nc@x.test,d@x.test,\n');
		await waitFor(() => expect(screen.getByText('Valid: 1')).toBeInTheDocument());
		expect(screen.getByText('Needs correction: 1')).toBeInTheDocument();
		expect(document.body.textContent).not.toContain('fixture,only');
		await fireEvent.click(screen.getByRole('button', { name: 'Import valid (1)' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Start Migration (1 user)' }));
		const request = fetchMock.mock.calls.find(([url]) => url === '/api/admin/migration/start');
		expect(JSON.parse(String(request?.[1]?.body))).toMatchObject({
			source_type: 'imap', auth_mode: 'per_user',
			targets: [{ source_email: 'a@x.test', target_email: 'b@x.test', password: 'fixture,only' }],
		});
	});

	it('discards imported, pending and preview passwords on IMAP host changes', async () => {
		installFetch({ jobs: () => [] });
		const { container } = await renderPage();
		const host = await screen.findByDisplayValue('imap.source.test');
		await addTargetRow('old@x.test', 'old@y.test');
		await fireEvent.click(screen.getByRole('button', { name: '+ Add User' }));
		const pending = screen.getByPlaceholderText('User password');
		await fireEvent.input(pending, { target: { value: 'pending' } });
		await uploadCsv(container, 'source_email,target_email,password\na@x.test,b@x.test,secret\n');
		await screen.findByText('CSV Preview: targets.csv');
		await fireEvent.input(host, { target: { value: 'other.test' } });
		expect(screen.queryByText('CSV Preview: targets.csv')).not.toBeInTheDocument();
		expect(pending).toHaveValue('');
		const rowPassword = screen.getByLabelText('Password old@x.test');
		await fireEvent.input(rowPassword, { target: { value: 'uncommitted' } });
		await fireEvent.input(host, { target: { value: 'another.test' } });
		expect(screen.getByLabelText('Password old@x.test')).toHaveValue('');
		expect(screen.getByRole('button', { name: 'Start Migration (1 user)' })).toBeDisabled();
	});

	it('P4/P5: reconciles every data row, imports only valid rows, clears the file input and can re-read the same file', async () => {
		installFetch({ jobs: () => [job(1, 'pending', 5, 'imap')] });
		const { container } = await renderPage();
		await addTargetRow('existing@x.test', 'exist@x.test');
		expect(screen.getByRole('heading', { name: 'Migration Targets (1)' })).toBeInTheDocument();

		const csv = [
			'source_email,target_email,password,note',
			'"a,b@x.test",t1@x.test,pw,"hello, world"',
			'existing@x.test,exist@x.test,pw,old',
			'c@x.test,d@x.test,pw,first',
			'c@x.test,d@x.test,pw,second',
			'bad-email,e@x.test,pw,no',
			'short',
		].join('\r\n');
		const { input } = await uploadCsv(container, csv);
		await waitFor(() => expect(screen.getByText('CSV Preview: targets.csv')).toBeInTheDocument());
		expect(screen.getByText('Ignored extra columns: note')).toBeInTheDocument();
		expect(screen.getByText('Total: 6')).toBeInTheDocument();
		expect(screen.getByText('Valid: 2')).toBeInTheDocument();
		expect(screen.getByText('Duplicate: 1')).toBeInTheDocument();
		expect(screen.getByText('Already in list: 1')).toBeInTheDocument();
		expect(screen.getByText('Needs correction: 2')).toBeInTheDocument();
		expect(input.value).toBe('');

		const table = screen.getByRole('table', { name: 'CSV rows' });
		const rows = within(table).getAllByRole('row');
		expect(rows).toHaveLength(7);
		// The quoted comma stayed in one field; each row keeps its physical line.
		expect(within(rows[1]).getByText('a,b@x.test')).toBeInTheDocument();
		expect(within(rows[1]).getByText('t1@x.test')).toBeInTheDocument();
		expect(within(rows[1]).getByText('Ready to import')).toBeInTheDocument();
		expect(within(rows[2]).getByText('Already present in the target list')).toBeInTheDocument();
		expect(within(rows[4]).getByText('Same source and target as an earlier row')).toBeInTheDocument();
		expect(within(rows[5]).getByText('Source email is not a valid address')).toBeInTheDocument();
		expect(within(rows[6]).getByText('Column count does not match the header')).toBeInTheDocument();
		expect(within(rows[6]).getByText('7')).toBeInTheDocument();
		// Nothing has been appended while the preview is open.
		expect(screen.getByRole('heading', { name: 'Migration Targets (1)' })).toBeInTheDocument();

		// Discard changes nothing and shows no stale preview.
		await fireEvent.click(screen.getByRole('button', { name: 'Discard' }));
		expect(screen.queryByText('CSV Preview: targets.csv')).not.toBeInTheDocument();
		expect(screen.getByRole('heading', { name: 'Migration Targets (1)' })).toBeInTheDocument();

		// Re-select the same file and import the two valid rows only.
		const second = await uploadCsv(container, csv);
		await waitFor(() => expect(screen.getByText('CSV Preview: targets.csv')).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: 'Import valid (2)' }));
		expect(screen.getByRole('heading', { name: 'Migration Targets (3)' })).toBeInTheDocument();
		expect(
			screen.getByText('Added 2 target(s) from targets.csv. Not added: 1 duplicate, 1 already in the target list, 2 needing correction.'),
		).toHaveAttribute('role', 'status');
		expect(screen.queryByText('CSV Preview: targets.csv')).not.toBeInTheDocument();
		expect(second.input.value).toBe('');
		expect(screen.queryByText('bad-email')).not.toBeInTheDocument();
		expect(screen.getByText('a,b@x.test')).toBeInTheDocument();
		expect(screen.getByText('c@x.test')).toBeInTheDocument();

		// The same file is readable again; now all four importable pairs already
		// exist, so the confirm button is disabled and nothing can be imported.
		await uploadCsv(container, csv);
		await waitFor(() => expect(screen.getByText('CSV Preview: targets.csv')).toBeInTheDocument());
		expect(screen.getByText('Valid: 0')).toBeInTheDocument();
		expect(screen.getByText('Already in list: 4')).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Import valid (0)' })).toBeDisabled();
		expect(screen.getByRole('heading', { name: 'Migration Targets (3)' })).toBeInTheDocument();
	});

	it('P6: source, auth-mode and target-list changes drop the preview; a new file error never shows the old preview', async () => {
		installFetch({ jobs: () => [job(1, 'pending', 5, 'imap')] });
		const { container } = await renderPage();
		const csv = 'source_email,target_email,password\na@x.test,b@x.test,pw\n';

		await uploadCsv(container, csv);
		await waitFor(() => expect(screen.getByText('CSV Preview: targets.csv')).toBeInTheDocument());
		await addTargetRow('other@x.test', 'other@x.test');
		expect(screen.queryByText('CSV Preview: targets.csv')).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: /^Import valid/ })).not.toBeInTheDocument();
		expect(screen.getByRole('heading', { name: 'Migration Targets (1)' })).toBeInTheDocument();

		await uploadCsv(container, csv);
		await waitFor(() => expect(screen.getByText('CSV Preview: targets.csv')).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: 'Exchange EWS' }));
		await waitFor(() => expect(screen.getByDisplayValue('https://exchange.test/EWS/Exchange.asmx')).toBeInTheDocument());
		expect(screen.queryByText('CSV Preview: targets.csv')).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: /^Import valid/ })).not.toBeInTheDocument();
		expect(screen.getByRole('heading', { name: 'Migration Targets (1)' })).toBeInTheDocument();

		await uploadCsv(container, csv);
		await waitFor(() => expect(screen.getByText('CSV Preview: targets.csv')).toBeInTheDocument());
		await fireEvent.click(screen.getByLabelText('Per-User Credentials'));
		expect(screen.queryByText('CSV Preview: targets.csv')).not.toBeInTheDocument();
		expect(screen.getByRole('heading', { name: 'Migration Targets (1)' })).toBeInTheDocument();

		const start = screen.getByRole('button', { name: 'Start Migration (1 user)' });
		expect(start).toBeDisabled();
		await fireEvent.change(screen.getByLabelText('Password other@x.test'), { target: { value: 'replacement' } });
		expect(start).toBeDisabled();
		await fireEvent.input(screen.getByPlaceholderText('Service account password'), { target: { value: 'service' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Save EWS Config' }));
		await waitFor(() => expect(start).toBeEnabled());

		// A file error while a preview was open clears the old preview.
		await uploadCsv(container, 'source_email,target_email,password\na@x.test,b@x.test,pw\n');
		await waitFor(() => expect(screen.getByText('CSV Preview: targets.csv')).toBeInTheDocument());
		await uploadCsv(container, 'source_email,target_email\n"a@x.test,b@x.test\n', 'broken.csv');
		await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('The CSV file has an unclosed quote starting on line 2.'));
		expect(screen.queryByText('CSV Preview: targets.csv')).not.toBeInTheDocument();
		expect(screen.getByRole('heading', { name: 'Migration Targets (1)' })).toBeInTheDocument();
	});

	it('P6: EWS per-user requires a password column, masks passwords in the preview, and keeps them out of the DOM', async () => {
		installFetch({ jobs: () => [] });
		const { container } = await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'Exchange EWS' }));
		await waitFor(() => expect(screen.getByDisplayValue('https://exchange.test/EWS/Exchange.asmx')).toBeInTheDocument());
		await fireEvent.click(screen.getByLabelText('Per-User Credentials'));

		await uploadCsv(container, 'source_email,target_email\na@x.test,b@x.test\n', 'no-password.csv');
		await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('The CSV header is missing required columns: password.'));
		expect(screen.queryByText('CSV Preview: no-password.csv')).not.toBeInTheDocument();

		await uploadCsv(container, 'source_email,target_email,password\na@x.test,b@x.test,pw-super-secret\n', 'with-password.csv');
		await waitFor(() => expect(screen.getByText('CSV Preview: with-password.csv')).toBeInTheDocument());
		expect(screen.getByText('Total: 1')).toBeInTheDocument();
		expect(screen.getByText('Valid: 1')).toBeInTheDocument();
		expect(screen.getAllByText('****').length).toBeGreaterThan(0);
		expect(document.body.textContent).not.toContain('pw-super-secret');
		await fireEvent.click(screen.getByRole('button', { name: 'Import valid (1)' }));
		expect(screen.getByRole('heading', { name: 'Migration Targets (1)' })).toBeInTheDocument();
		expect(document.body.textContent).not.toContain('pw-super-secret');
		expect(screen.queryByText('CSV Preview: with-password.csv')).not.toBeInTheDocument();
	});

	it('P6: empty, unclosed, header, size and read failures render in-place alerts and no preview', async () => {
		installFetch({ jobs: () => [] });
		const { container } = await renderPage();
		const alertText = () => screen.getByRole('alert').textContent ?? '';

		await uploadCsv(container, '', 'empty.csv');
		await waitFor(() => expect(alertText()).toContain('The CSV file is empty.'));
		expect(screen.queryByRole('button', { name: /^Import valid/ })).not.toBeInTheDocument();

		await uploadCsv(container, 'source_email,password\na@x.test,pw\n', 'header.csv');
		await waitFor(() => expect(alertText()).toContain('The CSV header is missing required columns: target_email.'));

		await uploadCsv(container, 'source_email,target_email,password\na@x.test,b@x.test,pw\n', 'good.csv');
		await waitFor(() => expect(screen.getByText('CSV Preview: good.csv')).toBeInTheDocument());
		await uploadCsv(container, 'x'.repeat(MAX_CSV_CHARS + 1), 'big.csv');
		await waitFor(() => expect(alertText()).toContain('The CSV file is too large (limit: 1000000 characters).'));
		expect(screen.queryByText('CSV Preview: good.csv')).not.toBeInTheDocument();

		const RealFileReader = globalThis.FileReader;
		class FailingFileReader {
			onload: (() => void) | null = null;
			onerror: (() => void) | null = null;
			result: string | null = null;
			error: unknown = new Error('synthetic read failure');
			readAsText() {
				this.onerror?.();
			}
		}
		vi.stubGlobal('FileReader', FailingFileReader);
		await uploadCsv(container, 'source_email,target_email\na@x.test,b@x.test\n', 'unreadable.csv');
		await waitFor(() => expect(alertText()).toContain('Could not read the CSV file.'));
		expect(screen.queryByRole('button', { name: /^Import valid/ })).not.toBeInTheDocument();
		vi.stubGlobal('FileReader', RealFileReader);
	});
});

describe('T55 selection and batch cancellation', () => {
	beforeEach(() => {
		resetStores();
		vi.clearAllMocks();
		api.getConfig.mockImplementation(async (type: string) => {
			if (type === 'imap') return { host: 'imap.source.test', port: 993, tls_mode: 'tls' };
			if (type === 'ews') return { serverURL: 'https://exchange.test/EWS/Exchange.asmx', username: 'CORP\\svc', password: '', authMode: 'impersonation' };
			return { client_id: 'client-id', client_secret: '', tenant_id: 'tenant-id', cloud: 'global' };
		});
		api.saveIMAP.mockResolvedValue({});
		api.saveEWS.mockResolvedValue({});
		api.saveM365.mockResolvedValue({});
		api.deleteConfig.mockResolvedValue({});
		api.connectUrl.mockReturnValue('/api/admin/migration/m365/connect');
	});
	afterEach(() => {
		setLocale('en');
		vi.unstubAllGlobals();
		resetStores();
	});

	it('S1: only cancellable rows are selectable; select-all excludes terminal/failed rows, supports indeterminate, and converges after refresh', async () => {
		let currentJobs = [...mixedJobs];
		const fetchMock = installFetch({
			jobs: () => currentJobs,
			onJobsGet: (count) => {
				if (count >= 2) currentJobs = [job(1, 'completed', 5, 'imap'), job(2, 'fetching', 6, 'ews'), job(7, 'importing', 11, 'imap'), job(4, 'failed', 8, 'imap')];
			},
		});
		const { container } = await renderPage();
		await waitFor(() => expect(screen.getByText('Fetching')).toBeInTheDocument());

		const all = selectAllBox();
		expect(all).toHaveAccessibleName('Select all cancellable migration jobs (3); completed, cancelled and failed jobs are excluded');
		expect(all.checked).toBe(false);
		expect(all.indeterminate).toBe(false);
		expect(screen.getByText('Only the 3 cancellable job(s) can be selected. Completed, cancelled and failed jobs are excluded.')).toBeInTheDocument();
		expect(rowBox(1)).toHaveAccessibleName('Select job 1 (imap, user 5) for cancellation');
		expect(rowBox(2)).toHaveAccessibleName('Select job 2 (ews, user 6) for cancellation');
		expect(rowBox(3)).toHaveAccessibleName('Select job 3 (m365, user 7) for cancellation');
		expect(screen.queryByRole('checkbox', { name: /^Select job 4 \(/ })).not.toBeInTheDocument();
		expect(screen.queryByRole('checkbox', { name: /^Select job 5 \(/ })).not.toBeInTheDocument();
		expect(screen.queryByRole('checkbox', { name: /^Select job 6 \(/ })).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Cancel job 4' })).not.toBeInTheDocument();
		expect(screen.getAllByRole('button', { name: 'Retry' }).length).toBeGreaterThan(0);

		// Rows are not fake buttons; details are an explicit aria-expanded control.
		expect(container.querySelectorAll('tr[role="button"]')).toHaveLength(0);
		expect(container.querySelectorAll('tr[tabindex]')).toHaveLength(0);
		const details4 = screen.getByRole('button', { name: 'Details for job 4' });
		expect(details4).toHaveAttribute('aria-expanded', 'false');
		expect(details4).not.toHaveAttribute('aria-controls');
		await fireEvent.click(details4);
		expect(details4).toHaveAttribute('aria-expanded', 'true');
		expect(details4).toHaveAttribute('aria-controls', 'job-detail-4');
		expect(document.getElementById('job-detail-4')).not.toBeNull();

		await fireEvent.click(rowBox(1));
		expect((selectAllBox()).indeterminate).toBe(true);
		expect((selectAllBox()).checked).toBe(false);
		expect(screen.getByRole('button', { name: 'Cancel Selected (1)' })).toBeInTheDocument();

		await fireEvent.click(selectAllBox());
		expect((selectAllBox()).indeterminate).toBe(false);
		expect((selectAllBox()).checked).toBe(true);
		expect(rowBox(1).checked).toBe(true);
		expect(rowBox(2).checked).toBe(true);
		expect(rowBox(3).checked).toBe(true);
		expect(screen.getByRole('button', { name: 'Cancel Selected (3)' })).toBeInTheDocument();

		// A successful refresh drops terminal/disappeared ids but keeps the still-cancellable selection.
		await fireEvent.click(screen.getAllByRole('button', { name: 'Retry' })[0]);
		await waitFor(() => expect(screen.getByRole('checkbox', { name: /^Select all cancellable migration jobs \(2\)/ })).toBeInTheDocument());
		expect(screen.getByRole('button', { name: 'Cancel Selected (1)' })).toBeInTheDocument();
		expect(rowBox(2).checked).toBe(true);
		expect(rowBox(7).checked).toBe(false);
		expect((selectAllBox()).indeterminate).toBe(true);
		expect(screen.queryByRole('checkbox', { name: /^Select job 1 \(/ })).not.toBeInTheDocument();
		expect(cancelCalls(fetchMock)).toEqual([]);
	});

	it('C1/C4: row and bulk Cancel open a snapshot confirmation with zero POSTs; Escape and Keep jobs cancel nothing and preserve selection', async () => {
		const fetchMock = installFetch({ jobs: () => threeCancellable });
		await renderPage();
		await waitFor(() => expect(screen.getByText('Fetching')).toBeInTheDocument());

		await fireEvent.click(rowBox(1));
		await fireEvent.click(rowBox(3));
		await fireEvent.click(screen.getByRole('button', { name: 'Cancel Selected (2)' }));
		let dialog = screen.getByRole('dialog', { name: 'Cancel 2 migration job(s)?' });
		expect(within(dialog).getByText(/^Batch cancel-/)).toBeInTheDocument();
		expect(within(dialog).getByText('Job #1 · user 5 · imap · Pending')).toBeInTheDocument();
		expect(within(dialog).getByText('Job #3 · user 7 · m365 · Paused')).toBeInTheDocument();
		expect(within(dialog).getByText(/Cancelling stops processing for the selected jobs/)).toBeInTheDocument();
		expect(within(dialog).getByRole('button', { name: 'Confirm cancel (2)' })).toBeInTheDocument();
		expect(cancelCalls(fetchMock)).toEqual([]);

		await fireEvent.keyDown(document, { key: 'Escape' });
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(cancelCalls(fetchMock)).toEqual([]);
		expect(screen.getByRole('button', { name: 'Cancel Selected (2)' })).toBeInTheDocument();

		// Keep jobs closes without sending anything and without clearing the selection.
		await fireEvent.click(screen.getByRole('button', { name: 'Cancel Selected (2)' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Keep jobs' }));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(cancelCalls(fetchMock)).toEqual([]);
		expect(screen.getByRole('button', { name: 'Cancel Selected (2)' })).toBeInTheDocument();

		// Single-row Cancel uses the same confirmation path.
		await fireEvent.click(screen.getByRole('button', { name: 'Cancel job 2' }));
		dialog = screen.getByRole('dialog', { name: 'Cancel 1 migration job(s)?' });
		expect(within(dialog).getByText('Job #2 · user 6 · ews · Fetching')).toBeInTheDocument();
		expect(cancelCalls(fetchMock)).toEqual([]);
		await fireEvent.keyDown(document, { key: 'Escape' });
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(cancelCalls(fetchMock)).toEqual([]);

		// Confirm the single-row batch: exactly one POST, then the dialog reports the result.
		await fireEvent.click(screen.getByRole('button', { name: 'Cancel job 2' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Confirm cancel (1)' }));
		await waitFor(() => expect(screen.getByText('Cancellation finished.')).toBeInTheDocument());
		expect(cancelCalls(fetchMock)).toEqual([2]);
		expect(screen.getByText('Cancelled')).toBeInTheDocument();
	});

	it('C2: double confirmation sends one POST per job; 204/409/network results stay visible without raw backend text', async () => {
		const gate = deferred<void>();
		const fetchMock = installFetch({
			jobs: () => threeCancellable,
			cancel: async (id) => {
				if (id === 1) {
					await gate.promise;
					return ok({}, 204);
				}
				if (id === 2) return ok({ detail: 'super-secret-backend-text' }, 409);
				throw new TypeError('Failed to fetch');
			},
		});
		await renderPage();
		await waitFor(() => expect(screen.getByText('Fetching')).toBeInTheDocument());
		await fireEvent.click(selectAllBox());
		await fireEvent.click(screen.getByRole('button', { name: 'Cancel Selected (3)' }));
		const dialog = screen.getByRole('dialog', { name: 'Cancel 3 migration job(s)?' });
		const confirm = within(dialog).getByRole('button', { name: 'Confirm cancel (3)' });
		// Two clicks in the same tick must still produce a single flight.
		const first = fireEvent.click(confirm);
		const second = fireEvent.click(confirm);
		await Promise.all([first, second]);
		await waitFor(() => expect(cancelCalls(fetchMock)).toEqual([1]));
		expect(screen.getByRole('button', { name: 'Confirm cancel (3)' })).toBeDisabled();
		expect(screen.getByRole('button', { name: 'Keep jobs' })).toBeDisabled();
		expect(screen.getByRole('dialog')).toBeInTheDocument();
		await fireEvent.keyDown(document, { key: 'Escape' });
		expect(screen.getByRole('dialog')).toBeInTheDocument();

		gate.resolve();
		await waitFor(() => expect(screen.getByText('Cancellation finished.')).toBeInTheDocument());
		expect(cancelCalls(fetchMock)).toEqual([1, 2, 3]);
		expect(within(dialog).getByText('Cancelled')).toBeInTheDocument();
		expect(within(dialog).getByText('Not cancelled — the server rejected the request')).toBeInTheDocument();
		expect(within(dialog).getByText('Unconfirmed — the result is unknown; retry to confirm')).toBeInTheDocument();
		expect(within(dialog).getByRole('button', { name: 'Retry remaining (2)' })).toBeInTheDocument();
		expect(document.body.textContent).not.toContain('super-secret-backend-text');
		expect(screen.queryByText(/Request failed/)).not.toBeInTheDocument();

		// Only confirmed job 1 leaves the selection; failed items stay selected.
		await fireEvent.keyDown(document, { key: 'Escape' });
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(screen.getByRole('button', { name: 'Cancel Selected (2)' })).toBeInTheDocument();
		expect(screen.queryByRole('checkbox', { name: /^Select job 1 \(/ })).not.toBeInTheDocument();
		expect(rowBox(2).checked).toBe(true);
		expect(rowBox(3).checked).toBe(true);
		expect(screen.getByText('Cancellation results')).toBeInTheDocument();
		expect(screen.getByText('Job #1 · imap: Cancelled')).toBeInTheDocument();
		expect(screen.getByText('Job #2 · ews: Not cancelled — the server rejected the request')).toBeInTheDocument();
		expect(screen.getByText('Job #3 · m365: Unconfirmed — the result is unknown; retry to confirm')).toBeInTheDocument();
	});

	it('C3: Retry remaining re-reads jobs, skips terminal/vanished ids, posts only still-cancellable ids, and never re-posts confirmed ones', async () => {
		let currentJobs = [...threeCancellable];
		const fetchMock = installFetch({
			jobs: () => currentJobs,
			onJobsGet: (count) => {
				if (count === 2) currentJobs = [job(1, 'cancelled', 5, 'imap'), job(2, 'pending', 6, 'ews'), job(3, 'completed', 7, 'm365')];
			},
			cancel: async (id) => {
				if (id === 1) return ok({}, 204);
				if (id === 2 && cancelCalls(fetchMock).length < 3) return ok({}, 409);
				if (id === 3) throw new TypeError('Failed to fetch');
				return ok({}, 204);
			},
		});
		await renderPage();
		await waitFor(() => expect(screen.getByText('Fetching')).toBeInTheDocument());
		await fireEvent.click(selectAllBox());
		await fireEvent.click(screen.getByRole('button', { name: 'Cancel Selected (3)' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Confirm cancel (3)' }));
		await waitFor(() => expect(screen.getByText('Cancellation finished.')).toBeInTheDocument());
		expect(cancelCalls(fetchMock)).toEqual([1, 2, 3]);
		expect(screen.getByRole('button', { name: 'Retry remaining (2)' })).toBeInTheDocument();

		// The pre-retry read reports job 2 still cancellable, job 3 completed.
		await fireEvent.click(screen.getByRole('button', { name: 'Retry remaining (2)' }));
		const retryDialog = await screen.findByRole('dialog', { name: 'Cancel 1 migration job(s)?' });
		expect(within(retryDialog).getByText('Job #2 · user 6 · ews · Pending')).toBeInTheDocument();
		expect(within(retryDialog).getByText('Waiting to cancel')).toBeInTheDocument();
		expect(cancelCalls(fetchMock)).toEqual([1, 2, 3]);

		await fireEvent.click(within(retryDialog).getByRole('button', { name: 'Confirm cancel (1)' }));
		await waitFor(() => expect(screen.getByText('Cancellation finished.')).toBeInTheDocument());
		expect(cancelCalls(fetchMock)).toEqual([1, 2, 3, 2]);
		expect(screen.queryByRole('button', { name: /^Retry remaining/ })).not.toBeInTheDocument();

		// Close the dialog: confirmed/skipped items are reconciled, nothing is left selected.
		await fireEvent.keyDown(document, { key: 'Escape' });
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(screen.queryByRole('button', { name: /^Cancel Selected/ })).not.toBeInTheDocument();
		expect(screen.getByText('Job #1 · imap: Cancelled')).toBeInTheDocument();
		expect(screen.getByText('Job #2 · ews: Cancelled')).toBeInTheDocument();
		expect(screen.getByText('Job #3 · m365: Skipped — no longer cancellable')).toBeInTheDocument();
	});

	it('C3: a failed pre-retry refresh keeps results, opens no batch and sends no POST; a later retry can still proceed', async () => {
		const currentJobs = [job(1, 'pending', 5, 'imap'), job(2, 'fetching', 6, 'ews')];
		let jobsGets = 0;
		const fetchMock = installFetch({
			jobs: () => currentJobs,
			jobsReply: (count) => {
				jobsGets = count;
				if (count === 3) return ok({}, 500);
				return ok(currentJobs);
			},
			cancel: async (id) => {
				if (id === 1) return ok({}, 204);
				throw new TypeError('Failed to fetch');
			},
		});
		await renderPage();
		await waitFor(() => expect(screen.getByText('Fetching')).toBeInTheDocument());
		await fireEvent.click(selectAllBox());
		await fireEvent.click(screen.getByRole('button', { name: 'Cancel Selected (2)' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Confirm cancel (2)' }));
		await waitFor(() => expect(screen.getByText('Cancellation finished.')).toBeInTheDocument());
		expect(cancelCalls(fetchMock)).toEqual([1, 2]);

		await fireEvent.click(screen.getByRole('button', { name: 'Retry remaining (1)' }));
		await waitFor(() => expect(screen.getByText('Could not refresh the job list, so nothing was retried. The results were kept.')).toBeInTheDocument());
		expect(jobsGets).toBe(3);
		expect(cancelCalls(fetchMock)).toEqual([1, 2]);
		expect(screen.getByRole('dialog', { name: 'Cancel 2 migration job(s)?' })).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Retry remaining (1)' })).toBeInTheDocument();

		// Retry again: the next read succeeds and opens a fresh confirmation.
		await fireEvent.click(screen.getByRole('button', { name: 'Retry remaining (1)' }));
		const retryDialog = await screen.findByRole('dialog', { name: 'Cancel 1 migration job(s)?' });
		expect(cancelCalls(fetchMock)).toEqual([1, 2]);
		await fireEvent.click(within(retryDialog).getByRole('button', { name: 'Confirm cancel (1)' }));
		await waitFor(() => expect(screen.getByText('Cancellation finished.')).toBeInTheDocument());
		expect(cancelCalls(fetchMock)).toEqual([1, 2, 2]);
	});

	it('C5: lost permission blocks confirmation and skips remaining items mid-batch without any POST', async () => {
		const gate = deferred<void>();
		const fetchMock = installFetch({
			jobs: () => [job(1, 'pending', 5, 'imap'), job(2, 'fetching', 6, 'ews')],
			cancel: async (id) => {
				if (id === 1) {
					await gate.promise;
					return ok({}, 204);
				}
				return ok({}, 204);
			},
		});
		await renderPage();
		await waitFor(() => expect(screen.getByText('Fetching')).toBeInTheDocument());
		await fireEvent.click(rowBox(1));
		await fireEvent.click(screen.getByRole('button', { name: 'Cancel job 1' }));
		expect(screen.getByRole('dialog')).toBeInTheDocument();

		// Permission disappears between opening and confirming: the confirm button
		// is disabled and dispatching a click still sends nothing.
		grant([]);
		await waitFor(() => expect(screen.getByRole('button', { name: 'Confirm cancel (1)' })).toBeDisabled());
		await fireEvent.click(screen.getByRole('button', { name: 'Confirm cancel (1)' }));
		expect(cancelCalls(fetchMock)).toEqual([]);
		await fireEvent.keyDown(document, { key: 'Escape' });
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(cancelCalls(fetchMock)).toEqual([]);

		// Restore permission; start a two-job batch, then lose permission while
		// the first cancellation is still in flight.
		grant();
		await fireEvent.click(rowBox(2));
		await fireEvent.click(screen.getByRole('button', { name: 'Cancel Selected (2)' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Confirm cancel (2)' }));
		await waitFor(() => expect(cancelCalls(fetchMock)).toEqual([1]));
		grant([]);
		gate.resolve();
		await waitFor(() => expect(screen.getByText('Cancellation finished.')).toBeInTheDocument());
		expect(cancelCalls(fetchMock)).toEqual([1]);
		expect(screen.getByText('Cancelled')).toBeInTheDocument();
		expect(screen.getByText('Skipped — you no longer have permission to cancel jobs')).toBeInTheDocument();
	});

	it('C2/C5: polling pauses while a cancellation dialog is open and resumes after it closes', async () => {
		const originalSetInterval = globalThis.setInterval;
		const originalClearInterval = globalThis.clearInterval;
		const active = new Map<number, () => void>();
		let nextIntervalId = 1_000_000;
		vi.stubGlobal(
			'setInterval',
			((handler: () => void, timeout?: number) => {
				if (timeout === 5000 && typeof handler === 'function') {
					const id = nextIntervalId++;
					active.set(id, handler);
					return id;
				}
				return originalSetInterval(handler, timeout);
			}) as unknown as typeof setInterval,
		);
		vi.stubGlobal(
			'clearInterval',
			((id: number) => {
				if (active.delete(id)) return;
				return originalClearInterval(id);
			}) as unknown as typeof clearInterval,
		);
		let jobsGets = 0;
		installFetch({
			jobs: () => [job(1, 'pending', 5, 'imap')],
			onJobsGet: () => {
				jobsGets += 1;
			},
		});
		await renderPage();
		await waitFor(() => expect(screen.getByRole('button', { name: 'Cancel job 1' })).toBeInTheDocument());
		await waitFor(() => expect(active.size).toBe(1));
		expect(jobsGets).toBe(1);

		await fireEvent.click(rowBox(1));
		await fireEvent.click(screen.getByRole('button', { name: 'Cancel job 1' }));
		expect(screen.getByRole('dialog')).toBeInTheDocument();
		await waitFor(() => expect(active.size).toBe(0));
		for (const poll of active.values()) poll();
		expect(jobsGets).toBe(1);

		await fireEvent.keyDown(document, { key: 'Escape' });
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		await waitFor(() => expect(active.size).toBe(1));
		for (const poll of active.values()) poll();
		await waitFor(() => expect(jobsGets).toBe(2));
	});

	it('localizes T55 CSV and cancellation copy in Chinese without falling back to raw keys', async () => {
		setLocale('zh');
		installFetch({ jobs: () => [job(1, 'pending', 5, 'imap')] });
		const { container } = await renderPage();
		await uploadCsv(container, 'source_email,target_email,password\na@x.test,b@x.test,pw\nbad-email,e@x.test,pw\n');
		await waitFor(() => expect(screen.getByText('CSV 预览：targets.csv')).toBeInTheDocument());
		expect(screen.getByText('总计：2')).toBeInTheDocument();
		expect(screen.getByText('有效：1')).toBeInTheDocument();
		expect(screen.getByText('待修正：1')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: '导入有效项（1）' }));
		await fireEvent.click(screen.getByRole('checkbox', { name: /^选择任务 1（/ }));
		await fireEvent.click(screen.getByRole('button', { name: '取消所选（1）' }));
		expect(screen.getByRole('dialog', { name: '取消 1 个迁移任务？' })).toBeInTheDocument();
		expect(screen.getByText('等待取消')).toBeInTheDocument();
		expect(screen.getByRole('button', { name: '确认取消（1）' })).toBeInTheDocument();
		expect(document.body.textContent).not.toContain('admin.migration_t55');
	});
});

describe('T55 continuation: edge cases, permissions, localization and a11y', () => {
	beforeEach(() => {
		resetStores();
		vi.clearAllMocks();
		api.getConfig.mockImplementation(async (type: string) => {
			if (type === 'imap') return { host: 'imap.source.test', port: 993, tls_mode: 'tls' };
			if (type === 'ews') return { serverURL: 'https://exchange.test/EWS/Exchange.asmx', username: 'CORP\\svc', password: '', authMode: 'impersonation' };
			return { client_id: 'client-id', client_secret: '', tenant_id: 'tenant-id', cloud: 'global' };
		});
		api.saveIMAP.mockResolvedValue({});
		api.saveEWS.mockResolvedValue({});
		api.saveM365.mockResolvedValue({});
		api.deleteConfig.mockResolvedValue({});
		api.connectUrl.mockReturnValue('/api/admin/migration/m365/connect');
	});
	afterEach(() => {
		setLocale('en');
		vi.unstubAllGlobals();
		resetStores();
	});

	it('P3/P6: M365 ignores a leftover EWS per-user mode for Add, the target table and the template', async () => {
		installFetch({ jobs: () => [job(1, 'pending', 5, 'imap')] });
		const { container } = await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'Exchange EWS' }));
		await waitFor(() => expect(screen.getByDisplayValue('https://exchange.test/EWS/Exchange.asmx')).toBeInTheDocument());
		await fireEvent.click(screen.getByLabelText('Per-User Credentials'));
		await fireEvent.click(screen.getByRole('button', { name: 'Microsoft 365' }));
		await waitFor(() => expect(screen.getByDisplayValue('client-id')).toBeInTheDocument());

		await fireEvent.click(screen.getByRole('button', { name: '+ Add User' }));
		expect(screen.queryByLabelText('Password')).not.toBeInTheDocument();
		await fireEvent.input(screen.getByLabelText('Source Email'), { target: { value: 'm@x.test' } });
		await fireEvent.input(screen.getByLabelText('Target Email'), { target: { value: 'm2@x.test' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Add' }));
		expect(screen.getByRole('heading', { name: 'Migration Targets (1)' })).toBeInTheDocument();
		expect(screen.queryByRole('columnheader', { name: 'Password' })).not.toBeInTheDocument();

		await uploadCsv(container, 'source_email,target_email\nc@x.test,d@x.test\n', 'm365.csv');
		await waitFor(() => expect(screen.getByText('CSV Preview: m365.csv')).toBeInTheDocument());
		expect(screen.getByText('Valid: 1')).toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'Download Template' }));
		const blob = downloadBlob.mock.calls[0][0] as Blob;
		const text = await new Promise<string>((resolve, reject) => {
			const reader = new FileReader();
			reader.onload = () => resolve(String(reader.result));
			reader.onerror = () => reject(reader.error);
			reader.readAsText(blob);
		});
		expect(text).toBe('source_email,target_email\n');
	});

	it('P6: enforces the CSV limit in characters, not in UTF-8 bytes', async () => {
		installFetch({ jobs: () => [] });
		const { container } = await renderPage();
		const content = `source_email,target_email,password,note\na@x.test,b@x.test,pw,${'汉'.repeat(400_000)}\n`;
		expect(content.length).toBeLessThan(MAX_CSV_CHARS);
		const { file } = await uploadCsv(container, content, 'multibyte.csv');
		expect(file.size).toBeGreaterThan(MAX_CSV_CHARS);
		await waitFor(() => expect(screen.getByText('CSV Preview: multibyte.csv')).toBeInTheDocument());
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
		expect(screen.getByText('Valid: 1')).toBeInTheDocument();
	});

	it('P4: delimiter-only CSV rows remain visible in the preview as correction rows', async () => {
		installFetch({ jobs: () => [] });
		const { container } = await renderPage();
		await uploadCsv(container, 'source_email,target_email,password\na@x.test,b@x.test,pw\n,,\n', 'delimiters.csv');
		await waitFor(() => expect(screen.getByText('CSV Preview: delimiters.csv')).toBeInTheDocument());
		expect(screen.getByText('Total: 2')).toBeInTheDocument();
		expect(screen.getByText('Valid: 1')).toBeInTheDocument();
		expect(screen.getByText('Needs correction: 1')).toBeInTheDocument();
		const table = screen.getByRole('table', { name: 'CSV rows' });
		const rows = within(table).getAllByRole('row');
		expect(rows).toHaveLength(3);
		expect(within(rows[2]).getByText('3')).toBeInTheDocument();
		expect(within(rows[2]).getByText('Source email is missing')).toBeInTheDocument();
	});

	it('P6: a late FileReader result cannot replace a newer CSV preview', async () => {
		installFetch({ jobs: () => [] });
		const { container } = await renderPage();
		const RealFileReader = globalThis.FileReader;
		interface Controlled {
			onload: (() => void) | null;
			onerror: (() => void) | null;
			result: string | null;
			readAsText: (file: File) => void;
		}
		const readers: Controlled[] = [];
		class ControlledFileReader {
			onload: (() => void) | null = null;
			onerror: (() => void) | null = null;
			result: string | null = null;
			readAsText() {
				readers.push(this);
			}
		}
		vi.stubGlobal('FileReader', ControlledFileReader);
		const firstCsv = 'source_email,target_email,password\nfirst@x.test,t1@x.test,pw\n';
		const secondCsv = 'source_email,target_email,password\nsecond@x.test,t2@x.test,pw\n';
		await uploadCsv(container, firstCsv, 'first.csv');
		await uploadCsv(container, secondCsv, 'second.csv');
		expect(readers).toHaveLength(2);
		readers[1].result = secondCsv;
		readers[1].onload?.();
		await waitFor(() => expect(screen.getByText('CSV Preview: second.csv')).toBeInTheDocument());
		readers[0].result = firstCsv;
		readers[0].onload?.();
		await Promise.resolve();
		expect(screen.getByText('CSV Preview: second.csv')).toBeInTheDocument();
		expect(screen.queryByText('CSV Preview: first.csv')).not.toBeInTheDocument();
		expect(screen.getByText('second@x.test')).toBeInTheDocument();
		expect(screen.queryByText('first@x.test')).not.toBeInTheDocument();
		vi.stubGlobal('FileReader', RealFileReader);
	});

	it('C5: a 403 cancel response stops the batch and records permission skips without raw text', async () => {
		const fetchMock = installFetch({
			jobs: () => [job(1, 'pending', 5, 'imap'), job(2, 'fetching', 6, 'ews')],
			cancel: async (id) => {
				if (id === 1) return ok({ detail: 'forbidden-secret' }, 403);
				return ok({}, 204);
			},
		});
		await renderPage();
		await waitFor(() => expect(screen.getByRole('checkbox', { name: /^Select job 2 \(/ })).toBeInTheDocument());
		await fireEvent.click(selectAllBox());
		await fireEvent.click(screen.getByRole('button', { name: 'Cancel Selected (2)' }));
		const dialog = screen.getByRole('dialog', { name: 'Cancel 2 migration job(s)?' });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Confirm cancel (2)' }));
		await waitFor(() => expect(screen.getByText('Cancellation finished.')).toBeInTheDocument());
		expect(cancelCalls(fetchMock)).toEqual([1]);
		expect(within(dialog).getByText('Not cancelled — the server rejected the request')).toBeInTheDocument();
		expect(within(dialog).getByText('Skipped — you no longer have permission to cancel jobs')).toBeInTheDocument();
		expect(document.body.textContent).not.toContain('forbidden-secret');
		expect(document.body.textContent).not.toContain('Admin access required');
	});

	it('C2/C5: a failed post-cancel refresh keeps confirmed jobs out of cancel selection and retries', async () => {
		let jobsGets = 0;
		const cancel = async (id: number) => {
			if (id === 2) throw new TypeError('Failed to fetch');
			return ok({}, 204);
		};
		const fetchMock = installFetch({
			jobs: () => [job(1, 'pending', 5, 'imap'), job(2, 'pending', 6, 'ews')],
			onJobsGet: (count) => {
				jobsGets = count;
			},
			jobsReply: (count) => {
				if (count === 2) return ok({}, 500);
				return ok([job(1, 'pending', 5, 'imap'), job(2, 'pending', 6, 'ews')]);
			},
			cancel,
		});
		await renderPage();
		await waitFor(() => expect(screen.getByRole('checkbox', { name: /^Select job 2 \(/ })).toBeInTheDocument());
		await fireEvent.click(selectAllBox());
		await fireEvent.click(screen.getByRole('button', { name: 'Cancel Selected (2)' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Confirm cancel (2)' }));
		await waitFor(() => expect(screen.getByText('Cancellation finished.')).toBeInTheDocument());
		expect(cancelCalls(fetchMock)).toEqual([1, 2]);
		expect(jobsGets).toBe(2);
		await fireEvent.keyDown(document, { key: 'Escape' });
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(screen.getByRole('alert')).toHaveTextContent('Could not refresh the migration jobs');

		// The stale rows still report job 1 as pending, but its confirmed cancel
		// is fenced: no checkbox/Cancel, select-all only sees job 2.
		expect(screen.queryByRole('checkbox', { name: /^Select job 1 \(/ })).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Cancel job 1' })).not.toBeInTheDocument();
		expect(rowBox(2)).toBeChecked();
		const selectAll = selectAllBox();
		expect(selectAll).toHaveAccessibleName('Select all cancellable migration jobs (1); completed, cancelled and failed jobs are excluded');
		expect(screen.getByRole('button', { name: 'Cancel Selected (1)' })).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Cancel Selected (1)' }));
		const retryDialog = screen.getByRole('dialog', { name: 'Cancel 1 migration job(s)?' });
		expect(within(retryDialog).getByText('Job #2 · user 6 · ews · Pending')).toBeInTheDocument();
		await fireEvent.keyDown(document, { key: 'Escape' });
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(cancelCalls(fetchMock)).toEqual([1, 2]);
	});

	it('C3: while the pre-retry refresh is pending the dialog reports checking and blocks closing', async () => {
		const retryGate = deferred<unknown>();
		let firstCancel = true;
		const jobsList = [job(1, 'pending', 5, 'imap')];
		const fetchMock = installFetch({
			jobs: () => jobsList,
			jobsReply: (count) => {
				if (count === 3) return retryGate.promise;
				return ok(jobsList);
			},
			cancel: async () => {
				if (firstCancel) {
					firstCancel = false;
					throw new TypeError('Failed to fetch');
				}
				return ok({}, 204);
			},
		});
		await renderPage();
		await waitFor(() => expect(screen.getByRole('checkbox', { name: /^Select job 1 \(/ })).toBeInTheDocument());
		await fireEvent.click(rowBox(1));
		await fireEvent.click(screen.getByRole('button', { name: 'Cancel job 1' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Confirm cancel (1)' }));
		await waitFor(() => expect(screen.getByText('Cancellation finished.')).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: 'Retry remaining (1)' }));
		expect(screen.getByText('Checking the latest job status before retrying…')).toHaveAttribute('role', 'status');
		expect(screen.queryByText(/Cancelling…/)).not.toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Close' })).toBeDisabled();
		await fireEvent.keyDown(document, { key: 'Escape' });
		expect(screen.getByRole('dialog')).toBeInTheDocument();
		expect(cancelCalls(fetchMock)).toEqual([1]);

		retryGate.resolve(ok(jobsList));
		const retryDialog = await screen.findByRole('dialog', { name: 'Cancel 1 migration job(s)?' });
		await waitFor(() => expect(within(retryDialog).getByRole('button', { name: 'Confirm cancel (1)' })).toBeInTheDocument());
		expect(screen.queryByText('Checking the latest job status before retrying…')).not.toBeInTheDocument();
	});

	it('C3: retrying from the results panel shows a checking state and disables Dismiss', async () => {
		const retryGate = deferred<unknown>();
		let firstCancel = true;
		const jobsList = [job(1, 'pending', 5, 'imap')];
		installFetch({
			jobs: () => jobsList,
			jobsReply: (count) => {
				if (count === 3) return retryGate.promise;
				return ok(jobsList);
			},
			cancel: async () => {
				if (firstCancel) {
					firstCancel = false;
					throw new TypeError('Failed to fetch');
				}
				return ok({}, 204);
			},
		});
		await renderPage();
		await waitFor(() => expect(screen.getByRole('checkbox', { name: /^Select job 1 \(/ })).toBeInTheDocument());
		await fireEvent.click(rowBox(1));
		await fireEvent.click(screen.getByRole('button', { name: 'Cancel job 1' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Confirm cancel (1)' }));
		await waitFor(() => expect(screen.getByText('Cancellation finished.')).toBeInTheDocument());
		await fireEvent.keyDown(document, { key: 'Escape' });
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: 'Retry remaining (1)' }));
		expect(screen.getByText('Checking the latest job status before retrying…')).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Dismiss results' })).toBeDisabled();
		retryGate.resolve(ok(jobsList));
		const retryDialog = await screen.findByRole('dialog', { name: 'Cancel 1 migration job(s)?' });
		expect(within(retryDialog).getByRole('button', { name: 'Confirm cancel (1)' })).toBeInTheDocument();
	});

	it('C5: Retry remaining disappears when cancel permission is lost', async () => {
		let firstCancel = true;
		const fetchMock = installFetch({
			jobs: () => [job(1, 'pending', 5, 'imap')],
			cancel: async () => {
				if (firstCancel) {
					firstCancel = false;
					throw new TypeError('Failed to fetch');
				}
				return ok({}, 204);
			},
		});
		await renderPage();
		await waitFor(() => expect(screen.getByRole('checkbox', { name: /^Select job 1 \(/ })).toBeInTheDocument());
		await fireEvent.click(rowBox(1));
		await fireEvent.click(screen.getByRole('button', { name: 'Cancel job 1' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Confirm cancel (1)' }));
		await waitFor(() => expect(screen.getByText('Cancellation finished.')).toBeInTheDocument());
		expect(screen.getByRole('button', { name: 'Retry remaining (1)' })).toBeInTheDocument();
		const callsBefore = fetchMock.mock.calls.length;
		grant([]);
		await waitFor(() => expect(screen.queryByRole('button', { name: /^Retry remaining/ })).not.toBeInTheDocument());
		expect(within(screen.getByRole('dialog')).getAllByRole('button', { name: 'Close' }).length).toBeGreaterThan(0);
		await fireEvent.keyDown(document, { key: 'Escape' });
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(screen.queryByRole('button', { name: /^Retry remaining/ })).not.toBeInTheDocument();
		expect(screen.getByText('Job #1 · imap: Unconfirmed — the result is unknown; retry to confirm')).toBeInTheDocument();
		expect(fetchMock.mock.calls.length).toBe(callsBefore);
	});

	it('i18n: localizes cancellation job status and the retry-checking state in Chinese', async () => {
		setLocale('zh');
		const retryGate = deferred<unknown>();
		let firstCancel = true;
		const jobsList = [job(1, 'pending', 5, 'imap')];
		installFetch({
			jobs: () => jobsList,
			jobsReply: (count) => {
				if (count === 3) return retryGate.promise;
				return ok(jobsList);
			},
			cancel: async () => {
				if (firstCancel) {
					firstCancel = false;
					throw new TypeError('Failed to fetch');
				}
				return ok({}, 204);
			},
		});
		await renderPage();
		await waitFor(() => expect(screen.getByRole('checkbox', { name: /^选择任务 1（/ })).toBeInTheDocument());
		expect(screen.getByText('待处理')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('checkbox', { name: /^选择任务 1（/ }));
		await fireEvent.click(screen.getByRole('button', { name: '取消任务 1' }));
		const dialog = screen.getByRole('dialog', { name: '取消 1 个迁移任务？' });
		expect(within(dialog).getByText('任务 #1 · 用户 5 · imap · 待处理')).toBeInTheDocument();
		expect(within(dialog).queryByText(/Pending/)).not.toBeInTheDocument();
		await fireEvent.click(within(dialog).getByRole('button', { name: '确认取消（1）' }));
		await waitFor(() => expect(screen.getByText('取消已完成。')).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: '重试剩余项（1）' }));
		expect(screen.getByText('重试前正在检查最新任务状态…')).toBeInTheDocument();
		retryGate.resolve(ok(jobsList));
		await waitFor(() => expect(screen.getByRole('button', { name: '确认取消（1）' })).toBeInTheDocument());
	});

	it('retires completed and pending EWS connection tests when the account changes', async () => {
		const pending = deferred<unknown>();
		const testConnection = vi.fn<() => Promise<unknown>>()
			.mockReturnValueOnce(ok())
			.mockReturnValueOnce(pending.promise)
			.mockReturnValueOnce(ok({}, 500));
		installFetch({ jobs: () => [], testConnection });
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'Exchange EWS' }));
		const domain = await screen.findByDisplayValue('CORP');
		const test = screen.getByRole('button', { name: 'Test Connection' });
		await fireEvent.click(test);
		expect(await screen.findByText(/Connected: Connection successful/)).toBeInTheDocument();
		await fireEvent.input(domain, { target: { value: 'OTHER' } });
		expect(screen.queryByText(/Connected: Connection successful/)).toBeNull();

		await fireEvent.click(test);
		await waitFor(() => expect(testConnection).toHaveBeenCalledTimes(2));
		await fireEvent.input(screen.getByPlaceholderText('username'), { target: { value: 'other' } });
		expect(test).toBeEnabled();
		await fireEvent.click(test);
		expect(await screen.findByText(/Failed: Connection failed/)).toBeInTheDocument();
		pending.resolve(ok());
		await new Promise(resolve => setTimeout(resolve, 0));
		expect(screen.getByText(/Failed: Connection failed/)).toBeInTheDocument();
		await fireEvent.input(screen.getByPlaceholderText('Service account password'), { target: { value: 'fixture' } });
		expect(screen.queryByText(/Failed: Connection failed/)).toBeNull();
	});

	it('shows a generic localized connection failure without raw backend text', async () => {
		installFetch({ jobs: () => [], testConnection: () => ok('super-secret-backend-text', 500) });
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'Test Connection' }));
		await waitFor(() =>
			expect(screen.getByText('Failed: Connection failed — check the settings and try again.')).toBeInTheDocument(),
		);
		expect(document.body.textContent).not.toContain('super-secret-backend-text');
	});

	it('a11y: checkboxes are not nested labels and details only references an existing panel', async () => {
		installFetch({ jobs: () => [job(1, 'pending', 5, 'imap'), job(4, 'failed', 8, 'imap')] });
		const { container } = await renderPage();
		await waitFor(() => expect(screen.getByRole('button', { name: 'Details for job 4' })).toBeInTheDocument());
		expect(container.querySelectorAll('label label')).toHaveLength(0);
		expect(screen.getByRole('checkbox', { name: 'Auto-refresh' })).toBeInTheDocument();
		expect(screen.getByRole('combobox', { name: 'TLS Mode' })).toBeInTheDocument();
		const details = screen.getByRole('button', { name: 'Details for job 4' });
		expect(details).not.toHaveAttribute('aria-controls');
		expect(document.getElementById('job-detail-4')).toBeNull();
		await fireEvent.click(details);
		expect(details).toHaveAttribute('aria-controls', 'job-detail-4');
		expect(details).toHaveAttribute('aria-expanded', 'true');
		expect(document.getElementById('job-detail-4')).not.toBeNull();
	});

	it('a11y: focus stays in the dialog across phases and moves to the results when the trigger unmounts', async () => {
		const gate = deferred<void>();
		let afterCancel = false;
		installFetch({
			jobs: () => (afterCancel ? [job(1, 'cancelled', 5, 'imap')] : [job(1, 'pending', 5, 'imap')]),
			jobsReply: () => ok(afterCancel ? [job(1, 'cancelled', 5, 'imap')] : [job(1, 'pending', 5, 'imap')]),
			cancel: async () => {
				await gate.promise;
				afterCancel = true;
				return ok({}, 204);
			},
		});
		await renderPage();
		await waitFor(() => expect(screen.getByRole('button', { name: 'Cancel job 1' })).toBeInTheDocument());
		const trigger = screen.getByRole('button', { name: 'Cancel job 1' });
		trigger.focus();
		expect(trigger).toHaveFocus();
		await fireEvent.click(trigger);
		const dialog = screen.getByRole('dialog', { name: 'Cancel 1 migration job(s)?' });
		const confirm = within(dialog).getByRole('button', { name: 'Confirm cancel (1)' });
		confirm.focus();
		await fireEvent.click(confirm);
		await waitFor(() => expect(within(dialog).getByText(/Cancelling…/)).toBeInTheDocument());
		expect(document.activeElement).toBe(dialog);
		gate.resolve();
		await waitFor(() => expect(within(dialog).getByText('Cancellation finished.')).toBeInTheDocument());
		expect(document.activeElement).toBe(dialog);
		await fireEvent.keyDown(document, { key: 'Escape' });
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		const results = document.getElementById('cancel-results');
		expect(results).not.toBeNull();
		expect(results).toHaveAttribute('aria-live', 'polite');
		await waitFor(() => expect(document.activeElement).toBe(results));
	});
});
