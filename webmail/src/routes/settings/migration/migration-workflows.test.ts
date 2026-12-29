import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores } from '$lib/test-utils';

const admin = vi.hoisted(() => ({ globalConfig: vi.fn() }));
vi.mock('$lib/admin/client', () => ({ getGlobalSourceConfig: admin.globalConfig }));
import { sessionResolved } from '$lib/stores/session';
import Page from './+page.svelte';

function response(body: unknown, status = 200) {
	return Response.json(body, { status });
}

const none = { projection: 'latest', status: 'none' };
function receipt(status: string, id = '42') {
	return response({ projection: 'latest', status, id, sources: ['imap'], progress: {} });
}

async function mount(isAdmin = false) {
	const result = await renderAsUser(Page, {}, { isAdmin, userId: 71, accountType: 'member' });
	await screen.findByLabelText('IMAP server');
	return result;
}

describe('migration settings workflows', () => {
	beforeEach(() => {
		vi.clearAllMocks();
		resetStores();
		sessionResolved.set(true);
		admin.globalConfig.mockImplementation(async (type: string) => type === 'imap'
			? { host: 'imap.default.test', port: 993, tls_mode: 'starttls' }
			: null);
		vi.stubGlobal('fetch', vi.fn(async () => response(none)));
	});
	afterEach(() => { resetStores(); sessionResolved.set(false); vi.restoreAllMocks(); vi.unstubAllGlobals(); });

	it('tests IMAP, uploads optional data, and starts with exact connection settings', async () => {
		const timers = vi.spyOn(globalThis, 'setTimeout');
		let started = false;
		vi.mocked(fetch).mockImplementation(async (input, init) => {
			const url = String(input);
			if (url.endsWith('/test-imap')) return response({ success: true });
			if (url.includes('/upload?')) return response({ ics_size: 3, vcf_size: 3 });
			if (url === '/auth/me/migration' && init?.method === 'POST') {
				started = true;
				return response({ id: 42, status: 'pending' }, 201);
			}
			return started ? receipt('fetching') : response(none);
		});
		await mount(true);
		await vi.waitFor(() => expect(screen.getByLabelText('IMAP server')).toHaveValue('imap.default.test'));
		await fireEvent.input(screen.getByLabelText('Username / Email'), { target: { value: 'alice@old.test' } });
		await fireEvent.input(screen.getByLabelText('Password'), { target: { value: 'secret' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Test connection' }));
		expect(await screen.findByText('Connection successful')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Next: Upload data' }));

		await fireEvent.change(screen.getByLabelText('Calendar file (.ics)'), { target: { files: [new File(['ics'], 'calendar.ics')] } });
		await fireEvent.change(screen.getByLabelText('Contacts file (.vcf)'), { target: { files: [new File(['vcf'], 'contacts.vcf')] } });
		await fireEvent.change(screen.getByLabelText('When duplicate found:'), { target: { value: 'overwrite' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Start migration' }));
		expect(await screen.findByText('Fetching items')).toBeInTheDocument();

		const create = vi.mocked(fetch).mock.calls.find(([url, init]) => String(url) === '/auth/me/migration' && init?.method === 'POST');
		expect(JSON.parse(String(create?.[1]?.body))).toEqual(expect.objectContaining({
			source_type: 'imap|ics|vcf', conflict_strategy: 'overwrite',
			imap_config: expect.objectContaining({ host: 'imap.default.test', port: 993, tls_mode: 'starttls' }),
		}));
		expect(fetch).toHaveBeenCalledWith('/auth/me/migration/upload?job_id=42', expect.objectContaining({ method: 'POST' }));
		expect(timers.mock.calls.some((args) => args[1] === 2000)).toBe(true);
	});

	it('covers failed connection, thrown connection error, and custom-port selection', async () => {
		vi.mocked(fetch)
			.mockImplementationOnce(async () => response(none))
			.mockImplementationOnce(async () => response({ success: false, error: 'denied' }))
			.mockRejectedValueOnce(new Error('network down'));
		await mount();
		await fireEvent.input(screen.getByLabelText('IMAP server'), { target: { value: 'imap.test' } });
		await fireEvent.change(screen.getByLabelText('Port'), { target: { value: 'other' } });
		await fireEvent.input(await screen.findByLabelText('Custom port'), { target: { value: '1993' } });
		await fireEvent.input(screen.getByLabelText('Username / Email'), { target: { value: 'alice' } });
		await fireEvent.input(screen.getByLabelText('Password'), { target: { value: 'secret' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Test connection' }));
		expect(await screen.findByRole('alert')).toHaveTextContent(/could not verify/i);
		expect(screen.queryByText(/denied/i)).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Test connection' }));
		await waitFor(() => expect(fetch).toHaveBeenCalledTimes(3));
		expect(await screen.findByRole('alert')).toHaveTextContent(/could not verify/i);
		expect(screen.queryByText(/network down/i)).toBeNull();
	});

	it('starts the EWS path and allows returning from upload', async () => {
		vi.mocked(fetch).mockImplementation(async (input, init) => {
			if (String(input) === '/auth/me/migration' && init?.method === 'POST') return response({ id: 7, status: 'pending' }, 201);
			return response(none);
		});
		await mount();
		await fireEvent.click(screen.getByRole('button', { name: 'Exchange EWS' }));
		const endpoint = await screen.findByLabelText('Server URL');
		await fireEvent.input(screen.getByLabelText('Username'), { target: { value: 'ACME\\alice' } });
		await fireEvent.input(screen.getByLabelText('Password'), { target: { value: 'secret' } });
		for (const value of ['bad url', 'https://', 'ftp://ews.test/EWS']) {
			await fireEvent.input(endpoint, { target: { value } });
			expect(screen.getByRole('button', { name: 'Next: Upload data' })).toBeDisabled();
		}
		await fireEvent.input(endpoint, { target: { value: 'https://ews.test/EWS' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Next: Upload data' }));
		expect(screen.queryByLabelText('Calendar file (.ics)')).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Back' }));
		expect(screen.getByLabelText('Server URL')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Next: Upload data' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Start migration' }));
		await screen.findByText(/created job 7/i);
		const create = vi.mocked(fetch).mock.calls.find(([url, init]) => String(url) === '/auth/me/migration' && init?.method === 'POST');
		expect(JSON.parse(String(create?.[1]?.body))).toEqual(expect.objectContaining({ source_type: 'ews', ews_config: expect.objectContaining({ server_url: 'https://ews.test/EWS' }) }));
	});

	it('renders both Microsoft 365 configuration outcomes', async () => {
		admin.globalConfig.mockImplementation(async (type: string) => type === 'm365' ? null : null);
		const { unmount } = await mount(true);
		await fireEvent.click(screen.getByRole('button', { name: 'Microsoft 365' }));
		expect(await screen.findByText(/has not been configured yet/i)).toBeInTheDocument();
		unmount();
		admin.globalConfig.mockImplementation(async (type: string) => type === 'm365' ? { configured: true } : null);
		await mount(true);
		await fireEvent.click(screen.getByRole('button', { name: 'Microsoft 365' }));
		expect(await screen.findByText(/administrator has configured Microsoft 365/i)).toBeInTheDocument();
	});

	it('restores a completed job and reports imported/skipped totals under the correct category', async () => {
		vi.mocked(fetch).mockResolvedValueOnce(response({
			projection: 'latest', id: '73', status: 'completed', sources: ['ics'],
			progress: { ics: { imported: 8, skipped: 2 } }
		}));
		await renderAsUser(Page);
		const group = (await screen.findByRole('heading', { name: 'Calendar' })).closest('li');
		expect(group).toHaveTextContent(/Imported 8/);
		expect(group).toHaveTextContent(/Skipped 2/);
		expect(screen.queryByRole('heading', { name: 'Mail' })).toBeNull();
	});

	it('controls a running job and requires a status check after lost resume and cancel replies', async () => {
		let phase = 'fetching';
		const posts: string[] = [];
		vi.mocked(fetch).mockImplementation(async (input, init) => {
			const url = String(input);
			if (init?.method === 'POST') {
				posts.push(url);
				if (url.endsWith('/pause')) { phase = 'paused'; return new Response(null, { status: 202 }); }
				throw new Error('private service detail');
			}
			return receipt(phase);
		});
		await renderAsUser(Page);
		await fireEvent.click(await screen.findByRole('button', { name: 'Pause migration' }));
		await fireEvent.click(await screen.findByRole('button', { name: 'Resume migration' }));
		expect(await screen.findByRole('alert')).toHaveTextContent(/not confirmed/i);
		expect(screen.queryByText(/private service detail/i)).toBeNull();
		expect(screen.getByRole('button', { name: 'Cancel migration' })).toBeDisabled();
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		await waitFor(() => expect(screen.getByRole('button', { name: 'Cancel migration' })).toBeEnabled());
		expect(screen.queryByText(/last known status/i)).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Cancel migration' }));
		expect(posts).toHaveLength(2);
		const keep = await screen.findByRole('button', { name: 'Keep job' });
		await fireEvent.click(keep);
		expect(posts).toHaveLength(2);
		await fireEvent.click(screen.getByRole('button', { name: 'Cancel migration' }));
		await fireEvent.click(await screen.findByRole('button', { name: 'Cancel job' }));
		expect(await screen.findByRole('alert')).toHaveTextContent(/not confirmed/i);
		expect(posts).toEqual(['pause', 'resume', 'cancel'].map((op) => '/auth/me/migration/' + op));
		expect(screen.queryByText(/private service detail/i)).toBeNull();
	});

	it('shows a safe terminal failure and handles status errors without losing the page', async () => {
		vi.mocked(fetch).mockResolvedValueOnce(receipt('failed'));
		const { unmount } = await renderAsUser(Page);
		expect(await screen.findByText('Migration failed')).toBeVisible();
		expect(screen.queryByRole('button', { name: 'Cancel migration' })).toBeNull();
		unmount();
		vi.mocked(fetch).mockRejectedValue(new Error('status offline'));
		await renderAsUser(Page);
		expect(await screen.findByRole('alert')).toHaveTextContent(/unable to check/i);
		expect(screen.queryByText('status offline')).toBeNull();
		expect(screen.getByText('Data migration')).toBeVisible();
	});

	it('invalidates a successful IMAP connection test when the host changes', async () => {
		vi.mocked(fetch).mockImplementation(async (input) => {
			if (String(input).endsWith('/test-imap')) return response({ success: true });
			return response(none);
		});
		await mount(true);
		await vi.waitFor(() => expect(screen.getByLabelText('IMAP server')).toHaveValue('imap.default.test'));
		const host = screen.getByLabelText('IMAP server');
		await fireEvent.input(host, { target: { value: 'imap.original.test' } });
		await fireEvent.input(screen.getByLabelText('Username / Email'), { target: { value: 'newcomer@example.test' } });
		await fireEvent.input(screen.getByLabelText('Password'), { target: { value: 'synthetic-value' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Test connection' }));
		expect(await screen.findByText('Connection successful')).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Next: Upload data' })).toBeEnabled();

		await fireEvent.input(host, { target: { value: 'imap.updated.test' } });
		expect(screen.queryByText('Connection successful')).not.toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Next: Upload data' })).toBeDisabled();
	});

	it('ignores an older pending connection test after the host changes', async () => {
		let resolveTest: (value: Response) => void = () => {};
		const pendingTest = new Promise<Response>((resolve) => { resolveTest = resolve; });
		vi.mocked(fetch).mockImplementation(async (input) => {
			if (String(input).endsWith('/test-imap')) return pendingTest;
			return response(none);
		});
		await mount(true);
		await vi.waitFor(() => expect(screen.getByLabelText('IMAP server')).toHaveValue('imap.default.test'));
		await fireEvent.input(screen.getByLabelText('IMAP server'), { target: { value: 'imap.before.test' } });
		await fireEvent.input(screen.getByLabelText('Username / Email'), { target: { value: 'newcomer@example.test' } });
		await fireEvent.input(screen.getByLabelText('Password'), { target: { value: 'synthetic-value' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Test connection' }));
		await vi.waitFor(() => expect(vi.mocked(fetch).mock.calls.some(([url]) => String(url).endsWith('/test-imap'))).toBe(true));
		await fireEvent.input(screen.getByLabelText('IMAP server'), { target: { value: 'imap.after.test' } });
		resolveTest(response({ success: true }));
		await pendingTest;
		await screen.findByRole('button', { name: 'Test connection' });
		expect(screen.queryByText('Connection successful')).not.toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Next: Upload data' })).toBeDisabled();
	});

	it('retains last known counts through a failed poll and unconfirmed cancel', async () => {
		let phase = 'fetching';
		let connector = { imported: 4, items_done: 5, items_failed: 1 };
		let failNextRead = false;
		const posts: string[] = [];
		let reads = 0;
		vi.mocked(fetch).mockImplementation(async (input, init) => {
			const url = String(input);
			if (init?.method === 'POST') {
				posts.push(url);
				phase = 'importing';
				connector = { imported: 9, items_done: 10, items_failed: 2 };
				return new Response(null, { status: 204 });
			}
			reads += 1;
			if (failNextRead) { failNextRead = false; throw new Error('poll offline'); }
			return response({ projection: 'latest', status: phase, id: '42', sources: ['imap'], progress: { connector: { ...connector } } });
		});
		await renderAsUser(Page);
		await screen.findByRole('heading', { name: 'Mail' });
		const mailCounts = () => screen.getByRole('heading', { name: 'Mail' }).closest('li');
		expect(mailCounts()).toHaveTextContent(/imported\s+4\b/i);
		expect(mailCounts()).toHaveTextContent(/processed\s+5\b/i);
		expect(mailCounts()).toHaveTextContent(/failed\s+1\b/i);

		failNextRead = true;
		await fireEvent.click(screen.getByRole('button', { name: /refresh/i }));
		expect(await screen.findByRole('alert')).toHaveTextContent(/unable to check/i);
		expect(reads).toBe(2);
		expect(posts).toEqual([]);
		expect((await screen.findAllByText(/last known|stale|last successful/i)).length).toBeGreaterThan(0);
		expect(mailCounts()).toHaveTextContent(/imported\s+4\b/i);
		expect(mailCounts()).toHaveTextContent(/processed\s+5\b/i);
		expect(mailCounts()).toHaveTextContent(/failed\s+1\b/i);
		expect(screen.getByRole('button', { name: 'Pause migration' })).toBeDisabled();
		expect(screen.getByRole('button', { name: 'Cancel migration' })).toBeDisabled();
		const retry = screen.getByRole('button', { name: 'Retry' });
		expect(retry).toBeEnabled();

		connector = { imported: 6, items_done: 7, items_failed: 1 };
		await fireEvent.click(retry);
		expect(await screen.findByText(/imported\s+6\b/i)).toBeVisible();
		expect(reads).toBe(3);
		expect(posts).toEqual([]);

		const cancel = screen.getByRole('button', { name: 'Cancel migration' });
		cancel.focus();
		await fireEvent.click(cancel);
		await waitFor(() => expect(screen.getByRole('button', { name: 'Keep job' })).toHaveFocus());
		await fireEvent.click(screen.getByRole('button', { name: 'Cancel job' }));
		expect(await screen.findByRole('alert')).toHaveTextContent(/not confirmed/i);
		expect((await screen.findAllByText(/last known|stale|last successful/i)).length).toBeGreaterThan(0);
		expect(mailCounts()).toHaveTextContent(/imported\s+6\b/i);
		expect(mailCounts()).toHaveTextContent(/processed\s+7\b/i);
		expect(mailCounts()).toHaveTextContent(/failed\s+1\b/i);
		expect(mailCounts()).not.toHaveTextContent(/imported\s+9\b/i);
		expect(screen.getByRole('button', { name: 'Pause migration' })).toBeDisabled();
		expect(screen.getByRole('button', { name: 'Cancel migration' })).toBeDisabled();
		expect(screen.getByRole('button', { name: 'Retry' })).toBeEnabled();
		await waitFor(() => expect(screen.queryByRole('button', { name: 'Keep job' })).toBeNull());
		await waitFor(() => expect(document.getElementById('migration-progress-heading')).toHaveFocus());
		expect(posts).toEqual(['/auth/me/migration/cancel']);
		expect(reads).toBe(5);
	});

	it('keeps dialog focus and an available way out while an automatic status check is pending', async () => {
		vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
		try {
			let finish!: (value: Response) => void;
			const poll = new Promise<Response>((resolve) => { finish = resolve; });
			vi.mocked(fetch).mockResolvedValueOnce(receipt('fetching')).mockReturnValueOnce(poll);
			await renderAsUser(Page);
			await vi.advanceTimersByTimeAsync(0);
			await fireEvent.click(screen.getByRole('button', { name: 'Cancel migration' }));
			const keep = screen.getByRole('button', { name: 'Keep job' });
			const confirm = screen.getByRole('button', { name: 'Cancel job' });
			expect(keep).toHaveFocus();
			confirm.focus();
			await vi.advanceTimersByTimeAsync(2000);
			expect(fetch).toHaveBeenCalledTimes(2);
			expect(keep).toBeEnabled();
			expect(confirm).toHaveFocus();
			await fireEvent.click(confirm);
			expect(fetch).toHaveBeenCalledTimes(2);
			finish(receipt('importing'));
			await vi.advanceTimersByTimeAsync(0);
			expect(confirm).toHaveFocus();
			expect(keep).toBeEnabled();
			await fireEvent.click(keep);
			expect(screen.queryByRole('dialog')).toBeNull();
			expect(fetch).toHaveBeenCalledTimes(2);
		} finally {
			vi.useRealTimers();
		}
	});
});
