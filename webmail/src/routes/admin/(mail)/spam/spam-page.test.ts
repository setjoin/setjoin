import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { jmapSession } from '$lib/stores/session';
import { readFileSync } from 'node:fs';

const api = vi.hoisted(() => ({ fetch: vi.fn() }));
vi.mock('$lib/admin/client', () => ({ adminFetch: api.fetch }));

import Page from './+page.svelte';

const stats = {
	enabled: true, total_models: 2, total_samples: 100, active_week: 1,
	total_classified: 20, total_fp: 1, fp_rate: 0.05, feature_size: 4096, min_samples: 10,
	top_users: [
		{ user_id: 1, email: 'active@example.test', disabled: false, sample_count: 60, model_size_kb: 12, trained_at: 'today' },
		{ user_id: 2, email: 'off@example.test', disabled: true, sample_count: 40, model_size_kb: 8, trained_at: 'yesterday' },
	],
};

function response(data: unknown = {}, ok = true, status = 200) {
	return { ok, status, json: vi.fn().mockResolvedValue(data) };
}

function typedError(message: string, status: number) {
	return Object.assign(new Error(message), { status });
}

function grant(permissions = ['security.write']) {
	jmapSession.set({ accounts: {}, primaryAccounts: {}, capabilities: {
		'urn:setjoin:params:jmap:mail': { admin: { consoles: ['mail'], permissions } }
	} } as never);
}

function deferred<T>() {
	let resolve!: (value: T) => void;
	let reject!: (reason: unknown) => void;
	const promise = new Promise<T>((res, rej) => { resolve = res; reject = rej; });
	return { promise, resolve, reject };
}

describe('spam administration', () => {
	beforeEach(() => {
		resetStores(); vi.clearAllMocks();
		vi.stubGlobal('confirm', vi.fn(() => { throw new Error('confirm() must not be called'); }));
		api.fetch.mockImplementation(async (path: string) => path === '/admin/spam' ? response(stats) : response({}));
	});
	afterEach(() => { vi.unstubAllGlobals(); resetStores(); });

	it('renders model statistics and performs enable, disable, and reset actions via Dialog', async () => {
		await renderAsUser(Page, {}, { isAdmin: true }); grant();
		expect(await screen.findByText('active@example.test')).toBeInTheDocument();
		expect(screen.getByText(/5\.00%/)).toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'Disable active@example.test' }));
		let dialog = await screen.findByRole('dialog');
		expect(dialog).toHaveTextContent('active@example.test');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Disable' }));
		await waitFor(() => expect(api.fetch).toHaveBeenCalledWith('/admin/spam/models/1/disable', { method: 'POST' }));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());

		await fireEvent.click(await screen.findByRole('button', { name: 'Enable off@example.test' }));
		dialog = await screen.findByRole('dialog');
		expect(dialog).toHaveTextContent('off@example.test');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Enable' }));
		await waitFor(() => expect(api.fetch).toHaveBeenCalledWith('/admin/spam/models/2/enable', { method: 'POST' }));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());

		await fireEvent.click(await screen.findByRole('button', { name: 'Reset active@example.test' }));
		dialog = await screen.findByRole('dialog');
		expect(dialog).toHaveTextContent(/training data will be lost/i);
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Reset' }));
		await waitFor(() => expect(api.fetch).toHaveBeenCalledWith('/admin/spam/models/1', { method: 'DELETE' }));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
	});

	it('honors cancelled confirmation and handles empty state', async () => {
		await renderAsUser(Page, {}, { isAdmin: true }); grant();
		expect(await screen.findByText('active@example.test')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Reset active@example.test' }));
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(api.fetch).not.toHaveBeenCalledWith('/admin/spam/models/1', { method: 'DELETE' });

		api.fetch.mockResolvedValueOnce(response({ enabled: false, top_users: [] }));
		await renderAsUser(Page, {}, { isAdmin: true }); grant();
		expect(await screen.findByText('No trained models yet')).toBeInTheDocument();
		expect(screen.getByText('Disabled')).toBeInTheDocument();
	});

	it('shows a loading state instead of zeroed statistics or an empty model list', async () => {
		const pending = deferred<ReturnType<typeof response>>();
		api.fetch.mockImplementationOnce(() => pending.promise);
		await renderAsUser(Page, {}, { isAdmin: true }); grant();
		expect(screen.getByRole('status', { name: /Loading records/ })).toBeInTheDocument();
		expect(screen.queryByText('Disabled')).not.toBeInTheDocument();
		expect(screen.queryByText('No trained models yet')).not.toBeInTheDocument();
		expect(screen.queryByText(/Feature space/)).not.toBeInTheDocument();
		pending.resolve(response(stats));
		expect(await screen.findByText('active@example.test')).toBeInTheDocument();
		expect(screen.queryByRole('status', { name: /Loading records/ })).not.toBeInTheDocument();
	});

	it('shows a read failure with retry instead of zeroed statistics or an empty model list', async () => {
		api.fetch
			.mockRejectedValueOnce(new Error('spam stats unavailable'))
			.mockResolvedValueOnce(response(stats));
		await renderAsUser(Page, {}, { isAdmin: true }); grant();
		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent('spam stats unavailable');
		expect(screen.queryByText('Disabled')).not.toBeInTheDocument();
		expect(screen.queryByText('No trained models yet')).not.toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByText('active@example.test')).toBeInTheDocument();
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
	});

	it('treats a non-OK statistics response as a failure and retries it', async () => {
		api.fetch
			.mockResolvedValueOnce(response({ error: 'spam console denied' }, false, 403))
			.mockResolvedValueOnce(response(stats));
		await renderAsUser(Page, {}, { isAdmin: true }); grant();
		expect(await screen.findByRole('alert')).toHaveTextContent('spam console denied');
		expect(screen.queryByText('No trained models yet')).not.toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByText('active@example.test')).toBeInTheDocument();
	});

	it('reads RFC 7807 detail and title from non-OK statistics responses', async () => {
		api.fetch
			.mockResolvedValueOnce(response({ detail: 'detail from problem', title: 'title from problem' }, false, 403))
			.mockResolvedValueOnce(response({ title: 'title only problem' }, false, 403))
			.mockResolvedValueOnce(response(stats));
		await renderAsUser(Page, {}, { isAdmin: true }); grant();
		expect(await screen.findByRole('alert')).toHaveTextContent('detail from problem');
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByRole('alert')).toHaveTextContent('title only problem');
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByText('active@example.test')).toBeInTheDocument();
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
	});

	it('keeps the last successful statistics when a refresh fails and recovers on retry', async () => {
		const refreshed = { ...stats, total_samples: 222, active_week: 4 };
		await renderAsUser(Page, {}, { isAdmin: true }); grant();
		expect(await screen.findByText('active@example.test')).toBeInTheDocument();
		api.fetch
			.mockRejectedValueOnce(new Error('refresh failed'))
			.mockResolvedValueOnce(response(refreshed));
		await fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
		expect(await screen.findByRole('alert')).toHaveTextContent('refresh failed');
		expect(screen.getByText('active@example.test')).toBeInTheDocument();
		expect(screen.getByText('100')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByText('222')).toBeInTheDocument();
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
	});

	it('ignores an older refresh response that arrives after a newer one', async () => {
		const first = deferred<ReturnType<typeof response>>();
		const second = deferred<ReturnType<typeof response>>();
		await renderAsUser(Page, {}, { isAdmin: true }); grant();
		expect(await screen.findByText('active@example.test')).toBeInTheDocument();
		api.fetch
			.mockImplementationOnce(() => first.promise)
			.mockImplementationOnce(() => second.promise);
		await fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
		await waitFor(() => expect(api.fetch.mock.calls.filter(([path]) => path === '/admin/spam')).toHaveLength(3));
		second.resolve(response({ ...stats, total_samples: 222 }));
		expect(await screen.findByText('222')).toBeInTheDocument();
		first.resolve(response({ ...stats, total_samples: 111 }));
		await new Promise((resolve) => setTimeout(resolve, 0));
		expect(screen.getByText('222')).toBeInTheDocument();
		expect(screen.queryByText('111')).not.toBeInTheDocument();
	});

	it('keeps a rejected action in the Dialog with the target and retries the same action', async () => {
		await renderAsUser(Page, {}, { isAdmin: true }); grant();
		expect(await screen.findByText('active@example.test')).toBeInTheDocument();
		api.fetch
			.mockRejectedValueOnce(typedError('permission denied', 403))
			.mockResolvedValueOnce(response({}))
			.mockResolvedValueOnce(response(stats));
		await fireEvent.click(screen.getByRole('button', { name: 'Disable active@example.test' }));
		let dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Disable' }));
		await waitFor(() => expect(api.fetch).toHaveBeenCalledWith('/admin/spam/models/1/disable', { method: 'POST' }));
		dialog = await screen.findByRole('dialog');
		const alert = within(dialog).getByRole('alert');
		expect(alert).toHaveTextContent(/Not completed/i);
		expect(alert).not.toHaveTextContent(/Not confirmed/i);
		expect(alert).toHaveTextContent('active@example.test');
		expect(alert).toHaveTextContent('permission denied');
		expect(alert).toHaveTextContent(/No change was applied/i);
		expect(within(dialog).getByRole('button', { name: 'Retry disable' })).toBeInTheDocument();
		expect(screen.getByText('active@example.test')).toBeInTheDocument();

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Retry disable' }));
		await waitFor(() => expect(api.fetch.mock.calls.filter(([path]) => path === '/admin/spam/models/1/disable')).toHaveLength(2));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
	});

	it('marks interrupted and server-error actions as unconfirmed and lets the operator cancel', async () => {
		await renderAsUser(Page, {}, { isAdmin: true }); grant();
		expect(await screen.findByText('active@example.test')).toBeInTheDocument();
		api.fetch.mockRejectedValueOnce(new TypeError('Failed to fetch'));
		await fireEvent.click(screen.getByRole('button', { name: 'Reset active@example.test' }));
		let dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Reset' }));
		await waitFor(() => expect(api.fetch).toHaveBeenCalledWith('/admin/spam/models/1', { method: 'DELETE' }));
		dialog = await screen.findByRole('dialog');
		let alert = within(dialog).getByRole('alert');
		expect(alert).toHaveTextContent(/Not confirmed/i);
		expect(alert).toHaveTextContent('active@example.test');
		expect(alert).toHaveTextContent(/Check the current model state before retrying/i);
		expect(alert).toHaveTextContent(/Network error/i);
		expect(within(dialog).getByRole('button', { name: 'Retry reset' })).toBeInTheDocument();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(api.fetch.mock.calls.filter(([path]) => path === '/admin/spam/models/1')).toHaveLength(1);

		api.fetch.mockRejectedValueOnce(typedError('internal error', 500));
		await fireEvent.click(screen.getByRole('button', { name: 'Enable off@example.test' }));
		dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Enable' }));
		await waitFor(() => expect(api.fetch).toHaveBeenCalledWith('/admin/spam/models/2/enable', { method: 'POST' }));
		dialog = await screen.findByRole('dialog');
		alert = within(dialog).getByRole('alert');
		expect(alert).toHaveTextContent(/Not confirmed/i);
		expect(alert).not.toHaveTextContent(/Not completed/i);
		expect(alert).toHaveTextContent(/HTTP 500/);
		expect(alert).toHaveTextContent('internal error');
		expect(alert).toHaveTextContent('off@example.test');
		expect(alert).toHaveTextContent(/Check the current model state before retrying/i);
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
	});

	it('keeps reads available while disabling model writes for read-only admins', async () => {
		await renderAsUser(Page, {}, { isAdmin: true });
		expect(await screen.findByText('active@example.test')).toBeInTheDocument();
		expect(screen.getByText(/Read-only access: resetting or enabling\/disabling models requires the security\.write permission\./)).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Disable active@example.test' })).toBeDisabled();
		expect(screen.getByRole('button', { name: 'Enable off@example.test' })).toBeDisabled();
		expect(screen.getByRole('button', { name: 'Reset active@example.test' })).toBeDisabled();
		await fireEvent.click(screen.getByRole('button', { name: 'Reset active@example.test' }));
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
	});

	it('shows the status, training volume, and scoring thresholds together for narrow layouts', async () => {
		await renderAsUser(Page, {}, { isAdmin: true }); grant();
		expect(await screen.findByText('active@example.test')).toBeInTheDocument();
		expect(screen.getByText('Enabled')).toBeInTheDocument();
		expect(screen.getByText('Total Training Samples')).toBeInTheDocument();
		expect(screen.getByText('100')).toBeInTheDocument();
		expect(screen.getByText('Feature space (buckets)')).toBeInTheDocument();
		expect(screen.getByText('Min samples before scoring')).toBeInTheDocument();
		expect(screen.getByText('10')).toBeInTheDocument();
		const region = screen.getByRole('region', { name: 'Spam models by user' });
		expect(within(region).getByRole('table')).toBeInTheDocument();
		expect(within(region).getAllByRole('columnheader').map((h) => h.textContent?.trim())).toEqual([
			'User', 'Samples', 'Model Size', 'Last Trained', 'Actions',
		]);
	});

	it('defines a forced-colors focus outline for the scrollable model table region', () => {
		const source = readFileSync('src/routes/admin/(mail)/spam/+page.svelte', 'utf8');
		expect(source).toMatch(
			/@media \(forced-colors: active\) \{[\s\S]*?\.sj-table-region:focus-visible \{[\s\S]*?outline:\s*2px solid Highlight/,
		);
	});
});
