import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { jmapSession } from '$lib/stores/session';
import { setLocale } from '$lib/i18n';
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

function omitKey(value: Record<string, unknown>, key: string): Record<string, unknown> {
	const copy = { ...value };
	delete copy[key];
	return copy;
}

const invalidStatsPayloads: Array<[string, unknown]> = [
	['null', null],
	['an empty object', {}],
	['a missing enabled flag', omitKey(stats, 'enabled')],
	['a missing top_users list', omitKey(stats, 'top_users')],
	['a malformed top_users row', { ...stats, top_users: [{ ...stats.top_users[0], user_id: 0 }] }],
	['a non-object top_users row', { ...stats, top_users: [null] }],
	['an invalid model_size_kb', { ...stats, top_users: [{ ...stats.top_users[0], model_size_kb: -1 }] }],
	['a non-integer total_models', { ...stats, total_models: 1.5 }],
	['a non-boolean enabled flag', { ...stats, enabled: 'yes' }],
];

describe('spam administration', () => {
	beforeEach(() => {
		resetStores(); vi.clearAllMocks();
		vi.stubGlobal('confirm', vi.fn(() => { throw new Error('confirm() must not be called'); }));
		api.fetch.mockImplementation(async (path: string) => path === '/admin/spam' ? response(stats) : response({}));
	});
	afterEach(() => { setLocale('en'); vi.unstubAllGlobals(); resetStores(); });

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

		api.fetch.mockResolvedValueOnce(response({
			...stats,
			enabled: false,
			total_models: 0,
			total_samples: 0,
			active_week: 0,
			total_classified: 0,
			total_fp: 0,
			fp_rate: 0,
			top_users: [],
		}));
		await renderAsUser(Page, {}, { isAdmin: true }); grant();
		expect(await screen.findByText('No trained models yet')).toBeInTheDocument();
		expect(screen.getByText('Disabled')).toBeInTheDocument();
	});

	it.each(invalidStatsPayloads)(
		'rejects a statistics response with %s without rendering defaults',
		async (_label, payload) => {
			api.fetch.mockResolvedValueOnce(response(payload));
			await renderAsUser(Page, {}, { isAdmin: true }); grant();
			const alert = await screen.findByRole('alert');
			expect(alert).toHaveTextContent('invalid spam statistics');
			expect(screen.queryByText('Enabled')).not.toBeInTheDocument();
			expect(screen.queryByText('Disabled')).not.toBeInTheDocument();
			expect(screen.queryByText('No trained models yet')).not.toBeInTheDocument();
			expect(screen.queryByText(/Feature space/)).not.toBeInTheDocument();
			expect(screen.queryByRole('region', { name: 'Spam models by user' })).not.toBeInTheDocument();
		},
	);

	it('shows a loading state instead of zeroed statistics or an empty model list', async () => {
		const pending = deferred<ReturnType<typeof response>>();
		api.fetch.mockImplementationOnce(() => pending.promise);
		await renderAsUser(Page, {}, { isAdmin: true }); grant();
		expect(screen.getByRole('status', { name: /Loading records/ })).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Refresh' })).toBeDisabled();
		expect(screen.queryByText('Disabled')).not.toBeInTheDocument();
		expect(screen.queryByText('No trained models yet')).not.toBeInTheDocument();
		expect(screen.queryByText(/Feature space/)).not.toBeInTheDocument();
		pending.resolve(response(stats));
		expect(await screen.findByText('active@example.test')).toBeInTheDocument();
		expect(screen.queryByRole('status', { name: /Loading records/ })).not.toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Refresh' })).toBeEnabled();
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

	it('preserves confirmed data and the last successful timestamp when a refresh returns invalid data', async () => {
		const t1 = new Date(2026, 0, 1, 10, 15, 30).getTime();
		const t2 = new Date(2026, 0, 1, 11, 45, 59).getTime();
		let now = t1;
		const nowSpy = vi.spyOn(Date, 'now').mockImplementation(() => now);
		try {
			await renderAsUser(Page, {}, { isAdmin: true }); grant();
			expect(await screen.findByText('active@example.test')).toBeInTheDocument();
			expect(screen.getByText('100')).toBeInTheDocument();
			now = t2;
			api.fetch.mockResolvedValueOnce(response(null));
			await fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
			const alert = await screen.findByRole('alert');
			expect(alert).toHaveTextContent('invalid spam statistics');
			expect(alert).toHaveTextContent(new Date(t1).toLocaleTimeString());
			expect(alert).not.toHaveTextContent(new Date(t2).toLocaleTimeString());
			expect(screen.getByText('active@example.test')).toBeInTheDocument();
			expect(screen.getByText('100')).toBeInTheDocument();
			expect(screen.getByRole('button', { name: 'Disable active@example.test' })).toBeDisabled();
			expect(screen.getByRole('button', { name: 'Reset active@example.test' })).toBeDisabled();
			api.fetch.mockResolvedValueOnce(response({ ...stats, total_samples: 222 }));
			await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
			expect(await screen.findByText('222')).toBeInTheDocument();
			expect(screen.queryByRole('alert')).not.toBeInTheDocument();
			expect(screen.getByRole('button', { name: 'Disable active@example.test' })).toBeEnabled();
		} finally {
			nowSpy.mockRestore();
		}
	});

	it('shows stale statistics with the prior timestamp and blocks model actions when a reset reload fails', async () => {
		const t1 = new Date(2026, 0, 1, 10, 15, 30).getTime();
		const t2 = new Date(2026, 0, 1, 11, 45, 59).getTime();
		let now = t1;
		const nowSpy = vi.spyOn(Date, 'now').mockImplementation(() => now);
		try {
			await renderAsUser(Page, {}, { isAdmin: true }); grant();
			expect(await screen.findByText('active@example.test')).toBeInTheDocument();
			now = t2;
			api.fetch
				.mockResolvedValueOnce(response({}))
				.mockRejectedValueOnce(new Error('stats reload interrupted'));
			await fireEvent.click(screen.getByRole('button', { name: 'Reset active@example.test' }));
			const dialog = await screen.findByRole('dialog');
			await fireEvent.click(within(dialog).getByRole('button', { name: 'Reset' }));
			await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
			const alert = await screen.findByRole('alert');
			expect(alert).toHaveTextContent(/model change succeeded/i);
			expect(alert).toHaveTextContent('stats reload interrupted');
			expect(alert).toHaveTextContent(new Date(t1).toLocaleTimeString());
			expect(alert).not.toHaveTextContent(new Date(t2).toLocaleTimeString());
			expect(alert).toHaveTextContent(/disabled until refresh succeeds/i);
			expect(screen.getByText('active@example.test')).toBeInTheDocument();
			expect(screen.getByText('100')).toBeInTheDocument();
			expect(screen.getByRole('button', { name: 'Disable active@example.test' })).toBeDisabled();
			expect(screen.getByRole('button', { name: 'Reset active@example.test' })).toBeDisabled();
			expect(screen.getByRole('button', { name: 'Enable off@example.test' })).toBeDisabled();
			await fireEvent.click(screen.getByRole('button', { name: 'Reset active@example.test' }));
			expect(screen.queryByRole('dialog')).not.toBeInTheDocument();

			api.fetch.mockResolvedValueOnce(response({ ...stats, total_samples: 222 }));
			await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
			expect(await screen.findByText('222')).toBeInTheDocument();
			expect(screen.queryByRole('alert')).not.toBeInTheDocument();
			expect(screen.getByRole('button', { name: 'Disable active@example.test' })).toBeEnabled();
			expect(screen.getByRole('button', { name: 'Reset active@example.test' })).toBeEnabled();
			expect(screen.getByRole('button', { name: 'Enable off@example.test' })).toBeEnabled();
		} finally {
			nowSpy.mockRestore();
		}
	});

	it('keeps the stale alert and row actions blocked while retrying a failed refresh, clearing only after success', async () => {
		await renderAsUser(Page, {}, { isAdmin: true }); grant();
		expect(await screen.findByText('active@example.test')).toBeInTheDocument();
		api.fetch.mockRejectedValueOnce(new Error('refresh failed'));
		await fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent('refresh failed');
		expect(screen.getByRole('button', { name: 'Disable active@example.test' })).toBeDisabled();
		expect(screen.getByRole('button', { name: 'Reset active@example.test' })).toBeDisabled();

		const retry = deferred<ReturnType<typeof response>>();
		api.fetch.mockImplementationOnce(() => retry.promise);
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		await waitFor(() => expect(screen.getByRole('button', { name: 'Retry' })).toBeDisabled());
		expect(screen.getByRole('alert')).toHaveTextContent('refresh failed');
		expect(screen.getByText('100')).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Disable active@example.test' })).toBeDisabled();
		expect(screen.getByRole('button', { name: 'Enable off@example.test' })).toBeDisabled();
		expect(screen.getByRole('button', { name: 'Reset active@example.test' })).toBeDisabled();
		expect(screen.getByRole('button', { name: 'Refresh' })).toBeDisabled();
		await fireEvent.click(screen.getByRole('button', { name: 'Reset active@example.test' }));
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();

		retry.resolve(response({ ...stats, total_samples: 222 }));
		expect(await screen.findByText('222')).toBeInTheDocument();
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Disable active@example.test' })).toBeEnabled();
		expect(screen.getByRole('button', { name: 'Enable off@example.test' })).toBeEnabled();
		expect(screen.getByRole('button', { name: 'Reset active@example.test' })).toBeEnabled();
	});

	it('disables Refresh during a mutation reload so it cannot supersede the reload, and keeps stale retry pending', async () => {
		await renderAsUser(Page, {}, { isAdmin: true }); grant();
		expect(await screen.findByText('active@example.test')).toBeInTheDocument();
		const mutation = deferred<ReturnType<typeof response>>();
		const reload = deferred<ReturnType<typeof response>>();
		api.fetch
			.mockImplementationOnce(() => mutation.promise)
			.mockImplementationOnce(() => reload.promise);
		await fireEvent.click(screen.getByRole('button', { name: 'Reset active@example.test' }));
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Reset' }));
		await waitFor(() => expect(api.fetch).toHaveBeenCalledWith('/admin/spam/models/1', { method: 'DELETE' }));
		const refresh = screen.getByRole('button', { name: 'Refresh' });
		await waitFor(() => expect(refresh).toBeDisabled());
		await fireEvent.click(refresh);
		await new Promise((resolve) => setTimeout(resolve, 0));
		expect(api.fetch.mock.calls.filter(([path]) => path === '/admin/spam')).toHaveLength(1);

		mutation.resolve(response({}));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		await waitFor(() => expect(api.fetch.mock.calls.filter(([path]) => path === '/admin/spam')).toHaveLength(2));
		expect(refresh).toBeDisabled();
		expect(screen.getByRole('button', { name: 'Reset active@example.test' })).toBeDisabled();
		await fireEvent.click(refresh);
		await new Promise((resolve) => setTimeout(resolve, 0));
		expect(api.fetch.mock.calls.filter(([path]) => path === '/admin/spam')).toHaveLength(2);

		reload.reject(new Error('stats reload interrupted'));
		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent(/model change succeeded/i);
		expect(alert).toHaveTextContent('stats reload interrupted');
		expect(screen.getByRole('button', { name: 'Reset active@example.test' })).toBeDisabled();

		const retry = deferred<ReturnType<typeof response>>();
		api.fetch.mockImplementationOnce(() => retry.promise);
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		await waitFor(() => expect(refresh).toBeDisabled());
		const pendingAlert = screen.getByRole('alert');
		expect(pendingAlert).toHaveTextContent(/model change succeeded/i);
		expect(pendingAlert).toHaveTextContent('stats reload interrupted');
		expect(screen.getByText('100')).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Disable active@example.test' })).toBeDisabled();
		expect(screen.getByRole('button', { name: 'Enable off@example.test' })).toBeDisabled();
		expect(screen.getByRole('button', { name: 'Reset active@example.test' })).toBeDisabled();

		retry.resolve(response({ ...stats, total_samples: 333 }));
		expect(await screen.findByText('333')).toBeInTheDocument();
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
		expect(refresh).toBeEnabled();
		expect(screen.getByRole('button', { name: 'Reset active@example.test' })).toBeEnabled();
	});

	it('keeps toggle actions blocked after a failed reload and leaves rejected actions unconfirmed for retry', async () => {
		await renderAsUser(Page, {}, { isAdmin: true }); grant();
		expect(await screen.findByText('active@example.test')).toBeInTheDocument();
		api.fetch
			.mockResolvedValueOnce(response({}))
			.mockRejectedValueOnce(new Error('reload after enable failed'));
		await fireEvent.click(screen.getByRole('button', { name: 'Enable off@example.test' }));
		let dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Enable' }));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent(/model change succeeded/i);
		expect(alert).toHaveTextContent('reload after enable failed');
		expect(screen.getByRole('button', { name: 'Enable off@example.test' })).toBeDisabled();
		expect(screen.getByRole('button', { name: 'Disable active@example.test' })).toBeDisabled();
		expect(screen.getByRole('button', { name: 'Reset active@example.test' })).toBeDisabled();

		api.fetch.mockResolvedValueOnce(response(stats));
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		await waitFor(() => expect(screen.queryByRole('alert')).not.toBeInTheDocument());
		expect(screen.getByRole('button', { name: 'Disable active@example.test' })).toBeEnabled();

		api.fetch.mockRejectedValueOnce(typedError('permission denied', 403));
		await fireEvent.click(screen.getByRole('button', { name: 'Disable active@example.test' }));
		dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Disable' }));
		await waitFor(() => expect(api.fetch).toHaveBeenCalledWith('/admin/spam/models/1/disable', { method: 'POST' }));
		dialog = await screen.findByRole('dialog');
		expect(within(dialog).getByRole('alert')).toHaveTextContent(/Not completed/i);
		expect(screen.getByRole('button', { name: 'Reset active@example.test' })).toBeEnabled();

		api.fetch
			.mockResolvedValueOnce(response({}))
			.mockResolvedValueOnce(response({ ...stats, total_samples: 444 }));
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Retry disable' }));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(await screen.findByText('444')).toBeInTheDocument();
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Disable active@example.test' })).toBeEnabled();
	});

	it('disables Refresh while a read is pending and does not start an overlapping load', async () => {
		const pending = deferred<ReturnType<typeof response>>();
		await renderAsUser(Page, {}, { isAdmin: true }); grant();
		expect(await screen.findByText('active@example.test')).toBeInTheDocument();
		api.fetch.mockImplementationOnce(() => pending.promise);
		const refresh = screen.getByRole('button', { name: 'Refresh' });
		await fireEvent.click(refresh);
		await waitFor(() => expect(refresh).toBeDisabled());
		expect(api.fetch.mock.calls.filter(([path]) => path === '/admin/spam')).toHaveLength(2);
		await fireEvent.click(refresh);
		await new Promise((resolve) => setTimeout(resolve, 0));
		expect(api.fetch.mock.calls.filter(([path]) => path === '/admin/spam')).toHaveLength(2);
		pending.resolve(response({ ...stats, total_samples: 222 }));
		expect(await screen.findByText('222')).toBeInTheDocument();
		expect(refresh).toBeEnabled();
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
		// Recover from unconfirmed outcome before testing the 500 case.
		const staleAfterDrop = await screen.findByRole('alert');
		expect(staleAfterDrop).toHaveTextContent(/Showing stale spam statistics/i);
		expect(screen.getByRole('button', { name: 'Enable off@example.test' })).toBeDisabled();
		await fireEvent.click(within(staleAfterDrop).getByRole('button', { name: 'Retry' }));
		await waitFor(() => expect(screen.queryByRole('alert')).not.toBeInTheDocument());
		expect(screen.getByRole('button', { name: 'Enable off@example.test' })).toBeEnabled();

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

	it('blocks the open confirmation dialog and explains permission loss when security.write is revoked', async () => {
		await renderAsUser(Page, {}, { isAdmin: true }); grant();
		expect(await screen.findByText('active@example.test')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Disable active@example.test' }));
		const dialog = await screen.findByRole('dialog');
		grant([]);
		const alert = await within(dialog).findByRole('alert');
		expect(alert).toHaveTextContent(/security\.write permission was lost/i);
		const confirmButton = within(dialog).getByRole('button', { name: 'Disable' });
		expect(confirmButton).toBeDisabled();
		await fireEvent.click(confirmButton);
		await new Promise((resolve) => setTimeout(resolve, 0));
		expect(api.fetch).not.toHaveBeenCalledWith('/admin/spam/models/1/disable', { method: 'POST' });
		expect(screen.getByRole('dialog')).toBeInTheDocument();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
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

	it('keeps top-user rows and localized action controls inside the table scroll region', async () => {
		setLocale('de');
		await renderAsUser(Page, {}, { isAdmin: true }); grant();
		expect(await screen.findByText('active@example.test')).toBeInTheDocument();
		const region = screen.getByRole('region', { name: 'Spam-Modelle nach Benutzer' });
		expect(region).toHaveAttribute('tabindex', '0');
		const table = within(region).getByRole('table');
		expect(within(table).getAllByRole('row')).toHaveLength(3);
		expect(within(region).getByRole('button', { name: 'active@example.test deaktivieren' })).toBeInTheDocument();
		expect(within(region).getByRole('button', { name: 'active@example.test zurücksetzen' })).toBeInTheDocument();
		expect(within(region).getByRole('button', { name: 'off@example.test aktivieren' })).toBeInTheDocument();
		expect(within(region).getByRole('button', { name: 'off@example.test zurücksetzen' })).toBeInTheDocument();
	});

	it('defines a forced-colors focus outline for the scrollable model table region', () => {
		const source = readFileSync('src/routes/admin/(mail)/spam/+page.svelte', 'utf8');
		expect(source).toMatch(
			/@media \(forced-colors: active\) \{[\s\S]*?\.sj-table-region:focus-visible \{[\s\S]*?outline:\s*2px solid Highlight/,
		);
		expect(source).toMatch(/\.sj-table-region\s*\{\s*overflow-x:\s*auto;/);
	});

	it('keeps the stale warning visible and row actions blocked after closing an unconfirmed mutation dialog until refresh succeeds', async () => {
		let failToggle = true;
		api.fetch.mockImplementation(async (path: string, init?: RequestInit) => {
			if (path === '/admin/spam') return response(stats);
			if (path === '/admin/spam/models/1/disable' && init?.method === 'POST') {
				if (failToggle) throw new Error('connection dropped');
				return response({ ok: true });
			}
			return response({ detail: 'unexpected' }, false, 404);
		});
		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		expect(await screen.findByText('active@example.test')).toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'Disable active@example.test' }));
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Disable' }));
		expect(await within(dialog).findByRole('alert')).toHaveTextContent(/Not confirmed for active@example\.test/i);
		expect(within(dialog).getByRole('button', { name: 'Retry disable' })).toBeDisabled();

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());

		const pageAlert = await screen.findByRole('alert');
		expect(pageAlert).toHaveTextContent(/Showing stale spam statistics/i);
		expect(pageAlert).toHaveTextContent(/Not confirmed for active@example\.test/i);
		expect(screen.getByRole('button', { name: 'Disable active@example.test' })).toBeDisabled();
		expect(screen.getByRole('button', { name: 'Reset active@example.test' })).toBeDisabled();
		expect(screen.getByRole('button', { name: 'Enable off@example.test' })).toBeDisabled();

		failToggle = false;
		await fireEvent.click(within(pageAlert).getByRole('button', { name: 'Retry' }));
		await waitFor(() => expect(screen.queryByRole('alert')).not.toBeInTheDocument());
		expect(screen.getByRole('button', { name: 'Disable active@example.test' })).toBeEnabled();
	});

	it('rejects duplicate user_id rows in top_users as an invalid statistics response', async () => {
		api.fetch.mockResolvedValueOnce(response({
			...stats,
			top_users: [
				{ user_id: 7, email: 'a@example.test', disabled: false, sample_count: 10, model_size_kb: 4, trained_at: 'today' },
				{ user_id: 7, email: 'b@example.test', disabled: true, sample_count: 12, model_size_kb: 5, trained_at: 'today' },
			],
		}));
		await renderAsUser(Page, {}, { isAdmin: true });
		expect(await screen.findByRole('alert')).toBeInTheDocument();
		expect(screen.queryByText('a@example.test')).not.toBeInTheDocument();
		expect(screen.queryByText('b@example.test')).not.toBeInTheDocument();
	});
});
