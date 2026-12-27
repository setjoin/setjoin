import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { jmapSession } from '$lib/stores/session';

const api = vi.hoisted(() => ({ fetch: vi.fn() }));
vi.mock('$lib/admin/client', () => ({ adminFetch: api.fetch }));

import Page from './+page.svelte';

const EMPTY_TEXT = 'No deployment is in progress. Enter the three node hosts below to start a new deployment.';

type JsonResponse = {
	ok: boolean;
	status: number;
	json: () => Promise<unknown>;
};

function response(data: unknown, status = 200): JsonResponse {
	return { ok: true, status, json: vi.fn().mockResolvedValue(data) };
}

function emptyStatus(over: Record<string, unknown> = {}) {
	return {
		status: '',
		nodes: [],
		steps: null,
		log: null,
		profile: 0,
		started_at: '0001-01-01T00:00:00Z',
		...over,
	};
}

function deferred<T>() {
	let resolve!: (value: T) => void;
	let reject!: (error: unknown) => void;
	const promise = new Promise<T>((res, rej) => {
		resolve = res;
		reject = rej;
	});
	return { promise, resolve, reject };
}

function grant() {
	jmapSession.set({
		accounts: {},
		primaryAccounts: {},
		capabilities: {
			'urn:setjoin:params:jmap:mail': { admin: { consoles: ['system'], permissions: ['system.upgrade'] } }
		}
	} as never);
}

function grantWithoutUpgrade() {
	jmapSession.set({
		accounts: {},
		primaryAccounts: {},
		capabilities: {
			'urn:setjoin:params:jmap:mail': { admin: { consoles: ['system'], permissions: [] } }
		}
	} as never);
}

async function fillHosts(hosts: readonly [string, string, string]) {
	const inputs = screen.getAllByLabelText('Host');
	for (let i = 0; i < 3; i += 1) {
		await fireEvent.input(inputs[i], { target: { value: hosts[i] } });
	}
}

function statusCalls() {
	return api.fetch.mock.calls.filter(([path]) => path === '/admin/deploy/status');
}

function startCalls() {
	return api.fetch.mock.calls.filter(([path]) => path === '/admin/deploy/start');
}

describe('deploy wizard state machine', () => {
	beforeEach(() => {
		resetStores();
		vi.clearAllMocks();
		// Drop queued mockResolvedValueOnce/mockRejectedValueOnce entries from a failed test.
		api.fetch.mockReset();
		// Real `/admin/deploy/status` empty shape: status "", steps/log null.
		api.fetch.mockResolvedValue(response(emptyStatus()));
	});
	afterEach(() => {
		vi.useRealTimers();
		resetStores();
	});

	it('validates hosts, reviews primary/standby targets, and posts once after confirmation', async () => {
		let listCount = 0;
		api.fetch.mockImplementation(async (path: string) => {
			if (path === '/admin/deploy/status') {
				listCount += 1;
				return response(listCount === 1 ? emptyStatus() : emptyStatus({ status: 'deploying', nodes: [] }));
			}
			if (path === '/admin/deploy/start') return response({ status: 'deploying' }, 202);
			throw new Error(`unexpected ${path}`);
		});

		const { unmount } = await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		expect(await screen.findByText(EMPTY_TEXT)).toBeInTheDocument();
		expect(screen.getByText('Node Configuration')).toBeInTheDocument();

		const start = screen.getByRole('button', { name: 'Start Deployment' });
		await fireEvent.click(start);
		expect(screen.getByRole('alert')).toHaveTextContent('All 3 node hosts are required.');
		expect(startCalls()).toHaveLength(0);

		await fillHosts(['10.0.0.1', '10.0.0.1', '10.0.0.3']);
		await fireEvent.click(start);
		expect(screen.getByRole('alert')).toHaveTextContent(
			'Each node must use a different host. Duplicate host: 10.0.0.1'
		);
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(startCalls()).toHaveLength(0);

		await fillHosts(['10.0.0.1', '10.0.0.2', '10.0.0.3']);
		await fireEvent.click(start);
		const review = await screen.findByRole('dialog');
		expect(review).toHaveTextContent('Primary (read/write)');
		expect(within(review).getAllByText('Standby (read-only)')).toHaveLength(2);
		expect(review).toHaveTextContent('10.0.0.1');
		expect(review).toHaveTextContent('10.0.0.2');
		expect(review).toHaveTextContent('10.0.0.3');
		expect(startCalls()).toHaveLength(0);

		await fireEvent.click(within(review).getByRole('button', { name: 'Cancel' }));
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(startCalls()).toHaveLength(0);

		await fireEvent.click(start);
		const confirmReview = await screen.findByRole('dialog');
		await fireEvent.click(within(confirmReview).getByRole('button', { name: 'Confirm deployment' }));

		await waitFor(() => expect(startCalls()).toHaveLength(1));
		const init = startCalls()[0][1] as RequestInit;
		expect(init.method).toBe('POST');
		const body = JSON.parse(String(init.body)) as {
			nodes: Array<{ host: string; role: string; ssh_user: string }>;
		};
		expect(body.nodes.map((node) => [node.role, node.host])).toEqual([
			['primary', '10.0.0.1'],
			['standby', '10.0.0.2'],
			['standby', '10.0.0.3']
		]);
		await waitFor(() => expect(screen.getByText('Deploying')).toBeInTheDocument());
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		unmount();
	});

	it.each([
		['node.test', 'NODE.test:22'],
		['node.test', 'node.test:00022'],
		['node.test:2222', 'node.test:02222'],
		['[2001:db8::1]:22', '[2001:0db8::1]:22']
	])('blocks duplicate SSH endpoints %s and %s before review', async (first, second) => {
		api.fetch.mockResolvedValueOnce(response(emptyStatus()));
		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		await screen.findByText(EMPTY_TEXT);
		await fillHosts([first, second, 'third.test']);
		await fireEvent.click(screen.getByRole('button', { name: 'Start Deployment' }));
		expect(screen.getByRole('alert')).toHaveTextContent(`Duplicate host: ${second}`);
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(startCalls()).toHaveLength(0);
	});

	it('refreshes the winning run when another administrator starts during review', async () => {
		api.fetch.mockResolvedValueOnce(response(emptyStatus()))
			.mockResolvedValueOnce({ ...response({}), ok: false, status: 409 })
			.mockResolvedValueOnce(response(emptyStatus({ status: 'deploying' })));
		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		await screen.findByText(EMPTY_TEXT);
		await fillHosts(['node.test', 'node.test:2222', 'third.test']);
		await fireEvent.click(screen.getByRole('button', { name: 'Start Deployment' }));
		await fireEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Confirm deployment' }));
		expect(await screen.findByRole('button', { name: 'Cancel Deployment' })).toBeEnabled();
		expect(screen.getByRole('alert')).toHaveTextContent('Deployment cannot start');
		expect(startCalls()).toHaveLength(1);
		expect(statusCalls()).toHaveLength(2);
	});

	it.each([
		{ code: 409, body: {} },
		{ code: 200, body: {} },
		{ code: 200, body: { status: 'deploying' } },
		{ code: 204, body: undefined },
		{ code: 202, body: {} }
	])('tracks an unconfirmed start ($code $body) through idle snapshots', async ({ code, body }) => {
		vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
		api.fetch.mockResolvedValueOnce(response(emptyStatus()))
			.mockResolvedValueOnce({ ...response(body, code), ok: code !== 409 });
		for (const status of ['', 'config', 'done']) {
			api.fetch.mockResolvedValueOnce(response(emptyStatus({ status })));
		}
		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		await screen.findByText(EMPTY_TEXT);
		await fillHosts(['a.test', 'b.test', 'c.test']);
		await fireEvent.click(screen.getByRole('button', { name: 'Start Deployment' }));
		await fireEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Confirm deployment' }));
		const notice = code === 409 ? /Deployment cannot start/ : 'Deployment status is unknown';
		expect(await screen.findByText(notice)).toBeInTheDocument();
		if (code !== 409) await vi.advanceTimersByTimeAsync(2000);
		for (const count of [2, 3]) {
			expect(statusCalls()).toHaveLength(count);
			expect(await screen.findByRole('button', { name: 'Start Deployment' })).toBeDisabled();
			expect(screen.queryByText(EMPTY_TEXT)).toBeNull();
			expect(screen.queryByRole('button', { name: 'Cancel Deployment' })).toBeNull();
			await vi.advanceTimersByTimeAsync(2000);
		}
		expect(screen.getByText('Complete')).toBeInTheDocument();
		expect(screen.queryByText(notice)).toBeNull();
		expect(screen.getByRole('button', { name: 'Start Deployment' })).toBeEnabled();
		await vi.advanceTimersByTimeAsync(4000);
		expect(statusCalls()).toHaveLength(4);
		expect(startCalls()).toHaveLength(1);
	});

	it('surfaces a start failure, closes the review, and allows retrying', async () => {
		let failStart = true;
		api.fetch.mockImplementation(async (path: string) => {
			if (path === '/admin/deploy/status') return response(emptyStatus());
			if (path === '/admin/deploy/start') {
				if (failStart) throw new Error('Request failed (500)');
				return response({ status: 'deploying' }, 202);
			}
			throw new Error(`unexpected ${path}`);
		});
		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		await screen.findByText(EMPTY_TEXT);
		await fillHosts(['10.0.0.1', '10.0.0.2', '10.0.0.3']);
		await fireEvent.click(screen.getByRole('button', { name: 'Start Deployment' }));
		await fireEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Confirm deployment' }));

		expect(await screen.findByRole('alert')).toHaveTextContent(
			'Could not start the deployment: Request failed (500)'
		);
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Start Deployment' })).toBeEnabled();
		expect(screen.getByText(EMPTY_TEXT)).toBeInTheDocument();

		failStart = false;
		await fireEvent.click(screen.getByRole('button', { name: 'Start Deployment' }));
		await fireEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Confirm deployment' }));
		await waitFor(() => expect(startCalls()).toHaveLength(2));
	});

	it('shows a loading state and does not offer to start before the status is confirmed', async () => {
		const pending = deferred<JsonResponse>();
		api.fetch.mockReturnValueOnce(pending.promise);
		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		const loading = await screen.findByRole('status');
		expect(loading).toHaveTextContent('Loading deployment status');
		expect(screen.queryByRole('button', { name: 'Start Deployment' })).not.toBeInTheDocument();
		expect(screen.queryByText('Node Configuration')).not.toBeInTheDocument();
		expect(screen.queryByText(EMPTY_TEXT)).not.toBeInTheDocument();
		pending.resolve(response(emptyStatus()));
		expect(await screen.findByText(EMPTY_TEXT)).toBeInTheDocument();
	});

	it('shows a case for a real empty status, a resumed run, and an unknown status without offering a start', async () => {
		// A resumed run is an interrupted deployment: recorded steps are shown, starting is not offered.
		api.fetch.mockResolvedValueOnce(
			response(
				emptyStatus({
					status: 'resumed',
					steps: [
						{ name: 'Prepare', status: 'done' },
						{ name: 'Install', status: 'failed', error: 'connection lost' }
					]
				})
			)
		);
		const first = await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		expect(await screen.findByText('Previous deployment was interrupted')).toBeInTheDocument();
		expect(screen.getByText('Prepare')).toBeInTheDocument();
		expect(screen.getByText('connection lost')).toBeInTheDocument();
		expect(screen.queryByText('Ready')).not.toBeInTheDocument();
		expect(screen.queryByText(EMPTY_TEXT)).not.toBeInTheDocument();
		expect(screen.queryByText('Node Configuration')).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Start Deployment' })).not.toBeInTheDocument();
		first.unmount();

		// Unknown status must not be treated as "ready" or empty.
		api.fetch.mockReset();
		api.fetch.mockResolvedValueOnce(response(emptyStatus({ status: 'paused' })));
		api.fetch.mockResolvedValueOnce(response(emptyStatus()));
		const second = await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		expect(await screen.findByText('Deployment status is unknown')).toBeInTheDocument();
		expect(document.querySelector('[data-deploy-state="unknown"]')?.textContent).toContain('paused');
		expect(screen.queryByText('Node Configuration')).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Start Deployment' })).not.toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'Refresh status' }));
		expect(await screen.findByText(EMPTY_TEXT)).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Start Deployment' })).toBeInTheDocument();
		second.unmount();
	});

	it('reports a read failure as unconfirmed and recovers after Retry', async () => {
		api.fetch.mockRejectedValueOnce(new Error('Request failed (500)'));
		api.fetch.mockResolvedValueOnce(response(emptyStatus()));
		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent('Could not read the deployment status');
		expect(screen.queryByText('Node Configuration')).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Start Deployment' })).not.toBeInTheDocument();
		expect(screen.queryByText(EMPTY_TEXT)).not.toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByText(EMPTY_TEXT)).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Start Deployment' })).toBeInTheDocument();
	});

	it('renders the standard unavailable state for a 503 and recovers after Retry', async () => {
		api.fetch.mockRejectedValueOnce(new Error('Request failed (503)'));
		api.fetch.mockResolvedValueOnce(response(emptyStatus()));
		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		expect(await screen.findByText('Service temporarily unavailable')).toBeInTheDocument();
		expect(document.querySelector('[data-deploy-state="unavailable"]')).toBeTruthy();
		expect(screen.queryByText('Node Configuration')).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Start Deployment' })).not.toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByText(EMPTY_TEXT)).toBeInTheDocument();
	});

	it('auto-tracks an in-progress deployment, stops at terminal state, and resumes tracking when reopened', async () => {
		vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
		let calls = 0;
		api.fetch.mockImplementation(async (path: string) => {
			if (path !== '/admin/deploy/status') throw new Error(`unexpected ${path}`);
			calls += 1;
			if (calls <= 2) {
				return response(emptyStatus({ status: 'deploying', steps: [{ name: 'Install', status: 'running' }] }));
			}
			return response(emptyStatus({ status: 'done', steps: [{ name: 'Install', status: 'done' }] }));
		});

		const first = await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		expect(await screen.findByText('Deploying')).toBeInTheDocument();
		expect(calls).toBe(1);

		await vi.advanceTimersByTimeAsync(2000);
		await waitFor(() => expect(calls).toBe(2));
		expect(screen.getByText('Deploying')).toBeInTheDocument();

		await vi.advanceTimersByTimeAsync(2000);
		await waitFor(() => expect(calls).toBe(3));
		expect(await screen.findByText('Complete')).toBeInTheDocument();
		await vi.advanceTimersByTimeAsync(6000);
		expect(calls).toBe(3);
		first.unmount();

		// Reopening the page while a deployment is running resumes tracking automatically.
		calls = 0;
		api.fetch.mockImplementation(async (path: string) => {
			if (path !== '/admin/deploy/status') throw new Error(`unexpected ${path}`);
			calls += 1;
			return response(emptyStatus({ status: calls === 1 ? 'deploying' : 'done' }));
		});
		const second = await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		expect(await screen.findByText('Deploying')).toBeInTheDocument();
		await vi.advanceTimersByTimeAsync(2000);
		await waitFor(() => expect(screen.getByText('Complete')).toBeInTheDocument());
		expect(calls).toBe(2);
		second.unmount();
	});

	it('keeps tracking through idle snapshots after an active status', async () => {
		vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
		for (const status of ['deploying', '', 'config', 'done']) {
			api.fetch.mockResolvedValueOnce(response(emptyStatus({ status })));
		}
		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		await screen.findByText('Deploying');
		for (let i = 0; i < 2; i++) {
			await vi.advanceTimersByTimeAsync(2000);
			expect(screen.queryByRole('button', { name: 'Start Deployment' })).toBeNull();
			expect(document.querySelector('[data-deploy-poll-error]')).toBeTruthy();
		}
		await vi.advanceTimersByTimeAsync(2000);
		expect(screen.getByText('Complete')).toBeInTheDocument();
	});

	it('stops polling after leaving the page', async () => {
		vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
		api.fetch.mockResolvedValue(response(emptyStatus({ status: 'deploying' })));
		const rendered = await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		await screen.findByText('Deploying');
		expect(statusCalls()).toHaveLength(1);
		await vi.advanceTimersByTimeAsync(2000);
		await waitFor(() => expect(statusCalls()).toHaveLength(2));
		rendered.unmount();
		await vi.advanceTimersByTimeAsync(10000);
		expect(statusCalls()).toHaveLength(2);
	});

	it('keeps the last confirmed state and last-updated time when a poll fails, keeps checking, and recovers', async () => {
		vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
		let calls = 0;
		api.fetch.mockImplementation(async (path: string) => {
			if (path !== '/admin/deploy/status') throw new Error(`unexpected ${path}`);
			calls += 1;
			if (calls === 1) {
				return response(emptyStatus({ status: 'deploying', steps: [{ name: 'Install', status: 'running' }] }));
			}
			if (calls === 2) throw new Error('Request failed (503)');
			return response(emptyStatus({ status: 'done', steps: [{ name: 'Install', status: 'done' }] }));
		});
		const rendered = await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		expect(await screen.findByText('Deploying')).toBeInTheDocument();
		const updatedAt = document.querySelector('[data-deploy-last-updated]');
		expect(updatedAt).toBeTruthy();
		expect(updatedAt?.getAttribute('data-deploy-last-updated')).not.toBe('null');

		await vi.advanceTimersByTimeAsync(2000);
		expect(await screen.findByText(/Could not refresh the deployment status/)).toBeInTheDocument();
		// Last confirmed state and its step detail stay visible.
		expect(screen.getByText('Deploying')).toBeInTheDocument();
		expect(screen.getByText('Install')).toBeInTheDocument();

		await vi.advanceTimersByTimeAsync(2000);
		await waitFor(() => expect(screen.getByText('Complete')).toBeInTheDocument());
		expect(screen.queryByText(/Could not refresh the deployment status/)).not.toBeInTheDocument();
		await vi.advanceTimersByTimeAsync(6000);
		expect(calls).toBe(3);
		rendered.unmount();
	});

	it('keeps stale done details visible but blocks starting after a refresh failure until Retry confirms done', async () => {
		let statusCount = 0;
		api.fetch.mockImplementation(async (path: string) => {
			if (path === '/admin/deploy/status') {
				statusCount += 1;
				if (statusCount === 2) throw new Error('Request failed (500)');
				return response(emptyStatus({ status: 'done', steps: [{ name: 'Install', status: 'done' }] }));
			}
			if (path === '/admin/deploy/start') return response({ status: 'deploying' }, 202);
			throw new Error(`unexpected ${path}`);
		});
		const rendered = await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		expect(await screen.findByText('Complete')).toBeInTheDocument();
		expect(document.querySelector('[data-deploy-state="done"]')).toBeTruthy();

		await fillHosts(['10.0.0.1', '10.0.0.2', '10.0.0.3']);
		expect(screen.getByRole('button', { name: 'Start Deployment' })).toBeEnabled();
		await fireEvent.click(screen.getByRole('button', { name: 'Start Deployment' }));
		const review = await screen.findByRole('dialog');

		// A failed refresh keeps the last confirmed done state displayable but unconfirmed.
		await fireEvent.click(screen.getByRole('button', { name: 'Refresh status' }));
		await waitFor(() => expect(document.querySelector('[data-deploy-poll-error]')).toBeTruthy());
		expect(statusCount).toBe(2);
		expect(document.querySelector('[data-deploy-poll-error]')).toHaveTextContent(
			'Could not refresh the deployment status'
		);
		expect(screen.getByText('Complete')).toBeInTheDocument();
		expect(document.querySelector('[data-deploy-state="done"]')).toBeTruthy();
		expect(screen.getByRole('button', { name: 'Start Deployment' })).toBeDisabled();
		expect(within(review).getByRole('button', { name: 'Confirm deployment' })).toBeDisabled();

		// Neither the disabled start control nor the confirmation can issue a start POST.
		await fireEvent.click(within(review).getByRole('button', { name: 'Confirm deployment' }));
		expect(startCalls()).toHaveLength(0);
		await fireEvent.click(within(review).getByRole('button', { name: 'Cancel' }));
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Start Deployment' }));
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(startCalls()).toHaveLength(0);

		// Retry must confirm the status again before a new deployment can start.
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		await waitFor(() => expect(document.querySelector('[data-deploy-poll-error]')).toBeNull());
		expect(statusCount).toBe(3);
		expect(screen.getByText('Complete')).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Start Deployment' })).toBeEnabled();
		rendered.unmount();
	});

	it('keeps stale failed details visible but blocks starting after a network refresh failure until Retry confirms failed', async () => {
		let statusCount = 0;
		const failedStatus = () =>
			response(
				emptyStatus({
					status: 'failed',
					steps: [
						{ name: 'Prepare', status: 'done' },
						{ name: 'Install', status: 'failed', error: 'probe failed' }
					]
				})
			);
		api.fetch.mockImplementation(async (path: string) => {
			if (path === '/admin/deploy/status') {
				statusCount += 1;
				if (statusCount === 2) throw new TypeError('Failed to fetch');
				return failedStatus();
			}
			if (path === '/admin/deploy/start') return response({ status: 'deploying' }, 202);
			throw new Error(`unexpected ${path}`);
		});
		const rendered = await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		expect(await screen.findByText('Failed stage: Install')).toBeInTheDocument();
		expect(screen.getByText('probe failed')).toBeInTheDocument();
		expect(document.querySelector('[data-deploy-state="failed"]')).toBeTruthy();

		await fillHosts(['10.0.0.1', '10.0.0.2', '10.0.0.3']);
		expect(screen.getByRole('button', { name: 'Start Deployment' })).toBeEnabled();
		await fireEvent.click(screen.getByRole('button', { name: 'Start Deployment' }));
		const review = await screen.findByRole('dialog');

		await fireEvent.click(screen.getByRole('button', { name: 'Refresh status' }));
		await waitFor(() => expect(document.querySelector('[data-deploy-poll-error]')).toBeTruthy());
		expect(statusCount).toBe(2);
		expect(screen.getByText('Failed stage: Install')).toBeInTheDocument();
		expect(screen.getByText('probe failed')).toBeInTheDocument();
		expect(document.querySelector('[data-deploy-state="failed"]')).toBeTruthy();
		expect(screen.getByRole('button', { name: 'Start Deployment' })).toBeDisabled();
		expect(within(review).getByRole('button', { name: 'Confirm deployment' })).toBeDisabled();

		await fireEvent.click(within(review).getByRole('button', { name: 'Confirm deployment' }));
		expect(startCalls()).toHaveLength(0);
		await fireEvent.click(within(review).getByRole('button', { name: 'Cancel' }));
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Start Deployment' }));
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(startCalls()).toHaveLength(0);

		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		await waitFor(() => expect(document.querySelector('[data-deploy-poll-error]')).toBeNull());
		expect(statusCount).toBe(3);
		expect(screen.getByText('Failed stage: Install')).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Start Deployment' })).toBeEnabled();
		rendered.unmount();
	});

	it('does not let a late status response overwrite a newer refresh', async () => {
		vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
		const late = deferred<JsonResponse>();
		let calls = 0;
		api.fetch.mockImplementation((path: string) => {
			if (path !== '/admin/deploy/status') throw new Error(`unexpected ${path}`);
			calls += 1;
			if (calls === 1) return Promise.resolve(response(emptyStatus({ status: 'deploying' })));
			if (calls === 2) return late.promise;
			return Promise.resolve(response(emptyStatus({ status: 'done' })));
		});
		const rendered = await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		expect(await screen.findByText('Deploying')).toBeInTheDocument();

		await vi.advanceTimersByTimeAsync(2000);
		expect(calls).toBe(2);
		// Manual refresh supersedes the still-pending poll response.
		await fireEvent.click(screen.getByRole('button', { name: 'Refresh status' }));
		await waitFor(() => expect(screen.getByText('Complete')).toBeInTheDocument());
		expect(calls).toBe(3);

		late.resolve(response(emptyStatus({ status: 'deploying' })));
		await Promise.resolve();
		await Promise.resolve();
		expect(screen.getByText('Complete')).toBeInTheDocument();
		expect(screen.queryByText('Deploying')).not.toBeInTheDocument();
		await vi.advanceTimersByTimeAsync(4000);
		expect(calls).toBe(3);
		rendered.unmount();
	});

	it('keeps checking after a rejected cancel until a confirmed terminal state', async () => {
		vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
		let calls = 0;
		api.fetch.mockImplementation(async (path: string) => {
			if (path === '/admin/deploy/status') {
				calls += 1;
				return response(emptyStatus({ status: calls >= 3 ? 'done' : 'deploying' }));
			}
			if (path === '/admin/deploy/cancel') throw new Error('Request failed (409)');
			throw new Error(`unexpected ${path}`);
		});
		const rendered = await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		expect(await screen.findByText('Deploying')).toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'Cancel Deployment' }));
		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent('The cancel request failed or its receipt was lost');
		expect(screen.getByText('Deploying')).toBeInTheDocument();
		expect(calls).toBe(2);

		await vi.advanceTimersByTimeAsync(2000);
		await waitFor(() => expect(screen.getByText('Complete')).toBeInTheDocument());
		expect(calls).toBe(3);
		await vi.advanceTimersByTimeAsync(4000);
		expect(calls).toBe(3);
		rendered.unmount();
	});

	it('tracks a reopened verifying job through an unknown cancel response until done', async () => {
		vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
		api.fetch.mockResolvedValueOnce(response(emptyStatus({ status: 'verifying' })))
			.mockRejectedValueOnce(new TypeError('lost receipt'))
			.mockResolvedValueOnce(response(emptyStatus({ status: 'stopping' })))
			.mockResolvedValueOnce(response(emptyStatus({ status: 'done' })));
		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		await fireEvent.click(await screen.findByRole('button', { name: 'Cancel Deployment' }));
		expect(await screen.findByText('Deployment status is unknown')).toBeInTheDocument();
		await vi.advanceTimersByTimeAsync(2000);
		expect(screen.getByText('Complete')).toBeInTheDocument();
		await vi.advanceTimersByTimeAsync(4000);
		expect(statusCalls()).toHaveLength(3);
	});

	it('withdraws the open review when upgrade permission is revoked', async () => {
		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		await screen.findByText(EMPTY_TEXT);
		await fillHosts(['a.test', 'b.test', 'c.test']);
		await fireEvent.click(screen.getByRole('button', { name: 'Start Deployment' }));
		expect(screen.getByRole('dialog')).toBeInTheDocument();
		grantWithoutUpgrade();
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		expect(startCalls()).toHaveLength(0);
	});

	it('keeps checking when the cancel receipt is lost', async () => {
		let calls = 0;
		api.fetch.mockImplementation(async (path: string) => {
			if (path === '/admin/deploy/status') {
				calls += 1;
				return response(emptyStatus({ status: calls === 1 ? 'deploying' : 'failed' }));
			}
			if (path === '/admin/deploy/cancel') throw new TypeError('Failed to fetch');
			throw new Error(`unexpected ${path}`);
		});
		const rendered = await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		expect(await screen.findByText('Deploying')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Cancel Deployment' }));
		expect(await screen.findByRole('alert')).toHaveTextContent(
			'The cancel request failed or its receipt was lost'
		);
		// The status reload after the lost receipt already confirmed a terminal state.
		await waitFor(() => expect(screen.getByText('No step details were recorded for this deployment.')).toBeInTheDocument());
		expect(calls).toBe(2);
		rendered.unmount();
	});

	it('waits for a confirmed terminal state after cancel is accepted', async () => {
		vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
		let calls = 0;
		api.fetch.mockImplementation(async (path: string) => {
			if (path === '/admin/deploy/status') {
				calls += 1;
				return response(emptyStatus({ status: calls >= 3 ? 'done' : 'deploying' }));
			}
			if (path === '/admin/deploy/cancel') return response({});
			throw new Error(`unexpected ${path}`);
		});
		const rendered = await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		expect(await screen.findByText('Deploying')).toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'Cancel Deployment' }));
		expect(await screen.findByText('Cancel requested. Waiting for the deployment to stop…')).toBeInTheDocument();
		expect(screen.getByText('Deploying')).toBeInTheDocument();
		expect(calls).toBe(2);

		await vi.advanceTimersByTimeAsync(2000);
		await waitFor(() => expect(screen.getByText('Complete')).toBeInTheDocument());
		expect(calls).toBe(3);
		await vi.advanceTimersByTimeAsync(4000);
		expect(calls).toBe(3);
		rendered.unmount();
	});

	it('clears stale cancel feedback when starting a new deployment', async () => {
		let statusCount = 0;
		api.fetch.mockImplementation(async (path: string) => {
			if (path === '/admin/deploy/status') {
				statusCount += 1;
				if (statusCount === 1) return response(emptyStatus({ status: 'deploying' }));
				if (statusCount === 2) return response(emptyStatus({ status: 'failed' }));
				return response(emptyStatus({ status: 'deploying' }));
			}
			if (path === '/admin/deploy/cancel') return response({});
			if (path === '/admin/deploy/start') return response({ status: 'deploying' }, 202);
			throw new Error(`unexpected ${path}`);
		});
		const rendered = await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		expect(await screen.findByText('Deploying')).toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'Cancel Deployment' }));
		expect(await screen.findByText('Failed')).toBeInTheDocument();

		await fillHosts(['10.0.0.1', '10.0.0.2', '10.0.0.3']);
		await fireEvent.click(screen.getByRole('button', { name: 'Start Deployment' }));
		await fireEvent.click(
			within(await screen.findByRole('dialog')).getByRole('button', { name: 'Confirm deployment' })
		);
		expect(await screen.findByText('Deploying')).toBeInTheDocument();
		expect(
			screen.queryByText('Cancel requested. Waiting for the deployment to stop…')
		).not.toBeInTheDocument();
		rendered.unmount();
	});

	it('clears a stale cancel error when starting a new deployment', async () => {
		let statusCount = 0;
		api.fetch.mockImplementation(async (path: string) => {
			if (path === '/admin/deploy/status') {
				statusCount += 1;
				if (statusCount === 1) return response(emptyStatus({ status: 'deploying' }));
				if (statusCount === 2) return response(emptyStatus({ status: 'failed' }));
				return response(emptyStatus({ status: 'deploying' }));
			}
			if (path === '/admin/deploy/cancel') throw new Error('Request failed (409)');
			if (path === '/admin/deploy/start') return response({ status: 'deploying' }, 202);
			throw new Error(`unexpected ${path}`);
		});
		const rendered = await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		expect(await screen.findByText('Deploying')).toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'Cancel Deployment' }));
		expect(
			await screen.findByText(
				'The cancel request failed or its receipt was lost. The deployment may still be running, so status checking continues.'
			)
		).toBeInTheDocument();
		expect(await screen.findByText('Failed')).toBeInTheDocument();
		expect(document.querySelector('[data-deploy-cancel-error]')).toBeTruthy();

		await fillHosts(['10.0.0.1', '10.0.0.2', '10.0.0.3']);
		await fireEvent.click(screen.getByRole('button', { name: 'Start Deployment' }));
		await fireEvent.click(
			within(await screen.findByRole('dialog')).getByRole('button', { name: 'Confirm deployment' })
		);
		expect(await screen.findByText('Deploying')).toBeInTheDocument();
		expect(document.querySelector('[data-deploy-cancel-error]')).toBeNull();
		rendered.unmount();
	});

	it('ignores a start response that resolves after unmount', async () => {
		const pendingStart = deferred<JsonResponse>();
		api.fetch.mockImplementation((path: string) => {
			if (path === '/admin/deploy/status') return Promise.resolve(response(emptyStatus()));
			if (path === '/admin/deploy/start') return pendingStart.promise;
			throw new Error(`unexpected ${path}`);
		});
		const rendered = await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		expect(await screen.findByText(EMPTY_TEXT)).toBeInTheDocument();
		await fillHosts(['10.0.0.1', '10.0.0.2', '10.0.0.3']);
		await fireEvent.click(screen.getByRole('button', { name: 'Start Deployment' }));
		await fireEvent.click(
			within(await screen.findByRole('dialog')).getByRole('button', { name: 'Confirm deployment' })
		);
		await waitFor(() => expect(startCalls()).toHaveLength(1));
		rendered.unmount();

		pendingStart.resolve(response({ status: 'deploying' }, 202));
		await new Promise((resolve) => setTimeout(resolve, 0));
		expect(statusCalls()).toHaveLength(1);
	});

	it('ignores a cancel response that resolves after unmount', async () => {
		const pendingCancel = deferred<JsonResponse>();
		api.fetch.mockImplementation((path: string) => {
			if (path === '/admin/deploy/status') {
				return Promise.resolve(response(emptyStatus({ status: 'deploying' })));
			}
			if (path === '/admin/deploy/cancel') return pendingCancel.promise;
			throw new Error(`unexpected ${path}`);
		});
		const rendered = await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		expect(await screen.findByText('Deploying')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Cancel Deployment' }));
		await waitFor(() =>
			expect(api.fetch.mock.calls.some(([path]) => path === '/admin/deploy/cancel')).toBe(true)
		);
		rendered.unmount();

		pendingCancel.resolve(response({}));
		await new Promise((resolve) => setTimeout(resolve, 0));
		expect(statusCalls()).toHaveLength(1);
	});

	it('shows the failed stage, step errors, and recovery guidance without pointing at missing steps', async () => {
		api.fetch.mockResolvedValue(
			response(
				emptyStatus({
					status: 'failed',
					steps: [
						{ name: 'Prepare', status: 'done' },
						{ name: 'Install', status: 'failed', error: 'probe failed' },
						{ name: 'Verify', status: 'pending' }
					],
					log: ['first line', 'second line']
				})
			)
		);
		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		expect(await screen.findByText('Failed stage: Install')).toBeInTheDocument();
		expect(screen.getByText('probe failed')).toBeInTheDocument();
		expect(screen.getByText('Verify')).toBeInTheDocument();
		expect(screen.getByText('Prepare')).toBeInTheDocument();
		expect(
			screen.getByText(
				'Recovery guidance: fix the failed step on the affected node, verify the cluster, then refresh this page before starting again.'
			)
		).toBeInTheDocument();
		expect(screen.getByText('Failure details')).toBeInTheDocument();
		expect(screen.queryByText(/Check the step details below/)).not.toBeInTheDocument();
		expect(screen.getByText(/first line/)).toBeInTheDocument();
		// done/failed are confirmed non-active states, so a fresh deployment may be started.
		expect(screen.getByRole('button', { name: 'Start Deployment' })).toBeInTheDocument();
	});

	it('says that no step details were recorded for a failed deployment without steps', async () => {
		api.fetch.mockResolvedValue(response(emptyStatus({ status: 'failed', steps: null })));
		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		expect(await screen.findByText('No step details were recorded for this deployment.')).toBeInTheDocument();
		expect(screen.queryByText(/Check the step details below/)).not.toBeInTheDocument();
		expect(screen.queryByText('Failure details')).not.toBeInTheDocument();
		expect(screen.queryByText(/Failed stage:/)).not.toBeInTheDocument();
	});

	it('disables starting and cancelling without system.upgrade', async () => {
		api.fetch.mockResolvedValue(response(emptyStatus()));
		const first = await renderAsUser(Page, {}, { isAdmin: true });
		grantWithoutUpgrade();
		expect(await screen.findByText(EMPTY_TEXT)).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Start Deployment' })).toBeDisabled();
		first.unmount();

		api.fetch.mockResolvedValue(response(emptyStatus({ status: 'deploying' })));
		await renderAsUser(Page, {}, { isAdmin: true });
		grantWithoutUpgrade();
		const cancel = await screen.findByRole('button', { name: 'Cancel Deployment' });
		expect(cancel).toBeDisabled();
	});
});
