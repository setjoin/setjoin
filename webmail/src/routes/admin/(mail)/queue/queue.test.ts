import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { clearToasts, Toast } from '$lib/components/ui';
import { jmapSession } from '$lib/stores/session';
import { authGeneration } from '$lib/stores/auth';

const fetchQueue = vi.hoisted(() => vi.fn<(input: string, init?: RequestInit) => Promise<Response>>());
vi.mock('$lib/admin/client', () => ({ adminFetch: fetchQueue }));
import Page from './+page.svelte';

const summary = { pending: 2, deferred: 1, bouncedToday: 1, stuck: 1, oldestMinutes: '30 min' };
const sender = 'a'.repeat(50) + '@test';
const failure = '550 Delivery to the destination mailbox failed <strong>after the last hop</strong>';
const items = [
	{ id: 1, messageId: 'm1', fromAddr: sender, recipients: ['a@test', 'b@test', 'c@test'], status: 'deferred', attemptCount: 2, nextAttemptAt: '', lastError: 'temporary failure', queuedAt: '2026-01-01T11:59:30Z', mailboxId: 1 },
	{ id: 2, messageId: 'm2', fromAddr: 'bob@test', recipients: [], status: 'pending', attemptCount: 10, nextAttemptAt: '', lastError: '', queuedAt: '2026-01-01T11:30:00Z', mailboxId: null },
	{ id: 3, messageId: 'm3', fromAddr: 'carol@test', recipients: ['d@test'], status: 'delivered', attemptCount: 1, nextAttemptAt: '', lastError: '', queuedAt: '2026-01-01T10:00:00Z', mailboxId: 2 },
	{ id: 4, messageId: 'm4', fromAddr: 'dan@test', recipients: ['e@test'], status: 'bounced', attemptCount: 1, nextAttemptAt: '', lastError: failure, queuedAt: '2025-12-30T12:00:00Z', mailboxId: 3 },
	{ id: 5, messageId: 'm5', fromAddr: 'eve@test', recipients: ['f@test'], status: 'pending', attemptCount: 1, nextAttemptAt: '', lastError: '', queuedAt: '2026-01-01T11:59:50Z', mailboxId: 4 },
];

const summaryURL = '/admin/queue/summary';
const allURL = '/admin/queue?status=&limit=100';
const retryName = /^Retry delivery/;
const bounceName = /^Bounce/;
const receipt = () => new Response(null, { status: 204 });
const refused = (status: number) => Object.assign(new Error('Request failed (' + status + ')'), { status });

function grant(write: boolean) {
	jmapSession.set({
		accounts: {}, primaryAccounts: {},
		capabilities: {
			'urn:setjoin:params:jmap:mail': {
				admin: { consoles: ['mail'], permissions: write ? ['queue.read', 'queue.write'] : ['queue.read'] }
			}
		}
	} as never);
}

function reads() {
	return fetchQueue.mock.calls.filter(([, init]) => (init?.method ?? 'GET') === 'GET').map(([url]) => url);
}

function writes() {
	return fetchQueue.mock.calls.filter(([, init]) => init?.method === 'POST').map(([url]) => url);
}

function route(input: string, init?: RequestInit) {
	if (init?.method === 'POST') return Promise.resolve(receipt());
	if (input === summaryURL) return Promise.resolve(Response.json(summary));
	if (input === allURL) return Promise.resolve(Response.json(items));
	throw new Error('Unexpected queue request: ' + input);
}

async function mount(write = true) {
	render(Toast);
	const page = await renderAsUser(Page, {}, { isAdmin: true });
	grant(write);
	await tick();
	return page;
}

async function renderPage(write = true) {
	const page = await mount(write);
	await screen.findByText('temporary failure');
	return page;
}

function row(name: RegExp = /temporary failure/) {
	return within(screen.getByRole('row', { name }));
}

function refresh() {
	return fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
}

async function openBounce() {
	const trigger = row().getByRole('button', { name: bounceName });
	trigger.focus();
	await fireEvent.click(trigger);
	return within(screen.getByRole('dialog', { name: /bounce/i }));
}

describe('mail queue operations', () => {
	beforeEach(() => {
		resetStores();
		fetchQueue.mockReset().mockImplementation(route);
		vi.spyOn(Date, 'now').mockReturnValue(Date.parse('2026-01-01T12:00:00Z'));
	});
	afterEach(() => {
		vi.restoreAllMocks();
		clearToasts();
		resetStores();
	});

	it('uses live console permissions when the profile admin flag is stale', async () => {
		await renderAsUser(Page, {}, { isAdmin: false });
		grant(false);
		expect(await screen.findByText('temporary failure')).toBeVisible();
		expect(row().getByRole('button', { name: bounceName })).toBeDisabled();
		expect(writes()).toEqual([]);
	});

	it.each([
		['unusable summary', { ...summary, oldestMinutes: null }, items],
		['missing recipient list', summary, [{ ...items[0], recipients: null }]],
		['lossy ID', summary, [{ ...items[0], id: Number.MAX_SAFE_INTEGER + 1 }]],
		['repeated ID', summary, [items[0], items[0]]],
	] as const)('refuses to display an actionable row for %s', async (_reason, stats, rows) => {
		fetchQueue.mockImplementation(async (url) => Response.json(url === summaryURL ? stats : rows));
		await mount();
		expect(await screen.findByRole('alert')).toHaveTextContent(/incomplete data/i);
		expect(screen.queryByRole('button', { name: bounceName })).toBeNull();
		expect(writes()).toEqual([]);
	});

	it('does not carry another filter’s refusal into a failed read', async () => {
		await renderPage();
		fetchQueue.mockRejectedValueOnce(refused(404));
		await fireEvent.click(row().getByRole('button', { name: retryName }));
		expect(await screen.findByRole('alert')).toHaveTextContent(/request refused/i);
		fetchQueue.mockRejectedValue(new Error('Cannot read held items'));
		await fireEvent.click(screen.getByRole('tab', { name: 'Held' }));
		expect(await screen.findByRole('alert')).not.toHaveTextContent(/request refused/i);
		expect(screen.queryByText(/request refused/i)).toBeNull();
		expect(writes()).toEqual(['/admin/queue/1/retry']);
	});

	it('shows the full envelope and authorized detail, status, age buckets and current counts', async () => {
		await renderPage();
		expect(screen.getByRole('heading', { name: 'Mail queue' })).toBeVisible();
		expect(screen.getByRole('region', { name: /queue items/i })).toBeInTheDocument();
		expect(screen.getByRole('columnheader', { name: /envelope/i })).toBeVisible();
		expect(screen.queryByRole('columnheader', { name: 'Subject' })).toBeNull();
		expect(row().getByText(sender)).toBeVisible();
		expect(row().getByText('a@test, b@test, c@test')).toBeVisible();
		expect(row(/dan@test/).getByText(failure)).toBeVisible();
		expect(screen.getByText('30s ago')).toBeInTheDocument();
		expect(screen.getByText('30m ago')).toBeInTheDocument();
		expect(screen.getByText('2h ago')).toBeInTheDocument();
		expect(screen.getByText('2d ago')).toBeInTheDocument();
		expect(screen.getByText('deferred')).toBeInTheDocument();
		expect(screen.getByText('delivered')).toBeInTheDocument();
		expect(screen.getByText('bounced')).toBeInTheDocument();
		expect(screen.getByRole('region', { name: 'Queue summary' })).toHaveTextContent(/Pending\s*2/);
		expect(screen.getByRole('tab', { name: 'All' })).toHaveAttribute('aria-selected', 'true');
		expect(reads()).toEqual(expect.arrayContaining([summaryURL, allURL]));
		fetchQueue.mockClear();
		await refresh();
		await screen.findByText('temporary failure');
		expect(reads()).toEqual(expect.arrayContaining([summaryURL, allURL]));
	});

	it('does not display negative or non-numeric ages for future or invalid timestamps', async () => {
		fetchQueue.mockImplementation((url) => url === allURL ? Promise.resolve(Response.json([
			{ ...items[0], queuedAt: '2026-01-01T12:00:30Z' },
			{ ...items[1], queuedAt: 'not a timestamp' }
		])) : route(url));
		await renderPage();
		expect(row().getByText('0s ago')).toBeVisible();
		expect(row(/bob@test/).getByText('Unknown')).toBeVisible();
	});

	it('keeps all five status filters reachable and re-reads the selected 100-item window', async () => {
		await renderPage();
		fetchQueue.mockImplementation((url) => Promise.resolve(Response.json(url === summaryURL ? summary : [])));
		for (const [name, value] of [['Deferred', 'deferred'], ['Pending', 'pending'], ['Bounced', 'failed'], ['Held', 'held'], ['All', '']]) {
			fetchQueue.mockClear();
			await fireEvent.click(screen.getByRole('tab', { name }));
			expect(await screen.findByText(/Queue is empty/)).toBeVisible();
			expect(screen.getByRole('tab', { name })).toHaveAttribute('aria-selected', 'true');
			expect(reads()).toContain('/admin/queue?status=' + value + '&limit=100');
		}
	});

	it('ignores a superseded filter response, including its summary and error', async () => {
		await renderPage();
		const first = Promise.withResolvers<Response>();
		const second = Promise.withResolvers<Response>();
		fetchQueue.mockImplementation((url) => {
			if (url === summaryURL) return Promise.resolve(Response.json(summary));
			if (url.includes('status=deferred')) return first.promise;
			if (url.includes('status=pending')) return second.promise;
			return Promise.resolve(Response.json([items[1]]));
		});
		await fireEvent.click(screen.getByRole('tab', { name: 'Deferred' }));
		await fireEvent.click(screen.getByRole('tab', { name: 'Pending' }));
		await fireEvent.click(screen.getByRole('tab', { name: 'Held' }));
		await screen.findByText('bob@test');
		second.reject(new Error('stale queue'));
		first.resolve(Response.json([items[0]]));
		await Promise.allSettled([first.promise, second.promise]);
		await tick();
		await tick();
		expect(screen.getByRole('tab', { name: 'Held' })).toHaveAttribute('aria-selected', 'true');
		expect(screen.getByText('bob@test')).toBeVisible();
		expect(screen.queryByText('temporary failure')).toBeNull();
		expect(screen.queryByText('stale queue')).toBeNull();
	});

	it('keeps loading, initial read failure, successful empty results and recovery distinct', async () => {
		const initial = Promise.withResolvers<Response>();
		fetchQueue.mockImplementationOnce(() => initial.promise);
		await mount();
		expect(screen.getByRole('status', { name: /Loading records/ })).toBeVisible();
		expect(screen.queryByText('0')).toBeNull();
		expect(screen.queryByText(/Queue is empty/)).toBeNull();
		initial.reject(new Error('summary offline'));
		expect(await screen.findByRole('alert')).toHaveTextContent('summary offline');
		expect(screen.queryByText(/Queue is empty/)).toBeNull();
		expect(screen.queryByText('0')).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByText('temporary failure')).toBeVisible();
	});

	it.each([
		['permission denied', refused(403)],
		['service unavailable', refused(503)],
		['transport timeout', new DOMException('Request cancelled', 'AbortError')]
	])('does not leave stale results actionable after a read failure: %s', async (_reason, error) => {
		await renderPage();
		fetchQueue.mockRejectedValueOnce(error);
		await refresh();
		expect(await screen.findByRole('alert')).toBeVisible();
		expect(screen.queryByText(/Queue is empty/)).toBeNull();
		expect(screen.queryByRole('button', { name: retryName })).toBeNull();
		expect(screen.queryByRole('region', { name: 'Queue summary' })).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByText('temporary failure')).toBeVisible();
		expect(writes()).toEqual([]);
	});

	it('enforces queue.write for both actions and keeps terminal messages read-only', async () => {
		await renderPage(false);
		for (const action of [retryName, bounceName]) {
			const button = row().getByRole('button', { name: action });
			expect(button).toBeDisabled();
			await fireEvent.click(button);
		}
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(writes()).toEqual([]);
		grant(true);
		await tick();
		expect(row().getByRole('button', { name: bounceName })).toBeEnabled();
		expect(row(/bob@test/).getByRole('button', { name: bounceName })).toBeEnabled();
		expect(row(/eve@test/).getByRole('button', { name: retryName })).toBeEnabled();
		expect(row(/eve@test/).queryByRole('button', { name: bounceName })).toBeNull();
		for (const terminal of [/carol@test/, /dan@test/]) {
			expect(row(terminal).queryByRole('button', { name: /retry|bounce/i })).toBeNull();
		}
	});

	it('reviews the exact target and every recipient before bouncing, with safe cancellation and focus return', async () => {
		await renderPage();
		const trigger = row().getByRole('button', { name: bounceName });
		expect(screen.queryByRole('button', { name: /release/i })).toBeNull();
		const dialog = await openBounce();
		expect(dialog.getByText(/queue item #1\b/i)).toBeVisible();
		expect(dialog.getByText(sender)).toBeVisible();
		expect(dialog.getByText('a@test, b@test, c@test')).toBeVisible();
		expect(dialog.getByText(/cannot be undone/i)).toHaveTextContent(/sender/i);
		await fireEvent.click(dialog.getByRole('button', { name: 'Cancel' }));
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(trigger).toHaveFocus();
		await openBounce();
		await fireEvent.keyDown(document, { key: 'Escape' });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(trigger).toHaveFocus();
		await openBounce();
		const backdrop = screen.getByRole('dialog').parentElement;
		if (!backdrop) throw new Error('Confirmation backdrop is absent');
		await fireEvent.mouseDown(backdrop);
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(trigger).toHaveFocus();
		const again = await openBounce();
		await fireEvent.click(again.getByRole('button', { name: 'Close' }));
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(writes()).toEqual([]);
	});

	it('locks the reviewed bounce until its inline 204 receipt and refreshes without release or undo', async () => {
		const { container } = await renderPage();
		const dialog = await openBounce();
		const pending = Promise.withResolvers<Response>();
		fetchQueue.mockClear().mockImplementation((url, init) => {
			if (init?.method === 'POST') return pending.promise;
			return Promise.resolve(Response.json(url === summaryURL
				? { ...summary, deferred: 0, bouncedToday: 2 }
				: [{ ...items[0], status: 'bounced' }]));
		});
		const confirm = dialog.getByRole('button', { name: 'Bounce message' });
		await Promise.all([fireEvent.click(confirm), fireEvent.click(confirm)]);
		expect(confirm).toBeDisabled();
		expect(dialog.getByRole('button', { name: 'Cancel' })).toBeDisabled();
		expect(dialog.queryByRole('button', { name: 'Close' })).toBeNull();
		expect(dialog.getByRole('status')).toHaveTextContent(/bounc/i);
		const backdrop = screen.getByRole('dialog').parentElement;
		if (!backdrop) throw new Error('Confirmation backdrop is absent');
		await fireEvent.mouseDown(backdrop);
		expect(screen.getByRole('dialog')).toBeVisible();
		await fireEvent.keyDown(document, { key: 'Escape' });
		expect(screen.getByRole('dialog')).toBeVisible();
		expect(writes()).toEqual(['/admin/queue/1/bounce']);
		expect(screen.queryByText(/marked as bounced/i)).toBeNull();
		pending.resolve(receipt());
		const result = await screen.findByText('Queue item #1 marked as bounced.');
		expect(result).toBeVisible();
		expect(result).toHaveAttribute('role', 'status');
		expect(container).toContainElement(result);
		await screen.findByText('bounced');
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(row().queryByRole('button', { name: /retry|bounce/i })).toBeNull();
		expect(screen.getByRole('region', { name: 'Queue summary' })).toHaveTextContent(/Deferred\s*0/);
		expect(screen.queryByText(/released to|delivered to/i)).toBeNull();
		expect(screen.queryByRole('button', { name: /undo/i })).toBeNull();
		expect(reads()).toEqual(expect.arrayContaining([summaryURL, allURL]));
		expect(writes()).toEqual(['/admin/queue/1/bounce']);
	});

	it('will not submit a confirmation after permission expires', async () => {
		await renderPage();
		const dialog = await openBounce();
		const confirm = dialog.getByRole('button', { name: 'Bounce message' });
		grant(false);
		await fireEvent.click(confirm);
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.getByRole('alert')).toHaveTextContent(/permission|review/i);
		expect(writes()).toEqual([]);
	});

	it('invalidates a review if a refresh replaces the same id with a different envelope', async () => {
		await renderPage();
		const dialog = await openBounce();
		const confirm = dialog.getByRole('button', { name: 'Bounce message' });
		fetchQueue.mockImplementation((url, init) => url === allURL
			? Promise.resolve(Response.json([{ ...items[0], recipients: ['changed@test'] }]))
			: route(url, init));
		await refresh();
		await screen.findByText('changed@test');
		await fireEvent.click(confirm);
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.getByRole('alert')).toHaveTextContent(/review/i);
		expect(writes()).toEqual([]);
	});

	it.each([
		[/temporary failure/, 1],
		[/bob@test/, 2],
		[/eve@test/, 5]
	] as const)('schedules retry for %s without claiming delivery', async (target, id) => {
		await renderPage();
		fetchQueue.mockClear();
		await fireEvent.click(row(target).getByRole('button', { name: retryName }));
		expect(await screen.findByText('Retry scheduled for queue item #' + id + '.')).toBeVisible();
		expect(writes()).toEqual(['/admin/queue/' + id + '/retry']);
		expect(reads()).toEqual(expect.arrayContaining([summaryURL, allURL]));
		expect(screen.queryByText(/delivered to|released to|retrying delivery now/i)).toBeNull();
	});

	it('keeps the item locked through a local refresh and suppresses stale results after unmount', async () => {
		const page = await renderPage();
		const pending = Promise.withResolvers<Response>();
		fetchQueue.mockImplementationOnce(() => pending.promise);
		const retry = row().getByRole('button', { name: retryName });
		await Promise.all([fireEvent.click(retry), fireEvent.click(retry)]);
		await refresh();
		await screen.findByText('temporary failure');
		expect(row().getByRole('button', { name: retryName })).toBeDisabled();
		expect(row().getByRole('button', { name: bounceName })).toBeDisabled();
		expect(writes()).toEqual(['/admin/queue/1/retry']);
		page.unmount();
		fetchQueue.mockClear();
		pending.resolve(receipt());
		await tick();
		await tick();
		expect(screen.queryByText(/retry scheduled/i)).toBeNull();
		expect(fetchQueue).not.toHaveBeenCalled();
	});

	it('ignores the old session’s pending receipt after a change of identity', async () => {
		await renderPage();
		const pending = Promise.withResolvers<Response>();
		fetchQueue.mockImplementationOnce(() => pending.promise);
		await fireEvent.click(row().getByRole('button', { name: retryName }));
		authGeneration.update((generation) => generation + 1);
		await tick();
		pending.resolve(receipt());
		await tick();
		await tick();
		expect(screen.queryByText(/retry scheduled/i)).toBeNull();
		expect(writes()).toEqual(['/admin/queue/1/retry']);
	});

	it.each([400, 403, 404])('distinguishes a refused write (%i) from an unknown outcome', async (status) => {
		await renderPage();
		const dialog = await openBounce();
		fetchQueue.mockRejectedValueOnce(refused(status));
		await fireEvent.click(dialog.getByRole('button', { name: 'Bounce message' }));
		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent(/queue item #1/i);
		expect(alert).toHaveTextContent(/refused|not accepted|not allowed/i);
		expect(alert).not.toHaveTextContent(/outcome unknown/i);
		expect(screen.queryByText(/marked as bounced/i)).toBeNull();
		await refresh();
		await screen.findByText('temporary failure');
		expect(writes()).toEqual(['/admin/queue/1/bounce']);
	});

	it.each([
		['uncertain server error', () => Promise.reject(refused(500))],
		['unknown operation outcome', () => Promise.reject(refused(503))],
		['lost response', () => Promise.reject(new Error('retry offline'))],
		['transport timeout', () => Promise.reject(new DOMException('Request cancelled', 'AbortError'))],
		['unexpected success code', () => Promise.resolve(new Response(null, { status: 202 }))]
	] as const)('requires a fresh read after %s, never a replay', async (_case, respond) => {
		await renderPage();
		fetchQueue.mockClear().mockImplementationOnce(respond);
		await fireEvent.click(row().getByRole('button', { name: retryName }));
		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent(/outcome unknown/i);
		expect(alert).toHaveTextContent(/queue item #1/i);
		expect(alert).toHaveTextContent(/refresh/i);
		expect(row().getByRole('button', { name: retryName })).toBeDisabled();
		expect(row().getByRole('button', { name: bounceName })).toBeDisabled();
		expect(screen.queryByText(/retry scheduled/i)).toBeNull();
		expect(reads()).toEqual([]);
		await refresh();
		await screen.findByText('temporary failure');
		expect(row().getByRole('button', { name: retryName })).toBeEnabled();
		expect(writes()).toEqual(['/admin/queue/1/retry']);
	});

	it('retains the retry and bounce failure reasons and requires verification for lost receipts', async () => {
		await renderPage();
		fetchQueue.mockRejectedValueOnce(new Error('retry offline'));
		await fireEvent.click(row().getByRole('button', { name: retryName }));
		expect(await screen.findByRole('alert')).toHaveTextContent('retry offline');
		await refresh();
		await screen.findByText('temporary failure');
		const dialog = await openBounce();
		fetchQueue.mockRejectedValueOnce(new Error('bounce offline'));
		await fireEvent.click(dialog.getByRole('button', { name: 'Bounce message' }));
		expect(await screen.findByRole('alert')).toHaveTextContent('bounce offline');
		expect(screen.getByRole('alert')).toHaveTextContent(/outcome unknown/i);
		expect(screen.queryByText(/marked as bounced/i)).toBeNull();
		expect(writes()).toEqual(['/admin/queue/1/retry', '/admin/queue/1/bounce']);
	});

	it('keeps the inline receipt through a failed reload and retries only the read', async () => {
		const { container } = await renderPage();
		fetchQueue.mockResolvedValueOnce(receipt()).mockRejectedValueOnce(new Error('refresh offline'));
		await fireEvent.click(row().getByRole('button', { name: retryName }));
		expect(await screen.findByRole('alert')).toHaveTextContent('refresh offline');
		const result = screen.getByText('Retry scheduled for queue item #1.');
		expect(result).toBeVisible();
		expect(result).toHaveAttribute('role', 'status');
		expect(container).toContainElement(result);
		expect(screen.queryByText(/outcome unknown/i)).toBeNull();
		expect(screen.queryByRole('button', { name: retryName })).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		await screen.findByText('temporary failure');
		expect(result).toHaveTextContent('Retry scheduled for queue item #1.');
		expect(row().getByRole('button', { name: bounceName })).toBeEnabled();
		fetchQueue.mockImplementation((url) => Promise.resolve(Response.json(url === summaryURL ? summary : [])));
		await fireEvent.click(screen.getByRole('tab', { name: 'Held' }));
		await screen.findByText(/Queue is empty/);
		expect(screen.queryByText(/retry scheduled/i)).toBeNull();
		expect(writes()).toEqual(['/admin/queue/1/retry']);
	});
});
