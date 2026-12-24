import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { render, fireEvent } from '@testing-library/svelte/svelte5';
import { cleanup, screen, waitFor, within } from '@testing-library/svelte';
import { tick } from 'svelte';
import { authenticated, user, authInitializing, authGeneration } from '$lib/stores/auth';
import { jmapSession } from '$lib/stores/session';

import Page from './+page.svelte';

// Set an admin session that carries queue.read + queue.write so the derived
// adminPermissions store resolves and the Retry control is enabled.
function setAdminSession() {
	authenticated.set(true);
	user.set({ email: 'ops@test.local', isAdmin: true, hasMailbox: true } as never);
	authInitializing.set(false);
	jmapSession.set({
		accounts: { a1: { name: 'ops@test.local', isPrimary: true } },
		primaryAccounts: { 'urn:ietf:params:jmap:mail': 'a1' },
		capabilities: {
			'urn:ietf:params:jmap:core': {},
			'urn:setjoin:params:jmap:mail': {
				admin: { consoles: ['mail'], permissions: ['queue.read', 'queue.write'] }
			}
		}
	} as never);
}

function setViewOnlySession() {
	setAdminSession();
	jmapSession.update((session) => {
		const copy = structuredClone(session) as any;
		copy.capabilities['urn:setjoin:params:jmap:mail'].admin.permissions = ['queue.read'];
		return copy;
	});
}

function setSession(consoles: string[], permissions: string[]) {
	setAdminSession();
	jmapSession.update((session) => {
		const copy = structuredClone(session) as any;
		copy.capabilities['urn:setjoin:params:jmap:mail'].admin.consoles = consoles;
		copy.capabilities['urn:setjoin:params:jmap:mail'].admin.permissions = permissions;
		return copy;
	});
}

function response(data: unknown, ok = true, status = 200): Response {
	return { ok, status, json: async () => data, text: async () => '' } as Response;
}

async function flushUi(): Promise<void> {
	await Promise.resolve();
	await tick();
	await new Promise<void>((resolve) => setTimeout(resolve, 0));
	await tick();
}

function jobResponseFor(label: string, url: string): Response {
	if (url.includes('/summary/journal')) return response({ active: 1, failed: 0, dead: 1, done: 0, total: 1 });
	if (url.includes('/summary/')) return response({ active: 0, failed: 0, dead: 0, done: 0, total: 0 });
	if (url.includes('/admin/jobs/journal')) return response([{ ...DEAD_ROW, id: 'synthetic-rotation-row', label }]);
	return response([]);
}

const DEAD_ROW = {
	id: '101',
	queue: 'journal',
	status: 'dead',
	normalized: 'dead',
	label: '<msg@test>',
	attemptCount: 5,
	nextAttemptAt: null,
	lastError: 'materialize failed',
	queuedAt: new Date().toISOString()
};

// Stub fetch (which adminFetch wraps): summary returns counts, the journal list
// returns one dead row; outbound/scheduled return empty.
function mockFetch() {
	return vi.fn(async (input: RequestInfo | URL, _init?: RequestInit) => {
		const url = typeof input === 'string' ? input : input.toString();
		if (url.includes('/summary')) {
			if (url.includes('/journal/')) {
				return { ok: true, status: 200, json: async () => ({ active: 1, failed: 0, dead: 2, done: 5, total: 8 }), text: async () => '' } as Response;
			}
			return { ok: true, status: 200, json: async () => ({ active: 0, failed: 0, dead: 0, done: 0, total: 0 }), text: async () => '' } as Response;
		}
		if (url.includes('/admin/jobs/journal')) {
			return {
				ok: true,
				status: 200,
				json: async () => [
					DEAD_ROW
				],
				text: async () => ''
			} as Response;
		}
		// outbound / scheduled lists
		return { ok: true, status: 200, json: async () => [], text: async () => '' } as Response;
	});
}

describe('background-jobs page', () => {
	beforeEach(() => {
		vi.clearAllMocks();
		vi.stubGlobal('fetch', mockFetch());
		setAdminSession();
	});

	afterEach(() => cleanup());

	it('renders a section heading for each queue', async () => {
		render(Page);
		await waitFor(() => {
			expect(screen.getByRole('heading', { name: /Journal/i })).toBeTruthy();
			expect(screen.getByRole('heading', { name: /Outbound/i })).toBeTruthy();
			expect(screen.getByRole('heading', { name: /Scheduled/i })).toBeTruthy();
		});
	});

	it('renders the dead journal row with its last error', async () => {
		render(Page);
		await waitFor(() => {
			expect(screen.getByText(/materialize failed/)).toBeTruthy();
		});
	});

	it('shows a Retry button for a dead journal row', async () => {
		render(Page);
		await waitFor(() => {
			expect(screen.getByRole('button', { name: /Retry/i })).toBeTruthy();
		});
	});

	it('fails closed with a page-level refresh action when every queue is unavailable', async () => {
		vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new Error('gateway unavailable')));
		render(Page);
		await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent(/couldn|load|unavailable/i));
		expect(screen.getAllByRole('button', { name: /refresh/i }).length).toBeGreaterThan(1);
		expect(screen.getAllByRole('alert')).toHaveLength(3);
	});

	it('retains the cross-queue trouble verdict when only some sections load', async () => {
		vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
			const url = String(input);
			if (url.includes('outbound')) throw new Error('outbound offline');
			if (url.includes('/summary/journal')) return response({ active: 0, failed: 1, dead: 1, done: 2, total: 4 });
			if (url.includes('/summary/')) return response({ active: 0, failed: 0, dead: 0, done: 0, total: 0 });
			if (url.includes('/journal')) return response([DEAD_ROW]);
			return response([]);
		}));
		render(Page);
		await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent(/journal/i));
		expect(screen.getByRole('status')).toHaveTextContent(/check|stale|recheck/i);
		expect(screen.getByRole('alert')).toHaveTextContent(/outbound offline/i);
	});

	it('toggles a section between attention-only and all rows', async () => {
		const fetchMock = mockFetch();
		vi.stubGlobal('fetch', fetchMock);
		render(Page);
		await screen.findByText(/materialize failed/i);
		const showAll = screen.getAllByRole('button', { name: /show all/i })[0];
		await fireEvent.click(showAll);
		await waitFor(() => expect(fetchMock).toHaveBeenCalledWith(
			expect.stringContaining('/admin/jobs/journal?status=all&limit=100'),
			expect.anything()
		));
		expect(screen.getAllByRole('button', { name: /show only failures/i })[0]).toBeTruthy();
	});

	it('supports retry confirmation cancel and restores focus to the trigger', async () => {
		render(Page);
		const retry = await screen.findByRole('button', { name: /^retry$/i });
		await fireEvent.click(retry);
		const group = screen.getByRole('group');
		expect(group).toHaveTextContent(/re-queue/i);
		await fireEvent.click(within(group).getByRole('button', { name: /cancel/i }));
		await waitFor(() => expect(document.activeElement?.id).toBe('sj-retry-101'));
	});

	it('retries a dead journal row and refreshes the section', async () => {
		let journalLoads = 0;
		const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = String(input);
			if (url.endsWith('/journal/101/retry')) {
				expect(init?.method).toBe('POST');
				return response({});
			}
			if (url.includes('/summary/journal')) return response({ active: 0, failed: 0, dead: journalLoads ? 0 : 1, done: journalLoads ? 1 : 0, total: 1 });
			if (url.includes('/summary/')) return response({ active: 0, failed: 0, dead: 0, done: 0, total: 0 });
			if (url.includes('/admin/jobs/journal')) return response(journalLoads++ ? [] : [DEAD_ROW]);
			return response([]);
		});
		vi.stubGlobal('fetch', fetchMock);
		render(Page);
		await fireEvent.click(await screen.findByRole('button', { name: /^retry$/i }));
		await fireEvent.click(within(screen.getByRole('group')).getByRole('button', { name: /re-queue/i }));
		await waitFor(() => expect(fetchMock).toHaveBeenCalledWith(
			expect.stringContaining('/journal/101/retry'),
			expect.objectContaining({ method: 'POST' })
		));
		await waitFor(() => expect(screen.queryByText(/materialize failed/i)).toBeNull());
	});

	it('keeps a failed retry actionable and shows an inline section error', async () => {
		const base = mockFetch();
		vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			if (String(input).endsWith('/journal/101/retry')) throw new Error('retry backend unavailable');
			return base(input, init);
		}));
		render(Page);
		await fireEvent.click(await screen.findByRole('button', { name: /^retry$/i }));
		await fireEvent.click(within(screen.getByRole('group')).getByRole('button', { name: /re-queue/i }));
		expect(await screen.findByRole('alert')).toHaveTextContent(/retry backend unavailable/i);
		expect(await screen.findByRole('button', { name: /^retry$/i })).toBeEnabled();
	});

	it('disables retry for administrators without queue.write', async () => {
		setViewOnlySession();
		render(Page);
		expect(await screen.findByRole('button', { name: /^retry$/i })).toBeDisabled();
	});

	it('renders normalized status variants and truncates oversized labels and errors', async () => {
		const long = 'x'.repeat(80);
		vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
			const url = String(input);
			if (url.includes('/summary/')) return response({ active: 1, failed: 1, dead: 1, done: 1, total: 4 });
			if (url.includes('/admin/jobs/journal')) return response([
				{ ...DEAD_ROW, id: '1', normalized: 'active', status: 'active', label: long, lastError: null },
				{ ...DEAD_ROW, id: '2', normalized: 'failed', status: 'failed', lastError: long },
				{ ...DEAD_ROW, id: '3', normalized: 'dead', status: 'dead' },
				{ ...DEAD_ROW, id: '4', normalized: 'done', status: 'done' },
			]);
			return response([]);
		}));
		render(Page);
		await screen.findByText('active');
		expect(screen.getByText(long.slice(0, 40) + '…')).toBeVisible();
		expect(screen.getByText(long.slice(0, 48) + '…')).toBeVisible();
		expect(screen.queryByText(long)).toBeNull();
		for (const button of screen.getAllByRole('button', { name: /show full/i })) {
			await fireEvent.click(button);
			expect(button).toHaveAttribute('aria-expanded', 'true');
		}
		expect(screen.getAllByText(long)).toHaveLength(2);
		expect(screen.getByText('done')).toBeTruthy();
	});

	it('offers a focusable disclosure for a truncated job error', async () => {
		const longError = 'delivery failed: connection timeout from mail-relay-01 ' + 'x'.repeat(80);
		vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
			const url = String(input);
			if (url.includes('/summary/journal')) return response({ active: 0, failed: 1, dead: 0, done: 0, total: 1 });
			if (url.includes('/summary/')) return response({ active: 0, failed: 0, dead: 0, done: 0, total: 0 });
			if (url.includes('/admin/jobs/journal')) return response([
				{ ...DEAD_ROW, id: '901', status: 'failed', normalized: 'failed', lastError: longError }
			]);
			return response([]);
		}));
		render(Page);

		const row = await screen.findByRole('row', { name: /connection timeout/i });
		const disclosure = within(row).getByRole('button', { name: /show|detail|expand/i });
		disclosure.focus();
		expect(disclosure).toHaveFocus();
		await fireEvent.click(disclosure);
		expect(await screen.findByText(longError)).toBeVisible();
	});

	it('offers a focusable disclosure for a truncated job identifier', async () => {
		const longLabel = 'mail-delivery-job-' + 'a'.repeat(80);
		vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
			const url = String(input);
			if (url.includes('/summary/journal')) return response({ active: 1, failed: 0, dead: 0, done: 0, total: 1 });
			if (url.includes('/summary/')) return response({ active: 0, failed: 0, dead: 0, done: 0, total: 0 });
			if (url.includes('/admin/jobs/journal')) return response([
				{ ...DEAD_ROW, id: '902', status: 'active', normalized: 'active', label: longLabel, lastError: null }
			]);
			return response([]);
		}));
		render(Page);

		const row = await screen.findByRole('row', { name: /mail-delivery-job-/i });
		const disclosure = within(row).getByRole('button', { name: /show|detail|expand/i });
		disclosure.focus();
		expect(disclosure).toHaveFocus();
		await fireEvent.click(disclosure);
		expect(await screen.findByText(longLabel)).toBeVisible();
	});
	it('loads a second journal attention page and exposes the failing job id', async () => {
		const firstPageRows = Array.from({ length: 100 }, (_, index) => ({
			...DEAD_ROW,
			id: `job-attention-${String(index + 1).padStart(3, '0')}`,
			status: index < 60 ? 'dead' : 'failed',
			normalized: index < 60 ? 'dead' : 'failed',
			label: `synthetic-attention-${String(index + 1).padStart(3, '0')}`,
			lastError: null
		}));
		const secondPageFailure = {
			...DEAD_ROW,
			id: 'job-attention-101',
			status: 'failed',
			normalized: 'failed',
			label: 'synthetic-attention-101',
			lastError: 'synthetic second page failure detail ' + 'x'.repeat(60)
		};
		const secondPageRows = [
			secondPageFailure,
			...Array.from({ length: 9 }, (_, index) => ({
				...DEAD_ROW,
				id: `job-attention-${102 + index}`,
				status: 'failed',
				normalized: 'failed',
				label: `synthetic-attention-${102 + index}`,
				lastError: null
			}))
		];
		const journalListRequests: string[] = [];
		vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
			const url = String(input);
			if (url.includes('/summary/journal')) {
				return response({ active: 10, failed: 50, dead: 60, done: 30, total: 150 });
			}
			if (url.includes('/summary/')) return response({ active: 0, failed: 0, dead: 0, done: 0, total: 0 });
			if (url.includes('/admin/jobs/journal')) {
				journalListRequests.push(url);
				const parsed = new URL(url, 'https://synthetic.test');
				const offset = Number(parsed.searchParams.get('offset') ?? '0');
				return response(offset >= 100 ? secondPageRows : firstPageRows);
			}
			return response([]);
		}));
		render(Page);
		await screen.findByText('synthetic-attention-001');
		const journalSection = screen.getByRole('heading', { name: /Journal/i }).closest('section');
		if (!journalSection) throw new Error('missing journal section');
		const journal = within(journalSection);
		expect(journal.getByText(/(?:1[ ]*[–-][ ]*100|1[ ]+to[ ]+100)/i)).toBeVisible();
		expect(journal.getByText(/(?:100[ ]*(?:items?|rows?)?[ ]*(?:per page|page size)|(?:per page|page size)[ ]*:?[ ]*100)/i)).toBeVisible();
		expect(journal.getByText(/current jobs.*150/i)).toBeVisible();
		await fireEvent.click(await journal.findByRole('button', { name: /next/i }));
		await screen.findByText('synthetic-attention-101');
		const parsedRequests = journalListRequests.map((url) => new URL(url, 'https://synthetic.test'));
		expect(parsedRequests.some((url) => {
			return url.pathname.endsWith('/admin/jobs/journal')
				&& url.searchParams.get('status') === 'attention'
				&& url.searchParams.get('limit') === '100'
				&& (url.searchParams.get('offset') ?? '0') === '0';
		})).toBe(true);
		expect(parsedRequests.some((url) => {
			return url.pathname.endsWith('/admin/jobs/journal')
				&& url.searchParams.get('status') === 'attention'
				&& url.searchParams.get('limit') === '100'
				&& url.searchParams.get('offset') === '100';
		})).toBe(true);
		expect(journal.getByText(/(?:101[ ]*[–-][ ]*110|101[ ]+to[ ]+110)/i)).toBeVisible();
		expect(journal.getByRole('button', { name: /previous|prev/i })).toBeEnabled();
		const nextAfterSecondPage = journal.queryByRole('button', { name: /next/i });
		if (nextAfterSecondPage) expect(nextAfterSecondPage).toBeDisabled();
		const failureRow = await screen.findByRole('row', { name: /synthetic-attention-101/i });
		await fireEvent.click(within(failureRow).getByRole('button', { name: /show|detail|expand/i }));
		expect(await screen.findByText(new RegExp(secondPageFailure.lastError))).toBeVisible();
		expect(within(failureRow).getAllByText(/job-attention-101/).length).toBeGreaterThan(0);
	});

	it('resets the journal page and row disclosures when the status filter changes', async () => {
		const longLabel = 'synthetic-filter-reset-label-' + 'a'.repeat(50);
		const longError = 'synthetic filter reset failure ' + 'b'.repeat(60);
		const longLabelPattern = new RegExp(longLabel);
		const longErrorPattern = new RegExp(longError);
		const resetRow = {
			...DEAD_ROW,
			id: 'job-filter-reset-101',
			status: 'failed',
			normalized: 'failed',
			label: longLabel,
			lastError: longError
		};
		const firstPageRows = Array.from({ length: 100 }, (_, index) => ({
			...DEAD_ROW,
			id: `job-filter-first-${String(index + 1).padStart(3, '0')}`,
			status: index < 60 ? 'dead' : 'failed',
			normalized: index < 60 ? 'dead' : 'failed',
			label: `synthetic-filter-first-${String(index + 1).padStart(3, '0')}`,
			lastError: null
		}));
		const secondPageRows = [
			resetRow,
			...Array.from({ length: 9 }, (_, index) => ({
				...DEAD_ROW,
				id: `job-filter-second-${102 + index}`,
				status: 'failed',
				normalized: 'failed',
				label: `synthetic-filter-page-2-${102 + index}`,
				lastError: null
			}))
		];
		const allPageRows = [
			resetRow,
			...Array.from({ length: 99 }, (_, index) => ({
				...DEAD_ROW,
				id: `job-filter-all-${String(index + 1).padStart(3, '0')}`,
				status: 'done',
				normalized: 'done',
				label: `synthetic-filter-all-${String(index + 1).padStart(3, '0')}`,
				lastError: null
			}))
		];
		const journalListRequests: string[] = [];
		vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
			const url = String(input);
			if (url.includes('/summary/journal')) {
				return response({ active: 10, failed: 50, dead: 60, done: 30, total: 150 });
			}
			if (url.includes('/summary/')) return response({ active: 0, failed: 0, dead: 0, done: 0, total: 0 });
			if (url.includes('/admin/jobs/journal')) {
				journalListRequests.push(url);
				const parsed = new URL(url, 'https://synthetic.test');
				const status = parsed.searchParams.get('status');
				const offset = Number(parsed.searchParams.get('offset') ?? '0');
				if (status === 'all') return response(allPageRows);
				return response(offset >= 100 ? secondPageRows : firstPageRows);
			}
			return response([]);
		}));
		render(Page);
		await screen.findByText('synthetic-filter-first-001');
		const journalSection = screen.getByRole('heading', { name: /Journal/i }).closest('section');
		if (!journalSection) throw new Error('missing journal section');
		const journal = within(journalSection);
		await fireEvent.click(await journal.findByRole('button', { name: /next/i }));
		await screen.findByText('synthetic-filter-page-2-102');
		const rowToExpand = await journal.findByRole('row', { name: /synthetic-filter-reset-label-/i });
		const disclosures = within(rowToExpand).getAllByRole('button', { name: /show|detail|expand/i });
		expect(disclosures.length).toBeGreaterThanOrEqual(2);
		for (const disclosure of disclosures) {
			await fireEvent.click(disclosure);
			expect(disclosure).toHaveAttribute('aria-expanded', 'true');
		}
		expect(within(rowToExpand).getByText(longLabelPattern)).toBeVisible();
		expect(within(rowToExpand).getByText(longErrorPattern)).toBeVisible();
		await fireEvent.click(journal.getByRole('button', { name: /show all/i }));
		await screen.findByText('synthetic-filter-all-001');
		const allRequest = journalListRequests.find((url) => {
			return new URL(url, 'https://synthetic.test').searchParams.get('status') === 'all';
		});
		expect(allRequest).toBeDefined();
		if (!allRequest) throw new Error('missing all-status request');
		const allUrl = new URL(allRequest, 'https://synthetic.test');
		expect(allUrl.pathname.endsWith('/admin/jobs/journal')).toBe(true);
		expect(allUrl.searchParams.get('limit')).toBe('100');
		expect(allUrl.searchParams.get('offset') ?? '0').toBe('0');
		expect(journal.getByText(/(?:1[ ]*[–-][ ]*100|1[ ]+to[ ]+100)/i)).toBeVisible();
		const previousAfterReset = journal.queryByRole('button', { name: /previous|prev/i });
		if (previousAfterReset) expect(previousAfterReset).toBeDisabled();
		const reloadedRow = await journal.findByRole('row', { name: /synthetic-filter-reset-label-/i });
		const reloadedDisclosures = within(reloadedRow).getAllByRole('button', { name: /show|detail|expand/i });
		expect(reloadedDisclosures.length).toBeGreaterThanOrEqual(2);
		for (const disclosure of reloadedDisclosures) {
			expect(disclosure).toHaveAttribute('aria-expanded', 'false');
		}
		expect(journal.queryByText(longLabelPattern)).toBeNull();
		expect(journal.queryByText(longErrorPattern)).toBeNull();
	}, 15_000);

	it.each(['domains.read', 'queue.read', 'reports.read', 'mail.pipeline', 'mail.security'])(
		'lets a mail-console reader with %s load background jobs without queue.read',
		async (permission) => {
			setSession(['mail'], [permission]);
			render(Page);
			expect(await screen.findByText(/materialize failed/i)).toBeTruthy();
			const journalSection = screen.getByRole('heading', { name: /Journal/i }).closest('section');
			if (!journalSection) throw new Error('missing journal section');
			expect(within(journalSection).queryByText('Queue is empty.')).toBeNull();
			expect(screen.queryByText("Couldn't check background jobs.")).toBeNull();
			expect(screen.queryByText(/do not have permission/i)).toBeNull();
			expect(screen.getByRole('button', { name: /^retry$/i })).toBeDisabled();
		},
	);

	it('shows an explicit permission state and does not fetch when the mail console lacks a backend read permission', async () => {
		const fetchMock = mockFetch();
		vi.stubGlobal('fetch', fetchMock);
		setSession(['mail'], ['exchange.assessment.read']);
		render(Page);
		expect(await screen.findByRole('status')).toHaveTextContent(/permission/i);
		expect(fetchMock).not.toHaveBeenCalled();
		expect(screen.queryByText('Queue is empty.')).toBeNull();
		expect(screen.queryByText("Couldn't check background jobs.")).toBeNull();
		expect(screen.queryByRole('table')).toBeNull();
	});

	it('requires the mail console even when a queue read permission is present', async () => {
		const fetchMock = mockFetch();
		vi.stubGlobal('fetch', fetchMock);
		setSession(['system'], ['queue.read', 'reports.read', 'system.config']);
		render(Page);
		expect(await screen.findByRole('status')).toHaveTextContent(/permission/i);
		expect(fetchMock).not.toHaveBeenCalled();
		expect(screen.queryByText('Queue is empty.')).toBeNull();
	});

	it('clears queue data and ignores late responses after read access is revoked', async () => {
		let hold = false;
		const pending: Array<{ url: string; resolve: (value: Response) => void }> = [];
		const base = mockFetch();
		vi.stubGlobal(
			'fetch',
			vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
				if (hold) {
					const url = String(input);
					return new Promise<Response>((resolve) => pending.push({ url, resolve }));
				}
				return base(input, init);
			}),
		);
		render(Page);
		await screen.findByText(/materialize failed/i);
		hold = true;
		await fireEvent.click(screen.getByRole('button', { name: /^refresh$/i }));
		await waitFor(() => expect(pending.length).toBe(6));

		setSession(['mail'], ['exchange.assessment.read']);
		await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent(/permission/i));
		expect(screen.queryByText(/materialize failed/i)).toBeNull();
		expect(screen.queryByRole('table')).toBeNull();
		expect(screen.queryByText('Queue is empty.')).toBeNull();

		for (const item of pending) {
			item.resolve(
				item.url.includes('/summary')
					? response({ active: 1, failed: 0, dead: 1, done: 0, total: 5 })
					: response([{ ...DEAD_ROW, label: 'synthetic-stale-late-row' }]),
			);
		}
		await flushUi();
		expect(screen.queryByText(/synthetic-stale-late-row/i)).toBeNull();
		expect(screen.queryByText(/materialize failed/i)).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent(/permission/i);
	});

	it('keeps reading when queue.read is replaced by another backend read permission', async () => {
		let calls = 0;
		const base = mockFetch();
		vi.stubGlobal(
			'fetch',
			vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
				calls += 1;
				return base(input, init);
			}),
		);
		setSession(['mail'], ['queue.read', 'reports.read']);
		render(Page);
		await screen.findByText(/materialize failed/i);
		const callsBefore = calls;
		setSession(['mail'], ['reports.read']);
		await waitFor(() => expect(calls).toBeGreaterThan(callsBefore));
		expect(await screen.findByText(/materialize failed/i)).toBeVisible();
		expect(screen.queryByText(/do not have permission/i)).toBeNull();
		expect(screen.getByRole('status')).not.toHaveTextContent(/permission/i);
	});

	it('reloads queues on authGeneration rotation and drops older-generation responses', async () => {
		let phase: 'initial' | 'old' | 'new' = 'initial';
		const oldPending: Array<{ url: string; resolve: (value: Response) => void }> = [];
		vi.stubGlobal(
			'fetch',
			vi.fn((input: RequestInfo | URL) => {
				const url = String(input);
				if (phase === 'old') return new Promise<Response>((resolve) => oldPending.push({ url, resolve }));
				return Promise.resolve(jobResponseFor(phase === 'new' ? 'synthetic-after-rotation' : 'synthetic-before-rotation', url));
			}),
		);
		render(Page);
		await screen.findByText('synthetic-before-rotation');
		phase = 'old';
		await fireEvent.click(screen.getByRole('button', { name: /^refresh$/i }));
		await waitFor(() => expect(oldPending.length).toBe(6));
		phase = 'new';
		authGeneration.update((n) => n + 1);
		expect(await screen.findByText('synthetic-after-rotation')).toBeTruthy();
		for (const item of oldPending) {
			item.resolve(
				item.url.includes('/summary')
					? response({ active: 1, failed: 0, dead: 0, done: 1, total: 1 })
					: response([{ ...DEAD_ROW, id: 'stale-old-row', label: 'synthetic-stale-old-row' }]),
			);
		}
		await flushUi();
		expect(screen.queryByText('synthetic-stale-old-row')).toBeNull();
		expect(screen.queryByText('synthetic-before-rotation')).toBeNull();
		expect(screen.getByText('synthetic-after-rotation')).toBeVisible();
	});

	it('does not roll the page offset back when an older Next response is superseded by a retry refresh', async () => {
		const pageOneRows = Array.from({ length: 100 }, (_, index) => ({
			...DEAD_ROW,
			id: index === 0 ? 'job-race-dead' : `job-race-${String(index + 1).padStart(3, '0')}`,
			status: index < 60 ? 'dead' : 'failed',
			normalized: index < 60 ? 'dead' : 'failed',
			label: index === 0 ? 'synthetic-race-dead-row' : `synthetic-race-row-${index + 1}`,
			lastError: index === 0 ? 'synthetic race dead error' : null,
		}));
		const pageTwoRows = Array.from({ length: 10 }, (_, index) => ({
			...DEAD_ROW,
			id: `job-race-page2-${101 + index}`,
			status: 'failed',
			normalized: 'failed',
			label: `synthetic-race-page2-${101 + index}`,
			lastError: null,
		}));
		const pendingNext: Array<(value: Response) => void> = [];
		let pageTwoCalls = 0;
		vi.stubGlobal(
			'fetch',
			vi.fn((input: RequestInfo | URL) => {
				const url = String(input);
				if (url.endsWith('/journal/job-race-dead/retry')) return Promise.resolve(response({}));
				if (url.includes('/summary/journal')) {
					return Promise.resolve(response({ active: 10, failed: 50, dead: 60, done: 0, total: 120 }));
				}
				if (url.includes('/summary/')) {
					return Promise.resolve(response({ active: 0, failed: 0, dead: 0, done: 0, total: 0 }));
				}
				if (url.includes('/admin/jobs/journal')) {
					const parsed = new URL(url, 'https://synthetic.test');
					const offset = Number(parsed.searchParams.get('offset') ?? '0');
					if (offset < 100) return Promise.resolve(response(pageOneRows));
					pageTwoCalls += 1;
					if (pageTwoCalls === 1) {
						return new Promise<Response>((resolve) => {
							pendingNext.push(resolve);
						});
					}
					return Promise.resolve(response(pageTwoRows));
				}
				return Promise.resolve(response([]));
			}),
		);
		render(Page);
		await screen.findByText('synthetic-race-dead-row');
		const journalSection = screen.getByRole('heading', { name: /Journal/i }).closest('section');
		if (!journalSection) throw new Error('missing journal section');
		const journal = within(journalSection);
		await fireEvent.click(await journal.findByRole('button', { name: /next/i }));
		await waitFor(() => expect(pendingNext.length).toBe(1));
		const deadRow = await journal.findByRole('row', { name: /synthetic-race-dead-row/i });
		await fireEvent.click(within(deadRow).getByRole('button', { name: /^retry$/i }));
		await fireEvent.click(within(screen.getByRole('group')).getByRole('button', { name: /re-queue/i }));
		expect(await journal.findByText('synthetic-race-page2-101')).toBeVisible();
		expect(journal.getByText(/(?:101[ ]*[–-][ ]*110|101[ ]+to[ ]+110)/i)).toBeVisible();

		pendingNext[0](response(pageTwoRows));
		await flushUi();
		expect(journal.getByText(/(?:101[ ]*[–-][ ]*110|101[ ]+to[ ]+110)/i)).toBeVisible();
		expect(journal.queryByText(/(?:1[ ]*[–-][ ]*100|1[ ]+to[ ]+100)/i)).toBeNull();
		expect(journal.getByRole('button', { name: /previous|prev/i })).toBeEnabled();
	});

	it('does not roll show-all state back when an older filter response is superseded by a retry refresh', async () => {
		const pendingShowAll: Array<(value: Response) => void> = [];
		let allCalls = 0;
		const allRows = [
			{ ...DEAD_ROW, id: 'showall-dead', label: 'synthetic-showall-dead' },
			{ ...DEAD_ROW, id: 'showall-done', status: 'done', normalized: 'done', label: 'synthetic-showall-done', lastError: null },
		];
		vi.stubGlobal(
			'fetch',
			vi.fn((input: RequestInfo | URL) => {
				const url = String(input);
				if (url.endsWith('/journal/showall-dead/retry')) return Promise.resolve(response({}));
				if (url.includes('/summary/journal')) {
					return Promise.resolve(response({ active: 0, failed: 0, dead: 1, done: 1, total: 2 }));
				}
				if (url.includes('/summary/')) {
					return Promise.resolve(response({ active: 0, failed: 0, dead: 0, done: 0, total: 0 }));
				}
				if (url.includes('/admin/jobs/journal')) {
					const parsed = new URL(url, 'https://synthetic.test');
					if (parsed.searchParams.get('status') === 'all') {
						allCalls += 1;
						if (allCalls === 1) {
							return new Promise<Response>((resolve) => {
								pendingShowAll.push(resolve);
							});
						}
						return Promise.resolve(response(allRows));
					}
					return Promise.resolve(response([allRows[0]]));
				}
				return Promise.resolve(response([]));
			}),
		);
		render(Page);
		await screen.findByText('synthetic-showall-dead');
		const journalSection = screen.getByRole('heading', { name: /Journal/i }).closest('section');
		if (!journalSection) throw new Error('missing journal section');
		const journal = within(journalSection);
		await fireEvent.click(journal.getByRole('button', { name: /show all/i }));
		await waitFor(() => expect(pendingShowAll.length).toBe(1));
		const deadRow = await journal.findByRole('row', { name: /synthetic-showall-dead/i });
		await fireEvent.click(within(deadRow).getByRole('button', { name: /^retry$/i }));
		await fireEvent.click(within(screen.getByRole('group')).getByRole('button', { name: /re-queue/i }));
		expect(await journal.findByText('synthetic-showall-done')).toBeVisible();

		pendingShowAll[0](response(allRows));
		await flushUi();
		expect(journal.getByText('synthetic-showall-done')).toBeVisible();
		expect(journal.getByRole('button', { name: /show only failures/i })).toBeTruthy();
		expect(journal.queryByRole('button', { name: /^show all$/i })).toBeNull();
	});

	it('disables Next when the known matching total is already loaded', async () => {
		const hundredRows = Array.from({ length: 100 }, (_, index) => ({
			...DEAD_ROW,
			id: `counted-row-${index + 1}`,
			status: 'failed',
			normalized: 'failed',
			label: `synthetic-counted-row-${String(index + 1).padStart(3, '0')}`,
			lastError: null,
		}));
		vi.stubGlobal(
			'fetch',
			vi.fn((input: RequestInfo | URL) => {
				const url = String(input);
				if (url.includes('/summary/journal')) {
					return Promise.resolve(response({ active: 0, failed: 100, dead: 0, done: 0, total: 100 }));
				}
				if (url.includes('/summary/')) {
					return Promise.resolve(response({ active: 0, failed: 0, dead: 0, done: 0, total: 0 }));
				}
				if (url.includes('/admin/jobs/journal')) return Promise.resolve(response(hundredRows));
				return Promise.resolve(response([]));
			}),
		);
		render(Page);
		await screen.findByText('synthetic-counted-row-001');
		const journalSection = screen.getByRole('heading', { name: /Journal/i }).closest('section');
		if (!journalSection) throw new Error('missing journal section');
		const journal = within(journalSection);
		expect(journal.getByText(/(?:1[ ]*[–-][ ]*100|1[ ]+to[ ]+100)/i)).toBeVisible();
		expect(journal.getByRole('button', { name: /next/i })).toBeDisabled();
	});
});
