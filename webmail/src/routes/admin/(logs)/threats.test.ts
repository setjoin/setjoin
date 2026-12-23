import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import { authenticated, authInitializing, user } from '$lib/stores/auth';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import { resetStores } from '$lib/test-utils';
import ThreatsPage from './threats/+page.svelte';

const threat = '/api/admin/threat/';
const attempts = threat + 'attempts';
const lockouts = threat + 'lockouts';
const origin = 'https://mail.example.test';
const calls: URL[] = [];
const unexpected: string[] = [];

function grant(permissions: string[] = ['audit.read'], consoles = ['logs'], userId = 11) {
	const email = 'reviewer-' + userId + '@example.test';
	user.set({ userId, email, accountType: 'member', isAdmin: true, hasMailbox: true });
	authenticated.set(true);
	authInitializing.set(false);
	jmapSession.set({
		username: email, state: 'fixture', accounts: {}, primaryAccounts: {},
		apiUrl: '', downloadUrl: '', uploadUrl: '', eventSourceUrl: '',
		capabilities: { 'urn:setjoin:params:jmap:mail': { admin: { consoles, permissions } } }
	});
	sessionResolved.set(true);
}

function wire(reply: (url: URL) => Response | Promise<Response> | undefined) {
	vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
		const raw = input instanceof Request ? input.url : String(input);
		const url = new URL(raw, origin);
		calls.push(url);
		if (url.origin !== origin || !raw.startsWith('/api/admin/') ||
			(init?.method ?? 'GET') !== 'GET' || init?.cache !== 'no-store' || init?.credentials !== 'include') {
			unexpected.push('Unexpected request or transport options');
			return Response.json({}, { status: 403 });
		}
		const response = await reply(url);
		if (response) return response;
		unexpected.push('Unexpected administrative read');
		return Response.json({}, { status: 404 });
	}));
}

function threatCalls(): URL[] {
	return calls.filter((url) => url.pathname.startsWith(threat));
}

function makeThreatRow(overrides: Record<string, unknown> = {}) {
	return {
		sourceIp: '198.51.100.7',
		targetUsername: 'alice@test.local',
		protocol: 'imap',
		outcome: 'blocked',
		failureReason: 'bad_password',
		geoCountry: 'US',
		occurredAt: '2026-08-02T00:00:00Z',
		...overrides,
	};
}

function pageResponse(url: URL, rows: unknown[] = [makeThreatRow()], total = rows.length) {
	return Response.json({
		rows,
		total,
		limit: Number(url.searchParams.get('limit')),
		offset: Number(url.searchParams.get('offset')),
	});
}

beforeEach(async () => {
	resetStores();
	await setLocale('en');
	calls.length = 0;
	unexpected.length = 0;
	vi.stubGlobal('location', { origin, protocol: 'https:', href: '/' });
	grant(['audit.read']);
	wire(() => undefined);
});

afterEach(() => {
	vi.useRealTimers();
	cleanup();
	resetStores();
	sessionResolved.set(false);
	vi.unstubAllGlobals();
	expect(unexpected).toEqual([]);
});

describe('Threats page — single initial load', () => {
	it('fetches the threat view exactly once on mount (no double-load)', async () => {
		wire((url) => url.pathname === attempts ? pageResponse(url) : undefined);
		render(ThreatsPage);

		await screen.findByText('198.51.100.7');
		const requests = threatCalls();
		expect(requests).toHaveLength(1);
		expect(requests[0].pathname).toBe(attempts);
		expect(Object.fromEntries(requests[0].searchParams)).toEqual({
			limit: '25', offset: '0', since: '1h', sort: 'occurred_at', dir: 'desc',
		});

		await tick();
		expect(threatCalls()).toHaveLength(1);
	});

	it('recomputes view tab labels on a live locale switch', async () => {
		wire((url) => url.pathname === attempts ? pageResponse(url) : undefined);
		const { container } = render(ThreatsPage);
		await screen.findByText('198.51.100.7');
		expect(screen.getByRole('tab', { name: 'Attempts' })).toBeTruthy();
		setLocale('zh');
		await tick();
		expect(screen.getByRole('tab', { name: '尝试' })).toBeTruthy();
		expect(screen.queryByRole('tab', { name: 'Attempts' })).toBeNull();
		expect(container.querySelector('.tabs')).toHaveTextContent('尝试');
	});
});

describe('Threats page — structured FilterBar chips & multi-facet FilterDrawer (#738)', () => {
	it('opens multi-facet FilterDrawer, stages drafts without re-querying, supports Reset, and applies on Apply filters with active badge + live announcement', async () => {
		wire((url) => {
			if (url.pathname !== attempts) return;
			if (url.searchParams.get('since') === '24h') {
				return pageResponse(url, [makeThreatRow({ sourceIp: '203.0.113.5', outcome: 'challenged' })]);
			}
			return pageResponse(url, [makeThreatRow(), makeThreatRow({ sourceIp: '198.51.100.8' })]);
		});

		const { container } = render(ThreatsPage);

		await waitFor(() => {
			expect(threatCalls()).toHaveLength(1);
		});

		const filterBar = container.querySelector('[data-filter-bar="true"]') as HTMLElement;
		expect(filterBar).toBeTruthy();

		const liveStatus = within(filterBar).getByRole('status');
		expect(liveStatus.getAttribute('aria-live')).toBe('polite');
		await waitFor(() => {
			expect(liveStatus.textContent?.trim()).toBe('2 results · Last 1h');
		});

		const filtersBtn = within(filterBar).getByRole('button', { name: /Filters/i });
		expect(within(filterBar).queryByRole('button', { name: 'Clear all' })).toBeNull();
		expect(filtersBtn.querySelector('.badge--count')).toBeNull();

		filtersBtn.focus();
		await fireEvent.click(filtersBtn);

		const drawer = screen.getByRole('dialog', { name: 'Filter threat flows' });
		expect(drawer).toBeTruthy();

		const riskSelect = within(drawer).getByLabelText('Risk') as HTMLSelectElement;
		const queryInput = within(drawer).getByLabelText('Search') as HTMLInputElement;
		const windowSelect = within(drawer).getByLabelText('Window') as HTMLSelectElement;

		await fireEvent.change(riskSelect, { target: { value: 'High' } });
		await fireEvent.input(queryInput, { target: { value: '198.51.100.7' } });
		await fireEvent.change(windowSelect, { target: { value: '6h' } });

		expect(threatCalls()).toHaveLength(1);

		await fireEvent.click(within(drawer).getByRole('button', { name: 'Reset' }));
		expect(riskSelect.value).toBe('All');
		expect(queryInput.value).toBe('');
		expect(windowSelect.value).toBe('1h');
		expect(screen.getByRole('dialog', { name: 'Filter threat flows' })).toBeTruthy();
		expect(threatCalls()).toHaveLength(1);

		await fireEvent.change(riskSelect, { target: { value: 'Medium' } });
		await fireEvent.input(queryInput, { target: { value: '203.0.113.5' } });
		await fireEvent.change(windowSelect, { target: { value: '24h' } });
		await fireEvent.click(within(drawer).getByRole('button', { name: 'Apply filters' }));

		await waitFor(() => {
			expect(screen.queryByRole('dialog', { name: 'Filter threat flows' })).toBeNull();
			expect(threatCalls()).toHaveLength(2);
		});

		const latestUrl = threatCalls().at(-1)!;
		expect(latestUrl.pathname).toBe(attempts);
		expect(Object.fromEntries(latestUrl.searchParams)).toEqual({
			limit: '25', offset: '0', q: '203.0.113.5', since: '24h', sort: 'occurred_at', dir: 'desc',
		});
		expect(latestUrl.searchParams.has('risk')).toBe(false);

		expect(within(filterBar).getByText('Risk: Medium')).toBeTruthy();
		expect(within(filterBar).getByText('Search: 203.0.113.5')).toBeTruthy();
		expect(within(filterBar).getByText('Window: Last 24h')).toBeTruthy();
		expect(filtersBtn.querySelector('.badge--count')?.textContent?.trim()).toBe('3');
		await waitFor(() => {
			expect(liveStatus.textContent).toMatch(/1 shown.*1 loaded.*1 matching/i);
			expect(liveStatus.textContent).toMatch(/Last 24h/i);
		});
		expect(document.activeElement).toBe(filtersBtn);

		await fireEvent.click(within(filterBar).getByRole('radio', { name: 'High' }));
		expect(threatCalls()).toHaveLength(2);
		expect(within(filterBar).getByText('Risk: High')).toBeTruthy();
	});

	it('recovers keyboard focus across chip removal and Clear all (never drops to document.body)', async () => {
		wire((url) => url.pathname === attempts ? pageResponse(url) : undefined);

		const { container } = render(ThreatsPage);
		await screen.findByText('198.51.100.7');
		expect(threatCalls()).toHaveLength(1);

		const filterBar = container.querySelector('[data-filter-bar="true"]') as HTMLElement;
		const filtersBtn = within(filterBar).getByRole('button', { name: /Filters/i });
		const searchInput = within(filterBar).getByRole('textbox', { name: /search|filter/i }) as HTMLInputElement;

		await fireEvent.click(filtersBtn);
		const drawer = screen.getByRole('dialog', { name: 'Filter threat flows' });
		await fireEvent.change(within(drawer).getByLabelText('Risk'), { target: { value: 'High' } });
		await fireEvent.input(within(drawer).getByLabelText('Search'), { target: { value: '198.51.100.7' } });
		await fireEvent.change(within(drawer).getByLabelText('Window'), { target: { value: '7d' } });
		await fireEvent.click(within(drawer).getByRole('button', { name: 'Apply filters' }));

		await waitFor(() => {
			expect(threatCalls()).toHaveLength(2);
		});

		const removeRisk = within(filterBar).getByRole('button', { name: 'Remove tag Risk: High' });
		removeRisk.focus();
		await fireEvent.click(removeRisk);
		await tick();

		expect(within(filterBar).queryByText('Risk: High')).toBeNull();
		const removeSearch = within(filterBar).getByRole('button', { name: 'Remove tag Search: 198.51.100.7' });
		expect(document.activeElement).toBe(removeSearch);
		expect(document.activeElement?.tagName).not.toBe('BODY');

		const removeWindow = within(filterBar).getByRole('button', { name: 'Remove tag Window: Last 7d' });
		removeWindow.focus();
		await fireEvent.click(removeWindow);
		await tick();

		expect(document.activeElement).toBe(
			within(filterBar).getByRole('button', { name: 'Clear all' }),
		);

		await fireEvent.click(
			within(filterBar).getByRole('button', { name: 'Remove tag Search: 198.51.100.7' }),
		);
		await tick();

		expect(document.activeElement).toBe(searchInput);
		expect(document.activeElement?.tagName).not.toBe('BODY');

		await fireEvent.click(within(filterBar).getByRole('radio', { name: 'Low' }));
		await waitFor(() => {
			expect(within(filterBar).getByText('Risk: Low')).toBeTruthy();
		});
		const clearAllBtn = within(filterBar).getByRole('button', { name: 'Clear all' });
		clearAllBtn.focus();
		await fireEvent.click(clearAllBtn);
		await tick();

		expect(within(filterBar).queryByText('Risk: Low')).toBeNull();
		expect(document.activeElement).toBe(searchInput);
		expect(document.activeElement?.tagName).not.toBe('BODY');
	});

	it('clears active filters and pending debounce when switching views', async () => {
		wire((url) => {
			if (url.pathname === attempts) return pageResponse(url);
			if (url.pathname === lockouts) return pageResponse(url);
			return undefined;
		});

		const { container } = render(ThreatsPage);
		await screen.findByText('198.51.100.7');
		expect(threatCalls()).toHaveLength(1);

		const filterBar = container.querySelector('[data-filter-bar="true"]') as HTMLElement;
		const searchInput = within(filterBar).getByRole('textbox', { name: /search|filter/i }) as HTMLInputElement;

		await fireEvent.click(within(filterBar).getByRole('button', { name: /Filters/i }));
		const drawer = screen.getByRole('dialog', { name: 'Filter threat flows' });
		await fireEvent.change(within(drawer).getByLabelText('Risk'), { target: { value: 'High' } });
		await fireEvent.input(within(drawer).getByLabelText('Search'), { target: { value: '198.51.100.7' } });
		await fireEvent.change(within(drawer).getByLabelText('Window'), { target: { value: '24h' } });
		await fireEvent.click(within(drawer).getByRole('button', { name: 'Apply filters' }));

		await waitFor(() => {
			expect(threatCalls()).toHaveLength(2);
		});
		expect(within(filterBar).getByText('Risk: High')).toBeTruthy();
		expect(within(filterBar).getByText('Search: 198.51.100.7')).toBeTruthy();
		expect(within(filterBar).getByText('Window: Last 24h')).toBeTruthy();

		vi.useFakeTimers();
		try {
			await fireEvent.input(searchInput, { target: { value: 'pending-query' } });
			await fireEvent.click(screen.getByRole('tab', { name: 'Lockouts' }));
			await vi.advanceTimersByTimeAsync(400);
		} finally {
			vi.useRealTimers();
		}
		await tick();

		const lockoutCalls = threatCalls().filter((url) => url.pathname === lockouts);
		expect(lockoutCalls).toHaveLength(1);
		const latestLockoutUrl = lockoutCalls.at(-1)!;
		expect(Object.fromEntries(latestLockoutUrl.searchParams)).toEqual({
			limit: '25', offset: '0', sort: 'locked_until', dir: 'desc',
		});
		expect(latestLockoutUrl.searchParams.has('risk')).toBe(false);
		expect(latestLockoutUrl.searchParams.has('q')).toBe(false);
		expect(latestLockoutUrl.searchParams.has('since')).toBe(false);
		expect(searchInput.value).toBe('');
		expect(within(filterBar).queryByText(/Risk:/i)).toBeNull();
		expect(within(filterBar).queryByText(/Search:/i)).toBeNull();
		expect(within(filterBar).queryByText(/Window:/i)).toBeNull();

		const attemptCalls = threatCalls().filter((url) => url.pathname === attempts);
		expect(attemptCalls).toHaveLength(2);
		expect(attemptCalls.at(-1)?.searchParams.get('q')).toBe('198.51.100.7');
	});
});

describe('Threats page — threat flow columns (V54)', () => {
	it('renders time, source, target and protocol for every attempts row', async () => {
		const rows = [
			makeThreatRow({
				sourceIp: '198.51.100.7',
				targetUsername: 'sample@example.test',
				protocol: 'imap',
				occurredAt: '2026-08-02T00:00:00Z',
			}),
			makeThreatRow({
				sourceIp: '203.0.113.9',
				targetUsername: 'second@example.test',
				protocol: 'pop3',
				occurredAt: '2026-08-02T00:05:00Z',
			}),
		];
		wire((url) => url.pathname === attempts ? pageResponse(url, rows, rows.length) : undefined);

		render(ThreatsPage);
		await screen.findByText('198.51.100.7');
		expect(threatCalls()).toHaveLength(1);

		const firstRow = await screen.findByRole('row', { name: /198\.51\.100\.7/ });
		expect(within(firstRow).getAllByRole('cell').at(0)?.textContent?.trim()).not.toBe('');
		expect(within(firstRow).getAllByRole('cell').at(2)?.textContent).toMatch(/\d{2}:\d{2}:\d{2}/);
		expect(within(firstRow).getByText('198.51.100.7')).toBeTruthy();
		expect(within(firstRow).getByText('sample@example.test')).toBeTruthy();
		expect(within(firstRow).getByText('imap')).toBeTruthy();

		const secondRow = await screen.findByRole('row', { name: /203\.0\.113\.9/ });
		expect(within(secondRow).getAllByRole('cell').at(0)?.textContent?.trim()).not.toBe('');
		expect(within(secondRow).getAllByRole('cell').at(2)?.textContent).toMatch(/\d{2}:\d{2}:\d{2}/);
		expect(within(secondRow).getByText('203.0.113.9')).toBeTruthy();
		expect(within(secondRow).getByText('second@example.test')).toBeTruthy();
		expect(within(secondRow).getByText('pop3')).toBeTruthy();
	});

	it('shows full zoned time and keeps a real threat_blocked outcome under the High risk filter', async () => {
		const occurredAt = new Date(2026, 2, 15, 13, 4, 5).toISOString();
		const row = makeThreatRow({ occurredAt, outcome: 'threat_blocked', sourceIp: '203.0.113.77' });
		wire((url) => url.pathname === attempts ? pageResponse(url, [row], 1) : undefined);

		render(ThreatsPage);
		const visibleRow = await screen.findByRole('row', { name: /203\.0\.113\.77/ });
		const timeCell = within(visibleRow).getAllByRole('cell')[2];
		expect(timeCell).toHaveTextContent('2026');
		expect(timeCell).toHaveTextContent('13:04:05');
		expect(timeCell).toHaveTextContent(/UTC|GMT|[+-]\d{1,2}|[A-Z]{2,5}/);
		expect(within(visibleRow).getByText('Threat blocked')).toBeVisible();

		await fireEvent.click(screen.getByRole('radio', { name: 'High' }));
		expect(await screen.findByText('203.0.113.77')).toBeVisible();
		expect(screen.queryByText(/unrecognized outcome/i)).toBeNull();
	});
});
