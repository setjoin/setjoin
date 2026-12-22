import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { renderAsUser, resetStores, mockSessionLoad } from '$lib/test-utils';
import { screen, fireEvent, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';

import ThreatsPage from './threats/+page.svelte';

function threatUrls(calls: unknown[][]): string[] {
	return calls
		.map((c) => (typeof c[0] === 'string' ? c[0] : String(c[0])))
		.filter((url) => url.includes('/admin/threat/') && !url.includes('/ip-rules'));
}

function countThreatCalls(calls: unknown[][]): number {
	return threatUrls(calls).length;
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

function makeFetchMock(rows = [makeThreatRow()], total = rows.length) {
	return vi.fn(async () => ({
		ok: true,
		status: 200,
		json: async () => ({ rows, total, limit: 25, offset: 0 }),
		text: async () => '',
	}));
}

describe('Threats page — single initial load', () => {
	beforeEach(async () => {
		await setLocale('en');
		resetStores();
		mockSessionLoad();
	});

	afterEach(async () => {
		vi.unstubAllGlobals();
		await setLocale('en');
	});

	it('fetches the threat view exactly once on mount (no double-load)', async () => {
		const fetchSpy = makeFetchMock([], 0);
		vi.stubGlobal('fetch', fetchSpy);

		await renderAsUser(ThreatsPage, {}, { isAdmin: true });

		// Allow the mount + any effects to flush.
		await waitFor(() => {
			expect(countThreatCalls(fetchSpy.mock.calls)).toBeGreaterThan(0);
		});
		// Give microtasks a beat to surface a duplicate call if one exists.
		await new Promise((r) => setTimeout(r, 50));

		expect(countThreatCalls(fetchSpy.mock.calls)).toBe(1);
	});
});

describe('Threats page — structured FilterBar chips & multi-facet FilterDrawer (#738)', () => {
	beforeEach(async () => {
		await setLocale('en');
		resetStores();
		mockSessionLoad();
	});

	afterEach(async () => {
		vi.unstubAllGlobals();
		await setLocale('en');
	});

	it('opens multi-facet FilterDrawer, stages drafts without re-querying, supports Reset, and applies on Apply filters with active badge + live announcement', async () => {
		const fetchSpy = vi.fn(async (input: RequestInfo | URL) => {
			const url = String(input);
			if (url.includes('risk=medium')) {
				return {
					ok: true,
					status: 200,
					json: async () => ({
						rows: [makeThreatRow({ sourceIp: '203.0.113.5', outcome: 'challenged' })],
						total: 1,
						limit: 25,
						offset: 0,
					}),
					text: async () => '',
				};
			}
			return {
				ok: true,
				status: 200,
				json: async () => ({
					rows: [makeThreatRow(), makeThreatRow({ sourceIp: '198.51.100.8' })],
					total: 2,
					limit: 25,
					offset: 0,
				}),
				text: async () => '',
			};
		});
		vi.stubGlobal('fetch', fetchSpy);

		const { container } = await renderAsUser(ThreatsPage, {}, { isAdmin: true });

		await waitFor(() => {
			expect(countThreatCalls(fetchSpy.mock.calls)).toBe(1);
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

		// Open FilterDrawer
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

		// Staging draft facets must NOT trigger a fetch before Apply filters
		expect(countThreatCalls(fetchSpy.mock.calls)).toBe(1);

		// Reset restores draft fields without closing drawer or re-querying
		await fireEvent.click(within(drawer).getByRole('button', { name: 'Reset' }));
		expect(riskSelect.value).toBe('All');
		expect(queryInput.value).toBe('');
		expect(windowSelect.value).toBe('1h');
		expect(screen.getByRole('dialog', { name: 'Filter threat flows' })).toBeTruthy();
		expect(countThreatCalls(fetchSpy.mock.calls)).toBe(1);

		// Stage new multi-facet criteria and Apply filters
		await fireEvent.change(riskSelect, { target: { value: 'Medium' } });
		await fireEvent.input(queryInput, { target: { value: '203.0.113.5' } });
		await fireEvent.change(windowSelect, { target: { value: '24h' } });
		await fireEvent.click(within(drawer).getByRole('button', { name: 'Apply filters' }));

		await waitFor(() => {
			expect(screen.queryByRole('dialog', { name: 'Filter threat flows' })).toBeNull();
			expect(countThreatCalls(fetchSpy.mock.calls)).toBe(2);
		});

		const latestUrl = threatUrls(fetchSpy.mock.calls).at(-1) ?? '';
		expect(latestUrl).toContain('risk=medium');
		expect(latestUrl).toContain('q=203.0.113.5');
		expect(latestUrl).toContain('since=24h');

		expect(within(filterBar).getByText('Risk: Medium')).toBeTruthy();
		expect(within(filterBar).getByText('Search: 203.0.113.5')).toBeTruthy();
		expect(within(filterBar).getByText('Window: Last 24h')).toBeTruthy();
		expect(filtersBtn.querySelector('.badge--count')?.textContent?.trim()).toBe('3');
		await waitFor(() => {
			expect(liveStatus.textContent?.trim()).toBe('1 results · Last 24h');
		});
		expect(document.activeElement).toBe(filtersBtn);
	});

	it('recovers keyboard focus across chip removal and Clear all (never drops to document.body)', async () => {
		const fetchSpy = makeFetchMock([makeThreatRow()], 1);
		vi.stubGlobal('fetch', fetchSpy);

		const { container } = await renderAsUser(ThreatsPage, {}, { isAdmin: true });
		await waitFor(() => {
			expect(countThreatCalls(fetchSpy.mock.calls)).toBe(1);
		});

		const filterBar = container.querySelector('[data-filter-bar="true"]') as HTMLElement;
		const filtersBtn = within(filterBar).getByRole('button', { name: /Filters/i });
		const searchInput = within(filterBar).getByPlaceholderText('Filter by IP, host, rule…') as HTMLInputElement;

		// Apply 3 facets via FilterDrawer
		await fireEvent.click(filtersBtn);
		const drawer = screen.getByRole('dialog', { name: 'Filter threat flows' });
		await fireEvent.change(within(drawer).getByLabelText('Risk'), { target: { value: 'High' } });
		await fireEvent.input(within(drawer).getByLabelText('Search'), { target: { value: '198.51.100.7' } });
		await fireEvent.change(within(drawer).getByLabelText('Window'), { target: { value: '7d' } });
		await fireEvent.click(within(drawer).getByRole('button', { name: 'Apply filters' }));

		await waitFor(() => {
			expect(countThreatCalls(fetchSpy.mock.calls)).toBe(2);
		});

		// Remove first chip ("Risk: High") -> focus moves to next chip ("Search: 198.51.100.7")
		const removeRisk = within(filterBar).getByRole('button', { name: 'Remove tag Risk: High' });
		removeRisk.focus();
		await fireEvent.click(removeRisk);
		await tick();

		expect(within(filterBar).queryByText('Risk: High')).toBeNull();
		const removeSearch = within(filterBar).getByRole('button', { name: 'Remove tag Search: 198.51.100.7' });
		expect(document.activeElement).toBe(removeSearch);
		expect(document.activeElement?.tagName).not.toBe('BODY');

		// Remove trailing chip ("Window: Last 7d") while chips remain -> focus moves to Clear all per DESIGN_PATTERNS.md §2.3
		const removeWindow = within(filterBar).getByRole('button', { name: 'Remove tag Window: Last 7d' });
		removeWindow.focus();
		await fireEvent.click(removeWindow);
		await tick();

		expect(document.activeElement).toBe(
			within(filterBar).getByRole('button', { name: 'Clear all' }),
		);

		// Remove final chip -> focus recovers to the search input (never document.body)
		await fireEvent.click(
			within(filterBar).getByRole('button', { name: 'Remove tag Search: 198.51.100.7' }),
		);
		await tick();

		expect(document.activeElement).toBe(searchInput);
		expect(document.activeElement?.tagName).not.toBe('BODY');

		// Activate Risk: Low inline and click Clear all -> focus recovers to searchInput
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
		const fetchSpy = makeFetchMock([makeThreatRow()], 1);
		vi.stubGlobal('fetch', fetchSpy);

		const { container } = await renderAsUser(ThreatsPage, {}, { isAdmin: true });
		await waitFor(() => {
			expect(countThreatCalls(fetchSpy.mock.calls)).toBe(1);
		});

		const filterBar = container.querySelector('[data-filter-bar="true"]') as HTMLElement;
		const searchInput = within(filterBar).getByPlaceholderText('Filter by IP, host, rule…') as HTMLInputElement;

		// Apply Risk + Window via drawer, and type a pending debounced query
		await fireEvent.click(within(filterBar).getByRole('button', { name: /Filters/i }));
		const drawer = screen.getByRole('dialog', { name: 'Filter threat flows' });
		await fireEvent.change(within(drawer).getByLabelText('Risk'), { target: { value: 'High' } });
		await fireEvent.input(within(drawer).getByLabelText('Search'), { target: { value: '198.51.100.7' } });
		await fireEvent.change(within(drawer).getByLabelText('Window'), { target: { value: '24h' } });
		await fireEvent.click(within(drawer).getByRole('button', { name: 'Apply filters' }));

		await waitFor(() => {
			expect(countThreatCalls(fetchSpy.mock.calls)).toBe(2);
		});
		expect(within(filterBar).getByText('Risk: High')).toBeTruthy();
		expect(within(filterBar).getByText('Search: 198.51.100.7')).toBeTruthy();
		expect(within(filterBar).getByText('Window: Last 24h')).toBeTruthy();

		// Type additional inline text (pending debounce) and immediately switch tabs
		await fireEvent.input(searchInput, { target: { value: 'pending-query' } });
		await fireEvent.click(screen.getByRole('tab', { name: 'Lockouts' }));

		await waitFor(() => {
			const urls = threatUrls(fetchSpy.mock.calls);
			expect(urls.some((u) => u.includes('/admin/threat/lockouts'))).toBe(true);
		});

		const latestLockoutUrl = threatUrls(fetchSpy.mock.calls).filter((u) => u.includes('/lockouts')).at(-1) ?? '';
		expect(latestLockoutUrl).not.toContain('risk=');
		expect(latestLockoutUrl).not.toContain('q=');
		expect(latestLockoutUrl).not.toContain('since=');
		expect(searchInput.value).toBe('');
		expect(within(filterBar).queryByText(/Risk:/i)).toBeNull();
		expect(within(filterBar).queryByText(/Search:/i)).toBeNull();
		expect(within(filterBar).queryByText(/Window:/i)).toBeNull();

		// Ensure cancelled debounce does not fire late
		await new Promise((r) => setTimeout(r, 350));
		const finalLockoutUrl = threatUrls(fetchSpy.mock.calls).filter((u) => u.includes('/lockouts')).at(-1) ?? '';
		expect(finalLockoutUrl).not.toContain('q=');
	});
});

describe('Threats page — threat flow columns (V54)', () => {
	beforeEach(async () => {
		await setLocale('en');
		resetStores();
		mockSessionLoad();
	});

	afterEach(async () => {
		vi.unstubAllGlobals();
		await setLocale('en');
	});

	it('renders time, source, target and service for every threat flow row', async () => {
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
		const fetchSpy = makeFetchMock(rows, rows.length);
		vi.stubGlobal('fetch', fetchSpy);

		await renderAsUser(ThreatsPage, {}, { isAdmin: true });
		await waitFor(() => {
			expect(countThreatCalls(fetchSpy.mock.calls)).toBe(1);
		});

		const firstRow = await screen.findByRole('row', { name: /198\.51\.100\.7/ });
		expect(within(firstRow).getAllByRole('cell').at(0)?.textContent?.trim()).not.toBe('');
		expect(within(firstRow).getByText('198.51.100.7')).toBeTruthy();
		expect(within(firstRow).getByText('sample@example.test')).toBeTruthy();
		expect(within(firstRow).getByText('imap')).toBeTruthy();

		const secondRow = await screen.findByRole('row', { name: /203\.0\.113\.9/ });
		expect(within(secondRow).getAllByRole('cell').at(0)?.textContent?.trim()).not.toBe('');
		expect(within(secondRow).getByText('203.0.113.9')).toBeTruthy();
		expect(within(secondRow).getByText('second@example.test')).toBeTruthy();
		expect(within(secondRow).getByText('pop3')).toBeTruthy();
	});
});
