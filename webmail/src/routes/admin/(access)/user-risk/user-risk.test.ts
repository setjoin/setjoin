import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, fireEvent, waitFor, within } from '@testing-library/svelte';
import { setLocale } from '$lib/i18n';
import { jmapSession } from '$lib/stores/session';
import Risk from './+page.svelte';

const mockFetch = (impl: (url: string, init?: any) => any) => vi.stubGlobal('fetch', vi.fn(impl));

describe('user-risk dashboard', () => {
	beforeEach(() => {
		vi.restoreAllMocks();
		jmapSession.set({
			apiUrl: '', uploadUrl: '', downloadUrl: '', eventSourceUrl: '', state: '', username: 'admin',
			accounts: {}, primaryAccounts: {},
			capabilities: { 'urn:setjoin:params:jmap:mail': { admin: { permissions: ['access.policy_write'] } } },
		});
	});

	it('switches pagination language and applies the page size without granting writes', async () => {
		jmapSession.set(null);
		const rows = Array.from({ length: 30 }, (_, i) => ({
			user_id: i + 1, email: 'user' + i + '@example.test', score: 95, level: 'high', signals: [], updated_at: '2026-06-23'
		}));
		mockFetch(() => Response.json(rows));
		const ui = render(Risk);
		try {
			await ui.findByText('1–25 of 30');
			expect(ui.queryByRole('checkbox')).toBeNull();
			expect(ui.getByRole('button', { name: /reset risk for user0@/i })).toBeDisabled();
			setLocale('zh');
			expect(await ui.findByText('第 1–25 条，共 30 条')).toBeVisible();
			await fireEvent.change(ui.getByLabelText('每页行数'), { target: { value: '50' } });
			setLocale('de');
			expect(await ui.findByText('1–30 von 30')).toBeVisible();
			expect(ui.getByLabelText('Zeilen pro Seite')).toHaveValue('50');
		} finally {
			setLocale('en');
		}
	});

	it('shows the "turned off" empty state when the feature is off', async () => {
		mockFetch(() => ({ ok: false, status: 409, headers: new Headers({ 'x-feature-off': 'user_risk' }) }));
		const { findByText } = render(Risk);
		expect(await findByText(/turned off/i)).toBeTruthy(); // risk.off_title exact copy
	});

	it('shows the reassuring clean empty state (good path), no destructive action', async () => {
		mockFetch(() => ({ ok: true, status: 200, headers: new Headers(), json: async () => [] }));
		const { findByText, queryByRole } = render(Risk);
		expect(await findByText(/no elevated-risk users/i)).toBeTruthy();
		expect(await findByText(/looks normal/i)).toBeTruthy(); // risk.clean_sub
		expect(queryByRole('button', { name: /reset/i })).toBeNull();
	});

	it('renders an error strip with role=alert + Retry on a load failure', async () => {
		mockFetch(() => ({ ok: false, status: 500, headers: new Headers() }));
		const { findByRole } = render(Risk);
		const alert = await findByRole('alert');
		expect(alert.textContent?.toLowerCase()).toContain('load');
		expect(await findByRole('button', { name: /retry/i })).toBeTruthy();
	});

	it('reset is a dangerous action behind a confirm Dialog and announces the outcome', async () => {
		const row = { user_id: 7, email: 'eve@corp', score: 95, level: 'high', signals: ['impossible_travel'], updated_at: '2026-06-23T00:00:00Z' };
		let resetCalled = false;
		mockFetch((url: string, _init?: any) => {
			if (url.includes('/reset')) { resetCalled = true; return { ok: true, status: 204 }; }
			return { ok: true, status: 200, headers: new Headers(), json: async () => [row] };
		});
		const { findByRole, getByRole, container } = render(Risk);
		await fireEvent.click(await findByRole('button', { name: /reset risk for eve@corp/i }));
		// Confirm dialog opened (not a one-click destructive)
		const dialog = await findByRole('dialog');
		expect(dialog.textContent?.toLowerCase()).toContain('remediated');
		await fireEvent.click(getByRole('button', { name: /^reset risk$/i }));
		await waitFor(() => expect(resetCalled).toBe(true));
		const live = container.querySelector('[aria-live="polite"]');
		expect(live?.textContent?.toLowerCase()).toContain('eve@corp'); // risk.reset_announce
	});

	it('high-risk level badge carries text (not color-only) and shows showing-of count', async () => {
		const many = Array.from({ length: 30 }, (_, i) => ({ user_id: i + 1, email: `u${i}@c`, score: 95, level: 'high', signals: [], updated_at: '2026-06-23T00:00:00Z' }));
		mockFetch(() => ({ ok: true, status: 200, headers: new Headers(), json: async () => many }));
		const { findByText, getAllByText } = render(Risk);
		expect((await findByText(/showing 25 of 30/i))).toBeTruthy(); // risk.showing_of, pagination honesty
		expect(getAllByText(/high/i).length).toBeGreaterThan(0); // badge label text present
	});

	it('identifies the capped read before applying a local filter', async () => {
		const many = Array.from({ length: 100 }, (_, i) => ({
			user_id: i + 1, email: 'user' + i + '@example.test', score: 95, level: 'high', signals: [], updated_at: '2026-06-23'
		}));
		mockFetch(() => Response.json(many));
		const ui = render(Risk);
		expect(await ui.findByText(/only the 100 loaded users/)).toBeVisible();
	});

	it('swaps toolbar to batch bar on single-row select and restores focus on Cancel', async () => {
		const many = Array.from({ length: 3 }, (_, i) => ({
			user_id: i + 1,
			email: `user${i + 1}@corp`,
			score: 90 - i,
			level: 'high',
			signals: ['impossible_travel'],
			updated_at: '2026-06-23T00:00:00Z',
		}));
		mockFetch(() => ({ ok: true, status: 200, headers: new Headers(), json: async () => many }));
		const { findByRole, getByRole, container, queryByLabelText } = render(Risk);

		const rowCheck = await findByRole('checkbox', { name: /user1@corp/i });
		expect(queryByLabelText(/filter by level/i)).not.toBeNull();

		await fireEvent.click(rowCheck);
		const batchBar = container.querySelector('[data-batch-toolbar="true"]') as HTMLElement;
		expect(batchBar).not.toBeNull();
		expect(batchBar.textContent).toContain('1 selected');
		expect(queryByLabelText(/filter by level/i)).toBeNull();

		await fireEvent.click(getByRole('button', { name: /^cancel$/i }));
		expect(container.querySelector('[data-batch-toolbar="true"]')).toBeNull();
		expect(queryByLabelText(/filter by level/i)).not.toBeNull();
		expect(document.activeElement).toBe(rowCheck);
	});

	it('enforces page-scoped select-all, explicit cross-page opt-in, and exact scope in bulk confirm dialog', async () => {
		const many = Array.from({ length: 30 }, (_, i) => ({
			user_id: i + 1,
			email: `u${i + 1}@corp`,
			score: 95 - i,
			level: 'high',
			signals: [],
			updated_at: '2026-06-23T00:00:00Z',
		}));
		const resetIds: string[] = [];
		mockFetch((url: string) => {
			const m = url.match(/\/api\/admin\/user-risk\/(\d+)\/reset/);
			if (m) {
				resetIds.push(m[1]);
				return { ok: true, status: 204 };
			}
			return { ok: true, status: 200, headers: new Headers(), json: async () => many };
		});

		const { findByRole, getByRole, container } = render(Risk);
		const selectAll = await findByRole('checkbox', { name: /select all rows on this page/i });
		await fireEvent.click(selectAll);

		// Only 25 rows on page 1 selected initially; cross-page banner offered
		const batchBar = container.querySelector('[data-batch-toolbar="true"]') as HTMLElement;
		expect(batchBar.textContent).toContain('25 selected');
		const banner = container.querySelector('[data-cross-page-banner="true"]') as HTMLElement;
		expect(banner).not.toBeNull();
		expect(banner.textContent).toContain('All 25 items on this page are selected.');

		// Open bulk confirm at page scope -> states 25 selected users
		await fireEvent.click(getByRole('button', { name: /reset selected/i }));
		let dialog = await findByRole('dialog');
		expect(dialog.textContent).toContain('25 selected users');
		await fireEvent.click(within(dialog).getByRole('button', { name: /^cancel$/i }));

		// Opt in to all 30 matching items across pages
		await fireEvent.click(getByRole('button', { name: /select all 30 matching items/i }));
		expect(batchBar.textContent).toContain('30 selected');
		expect(banner.textContent).toContain('All 30 matching items selected.');

		// Open bulk confirm at all-matching scope -> states all 30 matching users and executes reset
		await fireEvent.click(getByRole('button', { name: /reset selected/i }));
		dialog = await findByRole('dialog');
		expect(dialog.textContent).toContain('all 30 matching users');
		await fireEvent.click(getByRole('button', { name: /reset 30 users/i }));

		await waitFor(() => expect(resetIds.length).toBe(30));
		const live = container.querySelector('[aria-live="polite"]');
		expect(live?.textContent).toContain('30');
	});

	it('preserves cross-page selection across page navigation and resets allMatchingSelected when a row is unchecked', async () => {
		const many = Array.from({ length: 30 }, (_, i) => ({
			user_id: i + 1,
			email: `u${i + 1}@corp`,
			score: 95 - i,
			level: 'high',
			signals: [],
			updated_at: '2026-06-23T00:00:00Z',
		}));
		mockFetch(() => ({ ok: true, status: 200, headers: new Headers(), json: async () => many }));

		const { findByRole, getByRole, container } = render(Risk);
		const selectAll = await findByRole('checkbox', { name: /select all rows on this page/i });
		await fireEvent.click(selectAll);
		await fireEvent.click(getByRole('button', { name: /select all 30 matching items/i }));

		// Navigate to page 2
		await fireEvent.click(getByRole('button', { name: /next page/i }));
		const u26Checkbox = (await findByRole('checkbox', { name: /u26@corp/i })) as HTMLInputElement;
		expect(u26Checkbox.checked).toBe(true);
		expect((getByRole('checkbox', { name: /select all rows on this page/i }) as HTMLInputElement).checked).toBe(true);
		expect(container.querySelector('[data-cross-page-banner="true"]')?.textContent).toContain(
			'All 30 matching items selected.'
		);

		// Uncheck u26@corp on page 2 -> exits allMatchingSelected, leaves remaining 4 rows on page 2 selected
		await fireEvent.click(u26Checkbox);
		expect(u26Checkbox.checked).toBe(false);
		expect(container.querySelector('[data-cross-page-banner="true"]')).toBeNull();
		const batchBar = container.querySelector('[data-batch-toolbar="true"]') as HTMLElement;
		expect(batchBar.textContent).toContain('4 selected');

		// Bulk confirm now states exact page-scoped count (4 selected users), not all 30 matching
		await fireEvent.click(getByRole('button', { name: /reset selected/i }));
		const dialog = await findByRole('dialog');
		expect(dialog.textContent).toContain('4 selected users');
		expect(dialog.textContent).not.toContain('all 30 matching');
	});

	it('clears page-scoped selection when navigating pages while allMatchingSelected is false', async () => {
		const many = Array.from({ length: 30 }, (_, i) => ({
			user_id: i + 1,
			email: `u${i + 1}@corp`,
			score: 95 - i,
			level: 'high',
			signals: [],
			updated_at: '2026-06-23T00:00:00Z',
		}));
		mockFetch(() => ({ ok: true, status: 200, headers: new Headers(), json: async () => many }));

		const { findByRole, getByRole, container } = render(Risk);
		const u1Checkbox = (await findByRole('checkbox', { name: /u1@corp/i })) as HTMLInputElement;
		await fireEvent.click(u1Checkbox);
		expect(container.querySelector('[data-batch-toolbar="true"]')).not.toBeNull();

		await fireEvent.click(getByRole('button', { name: /next page/i }));
		await findByRole('checkbox', { name: /u26@corp/i });
		expect(container.querySelector('[data-batch-toolbar="true"]')).toBeNull();
		expect(container.querySelector('[data-selection-live="true"]')?.textContent?.trim()).toBe('');
	});

	it('applies the level filter immediately to loaded rows without a pending apply step or another request', async () => {
		type Row = { user_id: number; email: string; score: number; level: string; signals: string[]; updated_at: string };
		const highRows: Row[] = Array.from({ length: 30 }, (_, i) => ({
			user_id: 91001 + i,
			email: `high-${i + 1}@filter.test`,
			score: 100 - i,
			level: 'high',
			signals: [],
			updated_at: '2026-06-24T00:00:00Z',
		}));
		const mediumRows: Row[] = Array.from({ length: 5 }, (_, i) => ({
			user_id: 92001 + i,
			email: `medium-${i + 1}@filter.test`,
			score: 50 - i,
			level: 'medium',
			signals: [],
			updated_at: '2026-06-24T00:01:00Z',
		}));
		const rows = [...highRows, ...mediumRows];
		let calls = 0;
		mockFetch(() => {
			calls += 1;
			return { ok: true, status: 200, headers: new Headers(), json: async () => rows };
		});

		const { findByText, getByRole, queryByText } = render(Risk);
		await findByText('high-1@filter.test');
		expect(await findByText(/showing 25 of 35/i)).toBeTruthy();
		const callsAfterLoad = calls;

		const filter = getByRole('combobox', { name: /filter by level/i }) as HTMLSelectElement;
		await fireEvent.change(filter, { target: { value: 'high' } });
		expect(filter.value).toBe('high');
		expect(await findByText(/showing 25 of 30/i)).toBeTruthy();
		expect(queryByText('medium-1@filter.test')).toBeNull();
		expect(calls).toBe(callsAfterLoad);

		await fireEvent.change(filter, { target: { value: 'medium' } });
		expect(filter.value).toBe('medium');
		expect(await findByText(/showing 5 of 5/i)).toBeTruthy();
		expect(await findByText('medium-1@filter.test')).toBeTruthy();
		expect(queryByText('high-1@filter.test')).toBeNull();
		expect(calls).toBe(callsAfterLoad);

		await fireEvent.change(filter, { target: { value: 'all' } });
		expect(filter.value).toBe('all');
		expect(await findByText(/showing 25 of 35/i)).toBeTruthy();
		expect(calls).toBe(callsAfterLoad);
	});

	it('resets to the first page and keeps the filtered count local when the level filter changes', async () => {
		type Row = { user_id: number; email: string; score: number; level: string; signals: string[]; updated_at: string };
		const highRows: Row[] = Array.from({ length: 30 }, (_, i) => ({
			user_id: 93001 + i,
			email: `page-high-${i + 1}@filter.test`,
			score: 100 - i,
			level: 'high',
			signals: [],
			updated_at: '2026-06-24T00:02:00Z',
		}));
		const lowRows: Row[] = Array.from({ length: 10 }, (_, i) => ({
			user_id: 94001 + i,
			email: `page-low-${i + 1}@filter.test`,
			score: 30 - i,
			level: 'low',
			signals: [],
			updated_at: '2026-06-24T00:03:00Z',
		}));
		const rows = [...highRows, ...lowRows];
		let calls = 0;
		mockFetch(() => {
			calls += 1;
			return { ok: true, status: 200, headers: new Headers(), json: async () => rows };
		});

		const { findByText, getByRole, queryByText } = render(Risk);
		await findByText('page-high-1@filter.test');
		expect(await findByText(/showing 25 of 40/i)).toBeTruthy();
		const callsAfterLoad = calls;

		await fireEvent.click(getByRole('button', { name: /next page/i }));
		expect(await findByText(/showing 15 of 40/i)).toBeTruthy();

		const filter = getByRole('combobox', { name: /filter by level/i }) as HTMLSelectElement;
		await fireEvent.change(filter, { target: { value: 'high' } });
		expect(filter.value).toBe('high');
		expect(await findByText(/showing 25 of 30/i)).toBeTruthy();
		expect(await findByText('page-high-1@filter.test')).toBeTruthy();
		expect(queryByText('page-low-1@filter.test')).toBeNull();
		expect(calls).toBe(callsAfterLoad);
	});

	it('removes a succeeded user from selection after a partially failed bulk reset and retries only the failed user', async () => {
		type Row = { user_id: number; email: string; score: number; level: string; signals: string[]; updated_at: string };
		const okRow: Row = {
			user_id: 90921,
			email: 'risk-bulk-ok-909@example.test',
			score: 90,
			level: 'high',
			signals: [],
			updated_at: '2026-06-23T00:05:00Z',
		};
		const failedRow: Row = {
			user_id: 90922,
			email: 'risk-bulk-fail-909@example.test',
			score: 85,
			level: 'high',
			signals: [],
			updated_at: '2026-06-23T00:06:00Z',
		};
		const resetIds: string[] = [];
		let reads = 0;
		let failOnce = true;
		const resetIdFor = (url: string): string | null => {
			const parts = new URL(url, 'https://example.test').pathname.split('/');
			const resetAt = parts.lastIndexOf('reset');
			return resetAt > 0 ? parts[resetAt - 1] : null;
		};
		const response = (rows: Row[]) => ({
			ok: true,
			status: 200,
			headers: new Headers(),
			json: async () => rows,
		});
		mockFetch((url: string) => {
			const resetId = resetIdFor(url);
			if (resetId) {
				resetIds.push(resetId);
				if (resetId === '90922' && failOnce) {
					failOnce = false;
					return Promise.reject(new Error('synthetic reset failure'));
				}
				return { ok: true, status: 204 };
			}
			reads += 1;
			return response([okRow, failedRow]);
		});

		const { findByRole, getByRole, container } = render(Risk);
		const okBox = (await findByRole('checkbox', { name: /risk-bulk-ok-909@example.test/i })) as HTMLInputElement;
		const failBox = (await findByRole('checkbox', { name: /risk-bulk-fail-909@example.test/i })) as HTMLInputElement;
		await fireEvent.click(okBox);
		await fireEvent.click(failBox);
		expect(container.querySelector('[data-batch-toolbar="true"]')?.textContent).toContain('2 selected');
		await fireEvent.click(getByRole('button', { name: /reset selected/i }));
		let dialog = await findByRole('dialog');
		expect(dialog).toHaveTextContent(okRow.email);
		expect(dialog).toHaveTextContent(failedRow.email);
		await fireEvent.click(within(dialog).getByRole('button', { name: /reset 2 users/i }));
		await waitFor(() => expect(resetIds).toHaveLength(2));

		await waitFor(() => {
			expect(reads).toBe(2);
			expect((getByRole('checkbox', { name: /risk-bulk-ok-909@example.test/i }) as HTMLInputElement).checked).toBe(false);
			expect((getByRole('checkbox', { name: /risk-bulk-fail-909@example.test/i }) as HTMLInputElement).checked).toBe(true);
			expect(container.querySelector('[data-batch-toolbar="true"]')?.textContent).toContain('1 selected');
		});

		await fireEvent.click(getByRole('button', { name: /reset selected/i }));
		dialog = await findByRole('dialog');
		expect(dialog.textContent).toContain('1 selected user');
		expect(dialog).toHaveTextContent(failedRow.email);
		expect(dialog).not.toHaveTextContent(okRow.email);
		await fireEvent.click(within(dialog).getByRole('button', { name: /reset 1 user/i }));
		await waitFor(() => expect(resetIds.filter((id) => id === '90922')).toHaveLength(2));
		expect(resetIds.filter((id) => id === '90921')).toHaveLength(1);
	});

	it('retains per-user receipts and announcement when a bulk reset is denied mid-batch', async () => {
		type Row = { user_id: number; email: string; score: number; level: string; signals: string[]; updated_at: string };
		const rows: Row[] = [
			{ user_id: 90931, email: 'risk-204@example.test', score: 95, level: 'high', signals: [], updated_at: '2026-06-23T00:07:00Z' },
			{ user_id: 90932, email: 'risk-403@example.test', score: 90, level: 'high', signals: [], updated_at: '2026-06-23T00:08:00Z' },
			{ user_id: 90933, email: 'risk-skipped@example.test', score: 85, level: 'high', signals: [], updated_at: '2026-06-23T00:09:00Z' },
		];
		const resetIds: string[] = [];
		const resetIdFor = (url: string): string | null => {
			const parts = new URL(url, 'https://example.test').pathname.split('/');
			const resetAt = parts.lastIndexOf('reset');
			return resetAt > 0 ? parts[resetAt - 1] : null;
		};
		mockFetch((url: string) => {
			const resetId = resetIdFor(url);
			if (resetId) {
				resetIds.push(resetId);
				if (resetId === '90932') return { ok: false, status: 403, headers: new Headers() };
				return { ok: true, status: 204 };
			}
			return { ok: true, status: 200, headers: new Headers(), json: async () => rows };
		});

		const { findByRole, getByRole, container } = render(Risk);
		const selectAll = await findByRole('checkbox', { name: /select all rows on this page/i });
		await fireEvent.click(selectAll);
		await fireEvent.click(getByRole('button', { name: /reset selected/i }));
		const dialog = await findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: /reset 3 users/i }));

		await waitFor(() => expect(resetIds).toEqual(['90931', '90932']));
		await waitFor(() => expect(container.querySelectorAll('.risk-receipt')).toHaveLength(3));

		// Sensitive row data is gone and access is revoked, but receipts stay for reconciliation.
		expect(container.querySelector('.risk-error')).not.toBeNull();
		expect(container.querySelectorAll('input[type="checkbox"]')).toHaveLength(0);
		const byKind = new Map(
			[...container.querySelectorAll('.risk-receipt')].map((item) => [
				item.getAttribute('data-receipt-kind'),
				item.textContent ?? '',
			]),
		);
		expect(byKind.get('success')).toContain('risk-204@example.test: reset confirmed (HTTP 204).');
		expect(byKind.get('denied')).toContain('risk-403@example.test: permission denied (HTTP 403)');
		expect(byKind.get('denied')).toContain('not reset by this batch.');
		expect(byKind.get('skipped')).toContain(
			'risk-skipped@example.test: not attempted after permission was denied.',
		);

		const summary = container.querySelector('.risk-receipts-summary')?.textContent ?? '';
		expect(summary).toContain('1 of 3 reset confirmed');
		expect(summary).toContain('2 not confirmed');
		const live = container.querySelector('[aria-live="polite"]');
		expect(live?.textContent).toContain('1 of 3 confirmed');
		expect(live?.textContent).toContain('2 unconfirmed');
	});

	it('renders each receipt email only once', async () => {
		type Row = { user_id: number; email: string; score: number; level: string; signals: string[]; updated_at: string };
		const row: Row = {
			user_id: 90941,
			email: 'receipt-once@example.test',
			score: 95,
			level: 'high',
			signals: [],
			updated_at: '2026-06-23T00:10:00Z',
		};
		mockFetch((url: string) => {
			if (url.includes('/reset')) return { ok: true, status: 204 };
			return { ok: true, status: 200, headers: new Headers(), json: async () => [row] };
		});

		const { findByRole, getByRole, container } = render(Risk);
		const rowBox = await findByRole('checkbox', { name: /receipt-once@example.test/i });
		await fireEvent.click(rowBox);
		await fireEvent.click(getByRole('button', { name: /reset selected/i }));
		const dialog = await findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: /reset 1 user/i }));

		await waitFor(() => expect(container.querySelectorAll('.risk-receipt')).toHaveLength(1));
		const receipt = container.querySelector('.risk-receipt') as HTMLElement;
		const text = receipt.textContent ?? '';
		expect(text.split('receipt-once@example.test')).toHaveLength(2);
		expect(text).toContain('receipt-once@example.test: reset confirmed (HTTP 204).');
	});

	it('clears prior bulk-reset receipts when a single-user reset succeeds and reloads', async () => {
		type Row = { user_id: number; email: string; score: number; level: string; signals: string[]; updated_at: string };
		const row: Row = {
			user_id: 90951,
			email: 'single-reset@example.test',
			score: 95,
			level: 'high',
			signals: [],
			updated_at: '2026-06-23T00:11:00Z',
		};
		let resetCalls = 0;
		mockFetch((url: string) => {
			if (url.includes('/reset')) {
				resetCalls += 1;
				return { ok: true, status: 204 };
			}
			return { ok: true, status: 200, headers: new Headers(), json: async () => [row] };
		});

		const { findByRole, getByRole, container } = render(Risk);
		const rowBox = await findByRole('checkbox', { name: /single-reset@example.test/i });
		await fireEvent.click(rowBox);
		await fireEvent.click(getByRole('button', { name: /reset selected/i }));
		let dialog = await findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: /reset 1 user/i }));
		await waitFor(() => expect(container.querySelectorAll('.risk-receipt')).toHaveLength(1));
		expect(container.querySelector('.risk-receipts')).not.toBeNull();

		const singleReset = await findByRole('button', { name: /reset risk for single-reset@example.test/i });
		await fireEvent.click(singleReset);
		dialog = await findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: /^reset risk$/i }));
		await waitFor(() => expect(resetCalls).toBe(2));
		await waitFor(() => expect(container.querySelector('.risk-receipts')).toBeNull());
		expect(container.querySelectorAll('.risk-receipt')).toHaveLength(0);
	});
});
