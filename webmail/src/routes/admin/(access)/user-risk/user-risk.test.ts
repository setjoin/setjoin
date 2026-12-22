import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, fireEvent, waitFor, within } from '@testing-library/svelte';
import Risk from './+page.svelte';

const mockFetch = (impl: (url: string, init?: any) => any) => vi.stubGlobal('fetch', vi.fn(impl));

describe('user-risk dashboard', () => {
	beforeEach(() => vi.restoreAllMocks());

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
		const many = Array.from({ length: 30 }, (_, i) => ({ user_id: i, email: `u${i}@c`, score: 95, level: 'high', signals: [], updated_at: '2026-06-23T00:00:00Z' }));
		mockFetch(() => ({ ok: true, status: 200, headers: new Headers(), json: async () => many }));
		const { findByText, getAllByText } = render(Risk);
		expect((await findByText(/showing 25 of 30/i))).toBeTruthy(); // risk.showing_of, pagination honesty
		expect(getAllByText(/high/i).length).toBeGreaterThan(0); // badge label text present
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

	it('keeps the last applied level result when two filtered reads resolve out of order', async () => {
		type Row = { user_id: number; email: string; score: number; level: string; signals: string[]; updated_at: string };
		type MockResponse = { ok: true; status: number; headers: Headers; json: () => Promise<Row[]> };
		const seed: Row = {
			user_id: 90901,
			email: 'risk-race-seed-909@example.test',
			score: 50,
			level: 'medium',
			signals: [],
			updated_at: '2026-06-23T00:00:00Z',
		};
		const high: Row = {
			user_id: 90902,
			email: 'risk-race-high-909@example.test',
			score: 95,
			level: 'high',
			signals: ['impossible_travel'],
			updated_at: '2026-06-23T00:01:00Z',
		};
		const low: Row = {
			user_id: 90903,
			email: 'risk-race-low-909@example.test',
			score: 20,
			level: 'low',
			signals: [],
			updated_at: '2026-06-23T00:02:00Z',
		};
		const response = (rows: Row[], onRead?: () => void): MockResponse => ({
			ok: true,
			status: 200,
			headers: new Headers(),
			json: async () => {
				onRead?.();
				return rows;
			},
		});
		let resolveHigh: ((value: MockResponse) => void) | undefined;
		let resolveLow: ((value: MockResponse) => void) | undefined;
		let highSettled = false;
		mockFetch((url: string, init?: { signal?: AbortSignal }) => {
			const level = new URL(url, 'https://example.test').searchParams.get('level');
			if (level === 'high') {
				return new Promise<MockResponse>((resolve, reject) => {
					const signal = init?.signal;
					const onAbort = () => {
						highSettled = true;
						reject(new Error('aborted synthetic read'));
					};
					if (signal?.aborted) {
						onAbort();
						return;
					}
					signal?.addEventListener('abort', onAbort, { once: true });
					resolveHigh = (value) => {
						signal?.removeEventListener('abort', onAbort);
						resolve(value);
					};
				});
			}
			if (level === 'low') {
				return new Promise<MockResponse>((resolve) => {
					resolveLow = resolve;
				});
			}
			return response([seed]);
		});

		const { findByText, getByRole, queryByText } = render(Risk);
		await findByText(seed.email);
		const filter = getByRole('combobox', { name: /filter by level/i }) as HTMLSelectElement;
		const apply = getByRole('button', { name: /^(apply|search|query|filter|run|go)/i });

		await fireEvent.change(filter, { target: { value: 'high' } });
		await fireEvent.click(apply);
		await waitFor(() => expect(typeof resolveHigh).toBe('function'));

		await fireEvent.change(filter, { target: { value: 'low' } });
		await fireEvent.click(apply);
		await waitFor(() => expect(typeof resolveLow).toBe('function'));

		resolveLow!(response([low]));
		expect(await findByText(low.email)).toBeTruthy();

		resolveHigh!(response([high], () => {
			highSettled = true;
		}));
		await waitFor(() => expect(highSettled).toBe(true));
		expect(queryByText(low.email)).not.toBeNull();
		expect(queryByText(high.email)).toBeNull();
		expect(filter.value).toBe('low');
	});

	it('keeps the last applied result while the level draft changes before the next query runs', async () => {
		type Row = { user_id: number; email: string; score: number; level: string; signals: string[]; updated_at: string };
		const high: Row = {
			user_id: 90911,
			email: 'risk-draft-high-909@example.test',
			score: 95,
			level: 'high',
			signals: [],
			updated_at: '2026-06-23T00:03:00Z',
		};
		const low: Row = {
			user_id: 90912,
			email: 'risk-draft-low-909@example.test',
			score: 20,
			level: 'low',
			signals: [],
			updated_at: '2026-06-23T00:04:00Z',
		};
		const requestedLevels: Array<string | null> = [];
		const response = (rows: Row[]) => ({
			ok: true,
			status: 200,
			headers: new Headers(),
			json: async () => rows,
		});
		mockFetch((url: string) => {
			const level = new URL(url, 'https://example.test').searchParams.get('level');
			requestedLevels.push(level);
			if (level === 'high') return response([high]);
			if (level === 'low') return response([low]);
			return response([high, low]);
		});

		const { findByText, getByRole, queryByText } = render(Risk);
		await findByText(high.email);
		await findByText(low.email);
		const filter = getByRole('combobox', { name: /filter by level/i }) as HTMLSelectElement;
		const apply = getByRole('button', { name: /^(apply|search|query|filter|run|go)/i });

		await fireEvent.change(filter, { target: { value: 'high' } });
		await fireEvent.click(apply);
		await waitFor(() => expect(requestedLevels).toContain('high'));
		await waitFor(() => expect(queryByText(low.email)).toBeNull());
		expect(await findByText(high.email)).toBeTruthy();

		const callsBeforeDraft = requestedLevels.length;
		await fireEvent.change(filter, { target: { value: 'low' } });
		expect(filter.value).toBe('low');
		expect(queryByText(low.email)).toBeNull();
		expect(queryByText(high.email)).not.toBeNull();
		expect(requestedLevels.length).toBe(callsBeforeDraft);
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
		await fireEvent.click(within(dialog).getByRole('button', { name: /reset 2 users/i }));
		await waitFor(() => expect(resetIds).toHaveLength(2));

		await waitFor(() => {
			expect((getByRole('checkbox', { name: /risk-bulk-ok-909@example.test/i }) as HTMLInputElement).checked).toBe(false);
		});
		expect((getByRole('checkbox', { name: /risk-bulk-fail-909@example.test/i }) as HTMLInputElement).checked).toBe(true);
		expect(container.querySelector('[data-batch-toolbar="true"]')?.textContent).toContain('1 selected');

		await fireEvent.click(getByRole('button', { name: /reset selected/i }));
		dialog = await findByRole('dialog');
		expect(dialog.textContent).toContain('1 selected user');
		await fireEvent.click(within(dialog).getByRole('button', { name: /reset 1 user/i }));
		await waitFor(() => expect(resetIds.filter((id) => id === '90922')).toHaveLength(2));
		expect(resetIds.filter((id) => id === '90921')).toHaveLength(1);
	});
});
