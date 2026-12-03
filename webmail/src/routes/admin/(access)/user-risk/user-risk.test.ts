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
});
