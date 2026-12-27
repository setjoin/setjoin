/**
 * CA-1 F2 — named-locations page tests.
 * TDD: RED first (pages absent), then GREEN.
 */
import { render, screen, fireEvent, waitFor } from '@testing-library/svelte';
import { describe, it, expect, vi, afterEach } from 'vitest';
import { Toast, clearToasts } from '$lib/components/ui';
import en from '$lib/i18n/en';
import zh from '$lib/i18n/zh';
import de from '$lib/i18n/de';
import NamedLocationsPage from './+page.svelte';

// ── helpers ──────────────────────────────────────────────────────────────────

function makeLocation(overrides: Record<string, unknown> = {}) {
	return {
		id: 1,
		name: 'Corporate HQ',
		description: 'Head office',
		ip_ranges: ['10.0.0.0/8', '192.168.0.0/16'],
		countries: [],
		is_trusted: true,
		deleted_at: null,
		created_at: '2026-01-01T00:00:00Z',
		updated_at: '2026-01-01T00:00:00Z',
		...overrides,
	};
}

function stubFetch(locations: unknown[], status = 200) {
	vi.stubGlobal(
		'fetch',
		vi.fn(() =>
			Promise.resolve({
				ok: status < 400,
				status,
				json: () => Promise.resolve(locations),
			})
		)
	);
}

// ── Tests ─────────────────────────────────────────────────────────────────────

describe('named-locations page — LOADING', () => {
	afterEach(() => vi.restoreAllMocks());

	it('shows skeleton rows while loading', () => {
		vi.stubGlobal('fetch', vi.fn(() => new Promise(() => {})));
		render(NamedLocationsPage);
		expect(screen.getByTestId('nl-loading')).toBeTruthy();
	});
});

describe('named-locations page — EMPTY', () => {
	afterEach(() => vi.restoreAllMocks());

	it('shows EmptyState with CTA when list is empty', async () => {
		stubFetch([]);
		render(NamedLocationsPage);
		await waitFor(() => expect(screen.queryByTestId('nl-loading')).toBeFalsy());
		expect(screen.getByTestId('nl-empty')).toBeTruthy();
		expect(screen.getByTestId('nl-empty-cta')).toBeTruthy();
	});
});

describe('named-locations page — ERROR', () => {
	afterEach(() => vi.restoreAllMocks());

	it('shows inline role=alert with Retry on fetch failure', async () => {
		vi.stubGlobal('fetch', vi.fn(() => Promise.reject(new Error('network'))));
		render(NamedLocationsPage);
		await waitFor(() => expect(screen.getByTestId('nl-error')).toBeTruthy());
		const alert = screen.getByTestId('nl-error');
		expect(alert.getAttribute('role')).toBe('alert');
		expect(screen.getByTestId('nl-retry')).toBeTruthy();
	});
});

describe('named-locations page — LIST', () => {
	afterEach(() => vi.restoreAllMocks());

	it('renders location cards with name + Trusted badge', async () => {
		stubFetch([makeLocation({ is_trusted: true })]);
		render(NamedLocationsPage);
		await waitFor(() => expect(screen.getByTestId('nl-card-1')).toBeTruthy());
		expect(screen.getByTestId('nl-card-1')).toBeTruthy();
		expect(screen.getByTestId('nl-trusted-badge-1')).toBeTruthy();
	});

	it('does NOT show Trusted badge when is_trusted=false', async () => {
		stubFetch([makeLocation({ id: 2, is_trusted: false })]);
		render(NamedLocationsPage);
		await waitFor(() => expect(screen.getByTestId('nl-card-2')).toBeTruthy());
		expect(screen.queryByTestId('nl-trusted-badge-2')).toBeFalsy();
	});

	it('truncates long names with ellipsis (title attr carries full name)', async () => {
		const longName = 'A'.repeat(60);
		stubFetch([makeLocation({ id: 3, name: longName })]);
		render(NamedLocationsPage);
		await waitFor(() => expect(screen.getByTestId('nl-name-3')).toBeTruthy());
		const nameEl = screen.getByTestId('nl-name-3');
		expect(nameEl.getAttribute('title')).toBe(longName);
	});
});

describe('named-locations page — CREATE / EDIT Dialog', () => {
	afterEach(() => vi.restoreAllMocks());

	it('opens create dialog on "New location" click', async () => {
		stubFetch([]);
		render(NamedLocationsPage);
		await waitFor(() => expect(screen.queryByTestId('nl-loading')).toBeFalsy());
		await fireEvent.click(screen.getByTestId('nl-new-btn'));
		expect(screen.getByTestId('nl-form-dialog')).toBeTruthy();
	});

	it('shows inline role=alert on bad CIDR input (never a raw 500)', async () => {
		stubFetch([]);
		render(NamedLocationsPage);
		await waitFor(() => expect(screen.queryByTestId('nl-loading')).toBeFalsy());
		await fireEvent.click(screen.getByTestId('nl-new-btn'));
		const cidrInput = screen.getByTestId('nl-cidr-input');
		await fireEvent.input(cidrInput, { target: { value: 'not-a-cidr' } });
		await fireEvent.blur(cidrInput);
		const cidrAlert = screen.getByTestId('nl-cidr-error');
		expect(cidrAlert.getAttribute('role')).toBe('alert');
	});

	it('creates a trusted location and reads its saved ranges after the ID acknowledgement', async () => {
		const fetchMock = vi.fn<typeof fetch>()
			.mockResolvedValueOnce(Response.json([]))
			.mockResolvedValueOnce(Response.json({ id: 10 }))
			.mockResolvedValueOnce(Response.json([{
				id: 10, name: 'Test Net', description: '', ip_ranges: ['2001:db8::/32'],
				countries: [], is_trusted: true, deleted_at: null
			}]));
		vi.stubGlobal('fetch', fetchMock);
		render(NamedLocationsPage);
		await fireEvent.click(await screen.findByTestId('nl-empty-cta'));
		await fireEvent.input(screen.getByTestId('nl-name-input'), { target: { value: 'Test Net' } });
		await fireEvent.input(screen.getByTestId('nl-cidr-input'), { target: { value: '2001:0db8::/32' } });
		await fireEvent.click(screen.getByRole('checkbox', { name: 'Trusted network' }));
		await fireEvent.click(screen.getByTestId('nl-save-btn'));
		const [path, init] = fetchMock.mock.calls[1];
		expect(path).toBe('/api/admin/conditional-access/named-locations');
		expect(init?.method).toBe('POST');
		expect(JSON.parse(String(init?.body))).toEqual({
			name: 'Test Net', cidrs: ['2001:0db8::/32'], countries: [], is_trusted: true
		});
		expect((await screen.findByTestId('nl-card-10')).textContent).toContain('2001:db8::/32');
		expect(screen.getByTestId('nl-trusted-badge-10')).toBeTruthy();
		expect(screen.queryByRole('dialog')).toBeNull();
	});

	it('keeps the draft and shows a server validation problem without allowing duplicate saves', async () => {
		let reply!: (response: Response) => void;
		const pending = new Promise<Response>((resolve) => { reply = resolve; });
		const fetchMock = vi.fn<typeof fetch>()
			.mockResolvedValueOnce(Response.json([]))
			.mockReturnValueOnce(pending);
		vi.stubGlobal('fetch', fetchMock);
		render(NamedLocationsPage);
		await fireEvent.click(await screen.findByTestId('nl-empty-cta'));
		const save = screen.getByTestId('nl-save-btn');
		const name = screen.getByTestId('nl-name-input');
		const ranges = screen.getByTestId('nl-cidr-input');
		await fireEvent.input(name, { target: { value: '  ' } });
		expect(save).toBeDisabled();
		await fireEvent.input(name, { target: { value: 'Branch' } });
		await fireEvent.input(ranges, { target: { value: '192.0.2.0/99' } });
		await fireEvent.click(save);
		expect(screen.getByRole('button', { name: 'Cancel' })).toBeDisabled();
		expect(screen.queryByRole('button', { name: 'Close' })).toBeNull();
		expect(name).toBeDisabled();
		await fireEvent.click(save);
		const detail = 'cidrs must contain valid CIDR ranges (e.g. 10.0.0.0/8)';
		reply(Response.json({ detail }, { status: 400 }));
		expect(await screen.findByRole('alert')).toHaveTextContent(detail);
		expect(fetchMock).toHaveBeenCalledTimes(2);
		expect(name).toHaveValue('Branch');
		expect(ranges).toHaveValue('192.0.2.0/99');
		expect(save).toBeEnabled();
	});

	it('updates ranges and trust without losing the saved countries or description', async () => {
		const location = makeLocation({ countries: ['DE', 'FR'], description: 'East & West' });
		const fetchMock = vi.fn<typeof fetch>()
			.mockResolvedValueOnce(Response.json([location]))
			.mockResolvedValueOnce(Response.json({ id: 1 }))
			.mockResolvedValueOnce(Response.json([{
				...location, ip_ranges: ['192.0.2.0/24'], is_trusted: false
			}]));
		vi.stubGlobal('fetch', fetchMock);
		render(NamedLocationsPage);
		await fireEvent.click(await screen.findByRole('button', { name: 'Edit' }));
		const ranges = screen.getByTestId('nl-cidr-input') as HTMLTextAreaElement;
		expect(ranges.value).toBe('10.0.0.0/8\n192.168.0.0/16');
		const trust = screen.getByRole('checkbox', { name: 'Trusted network' }) as HTMLInputElement;
		expect(trust.checked).toBe(true);
		await fireEvent.click(trust);
		await fireEvent.input(ranges, { target: { value: '192.0.2.0/24' } });
		await fireEvent.click(screen.getByTestId('nl-save-btn'));
		const [path, init] = fetchMock.mock.calls[1];
		expect(path).toBe('/api/admin/conditional-access/named-locations/1');
		expect(init?.method).toBe('PUT');
		expect(JSON.parse(String(init?.body))).toEqual({
			name: 'Corporate HQ', description: 'East & West', cidrs: ['192.0.2.0/24'],
			countries: ['DE', 'FR'], is_trusted: false
		});
		expect(await screen.findByText('192.0.2.0/24')).toBeTruthy();
		expect(screen.queryByTestId('nl-trusted-badge-1')).toBeNull();
	});
});

describe('named-locations page — SOFT-DELETE', () => {
	afterEach(() => {
		vi.restoreAllMocks();
		clearToasts();
	});

	it('delete opens confirm Dialog', async () => {
		stubFetch([makeLocation()]);
		render(NamedLocationsPage);
		await waitFor(() => expect(screen.getByTestId('nl-card-1')).toBeTruthy());
		await fireEvent.click(screen.getByTestId('nl-delete-btn-1'));
		expect(screen.getByTestId('nl-delete-dialog')).toBeTruthy();
	});

	it('blocks deletion when policy references cannot be verified', async () => {
		const fetchMock = vi.fn<typeof fetch>()
			.mockResolvedValueOnce(Response.json([makeLocation()]))
			.mockRejectedValueOnce(new Error('Policies unavailable'));
		vi.stubGlobal('fetch', fetchMock);
		render(NamedLocationsPage);
		await fireEvent.click(await screen.findByTestId('nl-delete-btn-1'));
		expect(await screen.findByText('Could not verify policy references.')).toBeVisible();
		const confirm = screen.getByTestId('nl-delete-confirm-btn');
		expect(confirm).toBeDisabled();
		await fireEvent.click(confirm);
		expect(fetchMock).toHaveBeenCalledTimes(2);
	});

	it.each([
		{ conditions: [] },
		{ conditions: { location_in: '1' } },
		{ conditions: { location_trusted: 'false' } },
	])('blocks deletion on malformed policy conditions (%#)', async ({ conditions }) => {
		const fetchMock = vi.fn<typeof fetch>()
			.mockResolvedValueOnce(Response.json([makeLocation()]))
			.mockResolvedValueOnce(Response.json([{ name: 'Office gate', conditions }]));
		vi.stubGlobal('fetch', fetchMock);
		render(NamedLocationsPage);
		await fireEvent.click(await screen.findByTestId('nl-delete-btn-1'));
		expect(await screen.findByText('Could not verify policy references.')).toBeVisible();
		const confirm = screen.getByTestId('nl-delete-confirm-btn');
		expect(confirm).toBeDisabled();
		await fireEvent.click(confirm);
		expect(fetchMock).toHaveBeenCalledTimes(2);
	});

	it('reloads deleted locations after DELETE and keeps same-name rows separately restorable', async () => {
		const old = makeLocation({ id: 2, deleted_at: '2026-01-01T12:00:00Z' });
		const fetchMock = vi.fn<typeof fetch>()
			.mockResolvedValueOnce(Response.json([makeLocation(), old]))
			.mockResolvedValueOnce(Response.json([{ name: 'Office gate', conditions: { location_in: 1 } }]))
			.mockResolvedValueOnce(new Response(null, { status: 204 }))
			.mockResolvedValueOnce(Response.json([
				makeLocation({ deleted_at: '2026-01-02T00:00:00Z' }), old
			]));
		vi.stubGlobal('fetch', fetchMock);
		render(NamedLocationsPage);
		await waitFor(() => expect(screen.getByTestId('nl-card-1')).toBeTruthy());
		await fireEvent.click(screen.getByTestId('nl-delete-btn-1'));
		expect(await screen.findByText('Office gate')).toBeVisible();
		await fireEvent.click(screen.getByTestId('nl-delete-confirm-btn'));
		await screen.findByTestId('nl-empty');
		expect(fetchMock.mock.calls[2][0]).toBe('/api/admin/conditional-access/named-locations/1');
		expect(fetchMock.mock.calls[2][1]?.method).toBe('DELETE');
		expect(fetchMock.mock.calls[3]?.[0]).toBe('/api/admin/conditional-access/named-locations?include_deleted=1');
		await fireEvent.click(screen.getByTestId('nl-trash-toggle'));
		expect(screen.getByTestId('nl-restore-btn-1')).toBeInTheDocument();
		expect(screen.getByTestId('nl-restore-btn-2')).toBeInTheDocument();
	});

	it('reports a restore conflict while keeping the active and deleted rows available', async () => {
		const detail = 'another active location already uses this name';
		const fetchMock = vi.fn<typeof fetch>()
			.mockResolvedValueOnce(Response.json([
				makeLocation(), makeLocation({ id: 2, deleted_at: '2026-01-01T12:00:00Z' })
			]))
			.mockResolvedValueOnce(Response.json({ detail }, { status: 409 }));
		vi.stubGlobal('fetch', fetchMock);
		render(Toast);
		render(NamedLocationsPage);
		await fireEvent.click(await screen.findByTestId('nl-trash-toggle'));
		await fireEvent.click(screen.getByTestId('nl-restore-btn-2'));
		expect(await screen.findByRole('alert')).toHaveTextContent(detail);
		expect(screen.getByTestId('nl-card-1')).toBeInTheDocument();
		expect(screen.getByTestId('nl-restore-btn-2')).toBeEnabled();
	});

	it.each([
		{ id: 2, contradictory: false },
		{ id: 1, contradictory: true },
	])('withholds restore confirmation for an inconsistent receipt or snapshot (%#)', async ({ id, contradictory }) => {
		const deleted = makeLocation({ deleted_at: '2026-01-02T00:00:00Z' });
		const fetchMock = vi.fn<typeof fetch>()
			.mockResolvedValueOnce(Response.json([deleted]))
			.mockResolvedValueOnce(Response.json({ id }))
			.mockResolvedValueOnce(Response.json(contradictory ? [makeLocation(), deleted] : [makeLocation()]));
		vi.stubGlobal('fetch', fetchMock);
		render(Toast);
		render(NamedLocationsPage);
		await fireEvent.click(await screen.findByTestId('nl-trash-toggle'));
		await fireEvent.click(screen.getByTestId('nl-restore-btn-1'));
		expect(await screen.findByText(/Could not verify the result/)).toBeVisible();
		expect(screen.queryByRole('link', { name: 'Restored Corporate HQ' })).toBeNull();
		expect(fetchMock).toHaveBeenCalledTimes(contradictory ? 3 : 2);
	});

	it('loads deleted locations on entry and reloads the active row after restore', async () => {
		const loc = makeLocation({ deleted_at: '2026-01-02T00:00:00Z' });
		const fetchMock = vi.fn<typeof fetch>()
			.mockResolvedValueOnce(Response.json([loc]))
			.mockResolvedValueOnce(Response.json({ id: 1 }))
			.mockResolvedValueOnce(Response.json([{ ...loc, deleted_at: null }]));
		vi.stubGlobal('fetch', fetchMock);
		render(NamedLocationsPage);
		await fireEvent.click(await screen.findByTestId('nl-trash-toggle'));
		expect(fetchMock.mock.calls[0][0]).toBe('/api/admin/conditional-access/named-locations?include_deleted=1');
		expect(screen.queryByTestId('nl-card-1')).toBeNull();
		await fireEvent.click(screen.getByTestId('nl-restore-btn-1'));
		expect(fetchMock.mock.calls[1][0]).toBe('/api/admin/conditional-access/named-locations/1/restore');
		expect(fetchMock.mock.calls[1][1]?.method).toBe('POST');
		expect((await screen.findByTestId('nl-card-1')).textContent).toContain('10.0.0.0/8');
		expect(screen.getByTestId('nl-trusted-badge-1')).toBeTruthy();
		expect(screen.getByRole('link', { name: 'Restored Corporate HQ' })).toHaveAttribute('href', '#location-1');
		expect(screen.queryByTestId('nl-trash-toggle')).toBeNull();
	});
});

describe('named-locations — i18n completeness', () => {
	const REQUIRED = [
		'admin.conditional_access.named_location.empty',
		'admin.conditional_access.named_location.empty_cta',
		'admin.conditional_access.named_location.load_error',
		'admin.conditional_access.named_location.bad_cidr',
		'admin.conditional_access.named_location.trusted_badge',
		'admin.conditional_access.named_location.delete_title',
		'admin.conditional_access.named_location.saved_toast',
		'admin.conditional_access.named_location.deleted_toast',
	];

	it('all required keys present in en.ts', () => {
		for (const k of REQUIRED) {
			expect(en[k as keyof typeof en], `missing en: ${k}`).toBeTruthy();
		}
	});

	it('all required keys present in zh.ts (real translations)', () => {
		for (const k of REQUIRED) {
			expect(zh[k as keyof typeof zh], `missing zh: ${k}`).toBeTruthy();
			const enVal = en[k as keyof typeof en] as string;
			const zhVal = zh[k as keyof typeof zh] as string;
			if (/[A-Za-z]{3,}/.test(enVal)) {
				expect(zhVal, `zh stub for ${k}`).not.toBe(enVal);
			}
		}
	});

	it('all required keys present in de.ts (real translations)', () => {
		for (const k of REQUIRED) {
			expect(de[k as keyof typeof de], `missing de: ${k}`).toBeTruthy();
			const enVal = en[k as keyof typeof en] as string;
			const deVal = de[k as keyof typeof de] as string;
			if (/[A-Za-z]{3,}/.test(enVal)) {
				expect(deVal, `de stub for ${k}`).not.toBe(enVal);
			}
		}
	});
});

describe('named-locations — a11y', () => {
	afterEach(() => vi.restoreAllMocks());

	it('source has @media (prefers-reduced-motion: reduce) and token-only styles', async () => {
		const { readFileSync } = await import('fs');
		const src = readFileSync(
			'src/routes/admin/(identity)/conditional-access/named-locations/+page.svelte',
			'utf-8'
		);
		expect(src).toContain('@media (prefers-reduced-motion: reduce)');
		const styleMatch = src.match(/<style>([\s\S]*?)<\/style>/);
		if (styleMatch) {
			expect(styleMatch[1]).not.toMatch(/#[0-9a-fA-F]{3,6}\b/);
		}
	});

	it('source has @media (pointer: coarse) with 44px touch targets', async () => {
		const { readFileSync } = await import('fs');
		const src = readFileSync(
			'src/routes/admin/(identity)/conditional-access/named-locations/+page.svelte',
			'utf-8'
		);
		expect(src).toContain('pointer: coarse');
		expect(src).toContain('44px');
	});
});
