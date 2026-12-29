import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores, mockSessionLoad } from '$lib/test-utils';
import { jmapSession } from '$lib/stores/session';
import { toasts, clearToasts } from '$lib/components/ui/toasts.svelte';

import SharingPage from './+page.svelte';
import SharingDefaultEditor from './SharingDefaultEditor.svelte';

const DEFAULTS = [
	{
		id: 11,
		resource: 'calendar',
		ownerScope: 'org',
		ownerRef: 1,
		ownerLabel: 'test.local',
		audience: 'everyone',
		audienceRef: 1,
		audienceLabel: 'test.local',
		level: 'freebusy',
		createdBy: 3,
		updatedAt: '2026-07-03 12:00:00'
	}
];

function setSharingPerms(perms = ['sharing.read', 'sharing.manage']) {
	jmapSession.set({
		accounts: { a1: { name: 'admin@test.local', isPrimary: true } },
		primaryAccounts: { 'urn:ietf:params:jmap:mail': 'a1' },
		capabilities: {
			'urn:ietf:params:jmap:core': {},
			'urn:setjoin:params:jmap:mail': {
				admin: { consoles: ['access'], permissions: perms }
			}
		}
	} as any);
}

function stubFetch(defaults: unknown[] = DEFAULTS, fixtures: { onDelete?: () => void; users?: unknown[]; oversight?: unknown; audit?: unknown[] } = {}) {
	const calls: { url: string; method: string }[] = [];
	vi.stubGlobal(
		'fetch',
		vi.fn((url: string, init?: RequestInit) => {
			const method = init?.method ?? 'GET';
			calls.push({ url, method });
			if (method === 'DELETE') fixtures.onDelete?.();
			if (url.includes('/api/admin/sharing/defaults') && method === 'GET') {
				return Promise.resolve({ ok: true, status: 200, json: async () => defaults, text: async () => '' });
			}
			if (url.includes('/api/admin/sharing/audit')) {
				return Promise.resolve({ ok: true, status: 200, json: async () => fixtures.audit ?? [], text: async () => '' });
			}
			if (url.includes('/api/admin/sharing/users/')) {
				return Promise.resolve({ ok: true, status: 200, json: async () => fixtures.oversight ?? {}, text: async () => '' });
			}
			if (url.includes('/api/admin/users')) {
				return Promise.resolve({ ok: true, status: 200, json: async () => fixtures.users ?? [], text: async () => '' });
			}
			if (url.includes('/api/admin/domains')) {
				return Promise.resolve({ ok: true, status: 200, json: async () => [{ id: 1, name: 'test.local' }], text: async () => '' });
			}
			if (url.includes('/api/admin/distribution-groups') || url.includes('/api/admin/departments/tree')) {
				return Promise.resolve({ ok: true, status: 200, json: async () => [], text: async () => '' });
			}
			return Promise.resolve({ ok: true, status: 204, json: async () => ({}), text: async () => '' });
		})
	);
	return calls;
}

describe('admin sharing console', () => {
	beforeEach(() => {
		resetStores();
		mockSessionLoad();
	});

	afterEach(() => {
		vi.unstubAllGlobals();
	});

	it('renders three tabs: defaults, per-user, audit', async () => {
		stubFetch();
		setSharingPerms();
		const { container } = await renderAsUser(SharingPage, {}, { isAdmin: true });
		await new Promise((r) => setTimeout(r, 30));
		expect(container.querySelectorAll('[role="tab"]').length).toBe(3);
	});

	it('lists sharing defaults with resolved labels + the precedence note', async () => {
		stubFetch();
		setSharingPerms();
		await renderAsUser(SharingPage, {}, { isAdmin: true });
		await waitFor(() => expect(screen.getByText(/Whole domain — test.local/)).toBeTruthy());
		expect(screen.getByText(/More specific rules override this/)).toBeTruthy();
	});

	it('withholds empty and writable defaults after a refused read and retries only the list', async () => {
		const wire = vi.fn<typeof fetch>()
			.mockResolvedValueOnce(Response.json({ status: 403, code: 'BZ002' }, { status: 403 }))
			.mockResolvedValueOnce(Response.json(DEFAULTS));
		vi.stubGlobal('fetch', wire);
		setSharingPerms();
		render(SharingPage);
		await screen.findByRole('alert');
		expect(screen.queryByText('No sharing defaults')).toBeNull();
		expect(screen.queryByText('Add default')).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByLabelText('Delete default')).toBeEnabled();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(wire.mock.calls.map(([url, init]) => [url, init?.method ?? 'GET'])).toEqual([
			['/api/admin/sharing/defaults', 'GET'], ['/api/admin/sharing/defaults', 'GET']
		]);
	});

	it('shows the §6-D empty state with a create CTA when no policies exist', async () => {
		stubFetch([]);
		// renderAsUser overwrites jmapSession, so grant the perms AFTER render.
		await renderAsUser(SharingPage, {}, { isAdmin: true });
		setSharingPerms();
		await waitFor(() => expect(screen.getByText('No sharing defaults')).toBeTruthy());
		await waitFor(() => expect(screen.getAllByText('Add default').length).toBeGreaterThan(0));
	});

	it('delete confirms with precedence/broaden warning, cancels cleanly, then fires DELETE and re-reads defaults', async () => {
		clearToasts();
		const rules = [...DEFAULTS];
		const calls = stubFetch(rules, { onDelete: () => rules.pop() });
		await renderAsUser(SharingPage, {}, { isAdmin: true });
		setSharingPerms();
		await waitFor(() => expect(screen.getByText(/Whole domain — test.local/)).toBeTruthy());
		await waitFor(() => expect(screen.getByLabelText('Delete default')).toBeTruthy());

		await fireEvent.click(screen.getByLabelText('Delete default'));
		expect(calls.some((c) => c.method === 'DELETE')).toBe(false);
		const dialog = await screen.findByRole('dialog', { name: 'Remove sharing rule' });
		expect(dialog.textContent).toContain('rule #11');
		expect(dialog.textContent).toContain('Same audience after removal — None');
		expect(dialog.textContent).toContain('may broaden access');

		await fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		expect(calls.some((c) => c.method === 'DELETE')).toBe(false);

		const getsBeforeConfirm = calls.filter((c) => c.method === 'GET' && c.url.includes('/api/admin/sharing/defaults')).length;
		await fireEvent.click(screen.getByLabelText('Delete default'));
		const confirmDialog = await screen.findByRole('dialog', { name: 'Remove sharing rule' });
		await fireEvent.click(confirmDialog.querySelector('.sj-btn--danger') as HTMLButtonElement);
		await waitFor(() => {
			expect(calls.some((c) => c.method === 'DELETE' && c.url.includes('/api/admin/sharing/defaults/11'))).toBe(true);
		});
		await waitFor(() => {
			expect(calls.filter((c) => c.method === 'GET' && c.url.includes('/api/admin/sharing/defaults')).length).toBeGreaterThan(getsBeforeConfirm);
		});
	});

	it('does not verify removal if the same rule returns on reread', async () => {
		clearToasts();
		stubFetch();
		await renderAsUser(SharingPage, {}, { isAdmin: true });
		setSharingPerms();
		await fireEvent.click(await screen.findByLabelText('Delete default'));
		await fireEvent.click(screen.getByRole('button', { name: 'Confirm removal' }));
		await waitFor(() => expect(toasts.some(item => item.message.includes('Could not verify removal'))).toBe(true));
	});

	it.each([{ level: 'read' }, { ownerRef: 43 }, { audienceRef: 2 }, { ownerScope: 'org' }])(
		'blocks removal when oversight returns the same ID with changed fields %o', async change => {
			const row = { ...DEFAULTS[0], ownerScope: 'user', ownerRef: 42 };
			const calls = stubFetch([row], { oversight: { userId: 42, defaults: [{ ...row, ...change }] } });
			await renderAsUser(SharingPage, {}, { isAdmin: true });
			setSharingPerms();
			await fireEvent.click(await screen.findByLabelText('Delete default'));
			await screen.findByText(/The rule changed or disappeared/);
			expect(screen.getByRole('button', { name: 'Confirm removal' })).toBeDisabled();
			expect(calls.some(call => call.method === 'DELETE')).toBe(false);
		}
	);

	it('does not send a deletion when its recheck finishes after leaving the page', async () => {
		const recheck = Promise.withResolvers<Response>();
		const wire = vi.fn<typeof fetch>()
			.mockResolvedValueOnce(Response.json(DEFAULTS))
			.mockReturnValueOnce(recheck.promise)
			.mockResolvedValue(new Response(null, { status: 204 }));
		vi.stubGlobal('fetch', wire);
		setSharingPerms();
		const page = render(SharingPage);
		await fireEvent.click(await screen.findByLabelText('Delete default'));
		await fireEvent.click(screen.getByRole('button', { name: 'Confirm removal' }));
		await waitFor(() => expect(wire).toHaveBeenCalledTimes(2));
		page.unmount();
		recheck.resolve(Response.json(DEFAULTS));
		await new Promise<void>(resolve => setTimeout(resolve, 0));
		expect(wire.mock.calls.map(([, init]) => init?.method ?? 'GET')).toEqual(['GET', 'GET']);
	});

	it('rechecks the reviewed level on confirmation', async () => {
		const rules = [...DEFAULTS];
		const calls = stubFetch(rules);
		await renderAsUser(SharingPage, {}, { isAdmin: true });
		setSharingPerms();
		await fireEvent.click(await screen.findByLabelText('Delete default'));
		rules[0] = { ...rules[0], level: 'read' };
		await fireEvent.click(screen.getByRole('button', { name: 'Confirm removal' }));
		await screen.findByText(/The rule changed or disappeared/);
		expect(calls.some(call => call.method === 'DELETE')).toBe(false);
	});

	it('blocks removal until a broader fallback is displayed and confirmed again', async () => {
		const row = { ...DEFAULTS[0], id: 12, ownerScope: 'user', ownerRef: 42, level: 'none' };
		const rules = [row];
		const oversight = { userId: 42, email: 'alice@test.local', defaults: [row, DEFAULTS[0]] };
		const calls = stubFetch(rules, {
			oversight,
			onDelete: () => {
				rules.pop();
				oversight.defaults.shift();
			},
		});
		await renderAsUser(SharingPage, {}, { isAdmin: true });
		setSharingPerms();
		await fireEvent.click(await screen.findByLabelText('Delete default'));
		await screen.findByText(/Same audience after removal .*Free-busy/);

		oversight.defaults[1] = { ...DEFAULTS[0], level: 'read' };
		await fireEvent.click(screen.getByRole('button', { name: 'Confirm removal' }));
		expect(await screen.findByRole('alert')).toHaveTextContent(/Free-busy to .*Full detail.*confirm again/);
		expect(screen.getByText(/Same audience after removal .*Full detail/)).toBeInTheDocument();
		expect(calls.some(call => call.method === 'DELETE')).toBe(false);

		await fireEvent.click(screen.getByRole('button', { name: 'Confirm removal' }));
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		expect(calls.filter(call => call.method === 'DELETE')).toEqual([
			{ method: 'DELETE', url: expect.stringContaining('/api/admin/sharing/defaults/12') },
		]);
	});

	it('warns when deleting a user none override may broaden access and re-reads oversight', async () => {
		const userOverride = {
			...DEFAULTS[0],
			id: 12,
			ownerScope: 'user',
			ownerRef: 42,
			ownerLabel: 'alice@test.local',
			level: 'none'
		};
		clearToasts();
		const rules = [DEFAULTS[0], userOverride];
		const calls = stubFetch(rules, {
			onDelete: () => rules.splice(0, 2, { ...DEFAULTS[0], level: 'read' }),
			users: [{ id: 42, email: 'alice@test.local', displayName: 'Alice' }],
			oversight: {
				userId: 42,
				email: 'alice@test.local',
				displayName: 'Alice',
				defaults: rules,
				calendarGrants: [],
				delegates: []
			}
		});
		await renderAsUser(SharingPage, {}, { isAdmin: true });
		setSharingPerms();
		await fireEvent.click(screen.getByRole('tab', { name: 'Per-user' }));
		await fireEvent.input(screen.getByLabelText('Find a user'), { target: { value: 'alice' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Search' }));
		await fireEvent.click(await screen.findByRole('button', { name: /alice@test\.local/ }));
		await waitFor(() => expect(screen.getByLabelText('Delete default')).toBeTruthy());

		await fireEvent.click(screen.getByLabelText('Delete default'));
		const dialog = await screen.findByRole('dialog', { name: 'Remove sharing rule' });
		expect(dialog.textContent).toContain('may broaden access');
		expect(dialog.textContent).toContain('alice@test.local');
		expect(dialog.textContent).toContain('Same audience after removal — Whole domain');
		expect(dialog.textContent).toContain('Free-busy');
		const oversightGetsBefore = calls.filter((c) => c.url.includes('/api/admin/sharing/users/42')).length;
		await fireEvent.click(dialog.querySelector('.sj-btn--danger') as HTMLButtonElement);
		await waitFor(() => expect(calls.some((c) => c.method === 'DELETE' && c.url.includes('/api/admin/sharing/defaults/12'))).toBe(true));
		await waitFor(() => expect(calls.filter((c) => c.url.includes('/api/admin/sharing/users/42')).length).toBeGreaterThan(oversightGetsBefore));
		await waitFor(() => expect(toasts.some(item => item.variant === 'danger' && /fallback .*changed from .*Free-busy to .*Full detail/.test(item.message))).toBe(true));
	});

	it('shows honest reread-failed toast when post-delete defaults reread fails', async () => {
		clearToasts();
		stubFetch();
		const baseFetch = fetch;
		vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = typeof input === 'string' ? input : input.toString();
			const method = init?.method?.toUpperCase() ?? 'GET';
			if (url.includes('/api/admin/sharing/defaults/11') && method === 'DELETE') {
				return new Response(null, { status: 204 });
			}
			return baseFetch(input, init);
		}));
		await renderAsUser(SharingPage, {}, { isAdmin: true });
		setSharingPerms();
		await waitFor(() => expect(screen.getByLabelText('Delete default')).toBeTruthy());
		let deleted = false;
		const prevFetch = fetch;
		vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = typeof input === 'string' ? input : input.toString();
			const method = init?.method?.toUpperCase() ?? 'GET';
			if (method === 'DELETE') deleted = true;
			if (deleted && url.endsWith('/api/admin/sharing/defaults') && method === 'GET') {
				return new Response('boom', { status: 500 });
			}
			return prevFetch(input, init);
		}));
		await fireEvent.click(screen.getByLabelText('Delete default'));
		const dialog = await screen.findByRole('dialog', { name: 'Remove sharing rule' });
		await fireEvent.click(dialog.querySelector('.sj-btn--danger') as HTMLButtonElement);
		await waitFor(() =>
			expect(toasts.some((item) => item.message.includes('refreshing the authoritative list failed'))).toBe(true)
		);
		expect(await screen.findByRole('button', { name: 'Retry' })).toBeEnabled();
		expect(screen.queryByLabelText('Delete default')).toBeNull();
		expect(screen.queryByText('No sharing defaults')).toBeNull();
		await fireEvent.click(screen.getByRole('tab', { name: 'Per-user' }));
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.queryByRole('button', { name: 'Retry' })).toBeNull();
	});

	it('shows unknown-outcome error when DELETE default returns 504', async () => {
		stubFetch();
		const baseFetch = fetch;
		vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = typeof input === 'string' ? input : input.toString();
			const method = init?.method?.toUpperCase() ?? 'GET';
			if (url.includes('/api/admin/sharing/defaults/11') && method === 'DELETE') {
				return new Response('gateway timeout', { status: 504 });
			}
			return baseFetch(input, init);
		}));
		await renderAsUser(SharingPage, {}, { isAdmin: true });
		setSharingPerms();
		await waitFor(() => expect(screen.getByLabelText('Delete default')).toBeTruthy());
		await fireEvent.click(screen.getByLabelText('Delete default'));
		const dialog = await screen.findByRole('dialog', { name: 'Remove sharing rule' });
		await fireEvent.click(dialog.querySelector('.sj-btn--danger') as HTMLButtonElement);
		expect(await screen.findByText(/timed out/i)).toBeTruthy();
	});

	it.each(['Add default', 'Delete default'])('retires %s when sharing access becomes read-only', async action => {
		const calls = stubFetch();
		setSharingPerms();
		render(SharingPage);
		await fireEvent.click(await screen.findByRole('button', { name: action }));
		expect(screen.getByRole('dialog')).toBeVisible();

		setSharingPerms(['sharing.read']);
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		expect(screen.getByText(/Whole domain — test.local/)).toBeVisible();
		expect(screen.queryByRole('button', { name: action })).toBeNull();
		setSharingPerms();
		expect(await screen.findByRole('button', { name: action })).toBeEnabled();
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(calls.filter(call => call.method !== 'GET')).toEqual([]);
	});

	it('hides the manage affordances for a read-only (sharing.read) admin', async () => {
		stubFetch();
		setSharingPerms(['sharing.read']);
		await renderAsUser(SharingPage, {}, { isAdmin: true });
		await waitFor(() => expect(screen.getByText(/Whole domain — test.local/)).toBeTruthy());
		expect(screen.queryByText('Add default')).toBeNull();
		expect(screen.queryByLabelText('Delete default')).toBeNull();
	});

	it('searches per-user oversight and renders effective grants and delegates', async () => {
		stubFetch(DEFAULTS, {
			users: [{ id: 42, email: 'alice@test.local', displayName: 'Alice' }],
			oversight: {
				userId: 42, email: 'alice@test.local', displayName: 'Alice',
				defaults: [{ ...DEFAULTS[0], id: 12, ownerScope: 'user', ownerLabel: 'alice@test.local' }],
				calendarGrants: [{ calendarId: 'cal-1', calendarName: 'Team', userEmail: 'bob@test.local', level: 'read' }],
				delegates: [{ userId: 8, email: 'delegate@test.local', permission: 'read' }],
			},
		});
		await renderAsUser(SharingPage, {}, { isAdmin: true }); setSharingPerms();
		await fireEvent.click(screen.getByRole('tab', { name: 'Per-user' }));
		await fireEvent.input(screen.getByLabelText('Find a user'), { target: { value: 'alice' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Search' }));
		await waitFor(() => expect(screen.getByRole('button', { name: /alice@test\.local/ })).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: /alice@test\.local/ }));
		await waitFor(() => expect(screen.getByText(/bob@test\.local/)).toBeInTheDocument());
		expect(screen.getByText(/delegate@test\.local/)).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Set user default' })).toBeInTheDocument();
	});

	it('filters and renders sharing audit evidence after explicit email selection', async () => {
		const calls = stubFetch(DEFAULTS, {
			users: [{ id: 42, email: 'alice@test.local', displayName: 'Alice' }],
			audit: [{ id: 91, occurredAt: '2026-07-03 12:34:00', userEmail: 'admin@test.local', action: 'sharing_default.created', targetType: 'user', targetId: '42' }],
		});
		await renderAsUser(SharingPage, {}, { isAdmin: true }); setSharingPerms();
		await fireEvent.click(screen.getByRole('tab', { name: 'Audit' }));
		await fireEvent.input(screen.getByLabelText('Filter by user'), { target: { value: 'alice' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Apply' }));
		await fireEvent.click(await screen.findByRole('button', { name: /alice@test\.local/ }));
		await waitFor(() => expect(screen.getByText('sharing_default.created')).toBeInTheDocument());
		expect(screen.getByText('admin@test.local')).toBeInTheDocument();
		expect(screen.getByText(/user 42/)).toBeInTheDocument();
		expect(calls.some((c) => c.url.includes('/api/admin/sharing/audit') && c.url.includes('user_id=42'))).toBe(true);
	});

	it('selects same-name audit users by email, switches without mixing, and removes the identity filter', async () => {
		const users = [
			{ id: 7101, email: 'alex.one@example.test', displayName: 'Alex Same' },
			{ id: 7102, email: 'alex.two@example.test', displayName: 'Alex Same' }
		];
		const calls: { url: string; method: string }[] = [];
		vi.stubGlobal(
			'fetch',
			vi.fn((url: string, init?: RequestInit) => {
				calls.push({ url, method: init?.method ?? 'GET' });
				const ok = (body: unknown) => Promise.resolve({ ok: true, status: 200, json: async () => body, text: async () => '' });
				if (url.includes('/api/admin/sharing/defaults')) return ok(DEFAULTS);
				if (url.includes('/api/admin/users')) return ok(users);
				if (url.includes('/api/admin/sharing/audit')) {
					if (url.includes('7101')) return ok([{ id: 9101, occurredAt: '2026-07-03 12:34:00', userEmail: 'alex.one@example.test', action: 'sharing_default.created', targetType: 'user', targetId: 7101, userId: 7101 }]);
					if (url.includes('7102')) return ok([{ id: 9102, occurredAt: '2026-07-03 12:35:00', userEmail: 'alex.two@example.test', action: 'sharing_default.created', targetType: 'user', targetId: 7102, userId: 7102 }]);
					return ok([]);
				}
				return ok([]);
			})
		);
		await renderAsUser(SharingPage, {}, { isAdmin: true });
		setSharingPerms();
		await fireEvent.click(screen.getByRole('tab', { name: 'Audit' }));
		const filter = screen.getByLabelText('Filter by user');
		await fireEvent.input(filter, { target: { value: 'Alex Same' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Apply' }));

		const first = await screen.findByRole('button', { name: /alex\.one@example\.test/ });
		const second = await screen.findByRole('button', { name: /alex\.two@example\.test/ });
		expect(first).toBeInTheDocument();
		expect(second).toBeInTheDocument();
		expect(calls.some((c) => c.url.includes('user_id='))).toBe(false);

		await fireEvent.click(first);
		await waitFor(() => expect(screen.getByText(/user 7101/)).toBeInTheDocument());
		expect(screen.queryByText(/user 7102/)).toBeNull();
		await screen.findByRole('button', { name: /clear identity filter/i });

		await fireEvent.input(filter, { target: { value: 'Alex Same' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Apply' }));
		await fireEvent.click(await screen.findByRole('button', { name: /alex\.two@example\.test/ }));
		await waitFor(() => expect(screen.getByText(/user 7102/)).toBeInTheDocument());
		expect(screen.queryByText(/user 7101/)).toBeNull();

		expect(calls.filter((c) => c.url.includes('user_id=')).map((c) => new URL(c.url, location.origin).searchParams.get('user_id'))).toEqual(['7101', '7102']);
		await fireEvent.click(await screen.findByRole('button', { name: /clear identity filter/i }));
		await waitFor(() => expect(screen.queryByText(/user 7102/)).toBeNull());
	});

	it('drops an older audit user search after the filter is cleared', async () => {
		let userSearches = 0;
		const oldSearch = Promise.withResolvers<unknown[]>();
		const calls: { url: string; method: string }[] = [];
		vi.stubGlobal(
			'fetch',
			vi.fn((url: string, init?: RequestInit) => {
				calls.push({ url, method: init?.method ?? 'GET' });
				const ok = (body: unknown) => Promise.resolve({ ok: true, status: 200, json: async () => body, text: async () => '' });
				if (url.includes('/api/admin/sharing/defaults')) return ok(DEFAULTS);
				if (url.includes('/api/admin/users')) {
					userSearches += 1;
					if (userSearches === 1) return oldSearch.promise.then(ok);
					return ok([{ id: 7103, email: 'alex.current@example.test', displayName: 'Alex Same' }]);
				}
				return ok([]);
			})
		);
		await renderAsUser(SharingPage, {}, { isAdmin: true });
		setSharingPerms();
		await fireEvent.click(screen.getByRole('tab', { name: 'Audit' }));
		const filter = screen.getByLabelText('Filter by user');
		await fireEvent.input(filter, { target: { value: 'Alex Same' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Apply' }));
		await waitFor(() => expect(userSearches).toBe(1));

		await fireEvent.input(filter, { target: { value: '' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Apply' }));
		oldSearch.resolve([{ id: 7101, email: 'alex.old@example.test', displayName: 'Alex Same' }]);

		await fireEvent.input(filter, { target: { value: 'Alex Same' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Apply' }));
		await waitFor(() => expect(screen.getByRole('button', { name: /alex\.current@example\.test/ })).toBeInTheDocument());
		expect(screen.queryByRole('button', { name: /alex\.old@example\.test/ })).toBeNull();
		expect(calls.some((c) => c.url.includes('/api/admin/sharing/audit') && c.url.includes('7101'))).toBe(false);
	});

	it('distinguishes not searched, no matching user, no audit for user, and query error states', async () => {
		const calls: { url: string }[] = [];
		let failAudit = false;
		vi.stubGlobal(
			'fetch',
			vi.fn((url: string) => {
				calls.push({ url });
				const ok = (body: unknown) => Promise.resolve({ ok: true, status: 200, json: async () => body, text: async () => '' });
				if (url.includes('/api/admin/sharing/defaults')) return ok(DEFAULTS);
				if (url.includes('/api/admin/users')) {
					if (url.includes('missing')) return ok([]);
					return ok([{ id: 7109, email: 'nobody@example.test', displayName: 'Nobody' }]);
				}
				if (url.includes('/api/admin/sharing/audit')) {
					if (failAudit) return Promise.resolve({ ok: false, status: 500, json: async () => ({ detail: 'audit boom' }), text: async () => 'audit boom' });
					return ok([]);
				}
				return ok([]);
			})
		);
		await renderAsUser(SharingPage, {}, { isAdmin: true });
		setSharingPerms();
		await fireEvent.click(screen.getByRole('tab', { name: 'Audit' }));
		await waitFor(() => expect(screen.getByText(/Scope: all users/)).toBeInTheDocument());
		expect(screen.getByText(/Showing all sharing changes/)).toBeInTheDocument();

		const filter = screen.getByLabelText('Filter by user') as HTMLInputElement;
		await fireEvent.input(filter, { target: { value: 'missing' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Apply' }));
		await waitFor(() => expect(screen.getByText(/No matching user found for "missing"/)).toBeInTheDocument());
		expect(filter.value).toBe('missing');

		await fireEvent.input(filter, { target: { value: 'nobody' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Apply' }));
		await fireEvent.click(await screen.findByRole('button', { name: /nobody@example\.test/ }));
		await waitFor(() => expect(screen.getByText(/No sharing changes recorded for nobody@example\.test/)).toBeInTheDocument());

		failAudit = true;
		await fireEvent.click(screen.getByRole('button', { name: /clear identity filter/i }));
		await waitFor(() => expect(screen.getByRole('alert')).toBeInTheDocument());
		expect(screen.queryByText(/No sharing changes recorded/)).toBeNull();
	});
});

describe('SharingDefaultEditor', () => {
	beforeEach(() => {
		resetStores();
		mockSessionLoad();
	});
	afterEach(() => vi.unstubAllGlobals());

	it('renders the precedence note, the level radiogroup, and validates incompleteness in-dialog', async () => {
		stubFetch();
		const onSubmit = vi.fn(async () => {});
		render(SharingDefaultEditor, { open: true, onSubmit, oncancel: () => {} });
		await new Promise((r) => setTimeout(r, 30));

		expect(screen.getByText(/More specific rules override this/)).toBeTruthy();
		expect(screen.getByRole('radiogroup', { name: 'Visibility level' })).toBeTruthy();

		// nothing picked → in-dialog validation error, no submit
		await fireEvent.click(screen.getByText('Save').closest('button')!);
		await waitFor(() => expect(screen.getByRole('alert')).toBeTruthy());
		expect(onSubmit).not.toHaveBeenCalled();
	});

	it('submits the picked org default', async () => {
		stubFetch();
		const onSubmit = vi.fn(async () => {});
		render(SharingDefaultEditor, { open: true, onSubmit, oncancel: () => {} });
		// wait for the domain options to actually load (label renders before the fetch lands)
		await waitFor(() =>
			expect((screen.getByLabelText('Domain') as HTMLSelectElement).options.length).toBeGreaterThan(1)
		);

		await fireEvent.change(screen.getByLabelText('Domain'), { target: { value: '1' } });
		await fireEvent.change(screen.getByLabelText('Audience domain'), { target: { value: '1' } });
		await fireEvent.click(screen.getByRole('radio', { name: 'Free-busy' }));
		await fireEvent.click(screen.getByText('Save').closest('button')!);

		await waitFor(() => {
			expect(onSubmit).toHaveBeenCalledWith({
				ownerScope: 'org',
				ownerRef: 1,
				audience: 'everyone',
				audienceRef: 1,
				level: 'freebusy'
			});
		});
	});
});
