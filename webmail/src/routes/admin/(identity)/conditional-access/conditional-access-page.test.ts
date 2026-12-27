import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores } from '$lib/test-utils';

const api = vi.hoisted(() => ({ fetch: vi.fn() }));
vi.mock('$lib/admin/client', () => ({ adminFetch: api.fetch }));

import Page from './+page.svelte';

const policies = [
	{
		id: 21, priority: 10, name: 'Block risky', description: 'Risk gate', state: 'report_only',
		scope_type: 'user', scope_target: '42', action: 'block', exclude_users: [], exclude_groups: [],
		conditions: { risk: 'high' }, actions: { operator: 'all', grants: [{ type: 'block' }] },
		created_at: '2026-01-01', updated_at: '2026-07-23', deleted_at: null,
	},
	{
		id: 22, priority: 20, name: 'Notify guests', description: '', state: 'off',
		scope_type: 'guests', scope_target: '', action: 'notify', exclude_users: [7], exclude_groups: [8],
		conditions: {}, actions: { operator: 'one', grants: [{ type: 'notify' }, { type: 'require_acr', acr: 'mfa' }] },
		created_at: '2026-01-02', updated_at: '2026-07-22', deleted_at: null,
	},
];

function response(data: unknown = {}, ok = true, status = ok ? 200 : 500) {
	return { ok, status, json: vi.fn().mockResolvedValue(data) };
}

async function renderPage() {
	await renderAsUser(Page, {}, { isAdmin: true }, {
		capabilities: { 'urn:setjoin:params:jmap:mail': { admin: { permissions: ['access.policy_write'] } } },
	});
	await waitFor(() => expect(screen.queryByLabelText('Loading policies…')).not.toBeInTheDocument());
}

describe('conditional access policy page', () => {
	let listedPolicies: unknown[];

	beforeEach(() => {
		resetStores();
		vi.clearAllMocks();
		listedPolicies = policies;
		let restored = false;
		api.fetch.mockImplementation(async (path: string, init?: RequestInit) => {
			if (path === '/admin/conditional-access/policies' && !init) return response(listedPolicies);
			if (path === '/admin/conditional-access/policies?include_deleted=1') return response(restored ? policies : [
				policies[1], { ...policies[0], name: 'Deleted guest rule', deleted_at: '2026-07-23' },
			]);
			if (path === '/admin/conditional-access/policies' && init?.method === 'POST') {
				return response({ ...policies[0], id: 30, name: 'New CA policy', state: 'off' });
			}
			if (path === '/admin/conditional-access/policies/21' && init?.method === 'PUT') {
				return response({ ...policies[0], name: 'Risk policy updated', state: 'report_only' });
			}
			if (path === '/admin/conditional-access/policies/21/restore') {
				restored = true;
				return new Response(null, { status: 204 });
			}
			// The editor mounts ImpactCard with fetchData — model the impact read
			// endpoint (no-data summary) so the card renders its NO-DATA state
			// instead of an error alert.
			if (path.startsWith('/admin/conditional-access/policies/21/impact')) {
				return response({ window: '7d', window_has_data: false, matched: 0, would_block: 0, would_step_up: 0, distinct_users: 0, would_block_admins: 0 });
			}
			return response({});
		});
	});
	afterEach(() => {
		window.history.replaceState({}, '', '/');
		resetStores();
	});

	it('opens a disabled coverage draft with the exact client condition and no writes', async () => {
		window.history.replaceState({}, '', '?new=1&gap_kind=client_type&gap_value=imap');
		await renderPage();
		const dialog = within(await screen.findByRole('dialog'));
		expect(dialog.getByText(/Coverage gap: imap/)).toBeVisible();
		expect(dialog.getByLabelText('Scope')).toHaveValue('global');
		expect(dialog.getByRole('option', { name: 'Off', selected: true })).toBeTruthy();
		expect(JSON.parse((dialog.getByLabelText('Conditions') as HTMLTextAreaElement).value)).toEqual({ client_type: 'imap' });
		expect(api.fetch.mock.calls.some(([, init]) => init?.method === 'POST')).toBe(false);
	});

	it.each(policies)('opens the exact linked policy $id', async (policy) => {
		window.history.replaceState({}, '', '?edit=' + policy.id);
		await renderPage();
		expect(within(await screen.findByRole('dialog')).getByDisplayValue(policy.name)).toBeVisible();
	});

	it('links back to coverage for a missing target', async () => {
		window.history.replaceState({}, '', '?edit=999');
		await renderPage();
		expect(within(await screen.findByRole('alert')).getByRole('link')).toHaveAttribute('href', '/admin/conditional-access/coverage');
		expect(screen.queryByRole('dialog')).toBeNull();
	});

	it('renders policy states, navigation tiles, and reorders the list', async () => {
		await renderPage();
		expect(screen.getByRole('heading', { name: 'Conditional access policies' })).toBeInTheDocument();
		expect(screen.getByRole('link', { name: /Gaps/ })).toHaveAttribute('href', '/admin/conditional-access/coverage');
		expect(screen.getByText('Report-only')).toBeInTheDocument();
		expect(screen.getByText('Off')).toBeInTheDocument();
		expect(screen.getByText('user:42')).toBeInTheDocument();

		await fireEvent.click(screen.getAllByRole('button', { name: 'Down' })[0]);
		await waitFor(() => expect(api.fetch).toHaveBeenCalledWith('/admin/conditional-access/policies/reorder', {
			method: 'POST', body: JSON.stringify([22, 21])
		}));
	});

	it('validates JSON and creates a multi-control global policy', async () => {
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'Add a policy' }));
		const dialog = screen.getByRole('dialog', { name: 'New policy' });
		await fireEvent.input(within(dialog).getByLabelText('Conditions'), { target: { value: '{bad' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
		expect(within(dialog).getByRole('alert')).toHaveTextContent(/Invalid/);

		expect(within(dialog).getByLabelText('Conditions')).toHaveValue('{bad');
		await fireEvent.input(within(dialog).getByPlaceholderText('Block external IPs'), { target: { value: 'New CA policy' } });
		await fireEvent.input(within(dialog).getByLabelText('Conditions'), { target: { value: '{"country_in":["CN"]}' } });
		await fireEvent.change(within(dialog).getByLabelText('Scope'), { target: { value: 'global' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Add control' }));
		const controls = within(dialog).getAllByLabelText('Control type');
		await fireEvent.change(controls[0], { target: { value: 'allow' } });
		await fireEvent.change(controls[1], { target: { value: 'step_up' } });
		await fireEvent.change(within(dialog).getAllByRole('combobox')[2], { target: { value: 'one' } });
		await fireEvent.click(within(dialog).getAllByRole('button', { name: 'Remove control' })[0]);
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
		await waitFor(() => expect(api.fetch).toHaveBeenCalledWith('/admin/conditional-access/policies', expect.objectContaining({
			method: 'POST', allowStatuses: [400, 409], body: expect.stringContaining('"scope_type":"global"')
		})));
	});

	it.each([
		{ action: 'require_acr', params: { acr: 'mfa' } },
		{ action: 'step_up', params: { methods: ['totp', 'webauthn'] } },
		{ action: 'require_terms', params: { tou_id: 17 } },
	])('preserves legacy $action parameters on save', async ({ action, params }) => {
		const name = `Legacy ${action}`;
		listedPolicies = [{ ...policies[0], name, action, actions: { action, ...params } }];
		await renderPage();
		await fireEvent.click(await screen.findByRole('button', { name }));
		await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Save' }));
		const update = api.fetch.mock.calls.find(([, init]) => init?.method === 'PUT');
		expect(update?.[0]).toBe('/admin/conditional-access/policies/21');
		const body = JSON.parse(String(update?.[1]?.body));
		expect(body.action).toBe(action);
		expect(body.actions).toEqual({
			operator: 'all', grants: [{ type: action, ...params }],
		});
	});

	it('edits an existing policy and surfaces an exact backend save hint', async () => {
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'Block risky' }));
		const dialog = screen.getByRole('dialog', { name: 'Edit policy' });
		expect(within(dialog).getByPlaceholderText('Block external IPs')).toHaveValue('Block risky');
		await fireEvent.input(within(dialog).getByPlaceholderText('Block external IPs'), { target: { value: 'Risk policy updated' } });

		api.fetch.mockResolvedValueOnce(response({ detail: 'time_of_day.start must use HH:MM' }, false, 400));
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
		expect(await within(dialog).findByRole('alert')).toHaveTextContent('time_of_day.start must use HH:MM');
		expect(within(dialog).getByDisplayValue('Risk policy updated')).toBeVisible();

		api.fetch.mockResolvedValueOnce(response({ hint: 'would lock out all break-glass admins' }, false, 409));
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
		expect(await within(dialog).findByRole('alert')).toHaveTextContent(/lock out/i);

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
		await waitFor(() => expect(api.fetch).toHaveBeenCalledWith('/admin/conditional-access/policies/21', expect.objectContaining({ method: 'PUT' })));
	});

	it('soft-deletes, loads trash, and restores a policy', async () => {
		await renderPage();
		await fireEvent.click(screen.getAllByRole('button', { name: 'Delete' })[0]);
		await waitFor(() => expect(api.fetch).toHaveBeenCalledWith('/admin/conditional-access/policies/21', { method: 'DELETE' }));
		const trash = screen.getByTestId('trash-section');
		await fireEvent.click(within(trash).getByText('Deleted policies'));
		await waitFor(() => expect(screen.getByText('Deleted guest rule')).toBeInTheDocument());
		await fireEvent.click(screen.getByTestId('trash-restore-btn'));
		await waitFor(() => expect(api.fetch).toHaveBeenCalledWith('/admin/conditional-access/policies/21/restore', { method: 'POST' }));
		expect(await screen.findByText('Restored Block risky · Report-only')).toBeVisible();
		expect(screen.queryByTestId('trash-row')).toBeNull();
	});

	it.each(['restore', 'readback'])('withholds confirmation for HTTP 202 on %s', async (stage) => {
		await renderPage();
		await fireEvent.click(within(screen.getByTestId('trash-section')).getByText('Deleted policies'));
		const restore = await screen.findByTestId('trash-restore-btn');
		if (stage === 'restore') {
			api.fetch.mockResolvedValueOnce(response({}, true, 202));
		} else {
			api.fetch.mockResolvedValueOnce(new Response(null, { status: 204 }))
				.mockResolvedValueOnce(response(policies, true, 202));
		}
		await fireEvent.click(restore);
		expect(await screen.findByText(/Could not verify the result/)).toBeVisible();
		if (stage === 'restore') {
			expect(api.fetch).toHaveBeenLastCalledWith('/admin/conditional-access/policies/21/restore', { method: 'POST' });
		}
		expect(screen.queryByText(/Restored Block risky/)).toBeNull();
	});

	it('withholds restoration when the policy is both active and deleted', async () => {
		await renderPage();
		await fireEvent.click(within(screen.getByTestId('trash-section')).getByText('Deleted policies'));
		const restore = await screen.findByTestId('trash-restore-btn');
		api.fetch.mockResolvedValueOnce(new Response(null, { status: 204 }))
			.mockResolvedValueOnce(response([...policies, { ...policies[0], deleted_at: '2026-07-23' }]));
		await fireEvent.click(restore);
		expect(await screen.findByText(/Could not verify the result/)).toBeVisible();
		expect(screen.queryByText(/Restored Block risky/)).toBeNull();
	});

	it('fails visibly on initial load and recovers through retry', async () => {
		let listFailed = false;
		api.fetch.mockImplementation(async (path: string) => {
			if (path === '/admin/conditional-access/policies' && !listFailed) {
				listFailed = true;
				throw new Error('CA unavailable');
			}
			if (path === '/admin/conditional-access/policies') return response(policies);
			return response({});
		});
		await renderPage();
		expect(screen.getByTestId('list-error')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		await waitFor(() => expect(screen.getByText('Block risky')).toBeInTheDocument());
	});
});
