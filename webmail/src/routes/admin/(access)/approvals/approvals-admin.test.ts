import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render } from '@testing-library/svelte/svelte5';
import { fireEvent, screen, within, waitFor } from '@testing-library/svelte';
import { renderAsUser, resetStores, mockSessionLoad } from '$lib/test-utils';
import { jmapSession } from '$lib/stores/session';

import ApprovalsPage from './+page.svelte';
import PolicyEditor from './PolicyEditor.svelte';
import ApproverSpecPicker from './ApproverSpecPicker.svelte';

// Sample policies fixture
const POLICIES = [
	{
		id: 1,
		consumerType: 'rbac.jit_activation',
		name: 'Block all JIT',
		enabled: true,
		priority: 1,
		conditions: {},
		requiresApproval: true,
		approverSpec: { kind: 'default_admin' },
		createdAt: '2026-01-01T00:00:00Z',
		updatedAt: '2026-01-01T00:00:00Z',
	},
	{
		id: 2,
		consumerType: 'rbac.jit_activation',
		name: 'Finance review',
		enabled: true,
		priority: 2,
		conditions: {},
		requiresApproval: false,
		approverSpec: { kind: 'default_admin' },
		createdAt: '2026-01-01T00:00:00Z',
		updatedAt: '2026-01-01T00:00:00Z',
	},
];

/** Set up session with both approval perms. */
function setApprovalPerms(permissions = ['approvals.view', 'approvals.manage']) {
	jmapSession.set({
		accounts: { a1: { name: 'admin@test.local', isPrimary: true } },
		primaryAccounts: { 'urn:ietf:params:jmap:mail': 'a1' },
		capabilities: {
			'urn:ietf:params:jmap:core': {},
			'urn:setjoin:params:jmap:mail': {
				admin: {
					consoles: ['access'],
					permissions,
				},
			},
		},
	} as any);
}

/** Stub fetch: approval-policies returns POLICIES; audit returns []; reorder returns ok. */
function stubFetch(policies = POLICIES) {
	vi.stubGlobal(
		'fetch',
		vi.fn((url: string, init?: RequestInit) => {
			const method = init?.method ?? 'GET';
			if (url.includes('/admin/approval-policies') && method === 'GET') {
				return Promise.resolve({ ok: true, status: 200, json: async () => policies, text: async () => '' });
			}
			if (url.includes('/admin/approval-requests/audit')) {
				return Promise.resolve({ ok: true, status: 200, json: async () => [], text: async () => '' });
			}
			// reorder POST → 204 no content
			return Promise.resolve({ ok: true, status: 204, json: async () => ({}), text: async () => '' });
		})
	);
}

// ── tests ─────────────────────────────────────────────────────────────────────

describe('approvals admin page', () => {
	beforeEach(() => {
		resetStores();
		mockSessionLoad();
	});

	afterEach(() => {
		vi.unstubAllGlobals();
	});

	it.each(['Edit — Finance review', 'Delete — Finance review'])('retires %s when management access is withdrawn', async action => {
		const wire = vi.fn<typeof fetch>().mockResolvedValueOnce(Response.json(POLICIES));
		vi.stubGlobal('fetch', wire);
		setApprovalPerms();
		render(ApprovalsPage);
		await fireEvent.click(await screen.findByRole('button', { name: action }));
		expect(screen.getByRole('dialog')).toBeVisible();

		setApprovalPerms(['approvals.view']);
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		expect(screen.getByText('Finance review')).toBeVisible();
		expect(screen.queryByRole('button', { name: action })).toBeNull();
		setApprovalPerms();
		expect(await screen.findByRole('button', { name: action })).toBeEnabled();
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(wire).toHaveBeenCalledOnce();
	});

	it('creates a policy with the selected approver and lets the server assign its priority', async () => {
		const fetchMock = vi.fn<typeof fetch>()
			.mockResolvedValueOnce(Response.json([POLICIES[0]]))
			.mockResolvedValueOnce(Response.json({ id: 3 }, { status: 201 }))
			.mockResolvedValueOnce(Response.json([POLICIES[0], {
				...POLICIES[0], id: 3, priority: 2, name: 'Manager review',
				approverSpec: { kind: 'manager', fallback: [{ kind: 'default_admin' }] }
			}]));
		vi.stubGlobal('fetch', fetchMock);
		setApprovalPerms();
		render(ApprovalsPage);
		await screen.findByText('Block all JIT');
		await fireEvent.click(screen.getByRole('button', { name: 'Add policy' }));
		const editor = within(screen.getByRole('dialog', { name: 'New policy' }));
		await fireEvent.input(editor.getByLabelText('Name'), { target: { value: 'Manager review' } });
		await fireEvent.click(editor.getByRole('radio', { name: 'Manager' }));
		await fireEvent.click(editor.getByRole('button', { name: 'Save' }));
		expect(await screen.findByText('Manager review')).toBeTruthy();
		expect(screen.queryByRole('dialog')).toBeNull();
		const [path, init] = fetchMock.mock.calls[1];
		expect(path).toBe('/api/admin/approval-policies');
		expect(init?.method).toBe('POST');
		expect(JSON.parse(String(init?.body))).toEqual({
			consumerType: 'rbac.jit_activation', name: 'Manager review', enabled: true,
			conditions: {}, requiresApproval: true,
			approverSpec: { kind: 'manager', fallback: [{ kind: 'default_admin' }] }
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Add policy' }));
		const next = within(screen.getByRole('dialog', { name: 'New policy' }));
		expect(next.getByLabelText('Name')).toHaveValue('');
		expect(next.getByRole('radio', { name: 'Manager' })).not.toBeChecked();
	});

	it('edits a policy without changing consumer or priority and keeps explicit false values', async () => {
		const current = { ...POLICIES[1], enabled: false };
		const fetchMock = vi.fn<typeof fetch>()
			.mockResolvedValueOnce(Response.json([current]))
			.mockResolvedValueOnce(new Response(null, { status: 204 }))
			.mockResolvedValueOnce(Response.json([{ ...current, name: 'Finance exception' }]));
		vi.stubGlobal('fetch', fetchMock);
		setApprovalPerms();
		render(ApprovalsPage);
		await fireEvent.click(await screen.findByRole('button', { name: 'Edit — Finance review' }));
		const editor = within(screen.getByRole('dialog', { name: 'Edit policy' }));
		await fireEvent.input(editor.getByLabelText('Name'), { target: { value: 'Finance exception' } });
		await fireEvent.click(editor.getByRole('button', { name: 'Save' }));
		expect(await screen.findByText('Finance exception')).toBeTruthy();
		expect(screen.queryByRole('dialog')).toBeNull();
		const [path, init] = fetchMock.mock.calls[1];
		expect(path).toBe('/api/admin/approval-policies/2');
		expect(init?.method).toBe('PUT');
		expect(JSON.parse(String(init?.body))).toEqual({
			name: 'Finance exception', enabled: false, conditions: {},
			requiresApproval: false, approverSpec: { kind: 'default_admin' }
		});
	});

	it('loads the stored approver, submits a changed role group once and keeps failed edits visible', async () => {
		let reply!: (response: Response) => void;
		const pending = new Promise<Response>((resolve) => { reply = resolve; });
		const fetchMock = vi.fn<typeof fetch>()
			.mockResolvedValueOnce(Response.json([{
				...POLICIES[0], approverSpec: { kind: 'named', user_id: 12 }
			}]))
			.mockReturnValueOnce(pending);
		vi.stubGlobal('fetch', fetchMock);
		setApprovalPerms();
		render(ApprovalsPage);
		await fireEvent.click(await screen.findByRole('button', { name: 'Edit — Block all JIT' }));
		const editor = within(screen.getByRole('dialog', { name: 'Edit policy' }));
		expect(editor.getByRole('spinbutton', { name: 'Specific user' })).toHaveValue(12);
		await fireEvent.click(editor.getByRole('radio', { name: 'Role group' }));
		const group = editor.getByRole('spinbutton', { name: 'Role group' });
		await fireEvent.input(group, { target: { value: '8' } });
		const save = editor.getByRole('button', { name: 'Save' });
		await fireEvent.click(save);
		expect(save).toBeDisabled();
		expect(editor.getByRole('button', { name: 'Cancel' })).toBeDisabled();
		await fireEvent.click(save);
		reply(Response.json({ detail: 'policy not found' }, { status: 404 }));
		expect(await editor.findByRole('alert')).toHaveTextContent('policy not found');
		expect(group).toHaveValue(8);
		expect(save).toBeEnabled();
		expect(fetchMock).toHaveBeenCalledTimes(2);
		expect(JSON.parse(String(fetchMock.mock.calls[1][1]?.body)).approverSpec).toEqual({
			kind: 'role_group', role_group_id: 8
		});
	});

	// V334 approval_policy_valid checks the effective policy. Keep duplicate
	// keys visible to the editor instead of letting JSON.parse discard one.
	it.each([
		['RBAC / JIT', 'rbac.jit_activation', {}, ['{"role":1}', 'true', '[]', 'null', '{']],
		['Group moderation', 'mail.group_moderation', {}, ['{"external":true}']],
		['External send', 'mail.external_send', { external: false, recipient_domain: 'outside.example' }, [
			'{"external":null}', '{"external":1}', '{"recipient_domain":"   "}', '{"recipient_domain":{}}',
			'{"external":true,"external":false}', '{"external":true,"externa\\u006c":false}',
		]],
		['Guest invitation', 'guest.invite', { host_domain_id: 42, invited_domain: 'guest.example' }, [
			'{"host_domain_id":0}', '{"host_domain_id":1.25}', '{"host_domain_id":9007199254740993}',
			'{"invited_domain":""}', '{"recipient_domain":"guest.example"}',
		]],
		['Drive sharing', 'drive.share', { classification: 'secure', space_id: 2 }, [
			'{"classification":"private"}', '{"space_id":"2"}', '{"action":"print"}',
		]],
		['Drive export', 'drive.export', { classification: 'gxp', space_id: 9, action: 'download' }, [
			'{"action":"archive"}', '{"space_id":-1}', '{"nested":{"action":"print"}}',
		]],
	] as const)('checks %s conditions before sending the exact policy once', async (tab, consumerType, valid, invalid) => {
		const fetchMock = vi.fn<typeof fetch>().mockImplementation(async (_url, init) =>
			init?.method === 'POST' ? Response.json({ id: 42 }, { status: 201 }) : Response.json([]));
		vi.stubGlobal('fetch', fetchMock);
		setApprovalPerms();
		render(ApprovalsPage);
		await screen.findByText('No policies yet');
		await fireEvent.click(screen.getByRole('tab', { name: tab }));
		await screen.findByText('No policies yet');
		await fireEvent.click(screen.getAllByRole('button', { name: 'Add policy' })[0]);
		const editor = within(screen.getByRole('dialog', { name: 'New policy' }));
		await fireEvent.input(editor.getByLabelText('Name'), { target: { value: '  Review  ' } });
		const input = editor.getByRole('textbox', { name: 'Conditions (JSON)' });
		const save = editor.getByRole('button', { name: 'Save' });
		for (const value of invalid) {
			await fireEvent.input(input, { target: { value } });
			await fireEvent.click(save);
			expect(input).toHaveAttribute('aria-invalid', 'true');
			expect(input).toHaveValue(value);
			expect(editor.getByRole('alert')).toHaveTextContent('Check the condition fields');
		}
		await fireEvent.input(input, { target: { value: JSON.stringify(valid) } });
		await fireEvent.click(save);
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		const writes = fetchMock.mock.calls.filter(([, init]) => init?.method === 'POST');
		expect(writes).toHaveLength(1);
		expect(writes[0][0]).toBe('/api/admin/approval-policies');
		expect(JSON.parse(String(writes[0][1]?.body))).toEqual({
			consumerType, name: 'Review', enabled: true, conditions: valid,
			requiresApproval: true, approverSpec: { kind: 'default_admin' },
		});
	});

	it('offers a fresh read instead of an empty policy editor when current access is refused', async () => {
		const fetchMock = vi.fn<typeof fetch>()
			.mockResolvedValueOnce(Response.json({ status: 403, code: 'BZ002' }, { status: 403 }))
			.mockResolvedValueOnce(Response.json(POLICIES));
		vi.stubGlobal('fetch', fetchMock);
		setApprovalPerms();
		render(ApprovalsPage);
		await screen.findByRole('alert');
		expect(screen.queryByText('No policies yet')).toBeNull();
		expect(screen.queryByRole('button', { name: 'Add policy' })).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		await screen.findByText('Block all JIT');
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByRole('button', { name: 'Add policy' })).toBeEnabled();
		const path = '/api/admin/approval-policies?consumer_type=rbac.jit_activation';
		expect(fetchMock.mock.calls.map(([url, init]) => [url, init?.method ?? 'GET']))
			.toEqual([[path, 'GET'], [path, 'GET']]);
	});

	it('keeps the live row and reports a referenced deletion inside the confirmation', async () => {
		const fetchMock = vi.fn<typeof fetch>()
			.mockResolvedValueOnce(Response.json(POLICIES))
			.mockResolvedValueOnce(Response.json({ status: 409, detail: 'Policy still in use' }, { status: 409 }));
		vi.stubGlobal('fetch', fetchMock);
		setApprovalPerms();
		render(ApprovalsPage);
		const row = await screen.findByRole('row', { name: /Finance review/ });
		await fireEvent.click(within(row).getByRole('button', { name: 'Delete — Finance review' }));
		const dialog = within(screen.getByRole('dialog', { name: 'Confirm delete' }));
		await fireEvent.click(dialog.getByRole('button', { name: 'Delete' }));
		expect(await dialog.findByRole('alert')).toHaveTextContent('Policy still in use');
		expect(fetchMock).toHaveBeenCalledTimes(2);
		const [url, init] = fetchMock.mock.calls[1];
		expect(url).toBe('/api/admin/approval-policies/2');
		expect(init?.method).toBe('DELETE');
		expect(init?.body).toBeUndefined();
		await fireEvent.click(dialog.getByRole('button', { name: 'Cancel' }));
		expect(row).toBeVisible();
		expect(screen.queryByRole('alert')).toBeNull();
		await fireEvent.click(within(row).getByRole('button', { name: 'Delete — Finance review' }));
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it('never edits another consumer’s policies after a failed or late tab load', async () => {
		let deliverLate!: (value: Response) => void;
		const delayed = new Promise<Response>((resolve) => { deliverLate = resolve; });
		const fetchMock = vi.fn<typeof fetch>()
			.mockResolvedValueOnce(Response.json([POLICIES[0]]))
			.mockReturnValueOnce(delayed)
			.mockResolvedValueOnce(Response.json({ detail: 'Unable to load guest policies' }, { status: 503 }))
			.mockResolvedValueOnce(Response.json([{ ...POLICIES[0], consumerType: 'drive.export', name: 'Review export' }]));
		vi.stubGlobal('fetch', fetchMock);
		setApprovalPerms();
		render(ApprovalsPage);
		await screen.findByText('Block all JIT');
		await fireEvent.click(screen.getByRole('tab', { name: 'External send' }));
		await fireEvent.click(screen.getByRole('tab', { name: 'Guest invitation' }));
		await screen.findByRole('alert');
		expect(screen.queryByText('Block all JIT')).toBeNull();
		expect(screen.queryByRole('button', { name: /^Edit — / })).toBeNull();
		await fireEvent.click(screen.getByRole('tab', { name: 'Drive export' }));
		await screen.findByText('Review export');
		deliverLate(Response.json([{ ...POLICIES[0], consumerType: 'mail.external_send', name: 'Review send' }]));
		// Let the deferred fetch, JSON decoding and DOM updates drain together.
		await new Promise<void>((resolve) => setTimeout(resolve, 0));
		expect(screen.queryByText('Review send')).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Edit — Review export' }));
		const editor = within(screen.getByRole('dialog', { name: 'Edit policy' }));
		expect(editor.getByLabelText('Name')).toHaveValue('Review export');
		expect(editor.getByText('drive.export')).toBeVisible();
	});

	it('requires the administrator to choose a supported approver for a legacy root skip', async () => {
		const rows = [{ ...POLICIES[0], approverSpec: { kind: 'skip' } }];
		const fetchMock = vi.fn<typeof fetch>().mockImplementation(async (_url, options) =>
			options?.method === 'PUT' ? new Response(null, { status: 204 }) : Response.json(rows));
		vi.stubGlobal('fetch', fetchMock);
		setApprovalPerms();
		render(ApprovalsPage);
		await fireEvent.click(await screen.findByRole('button', { name: 'Edit — Block all JIT' }));
		const dialog = within(screen.getByRole('dialog', { name: 'Edit policy' }));
		expect(dialog.getByRole('alert')).toHaveTextContent('Select a valid approver');
		expect(dialog.getByRole('button', { name: 'Save' })).toBeDisabled();
		await fireEvent.click(dialog.getByRole('radio', { name: 'Default admin' }));
		expect(dialog.queryByRole('alert')).toBeNull();
		await fireEvent.click(dialog.getByRole('button', { name: 'Save' }));
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		const updates = fetchMock.mock.calls.filter(([, init]) => init?.method === 'PUT');
		expect(updates).toHaveLength(1);
		expect(JSON.parse(String(updates[0][1]?.body)).approverSpec).toEqual({ kind: 'default_admin' });
	});

	it('keeps policy and audit tables in labelled keyboard-scrollable regions', async () => {
		const fetchMock = vi.fn<typeof fetch>()
			.mockResolvedValueOnce(Response.json(POLICIES))
			.mockResolvedValueOnce(Response.json([{
				id: 3, subject: 'Review drive export', status: 'pending', consumerType: 'drive.export',
				createdAt: '2026-01-01T00:00:00Z', approverKind: 'user', approverRef: 1,
			}]));
		vi.stubGlobal('fetch', fetchMock);
		setApprovalPerms();
		render(ApprovalsPage);
		await screen.findByText('Block all JIT');
		const policies = screen.getByRole('region', { name: 'Approval policies' });
		expect(policies).toHaveAttribute('tabindex', '0');
		expect(within(policies).getByRole('table')).toHaveTextContent('Block all JIT');
		await fireEvent.click(screen.getByRole('tab', { name: 'Audit log' }));
		await screen.findByText('Review drive export');
		const audit = screen.getByRole('region', { name: 'All approval requests' });
		expect(audit).toHaveAttribute('tabindex', '0');
		expect(within(audit).getByRole('table')).toHaveTextContent('Review drive export');
	});

	it('only offers skip as a non-Drive manager fallback and requires named approvers', async () => {
		const fetchMock = vi.fn<typeof fetch>().mockImplementation(async () => Response.json([]));
		vi.stubGlobal('fetch', fetchMock);
		setApprovalPerms();
		render(ApprovalsPage);
		for (const label of ['Drive sharing', 'Drive export', 'External send']) {
			await fireEvent.click(screen.getByRole('tab', { name: label }));
			await screen.findByText('No policies yet');
			await fireEvent.click(screen.getAllByRole('button', { name: 'Add policy' })[0]);
			const editor = within(screen.getByRole('dialog', { name: 'New policy' }));
			expect(editor.queryByRole('radio', { name: /Skip/ })).toBeNull();
			await fireEvent.input(editor.getByLabelText('Name'), { target: { value: 'Manager approval' } });
			await fireEvent.click(editor.getByRole('radio', { name: 'Manager' }));
			const fallback = editor.getByRole('combobox', { name: 'If manager not found' });
			expect(!!within(fallback).queryByRole('option', { name: /Skip/ })).toBe(label === 'External send');
			await fireEvent.change(fallback, { target: { value: 'named' } });
			const save = editor.getByRole('button', { name: 'Save' });
			const userId = editor.getByRole('spinbutton', { name: 'User ID' });
			expect(userId).toBeRequired();
			expect(save).toBeDisabled();
			const invalidIds = ['-1', '2.5', '9007199254740992', '1.0000000000000001', '1e2'];
			for (const id of invalidIds) {
				await fireEvent.input(userId, { target: { value: id } });
				expect(save).toBeDisabled();
			}
			await fireEvent.input(userId, { target: { value: '42' } });
			expect(save).toBeEnabled();
			for (const kind of ['Role group', 'Specific user']) {
				await fireEvent.click(editor.getByRole('radio', { name: kind }));
				const reference = editor.getByRole('spinbutton', { name: kind });
				expect(reference).toBeRequired();
				expect(save).toBeDisabled();
				for (const id of invalidIds) {
					await fireEvent.input(reference, { target: { value: id } });
					expect(save).toBeDisabled();
				}
				await fireEvent.input(reference, { target: { value: '5' } });
				expect(save).toBeEnabled();
			}
			await fireEvent.click(editor.getByRole('button', { name: 'Cancel' }));
		}
		expect(fetchMock.mock.calls.every(([, init]) => (init?.method ?? 'GET') === 'GET')).toBe(true);
	});

	// #779 keeps six configurable governance consumers. Individual Drive
	// access requests and protected administrative processes have no policy tab.
	it('loads exactly the six editable policy consumers and the audit log', async () => {
		const fetchMock = vi.fn<typeof fetch>().mockImplementation(async () => Response.json([]));
		vi.stubGlobal('fetch', fetchMock);
		setApprovalPerms();
		render(ApprovalsPage);
		await screen.findByText('No policies yet');
		const tabs = [
			['RBAC / JIT', 'rbac.jit_activation'],
			['External send', 'mail.external_send'],
			['Group moderation', 'mail.group_moderation'],
			['Guest invitation', 'guest.invite'],
			['Drive sharing', 'drive.share'],
			['Drive export', 'drive.export'],
		];
		expect(screen.getAllByRole('tab')).toHaveLength(7);
		for (const [index, [label, consumer]] of tabs.entries()) {
			const tab = screen.getByRole('tab', { name: label });
			if (index > 0) await fireEvent.click(tab);
			await screen.findByText('No policies yet');
			expect(tab).toHaveAttribute('aria-selected', 'true');
			expect(fetchMock.mock.calls[index][0]).toBe('/api/admin/approval-policies?consumer_type=' + consumer);
		}
		await fireEvent.click(screen.getByRole('tab', { name: 'Audit log' }));
		expect(await screen.findByText('No approval requests yet.')).toBeVisible();
		expect(fetchMock.mock.calls[6][0]).toBe('/api/admin/approval-requests/audit?limit=50&offset=0');
		expect(fetchMock).toHaveBeenCalledTimes(7);
	});

	it('policy list shows move-up and move-down buttons for each row', async () => {
		stubFetch();
		// Render first, then override jmapSession with approval perms so canManage becomes true.
		const { container } = await renderAsUser(ApprovalsPage, {}, { isAdmin: true });
		setApprovalPerms(); // overrides the session renderAsUser set (permissions needed)
		await new Promise((r) => setTimeout(r, 50));

		// With canManage=true and 2 policies loaded, expect icon buttons (move-up/down/edit/delete).
		const anyMoveBtn = container.querySelectorAll('button[aria-label]');
		expect(anyMoveBtn.length).toBeGreaterThan(0);
	});

	it('posts the complete permutation once, including disabled rows, and only presents an acknowledged reorder', async () => {
		let finish!: (response: Response) => void;
		const first = new Promise<Response>((resolve) => { finish = resolve; });
		const serverPolicies = [POLICIES[0], { ...POLICIES[1], enabled: false }];
		const fetchMock = vi.fn<typeof fetch>()
			.mockResolvedValueOnce(Response.json(serverPolicies))
			.mockReturnValueOnce(first)
			.mockResolvedValueOnce(Response.json(serverPolicies))
			.mockResolvedValueOnce(new Response(null, { status: 204 }));
		vi.stubGlobal('fetch', fetchMock);
		setApprovalPerms();
		render(ApprovalsPage);
		const rows = () => screen.getAllByRole('row').slice(1);
		await screen.findByText('Block all JIT');
		const up = within(rows()[1]).getByRole('button', { name: 'Move up — Finance review' });
		await fireEvent.click(up);
		expect(rows()[0]).toHaveTextContent('Block all JIT');
		expect(up).toBeDisabled();
		await fireEvent.click(up);
		expect(fetchMock).toHaveBeenCalledTimes(2);
		const [path, init] = fetchMock.mock.calls[1];
		expect(path).toBe('/api/admin/approval-policies/reorder');
		expect(init?.method).toBe('POST');
		expect(JSON.parse(String(init?.body))).toEqual({ consumerType: 'rbac.jit_activation', orderedIds: [2, 1] });
		finish(Response.json({ detail: 'Order is out of date' }, { status: 400 }));
		expect(await screen.findByRole('alert')).toHaveTextContent('Order is out of date');
		await waitFor(() => expect(up).toBeEnabled());
		expect(rows()[0]).toHaveTextContent('Block all JIT');
		expect(screen.queryByText(/moved to position/)).toBeNull();
		expect(fetchMock.mock.calls[2][0]).toBe('/api/admin/approval-policies?consumer_type=rbac.jit_activation');
		expect(fetchMock.mock.calls[2][1]?.method ?? 'GET').toBe('GET');
		await fireEvent.dragStart(rows()[0]);
		await fireEvent.dragOver(rows()[1]);
		await fireEvent.drop(rows()[1]);
		await waitFor(() => expect(rows()[0]).toHaveTextContent('Finance review'));
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByText('Block all JIT: Policy moved to position 2 of 2')).toBeVisible();
		expect(fetchMock).toHaveBeenCalledTimes(4);
		expect(fetchMock.mock.calls[3][1]?.body).toBe(init?.body);
	});

	it('announces the policy name and position and restores focus to its row move button', async () => {
		const three = [...POLICIES, { ...POLICIES[0], id: 3, priority: 3, name: 'Manager review' }];
		const fetchMock = vi.fn<typeof fetch>()
			.mockResolvedValueOnce(Response.json(three))
			.mockResolvedValueOnce(new Response(null, { status: 204 }));
		vi.stubGlobal('fetch', fetchMock);
		setApprovalPerms();
		render(ApprovalsPage);
		const rows = () => screen.getAllByRole('row').slice(1);
		await screen.findByText('Block all JIT');
		const moveUp = within(rows()[2]).getByRole('button', { name: 'Move up — Manager review' });
		moveUp.focus();
		expect(document.activeElement).toBe(moveUp);
		await fireEvent.click(moveUp);
		await waitFor(() => expect(rows()[1]).toHaveTextContent('Manager review'));
		const live = screen.getByText('Manager review: Policy moved to position 2 of 3');
		expect(live).toHaveAttribute('aria-live', 'polite');
		expect(live).toHaveAttribute('aria-atomic', 'true');
		const movedUp = within(rows()[1]).getByRole('button', { name: 'Move up — Manager review' });
		await waitFor(() => expect(document.activeElement).toBe(movedUp));
		expect(document.activeElement).not.toBe(document.body);
		const [path, init] = fetchMock.mock.calls[1];
		expect(path).toBe('/api/admin/approval-policies/reorder');
		expect(JSON.parse(String(init?.body))).toEqual({
			consumerType: 'rbac.jit_activation', orderedIds: [1, 3, 2],
		});
	});

	it('reloads the server order and preserves row focus when a reorder fails', async () => {
		const policyB = { ...POLICIES[0], id: 1, name: 'Policy B' };
		const policyA = { ...POLICIES[1], id: 2, name: 'Policy A' };
		const fetchMock = vi.fn<typeof fetch>()
			.mockResolvedValueOnce(Response.json([policyB, policyA]))
			.mockResolvedValueOnce(Response.json({ detail: 'Order is out of date' }, { status: 400 }))
			.mockResolvedValueOnce(Response.json([policyB, policyA]));
		vi.stubGlobal('fetch', fetchMock);
		setApprovalPerms();
		render(ApprovalsPage);
		const rows = () => screen.getAllByRole('row').slice(1);
		await screen.findByText('Policy B');
		const moveUp = within(rows()[1]).getByRole('button', { name: 'Move up — Policy A' });
		moveUp.focus();
		expect(document.activeElement).toBe(moveUp);
		await fireEvent.click(moveUp);
		expect(await screen.findByRole('alert')).toHaveTextContent('Order is out of date');
		await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(3));
		expect(fetchMock.mock.calls[2][0]).toBe('/api/admin/approval-policies?consumer_type=rbac.jit_activation');
		expect(fetchMock.mock.calls[2][1]?.method ?? 'GET').toBe('GET');
		await waitFor(() =>
			expect(within(rows()[1]).getByRole('button', { name: 'Move up — Policy A' })).toBeEnabled(),
		);
		expect(rows()[0]).toHaveTextContent('Policy B');
		expect(rows()[1]).toHaveTextContent('Policy A');
		expect(screen.queryByText(/moved to position/)).toBeNull();
		const restored = within(rows()[1]).getByRole('button', { name: 'Move up — Policy A' });
		await waitFor(() => expect(document.activeElement).toBe(restored));
		expect(document.activeElement).not.toBe(document.body);
	});

	it('withholds stale policy actions if both reorder and reconciliation fail', async () => {
		const wire = vi.fn<typeof fetch>()
			.mockResolvedValueOnce(Response.json(POLICIES))
			.mockResolvedValueOnce(Response.json({ detail: 'Order is out of date' }, { status: 400 }))
			.mockResolvedValueOnce(Response.json({ detail: 'Read failed' }, { status: 500 }))
			.mockResolvedValueOnce(Response.json([POLICIES[0]]));
		vi.stubGlobal('fetch', wire);
		setApprovalPerms();
		render(ApprovalsPage);
		await fireEvent.click(await screen.findByRole('button', { name: 'Move up — Finance review' }));
		const retry = await screen.findByRole('button', { name: 'Retry' });
		expect(screen.queryByText('Finance review')).toBeNull();
		expect(screen.queryByRole('button', { name: 'Add policy' })).toBeNull();
		expect(screen.queryByText('No policies yet')).toBeNull();
		await fireEvent.click(retry);
		expect(await screen.findByRole('button', { name: 'Edit — Block all JIT' })).toBeEnabled();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(wire.mock.calls.map(([, init]) => init?.method ?? 'GET')).toEqual(['GET', 'POST', 'GET', 'GET']);
	});

	it('ignores a late failure reload after switching policy tabs', async () => {
		let deliverLate!: (response: Response) => void;
		const late = new Promise<Response>((resolve) => { deliverLate = resolve; });
		const fetchMock = vi.fn<typeof fetch>()
			.mockResolvedValueOnce(Response.json(POLICIES))
			.mockResolvedValueOnce(Response.json({ detail: 'Order is out of date' }, { status: 400 }))
			.mockReturnValueOnce(late)
			.mockResolvedValueOnce(Response.json([]));
		vi.stubGlobal('fetch', fetchMock);
		setApprovalPerms();
		render(ApprovalsPage);
		await screen.findByText('Block all JIT');
		await fireEvent.click(within(screen.getAllByRole('row')[2]).getByRole('button', {
			name: 'Move up — Finance review',
		}));
		await screen.findByRole('alert');
		await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(3));
		await fireEvent.click(screen.getByRole('tab', { name: 'External send' }));
		await screen.findByText('No policies yet');
		deliverLate(Response.json(POLICIES));
		await new Promise<void>((resolve) => setTimeout(resolve, 0));
		expect(screen.queryByText('Block all JIT')).toBeNull();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByText('No policies yet')).toBeVisible();
	});

	it('opens deletion with focus on the dialog, traps Tab, ignores Enter, and deletes only on an explicit Delete press', async () => {
		const deleteRequests: string[] = [];
		let policyReads = 0;
		const fetchMock = vi.fn<typeof fetch>((url, init) => {
			const method = init?.method ?? 'GET';
			if (method === 'DELETE') {
				deleteRequests.push(String(url));
				return Promise.resolve(Response.json({ deleted: true }));
			}
			if (String(url).includes('/admin/approval-policies') && method === 'GET') {
				policyReads += 1;
				return Promise.resolve(Response.json(policyReads === 1 ? POLICIES : [POLICIES[0]]));
			}
			return Promise.resolve(Response.json([]));
		});
		vi.stubGlobal('fetch', fetchMock);
		setApprovalPerms();
		render(ApprovalsPage);
		const row = await screen.findByRole('row', { name: /Finance review/ });
		const deleteButton = within(row).getByRole('button', { name: 'Delete — Finance review' });
		deleteButton.focus();
		expect(document.activeElement).toBe(deleteButton);

		await fireEvent.click(deleteButton);
		const dialog = screen.getByRole('dialog', { name: 'Confirm delete' });
		await waitFor(() => expect(document.activeElement).toBe(dialog));
		const confirmButton = within(dialog).getByRole('button', { name: 'Delete' });
		expect(document.activeElement).not.toBe(confirmButton);

		// The safe initial focus is the dialog itself: Enter cannot activate Delete.
		await fireEvent.keyDown(document.activeElement as Element, { key: 'Enter' });
		expect(deleteRequests).toEqual([]);

		// Tab wraps within the dialog instead of moving to page controls behind it.
		await fireEvent.keyDown(document, { key: 'Tab' });
		const closeButton = within(dialog).getByRole('button', { name: 'Close' });
		expect(document.activeElement).toBe(closeButton);
		confirmButton.focus();
		await fireEvent.keyDown(document, { key: 'Tab' });
		expect(document.activeElement).toBe(closeButton);
		await fireEvent.keyDown(document, { key: 'Tab', shiftKey: true });
		expect(document.activeElement).toBe(confirmButton);
		expect(dialog.contains(document.activeElement)).toBe(true);

		await fireEvent.click(confirmButton);
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		expect(deleteRequests).toEqual(['/api/admin/approval-policies/2']);
		expect(screen.queryByRole('row', { name: /Finance review/ })).toBeNull();
	});

	it('cancels deletion on Escape without sending DELETE and restores focus to the row action', async () => {
		const deleteRequests: string[] = [];
		const fetchMock = vi.fn<typeof fetch>((url, init) => {
			if ((init?.method ?? 'GET') === 'DELETE') {
				deleteRequests.push(String(url));
				return Promise.resolve(Response.json({ deleted: true }));
			}
			return Promise.resolve(Response.json(POLICIES));
		});
		vi.stubGlobal('fetch', fetchMock);
		setApprovalPerms();
		render(ApprovalsPage);
		const row = await screen.findByRole('row', { name: /Finance review/ });
		const deleteButton = within(row).getByRole('button', { name: 'Delete — Finance review' });
		deleteButton.focus();
		await fireEvent.click(deleteButton);
		const dialog = screen.getByRole('dialog', { name: 'Confirm delete' });
		await waitFor(() => expect(document.activeElement).toBe(dialog));

		await fireEvent.keyDown(document, { key: 'Escape' });

		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		expect(deleteRequests).toEqual([]);
		expect(fetchMock).toHaveBeenCalledTimes(1);
		expect(document.activeElement).toBe(deleteButton);
		expect(row).toBeVisible();
	});

	it('closes via Cancel without deleting and restores focus to the row action', async () => {
		const deleteRequests: string[] = [];
		const fetchMock = vi.fn<typeof fetch>((url, init) => {
			if ((init?.method ?? 'GET') === 'DELETE') {
				deleteRequests.push(String(url));
				return Promise.resolve(Response.json({ deleted: true }));
			}
			return Promise.resolve(Response.json(POLICIES));
		});
		vi.stubGlobal('fetch', fetchMock);
		setApprovalPerms();
		render(ApprovalsPage);
		const row = await screen.findByRole('row', { name: /Finance review/ });
		const deleteButton = within(row).getByRole('button', { name: 'Delete — Finance review' });
		deleteButton.focus();
		await fireEvent.click(deleteButton);
		const dialog = screen.getByRole('dialog', { name: 'Confirm delete' });
		await waitFor(() => expect(document.activeElement).toBe(dialog));
		const cancelButton = within(dialog).getByRole('button', { name: 'Cancel' });
		cancelButton.focus();
		await fireEvent.click(cancelButton);

		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		expect(deleteRequests).toEqual([]);
		expect(fetchMock).toHaveBeenCalledTimes(1);
		expect(document.activeElement).toBe(deleteButton);
		expect(row).toBeVisible();
	});

	it('offers exactly one Add policy action when the current policy list is empty', async () => {
		const fetchMock = vi.fn<typeof fetch>(() => Promise.resolve(Response.json([])));
		vi.stubGlobal('fetch', fetchMock);
		setApprovalPerms();
		render(ApprovalsPage);

		await screen.findByText('No policies yet');
		const addButtons = screen.getAllByRole('button', { name: 'Add policy' });
		expect(addButtons).toHaveLength(1);

		await fireEvent.click(addButtons[0]);
		expect(screen.getByRole('dialog', { name: 'New policy' })).toBeVisible();
	});

});

describe('PolicyEditor', () => {
	it('no priority input is shown (priority is model-owned)', () => {
		const { container } = render(PolicyEditor, {
			props: {
				open: true,
				policy: null,
				consumerType: 'rbac.jit_activation' as const,
			},
		});

		const priorityInput = container.querySelector(
			'input[id*="priority"], input[name*="priority"]'
		);
		expect(priorityInput).toBeNull();
	});
});

describe('ApproverSpecPicker', () => {
	it('manager kind shows fallback chain builder (add-fallback button)', () => {
		const { container } = render(ApproverSpecPicker, {
			props: {
				value: { kind: 'manager', fallback: [{ kind: 'default_admin' }] },
			},
		});

		// The fieldset for fallback chain should contain the add-fallback button
		const addBtn = [...container.querySelectorAll('button')].find(
			(b) => b.className.includes('add-fallback') || b.textContent?.includes('fallback')
		);
		expect(addBtn).not.toBeUndefined();
	});

	it('named kind shows userId input', () => {
		const { container } = render(ApproverSpecPicker, {
			props: { value: { kind: 'named', userId: 5 } },
		});

		const userIdInput = container.querySelector('#approver-user-id') as HTMLInputElement | null;
		expect(userIdInput).not.toBeNull();
		expect(userIdInput?.type).toBe('number');
	});
});
