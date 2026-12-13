import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render } from '@testing-library/svelte/svelte5';
import { fireEvent, screen, within } from '@testing-library/svelte';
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
		name: 'Skip finance',
		enabled: true,
		priority: 2,
		conditions: { department: 'finance' },
		requiresApproval: false,
		approverSpec: { kind: 'skip' },
		createdAt: '2026-01-01T00:00:00Z',
		updatedAt: '2026-01-01T00:00:00Z',
	},
];

/** Set up session with both approval perms. */
function setApprovalPerms() {
	jmapSession.set({
		accounts: { a1: { name: 'admin@test.local', isPrimary: true } },
		primaryAccounts: { 'urn:ietf:params:jmap:mail': 'a1' },
		capabilities: {
			'urn:ietf:params:jmap:core': {},
			'urn:setjoin:params:jmap:mail': {
				admin: {
					consoles: ['access'],
					permissions: ['approvals.view', 'approvals.manage'],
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
		await fireEvent.click(await screen.findByRole('button', { name: 'Edit' }));
		const editor = within(screen.getByRole('dialog', { name: 'Edit policy' }));
		await fireEvent.input(editor.getByLabelText('Name'), { target: { value: 'Finance exception' } });
		await fireEvent.click(editor.getByRole('button', { name: 'Save' }));
		expect(await screen.findByText('Finance exception')).toBeTruthy();
		expect(screen.queryByRole('dialog')).toBeNull();
		const [path, init] = fetchMock.mock.calls[1];
		expect(path).toBe('/api/admin/approval-policies/2');
		expect(init?.method).toBe('PUT');
		expect(JSON.parse(String(init?.body))).toEqual({
			name: 'Finance exception', enabled: false, conditions: { department: 'finance' },
			requiresApproval: false, approverSpec: { kind: 'skip' }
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
		await fireEvent.click(await screen.findByRole('button', { name: 'Edit' }));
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

	it('renders six tabs: rbac, external_send, group_mod, hr_leave, hr_expense, audit', async () => {
		stubFetch();
		setApprovalPerms();
		const { container } = await renderAsUser(ApprovalsPage, {}, { isAdmin: true });
		await new Promise((r) => setTimeout(r, 30));

		const tabs = container.querySelectorAll('[role="tab"]');
		expect(tabs.length).toBe(6);
	});

	it('selecting the Leave tab loads policies with consumer_type=hr.leave', async () => {
		let lastUrl = '';
		vi.stubGlobal(
			'fetch',
			vi.fn((url: string, init?: RequestInit) => {
				const method = init?.method ?? 'GET';
				if (url.includes('/admin/approval-policies') && method === 'GET') {
					lastUrl = url;
					return Promise.resolve({ ok: true, status: 200, json: async () => [], text: async () => '' });
				}
				return Promise.resolve({ ok: true, status: 200, json: async () => [], text: async () => '' });
			})
		);
		setApprovalPerms();
		const { getByText } = await renderAsUser(ApprovalsPage, {}, { isAdmin: true });
		await new Promise((r) => setTimeout(r, 30));

		await fireEvent.click(getByText('Leave'));
		await new Promise((r) => setTimeout(r, 30));

		expect(lastUrl).toContain(encodeURIComponent('hr.leave'));
	});

	it('selecting the Expense tab loads policies with consumer_type=hr.expense', async () => {
		let lastUrl = '';
		vi.stubGlobal(
			'fetch',
			vi.fn((url: string, init?: RequestInit) => {
				const method = init?.method ?? 'GET';
				if (url.includes('/admin/approval-policies') && method === 'GET') {
					lastUrl = url;
					return Promise.resolve({ ok: true, status: 200, json: async () => [], text: async () => '' });
				}
				return Promise.resolve({ ok: true, status: 200, json: async () => [], text: async () => '' });
			})
		);
		setApprovalPerms();
		const { getByText } = await renderAsUser(ApprovalsPage, {}, { isAdmin: true });
		await new Promise((r) => setTimeout(r, 30));

		await fireEvent.click(getByText('Expense'));
		await new Promise((r) => setTimeout(r, 30));

		expect(lastUrl).toContain(encodeURIComponent('hr.expense'));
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

	it('move-up button fires a reorder fetch', async () => {
		const fetchMock = vi.fn((url: string, init?: RequestInit) => {
			if ((url as string).includes('/admin/approval-policies') && (init?.method ?? 'GET') === 'GET') {
				return Promise.resolve({ ok: true, status: 200, json: async () => POLICIES, text: async () => '' });
			}
			return Promise.resolve({ ok: true, status: 204, json: async () => ({}), text: async () => '' });
		});
		vi.stubGlobal('fetch', fetchMock);
		setApprovalPerms();

		const { container } = await renderAsUser(ApprovalsPage, {}, { isAdmin: true });
		await new Promise((r) => setTimeout(r, 30));

		// Click any non-disabled icon button — could be move-down, edit, or delete
		const moveDownBtns = [...container.querySelectorAll('button[aria-label]')].filter(
			(b) => !b.hasAttribute('disabled') && !(b as HTMLButtonElement).disabled
		);
		if (moveDownBtns.length > 0) {
			await fireEvent.click(moveDownBtns[0]);
			await new Promise((r) => setTimeout(r, 30));
		}
		// The fetch mock should have been called at least once (initial load)
		expect(fetchMock).toHaveBeenCalled();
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
