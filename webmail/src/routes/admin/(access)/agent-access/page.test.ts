import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { tick } from 'svelte';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { AGENT_SCOPES, AGENT_SCOPE_LABEL_KEYS } from '$lib/agent/scopes';
import { user } from '$lib/stores/auth';
import { jmapSession } from '$lib/stores/session';
import en from '$lib/i18n/en';

const mocks = await vi.hoisted(async () => {
	const { writable } = await import('svelte/store');
	return {
		scopedAgentAudit: writable<{query: boolean; export: boolean; accessOnly: boolean} | null>(null),
		adminPermissions: writable<string[]>([
			'roles.manage',
			'system.config',
			'access.policy_read',
			'access.policy_write',
			'users.read',
			'users.suspend',
			'audit.read',
			'audit.export',
		]),
		hasPermission: (perms: readonly string[], needed: string): boolean => perms.includes(needed),
		adminGetAgentOverview: vi.fn(),
		adminSetAgentFeature: vi.fn(),
		adminSetAgentPolicy: vi.fn(),
		adminUpsertAgentOAuthClient: vi.fn(),
		adminRevokeAgentOAuthClient: vi.fn(),
		adminListAgentGrants: vi.fn(),
		adminRevokeAgentGrant: vi.fn(),
		adminQueryAgentAudit: vi.fn(),
		adminExportAgentAuditText: vi.fn(),
		showToast: vi.fn(),
	};
});

vi.mock('$lib/stores/auth', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/stores/auth')>();
	return {
		...actual,
		adminPermissions: mocks.adminPermissions,
		scopedAgentAudit: mocks.scopedAgentAudit,
		hasPermission: mocks.hasPermission,
	};
});

vi.mock('$lib/admin/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/admin/client')>();
	return {
		...actual,
		adminGetAgentOverview: mocks.adminGetAgentOverview,
		adminSetAgentFeature: mocks.adminSetAgentFeature,
		adminSetAgentPolicy: mocks.adminSetAgentPolicy,
		adminUpsertAgentOAuthClient: mocks.adminUpsertAgentOAuthClient,
		adminRevokeAgentOAuthClient: mocks.adminRevokeAgentOAuthClient,
		adminListAgentGrants: mocks.adminListAgentGrants,
		adminRevokeAgentGrant: mocks.adminRevokeAgentGrant,
		adminQueryAgentAudit: mocks.adminQueryAgentAudit,
		adminExportAgentAuditText: mocks.adminExportAgentAuditText,
	};
});

vi.mock('$lib/components/ui', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/components/ui')>();
	return {
		...actual,
		showToast: mocks.showToast,
	};
});

import AgentAccessAdminPage from './+page.svelte';

const BASE_POLICY = {
	maxScopes: ['mail:read', 'calendar:read'],
	cimdEnabled: false,
	cimdAllowedDomains: ['trusted.example'],
	grantDefaultTtlSeconds: 2592000,
	grantMaxTtlSeconds: 7776000,
	grantIdleTtlSeconds: 1209600,
	pendingActionDefaultTtlSeconds: 900,
	pendingActionMaxTtlSeconds: 3600,
	auditRetentionDays: 365,
};

const ACTIVE_CLIENT = {
	clientId: 'setjoin-mcp',
	clientName: 'Setjoin MCP CLI',
	sourceKind: 'allowlisted',
	redirectUris: ['http://127.0.0.1:43210/callback'],
	allowedScopes: ['mail:read'],
	createdAt: '2026-12-01T00:00:00Z',
	revokedAt: null,
};

const REVOKED_CLIENT = {
	clientId: 'legacy-bot',
	clientName: 'Legacy Bot',
	sourceKind: 'cimd',
	redirectUris: ['https://bot.example/cb'],
	allowedScopes: ['chat:read'],
	createdAt: '2026-11-01T00:00:00Z',
	revokedAt: '2026-11-15T00:00:00Z',
};

const OVERVIEW_DATA = {
	featureEnabled: false,
	policy: BASE_POLICY,
	clients: [ACTIVE_CLIENT, REVOKED_CLIENT],
	auditPolicy: {
		level: 'standard',
		reasonRequiredAreas: ['agent'],
		agentAuditRetentionDays: 365,
	},
};

const ACTIVE_GRANT = {
	id: 'grant-1',
	userId: 101,
	userEmail: 'alice@example.com',
	name: 'Claude Desktop',
	clientId: 'setjoin-mcp',
	scopes: ['mail:read'],
	expiresAt: '2027-01-01T00:00:00Z',
	pendingActionCount: 1,
	revokedAt: null,
};

const REVOKED_GRANT = {
	id: 'grant-2',
	userId: 102,
	userEmail: 'bob@example.com',
	name: 'Old Grant',
	clientId: 'legacy-bot',
	scopes: ['chat:read'],
	expiresAt: '2026-12-01T00:00:00Z',
	pendingActionCount: 0,
	revokedAt: '2026-11-20T00:00:00Z',
};

const AUDIT_ENTRIES = [
	{
		id: 'aud-1',
		occurredAt: '2026-12-04T00:00:00Z',
		userEmail: 'alice@example.com',
		clientId: 'setjoin-mcp',
		toolOrAction: 'mail_search',
		surface: 'mcp',
		outcome: 'ok',
		targetType: 'email',
		targetIds: ['m1'],
	},
	{
		id: 'aud-2',
		occurredAt: '2026-12-04T00:01:00Z',
		userEmail: '',
		clientId: 'setjoin-mcp',
		toolOrAction: 'mail_send',
		surface: 'cli',
		outcome: 'confirmation_required',
		targetType: null,
		targetIds: [],
	},
	{
		id: 'aud-3',
		occurredAt: '2026-12-04T00:02:00Z',
		userEmail: 'bob@example.com',
		clientId: 'legacy-bot',
		toolOrAction: 'drive_delete',
		surface: 'rest',
		outcome: 'denied',
		targetType: 'file',
		targetIds: ['f1'],
	},
];

const GRANTS_PAGE_SIZE = 50;
const AUDIT_PAGE_SIZE = 100;
const UI_STATE_KEY = 'setjoin.admin.agent_access.ui_state.v1';
const ADMIN_A_EMAIL = 'admin-a@example.test';

function uiStateKey(owner = ADMIN_A_EMAIL): string {
	return `${UI_STATE_KEY}:${owner}`;
}

function escapeRegExp(value: string): string {
	return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function scopeDescription(scope: (typeof AGENT_SCOPES)[number]): string {
	return en[AGENT_SCOPE_LABEL_KEYS[scope]];
}

function makeGrant(index: number) {
	return {
		id: `grant-${index}`,
		userId: 1000 + index,
		userEmail: `user${index}@example.com`,
		name: `Grant ${index}`,
		clientId: `client-${index}`,
		scopes: ['mail:read'],
		expiresAt: '2027-01-01T00:00:00Z',
		pendingActionCount: 0,
		revokedAt: null,
	};
}

function makeAuditEntry(index: number) {
	return {
		id: `aud-${index}`,
		occurredAt: '2026-12-04T00:00:00Z',
		userEmail: `user${index}@example.com`,
		clientId: `client-${index}`,
		toolOrAction: 'mail_search',
		surface: 'mcp',
		outcome: 'ok',
		targetType: 'email',
		targetIds: [`m${index}`],
	};
}

const ALL_GRANTS = Array.from({ length: 120 }, (_, i) => makeGrant(i + 1));
const ALL_AUDIT = Array.from({ length: 250 }, (_, i) => makeAuditEntry(i + 1));
// Representative server ordering (newest first) used to prove the page keeps
// the API's active order intact across paging and restoration.
const ORDERED_GRANTS = [...ALL_GRANTS].reverse();
const ORDERED_AUDIT = [...ALL_AUDIT].reverse();

function mockPagedGrants(grants = ALL_GRANTS) {
	mocks.adminListAgentGrants.mockImplementation(
		async (params?: { limit?: number; offset?: number }) => {
			const offset = params?.offset ?? 0;
			const limit = params?.limit ?? GRANTS_PAGE_SIZE;
			return { grants: grants.slice(offset, offset + limit), total: grants.length };
		},
	);
}

function mockPagedAudit(entries = ALL_AUDIT) {
	mocks.adminQueryAgentAudit.mockImplementation(
		async (params?: { limit?: number; offset?: number }) => {
			const offset = params?.offset ?? 0;
			const limit = params?.limit ?? AUDIT_PAGE_SIZE;
			return {
				entries: entries.slice(offset, offset + limit),
				total: entries.length,
				auditPolicy: OVERVIEW_DATA.auditPolicy,
			};
		},
	);
}

function grantRowIds(container: HTMLElement): string[] {
	return Array.from(container.querySelectorAll('[data-agent-grant-row]')).map(
		(el) => el.getAttribute('data-agent-grant-row') ?? '',
	);
}

function auditRowIds(container: HTMLElement): string[] {
	return Array.from(container.querySelectorAll('[data-agent-audit-row]')).map(
		(el) => el.getAttribute('data-agent-audit-row') ?? '',
	);
}

function deferred<T>() {
	let resolve!: (value: T) => void;
	let reject!: (reason: unknown) => void;
	const promise = new Promise<T>((res, rej) => {
		resolve = res;
		reject = rej;
	});
	return { promise, resolve, reject };
}

function persistedState(overrides: Record<string, unknown> = {}) {
	return {
		tab: 'overview',
		appliedGrantsQuery: '',
		appliedGrantsStatus: 'active',
		grantsOffset: 0,
		appliedAuditQuery: '',
		appliedAuditOutcome: '',
		auditOffset: 0,
		...overrides,
	};
}

describe('/admin/agent-access governance page', () => {
	const origCreateObjectUrl = URL.createObjectURL;
	const origRevokeObjectUrl = URL.revokeObjectURL;

	beforeEach(() => {
		localStorage.setItem('locale', 'en');
		sessionStorage.clear();
		user.set({ email: ADMIN_A_EMAIL, isAdmin: true, hasMailbox: true });
		jmapSession.set(null);
		mocks.scopedAgentAudit.set(null);
		mocks.adminPermissions.set([
			'roles.manage',
			'system.config',
			'access.policy_read',
			'access.policy_write',
			'users.read',
			'users.suspend',
			'audit.read',
			'audit.export',
		]);
		mocks.showToast.mockReset();
		mocks.adminGetAgentOverview.mockReset().mockResolvedValue(structuredClone(OVERVIEW_DATA));
		mocks.adminSetAgentFeature.mockReset().mockResolvedValue({
			featureEnabled: true,
			cancelledPendingActions: 2,
		});
		mocks.adminSetAgentPolicy.mockReset().mockResolvedValue({
			policy: { ...BASE_POLICY, maxScopes: ['mail:read'] },
			cancelledPendingActions: 1,
		});
		mocks.adminUpsertAgentOAuthClient.mockReset().mockResolvedValue({ client: ACTIVE_CLIENT });
		mocks.adminRevokeAgentOAuthClient.mockReset().mockResolvedValue({
			revoked: true,
			revokedGrants: 1,
		});
		mocks.adminListAgentGrants.mockReset().mockResolvedValue({
			grants: [ACTIVE_GRANT, REVOKED_GRANT],
			total: 2,
		});
		mocks.adminRevokeAgentGrant.mockReset().mockResolvedValue({
			revoked: true,
			cancelledPendingActions: 1,
		});
		mocks.adminQueryAgentAudit.mockReset().mockResolvedValue({
			entries: AUDIT_ENTRIES,
			total: AUDIT_ENTRIES.length,
			auditPolicy: OVERVIEW_DATA.auditPolicy,
		});
		mocks.adminExportAgentAuditText.mockReset().mockResolvedValue('id,outcome\naud-1,ok\n');
		URL.createObjectURL = vi.fn(() => 'blob:mock-export');
		URL.revokeObjectURL = vi.fn();
		vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
	});

	afterEach(() => {
		URL.createObjectURL = origCreateObjectUrl;
		URL.revokeObjectURL = origRevokeObjectUrl;
		vi.restoreAllMocks();
	});

	it('renders permission gate when caller lacks overview permissions', () => {
		mocks.adminPermissions.set([]);
		render(AgentAccessAdminPage);

		expect(screen.queryByRole('tablist')).toBeNull();
		expect(mocks.adminGetAgentOverview).not.toHaveBeenCalled();
	});

	it.each(['overview', 'clients', 'grants', 'audit'])(
		'opens only Audit for a scoped reader restoring %s and retries the same query',
		async (tab) => {
			mocks.adminPermissions.set([]);
			mocks.scopedAgentAudit.set({ query: true, export: false, accessOnly: true });
			sessionStorage.setItem(uiStateKey(), JSON.stringify(persistedState({
				tab, appliedAuditQuery: 'mail', appliedAuditOutcome: 'denied', auditOffset: 100,
			})));
			mocks.adminQueryAgentAudit
				.mockRejectedValueOnce(Object.assign(new Error('Unavailable'), { status: 503 }))
				.mockResolvedValue({
					entries: [AUDIT_ENTRIES[2]], total: 101, auditPolicy: OVERVIEW_DATA.auditPolicy,
				});
			render(AgentAccessAdminPage);
			await fireEvent.click(await screen.findByRole('button', { name: /retry/i }));
			expect(await screen.findByText('drive_delete')).toBeInTheDocument();
			expect(screen.getByText('Showing 101–101 of 101')).toBeInTheDocument();
			expect(screen.getAllByRole('tab')).toHaveLength(1);
			expect(screen.getByRole('tab', { name: 'Audit & Export', selected: true })).toHaveAttribute('tabindex', '0');
			expect(screen.queryByRole('button', { name: /Export (CSV|JSON)/ })).toBeNull();
			expect(screen.queryByLabelText('Export audit reason')).toBeNull();
			await fireEvent.click(screen.getAllByRole('button', { name: 'Refresh' })[0]!);
			await screen.findByText('drive_delete');
			expect(mocks.adminQueryAgentAudit).toHaveBeenCalledTimes(3);
			for (const [params] of mocks.adminQueryAgentAudit.mock.calls) {
				expect(params).toEqual({ q: 'mail', outcome: 'denied', offset: 100, limit: 100 });
			}
			expect(mocks.adminGetAgentOverview).not.toHaveBeenCalled();
			expect(mocks.adminListAgentGrants).not.toHaveBeenCalled();
		},
	);

	it.each(['first visit', 'unavailable saved tab'])(
		'opens Audit without a governance request for an OU reader with global export on %s',
		async (visit) => {
			mocks.adminPermissions.set(['audit.export']);
			mocks.scopedAgentAudit.set({ query: true, export: true, accessOnly: true });
			if (visit === 'unavailable saved tab') {
				sessionStorage.setItem(uiStateKey(), JSON.stringify(persistedState({ tab: 'grants' })));
			}
			render(AgentAccessAdminPage);
			await screen.findByText('drive_delete');
			expect(screen.getByRole('tab', { name: 'Audit & Export', selected: true })).toBeInTheDocument();
			expect(screen.getByRole('button', { name: 'Export CSV' })).toBeEnabled();
			expect(mocks.adminQueryAgentAudit).toHaveBeenCalledOnce();
			expect(mocks.adminGetAgentOverview).not.toHaveBeenCalled();
			expect(mocks.adminListAgentGrants).not.toHaveBeenCalled();
		},
	);

	it('restores a saved Overview for a global reader with scoped export', async () => {
		mocks.adminPermissions.set(['audit.read']);
		mocks.scopedAgentAudit.set({ query: true, export: true, accessOnly: true });
		sessionStorage.setItem(uiStateKey(), JSON.stringify(persistedState({ tab: 'overview' })));
		render(AgentAccessAdminPage);
		await waitFor(() => expect(mocks.adminGetAgentOverview).toHaveBeenCalledOnce());
		expect(screen.getByRole('tab', { name: 'Feature & Policy', selected: true })).toBeInTheDocument();
		expect(mocks.adminQueryAgentAudit).not.toHaveBeenCalled();
	});

	it('opens scoped Audit alongside User Grants without an Overview request', async () => {
		mocks.adminPermissions.set(['users.read']);
		mocks.scopedAgentAudit.set({ query: true, export: false, accessOnly: true });
		render(AgentAccessAdminPage);
		await screen.findByText('drive_delete');
		const audit = screen.getByRole('tab', { name: 'Audit & Export', selected: true });
		const grants = screen.getByRole('tab', { name: 'User Grants' });
		expect(screen.getAllByRole('tab')).toHaveLength(2);
		await fireEvent.keyDown(audit, { key: 'ArrowLeft' });
		expect(grants).toHaveFocus();
		await fireEvent.click(grants);
		await screen.findByText(ACTIVE_GRANT.name);
		await fireEvent.click(screen.getAllByRole('button', { name: 'Refresh' })[0]!);
		await waitFor(() => expect(mocks.adminListAgentGrants).toHaveBeenCalledTimes(2));
		expect(mocks.adminGetAgentOverview).not.toHaveBeenCalled();
	});

	it('retires forbidden Overview and Clients while keeping authorized Audit and Grants', async () => {
		mocks.adminPermissions.set(['roles.manage']);
		mocks.scopedAgentAudit.set({ query: true, export: false, accessOnly: false });
		mocks.adminGetAgentOverview.mockRejectedValueOnce(
			Object.assign(new Error('Overview denied'), { status: 403 }),
		);
		render(AgentAccessAdminPage);
		await screen.findByText('drive_delete');
		expect(screen.getByRole('tab', { name: 'Audit & Export', selected: true })).toBeInTheDocument();
		expect(screen.getByRole('tab', { name: 'User Grants' })).toBeInTheDocument();
		expect(screen.queryByRole('tab', { name: 'Feature & Policy' })).toBeNull();
		expect(screen.queryByRole('tab', { name: 'OAuth Clients' })).toBeNull();
		expect(mocks.adminGetAgentOverview).toHaveBeenCalledTimes(1);
	});

	it('restores scoped export with global read and keeps Audit after an export refusal', async () => {
		mocks.adminPermissions.set(['audit.read']);
		mocks.scopedAgentAudit.set({ query: true, export: true, accessOnly: true });
		sessionStorage.setItem(uiStateKey(), JSON.stringify(persistedState({ tab: 'audit' })));
		mocks.adminExportAgentAuditText.mockRejectedValueOnce(
			Object.assign(new Error('Export forbidden'), { status: 403 }),
		);
		render(AgentAccessAdminPage);
		await screen.findByText('drive_delete');
		expect(mocks.adminGetAgentOverview).not.toHaveBeenCalled();
		const csv = screen.getByRole('button', { name: 'Export CSV' });
		await fireEvent.click(csv);
		expect(screen.getByText(/requires a reason/i)).toBeInTheDocument();
		expect(mocks.adminExportAgentAuditText).not.toHaveBeenCalled();
		await fireEvent.input(screen.getByLabelText('Export audit reason'), { target: { value: 'Case 45' } });
		await fireEvent.click(csv);
		await screen.findByText('Export forbidden');
		expect(URL.createObjectURL).not.toHaveBeenCalled();
		expect(screen.getByText('drive_delete')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Export JSON' }));
		await waitFor(() => expect(HTMLAnchorElement.prototype.click).toHaveBeenCalledTimes(1));
		expect(mocks.adminExportAgentAuditText).toHaveBeenLastCalledWith(
			expect.objectContaining({ format: 'json', reason: 'Case 45' }),
		);
		await fireEvent.click(screen.getByRole('tab', { name: 'OAuth Clients' }));
		await screen.findByText(ACTIVE_CLIENT.clientName);
	});

	it('clears Audit on query denial and discards a pending export until a successful retry', async () => {
		mocks.adminPermissions.set([]);
		mocks.scopedAgentAudit.set({ query: true, export: true, accessOnly: true });
		const download = deferred<string>();
		mocks.adminExportAgentAuditText.mockReturnValueOnce(download.promise);
		render(AgentAccessAdminPage);
		await screen.findByText('drive_delete');
		await fireEvent.input(screen.getByLabelText('Export audit reason'), { target: { value: 'Case 46' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Export CSV' }));
		expect(mocks.adminExportAgentAuditText).toHaveBeenCalledOnce();
		mocks.adminQueryAgentAudit.mockRejectedValueOnce(
			Object.assign(new Error('Audit forbidden'), { status: 403 }),
		);
		await fireEvent.click(screen.getAllByRole('button', { name: 'Refresh' })[0]!);
		expect(await screen.findByRole('alert')).toHaveTextContent('Audit forbidden');
		expect(screen.queryByText('drive_delete')).toBeNull();
		expect(screen.queryByText(/Audit policy:/)).toBeNull();
		expect(screen.queryByText('Showing 1–3 of 3')).toBeNull();
		expect(screen.queryByRole('button', { name: 'Export CSV' })).toBeNull();
		await fireEvent.click(screen.getAllByRole('button', { name: 'Refresh' })[0]!);
		await screen.findByText('drive_delete');
		expect(screen.getByLabelText('Export audit reason')).toHaveValue('');
		download.resolve('old export');
		await download.promise;
		expect(HTMLAnchorElement.prototype.click).not.toHaveBeenCalled();
	});

	it.each(['discovery', 'identity', 'revocation', 'unmount'])(
		'retires audit results and unfinished downloads on %s',
		async (change) => {
			mocks.adminPermissions.set([]);
			mocks.scopedAgentAudit.set({ query: true, export: true, accessOnly: true });
			jmapSession.set({ username: ADMIN_A_EMAIL } as never);
			const download = deferred<string>();
			type AuditPage = { entries: unknown[]; total: number; auditPolicy: typeof OVERVIEW_DATA.auditPolicy };
			const read = deferred<AuditPage>();
			const next = deferred<AuditPage>();
			const view = render(AgentAccessAdminPage);
			await screen.findByText('drive_delete');
			expect(screen.getByText(/Audit policy: standard/)).toBeInTheDocument();
			mocks.adminExportAgentAuditText.mockReturnValueOnce(download.promise);
			mocks.adminQueryAgentAudit.mockReturnValueOnce(read.promise).mockReturnValueOnce(next.promise);
			await fireEvent.input(screen.getByLabelText('Export audit reason'), { target: { value: 'Case 47' } });
			await fireEvent.click(screen.getByRole('button', { name: 'Export JSON' }));
			await fireEvent.click(screen.getAllByRole('button', { name: 'Refresh' })[0]!);
			expect(mocks.adminExportAgentAuditText).toHaveBeenCalledOnce();
			expect(mocks.adminQueryAgentAudit).toHaveBeenCalledTimes(2);

			if (change === 'discovery') jmapSession.set({ username: ADMIN_A_EMAIL } as never);
			if (change === 'identity') user.set({ email: 'admin-b@example.test', isAdmin: true, hasMailbox: true });
			if (change === 'revocation') mocks.scopedAgentAudit.set(null);
			if (change === 'unmount') view.unmount();
			await tick();
			expect(screen.queryByText(/Audit policy:/)).toBeNull();
			expect(screen.queryByText('Organization Agent Audit Log (3)')).toBeNull();
			expect(screen.queryByText('drive_delete')).toBeNull();
			if (change === 'revocation') expect(screen.queryByRole('tablist')).toBeNull();
			if (change === 'identity' || change === 'discovery') {
				expect(mocks.adminQueryAgentAudit).toHaveBeenCalledTimes(3);
				next.resolve({
					entries: [makeAuditEntry(55)], total: 1,
					auditPolicy: { ...OVERVIEW_DATA.auditPolicy, agentAuditRetentionDays: 42 },
				});
				await screen.findByText('user55@example.com');
				expect(screen.getByLabelText('Export audit reason')).toHaveValue('');
			}
			read.resolve({ entries: AUDIT_ENTRIES, total: 3, auditPolicy: OVERVIEW_DATA.auditPolicy });
			download.resolve('previous audit');
			await tick();
			expect(URL.createObjectURL).not.toHaveBeenCalled();
			expect(HTMLAnchorElement.prototype.click).not.toHaveBeenCalled();
			expect(screen.queryByText('drive_delete')).toBeNull();
			expect(screen.queryByText(/retention: 365 days/)).toBeNull();
			if (change === 'identity' || change === 'discovery') {
				expect(screen.getByText('Showing 1–1 of 1')).toBeInTheDocument();
				expect(screen.getByText(/retention: 42 days/)).toBeInTheDocument();
			}
		},
	);

	it('ignores a late Overview after discovery replaces the same grants', async () => {
		const prior = deferred<typeof OVERVIEW_DATA>();
		mocks.adminGetAgentOverview.mockReturnValueOnce(prior.promise);
		jmapSession.set({ username: ADMIN_A_EMAIL } as never);
		render(AgentAccessAdminPage);
		await waitFor(() => expect(mocks.adminGetAgentOverview).toHaveBeenCalledOnce());
		await fireEvent.click(screen.getByRole('tab', { name: 'Audit & Export' }));
		await screen.findByText('drive_delete');
		jmapSession.set({ username: ADMIN_A_EMAIL } as never);
		await waitFor(() => expect(mocks.adminQueryAgentAudit).toHaveBeenCalledTimes(2));
		prior.resolve({ ...OVERVIEW_DATA, auditPolicy: { ...OVERVIEW_DATA.auditPolicy, agentAuditRetentionDays: 888 } });
		await tick();
		expect(screen.queryByText(/retention: 888 days/)).toBeNull();
		mocks.adminGetAgentOverview.mockResolvedValueOnce({ ...OVERVIEW_DATA, clients: [REVOKED_CLIENT] });
		await fireEvent.click(screen.getByRole('tab', { name: 'OAuth Clients' }));
		await screen.findByText(REVOKED_CLIENT.clientName);
		expect(screen.queryByText(ACTIVE_CLIENT.clientName)).toBeNull();
	});

	it('shows feature-off on scoped Audit and uses the current policy for CSV export after retry', async () => {
		mocks.adminPermissions.set([]);
		mocks.scopedAgentAudit.set({ query: true, export: true, accessOnly: true });
		mocks.adminQueryAgentAudit.mockRejectedValueOnce(
			Object.assign(new Error('Disabled'), { status: 404 }),
		);
		render(AgentAccessAdminPage);
		await screen.findByText('Feature disabled');
		await fireEvent.click(screen.getByRole('button', { name: /retry/i }));
		await screen.findByText('drive_delete');
		await fireEvent.input(screen.getByLabelText('Export audit reason'), { target: { value: 'Case 48' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Export CSV' }));
		await waitFor(() => expect(HTMLAnchorElement.prototype.click).toHaveBeenCalledOnce());
		expect(mocks.adminExportAgentAuditText).toHaveBeenCalledWith(
			expect.objectContaining({ format: 'csv', reason: 'Case 48' }),
		);
		expect(mocks.adminGetAgentOverview).not.toHaveBeenCalled();
	});

	it('handles unavailable (503) and generic overview load errors', async () => {
		mocks.adminGetAgentOverview.mockRejectedValueOnce(
			Object.assign(new Error('Service unavailable'), { status: 503 }),
		);
		render(AgentAccessAdminPage);

		const retryBtn = await waitFor(() => screen.getByRole('button', { name: /retry/i }));
		mocks.adminGetAgentOverview.mockRejectedValueOnce(new Error('Database timeout'));
		await fireEvent.click(retryBtn);

		await waitFor(() => {
			expect(screen.getByRole('alert')).toHaveTextContent('Database timeout');
		});
	});

	it('manages feature toggle and policy ceilings including validation and API errors', async () => {
		render(AgentAccessAdminPage);

		await waitFor(() => {
			expect(document.querySelector('[data-agent-feature-toggle]')).toBeTruthy();
		});

		// Validation failure when reason exceeds 512 chars
		const reasonInput = screen.getByLabelText(/Audit reason/i) as HTMLInputElement;
		await fireEvent.input(reasonInput, { target: { value: 'r'.repeat(520) } });
		const featureSwitch = within(
			document.querySelector('[data-agent-feature-toggle]') as HTMLElement,
		).getByRole('switch');
		await fireEvent.click(featureSwitch);
		expect(mocks.adminSetAgentFeature).not.toHaveBeenCalled();

		// Valid feature toggle on (with cancelledPendingActions > 0) then error branch
		await fireEvent.input(reasonInput, { target: { value: 'Enable rollout' } });
		await fireEvent.click(featureSwitch);
		await waitFor(() => {
			expect(mocks.adminSetAgentFeature).toHaveBeenCalledWith({
				enabled: true,
				reason: 'Enable rollout',
			});
			expect(mocks.showToast).toHaveBeenCalled();
		});

		mocks.adminSetAgentFeature.mockRejectedValueOnce(new Error('Feature toggle rejected'));
		await fireEvent.click(featureSwitch);
		await waitFor(() => {
			expect(screen.getByRole('alert')).toHaveTextContent('Feature toggle rejected');
		});

		// Toggle policy scopes on/off
		const driveScopeCheckbox = within(
			document.querySelector('[data-agent-scope="drive:read"]') as HTMLElement,
		).getByRole('checkbox');
		const mailScopeCheckbox = within(
			document.querySelector('[data-agent-scope="mail:read"]') as HTMLElement,
		).getByRole('checkbox');
		await fireEvent.click(driveScopeCheckbox);
		await fireEvent.click(mailScopeCheckbox);

		// Invalid policy number input
		const grantDefaultInput = screen.getByLabelText(/Grant default TTL/i) as HTMLInputElement;
		await fireEvent.input(grantDefaultInput, { target: { value: 'not-a-number' } });
		await fireEvent.click(document.querySelector('[data-agent-policy-save]') as HTMLElement);
		expect(mocks.adminSetAgentPolicy).not.toHaveBeenCalled();

		// Valid policy save (exercises comma/newline CIMD parsing + toast with cancelledPendingActions)
		await fireEvent.input(grantDefaultInput, { target: { value: '3600' } });
		const domainsInput = screen.getByLabelText(/CIMD allowed domains/i);
		await fireEvent.input(domainsInput, { target: { value: 'a.example\nb.example, c.example' } });
		await fireEvent.click(document.querySelector('[data-agent-policy-save]') as HTMLElement);

		await waitFor(() => {
			expect(mocks.adminSetAgentPolicy).toHaveBeenCalledWith(
				expect.objectContaining({
					cimdAllowedDomains: ['a.example', 'b.example', 'c.example'],
					grantDefaultTtlSeconds: 3600,
				}),
			);
		});

		// Policy API error
		mocks.adminSetAgentPolicy.mockRejectedValueOnce(new Error('Policy update failed'));
		await fireEvent.click(document.querySelector('[data-agent-policy-save]') as HTMLElement);
		await waitFor(() => {
			expect(screen.getByRole('alert')).toHaveTextContent('Policy update failed');
		});
	});

	it('manages OAuth clients tab: validation, save error/success, cancel, and destructive revoke', async () => {
		const { container } = render(AgentAccessAdminPage);

		await waitFor(() => {
			expect(screen.getByRole('tab', { name: 'OAuth Clients' })).toBeTruthy();
		});
		await fireEvent.click(screen.getByRole('tab', { name: 'OAuth Clients' }));

		expect(container.querySelector('[data-agent-client-row="setjoin-mcp"]')).toBeTruthy();
		expect(container.querySelector('[data-agent-client-row="legacy-bot"]')).toBeTruthy();

		// Open Add client dialog
		await fireEvent.click(container.querySelector('[data-agent-client-add]') as HTMLElement);
		const dialog = await waitFor(() => screen.getByRole('dialog'));

		// Empty validation failure
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save client' }));
		expect(mocks.adminUpsertAgentOAuthClient).not.toHaveBeenCalled();

		// Invalid redirect URI validation failure
		await fireEvent.input(within(dialog).getByLabelText('Client ID'), {
			target: { value: 'https://mcp.example/client.json' },
		});
		await fireEvent.input(within(dialog).getByLabelText('Client name'), {
			target: { value: 'Remote MCP' },
		});
		await fireEvent.input(within(dialog).getByLabelText(/Redirect URIs/i), {
			target: { value: 'not-a-valid-url' },
		});
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save client' }));
		expect(mocks.adminUpsertAgentOAuthClient).not.toHaveBeenCalled();

		// Valid fields + toggle scopes + API error -> then retry success
		await fireEvent.input(within(dialog).getByLabelText(/Redirect URIs/i), {
			target: { value: 'http://127.0.0.1:4555/cb' },
		});
		await fireEvent.click(
			within(dialog).getByRole('checkbox', { name: new RegExp(escapeRegExp('mail:read')) }),
		); // toggle off mail:read
		await fireEvent.click(
			within(dialog).getByRole('checkbox', {
				name: new RegExp(escapeRegExp('mail:write_local')),
			}),
		); // toggle on mail:write_local

		mocks.adminUpsertAgentOAuthClient.mockRejectedValueOnce(new Error('Duplicate client'));
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save client' }));
		await waitFor(() => {
			expect(within(dialog).getByRole('alert')).toHaveTextContent('Duplicate client');
		});

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save client' }));
		await waitFor(() => {
			expect(mocks.adminUpsertAgentOAuthClient).toHaveBeenCalledTimes(2);
			expect(mocks.adminUpsertAgentOAuthClient).toHaveBeenLastCalledWith(
				expect.objectContaining({ allowedScopes: ['mail:write_local'] }),
			);
		});

		// Revoke active client -> error -> confirm
		await fireEvent.click(container.querySelector('[data-agent-client-revoke="setjoin-mcp"]') as HTMLElement);
		const revokeDialog = await waitFor(() => screen.getByRole('dialog'));
		const confirmInput = revokeDialog.querySelector('input') as HTMLInputElement;
		await fireEvent.input(confirmInput, { target: { value: 'REVOKE' } });
		const revokeConfirmBtn = within(revokeDialog)
			.getAllByRole('button', { name: 'Revoke' })
			.find((b) => !b.hasAttribute('disabled')) as HTMLElement;

		mocks.adminRevokeAgentOAuthClient.mockRejectedValueOnce(new Error('Client revoke error'));
		await fireEvent.click(revokeConfirmBtn);
		await waitFor(() => {
			expect(within(revokeDialog).getByRole('alert')).toHaveTextContent('Client revoke error');
		});

		await fireEvent.click(revokeConfirmBtn);
		await waitFor(() => {
			expect(mocks.adminRevokeAgentOAuthClient).toHaveBeenCalledWith({
				clientId: 'setjoin-mcp',
				revokeActiveGrants: true,
			});
		});
	});

	it('loads and revokes user grants and queries/exports audit logs across error paths', async () => {
		const { container } = render(AgentAccessAdminPage);
		await waitFor(() => {
			expect(screen.getByRole('tab', { name: 'User Grants' })).toBeTruthy();
		});

		// Grants tab: load, error retry, revoke grant error + success
		mocks.adminListAgentGrants.mockRejectedValueOnce(new Error('Grants fetch failed'));
		await fireEvent.click(screen.getByRole('tab', { name: 'User Grants' }));
		await waitFor(() => {
			expect(screen.getByRole('alert')).toHaveTextContent('Grants fetch failed');
		});

		await fireEvent.click(within(container).getAllByRole('button', { name: 'Refresh' })[1]!);
		await waitFor(() => {
			expect(container.querySelector('[data-agent-grant-row="grant-1"]')).toBeTruthy();
			expect(container.querySelector('[data-agent-grant-row="grant-2"]')).toBeTruthy();
		});

		await fireEvent.click(container.querySelector('[data-agent-grant-revoke="grant-1"]') as HTMLElement);
		const grantDialog = await waitFor(() => screen.getByRole('dialog'));
		await fireEvent.input(grantDialog.querySelector('input') as HTMLInputElement, {
			target: { value: 'REVOKE' },
		});
		const emergencyBtn = within(grantDialog).getByRole('button', { name: 'Emergency revoke' });
		mocks.adminRevokeAgentGrant.mockRejectedValueOnce(new Error('Grant revoke failed'));
		await fireEvent.click(emergencyBtn);
		await waitFor(() => {
			expect(within(grantDialog).getByRole('alert')).toHaveTextContent('Grant revoke failed');
		});

		await fireEvent.click(emergencyBtn);
		await waitFor(() => {
			expect(mocks.adminRevokeAgentGrant).toHaveBeenCalledWith('grant-1');
		});

		// Audit tab: load, empty/ok/denied/confirmation_required rendering, export reason check & JSON/CSV export
		mocks.adminQueryAgentAudit.mockRejectedValueOnce(
			Object.assign(new Error('Audit DB unavailable'), { status: 503 }),
		);
		await fireEvent.click(screen.getByRole('tab', { name: 'Audit & Export' }));
		await waitFor(() => {
			expect(screen.getByRole('button', { name: /retry/i })).toBeTruthy();
		});

		// Reset overview/audit to load clean audit tab
		await fireEvent.click(screen.getByRole('button', { name: /retry/i }));
		await waitFor(() => {
			expect(screen.getByRole('tab', { name: 'Audit & Export' })).toBeTruthy();
		});
		await fireEvent.click(screen.getByRole('tab', { name: 'Audit & Export' }));
		await waitFor(() => {
			expect(container.querySelector('[data-agent-audit-row="aud-1"]')).toBeTruthy();
			expect(container.querySelector('[data-agent-audit-row="aud-2"]')).toBeTruthy();
			expect(container.querySelector('[data-agent-audit-row="aud-3"]')).toBeTruthy();
		});

		// Export requires reason when reasonRequiredAreas includes 'agent'
		await fireEvent.click(container.querySelector('[data-agent-export-csv]') as HTMLElement);
		expect(mocks.adminExportAgentAuditText).not.toHaveBeenCalled();

		const exportReason = container.querySelector('[data-agent-export-reason]') as HTMLInputElement;
		await fireEvent.input(exportReason, { target: { value: 'SOC2 quarterly audit' } });
		await fireEvent.click(container.querySelector('[data-agent-export-csv]') as HTMLElement);
		await waitFor(() => {
			expect(mocks.adminExportAgentAuditText).toHaveBeenCalledWith(
				expect.objectContaining({ format: 'csv', reason: 'SOC2 quarterly audit' }),
			);
			expect(URL.createObjectURL).toHaveBeenCalled();
			expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:mock-export');
		});

		mocks.adminExportAgentAuditText.mockRejectedValueOnce(new Error('Export denied'));
		await fireEvent.click(container.querySelector('[data-agent-export-json]') as HTMLElement);
		await waitFor(() => {
			expect(mocks.adminExportAgentAuditText).toHaveBeenLastCalledWith(
				expect.objectContaining({ format: 'json', reason: 'SOC2 quarterly audit' }),
			);
		});
	});

	it('renders all 11 scopes with plain-language descriptions and raw ids in the policy grid, with single-toggle labels and no nested labels', async () => {
		const { container } = render(AgentAccessAdminPage);
		await waitFor(() => {
			expect(container.querySelectorAll('[data-agent-scope]').length).toBe(11);
		});

		const policyItems = Array.from(
			container.querySelectorAll('[data-agent-scope]'),
		) as HTMLElement[];
		expect(policyItems.map((el) => el.getAttribute('data-agent-scope'))).toEqual([
			...AGENT_SCOPES,
		]);

		for (const scope of AGENT_SCOPES) {
			const item = container.querySelector(`[data-agent-scope="${scope}"]`) as HTMLElement;
			const description = scopeDescription(scope);
			expect(item).toHaveTextContent(description);
			expect(within(item).getByText(scope)).toBeTruthy();
			const checkbox = within(item).getByRole('checkbox');
			expect(checkbox).toHaveAccessibleName(
				new RegExp(`${escapeRegExp(description)}.*${escapeRegExp(scope)}`),
			);
			expect(checkbox).toHaveAttribute('aria-label', expect.stringContaining(scope));
		}
		expect(container.querySelector('label label')).toBeNull();

		const expected = new Set<string>(BASE_POLICY.maxScopes);
		for (const scope of AGENT_SCOPES) {
			const item = container.querySelector(`[data-agent-scope="${scope}"]`) as HTMLElement;
			const checkbox = within(item).getByRole('checkbox') as HTMLInputElement;
			const before = checkbox.checked;
			await fireEvent.click(within(item).getByText(scope));
			expect(checkbox.checked).toBe(!before);
			if (expected.has(scope)) expected.delete(scope);
			else expected.add(scope);
		}

		await fireEvent.click(container.querySelector('[data-agent-policy-save]') as HTMLElement);
		await waitFor(() => {
			expect(mocks.adminSetAgentPolicy).toHaveBeenCalledTimes(1);
		});
		const payload = mocks.adminSetAgentPolicy.mock.calls[0]![0] as { maxScopes: string[] };
		expect([...payload.maxScopes].sort()).toEqual([...expected].sort());
	});

	it('renders all 11 scopes with descriptions and raw ids in the client editor and toggles each once from label text and input without touching siblings', async () => {
		const { container } = render(AgentAccessAdminPage);
		await waitFor(() => {
			expect(screen.getByRole('tab', { name: 'OAuth Clients' })).toBeTruthy();
		});
		await fireEvent.click(screen.getByRole('tab', { name: 'OAuth Clients' }));
		await fireEvent.click(container.querySelector('[data-agent-client-add]') as HTMLElement);
		const dialog = await waitFor(() => screen.getByRole('dialog'));

		expect(dialog.querySelector('label label')).toBeNull();
		const scopeItems = Array.from(
			dialog.querySelectorAll('[data-agent-client-scope]'),
		) as HTMLElement[];
		expect(scopeItems.map((el) => el.getAttribute('data-agent-client-scope'))).toEqual([
			...AGENT_SCOPES,
		]);

		const scopeCheckbox = (scope: (typeof AGENT_SCOPES)[number]): HTMLInputElement =>
			within(
				dialog.querySelector(`[data-agent-client-scope="${scope}"]`) as HTMLElement,
			).getByRole('checkbox') as HTMLInputElement;
		const scopeStates = (): Record<string, boolean> =>
			Object.fromEntries(
				AGENT_SCOPES.map((scope) => [scope, scopeCheckbox(scope).checked]),
			);
		const expectOnlyScopeToggled = (
			scope: (typeof AGENT_SCOPES)[number],
			before: Record<string, boolean>,
		) => {
			const after = scopeStates();
			for (const other of AGENT_SCOPES) {
				expect(after[other]).toBe(other === scope ? !before[other] : before[other]);
			}
		};

		for (const scope of AGENT_SCOPES) {
			const item = dialog.querySelector(`[data-agent-client-scope="${scope}"]`) as HTMLElement;
			const description = scopeDescription(scope);
			expect(item).toHaveTextContent(description);
			expect(within(item).getByText(scope)).toBeTruthy();
			const checkbox = within(item).getByRole('checkbox') as HTMLInputElement;
			expect(checkbox).toHaveAccessibleName(
				new RegExp(`${escapeRegExp(description)}.*${escapeRegExp(scope)}`),
			);
			expect(checkbox).toHaveAttribute('aria-label', expect.stringContaining(scope));
			expect(checkbox.checked).toBe(scope === 'mail:read');
		}

		// Every scope toggles exactly once from its label text without mutating siblings.
		for (const scope of AGENT_SCOPES) {
			const before = scopeStates();
			const item = dialog.querySelector(`[data-agent-client-scope="${scope}"]`) as HTMLElement;
			await fireEvent.click(within(item).getByText(scope));
			expectOnlyScopeToggled(scope, before);
		}
		expect(scopeStates()).toEqual(
			Object.fromEntries(AGENT_SCOPES.map((scope) => [scope, scope !== 'mail:read'])),
		);

		// Every checkbox input toggles exactly once back without mutating siblings.
		for (const scope of AGENT_SCOPES) {
			const before = scopeStates();
			await fireEvent.click(scopeCheckbox(scope));
			expectOnlyScopeToggled(scope, before);
		}
		expect(scopeStates()).toEqual(
			Object.fromEntries(AGENT_SCOPES.map((scope) => [scope, scope === 'mail:read'])),
		);

		// Leave a non-default selection to assert the saved payload.
		await fireEvent.click(
			within(
				dialog.querySelector('[data-agent-client-scope="mail:read"]') as HTMLElement,
			).getByText('mail:read'),
		);
		await fireEvent.click(
			within(
				dialog.querySelector('[data-agent-client-scope="mail:write_local"]') as HTMLElement,
			).getByText('mail:write_local'),
		);
		await fireEvent.click(scopeCheckbox('calendar:read'));

		await fireEvent.input(within(dialog).getByLabelText('Client ID'), {
			target: { value: 'client-1' },
		});
		await fireEvent.input(within(dialog).getByLabelText('Client name'), {
			target: { value: 'Scoped Client' },
		});
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save client' }));
		await waitFor(() => {
			expect(mocks.adminUpsertAgentOAuthClient).toHaveBeenCalledTimes(1);
		});
		expect(mocks.adminUpsertAgentOAuthClient).toHaveBeenCalledWith(
			expect.objectContaining({
				allowedScopes: expect.arrayContaining(['mail:write_local', 'calendar:read']),
			}),
		);
		const savedScopes = (
			mocks.adminUpsertAgentOAuthClient.mock.calls[0]![0] as { allowedScopes: string[] }
		).allowedScopes;
		expect([...savedScopes].sort()).toEqual(['calendar:read', 'mail:write_local']);
	});

	it('distinguishes a disabled switch from the fresh-install default and keeps its name when toggled', async () => {
		const { container } = render(AgentAccessAdminPage);
		await waitFor(() => {
			expect(container.querySelector('[data-agent-feature-toggle]')).toBeTruthy();
		});
		const toggleWrap = container.querySelector('[data-agent-feature-toggle]') as HTMLElement;
		const featureSwitch = within(toggleWrap).getByRole('switch', { name: 'Agent Access' });
		expect(featureSwitch).toHaveAttribute('aria-checked', 'false');
		expect(featureSwitch).toHaveAccessibleName('Agent Access');

		const description = screen.getByText(en['admin.agent_access.feature.description']);
		expect(description).toBeVisible();
		expect(description.id).not.toBe('');
		expect(featureSwitch).toHaveAttribute('aria-describedby', description.id);
		expect(featureSwitch).toHaveAccessibleDescription(/new installations start with agent access on/i);
		expect(description).toHaveTextContent(/cancels all open confirmation requests/i);
		expect(screen.getByText('Disabled')).toBeTruthy();

		await fireEvent.click(featureSwitch);
		await waitFor(() => {
			expect(mocks.adminSetAgentFeature).toHaveBeenCalledTimes(1);
		});
		expect(mocks.adminSetAgentFeature).toHaveBeenCalledWith({
			enabled: true,
			reason: undefined,
		});
		await waitFor(() => {
			expect(featureSwitch).toHaveAttribute('aria-checked', 'true');
		});
		expect(featureSwitch).toHaveAccessibleName('Agent Access');
		expect(screen.getByRole('switch', { name: 'Agent Access' })).toBe(featureSwitch);
		expect(screen.getByText('Enabled')).toBeTruthy();
	});

	it('exposes all three table wrappers as uniquely named keyboard-scrollable regions with focus-visible styling', async () => {
		const { container } = render(AgentAccessAdminPage);
		await waitFor(() => {
			expect(screen.getByRole('tab', { name: 'OAuth Clients' })).toBeTruthy();
		});
		const regionNames: string[] = [];

		await fireEvent.click(screen.getByRole('tab', { name: 'OAuth Clients' }));
		await waitFor(() => {
			expect(container.querySelector('[data-agent-client-row="setjoin-mcp"]')).toBeTruthy();
		});
		let region = screen.getByRole('region', {
			name: en['admin.agent_access.clients.title'],
		});
		expect(region).toHaveAttribute('tabindex', '0');
		regionNames.push(region.getAttribute('aria-label')!);

		await fireEvent.click(screen.getByRole('tab', { name: 'User Grants' }));
		await waitFor(() => {
			expect(container.querySelector('[data-agent-grant-row="grant-1"]')).toBeTruthy();
		});
		region = screen.getByRole('region', { name: en['admin.agent_access.grants.title'] });
		expect(region).toHaveAttribute('tabindex', '0');
		regionNames.push(region.getAttribute('aria-label')!);

		await fireEvent.click(screen.getByRole('tab', { name: 'Audit & Export' }));
		await waitFor(() => {
			expect(container.querySelector('[data-agent-audit-row="aud-1"]')).toBeTruthy();
		});
		region = screen.getByRole('region', { name: en['admin.agent_access.audit.title'] });
		expect(region).toHaveAttribute('tabindex', '0');
		regionNames.push(region.getAttribute('aria-label')!);

		expect(new Set(regionNames).size).toBe(3);
		// Static source guard only: verifies the :focus-visible ring declaration exists
		// in CSS. Rendered keyboard focus visibility requires real browser verification.
		const src = readFileSync(
			join(dirname(fileURLToPath(import.meta.url)), '+page.svelte'),
			'utf-8',
		);
		expect(src).toMatch(
			/\.aa-table-wrap:focus-visible\s*\{[^}]*box-shadow:\s*var\(--focus-ring\)/,
		);
	});

	it('paginates user grants with limit/offset, updates rows and range, and resets offset to 0 on filter refresh', async () => {
		mockPagedGrants();
		const { container } = render(AgentAccessAdminPage);
		await waitFor(() => {
			expect(screen.getByRole('tab', { name: 'User Grants' })).toBeTruthy();
		});
		await fireEvent.click(screen.getByRole('tab', { name: 'User Grants' }));
		await waitFor(() => {
			expect(container.querySelector('[data-agent-grant-row="grant-1"]')).toBeTruthy();
		});
		expect(mocks.adminListAgentGrants).toHaveBeenLastCalledWith(
			expect.objectContaining({ limit: GRANTS_PAGE_SIZE, offset: 0, status: 'active' }),
		);
		expect(container.querySelector('[data-agent-grants-range]')).toHaveTextContent(
			'Showing 1–50 of 120',
		);
		expect(container.querySelector('[data-agent-grant-row="grant-50"]')).toBeTruthy();
		expect(container.querySelector('[data-agent-grant-row="grant-51"]')).toBeNull();
		expect(container.querySelector('[data-agent-grants-prev]')).toBeDisabled();
		expect(container.querySelector('[data-agent-grants-next]')).toBeEnabled();

		await fireEvent.click(container.querySelector('[data-agent-grants-next]') as HTMLElement);
		await waitFor(() => {
			expect(container.querySelector('[data-agent-grant-row="grant-51"]')).toBeTruthy();
		});
		expect(mocks.adminListAgentGrants).toHaveBeenLastCalledWith(
			expect.objectContaining({ limit: GRANTS_PAGE_SIZE, offset: 50 }),
		);
		expect(container.querySelector('[data-agent-grants-range]')).toHaveTextContent(
			'Showing 51–100 of 120',
		);
		expect(container.querySelector('[data-agent-grant-row="grant-1"]')).toBeNull();
		expect(container.querySelector('[data-agent-grants-prev]')).toBeEnabled();
		expect(container.querySelector('[data-agent-grants-next]')).toBeEnabled();

		await fireEvent.click(container.querySelector('[data-agent-grants-next]') as HTMLElement);
		await waitFor(() => {
			expect(container.querySelector('[data-agent-grant-row="grant-101"]')).toBeTruthy();
		});
		expect(mocks.adminListAgentGrants).toHaveBeenLastCalledWith(
			expect.objectContaining({ limit: GRANTS_PAGE_SIZE, offset: 100 }),
		);
		expect(container.querySelector('[data-agent-grants-range]')).toHaveTextContent(
			'Showing 101–120 of 120',
		);
		expect(container.querySelector('[data-agent-grants-next]')).toBeDisabled();

		await fireEvent.click(container.querySelector('[data-agent-grants-prev]') as HTMLElement);
		await waitFor(() => {
			expect(container.querySelector('[data-agent-grant-row="grant-51"]')).toBeTruthy();
		});
		expect(mocks.adminListAgentGrants).toHaveBeenLastCalledWith(
			expect.objectContaining({ limit: GRANTS_PAGE_SIZE, offset: 50 }),
		);
		expect(container.querySelector('[data-agent-grants-range]')).toHaveTextContent(
			'Showing 51–100 of 120',
		);

		const queryInput = container.querySelector(
			'[data-agent-grants-query]',
		) as HTMLInputElement;
		const statusSelect = container.querySelector(
			'[data-agent-grants-status]',
		) as HTMLSelectElement;
		await fireEvent.input(queryInput, { target: { value: 'alice' } });
		await fireEvent.change(statusSelect, { target: { value: 'revoked' } });
		await fireEvent.click(container.querySelector('[data-agent-grants-refresh]') as HTMLElement);
		await waitFor(() => {
			expect(mocks.adminListAgentGrants).toHaveBeenLastCalledWith(
				expect.objectContaining({
					q: 'alice',
					status: 'revoked',
					limit: GRANTS_PAGE_SIZE,
					offset: 0,
				}),
			);
		});
		expect(container.querySelector('[data-agent-grants-range]')).toHaveTextContent(
			'Showing 1–50 of 120',
		);
		expect((container.querySelector('[data-agent-grants-query]') as HTMLInputElement).value).toBe(
			'alice',
		);
		expect(
			(container.querySelector('[data-agent-grants-status]') as HTMLSelectElement).value,
		).toBe('revoked');
	});

	it('paginates audit entries with limit/offset, updates rows and range, and resets offset to 0 on filter refresh', async () => {
		mockPagedAudit();
		const { container } = render(AgentAccessAdminPage);
		await waitFor(() => {
			expect(screen.getByRole('tab', { name: 'Audit & Export' })).toBeTruthy();
		});
		await fireEvent.click(screen.getByRole('tab', { name: 'Audit & Export' }));
		await waitFor(() => {
			expect(container.querySelector('[data-agent-audit-row="aud-1"]')).toBeTruthy();
		});
		expect(mocks.adminQueryAgentAudit).toHaveBeenLastCalledWith(
			expect.objectContaining({ limit: AUDIT_PAGE_SIZE, offset: 0 }),
		);
		expect(container.querySelector('[data-agent-audit-range]')).toHaveTextContent(
			'Showing 1–100 of 250',
		);
		expect(container.querySelector('[data-agent-audit-row="aud-100"]')).toBeTruthy();
		expect(container.querySelector('[data-agent-audit-row="aud-101"]')).toBeNull();
		expect(container.querySelector('[data-agent-audit-prev]')).toBeDisabled();
		expect(container.querySelector('[data-agent-audit-next]')).toBeEnabled();

		await fireEvent.click(container.querySelector('[data-agent-audit-next]') as HTMLElement);
		await waitFor(() => {
			expect(container.querySelector('[data-agent-audit-row="aud-101"]')).toBeTruthy();
		});
		expect(mocks.adminQueryAgentAudit).toHaveBeenLastCalledWith(
			expect.objectContaining({ limit: AUDIT_PAGE_SIZE, offset: 100 }),
		);
		expect(container.querySelector('[data-agent-audit-range]')).toHaveTextContent(
			'Showing 101–200 of 250',
		);
		expect(container.querySelector('[data-agent-audit-row="aud-1"]')).toBeNull();

		await fireEvent.click(container.querySelector('[data-agent-audit-next]') as HTMLElement);
		await waitFor(() => {
			expect(container.querySelector('[data-agent-audit-row="aud-201"]')).toBeTruthy();
		});
		expect(mocks.adminQueryAgentAudit).toHaveBeenLastCalledWith(
			expect.objectContaining({ limit: AUDIT_PAGE_SIZE, offset: 200 }),
		);
		expect(container.querySelector('[data-agent-audit-range]')).toHaveTextContent(
			'Showing 201–250 of 250',
		);
		expect(container.querySelector('[data-agent-audit-next]')).toBeDisabled();

		await fireEvent.click(container.querySelector('[data-agent-audit-prev]') as HTMLElement);
		await waitFor(() => {
			expect(container.querySelector('[data-agent-audit-row="aud-101"]')).toBeTruthy();
		});
		expect(mocks.adminQueryAgentAudit).toHaveBeenLastCalledWith(
			expect.objectContaining({ limit: AUDIT_PAGE_SIZE, offset: 100 }),
		);
		expect(container.querySelector('[data-agent-audit-range]')).toHaveTextContent(
			'Showing 101–200 of 250',
		);

		const queryInput = container.querySelector(
			'[data-agent-audit-query]',
		) as HTMLInputElement;
		const outcomeSelect = container.querySelector(
			'[data-agent-audit-outcome]',
		) as HTMLSelectElement;
		await fireEvent.input(queryInput, { target: { value: 'mail' } });
		await fireEvent.change(outcomeSelect, { target: { value: 'denied' } });
		await fireEvent.click(container.querySelector('[data-agent-audit-refresh]') as HTMLElement);
		await waitFor(() => {
			expect(mocks.adminQueryAgentAudit).toHaveBeenLastCalledWith(
				expect.objectContaining({
					q: 'mail',
					outcome: 'denied',
					limit: AUDIT_PAGE_SIZE,
					offset: 0,
				}),
			);
		});
		expect(container.querySelector('[data-agent-audit-range]')).toHaveTextContent(
			'Showing 1–100 of 250',
		);
	});

	it('paginates grants with the applied filters when draft filters change before refresh', async () => {
		mockPagedGrants();
		const { container } = render(AgentAccessAdminPage);
		await waitFor(() => {
			expect(screen.getByRole('tab', { name: 'User Grants' })).toBeTruthy();
		});
		await fireEvent.click(screen.getByRole('tab', { name: 'User Grants' }));
		await waitFor(() => {
			expect(container.querySelector('[data-agent-grant-row="grant-1"]')).toBeTruthy();
		});
		mocks.adminListAgentGrants.mockClear();

		const queryInput = container.querySelector('[data-agent-grants-query]') as HTMLInputElement;
		const statusSelect = container.querySelector('[data-agent-grants-status]') as HTMLSelectElement;
		await fireEvent.input(queryInput, { target: { value: 'alice' } });
		await fireEvent.change(statusSelect, { target: { value: 'revoked' } });

		// Next keeps paginating the displayed (applied) dataset instead of mixing
		// the edited draft filters with page 2's offset.
		await fireEvent.click(container.querySelector('[data-agent-grants-next]') as HTMLElement);
		await waitFor(() => {
			expect(container.querySelector('[data-agent-grant-row="grant-51"]')).toBeTruthy();
		});
		expect(mocks.adminListAgentGrants).toHaveBeenLastCalledWith({
			q: undefined,
			status: 'active',
			limit: GRANTS_PAGE_SIZE,
			offset: 50,
		});
		expect(container.querySelector('[data-agent-grants-range]')).toHaveTextContent(
			'Showing 51–100 of 120',
		);

		await fireEvent.click(container.querySelector('[data-agent-grants-next]') as HTMLElement);
		await waitFor(() => {
			expect(container.querySelector('[data-agent-grant-row="grant-101"]')).toBeTruthy();
		});
		expect(mocks.adminListAgentGrants).toHaveBeenLastCalledWith({
			q: undefined,
			status: 'active',
			limit: GRANTS_PAGE_SIZE,
			offset: 100,
		});

		await fireEvent.click(container.querySelector('[data-agent-grants-prev]') as HTMLElement);
		await waitFor(() => {
			expect(container.querySelector('[data-agent-grant-row="grant-51"]')).toBeTruthy();
		});
		expect(mocks.adminListAgentGrants).toHaveBeenLastCalledWith({
			q: undefined,
			status: 'active',
			limit: GRANTS_PAGE_SIZE,
			offset: 50,
		});

		// Applying the drafts starts at page 1 with the edited filters.
		await fireEvent.click(container.querySelector('[data-agent-grants-refresh]') as HTMLElement);
		await waitFor(() => {
			expect(mocks.adminListAgentGrants).toHaveBeenLastCalledWith({
				q: 'alice',
				status: 'revoked',
				limit: GRANTS_PAGE_SIZE,
				offset: 0,
			});
		});
		expect(container.querySelector('[data-agent-grants-range]')).toHaveTextContent(
			'Showing 1–50 of 120',
		);
	});

	it('paginates audit entries with the applied filters when draft filters change before refresh', async () => {
		mockPagedAudit();
		const { container } = render(AgentAccessAdminPage);
		await waitFor(() => {
			expect(screen.getByRole('tab', { name: 'Audit & Export' })).toBeTruthy();
		});
		await fireEvent.click(screen.getByRole('tab', { name: 'Audit & Export' }));
		await waitFor(() => {
			expect(container.querySelector('[data-agent-audit-row="aud-1"]')).toBeTruthy();
		});
		mocks.adminQueryAgentAudit.mockClear();

		const queryInput = container.querySelector('[data-agent-audit-query]') as HTMLInputElement;
		const outcomeSelect = container.querySelector('[data-agent-audit-outcome]') as HTMLSelectElement;
		await fireEvent.input(queryInput, { target: { value: 'mail' } });
		await fireEvent.change(outcomeSelect, { target: { value: 'denied' } });

		await fireEvent.click(container.querySelector('[data-agent-audit-next]') as HTMLElement);
		await waitFor(() => {
			expect(container.querySelector('[data-agent-audit-row="aud-101"]')).toBeTruthy();
		});
		expect(mocks.adminQueryAgentAudit).toHaveBeenLastCalledWith({
			q: undefined,
			outcome: undefined,
			limit: AUDIT_PAGE_SIZE,
			offset: 100,
		});
		expect(container.querySelector('[data-agent-audit-range]')).toHaveTextContent(
			'Showing 101–200 of 250',
		);

		await fireEvent.click(container.querySelector('[data-agent-audit-prev]') as HTMLElement);
		await waitFor(() => {
			expect(container.querySelector('[data-agent-audit-row="aud-1"]')).toBeTruthy();
		});
		expect(mocks.adminQueryAgentAudit).toHaveBeenLastCalledWith({
			q: undefined,
			outcome: undefined,
			limit: AUDIT_PAGE_SIZE,
			offset: 0,
		});

		await fireEvent.click(container.querySelector('[data-agent-audit-refresh]') as HTMLElement);
		await waitFor(() => {
			expect(mocks.adminQueryAgentAudit).toHaveBeenLastCalledWith({
				q: 'mail',
				outcome: 'denied',
				limit: AUDIT_PAGE_SIZE,
				offset: 0,
			});
		});
		expect(container.querySelector('[data-agent-audit-range]')).toHaveTextContent(
			'Showing 1–100 of 250',
		);
	});

	it('persists applied filters and offsets, ignores unapplied drafts, and restores them on remount', async () => {
		mockPagedGrants();
		mockPagedAudit();
		const first = render(AgentAccessAdminPage);
		await waitFor(() => {
			expect(screen.getByRole('tab', { name: 'User Grants' })).toBeTruthy();
		});
		await fireEvent.click(screen.getByRole('tab', { name: 'User Grants' }));
		await waitFor(() => {
			expect(first.container.querySelector('[data-agent-grant-row="grant-1"]')).toBeTruthy();
		});
		await fireEvent.input(
			first.container.querySelector('[data-agent-grants-query]') as HTMLInputElement,
			{ target: { value: 'alice' } },
		);
		await fireEvent.change(
			first.container.querySelector('[data-agent-grants-status]') as HTMLSelectElement,
			{ target: { value: 'expired' } },
		);
		await fireEvent.click(
			first.container.querySelector('[data-agent-grants-refresh]') as HTMLElement,
		);
		await waitFor(() => {
			expect(mocks.adminListAgentGrants).toHaveBeenLastCalledWith(
				expect.objectContaining({
					q: 'alice',
					status: 'expired',
					limit: GRANTS_PAGE_SIZE,
					offset: 0,
				}),
			);
		});
		await fireEvent.click(
			first.container.querySelector('[data-agent-grants-next]') as HTMLElement,
		);
		await waitFor(() => {
			expect(first.container.querySelector('[data-agent-grant-row="grant-51"]')).toBeTruthy();
		});
		// Editing a draft filter without applying it must not replace the persisted
		// applied filters or move the saved slice on return.
		await fireEvent.input(
			first.container.querySelector('[data-agent-grants-query]') as HTMLInputElement,
			{ target: { value: 'bob' } },
		);
		await fireEvent.change(
			first.container.querySelector('[data-agent-grants-status]') as HTMLSelectElement,
			{ target: { value: 'all' } },
		);
		await waitFor(() => {
			const raw = sessionStorage.getItem(uiStateKey());
			expect(raw).toBeTruthy();
			const saved = JSON.parse(raw!);
			expect(saved).toMatchObject({
				tab: 'grants',
				appliedGrantsQuery: 'alice',
				appliedGrantsStatus: 'expired',
				grantsOffset: 50,
			});
			expect(saved).not.toHaveProperty('grantsQuery');
			expect(saved).not.toHaveProperty('grantsStatus');
		});
		first.unmount();

		mocks.adminListAgentGrants.mockClear();
		const second = render(AgentAccessAdminPage);
		await waitFor(() => {
			expect(mocks.adminListAgentGrants).toHaveBeenCalledWith(
				expect.objectContaining({
					q: 'alice',
					status: 'expired',
					limit: GRANTS_PAGE_SIZE,
					offset: 50,
				}),
			);
		});
		await waitFor(() => {
			expect(second.container.querySelector('[data-agent-grant-row="grant-51"]')).toBeTruthy();
		});
		expect(second.container.querySelector('[data-agent-grants-range]')).toHaveTextContent(
			'Showing 51–100 of 120',
		);
		expect(
			(second.container.querySelector('[data-agent-grants-query]') as HTMLInputElement).value,
		).toBe('alice');
		expect(
			(second.container.querySelector('[data-agent-grants-status]') as HTMLSelectElement).value,
		).toBe('expired');
		expect(screen.getByRole('tab', { name: 'User Grants' })).toHaveAttribute(
			'aria-selected',
			'true',
		);

		await fireEvent.click(screen.getByRole('tab', { name: 'Audit & Export' }));
		await waitFor(() => {
			expect(second.container.querySelector('[data-agent-audit-row="aud-1"]')).toBeTruthy();
		});
		await fireEvent.input(
			second.container.querySelector('[data-agent-audit-query]') as HTMLInputElement,
			{ target: { value: 'mail' } },
		);
		await fireEvent.change(
			second.container.querySelector('[data-agent-audit-outcome]') as HTMLSelectElement,
			{ target: { value: 'denied' } },
		);
		await fireEvent.click(
			second.container.querySelector('[data-agent-audit-refresh]') as HTMLElement,
		);
		await waitFor(() => {
			expect(mocks.adminQueryAgentAudit).toHaveBeenLastCalledWith(
				expect.objectContaining({
					q: 'mail',
					outcome: 'denied',
					limit: AUDIT_PAGE_SIZE,
					offset: 0,
				}),
			);
		});
		await fireEvent.click(
			second.container.querySelector('[data-agent-audit-next]') as HTMLElement,
		);
		await waitFor(() => {
			expect(second.container.querySelector('[data-agent-audit-row="aud-101"]')).toBeTruthy();
		});
		await fireEvent.input(
			second.container.querySelector('[data-agent-audit-query]') as HTMLInputElement,
			{ target: { value: 'other' } },
		);
		await fireEvent.change(
			second.container.querySelector('[data-agent-audit-outcome]') as HTMLSelectElement,
			{ target: { value: 'ok' } },
		);
		await waitFor(() => {
			const raw = sessionStorage.getItem(uiStateKey());
			const saved = JSON.parse(raw!);
			expect(saved).toMatchObject({
				tab: 'audit',
				appliedAuditQuery: 'mail',
				appliedAuditOutcome: 'denied',
				auditOffset: 100,
			});
			expect(saved).not.toHaveProperty('auditQueryText');
			expect(saved).not.toHaveProperty('auditOutcome');
		});
		second.unmount();

		mocks.adminQueryAgentAudit.mockClear();
		const third = render(AgentAccessAdminPage);
		await waitFor(() => {
			expect(mocks.adminQueryAgentAudit).toHaveBeenCalledWith(
				expect.objectContaining({
					q: 'mail',
					outcome: 'denied',
					limit: AUDIT_PAGE_SIZE,
					offset: 100,
				}),
			);
		});
		await waitFor(() => {
			expect(third.container.querySelector('[data-agent-audit-row="aud-101"]')).toBeTruthy();
		});
		expect(third.container.querySelector('[data-agent-audit-range]')).toHaveTextContent(
			'Showing 101–200 of 250',
		);
		expect(
			(third.container.querySelector('[data-agent-audit-query]') as HTMLInputElement).value,
		).toBe('mail');
		expect(
			(third.container.querySelector('[data-agent-audit-outcome]') as HTMLSelectElement).value,
		).toBe('denied');
		expect(screen.getByRole('tab', { name: 'Audit & Export' })).toHaveAttribute(
			'aria-selected',
			'true',
		);
	});

	it('preserves the active server ordering across grants page navigation and restoration', async () => {
		mockPagedGrants(ORDERED_GRANTS);
		const first = render(AgentAccessAdminPage);
		await waitFor(() => {
			expect(screen.getByRole('tab', { name: 'User Grants' })).toBeTruthy();
		});
		await fireEvent.click(screen.getByRole('tab', { name: 'User Grants' }));
		await waitFor(() => {
			expect(grantRowIds(first.container)).toEqual(
				ORDERED_GRANTS.slice(0, GRANTS_PAGE_SIZE).map((grant) => grant.id),
			);
		});
		expect(mocks.adminListAgentGrants).toHaveBeenLastCalledWith(
			expect.objectContaining({ limit: GRANTS_PAGE_SIZE, offset: 0 }),
		);

		await fireEvent.click(
			first.container.querySelector('[data-agent-grants-next]') as HTMLElement,
		);
		await waitFor(() => {
			expect(grantRowIds(first.container)).toEqual(
				ORDERED_GRANTS.slice(GRANTS_PAGE_SIZE, GRANTS_PAGE_SIZE * 2).map(
					(grant) => grant.id,
				),
			);
		});
		expect(mocks.adminListAgentGrants).toHaveBeenLastCalledWith(
			expect.objectContaining({ limit: GRANTS_PAGE_SIZE, offset: GRANTS_PAGE_SIZE }),
		);
		await waitFor(() => {
			expect(JSON.parse(sessionStorage.getItem(uiStateKey())!)).toMatchObject({
				grantsOffset: GRANTS_PAGE_SIZE,
			});
		});

		await fireEvent.click(
			first.container.querySelector('[data-agent-grants-prev]') as HTMLElement,
		);
		await waitFor(() => {
			expect(grantRowIds(first.container)).toEqual(
				ORDERED_GRANTS.slice(0, GRANTS_PAGE_SIZE).map((grant) => grant.id),
			);
		});
		await fireEvent.click(
			first.container.querySelector('[data-agent-grants-next]') as HTMLElement,
		);
		await waitFor(() => {
			expect(grantRowIds(first.container)).toEqual(
				ORDERED_GRANTS.slice(GRANTS_PAGE_SIZE, GRANTS_PAGE_SIZE * 2).map(
					(grant) => grant.id,
				),
			);
		});
		first.unmount();

		mocks.adminListAgentGrants.mockClear();
		const restored = render(AgentAccessAdminPage);
		await waitFor(() => {
			expect(grantRowIds(restored.container)).toEqual(
				ORDERED_GRANTS.slice(GRANTS_PAGE_SIZE, GRANTS_PAGE_SIZE * 2).map(
					(grant) => grant.id,
				),
			);
		});
		expect(mocks.adminListAgentGrants).toHaveBeenCalledWith(
			expect.objectContaining({ limit: GRANTS_PAGE_SIZE, offset: GRANTS_PAGE_SIZE }),
		);
		expect(screen.getByRole('tab', { name: 'User Grants' })).toHaveAttribute(
			'aria-selected',
			'true',
		);
	});

	it('preserves the active server ordering across audit page navigation and restoration', async () => {
		mockPagedAudit(ORDERED_AUDIT);
		const first = render(AgentAccessAdminPage);
		await waitFor(() => {
			expect(screen.getByRole('tab', { name: 'Audit & Export' })).toBeTruthy();
		});
		await fireEvent.click(screen.getByRole('tab', { name: 'Audit & Export' }));
		await waitFor(() => {
			expect(auditRowIds(first.container)).toEqual(
				ORDERED_AUDIT.slice(0, AUDIT_PAGE_SIZE).map((entry) => entry.id),
			);
		});
		expect(mocks.adminQueryAgentAudit).toHaveBeenLastCalledWith(
			expect.objectContaining({ limit: AUDIT_PAGE_SIZE, offset: 0 }),
		);

		await fireEvent.click(
			first.container.querySelector('[data-agent-audit-next]') as HTMLElement,
		);
		await waitFor(() => {
			expect(auditRowIds(first.container)).toEqual(
				ORDERED_AUDIT.slice(AUDIT_PAGE_SIZE, AUDIT_PAGE_SIZE * 2).map((entry) => entry.id),
			);
		});
		expect(mocks.adminQueryAgentAudit).toHaveBeenLastCalledWith(
			expect.objectContaining({ limit: AUDIT_PAGE_SIZE, offset: AUDIT_PAGE_SIZE }),
		);
		await waitFor(() => {
			expect(JSON.parse(sessionStorage.getItem(uiStateKey())!)).toMatchObject({
				auditOffset: AUDIT_PAGE_SIZE,
			});
		});

		await fireEvent.click(
			first.container.querySelector('[data-agent-audit-prev]') as HTMLElement,
		);
		await waitFor(() => {
			expect(auditRowIds(first.container)).toEqual(
				ORDERED_AUDIT.slice(0, AUDIT_PAGE_SIZE).map((entry) => entry.id),
			);
		});
		await fireEvent.click(
			first.container.querySelector('[data-agent-audit-next]') as HTMLElement,
		);
		await waitFor(() => {
			expect(auditRowIds(first.container)).toEqual(
				ORDERED_AUDIT.slice(AUDIT_PAGE_SIZE, AUDIT_PAGE_SIZE * 2).map((entry) => entry.id),
			);
		});
		first.unmount();

		mocks.adminQueryAgentAudit.mockClear();
		const restored = render(AgentAccessAdminPage);
		await waitFor(() => {
			expect(auditRowIds(restored.container)).toEqual(
				ORDERED_AUDIT.slice(AUDIT_PAGE_SIZE, AUDIT_PAGE_SIZE * 2).map((entry) => entry.id),
			);
		});
		expect(mocks.adminQueryAgentAudit).toHaveBeenCalledWith(
			expect.objectContaining({ limit: AUDIT_PAGE_SIZE, offset: AUDIT_PAGE_SIZE }),
		);
	});

	it('restores safe defaults when persisted UI state is invalid', async () => {
		sessionStorage.setItem(
			uiStateKey(),
			JSON.stringify({
				tab: 'grants',
				appliedGrantsQuery: 42,
				appliedGrantsStatus: 'active',
				grantsOffset: 50,
				appliedAuditQuery: '',
				appliedAuditOutcome: '',
				auditOffset: 0,
			}),
		);
		const first = render(AgentAccessAdminPage);
		await waitFor(() => {
			expect(first.container.querySelector('[data-agent-feature-toggle]')).toBeTruthy();
		});
		expect(screen.getByRole('tab', { name: 'Feature & Policy' })).toHaveAttribute(
			'aria-selected',
			'true',
		);
		expect(mocks.adminListAgentGrants).not.toHaveBeenCalled();
		first.unmount();

		sessionStorage.setItem(uiStateKey(), '{broken');
		const second = render(AgentAccessAdminPage);
		await waitFor(() => {
			expect(second.container.querySelector('[data-agent-feature-toggle]')).toBeTruthy();
		});
		expect(screen.getByRole('tab', { name: 'Feature & Policy' })).toHaveAttribute(
			'aria-selected',
			'true',
		);
		expect(mocks.adminListAgentGrants).not.toHaveBeenCalled();
	});

	it('scopes persisted filters and offsets to the signed-in administrator', async () => {
		mockPagedGrants();
		const first = render(AgentAccessAdminPage);
		await waitFor(() => {
			expect(screen.getByRole('tab', { name: 'User Grants' })).toBeTruthy();
		});
		await fireEvent.click(screen.getByRole('tab', { name: 'User Grants' }));
		await waitFor(() => {
			expect(first.container.querySelector('[data-agent-grant-row="grant-1"]')).toBeTruthy();
		});
		await fireEvent.input(
			first.container.querySelector('[data-agent-grants-query]') as HTMLInputElement,
			{ target: { value: 'alice' } },
		);
		await fireEvent.change(
			first.container.querySelector('[data-agent-grants-status]') as HTMLSelectElement,
			{ target: { value: 'expired' } },
		);
		await fireEvent.click(
			first.container.querySelector('[data-agent-grants-refresh]') as HTMLElement,
		);
		await waitFor(() => {
			expect(mocks.adminListAgentGrants).toHaveBeenLastCalledWith(
				expect.objectContaining({ q: 'alice', status: 'expired', offset: 0 }),
			);
		});
		await fireEvent.click(
			first.container.querySelector('[data-agent-grants-next]') as HTMLElement,
		);
		await waitFor(() => {
			expect(first.container.querySelector('[data-agent-grant-row="grant-51"]')).toBeTruthy();
		});
		await waitFor(() => {
			expect(JSON.parse(sessionStorage.getItem(uiStateKey())!)).toMatchObject({
				tab: 'grants',
				appliedGrantsQuery: 'alice',
				appliedGrantsStatus: 'expired',
				grantsOffset: 50,
			});
		});
		first.unmount();

		mocks.adminListAgentGrants.mockClear();
		user.set({ email: 'admin-b@example.test', isAdmin: true, hasMailbox: true });
		const second = render(AgentAccessAdminPage);
		await waitFor(() => {
			expect(second.container.querySelector('[data-agent-feature-toggle]')).toBeTruthy();
		});
		expect(screen.getByRole('tab', { name: 'Feature & Policy' })).toHaveAttribute(
			'aria-selected',
			'true',
		);
		expect(mocks.adminListAgentGrants).not.toHaveBeenCalled();
		await waitFor(() => {
			expect(
				JSON.parse(sessionStorage.getItem(uiStateKey('admin-b@example.test'))!),
			).toMatchObject({
				tab: 'overview',
				appliedGrantsQuery: '',
				appliedGrantsStatus: 'active',
				grantsOffset: 0,
			});
		});
		expect(JSON.parse(sessionStorage.getItem(uiStateKey())!)).toMatchObject({
			tab: 'grants',
			appliedGrantsQuery: 'alice',
			appliedGrantsStatus: 'expired',
			grantsOffset: 50,
		});
		expect(sessionStorage.getItem(UI_STATE_KEY)).toBeNull();

		await fireEvent.click(screen.getByRole('tab', { name: 'User Grants' }));
		await waitFor(() => {
			expect(mocks.adminListAgentGrants).toHaveBeenCalledWith(
				expect.objectContaining({
					q: undefined,
					status: 'active',
					limit: GRANTS_PAGE_SIZE,
					offset: 0,
				}),
			);
		});
		expect(
			(second.container.querySelector('[data-agent-grants-query]') as HTMLInputElement).value,
		).toBe('');
		expect(
			(second.container.querySelector('[data-agent-grants-status]') as HTMLSelectElement).value,
		).toBe('active');
	});

	it('scopes persisted state by normalized jmap username when the user store is absent', async () => {
		mockPagedGrants();
		user.set(null);
		jmapSession.set({ username: ' Admin-B@Example.Test ' } as never);
		sessionStorage.setItem(
			uiStateKey('admin-b@example.test'),
			JSON.stringify(
				persistedState({
					tab: 'grants',
					appliedGrantsQuery: 'bob',
					appliedGrantsStatus: 'revoked',
					grantsOffset: 50,
				}),
			),
		);

		const { container } = render(AgentAccessAdminPage);

		await waitFor(() => {
			expect(mocks.adminListAgentGrants).toHaveBeenCalledWith(
				expect.objectContaining({
					q: 'bob',
					status: 'revoked',
					limit: GRANTS_PAGE_SIZE,
					offset: 50,
				}),
			);
		});
		expect(container.querySelector('[data-agent-grant-row="grant-51"]')).toBeTruthy();
		expect(sessionStorage.getItem(UI_STATE_KEY)).toBeNull();
	});

	it('never reads or writes the unscoped global key without an authenticated identity', async () => {
		user.set(null);
		jmapSession.set(null);
		const legacy = JSON.stringify(
			persistedState({
				tab: 'grants',
				appliedGrantsQuery: 'legacy-secret',
				appliedGrantsStatus: 'revoked',
				grantsOffset: 50,
			}),
		);
		sessionStorage.setItem(UI_STATE_KEY, legacy);

		const { container } = render(AgentAccessAdminPage);

		await waitFor(() => {
			expect(container.querySelector('[data-agent-feature-toggle]')).toBeTruthy();
		});
		expect(screen.getByRole('tab', { name: 'Feature & Policy' })).toHaveAttribute(
			'aria-selected',
			'true',
		);
		expect(mocks.adminListAgentGrants).not.toHaveBeenCalled();
		expect(sessionStorage.getItem(UI_STATE_KEY)).toBe(legacy);
		expect(sessionStorage.getItem(uiStateKey())).toBeNull();
	});

	it('falls back to defaults and still loads the overview when sessionStorage access throws SecurityError', async () => {
		const originalDescriptor = Object.getOwnPropertyDescriptor(globalThis, 'sessionStorage');
		Object.defineProperty(globalThis, 'sessionStorage', {
			configurable: true,
			get() {
				throw new DOMException('Storage access denied', 'SecurityError');
			},
		});
		try {
			const { container } = render(AgentAccessAdminPage);
			await waitFor(() => {
				expect(container.querySelector('[data-agent-feature-toggle]')).toBeTruthy();
			});
			expect(mocks.adminGetAgentOverview).toHaveBeenCalledTimes(1);
			expect(screen.getByRole('tab', { name: 'Feature & Policy' })).toHaveAttribute(
				'aria-selected',
				'true',
			);
		} finally {
			if (originalDescriptor) {
				Object.defineProperty(globalThis, 'sessionStorage', originalDescriptor);
			} else {
				delete (globalThis as { sessionStorage?: Storage }).sessionStorage;
			}
		}
	});

	it('names each grant and client revoke button with its target object while keeping data attributes', async () => {
		const { container } = render(AgentAccessAdminPage);
		await waitFor(() => {
			expect(screen.getByRole('tab', { name: 'OAuth Clients' })).toBeTruthy();
		});
		await fireEvent.click(screen.getByRole('tab', { name: 'OAuth Clients' }));
		const clientRevoke = container.querySelector(
			'[data-agent-client-revoke="setjoin-mcp"]',
		) as HTMLElement;
		expect(clientRevoke).toHaveTextContent(en['admin.agent_access.clients.revoke']);
		expect(clientRevoke).toHaveAccessibleName(
			new RegExp(
				`${escapeRegExp(en['admin.agent_access.clients.revoke'])}.*Setjoin MCP CLI.*setjoin-mcp`,
			),
		);

		await fireEvent.click(screen.getByRole('tab', { name: 'User Grants' }));
		await waitFor(() => {
			expect(container.querySelector('[data-agent-grant-row="grant-1"]')).toBeTruthy();
		});
		const grantRevoke = container.querySelector(
			'[data-agent-grant-revoke="grant-1"]',
		) as HTMLElement;
		expect(grantRevoke).toHaveTextContent(en['admin.agent_access.grants.revoke']);
		expect(grantRevoke).toHaveAccessibleName(
			new RegExp(
				`${escapeRegExp(en['admin.agent_access.grants.revoke'])}.*Claude Desktop.*alice@example\\.com`,
			),
		);
	});

	it('reverts the Agent Access switch to featureEnabled=false when enabling fails validation or the API rejects (T36-3)', async () => {
		const { container } = render(AgentAccessAdminPage);
		await waitFor(() => {
			expect(container.querySelector('[data-agent-feature-toggle]')).toBeTruthy();
		});
		const featureSwitch = within(
			container.querySelector('[data-agent-feature-toggle]') as HTMLElement,
		).getByRole('switch', { name: 'Agent Access' }) as HTMLInputElement;
		expect(featureSwitch).toHaveAttribute('aria-checked', 'false');
		const reasonInput = screen.getByLabelText(/Audit reason/i) as HTMLInputElement;

		await fireEvent.input(reasonInput, { target: { value: 'r'.repeat(520) } });
		await fireEvent.click(featureSwitch);
		expect(mocks.adminSetAgentFeature).not.toHaveBeenCalled();
		await waitFor(() => {
			expect(featureSwitch).toHaveAttribute('aria-checked', 'false');
		});
		expect(featureSwitch.checked).toBe(false);

		await fireEvent.input(reasonInput, { target: { value: 'Enable rollout' } });
		mocks.adminSetAgentFeature.mockRejectedValueOnce(new Error('Feature toggle rejected'));
		await fireEvent.click(featureSwitch);
		await waitFor(() => {
			expect(screen.getByRole('alert')).toHaveTextContent('Feature toggle rejected');
		});
		expect(featureSwitch).toHaveAttribute('aria-checked', 'false');
		expect(featureSwitch.checked).toBe(false);
	});

	it('reverts the Agent Access switch to featureEnabled=true when disabling fails', async () => {
		mocks.adminGetAgentOverview.mockResolvedValue({
			...OVERVIEW_DATA,
			featureEnabled: true,
		});
		const { container } = render(AgentAccessAdminPage);
		await waitFor(() => {
			expect(
				within(container.querySelector('[data-agent-feature-toggle]') as HTMLElement).getByRole(
					'switch',
					{ name: 'Agent Access' },
				),
			).toHaveAttribute('aria-checked', 'true');
		});
		const featureSwitch = within(
			container.querySelector('[data-agent-feature-toggle]') as HTMLElement,
		).getByRole('switch', { name: 'Agent Access' }) as HTMLInputElement;
		mocks.adminSetAgentFeature.mockRejectedValueOnce(new Error('Feature disable rejected'));

		await fireEvent.click(featureSwitch);

		await waitFor(() => {
			expect(screen.getByRole('alert')).toHaveTextContent('Feature disable rejected');
		});
		expect(featureSwitch).toHaveAttribute('aria-checked', 'true');
		expect(featureSwitch.checked).toBe(true);
	});

	it('does not commit the grants offset or persisted state when the next page request fails', async () => {
		mockPagedGrants();
		const { container } = render(AgentAccessAdminPage);
		await waitFor(() => {
			expect(screen.getByRole('tab', { name: 'User Grants' })).toBeTruthy();
		});
		await fireEvent.click(screen.getByRole('tab', { name: 'User Grants' }));
		await waitFor(() => {
			expect(container.querySelector('[data-agent-grant-row="grant-1"]')).toBeTruthy();
		});
		await waitFor(() => {
			expect(JSON.parse(sessionStorage.getItem(uiStateKey())!).grantsOffset).toBe(0);
		});

		mocks.adminListAgentGrants.mockRejectedValueOnce(new Error('Page 2 unavailable'));
		await fireEvent.click(container.querySelector('[data-agent-grants-next]') as HTMLElement);
		await waitFor(() => {
			expect(screen.getByRole('alert')).toHaveTextContent('Page 2 unavailable');
		});
		expect(container.querySelector('[data-agent-grant-row="grant-1"]')).toBeTruthy();
		expect(container.querySelector('[data-agent-grant-row="grant-51"]')).toBeNull();
		expect(container.querySelector('[data-agent-grants-range]')).toHaveTextContent(
			'Showing 1–50 of 120',
		);
		expect(JSON.parse(sessionStorage.getItem(uiStateKey())!).grantsOffset).toBe(0);

		await fireEvent.click(container.querySelector('[data-agent-grants-next]') as HTMLElement);
		await waitFor(() => {
			expect(container.querySelector('[data-agent-grant-row="grant-51"]')).toBeTruthy();
		});
		expect(container.querySelector('[data-agent-grants-range]')).toHaveTextContent(
			'Showing 51–100 of 120',
		);
		expect(JSON.parse(sessionStorage.getItem(uiStateKey())!).grantsOffset).toBe(50);
	});

	it('does not commit the audit offset or persisted state when the next page request fails', async () => {
		mockPagedAudit();
		const { container } = render(AgentAccessAdminPage);
		await waitFor(() => {
			expect(screen.getByRole('tab', { name: 'Audit & Export' })).toBeTruthy();
		});
		await fireEvent.click(screen.getByRole('tab', { name: 'Audit & Export' }));
		await waitFor(() => {
			expect(container.querySelector('[data-agent-audit-row="aud-1"]')).toBeTruthy();
		});
		await waitFor(() => {
			expect(JSON.parse(sessionStorage.getItem(uiStateKey())!).auditOffset).toBe(0);
		});

		mocks.adminQueryAgentAudit.mockRejectedValueOnce(new Error('Audit page 2 unavailable'));
		await fireEvent.click(container.querySelector('[data-agent-audit-next]') as HTMLElement);
		await waitFor(() => {
			expect(screen.getByRole('alert')).toHaveTextContent('Audit page 2 unavailable');
		});
		expect(container.querySelector('[data-agent-audit-row="aud-1"]')).toBeTruthy();
		expect(container.querySelector('[data-agent-audit-row="aud-101"]')).toBeNull();
		expect(container.querySelector('[data-agent-audit-range]')).toHaveTextContent(
			'Showing 1–100 of 250',
		);
		expect(JSON.parse(sessionStorage.getItem(uiStateKey())!).auditOffset).toBe(0);

		await fireEvent.click(container.querySelector('[data-agent-audit-next]') as HTMLElement);
		await waitFor(() => {
			expect(container.querySelector('[data-agent-audit-row="aud-101"]')).toBeTruthy();
		});
		expect(container.querySelector('[data-agent-audit-range]')).toHaveTextContent(
			'Showing 101–200 of 250',
		);
		expect(JSON.parse(sessionStorage.getItem(uiStateKey())!).auditOffset).toBe(100);
	});

	it('clamps a restored grants offset past the last page and reloads exactly once', async () => {
		mockPagedGrants();
		sessionStorage.setItem(
			uiStateKey(),
			JSON.stringify(persistedState({ tab: 'grants', grantsOffset: 500 })),
		);
		const { container } = render(AgentAccessAdminPage);

		await waitFor(() => {
			expect(container.querySelector('[data-agent-grant-row="grant-101"]')).toBeTruthy();
		});
		expect(container.querySelector('[data-agent-grants-range]')).toHaveTextContent(
			'Showing 101–120 of 120',
		);
		expect(mocks.adminListAgentGrants.mock.calls.map(([params]) => params?.offset)).toEqual([
			500, 100,
		]);
		expect(JSON.parse(sessionStorage.getItem(uiStateKey())!).grantsOffset).toBe(100);
	});

	it('clamps a restored audit offset past the last page and reloads exactly once', async () => {
		mockPagedAudit();
		sessionStorage.setItem(
			uiStateKey(),
			JSON.stringify(persistedState({ tab: 'audit', auditOffset: 500 })),
		);
		const { container } = render(AgentAccessAdminPage);

		await waitFor(() => {
			expect(container.querySelector('[data-agent-audit-row="aud-201"]')).toBeTruthy();
		});
		expect(container.querySelector('[data-agent-audit-range]')).toHaveTextContent(
			'Showing 201–250 of 250',
		);
		expect(mocks.adminQueryAgentAudit.mock.calls.map(([params]) => params?.offset)).toEqual([
			500, 200,
		]);
		expect(JSON.parse(sessionStorage.getItem(uiStateKey())!).auditOffset).toBe(200);
	});

	it('computes the pagination range end from the returned item count rather than the page size', async () => {
		mocks.adminListAgentGrants.mockResolvedValue({
			grants: ALL_GRANTS.slice(0, 20),
			total: ALL_GRANTS.length,
		});
		const { container } = render(AgentAccessAdminPage);
		await waitFor(() => {
			expect(screen.getByRole('tab', { name: 'User Grants' })).toBeTruthy();
		});
		await fireEvent.click(screen.getByRole('tab', { name: 'User Grants' }));
		await waitFor(() => {
			expect(container.querySelector('[data-agent-grants-range]')).toHaveTextContent(
				'Showing 1–20 of 120',
			);
		});
		expect(container.querySelector('[data-agent-grant-row="grant-1"]')).toBeTruthy();
		expect(container.querySelector('[data-agent-grant-row="grant-20"]')).toBeTruthy();

		mocks.adminQueryAgentAudit.mockResolvedValue({
			entries: ALL_AUDIT.slice(0, 30),
			total: ALL_AUDIT.length,
			auditPolicy: OVERVIEW_DATA.auditPolicy,
		});
		await fireEvent.click(screen.getByRole('tab', { name: 'Audit & Export' }));
		await waitFor(() => {
			expect(container.querySelector('[data-agent-audit-range]')).toHaveTextContent(
				'Showing 1–30 of 250',
			);
		});
	});

	it('ignores a stale grants page response resolved after a newer request starts', async () => {
		const first = deferred<{ grants: unknown[]; total: number }>();
		const second = deferred<{ grants: unknown[]; total: number }>();
		let calls = 0;
		mocks.adminListAgentGrants.mockImplementation(
			() => (++calls === 1 ? first.promise : second.promise),
		);
		const { container } = render(AgentAccessAdminPage);
		await waitFor(() => {
			expect(screen.getByRole('tab', { name: 'User Grants' })).toBeTruthy();
		});
		await fireEvent.click(screen.getByRole('tab', { name: 'User Grants' }));
		await waitFor(() => expect(calls).toBe(1));
		await fireEvent.click(screen.getByRole('tab', { name: 'Feature & Policy' }));
		await fireEvent.click(screen.getByRole('tab', { name: 'User Grants' }));
		await waitFor(() => expect(calls).toBe(2));

		second.resolve({ grants: [makeGrant(1)], total: 120 });
		await waitFor(() => {
			expect(container.querySelector('[data-agent-grant-row="grant-1"]')).toBeTruthy();
		});
		first.resolve({ grants: [makeGrant(2)], total: 120 });
		await new Promise((resolve) => setTimeout(resolve, 0));

		expect(container.querySelector('[data-agent-grant-row="grant-1"]')).toBeTruthy();
		expect(container.querySelector('[data-agent-grant-row="grant-2"]')).toBeNull();
	});

	it('ignores a stale audit page response resolved after a newer request starts', async () => {
		const first = deferred<{
			entries: unknown[];
			total: number;
			auditPolicy: typeof OVERVIEW_DATA.auditPolicy;
		}>();
		const second = deferred<{
			entries: unknown[];
			total: number;
			auditPolicy: typeof OVERVIEW_DATA.auditPolicy;
		}>();
		let calls = 0;
		mocks.adminQueryAgentAudit.mockImplementation(
			() => (++calls === 1 ? first.promise : second.promise),
		);
		const { container } = render(AgentAccessAdminPage);
		await waitFor(() => {
			expect(screen.getByRole('tab', { name: 'Audit & Export' })).toBeTruthy();
		});
		await fireEvent.click(screen.getByRole('tab', { name: 'Audit & Export' }));
		await waitFor(() => expect(calls).toBe(1));
		await fireEvent.click(screen.getByRole('tab', { name: 'Feature & Policy' }));
		await fireEvent.click(screen.getByRole('tab', { name: 'Audit & Export' }));
		await waitFor(() => expect(calls).toBe(2));

		second.resolve({
			entries: [makeAuditEntry(1)],
			total: 250,
			auditPolicy: OVERVIEW_DATA.auditPolicy,
		});
		await waitFor(() => {
			expect(container.querySelector('[data-agent-audit-row="aud-1"]')).toBeTruthy();
		});
		first.resolve({
			entries: [makeAuditEntry(2)],
			total: 250,
			auditPolicy: OVERVIEW_DATA.auditPolicy,
		});
		await new Promise((resolve) => setTimeout(resolve, 0));

		expect(container.querySelector('[data-agent-audit-row="aud-1"]')).toBeTruthy();
		expect(container.querySelector('[data-agent-audit-row="aud-2"]')).toBeNull();
	});

	it('does not show a pointer cursor on disabled or busy policy scope labels', async () => {
		mocks.adminPermissions.set(['users.read']);
		const disabledView = render(AgentAccessAdminPage);
		await waitFor(() => {
			expect(disabledView.container.querySelectorAll('[data-agent-scope]').length).toBe(11);
		});
		for (const item of Array.from(disabledView.container.querySelectorAll('[data-agent-scope]'))) {
			const label = item.querySelector('label.aa-scope-text');
			expect(label?.classList.contains('aa-scope-text--disabled')).toBe(true);
		}
		disabledView.unmount();

		mocks.adminPermissions.set([
			'roles.manage',
			'system.config',
			'access.policy_read',
			'access.policy_write',
			'users.read',
			'users.suspend',
			'audit.read',
			'audit.export',
		]);
		const pending = deferred<{ policy: typeof BASE_POLICY; cancelledPendingActions: number }>();
		mocks.adminSetAgentPolicy.mockReturnValueOnce(pending.promise);
		const busyView = render(AgentAccessAdminPage);
		await waitFor(() => {
			expect(busyView.container.querySelectorAll('[data-agent-scope]').length).toBe(11);
		});
		await fireEvent.click(
			busyView.container.querySelector('[data-agent-policy-save]') as HTMLElement,
		);
		await waitFor(() => expect(mocks.adminSetAgentPolicy).toHaveBeenCalledTimes(1));
		for (const item of Array.from(busyView.container.querySelectorAll('[data-agent-scope]'))) {
			const label = item.querySelector('label.aa-scope-text');
			expect(label?.classList.contains('aa-scope-text--disabled')).toBe(true);
		}
		pending.resolve({ policy: BASE_POLICY, cancelledPendingActions: 0 });
		await waitFor(() => {
			const label = busyView.container.querySelector(
				'[data-agent-scope="mail:read"] label.aa-scope-text',
			);
			expect(label?.classList.contains('aa-scope-text--disabled')).toBe(false);
		});

		const src = readFileSync(
			join(dirname(fileURLToPath(import.meta.url)), '+page.svelte'),
			'utf-8',
		);
		expect(src).toMatch(/\.aa-scope-text--disabled\s*\{[^}]*cursor:\s*default;/);
	});
});
