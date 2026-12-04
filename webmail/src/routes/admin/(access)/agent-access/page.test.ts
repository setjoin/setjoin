import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';

const mocks = await vi.hoisted(async () => {
	const { writable } = await import('svelte/store');
	return {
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

describe('/admin/agent-access governance page', () => {
	const origCreateObjectUrl = URL.createObjectURL;
	const origRevokeObjectUrl = URL.revokeObjectURL;

	beforeEach(() => {
		localStorage.setItem('locale', 'en');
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
		const scopeCheckboxes = within(dialog).getAllByRole('checkbox');
		await fireEvent.click(scopeCheckboxes[0]!); // toggle off mail:read
		await fireEvent.click(scopeCheckboxes[1]!); // toggle on mail:write_local

		mocks.adminUpsertAgentOAuthClient.mockRejectedValueOnce(new Error('Duplicate client'));
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save client' }));
		await waitFor(() => {
			expect(within(dialog).getByRole('alert')).toHaveTextContent('Duplicate client');
		});

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save client' }));
		await waitFor(() => {
			expect(mocks.adminUpsertAgentOAuthClient).toHaveBeenCalledTimes(2);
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
});
