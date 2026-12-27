import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import type { AuthUser } from '$lib/stores/auth';

const mocks = await vi.hoisted(async () => {
	const { writable } = await import('svelte/store');
	return {
		httpRequest: vi.fn(),
		beginMFAReauth: vi.fn(),
		possessionTOTPProof: vi.fn(),
		provePossessionWebAuthn: vi.fn(),
		fetchPasskeyCredentials: vi.fn(),
		user: writable<AuthUser | null>({
			userId: 101,
			email: 'alice@example.com',
			isAdmin: false,
			hasMailbox: true,
			totp_enabled: true,
		}),
		authenticated: writable(true),
		authInitializing: writable(false),
		authGeneration: writable(1),
		authIdentity: (v: Pick<AuthUser, 'email' | 'userId'>): string =>
			v.userId != null ? `user:${v.userId}` : `email:${v.email.toLowerCase()}`,
	};
});

vi.mock('$lib/http', () => ({
	httpRequest: mocks.httpRequest,
}));

vi.mock('$lib/stores/auth', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/stores/auth')>();
	return {
		...actual,
		user: mocks.user,
		authenticated: mocks.authenticated,
		authInitializing: mocks.authInitializing,
		authGeneration: mocks.authGeneration,
		authIdentity: mocks.authIdentity,
		beginMFAReauth: mocks.beginMFAReauth,
		possessionTOTPProof: mocks.possessionTOTPProof,
		provePossessionWebAuthn: mocks.provePossessionWebAuthn,
		fetchPasskeyCredentials: mocks.fetchPasskeyCredentials,
	};
});

import { jmapSession } from '$lib/stores/session';
import { agentPendingStore } from '$lib/stores/agentPending.svelte';
import { clearToasts, toasts } from '$lib/components/ui';
import ConnectedAgentsPage from './+page.svelte';

const POLICY = {
	maxScopes: [
		'mail:read',
		'mail:write_local',
		'mail:act',
		'calendar:read',
		'calendar:write_local',
		'calendar:act',
		'drive:read',
		'drive:write_local',
		'drive:act',
		'chat:read',
		'chat:act',
	],
	grantDefaultTtlSeconds: 2592000,
	grantMaxTtlSeconds: 7776000,
	grantIdleTtlSeconds: 1209600,
	pendingActionDefaultTtlSeconds: 900,
	pendingActionMaxTtlSeconds: 3600,
};

const ACTIVE_GRANT = {
	id: '91000100-0000-4000-8000-00000000a001',
	name: 'Claude Desktop',
	clientId: 'personal_token',
	tokenKind: 'personal_token',
	tokenPrefix: 'sja_ab12cd',
	scopes: ['mail:read', 'calendar:read'],
	allowDelegatedMailboxes: false,
	createdAt: '2026-12-01T00:00:00Z',
	lastUsedAt: '2026-12-03T12:00:00Z',
	expiresAt: '2027-01-01T00:00:00Z',
	revokedAt: null,
	revokedReason: null,
};

const PENDING_ACTION = {
	actionId: '92000200-0000-4000-8000-00000000b001',
	agentGrantId: ACTIVE_GRANT.id,
	grantName: 'Claude Desktop',
	grantRevoked: false,
	clientId: 'personal_token',
	toolName: 'mail_send',
	requiredScope: 'mail:act',
	summary: 'Send quarterly report to bob@example.com',
	status: 'pending',
	payload: { to: ['bob@example.com'], subject: 'Q4 Report' },
	payloadSha256: 'b'.repeat(64),
	expiresAt: '2026-12-04T06:00:00Z',
	createdAt: '2026-12-04T05:00:00Z',
	decidedAt: null,
	resultSummary: null,
	errorDetail: null,
	agentAccessEnabled: true,
};

const AUDIT_ENTRY = {
	id: 42,
	occurredAt: '2026-12-03T18:00:00Z',
	agentGrantId: ACTIVE_GRANT.id,
	clientId: 'personal_token',
	surface: 'agent_mcp',
	toolOrAction: 'mail_search',
	targetType: 'email',
	targetIds: ['m-1'],
	outcome: 'allowed',
	confirmationId: null,
};

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'content-type': status >= 400 ? 'application/problem+json' : 'application/json' },
	});
}

const ONE_TIME_TOKEN = 'sja_secret_one_time_token_value';

async function revealCreatedToken(): Promise<void> {
	mocks.httpRequest.mockImplementation(async (path: string, opts?: { method?: string; body?: string }) => {
		if (path.startsWith('/api/v1/agent/grants') && (opts?.method ?? 'GET') === 'GET') {
			return jsonResponse({ grants: [], policy: POLICY });
		}
		if (path === '/api/v1/agent/grants' && opts?.method === 'POST') {
			const parsed = JSON.parse(String(opts.body ?? '{}')) as { reauthToken?: string };
			if (!parsed.reauthToken) {
				return jsonResponse({ type: 'reauth_required', status: 403, detail: 'Step-up required' }, 403);
			}
			return jsonResponse({ grant: ACTIVE_GRANT, token: ONE_TIME_TOKEN }, 201);
		}
		if (path.startsWith('/api/v1/agent/actions')) {
			return jsonResponse({ actions: [], pendingCount: 0 });
		}
		if (path.startsWith('/api/v1/agent/audit')) {
			return jsonResponse({ entries: [] });
		}
		return jsonResponse({}, 404);
	});
	mocks.possessionTOTPProof.mockResolvedValue({
		reauthToken: 'reauth_tok_726',
		expiresIn: 120,
	});

	render(ConnectedAgentsPage);
	await screen.findByTestId('agent-grant-create-form');
	await fireEvent.input(screen.getByTestId('agent-grant-name-input'), {
		target: { value: 'Clipboard Test Agent' },
	});
	await fireEvent.click(screen.getByTestId('agent-grant-create-submit'));
	const totpInput = await screen.findByTestId('mfa-reauth-code');
	await fireEvent.input(totpInput, { target: { value: '123456' } });
	await fireEvent.click(screen.getByTestId('mfa-reauth-confirm'));
	await waitFor(() => {
		expect(screen.getByTestId('agent-grant-token-reveal').textContent).toContain(ONE_TIME_TOKEN);
	});
}

describe('Settings -> Connected Agents page', () => {
	beforeEach(() => {
		clearToasts();
		agentPendingStore.reset();
		mocks.httpRequest.mockReset();
		mocks.beginMFAReauth.mockReset();
		mocks.possessionTOTPProof.mockReset();
		mocks.provePossessionWebAuthn.mockReset();
		mocks.fetchPasskeyCredentials.mockResolvedValue([]);
		mocks.user.set({
			userId: 101,
			email: 'alice@example.com',
			isAdmin: false,
			hasMailbox: true,
			totp_enabled: true,
		});
		mocks.authenticated.set(true);
		mocks.authInitializing.set(false);
		mocks.authGeneration.set(1);
		jmapSession.set({
			effectiveCapabilities: {
				apps: { mail: true },
				features: { assist: false, bundles: false, agent_access: true },
			},
		} as never);
	});

	afterEach(() => {
		clearToasts();
		vi.unstubAllGlobals();
		agentPendingStore.reset();
		jmapSession.set(null);
		vi.restoreAllMocks();
	});

	it('renders disabled state and makes zero /api/v1/agent/* calls when feature.agent_access is OFF or Guest', async () => {
		jmapSession.set({
			effectiveCapabilities: {
				apps: { mail: true },
				features: { assist: false, bundles: false, agent_access: false },
			},
		} as never);

		render(ConnectedAgentsPage);
		expect(screen.getByTestId('connected-agents-disabled')).toBeTruthy();
		expect(screen.queryByTestId('agent-grant-create-form')).toBeNull();
		expect(mocks.httpRequest).not.toHaveBeenCalled();
	});

	it('loads grants, live pending confirmation links, and read-only audit log without delete controls', async () => {
		mocks.httpRequest.mockImplementation(async (path: string) => {
			if (path.startsWith('/api/v1/agent/grants')) {
				return jsonResponse({ grants: [ACTIVE_GRANT], policy: POLICY });
			}
			if (path.startsWith('/api/v1/agent/actions')) {
				return jsonResponse({ actions: [PENDING_ACTION], pendingCount: 1 });
			}
			if (path.startsWith('/api/v1/agent/audit')) {
				return jsonResponse({ entries: [AUDIT_ENTRY] });
			}
			return jsonResponse({}, 404);
		});

		render(ConnectedAgentsPage);

		await waitFor(() => {
			expect(screen.getByTestId(`agent-grant-row-${ACTIVE_GRANT.id}`)).toBeTruthy();
			expect(screen.getByTestId(`agent-pending-row-${PENDING_ACTION.actionId}`)).toBeTruthy();
			expect(screen.getByTestId(`agent-audit-row-${AUDIT_ENTRY.id}`)).toBeTruthy();
		});

		const confirmLink = screen.getByTestId(`agent-pending-review-${PENDING_ACTION.actionId}`) as HTMLAnchorElement;
		expect(confirmLink.getAttribute('href')).toBe(`/agent/confirm/${PENDING_ACTION.actionId}`);

		// Personal agent_audit_log viewer is strictly read-only: zero delete/purge buttons.
		const auditSection = screen.getByTestId('agent-audit-section');
		expect(within(auditSection).queryByRole('button', { name: /delete|clear|purge|remove/i })).toBeNull();
	});

	it('creates a grant via MfaReauthHandoff defaulting to read-only scopes, reveals sja_ once, and clears on authGeneration change', async () => {
		let grantsCalls = 0;
		const postedBodies: Array<Record<string, unknown>> = [];
		mocks.httpRequest.mockImplementation(async (path: string, opts?: { method?: string; body?: string }) => {
			if (path.startsWith('/api/v1/agent/grants') && (opts?.method ?? 'GET') === 'GET') {
				grantsCalls += 1;
				return jsonResponse({ grants: grantsCalls > 1 ? [ACTIVE_GRANT] : [], policy: POLICY });
			}
			if (path === '/api/v1/agent/grants' && opts?.method === 'POST') {
				const parsed = JSON.parse(String(opts.body ?? '{}')) as Record<string, unknown>;
				postedBodies.push(parsed);
				if (!parsed.reauthToken) {
					return jsonResponse(
						{ type: 'reauth_required', status: 403, detail: 'Step-up required' },
						403,
					);
				}
				return jsonResponse(
					{
						grant: ACTIVE_GRANT,
						token: 'sja_secret_one_time_token_value',
					},
					201,
				);
			}
			if (path.startsWith('/api/v1/agent/actions')) {
				return jsonResponse({ actions: [], pendingCount: 0 });
			}
			if (path.startsWith('/api/v1/agent/audit')) {
				return jsonResponse({ entries: [] });
			}
			return jsonResponse({}, 404);
		});

		mocks.possessionTOTPProof.mockResolvedValue({
			reauthToken: 'reauth_tok_726',
			expiresIn: 120,
		});

		render(ConnectedAgentsPage);

		await waitFor(() => {
			expect(screen.getByTestId('agent-grant-create-form')).toBeTruthy();
		});

		// Default scopes must be read-only only and allowDelegatedMailboxes must default to unchecked.
		const delegatedCheckbox = screen
			.getByTestId('agent-grant-delegated-wrap')
			.querySelector('input[type="checkbox"]') as HTMLInputElement;
		expect(delegatedCheckbox.checked).toBe(false);

		const nameInput = screen.getByTestId('agent-grant-name-input');
		await fireEvent.input(nameInput, { target: { value: 'Claude Desktop' } });
		await fireEvent.click(screen.getByTestId('agent-grant-create-submit'));

		// 403 reauth_required opens the shared MfaReauthHandoff component.
		const totpInput = await screen.findByTestId('mfa-reauth-code');
		await fireEvent.input(totpInput, { target: { value: '123456' } });
		await fireEvent.click(screen.getByTestId('mfa-reauth-confirm'));

		await waitFor(() => {
			expect(screen.getByTestId('agent-grant-token-reveal').textContent).toContain(
				'sja_secret_one_time_token_value',
			);
		});

		expect(postedBodies).toHaveLength(2);
		expect(postedBodies[1]?.reauthToken).toBe('reauth_tok_726');
		expect(postedBodies[1]?.allowDelegatedMailboxes).toBe(false);
		expect(postedBodies[1]?.scopes).toEqual(['mail:read', 'calendar:read', 'drive:read', 'chat:read']);

		// Auth-generation fencing clears the one-time secret immediately on session rotation/logout.
		mocks.authGeneration.set(2);
		await waitFor(() => {
			expect(screen.queryByTestId('agent-grant-token-reveal')).toBeNull();
		});
	});

	it('labels available scopes with both localized actions and raw identifiers, leaving unknown scopes raw', async () => {
		const policyWithUnknown = {
			...POLICY,
			maxScopes: [...POLICY.maxScopes, 'custom:unknown'],
		};
		mocks.httpRequest.mockImplementation(async (path: string) => {
			if (path.startsWith('/api/v1/agent/grants')) {
				return jsonResponse({ grants: [], policy: policyWithUnknown });
			}
			if (path.startsWith('/api/v1/agent/actions')) {
				return jsonResponse({ actions: [], pendingCount: 0 });
			}
			if (path.startsWith('/api/v1/agent/audit')) {
				return jsonResponse({ entries: [] });
			}
			return jsonResponse({}, 404);
		});

		render(ConnectedAgentsPage);
		await screen.findByTestId('agent-grant-create-form');

		expect(
			screen.getByRole('checkbox', { name: /mail:read.*Read mail/i }),
		).toBeInTheDocument();
		expect(
			screen.getByRole('checkbox', { name: /drive:write_local.*Create or write file content/i }),
		).toBeInTheDocument();
		expect(screen.getByRole('checkbox', { name: 'custom:unknown' })).toBeInTheDocument();
		expect(screen.queryByText(/scope_custom|sharing\.perm|custom:unknown —/i)).toBeNull();
	});

	it('shows grant scope descriptions with raw ids and names each revoke control for its grant', async () => {
		const customGrant = {
			...ACTIVE_GRANT,
			id: '91000100-0000-4000-8000-00000000a002',
			name: 'Research Agent',
			clientId: 'setjoin-mcp',
			scopes: ['drive:write_local', 'custom:unknown'],
		};
		mocks.httpRequest.mockImplementation(async (path: string) => {
			if (path.startsWith('/api/v1/agent/grants')) {
				return jsonResponse({ grants: [ACTIVE_GRANT, customGrant], policy: POLICY });
			}
			if (path.startsWith('/api/v1/agent/actions')) {
				return jsonResponse({ actions: [], pendingCount: 0 });
			}
			if (path.startsWith('/api/v1/agent/audit')) {
				return jsonResponse({ entries: [] });
			}
			return jsonResponse({}, 404);
		});

		render(ConnectedAgentsPage);
		const row = await screen.findByTestId(`agent-grant-row-${customGrant.id}`);
		expect(row.textContent).toContain('drive:write_local');
		expect(row.textContent).toContain('Create or write file content (draft files)');
		expect(row.textContent).toContain('custom:unknown');
		expect(row.textContent).not.toContain('agent.consent_review.scope_custom');

		expect(
			screen.getByRole('button', {
				name: /Revoke.*Research Agent.*setjoin-mcp/i,
			}),
		).toBeInTheDocument();
		expect(
			screen.getByRole('button', {
				name: /Revoke.*Claude Desktop.*personal_token/i,
			}),
		).toBeInTheDocument();
	});

	it('revokes a grant via non-native Dialog and refreshes pending actions', async () => {
		const nativeConfirm = vi.spyOn(window, 'confirm');
		let revoked = false;
		mocks.httpRequest.mockImplementation(async (path: string, opts?: { method?: string }) => {
			if (path === `/api/v1/agent/grants/${ACTIVE_GRANT.id}` && opts?.method === 'DELETE') {
				revoked = true;
				return jsonResponse({ revoked: true, grantId: ACTIVE_GRANT.id });
			}
			if (path.startsWith('/api/v1/agent/grants')) {
				return jsonResponse({
					grants: [revoked ? { ...ACTIVE_GRANT, revokedAt: '2026-12-04T05:30:00Z' } : ACTIVE_GRANT],
					policy: POLICY,
				});
			}
			if (path.startsWith('/api/v1/agent/actions')) {
				return jsonResponse({
					actions: revoked ? [] : [PENDING_ACTION],
					pendingCount: revoked ? 0 : 1,
				});
			}
			if (path.startsWith('/api/v1/agent/audit')) {
				return jsonResponse({ entries: [] });
			}
			return jsonResponse({}, 404);
		});

		render(ConnectedAgentsPage);

		const revokeBtn = await screen.findByTestId(`agent-grant-revoke-${ACTIVE_GRANT.id}`);
		await fireEvent.click(revokeBtn);

		const dialog = await screen.findByRole('dialog');
		expect(dialog).toHaveTextContent(ACTIVE_GRANT.clientId);
		expect(dialog).toHaveTextContent(ACTIVE_GRANT.id);
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
		expect(revoked).toBe(false);
		await fireEvent.click(revokeBtn);
		await fireEvent.click(await screen.findByTestId('agent-grant-revoke-confirm'));

		await waitFor(() => {
			expect(agentPendingStore.pendingCount).toBe(0);
			expect(screen.queryByTestId(`agent-grant-revoke-${ACTIVE_GRANT.id}`)).toBeNull();
		});
		expect(nativeConfirm).not.toHaveBeenCalled();
	});

	it('widens an active grant via PATCH and MfaReauthHandoff (agent.grant.widen)', async () => {
		let widened = false;
		const patchBodies: Array<Record<string, unknown>> = [];
		mocks.httpRequest.mockImplementation(async (path: string, opts?: { method?: string; body?: string }) => {
			if (path === `/api/v1/agent/grants/${ACTIVE_GRANT.id}` && opts?.method === 'PATCH') {
				const parsed = JSON.parse(String(opts.body ?? '{}')) as Record<string, unknown>;
				patchBodies.push(parsed);
				if (!parsed.reauthToken) {
					return jsonResponse(
						{ type: 'reauth_required', status: 403, detail: 'Step-up required for widening' },
						403,
					);
				}
				widened = true;
				return jsonResponse({
					...ACTIVE_GRANT,
					scopes: parsed.scopes,
					allowDelegatedMailboxes: Boolean(parsed.allowDelegatedMailboxes),
				});
			}
			if (path.startsWith('/api/v1/agent/grants')) {
				return jsonResponse({
					grants: [
						widened
							? {
									...ACTIVE_GRANT,
									scopes: ['mail:read', 'calendar:read', 'mail:act'],
									allowDelegatedMailboxes: true,
								}
							: ACTIVE_GRANT,
					],
					policy: POLICY,
				});
			}
			if (path.startsWith('/api/v1/agent/actions')) {
				return jsonResponse({ actions: [], pendingCount: 0 });
			}
			if (path.startsWith('/api/v1/agent/audit')) {
				return jsonResponse({ entries: [] });
			}
			return jsonResponse({}, 404);
		});

		mocks.possessionTOTPProof.mockResolvedValue({
			reauthToken: 'reauth_widen_726',
			expiresIn: 120,
		});

		render(ConnectedAgentsPage);

		const editBtn = await screen.findByTestId(`agent-grant-edit-${ACTIVE_GRANT.id}`);
		await fireEvent.click(editBtn);

		const dialog = await screen.findByTestId('agent-grant-edit-dialog');
		const actCb = within(dialog)
			.getByTestId('agent-grant-edit-scope-mail:act')
			.querySelector('input[type="checkbox"]') as HTMLInputElement;
		await fireEvent.click(actCb);

		const delCb = within(dialog)
			.getByTestId('agent-grant-edit-delegated')
			.querySelector('input[type="checkbox"]') as HTMLInputElement;
		await fireEvent.click(delCb);

		await fireEvent.click(screen.getByTestId('agent-grant-edit-save'));

		const totpInput = await within(dialog).findByTestId('mfa-reauth-code');
		await fireEvent.input(totpInput, { target: { value: '654321' } });
		await fireEvent.click(within(dialog).getByTestId('mfa-reauth-confirm'));

		await waitFor(() => {
			expect(screen.queryByTestId('agent-grant-edit-dialog')).toBeNull();
			expect(screen.getByTestId(`agent-grant-row-${ACTIVE_GRANT.id}`).textContent).toContain('mail:act');
		});

		expect(patchBodies).toHaveLength(2);
		expect(patchBodies[1]?.reauthToken).toBe('reauth_widen_726');
		expect(patchBodies[1]?.allowDelegatedMailboxes).toBe(true);
		expect(patchBodies[1]?.scopes).toContain('mail:act');
		expect(mocks.possessionTOTPProof).toHaveBeenCalledWith('agent.grant.widen', '654321');
	});

	it('shows a dedicated activity error with Retry instead of the empty state, and retries only the audit read', async () => {
		const requests: string[] = [];
		let auditCalls = 0;
		mocks.httpRequest.mockImplementation(async (path: string) => {
			requests.push(path);
			if (path.startsWith('/api/v1/agent/grants')) {
				return jsonResponse({ grants: [ACTIVE_GRANT], policy: POLICY });
			}
			if (path.startsWith('/api/v1/agent/actions')) {
				return jsonResponse({ actions: [], pendingCount: 0 });
			}
			if (path.startsWith('/api/v1/agent/audit')) {
				auditCalls += 1;
				if (auditCalls === 1) {
					return jsonResponse(
						{
							type: 'about:blank',
							title: 'Service Unavailable',
							status: 503,
							detail: 'Activity store unavailable',
						},
						503,
					);
				}
				return jsonResponse({ entries: [AUDIT_ENTRY] });
			}
			return jsonResponse({}, 404);
		});

		render(ConnectedAgentsPage);

		const error = await screen.findByTestId('agent-audit-error');
		expect(error.textContent).toContain('Activity store unavailable');
		expect(screen.queryByText('No recent agent activity recorded.')).toBeNull();
		expect(screen.queryByTestId(`agent-audit-row-${AUDIT_ENTRY.id}`)).toBeNull();
		const auditSection = screen.getByTestId('agent-audit-section');
		const grantsBefore = requests.filter((p) => p.startsWith('/api/v1/agent/grants')).length;
		const auditBefore = requests.filter((p) => p.startsWith('/api/v1/agent/audit')).length;
		expect(grantsBefore).toBe(1);
		expect(auditBefore).toBe(1);

		await fireEvent.click(within(auditSection).getByRole('button', { name: 'Retry' }));

		await waitFor(() => {
			expect(screen.getByTestId(`agent-audit-row-${AUDIT_ENTRY.id}`)).toBeTruthy();
			expect(screen.queryByTestId('agent-audit-error')).toBeNull();
		});
		expect(requests.filter((p) => p.startsWith('/api/v1/agent/grants')).length).toBe(grantsBefore);
		expect(requests.filter((p) => p.startsWith('/api/v1/agent/audit')).length).toBe(auditBefore + 1);
		expect(screen.queryByText('No recent agent activity recorded.')).toBeNull();
	});

	it('uses the empty-activity copy only after a successful empty read, not after a transport failure', async () => {
		let auditCalls = 0;
		mocks.httpRequest.mockImplementation(async (path: string) => {
			if (path.startsWith('/api/v1/agent/grants')) {
				return jsonResponse({ grants: [], policy: POLICY });
			}
			if (path.startsWith('/api/v1/agent/actions')) {
				return jsonResponse({ actions: [], pendingCount: 0 });
			}
			if (path.startsWith('/api/v1/agent/audit')) {
				auditCalls += 1;
				if (auditCalls === 1) throw new Error('audit transport failed');
				return jsonResponse({ entries: [] });
			}
			return jsonResponse({}, 404);
		});

		render(ConnectedAgentsPage);

		const error = await screen.findByTestId('agent-audit-error');
		expect(error.textContent).toContain('audit transport failed');
		expect(screen.queryByText('No recent agent activity recorded.')).toBeNull();
		expect(screen.queryByTestId('agent-audit-empty')).toBeNull();

		await fireEvent.click(screen.getByTestId('agent-audit-retry'));
		await waitFor(() => {
			expect(screen.getByTestId('agent-audit-empty').textContent).toContain(
				'No recent agent activity recorded.',
			);
		});
		expect(screen.queryByTestId('agent-audit-error')).toBeNull();
	});

	it('retains the last successful activity rows and read time when a refresh fails, then retries', async () => {
		const secondEntry = {
			...AUDIT_ENTRY,
			id: 43,
			toolOrAction: 'mail_send',
			occurredAt: '2026-12-04T01:00:00Z',
		};
		let auditCalls = 0;
		let revoked = false;
		mocks.httpRequest.mockImplementation(async (path: string, opts?: { method?: string }) => {
			if (path === `/api/v1/agent/grants/${ACTIVE_GRANT.id}` && opts?.method === 'DELETE') {
				revoked = true;
				return jsonResponse({ revoked: true, grantId: ACTIVE_GRANT.id });
			}
			if (path.startsWith('/api/v1/agent/grants')) {
				return jsonResponse({
					grants: [revoked ? { ...ACTIVE_GRANT, revokedAt: '2026-12-04T05:30:00Z' } : ACTIVE_GRANT],
					policy: POLICY,
				});
			}
			if (path.startsWith('/api/v1/agent/actions')) {
				return jsonResponse({ actions: [], pendingCount: 0 });
			}
			if (path.startsWith('/api/v1/agent/audit')) {
				auditCalls += 1;
				if (auditCalls === 1) return jsonResponse({ entries: [AUDIT_ENTRY] });
				if (auditCalls === 2) throw new Error('activity refresh failed');
				return jsonResponse({ entries: [AUDIT_ENTRY, secondEntry] });
			}
			return jsonResponse({}, 404);
		});

		render(ConnectedAgentsPage);
		await screen.findByTestId(`agent-audit-row-${AUDIT_ENTRY.id}`);
		expect(screen.queryByTestId('agent-audit-last-success')).toBeNull();

		await fireEvent.click(screen.getByTestId(`agent-grant-revoke-${ACTIVE_GRANT.id}`));
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByTestId('agent-grant-revoke-confirm'));

		const error = await screen.findByTestId('agent-audit-error');
		expect(error.textContent).toContain('activity refresh failed');
		expect(screen.getByTestId(`agent-audit-row-${AUDIT_ENTRY.id}`)).toBeTruthy();
		expect(screen.queryByTestId(`agent-audit-row-${secondEntry.id}`)).toBeNull();
		expect(screen.queryByText('No recent agent activity recorded.')).toBeNull();
		const lastSuccess = screen.getByTestId('agent-audit-last-success');
		expect(lastSuccess.textContent).toContain('Showing the last successful read from');
		expect(lastSuccess.querySelector('time')?.getAttribute('datetime')).toMatch(
			/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/,
		);

		const auditSection = screen.getByTestId('agent-audit-section');
		await fireEvent.click(within(auditSection).getByRole('button', { name: 'Retry' }));
		await waitFor(() => {
			expect(screen.getByTestId(`agent-audit-row-${secondEntry.id}`)).toBeTruthy();
			expect(screen.queryByTestId('agent-audit-error')).toBeNull();
		});
		expect(screen.getByTestId(`agent-audit-row-${AUDIT_ENTRY.id}`)).toBeTruthy();
		expect(screen.queryByTestId('agent-audit-last-success')).toBeNull();
	});

	it('keeps a successful activity read when the grants request fails', async () => {
		mocks.httpRequest.mockImplementation(async (path: string) => {
			if (path.startsWith('/api/v1/agent/grants')) throw new Error('grants temporarily unavailable');
			if (path.startsWith('/api/v1/agent/actions')) {
				return jsonResponse({ actions: [], pendingCount: 0 });
			}
			if (path.startsWith('/api/v1/agent/audit')) {
				return jsonResponse({ entries: [AUDIT_ENTRY] });
			}
			return jsonResponse({}, 404);
		});

		render(ConnectedAgentsPage);

		await waitFor(() => {
			expect(screen.getByText('grants temporarily unavailable')).toBeTruthy();
			expect(screen.getByTestId(`agent-audit-row-${AUDIT_ENTRY.id}`)).toBeTruthy();
		});
		expect(screen.queryByTestId('agent-audit-error')).toBeNull();
		expect(screen.queryByText('No recent agent activity recorded.')).toBeNull();
	});

	it('shows the disabled state when the activity read reports agent_access_disabled', async () => {
		mocks.httpRequest.mockImplementation(async (path: string) => {
			if (path.startsWith('/api/v1/agent/grants')) {
				return jsonResponse({ grants: [ACTIVE_GRANT], policy: POLICY });
			}
			if (path.startsWith('/api/v1/agent/actions')) {
				return jsonResponse({ actions: [], pendingCount: 0 });
			}
			if (path.startsWith('/api/v1/agent/audit')) {
				return jsonResponse({ type: 'agent_access_disabled', status: 403 }, 403);
			}
			return jsonResponse({}, 404);
		});

		render(ConnectedAgentsPage);

		expect(await screen.findByTestId('connected-agents-disabled')).toBeTruthy();
		expect(screen.queryByTestId('agent-audit-error')).toBeNull();
		expect(screen.queryByTestId('agent-grant-create-form')).toBeNull();
	});

	it('announces token copy success only after the clipboard write resolves', async () => {
		const pending = Promise.withResolvers<void>();
		const writeText = vi.fn(() => pending.promise);
		vi.stubGlobal('navigator', { ...navigator, clipboard: { writeText } });
		await revealCreatedToken();

		await fireEvent.click(screen.getByRole('button', { name: 'Copy token' }));
		expect(writeText).toHaveBeenCalledWith(ONE_TIME_TOKEN);
		expect(toasts.some((toast) => toast.message === 'Agent token copied to clipboard.')).toBe(false);
		expect(screen.queryByTestId('agent-token-copy-error')).toBeNull();

		pending.resolve();
		await waitFor(() => {
			expect(toasts.some((toast) => toast.message === 'Agent token copied to clipboard.')).toBe(
				true,
			);
		});
		expect(screen.queryByTestId('agent-token-copy-error')).toBeNull();
		expect(screen.getByTestId('agent-grant-token-reveal').textContent).toContain(ONE_TIME_TOKEN);
	});

	it('ignores an older clipboard reply after a newer copy attempt', async () => {
		const first = Promise.withResolvers<void>();
		const second = Promise.withResolvers<void>();
		const writeText = vi.fn().mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise);
		vi.stubGlobal('navigator', { ...navigator, clipboard: { writeText } });
		await revealCreatedToken();

		await fireEvent.click(screen.getByRole('button', { name: 'Copy token' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Copy token' }));
		expect(writeText).toHaveBeenCalledTimes(2);

		second.resolve();
		await waitFor(() => {
			expect(toasts.some((toast) => toast.message === 'Agent token copied to clipboard.')).toBe(
				true,
			);
		});

		first.reject(new Error('late clipboard denial'));
		await first.promise.catch(() => {});
		expect(screen.queryByTestId('agent-token-copy-error')).toBeNull();
		expect(screen.getByTestId('agent-grant-token-reveal').textContent).toContain(ONE_TIME_TOKEN);
	});

	it('reports a visible manual-copy fallback and no success toast when the clipboard API is unavailable', async () => {
		vi.stubGlobal('navigator', { ...navigator, clipboard: undefined });
		await revealCreatedToken();

		await fireEvent.click(screen.getByRole('button', { name: 'Copy token' }));

		const failure = await screen.findByTestId('agent-token-copy-error');
		expect(failure.getAttribute('role')).toBe('alert');
		expect(failure.textContent).toMatch(/Could not copy the token/i);
		expect(failure.textContent).toMatch(/Select the token above and copy it manually/i);
		expect(toasts.some((toast) => toast.message === 'Agent token copied to clipboard.')).toBe(false);

		expect(screen.getByTestId('agent-grant-token-reveal').textContent).toContain(ONE_TIME_TOKEN);
		// The one-time token is never persisted beyond the visible reveal.
		for (let i = 0; i < localStorage.length; i += 1) {
			const key = localStorage.key(i);
			if (key) expect(localStorage.getItem(key) ?? '').not.toContain(ONE_TIME_TOKEN);
		}
		await fireEvent.click(screen.getByRole('button', { name: 'Done' }));
		await waitFor(() => expect(screen.queryByTestId('agent-grant-token-reveal')).toBeNull());
	});

	it('reports a rejected clipboard write, keeps the token visible, and can recover on retry', async () => {
		const denied = vi.fn().mockRejectedValue(new DOMException('NotAllowedError', 'NotAllowedError'));
		vi.stubGlobal('navigator', { ...navigator, clipboard: { writeText: denied } });
		await revealCreatedToken();

		await fireEvent.click(screen.getByRole('button', { name: 'Copy token' }));
		const failure = await screen.findByTestId('agent-token-copy-error');
		expect(failure.textContent).toMatch(/Could not copy the token/i);
		expect(denied).toHaveBeenCalledWith(ONE_TIME_TOKEN);
		expect(toasts.some((toast) => toast.message === 'Agent token copied to clipboard.')).toBe(false);
		expect(screen.getByTestId('agent-grant-token-reveal').textContent).toContain(ONE_TIME_TOKEN);

		const allowed = vi.fn().mockResolvedValue(undefined);
		vi.stubGlobal('navigator', { ...navigator, clipboard: { writeText: allowed } });
		await fireEvent.click(screen.getByRole('button', { name: 'Copy token' }));
		await waitFor(() => {
			expect(toasts.some((toast) => toast.message === 'Agent token copied to clipboard.')).toBe(
				true,
			);
			expect(screen.queryByTestId('agent-token-copy-error')).toBeNull();
		});
		expect(allowed).toHaveBeenCalledWith(ONE_TIME_TOKEN);
	});
});
