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

describe('Settings -> Connected Agents page', () => {
	beforeEach(() => {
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
		await fireEvent.click(within(dialog).getByTestId('agent-grant-revoke-confirm'));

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
});
