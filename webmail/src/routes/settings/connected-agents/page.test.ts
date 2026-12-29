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
import { runRuleTool, type GrantHistory, type GrantSnapshot } from '$lib/rules/mcpRuleProposalBridge';
import { confirmedNarrowing, previewRuleProposal, reviewGrant, type SmartRulesReview } from './smartRulesReview';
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

const now = Date.parse('2026-12-16T12:00:00Z');
const start = now - 14 * 86_400_000;
const key = { grantId: ACTIVE_GRANT.id, ownerId: 101, domainId: 9 };
const grant: GrantSnapshot = {
	key, revision: 3, createdAt: Date.parse(ACTIVE_GRANT.createdAt), lastUsedAt: now,
	expiresAt: Date.parse(ACTIVE_GRANT.expiresAt), latestScopeAddition: start,
	storedScopes: ['mail:read', 'mail:act', 'calendar:read'], idleTtlSeconds: POLICY.grantIdleTtlSeconds,
	agentAccess: true, ownerActive: true, revoked: false,
};
const current = { ...ACTIVE_GRANT, lastUsedAt: new Date(now).toISOString(), scopes: [...grant.storedScopes] };
const used = { key, source: 'audit', scope: 'mail:read', outcome: 'success', id: 1, at: start } as const;
const requested = { ...used, scope: 'mail:act', outcome: 'confirmation_required', id: 2, at: now } as const;
const denied = { ...used, scope: 'drive:read', outcome: 'scope_denied_BZ330', id: 3 } as const;
const rejected = {
	...requested, source: 'pending', outcome: 'human_rejection', id: '93000200-0000-4000-8000-00000000b002',
} as const;
const history: GrantHistory = {
	from: start, through: now, complete: true,
	events: [used, requested, denied, { ...denied, id: 4 }, rejected,
		{ ...rejected, id: '93000200-0000-4000-8000-00000000b003' }],
};
const evidence = { grant, history, policyGateAllowed: true };
const review: SmartRulesReview = {
	bridgeEnabled: true, authGeneration: 1, ownerId: 101, domainId: 9,
	asOf: now, validUntil: now + 1_800_000, grants: [evidence],
};
const proof = { interactiveHuman: true, freshStepUp: true, policyGateAllowed: true, grant, history };

function proposal(collision = false) {
	const result = runRuleTool({
		key, now, agentAccess: true, policyGateAllowed: true, scopes: grant.storedScopes, bridgeEnabled: true,
	}, {
		tool: 'rules_propose', actionId: PENDING_ACTION.actionId,
		replay: {
			rule: {
				name: 'Newsletters',
				conditions: [{ field: 'subject', op: 'contains', value: '<em>New</em>' }],
				actions: [{ type: 'archive' }, { type: 'mark_read' }],
			},
			matches: [{ messageId: 1, receivedAt: now, hurtReasons: collision ? ['trusted', 'marked'] : [] }],
		},
	});
	if (result.status !== 'confirmation_required') throw new Error('Expected staged rule');
	return {
		...PENDING_ACTION, toolName: result.pending.tool, summary: 'Review proposed mail rule',
		createdAt: new Date(now).toISOString(), expiresAt: new Date(result.pending.expiresAt).toISOString(),
		payload: result.pending,
	};
}

function mockReviewReads(action = proposal()) {
	vi.spyOn(Date, 'now').mockReturnValue(now);
	mocks.httpRequest.mockImplementation(async (path: string, options?: { method?: string }) => {
		if ((options?.method ?? 'GET') !== 'GET') return jsonResponse({}, 405);
		if (path.startsWith('/api/v1/agent/grants')) return jsonResponse({ grants: [current], policy: POLICY });
		if (path.startsWith('/api/v1/agent/actions')) return jsonResponse({ actions: [action], pendingCount: 1 });
		if (path.startsWith('/api/v1/agent/audit')) return jsonResponse({ entries: [] });
		return jsonResponse({}, 404);
	});
}

describe('Smart Rules review projections', () => {
	function row(input = review) {
		return reviewGrant(input, 101, 1, current, POLICY, now);
	}

	it('requires two distinct denials or human rejections per scope and a full 14 days', () => {
		const advice = row()?.advice;
		expect(advice?.signals).toEqual([
			{ scope: 'drive:read', scopeDenials: 2, humanRejections: 0 },
			{ scope: 'mail:act', scopeDenials: 0, humanRejections: 2 },
		]);
		expect(advice?.narrowing).toEqual({
			key, revision: 3, keep: ['mail:read', 'mail:act'], remove: ['calendar:read'], requiresHumanStepUp: true,
		});
		const events = [used, denied, denied, { ...denied, id: 4, at: start - 1 }, rejected, rejected];
		expect(row({ ...review, grants: [{ ...evidence, history: { ...history, events } }] })?.advice?.signals).toEqual([]);
		for (const changes of [{ complete: false }, { from: start + 1 }, { through: now - 1 }]) {
			expect(row({ ...review, grants: [{ ...evidence, history: { ...history, ...changes } }] })?.advice).toBeNull();
		}
		expect(row({ ...review, grants: [{ ...evidence, history: { ...history, events: [] } }] })?.advice?.narrowing).toBeNull();
	});

	it('allows only the reviewed subset after explicit approval and fresh, revision-bound human verification', () => {
		const change = row()?.advice?.narrowing;
		if (!change) throw new Error('Expected advice');
		expect(confirmedNarrowing(change, false, proof, now, now)).toBeNull();
		for (const deniedProof of [
			null, { ...proof, interactiveHuman: false }, { ...proof, freshStepUp: false },
			{ ...proof, policyGateAllowed: false },
			{ ...proof, grant: { ...grant, revision: 4 } }, { ...proof, grant: { ...grant, revoked: true } },
			{ ...proof, history: { ...history, events: [used] } },
		]) {
			expect(confirmedNarrowing(change, true, deniedProof, now, now)).toBeNull();
		}
		expect(confirmedNarrowing(change, true, proof, now + 1, now + 1)).toBeNull();
		expect(confirmedNarrowing(change, true, proof, now, now)).toBe(change);
		expect(current.scopes).toEqual(['mail:read', 'mail:act', 'calendar:read']);
	});

	it('withdraws both views when the current grant or authorized session cannot be matched', () => {
		for (const patch of [
			{ bridgeEnabled: false }, { ownerId: 102 }, { domainId: 10 }, { authGeneration: 2 },
			{ validUntil: now }, { grants: [] }, { grants: [evidence, evidence] },
			{ grants: [{ ...evidence, policyGateAllowed: false }] },
		]) expect(row({ ...review, ...patch })).toBeNull();
		expect(reviewGrant(review, 101, 1, undefined, POLICY, now)).toBeNull();
		expect(reviewGrant(review, 101, 1, current, null, now)).toBeNull();
		expect(reviewGrant(review, 101, 1, { ...current, revokedAt: current.lastUsedAt }, POLICY, now)).toBeNull();
		expect(reviewGrant(review, 101, 1, { ...current, scopes: ['mail:read'] }, POLICY, now)).toBeNull();
		expect(previewRuleProposal(proposal(), null, now)).toBeNull();
	});

	it('blocks replay at the exact expiry and rejects malformed, consumed or foreign previews', () => {
		const action = proposal();
		const { payload } = action;
		const { after } = payload.diff;
		expect(previewRuleProposal(action, row(), payload.expiresAt - 1)?.status).toBe('ready');
		expect(previewRuleProposal(action, row(), payload.expiresAt)).toEqual({ status: 'expired' });
		expect(previewRuleProposal({ ...action, status: 'expired' }, row(), now)).toEqual({ status: 'expired' });
		for (const patch of [
			{ status: 'executed' }, { grantRevoked: true }, { agentAccessEnabled: false },
			{ clientId: 'other' }, { payloadSha256: '' }, { decidedAt: action.createdAt },
			{ payload: { ...payload, activate: true } },
			{ actionId: '../other' }, { expiresAt: 'invalid' }, { payload: {} },
			{ payload: { ...payload, key: { ...key, domainId: 10 } } },
			{ payload: { ...payload, diff: { before: after.rule, after } } },
		]) expect(previewRuleProposal({ ...action, ...patch }, row(), now)).toBeNull();
		for (const patch of [
			{ hurtCount: undefined }, { hurtCount: 2 }, { hurtWarning: true }, { matchCount: -1 },
			{ windowDays: 89 }, { rule: { ...after.rule, enabled: true } }, { rule: { ...after.rule, actions: [] } },
		]) {
			const diff = { before: null, after: { ...after, ...patch } };
			expect(previewRuleProposal({ ...action, payload: { ...payload, diff } }, row(), now)).toBeNull();
		}
	});
});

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

	it.each(['initializing', 'signed out', 'missing user', 'guest'])('withholds grant creation while %s with cached capabilities', state => {
		if (state === 'initializing') mocks.authInitializing.set(true);
		if (state === 'signed out') mocks.authenticated.set(false);
		if (state === 'missing user') mocks.user.set(null);
		if (state === 'guest') mocks.user.update(u => u && { ...u, accountType: 'guest' });
		render(ConnectedAgentsPage);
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

	it.each(['account', 'generation'])('retires private rows and grant options on a changed %s', async change => {
		const next = Promise.withResolvers<Response>();
		let switched = false;
		let grantReads = 0;
		mocks.httpRequest.mockImplementation(async (path: string) => {
			if (path.startsWith('/api/v1/agent/grants')) {
				grantReads++;
				return switched ? next.promise : jsonResponse({ grants: [ACTIVE_GRANT], policy: POLICY });
			}
			if (path.startsWith('/api/v1/agent/actions')) {
				return jsonResponse(switched ? { actions: [], pendingCount: 0 } : { actions: [PENDING_ACTION], pendingCount: 1 });
			}
			if (path.startsWith('/api/v1/agent/audit')) {
				if (switched) throw new Error('activity unavailable');
				return jsonResponse({ entries: [AUDIT_ENTRY] });
			}
			return jsonResponse({}, 404);
		});
		render(ConnectedAgentsPage);
		const grant = await screen.findByTestId(`agent-grant-row-${ACTIVE_GRANT.id}`);
		const audit = screen.getByTestId(`agent-audit-row-${AUDIT_ENTRY.id}`);
		const pending = screen.getByTestId(`agent-pending-row-${PENDING_ACTION.actionId}`);
		await fireEvent.input(screen.getByTestId('agent-grant-name-input'), { target: { value: 'Private draft' } });
		const delegated = () => within(screen.getByTestId('agent-grant-delegated-wrap')).getByRole('checkbox');
		await fireEvent.click(delegated());
		expect(delegated()).toBeChecked();
		switched = true;
		if (change === 'account') mocks.user.update(u => u && { ...u, userId: 102, email: 'other@example.test' });
		else mocks.authGeneration.set(2);
		await waitFor(() => expect(grantReads).toBe(2));
		for (const row of [grant, audit, pending]) expect(row).not.toBeInTheDocument();
		next.resolve(jsonResponse({ grants: [], policy: POLICY }));
		expect(await screen.findByTestId('agent-audit-error')).toBeVisible();
		expect(screen.queryByTestId('agent-audit-last-success')).toBeNull();
		expect(screen.queryByTestId(`agent-audit-row-${AUDIT_ENTRY.id}`)).toBeNull();
		expect(screen.getByTestId('agent-grant-name-input')).toHaveValue('');
		expect(delegated()).not.toBeChecked();
	});

	it('does not infer review authority from pending payloads or the agent access switch', async () => {
		mockReviewReads();
		render(ConnectedAgentsPage);
		await screen.findByTestId(`agent-grant-row-${grant.key.grantId}`);
		expect(screen.queryByTestId(`agent-advisor-${grant.key.grantId}`)).toBeNull();
		const pending = screen.getByTestId(`agent-pending-row-${PENDING_ACTION.actionId}`);
		expect(pending.textContent).toContain('Cannot verify');
		expect(pending.textContent).not.toContain('Newsletters');
		expect(within(pending).queryByRole('link')).toBeNull();
	});

	it('shows exact changes as text and offers only a separate human review for a clean proposal', async () => {
		const action = proposal();
		mockReviewReads(action);
		render(ConnectedAgentsPage, { props: { smartRules: review } });
		const link = await screen.findByTestId(`agent-pending-review-${action.actionId}`);
		expect(link.getAttribute('href')).toBe(`/agent/confirm/${action.actionId}`);
		const pending = screen.getByTestId(`agent-pending-row-${action.actionId}`);
		const { rule } = action.payload.diff.after;
		expect(Array.from(pending.querySelectorAll('pre'), node => node.textContent)).toEqual([
			JSON.stringify(rule.conditions, null, 2), JSON.stringify(rule.actions, null, 2),
		]);
		expect(pending.querySelector('em')).toBeNull();
		expect(pending.textContent).toContain('Single use only');
		expect(pending.textContent).toContain('HURT collisions · 0');
		expect(within(pending).queryByRole('button')).toBeNull();
		expect(screen.getByTestId(`agent-advisor-${grant.key.grantId}`).textContent).toContain('unavailable');
		expect(mocks.httpRequest.mock.calls.every(([, opts]) => (opts?.method ?? 'GET') === 'GET')).toBe(true);
	});

	it('shows one collision across overlapping HURT reasons and removes the review link', async () => {
		mockReviewReads(proposal(true));
		render(ConnectedAgentsPage, { props: { smartRules: review } });
		await screen.findByText(/Approval is blocked/);
		const pending = screen.getByTestId(`agent-pending-row-${PENDING_ACTION.actionId}`);
		expect(pending.textContent).toContain('Inbox matches in 90 days · 1');
		expect(pending.textContent).toContain('HURT collisions · 1');
		expect(within(pending).queryByRole('link')).toBeNull();
	});

	it('hides the rule and link at expiry without another network read', async () => {
		const action = proposal();
		mockReviewReads(action);
		vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
		try {
			render(ConnectedAgentsPage, { props: { smartRules: review } });
			await vi.advanceTimersByTimeAsync(0);
			expect(screen.getByTestId(`agent-pending-review-${action.actionId}`)).toBeTruthy();
			const reads = mocks.httpRequest.mock.calls.length;
			vi.mocked(Date.now).mockReturnValue(action.payload.expiresAt);
			await vi.advanceTimersByTimeAsync(action.payload.expiresAt - now);
			const pending = screen.getByTestId(`agent-pending-row-${action.actionId}`);
			expect(pending.textContent).toContain('has expired');
			expect(pending.textContent).not.toContain('Newsletters');
			expect(within(pending).queryByRole('link')).toBeNull();
			expect(mocks.httpRequest).toHaveBeenCalledTimes(reads);
		} finally {
			vi.useRealTimers();
		}
	});

	it('never narrows on display or on failed verification and hands off only the confirmed subset', async () => {
		mockReviewReads();
		const stepUp = vi.fn().mockResolvedValueOnce(null).mockResolvedValueOnce(proof);
		const onConfirmed = vi.fn();
		render(ConnectedAgentsPage, { props: { smartRules: { ...review, narrowing: { stepUp, onConfirmed } } } });
		const panel = await screen.findByTestId(`agent-advisor-${grant.key.grantId}`);
		expect(panel.textContent).toContain('Unused in the last 14 days · calendar:read');
		expect(panel.textContent).toContain('drive:read · Scope denials (BZ330) · 2');
		expect(panel.textContent).toContain('mail:act · Actions rejected by a person · 2');
		await fireEvent.click(within(panel).getByRole('button'));
		const dialog = within(screen.getByRole('dialog'));
		const verify = dialog.getByRole('button', { name: /Verify identity/ });
		expect(verify).toBeDisabled();
		expect(stepUp).not.toHaveBeenCalled();
		await fireEvent.click(dialog.getByRole('checkbox'));
		await fireEvent.click(verify);
		await dialog.findByRole('alert');
		expect(onConfirmed).not.toHaveBeenCalled();
		await fireEvent.click(verify);
		await waitFor(() => expect(onConfirmed).toHaveBeenCalledTimes(1));
		expect(onConfirmed).toHaveBeenCalledWith({
			key, revision: grant.revision, remove: ['calendar:read'], keep: ['mail:read', 'mail:act'],
			requiresHumanStepUp: true,
		});
		expect(mocks.httpRequest.mock.calls.every(([, opts]) => (opts?.method ?? 'GET') === 'GET')).toBe(true);
	});

	it.each(['cancel', 'rotate'])('discards a delayed step-up after %s', async (reason) => {
		mockReviewReads();
		let finish!: (value: typeof proof) => void;
		const pending = new Promise<typeof proof>(resolve => { finish = resolve; });
		const stepUp = vi.fn(() => pending);
		const onConfirmed = vi.fn();
		render(ConnectedAgentsPage, { props: { smartRules: { ...review, narrowing: { stepUp, onConfirmed } } } });
		await fireEvent.click(await screen.findByRole('button', { name: 'Review unused scopes' }));
		const dialog = within(screen.getByRole('dialog'));
		await fireEvent.click(dialog.getByRole('checkbox'));
		const verify = dialog.getByRole('button', { name: /Verify identity/ });
		await fireEvent.click(verify);
		expect(verify).toBeDisabled();
		await fireEvent.click(verify);
		expect(stepUp).toHaveBeenCalledTimes(1);
		if (reason === 'rotate') mocks.authGeneration.set(2);
		else await fireEvent.click(dialog.getByRole('button', { name: 'Cancel' }));
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		finish(proof);
		await pending;
		expect(onConfirmed).not.toHaveBeenCalled();
		if (reason === 'rotate') {
			expect(screen.queryByText('Newsletters')).toBeNull();
			expect(screen.queryByTestId(`agent-advisor-${grant.key.grantId}`)).toBeNull();
		}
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

	it('requires explicit selection when the policy only offers write access', async () => {
		const policy = { ...POLICY, maxScopes: ['drive:write_local'] };
		mocks.httpRequest.mockImplementation(async (path: string) => {
			if (path.startsWith('/api/v1/agent/grants')) return jsonResponse({ grants: [], policy });
			if (path.startsWith('/api/v1/agent/actions')) return jsonResponse({ actions: [], pendingCount: 0 });
			return jsonResponse({ entries: [] });
		});
		render(ConnectedAgentsPage);
		await screen.findByTestId('agent-audit-empty');
		expect(screen.getByRole('checkbox', { name: /drive:write_local/ })).not.toBeChecked();
		await fireEvent.input(screen.getByTestId('agent-grant-name-input'), { target: { value: 'Writer' } });
		await fireEvent.click(screen.getByTestId('agent-grant-create-submit'));
		expect(mocks.httpRequest.mock.calls.some(([, opts]) => opts?.method === 'POST')).toBe(false);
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

	it.each([
		{ reason: 'missing list', body: {} },
		{ reason: 'invalid targets', body: { entries: [{ ...AUDIT_ENTRY, targetIds: null }] } },
		{ reason: 'duplicate ID', body: { entries: [AUDIT_ENTRY, AUDIT_ENTRY] } }
	])('rejects malformed activity ($reason) without showing a verified empty list', async ({ body }) => {
		let reads = 0;
		mocks.httpRequest.mockImplementation(async (path: string) => {
			if (path.startsWith('/api/v1/agent/grants')) return jsonResponse({ grants: [], policy: POLICY });
			if (path.startsWith('/api/v1/agent/actions')) return jsonResponse({ actions: [], pendingCount: 0 });
			return jsonResponse(++reads === 1 ? body : { entries: [] });
		});
		render(ConnectedAgentsPage);
		expect(await screen.findByTestId('agent-audit-error')).toBeVisible();
		expect(screen.queryByTestId('agent-audit-empty')).toBeNull();
		await fireEvent.click(screen.getByTestId('agent-audit-retry'));
		expect(await screen.findByTestId('agent-audit-empty')).toBeVisible();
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
