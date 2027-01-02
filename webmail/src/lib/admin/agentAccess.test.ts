import { beforeEach, describe, expect, it, vi } from 'vitest';
import { EdgeProblemError } from '$lib/edge/client';

const mocks = vi.hoisted(() => ({
	httpRequest: vi.fn(),
}));

vi.mock('$lib/http', () => ({
	httpRequest: mocks.httpRequest,
}));

import {
	adminExportAgentAuditText,
	adminGetAgentOverview,
	adminListAgentGrants,
	adminQueryAgentAudit,
	adminRevokeAgentGrant,
	adminRevokeAgentOAuthClient,
	adminSetAgentFeature,
	adminSetAgentPolicy,
	adminUpsertAgentOAuthClient,
} from './agentAccess';

function jsonRes(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'Content-Type': 'application/json' },
	});
}

function problemRes(status = 500, detail = 'Server error'): Response {
	return new Response(
		JSON.stringify({
			type: 'internal_error',
			title: 'Error',
			status,
			detail,
		}),
		{
			status,
			headers: { 'Content-Type': 'application/problem+json' },
		},
	);
}

describe('admin/agentAccess client', () => {
	beforeEach(() => {
		mocks.httpRequest.mockReset();
	});

	it('preserves a Unicode export reason in the query without an invalid header', async () => {
		const reason = '审计 & 复查 + 102';
		mocks.httpRequest.mockResolvedValueOnce(jsonRes({ entries: [] }));
		await expect(adminExportAgentAuditText({ format: 'json', reason })).resolves.toBe('{"entries":[]}');
		expect(mocks.httpRequest).toHaveBeenCalledOnce();
		const [path, options] = mocks.httpRequest.mock.calls[0];
		const url = new URL(path, 'https://example.test');
		expect(url.pathname).toBe('/api/admin/agent/audit/export');
		expect(url.searchParams.getAll('reason')).toEqual([reason]);
		expect(new Headers(options.headers).has('X-Audit-Reason')).toBe(false);
	});

	it('fetches overview and throws EdgeProblemError on error', async () => {
		const overview = {
			featureEnabled: true,
			policy: {
				maxScopes: ['mail:read'],
				cimdEnabled: false,
				cimdAllowedDomains: [],
				grantDefaultTtlSeconds: 2592000,
				grantMaxTtlSeconds: 7776000,
				grantIdleTtlSeconds: 1209600,
				pendingActionDefaultTtlSeconds: 900,
				pendingActionMaxTtlSeconds: 3600,
				auditRetentionDays: 365,
			},
			clients: [],
			auditPolicy: {
				level: 'standard',
				reasonRequiredAreas: [],
				agentAuditRetentionDays: 365,
			},
		};
		mocks.httpRequest.mockResolvedValueOnce(jsonRes(overview));
		await expect(adminGetAgentOverview()).resolves.toEqual(overview);
		expect(mocks.httpRequest).toHaveBeenCalledWith(
			'/api/admin/agent/overview',
			expect.objectContaining({ method: 'GET', loginRedirect: '/login' }),
		);

		mocks.httpRequest.mockResolvedValueOnce(problemRes(503, 'Unavailable'));
		await expect(adminGetAgentOverview()).rejects.toBeInstanceOf(EdgeProblemError);
	});

	it('updates feature toggle with optional trimmed X-Audit-Reason header', async () => {
		mocks.httpRequest.mockResolvedValueOnce(
			jsonRes({ featureEnabled: true, cancelledPendingActions: 0 }),
		);
		await expect(adminSetAgentFeature({ enabled: true, reason: '  enable rollout  ' })).resolves.toEqual({
			featureEnabled: true,
			cancelledPendingActions: 0,
		});
		expect(mocks.httpRequest).toHaveBeenLastCalledWith(
			'/api/admin/agent/feature',
			expect.objectContaining({
				method: 'PUT',
				headers: expect.objectContaining({ 'X-Audit-Reason': 'enable rollout' }),
			}),
		);

		mocks.httpRequest.mockResolvedValueOnce(
			jsonRes({ featureEnabled: false, cancelledPendingActions: 2 }),
		);
		await adminSetAgentFeature({ enabled: false, reason: '   ' });
		const secondOpts = mocks.httpRequest.mock.calls[1]?.[1] as { headers?: Record<string, string> };
		expect(secondOpts.headers?.['X-Audit-Reason']).toBeUndefined();

		mocks.httpRequest.mockResolvedValueOnce(problemRes(403, 'Denied'));
		await expect(adminSetAgentFeature({ enabled: true })).rejects.toBeInstanceOf(EdgeProblemError);
	});

	it('updates org policy, upserts client, and revokes client with error handling', async () => {
		const policyReq = {
			maxScopes: ['mail:read', 'calendar:read'],
			cimdEnabled: true,
			cimdAllowedDomains: ['mcp.example'],
			grantDefaultTtlSeconds: 3600,
			grantMaxTtlSeconds: 7200,
			grantIdleTtlSeconds: 1800,
			pendingActionDefaultTtlSeconds: 300,
			pendingActionMaxTtlSeconds: 900,
			auditRetentionDays: 180,
			reason: 'Quarterly review',
		};
		mocks.httpRequest.mockResolvedValueOnce(
			jsonRes({ policy: policyReq, cancelledPendingActions: 1 }),
		);
		await expect(adminSetAgentPolicy(policyReq)).resolves.toEqual({
			policy: policyReq,
			cancelledPendingActions: 1,
		});
		mocks.httpRequest.mockResolvedValueOnce(problemRes(400, 'Bad TTL'));
		await expect(adminSetAgentPolicy(policyReq)).rejects.toBeInstanceOf(EdgeProblemError);

		const clientInput = {
			clientId: 'cli-1',
			clientName: 'CLI 1',
			redirectUris: ['http://127.0.0.1:4321/cb'],
			allowedScopes: ['mail:read'],
			reason: 'Register CLI',
		};
		mocks.httpRequest.mockResolvedValueOnce(jsonRes({ client: clientInput }));
		await expect(adminUpsertAgentOAuthClient(clientInput)).resolves.toEqual({ client: clientInput });
		mocks.httpRequest.mockResolvedValueOnce(problemRes(422, 'Invalid URI'));
		await expect(adminUpsertAgentOAuthClient(clientInput)).rejects.toBeInstanceOf(EdgeProblemError);

		const revokeReq = { clientId: 'cli-1', revokeActiveGrants: true, reason: 'Incident' };
		mocks.httpRequest.mockResolvedValueOnce(jsonRes({ revoked: true, revokedGrants: 2 }));
		await expect(adminRevokeAgentOAuthClient(revokeReq)).resolves.toEqual({
			revoked: true,
			revokedGrants: 2,
		});
		mocks.httpRequest.mockResolvedValueOnce(problemRes(404, 'Missing client'));
		await expect(adminRevokeAgentOAuthClient(revokeReq)).rejects.toBeInstanceOf(EdgeProblemError);
	});

	it('lists/revokes user grants and queries/exports audit logs', async () => {
		mocks.httpRequest.mockResolvedValueOnce(jsonRes({ grants: [], total: 0 }));
		await expect(
			adminListAgentGrants({ q: 'alice', status: 'active', limit: 25, offset: 0 }),
		).resolves.toEqual({ grants: [], total: 0 });
		expect(mocks.httpRequest.mock.calls[0]?.[0]).toContain('/api/admin/agent/grants?');
		mocks.httpRequest.mockResolvedValueOnce(problemRes(500, 'DB down'));
		await expect(adminListAgentGrants()).rejects.toBeInstanceOf(EdgeProblemError);

		mocks.httpRequest.mockResolvedValueOnce(jsonRes({ revoked: true, cancelledPendingActions: 1 }));
		await expect(adminRevokeAgentGrant('grant-1', '  compromised  ')).resolves.toEqual({
			revoked: true,
			cancelledPendingActions: 1,
		});
		expect(mocks.httpRequest).toHaveBeenLastCalledWith(
			'/api/admin/agent/grants/grant-1/revoke',
			expect.objectContaining({
				method: 'POST',
				body: JSON.stringify({ reason: 'compromised' }),
				headers: expect.objectContaining({ 'X-Audit-Reason': 'compromised' }),
			}),
		);

		mocks.httpRequest.mockResolvedValueOnce(jsonRes({ revoked: true, cancelledPendingActions: 0 }));
		await adminRevokeAgentGrant('grant-2');
		expect(mocks.httpRequest).toHaveBeenLastCalledWith(
			'/api/admin/agent/grants/grant-2/revoke',
			expect.objectContaining({ body: '{}' }),
		);

		mocks.httpRequest.mockResolvedValueOnce(problemRes(403, 'Denied'));
		await expect(adminRevokeAgentGrant('grant-3', 'x')).rejects.toBeInstanceOf(EdgeProblemError);

		mocks.httpRequest.mockResolvedValueOnce(
			jsonRes({
				entries: [],
				total: 0,
				auditPolicy: { level: 'strict', reasonRequiredAreas: ['agent'], agentAuditRetentionDays: 365 },
			}),
		);
		await expect(adminQueryAgentAudit({ q: 'mail_send', outcome: 'ok', limit: 50 })).resolves.toEqual({
			entries: [],
			total: 0,
			auditPolicy: { level: 'strict', reasonRequiredAreas: ['agent'], agentAuditRetentionDays: 365 },
		});
		mocks.httpRequest.mockResolvedValueOnce(problemRes(500, 'Query error'));
		await expect(adminQueryAgentAudit()).rejects.toBeInstanceOf(EdgeProblemError);

		mocks.httpRequest.mockResolvedValueOnce(
			new Response('id,outcome\n1,ok\n', {
				status: 200,
				headers: { 'Content-Type': 'text/csv;charset=utf-8' },
			}),
		);
		await expect(
			adminExportAgentAuditText({ format: 'csv', reason: 'Ticket-42', outcome: 'ok' }),
		).resolves.toBe('id,outcome\n1,ok\n');
		expect(mocks.httpRequest).toHaveBeenLastCalledWith(
			expect.stringContaining('/api/admin/agent/audit/export?'),
			expect.objectContaining({
				method: 'GET',
				headers: expect.objectContaining({ 'X-Audit-Reason': 'Ticket-42' }),
			}),
		);

		mocks.httpRequest.mockResolvedValueOnce(problemRes(400, 'Reason required'));
		await expect(adminExportAgentAuditText({ format: 'json' })).rejects.toBeInstanceOf(
			EdgeProblemError,
		);
	});
});
