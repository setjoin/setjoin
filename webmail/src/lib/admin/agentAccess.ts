import { createEdgeClient, toEdgeProblemError } from '$lib/edge/client';
import type { components } from '$lib/edge/schema';

export type AdminAgentOverviewResponse = components['schemas']['Agent.AdminAgentOverviewResponse'];
export type AdminAgentOrgPolicy = components['schemas']['Agent.AdminAgentOrgPolicy'];
export type AdminAgentOAuthClient = components['schemas']['Agent.AdminAgentOAuthClient'];
export type AdminAgentAuditPolicy = components['schemas']['Agent.AdminAgentAuditPolicy'];
export type AdminAgentFeatureSetRequest = components['schemas']['Agent.AdminAgentFeatureSetRequest'];
export type AdminAgentFeatureSetResponse =
	components['schemas']['Agent.AdminAgentFeatureSetResponse'];
export type AdminAgentPolicySetRequest = components['schemas']['Agent.AdminAgentPolicySetRequest'];
export type AdminAgentPolicySetResponse = components['schemas']['Agent.AdminAgentPolicySetResponse'];
export type AdminAgentOAuthClientUpsertRequest =
	components['schemas']['Agent.AdminAgentOAuthClientUpsertRequest'];
export type AdminAgentOAuthClientResponse =
	components['schemas']['Agent.AdminAgentOAuthClientResponse'];
export type AdminAgentOAuthClientRevokeRequest =
	components['schemas']['Agent.AdminAgentOAuthClientRevokeRequest'];
export type AdminAgentOAuthClientRevokeResponse =
	components['schemas']['Agent.AdminAgentOAuthClientRevokeResponse'];
export type AdminAgentGrantItem = components['schemas']['Agent.AdminAgentGrantItem'];
export type AdminAgentGrantsResponse = components['schemas']['Agent.AdminAgentGrantsResponse'];
export type AdminAgentGrantRevokeResponse =
	components['schemas']['Agent.AdminAgentGrantRevokeResponse'];
export type AdminAgentAuditEntry = components['schemas']['Agent.AdminAgentAuditEntry'];
export type AdminAgentAuditResponse = components['schemas']['Agent.AdminAgentAuditResponse'];

const agentAdminEdge = createEdgeClient({
	cache: 'no-store',
	loginRedirect: '/login',
	forbiddenMessage: 'Admin access required'
});

function reasonHeaders(reason?: string): { 'X-Audit-Reason'?: string } | undefined {
	const trimmed = reason?.trim();
	return trimmed ? { 'X-Audit-Reason': trimmed } : undefined;
}

export async function adminGetAgentOverview(): Promise<AdminAgentOverviewResponse> {
	const { data, error, response } = await agentAdminEdge.GET('/api/admin/agent/overview');
	if (!response.ok || error !== undefined || data === undefined) {
		throw toEdgeProblemError(error, response);
	}
	return data;
}

export async function adminSetAgentFeature(
	input: AdminAgentFeatureSetRequest
): Promise<AdminAgentFeatureSetResponse> {
	const { data, error, response } = await agentAdminEdge.PUT('/api/admin/agent/feature', {
		headers: reasonHeaders(input.reason),
		body: input
	});
	if (!response.ok || error !== undefined || data === undefined) {
		throw toEdgeProblemError(error, response);
	}
	return data;
}

export async function adminSetAgentPolicy(
	input: AdminAgentPolicySetRequest
): Promise<AdminAgentPolicySetResponse> {
	const { data, error, response } = await agentAdminEdge.PUT('/api/admin/agent/policy', {
		headers: reasonHeaders(input.reason),
		body: input
	});
	if (!response.ok || error !== undefined || data === undefined) {
		throw toEdgeProblemError(error, response);
	}
	return data;
}

export async function adminUpsertAgentOAuthClient(
	input: AdminAgentOAuthClientUpsertRequest
): Promise<AdminAgentOAuthClientResponse> {
	const { data, error, response } = await agentAdminEdge.POST('/api/admin/agent/clients', {
		headers: reasonHeaders(input.reason),
		body: input
	});
	if (!response.ok || error !== undefined || data === undefined) {
		throw toEdgeProblemError(error, response);
	}
	return data;
}

export async function adminRevokeAgentOAuthClient(
	input: AdminAgentOAuthClientRevokeRequest
): Promise<AdminAgentOAuthClientRevokeResponse> {
	const { data, error, response } = await agentAdminEdge.POST('/api/admin/agent/clients/revoke', {
		headers: reasonHeaders(input.reason),
		body: input
	});
	if (!response.ok || error !== undefined || data === undefined) {
		throw toEdgeProblemError(error, response);
	}
	return data;
}

export async function adminListAgentGrants(params?: {
	q?: string;
	status?: 'active' | 'revoked' | 'expired' | 'all';
	userId?: number;
	limit?: number;
	offset?: number;
}): Promise<AdminAgentGrantsResponse> {
	const { data, error, response } = await agentAdminEdge.GET('/api/admin/agent/grants', {
		params: { query: params }
	});
	if (!response.ok || error !== undefined || data === undefined) {
		throw toEdgeProblemError(error, response);
	}
	return data;
}

export async function adminRevokeAgentGrant(
	grantId: string,
	reason?: string
): Promise<AdminAgentGrantRevokeResponse> {
	const trimmed = reason?.trim() || undefined;
	const { data, error, response } = await agentAdminEdge.POST(
		'/api/admin/agent/grants/{grantId}/revoke',
		{
			params: { path: { grantId } },
			headers: reasonHeaders(trimmed),
			body: trimmed ? { reason: trimmed } : {}
		}
	);
	if (!response.ok || error !== undefined || data === undefined) {
		throw toEdgeProblemError(error, response);
	}
	return data;
}

export interface AdminAgentAuditFilter {
	userId?: number;
	grantId?: string;
	clientId?: string;
	tool?: string;
	outcome?: string;
	from?: string;
	to?: string;
	q?: string;
	limit?: number;
	offset?: number;
}

export async function adminQueryAgentAudit(
	params?: AdminAgentAuditFilter
): Promise<AdminAgentAuditResponse> {
	const { data, error, response } = await agentAdminEdge.GET('/api/admin/agent/audit', {
		params: { query: params }
	});
	if (!response.ok || error !== undefined || data === undefined) {
		throw toEdgeProblemError(error, response);
	}
	return data;
}

export async function adminExportAgentAuditText(
	params: AdminAgentAuditFilter & { format: 'json' | 'csv'; reason?: string }
): Promise<string> {
	const { data, error, response } = await agentAdminEdge.GET('/api/admin/agent/audit/export', {
		params: { query: params },
		headers: reasonHeaders(params.reason),
		parseAs: 'text'
	});
	if (!response.ok || error !== undefined || typeof data !== 'string') {
		throw toEdgeProblemError(error, response);
	}
	return data;
}
