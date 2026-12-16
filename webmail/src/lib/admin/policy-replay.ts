import { adminEdgeClient, toEdgeProblemError, type components } from '$lib/edge/client';

export type TransportDraft = components['schemas']['Rules.AdminTransportReplayInput'];
export interface DlpPattern {
	name: string;
	regex: string;
	severity: string;
	enabled: boolean;
}
export type DlpDraft = components['schemas']['Rules.AdminDlpReplayInput'];
export type PolicyDraft = TransportDraft | DlpDraft;
export type PolicyResult = components['schemas']['Rules.AdminDlpReplayResult'] | components['schemas']['Rules.AdminTransportReplayResult'];

export async function previewPolicy(body: PolicyDraft, signal: AbortSignal): Promise<PolicyResult> {
	const { response, data, error } = 'regexPatterns' in body
		? await adminEdgeClient.POST('/api/admin/dlp/replay', { body, signal })
		: await adminEdgeClient.POST('/api/admin/rules/replay', { body, signal });
	if (!response.ok || !data) throw toEdgeProblemError(error, response);
	return data;
}

export async function createTransportRule(name: string, draft: TransportDraft): Promise<void> {
	const { response, error } = await adminEdgeClient.POST('/api/admin/rules', {
		body: { name, ...draft, isTransportRule: true, enabled: false, runOn: 'server' }
	});
	if (!response.ok) throw toEdgeProblemError(error, response);
}
