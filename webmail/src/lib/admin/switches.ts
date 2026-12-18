import { adminEdgeClient, toEdgeProblemError } from '$lib/edge/client';
import type { components } from '$lib/edge/schema';

export type AdminSwitch = components['schemas']['Admin.AdminSwitch'];

export async function adminSwitchList(): Promise<AdminSwitch[]> {
	const { data, error, response } = await adminEdgeClient.GET('/api/admin/switches');
	if (!response.ok || data === undefined) throw toEdgeProblemError(error, response);
	return data;
}

export async function adminSwitchSet(key: string, enabled: boolean, reason: string): Promise<void> {
	const { error, response } = await adminEdgeClient.PUT('/api/admin/switches/{key}', {
		params: { path: { key }, header: { 'X-Audit-Reason': reason } },
		body: { enabled }
	});
	if (!response.ok) throw toEdgeProblemError(error, response);
}
