import { adminEdgeClient, toEdgeProblemError } from '$lib/edge/client';
import type { AdminRule } from './client';

export async function adminForwardingList(): Promise<{ rules: AdminRule[]; canManage: boolean }> {
	const { data, error, response } = await adminEdgeClient.GET('/api/admin/rules', {
		params: { query: { forwarding: '1' } }
	});
	if (!response.ok || data === undefined) throw toEdgeProblemError(error, response);
	return {
		rules: data,
		canManage: response.headers.get('x-setjoin-manage-forwarding') === 'true'
	};
}

export async function adminForwardingCreate(address: string, keepOriginal: boolean): Promise<{ id: number }> {
	const { data, error, response } = await adminEdgeClient.POST('/api/admin/rules', {
		params: { query: { forwarding: '1' } },
		body: { address, keepOriginal }
	});
	if (!response.ok || data === undefined) throw toEdgeProblemError(error, response);
	return data;
}

export async function adminForwardingEdit(
	id: number, observedActions: unknown, address: string, keepOriginal: boolean
): Promise<void> {
	if (!Array.isArray(observedActions)) throw new Error('Expected saved forwarding actions');
	const { error, response } = await adminEdgeClient.PATCH('/api/admin/rules/{id}', {
		params: { path: { id } },
		body: { address, keepOriginal, observedActions }
	});
	if (!response.ok) throw toEdgeProblemError(error, response);
}
