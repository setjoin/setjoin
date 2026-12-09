import { adminEdgeClient, toEdgeProblemError } from '$lib/edge/client';
import type { AdminRule } from './client';
import { adminFetch } from './transport';

export async function adminForwardingList(): Promise<{ rules: AdminRule[]; canManage: boolean }> {
	const response = await adminFetch('/admin/rules?forwarding=1');
	return {
		rules: await response.json(),
		canManage: response.headers.get('x-setjoin-manage-forwarding') === 'true'
	};
}

export async function adminForwardingCreate(address: string, keepOriginal: boolean): Promise<{ id: number }> {
	const response = await adminFetch('/admin/rules?forwarding=1', {
		method: 'POST',
		body: JSON.stringify({ address, keepOriginal })
	});
	return response.json();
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
