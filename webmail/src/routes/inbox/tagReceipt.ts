export type TagChange =
	| { create: { newTag: { name: string; color?: string } } }
	| { update: Record<string, { name?: string; color?: string }> }
	| { destroy: [string] };

function record(value: unknown): value is Record<string, unknown> {
	return typeof value === 'object' && value !== null && !Array.isArray(value);
}

// RFC 8620 §5.3. Each tag action issues one call for exactly one object.
export function tagChangeConfirmed(response: unknown, accountId: string, change: TagChange): boolean {
	if (!record(response) || !Array.isArray(response.methodResponses) || response.methodResponses.length !== 1) return false;
	const call = response.methodResponses[0];
	if (!Array.isArray(call) || call.length !== 3 || call[0] !== 'Mailbox/set' || call[2] !== 't1') return false;
	const result: unknown = call[1];
	if (!record(result) || result.accountId !== accountId) return false;
	for (const failure of [result.notCreated, result.notUpdated, result.notDestroyed]) {
		if (failure != null && (!record(failure) || Object.keys(failure).length)) return false;
	}
	if (!('create' in change) && result.created != null && (!record(result.created) || Object.keys(result.created).length)) return false;
	if (!('update' in change) && result.updated != null && (!record(result.updated) || Object.keys(result.updated).length)) return false;
	if (!('destroy' in change) && result.destroyed != null && (!Array.isArray(result.destroyed) || result.destroyed.length)) return false;
	if ('create' in change) {
		const created = result.created;
		return record(created) && Object.keys(created).length === 1 && record(created.newTag) &&
			typeof created.newTag.id === 'string' && /^[A-Za-z0-9_-]{1,255}$/.test(created.newTag.id);
	}
	if ('update' in change) {
		const [id] = Object.keys(change.update);
		const updated = result.updated;
		// A successful update with no server-side changes has a null patch.
		return record(updated) && Object.keys(updated).length === 1 && Object.hasOwn(updated, id) &&
			(updated[id] === null || record(updated[id]));
	}
	return Array.isArray(result.destroyed) && result.destroyed.length === 1 && result.destroyed[0] === change.destroy[0];
}
