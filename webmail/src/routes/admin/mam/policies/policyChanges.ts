import {
	adminMAMSetGlobalPolicy,
	adminMAMSetGroupPolicy,
	adminMAMUnsetGroupPolicy,
	type MAMPolicyItem,
	type MAMPolicyListResponse,
} from '$lib/admin/client';
import { parseGroupId, policyProblem } from '../policyFields';

export type PolicyTarget =
	| { scope: 'global' }
	| { scope: 'group'; groupType: string; groupId: number };
export type PolicyChange = PolicyTarget & {
	action: 'save' | 'clear' | 'remove';
	key: string;
	value: string;
};
export function supportedGroup(type: string): boolean {
	return type === 'department' || type === 'domain' || type === 'role';
}
function knownGroupId(id: number): boolean {
	return parseGroupId(String(id)) === id;
}
/**
 * A group target the write endpoint accepts: `group_type` is limited to
 * department/domain/role, while `group_id` is any bigint (0 and negatives are
 * covered by the conformance oracle).
 */
function validSaveTarget(type: string, id: number): boolean {
	return supportedGroup(type) && knownGroupId(id);
}
/**
 * A stored group row the delete endpoint can address. Deletes do not restrict
 * `group_type` (the schema also allows legacy `security_group` rows) and accept
 * any bigint `group_id`; only the URL path key must be non-empty.
 */
function validStoredTarget(type: string, id: number, key: string): boolean {
	return type.length > 0 && key.length > 0 && knownGroupId(id);
}
function globalRows(current: MAMPolicyListResponse, key: string): MAMPolicyItem[] {
	return current.global.filter((row) => row.policy_key === key);
}
function groupRows(
	current: MAMPolicyListResponse,
	type: string,
	id: number,
	key: string,
): MAMPolicyItem[] {
	return current.groups.filter(
		(row) => row.group_type === type && row.group_id === id && row.policy_key === key,
	);
}
export function allowedChange(change: PolicyChange, current: MAMPolicyListResponse): boolean {
	if (change.scope === 'global') {
		if (change.action === 'save') {
			if (policyProblem(change.key, change.value) !== null) return false;
			return globalRows(current, change.key).length <= 1;
		}
		if (change.action === 'clear') {
			if (change.value === '') return false;
			const rows = globalRows(current, change.key);
			return rows.length === 1 && rows[0].policy_value === change.value;
		}
		return false;
	}
	if (change.action === 'save') {
		if (!validSaveTarget(change.groupType, change.groupId)) return false;
		if (policyProblem(change.key, change.value) !== null) return false;
		return groupRows(current, change.groupType, change.groupId, change.key).length <= 1;
	}
	if (change.action === 'remove') {
		if (!validStoredTarget(change.groupType, change.groupId, change.key)) return false;
		const rows = groupRows(current, change.groupType, change.groupId, change.key);
		return rows.length === 1 && rows[0].policy_value === change.value;
	}
	return false;
}
export function readBack(change: PolicyChange, fresh: MAMPolicyListResponse): boolean {
	if (change.scope === 'global') {
		const rows = globalRows(fresh, change.key);
		if (change.action === 'save') {
			return policyProblem(change.key, change.value) === null &&
				rows.length === 1 && rows[0].policy_value === change.value;
		}
		if (change.action === 'clear') {
			return change.value !== '' && rows.length === 1 && rows[0].policy_value === '';
		}
		return false;
	}
	if (change.action === 'save') {
		if (!validSaveTarget(change.groupType, change.groupId)) return false;
		const rows = groupRows(fresh, change.groupType, change.groupId, change.key);
		return policyProblem(change.key, change.value) === null &&
			rows.length === 1 && rows[0].policy_value === change.value;
	}
	if (change.action === 'remove') {
		if (!validStoredTarget(change.groupType, change.groupId, change.key)) return false;
		return groupRows(fresh, change.groupType, change.groupId, change.key).length === 0;
	}
	return false;
}

export async function applyChange(change: PolicyChange, ...scope: [stillCurrent?: () => boolean]): Promise<boolean> {
	if (change.scope === 'global') {
		if (change.action === 'save' && policyProblem(change.key, change.value) === null) {
			return (await adminMAMSetGlobalPolicy({ [change.key]: change.value }, ...scope))?.status === 'ok';
		}
		if (change.action === 'clear' && change.value !== '') {
			return (await adminMAMSetGlobalPolicy({ [change.key]: '' }, ...scope))?.status === 'ok';
		}
		return false;
	}
	if (change.action === 'save' && validSaveTarget(change.groupType, change.groupId) &&
		policyProblem(change.key, change.value) === null) {
		return (await adminMAMSetGroupPolicy(change.groupType, change.groupId, { [change.key]: change.value }, ...scope))?.status === 'ok';
	}
	if (change.action === 'remove' && validStoredTarget(change.groupType, change.groupId, change.key)) {
		return (await adminMAMUnsetGroupPolicy(change.groupType, change.groupId, change.key, ...scope))?.status === 'removed';
	}
	return false;
}
