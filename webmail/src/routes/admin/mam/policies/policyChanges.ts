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
function validGroupTarget(type: string, id: number): boolean {
	return supportedGroup(type) && parseGroupId(String(id)) === id;
}
export function validFields(key: string, value: string): boolean {
	return value === '' ? policyProblem(key, 'value') === null : policyProblem(key, value) === null;
}
function writableRow(row: MAMPolicyItem): boolean {
	return validFields(row.policy_key, row.policy_value);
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
			const rows = globalRows(current, change.key);
			return rows.length === 0 || (rows.length === 1 && writableRow(rows[0]));
		}
		if (change.action === 'clear') {
			if (change.value === '' || !validFields(change.key, change.value)) return false;
			const rows = globalRows(current, change.key);
			return rows.length === 1 && rows[0].policy_value === change.value && writableRow(rows[0]);
		}
		return false;
	}
	if (!validGroupTarget(change.groupType, change.groupId)) return false;
	if (change.action === 'save') {
		if (policyProblem(change.key, change.value) !== null) return false;
		const rows = groupRows(current, change.groupType, change.groupId, change.key);
		return rows.length === 0 || (rows.length === 1 && writableRow(rows[0]));
	}
	if (change.action === 'remove') {
		if (!validFields(change.key, change.value)) return false;
		const rows = groupRows(current, change.groupType, change.groupId, change.key);
		return rows.length === 1 && rows[0].policy_value === change.value && writableRow(rows[0]);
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
			return change.value !== '' && validFields(change.key, change.value) &&
				rows.length === 1 && rows[0].policy_value === '';
		}
		return false;
	}
	if (!validGroupTarget(change.groupType, change.groupId)) return false;
	const rows = groupRows(fresh, change.groupType, change.groupId, change.key);
	if (change.action === 'save') {
		return policyProblem(change.key, change.value) === null &&
			rows.length === 1 && rows[0].policy_value === change.value;
	}
	if (change.action === 'remove') {
		return validFields(change.key, change.value) && rows.length === 0;
	}
	return false;
}

export async function applyChange(change: PolicyChange, ...scope: [stillCurrent?: () => boolean]): Promise<boolean> {
	if (change.scope === 'global') {
		if (change.action === 'save' && policyProblem(change.key, change.value) === null) {
			return (await adminMAMSetGlobalPolicy({ [change.key]: change.value }, ...scope))?.status === 'ok';
		}
		if (change.action === 'clear' && change.value !== '' && validFields(change.key, change.value)) {
			return (await adminMAMSetGlobalPolicy({ [change.key]: '' }, ...scope))?.status === 'ok';
		}
		return false;
	}
	if (!validGroupTarget(change.groupType, change.groupId)) return false;
	if (change.action === 'save' && policyProblem(change.key, change.value) === null) {
		return (await adminMAMSetGroupPolicy(change.groupType, change.groupId, { [change.key]: change.value }, ...scope))?.status === 'ok';
	}
	if (change.action === 'remove' && validFields(change.key, change.value)) {
		return (await adminMAMUnsetGroupPolicy(change.groupType, change.groupId, change.key, ...scope))?.status === 'removed';
	}
	return false;
}
