import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { MAMGroupPolicyItem, MAMPolicyItem, MAMPolicyListResponse } from '$lib/admin/client';

const api = vi.hoisted(() => ({ setGlobal: vi.fn(), setGroup: vi.fn(), unsetGroup: vi.fn() }));

vi.mock('$lib/admin/client', () => ({
	adminMAMSetGlobalPolicy: api.setGlobal,
	adminMAMSetGroupPolicy: api.setGroup,
	adminMAMUnsetGroupPolicy: api.unsetGroup,
}));

import { allowedChange, applyChange, readBack, supportedGroup, type PolicyChange } from './policyChanges';

const item = (key: string, value: string, id = 1): MAMPolicyItem => ({
	id, policy_key: key, policy_value: value, updated_at: '2026-01-01T00:00:00Z',
});
const groupItem = (group_type: string, group_id: number, key: string, value: string, id = 2): MAMGroupPolicyItem => ({
	id, group_type, group_id, policy_key: key, policy_value: value, updated_at: '2026-01-01T00:00:00Z',
});
const list = (global: MAMPolicyItem[] = [], groups: MAMGroupPolicyItem[] = []): MAMPolicyListResponse => ({ global, groups });
const globalSave: PolicyChange = { scope: 'global', action: 'save', key: 'require_pin', value: 'false' };
const globalClear: PolicyChange = { scope: 'global', action: 'clear', key: 'require_pin', value: 'true' };
const groupSave: PolicyChange = { scope: 'group', groupType: 'department', groupId: 42, action: 'save', key: 'require_pin', value: 'true' };
const groupRemove: PolicyChange = { scope: 'group', groupType: 'department', groupId: 42, action: 'remove', key: 'require_pin', value: 'false' };

describe('supportedGroup', () => {
	it('accepts only writable group types', () => {
		expect(supportedGroup('department')).toBe(true);
		expect(supportedGroup('domain')).toBe(true);
		expect(supportedGroup('role')).toBe(true);
		expect(supportedGroup('team')).toBe(false);
		expect(supportedGroup('Department')).toBe(false);
		expect(supportedGroup('')).toBe(false);
	});
});

describe('allowedChange', () => {
	it('allows safe changes and exact existing row identity', () => {
		const current = list([item('require_pin', 'true')], [groupItem('department', 42, 'require_pin', 'false')]);
		expect(allowedChange(globalSave, current)).toBe(true);
		expect(allowedChange(globalClear, current)).toBe(true);
		expect(allowedChange(groupSave, current)).toBe(true);
		expect(allowedChange(groupRemove, current)).toBe(true);
		expect(allowedChange({ scope: 'global', action: 'save', key: 'new_key', value: 'on' }, current)).toBe(true);
		expect(allowedChange({ ...groupSave, key: 'new_key' }, current)).toBe(true);
	});
	it('requires exact nonempty current value for global clear', () => {
		const current = list([item('require_pin', 'true')]);
		expect(allowedChange({ ...globalClear, value: 'false' }, current)).toBe(false);
		expect(allowedChange(globalClear, list([item('require_pin', '')]))).toBe(false);
		expect(allowedChange(globalClear, list([item('require_pin', '   ')]))).toBe(false);
		expect(allowedChange(globalClear, list([]))).toBe(false);
	});
	it('rejects unsafe save inputs in global and group form', () => {
		const cases: Array<[string, string]> = [
			['', 'value'],
			['bad key', 'value'],
			['a'.repeat(129), 'value'],
			['require_pin', ''],
			['require_pin', '   '],
			['require_pin', 'v'.repeat(257)],
		];
		for (const [key, value] of cases) {
			expect(allowedChange({ scope: 'global', action: 'save', key, value }, list())).toBe(false);
			expect(allowedChange({ scope: 'group', groupType: 'department', groupId: 42, action: 'save', key, value }, list())).toBe(false);
		}
	});
	it('protects legacy rows while leaving other safe keys editable', () => {
		const badKeyGlobal = list([item('legacy key', 'true')]);
		const badKeyGroup = list([], [groupItem('department', 42, 'legacy key', 'false')]);
		const badValueGroup = list([], [groupItem('department', 42, 'require_pin', 'v'.repeat(257))]);
		expect(allowedChange({ scope: 'global', action: 'save', key: 'legacy key', value: 'on' }, badKeyGlobal)).toBe(false);
		expect(allowedChange({ ...globalClear, value: 'v'.repeat(257) }, list([item('require_pin', 'v'.repeat(257))]))).toBe(false);
		expect(allowedChange({ ...groupSave, key: 'legacy key' }, badKeyGroup)).toBe(false);
		expect(allowedChange({ ...groupRemove, value: 'v'.repeat(257) }, badValueGroup)).toBe(false);
		expect(allowedChange({ scope: 'global', action: 'save', key: 'safe_key', value: 'on' }, badKeyGlobal)).toBe(true);
		expect(allowedChange({ ...groupSave, key: 'safe_key' }, badValueGroup)).toBe(true);
	});
	it('rejects unsupported actions, group types and unsafe IDs', () => {
		const current = list([item('require_pin', 'true')], [
			groupItem('department', 42, 'require_pin', 'false'),
			groupItem('team', 42, 'require_pin', 'false'),
		]);
		expect(allowedChange({ scope: 'global', action: 'remove', key: 'require_pin', value: 'true' }, current)).toBe(false);
		expect(allowedChange({ scope: 'group', groupType: 'department', groupId: 42, action: 'clear', key: 'require_pin', value: 'false' }, current)).toBe(false);
		expect(allowedChange({ ...groupSave, groupType: 'team' }, current)).toBe(false);
		expect(allowedChange({ ...groupSave, groupType: 'Department' }, current)).toBe(false);
		for (const groupId of [0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
			expect(allowedChange({ ...groupSave, groupId }, current)).toBe(false);
		}
		expect(allowedChange({ ...groupSave, groupId: Number.MAX_SAFE_INTEGER }, list([], [groupItem('department', Number.MAX_SAFE_INTEGER, 'require_pin', 'false')]))).toBe(true);
	});
	it('requires exact group ID and value identity for remove', () => {
		const current = list([], [groupItem('department', 42, 'require_pin', 'false')]);
		expect(allowedChange({ ...groupRemove, groupId: 43 }, current)).toBe(false);
		expect(allowedChange({ ...groupRemove, groupType: 'role' }, current)).toBe(false);
		expect(allowedChange({ ...groupRemove, key: 'other_pin' }, current)).toBe(false);
		expect(allowedChange({ ...groupRemove, value: 'true' }, current)).toBe(false);
		expect(allowedChange(groupRemove, list([item('require_pin', 'false')]))).toBe(false);
	});
});

describe('readBack', () => {
	it('requires authoritative fresh values for saves and rejects stale reads', () => {
		expect(readBack(globalSave, list([item('require_pin', 'false')]))).toBe(true);
		expect(readBack(globalSave, list([item('require_pin', 'true')]))).toBe(false);
		expect(readBack(globalSave, list([]))).toBe(false);
		expect(readBack(groupSave, list([], [groupItem('department', 42, 'require_pin', 'true')]))).toBe(true);
		expect(readBack(groupSave, list([], [groupItem('department', 42, 'require_pin', 'false')]))).toBe(false);
		expect(readBack(groupSave, list([], [groupItem('department', 43, 'require_pin', 'true')]))).toBe(false);
	});
	it('requires empty value retention after global clear', () => {
		expect(readBack(globalClear, list([item('require_pin', '')]))).toBe(true);
		expect(readBack(globalClear, list([item('require_pin', 'true')]))).toBe(false);
		expect(readBack(globalClear, list([]))).toBe(false);
	});
	it('checks removal only in the exact group scope', () => {
		expect(readBack(groupRemove, list([item('require_pin', 'false')], [
			groupItem('department', 43, 'require_pin', 'false'),
			groupItem('role', 42, 'require_pin', 'false'),
			groupItem('department', 42, 'other_pin', 'false'),
		]))).toBe(true);
		expect(readBack(groupRemove, list([], [groupItem('department', 42, 'require_pin', 'false')]))).toBe(false);
		expect(readBack(groupRemove, list([], [groupItem('department', 43, 'require_pin', 'false')]))).toBe(true);
	});
});

describe('applyChange', () => {
	beforeEach(() => { vi.resetAllMocks(); });
	it('writes global save and clear with exact PUT payloads', async () => {
		api.setGlobal.mockResolvedValue({ status: 'ok' });
		await expect(applyChange(globalSave)).resolves.toBe(true);
		expect(api.setGlobal).toHaveBeenCalledTimes(1);
		expect(api.setGlobal).toHaveBeenCalledWith({ require_pin: 'false' });
		expect(api.setGroup).not.toHaveBeenCalled();
		expect(api.unsetGroup).not.toHaveBeenCalled();
		await expect(applyChange(globalClear)).resolves.toBe(true);
		expect(api.setGlobal).toHaveBeenCalledTimes(2);
		expect(api.setGlobal).toHaveBeenLastCalledWith({ require_pin: '' });
		expect(api.setGroup).not.toHaveBeenCalled();
		expect(api.unsetGroup).not.toHaveBeenCalled();
	});
	it('writes group save and remove with exact IDs and no extra calls', async () => {
		api.setGroup.mockResolvedValue({ status: 'ok' });
		api.unsetGroup.mockResolvedValue({ status: 'removed' });
		await expect(applyChange(groupSave)).resolves.toBe(true);
		expect(api.setGroup).toHaveBeenCalledTimes(1);
		expect(api.setGroup).toHaveBeenCalledWith('department', 42, { require_pin: 'true' });
		expect(api.setGlobal).not.toHaveBeenCalled();
		expect(api.unsetGroup).not.toHaveBeenCalled();
		await expect(applyChange(groupRemove)).resolves.toBe(true);
		expect(api.unsetGroup).toHaveBeenCalledTimes(1);
		expect(api.unsetGroup).toHaveBeenCalledWith('department', 42, 'require_pin');
		expect(api.setGlobal).not.toHaveBeenCalled();
		expect(api.setGroup).toHaveBeenCalledTimes(1);
	});
	it('forwards the active screen to each policy mutation', async () => {
		const current = () => true;
		api.setGlobal.mockResolvedValue({ status: 'ok' });
		api.setGroup.mockResolvedValue({ status: 'ok' });
		api.unsetGroup.mockResolvedValue({ status: 'removed' });
		await expect(applyChange(globalSave, current)).resolves.toBe(true);
		await expect(applyChange(groupSave, current)).resolves.toBe(true);
		await expect(applyChange(groupRemove, current)).resolves.toBe(true);
		expect(api.setGlobal).toHaveBeenCalledExactlyOnceWith({ require_pin: 'false' }, current);
		expect(api.setGroup).toHaveBeenCalledExactlyOnceWith('department', 42, { require_pin: 'true' }, current);
		expect(api.unsetGroup).toHaveBeenCalledExactlyOnceWith('department', 42, 'require_pin', current);
	});
	it('treats malformed or mismatched acknowledgments as failure', async () => {
		api.setGlobal.mockResolvedValueOnce({}).mockResolvedValueOnce({ status: '' }).mockResolvedValueOnce({ status: 'removed' });
		await expect(applyChange(globalSave)).resolves.toBe(false);
		await expect(applyChange(globalSave)).resolves.toBe(false);
		await expect(applyChange(globalSave)).resolves.toBe(false);
		api.setGroup.mockResolvedValueOnce(null);
		await expect(applyChange(groupSave)).resolves.toBe(false);
		api.unsetGroup.mockResolvedValueOnce({ status: 'ok' });
		await expect(applyChange(groupRemove)).resolves.toBe(false);
	});
	it('propagates rejections unchanged without fallback writes', async () => {
		const globalFailure = new Error('synthetic global rejection');
		const groupFailure = new Error('synthetic group rejection');
		const removeFailure = new Error('synthetic remove rejection');
		api.setGlobal.mockRejectedValueOnce(globalFailure);
		api.setGroup.mockRejectedValueOnce(groupFailure);
		api.unsetGroup.mockRejectedValueOnce(removeFailure);
		await expect(applyChange(globalSave)).rejects.toBe(globalFailure);
		await expect(applyChange(groupSave)).rejects.toBe(groupFailure);
		await expect(applyChange(groupRemove)).rejects.toBe(removeFailure);
		expect(api.setGlobal).toHaveBeenCalledTimes(1);
		expect(api.setGroup).toHaveBeenCalledTimes(1);
		expect(api.unsetGroup).toHaveBeenCalledTimes(1);
	});
});
