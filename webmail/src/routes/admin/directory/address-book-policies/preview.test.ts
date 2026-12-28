import { describe, expect, it } from 'vitest';
import { listKinds, previewPolicy, sampleDirectory, sampleTenant, type BlockReason, type Directory } from './preview';

function blocked(directory: Directory, reason: BlockReason, mailbox = 'alex', tenant = sampleTenant) {
	// A blocked result must carry no identities, list names or partial results.
	expect(previewPolicy(directory, tenant, mailbox)).toStrictEqual({ ok: false, reason });
}

describe('address book segmentation', () => {
	it('returns only the assigned GAL, rooms and offline subset in either direction', () => {
		const directory = sampleDirectory('isolated');
		expect(previewPolicy(directory, sampleTenant, 'alex')).toStrictEqual({
			ok: true,
			policyId: 'abp-north',
			lists: [
				{ kind: 'gal', id: 'gal-north', memberIds: ['alex', 'mei', 'cedar'] },
				{ kind: 'roomList', id: 'rooms-north', memberIds: ['cedar'] },
				{ kind: 'oab', id: 'oab-north', memberIds: ['alex', 'mei'] }
			]
		});
		expect(previewPolicy(directory, sampleTenant, 'lea')).toStrictEqual({
			ok: true,
			policyId: 'abp-south',
			lists: [
				{ kind: 'gal', id: 'gal-south', memberIds: ['lea', 'sam', 'birch'] },
				{ kind: 'roomList', id: 'rooms-south', memberIds: ['birch'] },
				{ kind: 'oab', id: 'oab-south', memberIds: ['lea', 'sam'] }
			]
		});
	});

	it('neither mutates its input nor shares result arrays with the directory', () => {
		const directory = sampleDirectory('isolated');
		const preview = previewPolicy(directory, sampleTenant, 'mei');
		if (!preview.ok) throw new Error(preview.reason);
		preview.lists[0].memberIds.length = 0;
		expect(directory).toStrictEqual(sampleDirectory('isolated'));
	});

	it('never falls back to the first policy for an unknown, unassigned or non-mailbox viewer', () => {
		const directory = sampleDirectory('isolated');
		for (const id of ['', ' alex', 'missing', 'cedar']) blocked(directory, 'assignment', id);
		blocked(sampleDirectory('unassigned'), 'assignment');
		for (const policyId of ['', ' ', 'unknown', null]) {
			directory.recipients[3].policyId = policyId;
			blocked(directory, 'assignment');
		}
	});

	it('rejects duplicate objects before resolving the selected assignment', () => {
		blocked(sampleDirectory('duplicate'), 'duplicate');
		const directory = sampleDirectory('isolated');
		const conflict = { ...directory.recipients[0], policyId: 'abp-south' };
		blocked({ ...directory, recipients: [...directory.recipients, conflict] }, 'duplicate');
		directory.policies[1].oab.id = directory.policies[0].gal.id;
		blocked(directory, 'duplicate');
	});

	it('requires the expected tenant on every policy, recipient and list', () => {
		const directory = sampleDirectory('isolated');
		blocked(directory, 'tenant', 'alex', 'other');
		blocked(directory, 'invalid', 'alex', '');
		blocked(sampleDirectory('foreign'), 'tenant');
		for (const entity of [...directory.policies, ...directory.recipients]) {
			entity.tenantId = 'other';
			blocked(directory, 'tenant');
			entity.tenantId = sampleTenant;
		}
	});

	it.each(listKinds)('withdraws both previews on a %s leak, including a leak in the other direction', kind => {
		const directory = sampleDirectory(kind);
		blocked(directory, 'leak', 'alex');
		blocked(directory, 'leak', 'lea');
		const reverse = sampleDirectory('isolated');
		const list = reverse.policies[1][kind];
		list.memberIds = [...list.memberIds, kind === 'roomList' ? 'cedar' : 'alex'];
		blocked(reverse, 'leak');
	});

	it.each(listKinds)('validates %s ownership even if the member IDs look safe', kind => {
		const directory = sampleDirectory('isolated');
		const list = directory.policies[1][kind];
		list.tenantId = 'other';
		blocked(directory, 'tenant');
		list.tenantId = sampleTenant;
		list.policyId = 'abp-north';
		blocked(directory, 'leak');
	});

	it.each(listKinds)('rejects duplicate, dangling or malformed %s references', kind => {
		const directory = sampleDirectory('isolated');
		const list = directory.policies[0][kind];
		const original = list.memberIds;
		list.memberIds = [...original, original[0]];
		blocked(directory, 'duplicate');
		list.memberIds = [...original, 'unknown'];
		blocked(directory, 'invalid');
		list.memberIds = original;
		list.id = ' ' + list.id;
		blocked(directory, 'invalid');
	});

	it.each(listKinds)('distinguishes missing %s data from an explicit empty list', kind => {
		const directory = sampleDirectory('isolated');
		const policy = directory.policies[1];
		Reflect.deleteProperty(policy[kind], 'memberIds');
		blocked(directory, 'invalid');
		Reflect.deleteProperty(policy, kind);
		blocked(directory, 'invalid');
	});

	it('requires mailbox membership in the GAL and room-only membership in the room list', () => {
		const directory = sampleDirectory('isolated');
		const { gal, roomList } = directory.policies[0];
		gal.memberIds = ['mei', 'cedar'];
		blocked(directory, 'outsideGal');
		gal.memberIds = ['alex', 'mei', 'cedar'];
		roomList.memberIds = ['mei'];
		blocked(directory, 'nonRoom');
	});

	it('rejects same-policy room and OAB entries outside the GAL, but allows explicit empty subsets', () => {
		const directory = sampleDirectory('isolated');
		const { gal, roomList, oab } = directory.policies[0];
		gal.memberIds = ['alex', 'mei'];
		blocked(directory, 'outsideGal');
		roomList.memberIds = [];
		oab.memberIds = ['cedar'];
		blocked(directory, 'outsideGal');
		oab.memberIds = [];
		const result = previewPolicy(directory, sampleTenant, 'alex');
		if (!result.ok) throw new Error(result.reason);
		expect(result.lists.map(list => list.memberIds)).toStrictEqual([['alex', 'mei'], [], []]);
	});
});
