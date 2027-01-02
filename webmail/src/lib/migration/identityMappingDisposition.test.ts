import { describe, expect, it } from 'vitest';
import {
	assessIdentityMappingDisposition, type MigrationItem, type SourceCustody, type SourceIdentity
} from './identityMappingDisposition';

const scopeId = 'fixture-v1';
const asOf = '2024-06-15';
const mapping = {
	scopeId, sourceId: 's1', targetId: 't1', adminId: 'admin', basis: 'stable-id',
	ceiling: 'read', decision: 'approved', evidenceId: 'identity-1'
} as const;
const identity: SourceIdentity = {
	sourceId: 's1', displayName: 'Sam', state: 'active', sourceAccess: 'edit', mapping
};
const ownerReview = {
	scopeId, sourceId: 's1', targetId: 't1', ownerId: 'owner', itemId: 'i1',
	action: 'keep', access: 'read', custody: null, decision: 'approved', evidenceId: 'review-1'
} as const;
const item: MigrationItem = {
	itemId: 'i1', sourceId: 's1', ownerId: 'owner', eligibility: 'migratable',
	sourceAccess: 'read', effectiveTargetAccess: 'read', ownerReview
};
const custody: SourceCustody = {
	custodianId: 'records', custodianActive: true, approvedByAdminId: 'admin',
	lookupId: 'archive:i1', verifiedItemId: 'i1', verificationId: 'lookup-test-1',
	access: 'read', reviewOn: '2024-07-01'
};
const retention = {
	...ownerReview, action: 'source-read-only', targetId: null, access: 'none', custody
} as const;
const retained: MigrationItem = {
	...item, eligibility: 'unmigratable', effectiveTargetAccess: 'none', ownerReview: retention
};

function assess(items: readonly MigrationItem[], identities: readonly SourceIdentity[] = [identity]) {
	return assessIdentityMappingDisposition({ scopeId, asOf, identities, items });
}

type ItemIssue = NonNullable<ReturnType<typeof assess>['dispositions'][number]['issue']>;

function expectBlocked(record: MigrationItem, issue: ItemIssue, source: SourceIdentity = identity) {
	const result = assess([record], [source]);
	expect(result.cutoverBlocked).toBe(true);
	expect(result.dispositions).toMatchObject([{
		itemId: record.itemId, issue, disposition: 'block', targetId: null, access: 'none', custody: null
	}]);
}

describe('synthetic identity resolution', () => {
	const second: SourceIdentity = {
		...identity, sourceId: 's2',
		mapping: { ...mapping, sourceId: 's2', targetId: 't2', evidenceId: 'identity-2' }
	};
	const other: MigrationItem = {
		...item, itemId: 'i2', sourceId: 's2',
		ownerReview: { ...ownerReview, itemId: 'i2', sourceId: 's2', targetId: 't2', evidenceId: 'review-2' }
	};

	it('keeps namesakes separate only with individually reviewed stable IDs', () => {
		const result = assess([other, item], [identity, second]);
		expect(result.dispositions.map(row => row.targetId)).toEqual(['t2', 't1']);
		expect(result.mappings[0]).toMatchObject({
			adminId: 'admin', basis: 'stable-id', evidenceId: 'identity-1', ceiling: 'read'
		});
		expect(result.cutoverBlocked).toBe(false);
		expect(result.comparison).toBe('pending');
		expectBlocked(item, 'name-only', { ...identity, mapping: { ...mapping, basis: 'display-name' } });
		expectBlocked(item, 'pending', { ...identity, mapping: null });
	});

	it('blocks both claims on a target, even when one review is still pending', () => {
		const competing: SourceIdentity = {
			...second, mapping: { ...mapping, sourceId: 's2', decision: 'pending' }
		};
		for (const rows of [[identity, competing], [competing, identity]]) {
			const result = assess([item, other], rows);
			expect(result.mappings.map(row => row.issue)).toEqual(['target-conflict', 'target-conflict']);
			expect(result.dispositions.map(row => row.disposition)).toEqual(['block', 'block']);
			expect(result.cutoverBlocked).toBe(true);
		}
	});

	it('rejects duplicate sources, missing identities and unresolved unused identities', () => {
		const conflict = assess([item], [identity, { ...identity, mapping: { ...mapping, targetId: 't2' } }]);
		expect(conflict.mappings.map(row => row.issue)).toEqual(['source-conflict', 'source-conflict']);
		expect(conflict.dispositions[0].issue).toBe('source-conflict');
		expect(assess([item], []).dispositions[0].issue).toBe('missing-identity');
		expect(assess([item], [identity, { ...second, mapping: null }]).cutoverBlocked).toBe(true);
	});

	it('requires the admin to review this source in the current scope', () => {
		expectBlocked(item, 'review-mismatch', { ...identity, mapping: { ...mapping, sourceId: 's2' } });
		expectBlocked(item, 'review-mismatch', { ...identity, mapping: { ...mapping, scopeId: 'old' } });
		expectBlocked(item, 'pending', { ...identity, mapping: { ...mapping, evidenceId: '' } });
		expectBlocked(item, 'rejected', { ...identity, mapping: { ...mapping, decision: 'rejected' } });
	});

	it('allows only reviewed source custody for expired guests, deleted and orphaned principals', () => {
		for (const state of ['expired-guest', 'deleted', 'orphaned'] as const) {
			expectBlocked(item, 'inactive-source', { ...identity, state });
			const source: SourceIdentity = {
				...identity, state, sourceAccess: 'none', mapping: { ...mapping, targetId: null, ceiling: 'none' }
			};
			expectBlocked(item, 'invalid-access', source);
			expectBlocked(retained, 'pending', { ...source, mapping: null });
			const result = assess([retained], [source]);
			expect(result.cutoverBlocked).toBe(false);
			expect(result.dispositions[0]).toMatchObject({
				disposition: 'source-read-only', targetId: null, access: 'none', custody
			});
		}
	});

	it('checks the admin ceiling, source item rights and effective access independently', () => {
		expectBlocked(item, 'invalid-access', { ...identity, sourceAccess: 'none' });
		expectBlocked({ ...item, sourceAccess: 'none' }, 'invalid-access');
		expectBlocked({
			...item, sourceAccess: 'edit', effectiveTargetAccess: 'edit',
			ownerReview: { ...ownerReview, access: 'edit' }
		}, 'invalid-access');
		expectBlocked({ ...item, effectiveTargetAccess: 'edit' }, 'review-mismatch');
	});
});

describe('per-item disposition and custody', () => {
	it('reports all five outcomes in inventory order and stops the batch on one explicit block', () => {
		const actions = ['keep', 'convert', 'resend', 'block'] as const;
		const rows = actions.map((action): MigrationItem => ({
			...item, itemId: action, ownerReview: { ...ownerReview, itemId: action, action, evidenceId: action }
		}));
		const result = assess([...rows, retained]);
		expect(result.dispositions.map(row => row.disposition)).toEqual([...actions, 'source-read-only']);
		expect(result.dispositions.map(row => row.issue)).toEqual([null, null, null, 'explicit-block', null]);
		expect(result.cutoverBlocked).toBe(true);
	});

	it('does not silently skip duplicate items, empty inventories or missing decisions', () => {
		expect(assess([]).cutoverBlocked).toBe(true);
		const incomplete = [item];
		incomplete.length = 2;
		expect(assess(incomplete).cutoverBlocked).toBe(true);
		const duplicate = assess([item, retained]);
		expect(duplicate.dispositions.map(row => row.issue)).toEqual(['duplicate-item', 'duplicate-item']);
		expect(duplicate.cutoverBlocked).toBe(true);
		expectBlocked({ ...item, ownerReview: null }, 'pending');
		expectBlocked({ ...retained, ownerReview: null }, 'pending');
	});

	it('requires current owner approval for the exact source, item, target and scope', () => {
		const mismatches: readonly Partial<NonNullable<MigrationItem['ownerReview']>>[] = [
			{ ownerId: 'other' }, { itemId: 'other' }, { sourceId: 'other' },
			{ targetId: 'other' }, { scopeId: 'other' }
		];
		for (const change of mismatches) {
			expectBlocked({ ...item, ownerReview: { ...ownerReview, ...change } }, 'review-mismatch');
		}
		expectBlocked({ ...item, ownerReview: { ...ownerReview, decision: 'pending' } }, 'pending');
		expectBlocked({ ...retained, ownerReview: { ...retention, decision: 'rejected' } }, 'rejected');
		expectBlocked({ ...retained, ownerReview: { ...retention, evidenceId: '' } }, 'pending');
	});

	it('never moves unmigratable material or clears unknown protection via custody', () => {
		for (const action of ['keep', 'convert', 'resend'] as const) {
			expectBlocked({
				...item, eligibility: 'unmigratable', ownerReview: { ...ownerReview, action }
			}, 'source-only-required');
		}
		expectBlocked({ ...item, eligibility: 'unknown-protection' }, 'unknown-protection');
		expectBlocked({ ...retained, eligibility: 'unknown-protection' }, 'unknown-protection');
		expectBlocked({
			...retained, effectiveTargetAccess: 'read', ownerReview: { ...retention, access: 'read' }
		}, 'invalid-access');
	});

	it('requires an active custodian, verified read-only lookup and a future calendar review', () => {
		const invalid: readonly (SourceCustody | null)[] = [
			null, { ...custody, custodianId: ' ' }, { ...custody, custodianActive: false },
			{ ...custody, lookupId: '' }, { ...custody, verifiedItemId: 'i2' },
			{ ...custody, access: 'edit' }, { ...custody, reviewOn: '2024-06-31' },
			{ ...custody, reviewOn: asOf }, { ...custody, reviewOn: '2024-06-14' }
		];
		for (const candidate of invalid) {
			expectBlocked({ ...retained, ownerReview: { ...retention, custody: candidate } }, 'invalid-custody');
		}
		for (const candidate of [{ ...custody, approvedByAdminId: null }, { ...custody, verificationId: '' }]) {
			expectBlocked({ ...retained, ownerReview: { ...retention, custody: candidate } }, 'pending');
		}
	});

	it('strips undeclared fields from the custody snapshot', () => {
		const input = { ...custody, privateNote: 'internal', metadata: { tags: ['draft'] } };
		const result = assess([{ ...retained, ownerReview: { ...retention, custody: input } }]);
		expect(result.dispositions[0].custody).toStrictEqual(custody);
	});

	it('freezes an independent snapshot and never relies on the host clock', () => {
		const input = { ...custody };
		const result = assess([{ ...retained, ownerReview: { ...retention, custody: input } }]);
		input.lookupId = 'changed';
		const row = result.dispositions[0];
		expect(row.custody?.lookupId).toBe('archive:i1');
		for (const value of [result, result.mappings, result.mappings[0], result.dispositions, row, row.custody]) {
			expect(Object.isFrozen(value)).toBe(true);
		}
		const invalid = assessIdentityMappingDisposition({
			scopeId, asOf: '2024-02-30', identities: [identity], items: [retained]
		});
		expect(invalid.cutoverBlocked).toBe(true);
		expect(invalid.dispositions[0].issue).toBe('invalid-inventory');
	});
});
