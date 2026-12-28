import { describe, expect, it } from 'vitest';
import { validateAbpGalScope, type AbpGalPreview, type GalScope } from './validateAbpGalScope';

const binding: GalScope = {
	tenantId: 7, policyId: 10, generation: 3, galId: 20, oabId: 30, enabled: true
};
const candidate: AbpGalPreview = {
	assignment: binding,
	request: { ...binding },
	recipient: { tenantId: 7, enabled: true, hidden: false, galId: 20, oabId: 30 },
	publication: { ...binding }
};
const denied = { LDAP: false, NSPI: false, OAB: false, EAS: false };
const online = { LDAP: true, NSPI: true, OAB: false, EAS: true };

describe('ABP segmentation (#1566)', () => {
	it('permits all four protocols only within the resolved scope and both lists', () => {
		expect(validateAbpGalScope(candidate)).toEqual({
			reason: 'visible', visible: { LDAP: true, NSPI: true, OAB: true, EAS: true }
		});
	});

	it('fails closed without a resolved assignment or a valid scope', () => {
		expect(validateAbpGalScope(null)).toEqual({ reason: 'invalid', visible: denied });
		expect(validateAbpGalScope({ ...candidate, assignment: null })).toEqual({
			reason: 'unassigned', visible: denied
		});
	});

	it.each([
		{ enabled: false }, { tenantId: 0 }, { galId: -1 }, { policyId: 0.5 },
		{ oabId: binding.galId }, { generation: 0 }, { generation: Number.MAX_SAFE_INTEGER + 1 }
	])('rejects even matching invalid bindings %o', change => {
		const invalid = { ...binding, ...change };
		expect(validateAbpGalScope({ ...candidate, assignment: invalid, request: invalid }))
			.toEqual({ reason: 'invalid', visible: denied });
	});

	it.each([
		{ change: { policyId: 11 }, reason: 'policyMismatch' },
		{ change: { tenantId: 8 }, reason: 'tenantMismatch' },
		{ change: { generation: 2 }, reason: 'stale' },
		{ change: { galId: 21 }, reason: 'galMismatch' },
		{ change: { oabId: 31 }, reason: 'galMismatch' },
		{ change: { enabled: false }, reason: 'invalid' }
	])('blocks reuse across $reason even if all other IDs match', ({ change, reason }) => {
		const request = { ...binding, ...change };
		expect(validateAbpGalScope({ ...candidate, request })).toEqual({ reason, visible: denied });
	});

	it.each([
		{ change: { tenantId: 8 }, reason: 'tenantMismatch' },
		{ change: { hidden: true }, reason: 'unavailable' },
		{ change: { enabled: false }, reason: 'unavailable' },
		{ change: { galId: null }, reason: 'outsideGal' },
		{ change: { galId: 21 }, reason: 'outsideGal' }
	])('never widens GAL visibility through the OAB for $change', ({ change, reason }) => {
		const recipient = { ...candidate.recipient, ...change };
		expect(validateAbpGalScope({ ...candidate, recipient })).toEqual({ reason, visible: denied });
	});

	it.each([null, 31])('requires explicit membership in the assigned OAB, got %s', oabId => {
		const recipient = { ...candidate.recipient, oabId };
		expect(validateAbpGalScope({ ...candidate, recipient }))
			.toEqual({ reason: 'outsideOab', visible: online });
	});

	it.each([
		null, { enabled: false }, { generation: 2 }, { tenantId: 8 }, { policyId: 11 }, { oabId: 31 }
	])('checks the publication independently of GAL membership for %o', change => {
		const publication = change && { ...binding, ...change };
		expect(validateAbpGalScope({ ...candidate, publication }))
			.toEqual({ reason: 'publicationMismatch', visible: online });
	});
});
