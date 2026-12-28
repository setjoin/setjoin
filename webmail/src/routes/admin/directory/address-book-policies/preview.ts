export const listKinds = ['gal', 'roomList', 'oab'] as const;
export type ListKind = (typeof listKinds)[number];

interface Entity {
	id: string;
	tenantId: string;
}

interface DirectoryList extends Entity {
	policyId: string;
	memberIds: readonly string[];
}

type Policy = Entity & Record<ListKind, DirectoryList>;

interface Recipient extends Entity {
	kind: 'mailbox' | 'room';
	policyId: string | null;
}

export interface Directory {
	policies: readonly Policy[];
	recipients: readonly Recipient[];
}

export type BlockReason = 'assignment' | 'duplicate' | 'tenant' | 'invalid' | 'leak' | 'outsideGal' | 'nonRoom';

type Preview =
	| { ok: false; reason: BlockReason }
	| { ok: true; policyId: string; lists: { kind: ListKind; id: string; memberIds: string[] }[] };

function validId(id: unknown): id is string {
	return typeof id === 'string' && /^[a-z0-9][a-z0-9_-]*$/.test(id);
}

// The sample uses one namespace for object IDs. References may repeat across lists.
function validateEntities(directory: Directory, tenantId: string): BlockReason | null {
	if (!validId(tenantId) || !Array.isArray(directory?.policies) || !Array.isArray(directory.recipients)) {
		return 'invalid';
	}
	const ids = new Set([tenantId]);
	function register(entity: Entity): BlockReason | null {
		if (!validId(entity?.id)) return 'invalid';
		if (entity.tenantId !== tenantId) return 'tenant';
		if (ids.has(entity.id)) return 'duplicate';
		ids.add(entity.id);
		return null;
	}

	for (const policy of directory.policies) {
		const error = register(policy);
		if (error) return error;
		for (const kind of listKinds) {
			const list = policy[kind];
			const listError = register(list);
			if (listError) return listError;
			if (list.policyId !== policy.id) return 'leak';
			if (!Array.isArray(list.memberIds)) return 'invalid';
		}
	}
	for (const recipient of directory.recipients) {
		const error = register(recipient);
		if (error) return error;
		if (recipient.kind !== 'mailbox' && recipient.kind !== 'room') return 'invalid';
	}
	return null;
}

function checkMembership(
	policy: Policy,
	gal: ReadonlySet<string>,
	recipients: ReadonlyMap<string, Recipient>
): BlockReason | null {
	for (const kind of listKinds) {
		const seen = new Set<string>();
		for (const id of policy[kind].memberIds) {
			const recipient = recipients.get(id);
			if (!recipient) return 'invalid';
			if (seen.has(id)) return 'duplicate';
			seen.add(id);
			if (recipient.policyId !== policy.id) return 'leak';
			if (!gal.has(id)) return 'outsideGal';
			if (kind === 'roomList' && recipient.kind !== 'room') return 'nonRoom';
		}
	}
	return null;
}

// Validate the entire sample before projecting a single mailbox. A reverse leak
// in another policy must also withdraw the preview, without returning its IDs.
export function previewPolicy(directory: Directory, tenantId: string, mailboxId: string): Preview {
	const error = validateEntities(directory, tenantId);
	if (error) return { ok: false, reason: error };

	const policies = new Map(directory.policies.map(policy => [
		policy.id, { policy, gal: new Set(policy.gal.memberIds) }
	]));
	const recipients = new Map(directory.recipients.map(recipient => [recipient.id, recipient]));
	const mailbox = recipients.get(mailboxId);
	if (mailbox?.kind !== 'mailbox' || !mailbox.policyId) return { ok: false, reason: 'assignment' };
	const assigned = policies.get(mailbox.policyId)?.policy;
	if (!assigned) return { ok: false, reason: 'assignment' };

	for (const recipient of recipients.values()) {
		const policy = recipient.policyId && policies.get(recipient.policyId);
		if (!policy) return { ok: false, reason: 'assignment' };
		if (recipient.kind === 'mailbox' && !policy.gal.has(recipient.id)) {
			return { ok: false, reason: 'outsideGal' };
		}
	}
	for (const { policy, gal } of policies.values()) {
		const reason = checkMembership(policy, gal, recipients);
		if (reason) return { ok: false, reason };
	}

	return {
		ok: true,
		policyId: assigned.id,
		lists: listKinds.map(kind => ({
			kind,
			id: assigned[kind].id,
			memberIds: [...assigned[kind].memberIds]
		}))
	};
}

export const sampleTenant = 'example';
export const scenarios = ['isolated', 'unassigned', 'duplicate', 'foreign', 'gal', 'roomList', 'oab'] as const;
export type Scenario = (typeof scenarios)[number];

function segment(site: string, mailbox: string, colleague: string, room: string) {
	const tenantId = sampleTenant;
	const policyId = 'abp-' + site;
	const list = (prefix: string, memberIds: string[]) => ({
		id: prefix + '-' + site, tenantId, policyId, memberIds
	});
	const policy: Policy = {
		id: policyId, tenantId,
		gal: list('gal', [mailbox, colleague, room]),
		roomList: list('rooms', [room]),
		oab: list('oab', [mailbox, colleague])
	};
	const recipients: Recipient[] = [
		{ id: mailbox, tenantId, policyId, kind: 'mailbox' },
		{ id: colleague, tenantId, policyId, kind: 'mailbox' },
		{ id: room, tenantId, policyId, kind: 'room' }
	];
	return { policy, recipients };
}

export function sampleDirectory(scenario: Scenario): Directory {
	const north = segment('north', 'alex', 'mei', 'cedar');
	const south = segment('south', 'lea', 'sam', 'birch');
	const policies = [north.policy, south.policy];
	const recipients = [...north.recipients, ...south.recipients];
	switch (scenario) {
		case 'isolated':
			break;
		case 'unassigned':
			north.recipients[0].policyId = null;
			break;
		case 'duplicate':
			policies.push({ ...south.policy });
			break;
		case 'foreign':
			south.policy.oab.tenantId = 'other';
			break;
		case 'gal':
		case 'roomList':
		case 'oab': {
			const list = north.policy[scenario];
			list.memberIds = [...list.memberIds, scenario === 'roomList' ? 'birch' : 'lea'];
			break;
		}
		default:
			return { policies: [], recipients: [] };
	}
	return { policies, recipients };
}
