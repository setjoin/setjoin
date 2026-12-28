import { assessOneDrivePreflightRisk, type OneDriveItem } from '$lib/migration/onedrivePreflightRisk';
import { teamsChannelPreflight, type TeamsMessage } from '$lib/migration/teamsChannelPreflight';
import {
	assessIdentityMappingDisposition,
	type MigrationInventory,
	type MigrationItem,
	type SourceIdentity
} from '$lib/migration/identityMappingDisposition';

export interface Counts {
	readonly blockers: number;
	readonly warnings: number;
}

// Reject missing reports, invalid operands and overflow without publishing partial totals.
export function sumCounts(rows: readonly (Counts | null)[]): Counts | null {
	if (!rows.length) return null;
	let blockers = 0;
	let warnings = 0;
	for (const row of rows) {
		if (!row || !Number.isSafeInteger(row.blockers) || row.blockers < 0 ||
			!Number.isSafeInteger(row.warnings) || row.warnings < 0) return null;
		if (row.blockers > Number.MAX_SAFE_INTEGER - blockers ||
			row.warnings > Number.MAX_SAFE_INTEGER - warnings) return null;
		blockers += row.blockers;
		warnings += row.warnings;
	}
	return { blockers, warnings };
}

export const driveCases = ['external', 'cloud', 'downloaded'] as const;
export const teamsCases = ['partial', 'edited', 'complete'] as const;
export const mappingCases = ['stable', 'duplicate', 'shared', 'name'] as const;
export const ownerCases = ['pending', 'block', 'unverified', 'retained'] as const;

export interface Preview {
	readonly drive: typeof driveCases[number];
	readonly teams: typeof teamsCases[number];
	readonly mapping: typeof mappingCases[number];
	readonly owner: typeof ownerCases[number];
}

// Synthetic snapshots only. All source findings stay blockers. The two advisory
// counts flag cloud-only files and edited posts for comparison during review.
function drivePreview(example: Preview['drive']) {
	const scope = { libraryId: 'library-1', snapshotId: 'snapshot-1' };
	const file: OneDriveItem = {
		libraryId: scope.libraryId, objectId: 'file-1', parentId: null, kind: 'file',
		name: 'Q1.xlsx', previousName: null, deleted: false,
		desktop: example === 'downloaded' ? 'downloaded' : 'not-downloaded',
		versions: [{ versionId: 'v1', bytes: 128, digest: 'sample-1' }],
		protection: 'clear', retention: 'clear', permissions: [],
		links: example === 'external'
			? [{ linkId: 'link-1', audience: 'external', role: 'read', canDownload: false }]
			: []
	};
	const report = assessOneDrivePreflightRisk(
		{ ...scope, approvedObjectIds: [file.objectId], availableBytes: 256, maxVersions: 1 },
		[{ ...scope, cursor: null, nextCursor: null, items: [file] }]
	);
	if (report.status !== 'assessed' || report.capacity.shortfallBytes === null) return null;
	return sumCounts([
		{ blockers: Number(report.capacity.shortfallBytes > 0), warnings: 0 },
		...report.rows.map(row => ({
			blockers: row.blockers.length,
			warnings: Number(row.desktop === 'not-downloaded')
		}))
	]);
}

function teamsPreview(example: Preview['teams']) {
	const message: TeamsMessage = {
		messageId: 1, authorId: 7, postedSeq: 2, editedSeq: example === 'edited' ? 3 : null,
		deletedSeq: null, parentId: null, quotedId: null, externalReferenceIds: [], attachments: []
	};
	const report = teamsChannelPreflight({
		teamId: 1,
		channels: [{
			channelId: 2, kind: 'private', memberships: [{ userId: 7, joinedSeq: 1, leftSeq: null }],
			sourceMessageIds: example === 'partial' ? [1, 2] : [1],
			history: { status: example === 'partial' ? 'partial' : 'complete', messages: [message] },
			estimatedBytes: 128, availableBytes: 256, requestsPerMinute: 1, requestLimitPerMinute: 5
		}]
	});
	// Channel findings already include message and attachment risks.
	return sumCounts(report.private.map(channel => ({
		blockers: channel.findings.length,
		warnings: channel.messages.filter(row => row.editedSeq !== null).length
	})));
}

export function reviewIdentities(inventory: MigrationInventory) {
	const report = assessIdentityMappingDisposition(inventory);
	// Count every affected row, including both claimants and any blocked items.
	const counts = report.dispositions.length === 0 ? null : sumCounts([
		{ blockers: report.mappings.filter(row => row.issue !== null).length, warnings: 0 },
		{ blockers: report.dispositions.filter(row => row.disposition === 'block').length, warnings: 0 }
	]);
	return { ...report, counts };
}

function identityPreview(mapping: Preview['mapping'], owner: Preview['owner']) {
	const scopeId = 'sample-1';
	const sourceId = 'S1';
	const itemId = 'A1';
	const ownerId = 'owner-1';
	const identity = (id: string, targetId: string, basis: 'stable-id' | 'display-name'): SourceIdentity => ({
		sourceId: id, displayName: 'A. Lee', state: 'active', sourceAccess: 'read',
		mapping: {
			scopeId, sourceId: id, targetId, basis, ceiling: 'read',
			adminId: 'admin-1', decision: 'approved', evidenceId: 'review-' + targetId
		}
	});
	const item: MigrationItem = {
		itemId, sourceId, ownerId, eligibility: 'unmigratable',
		sourceAccess: 'read', effectiveTargetAccess: 'none',
		ownerReview: owner === 'pending' ? null : {
			scopeId, itemId, sourceId, ownerId, targetId: null, decision: 'approved',
			evidenceId: 'review-A1', access: 'none',
			action: owner === 'block' ? 'block' : 'source-read-only',
			custody: owner === 'retained' ? {
				custodianId: 'records-1', custodianActive: true, approvedByAdminId: 'admin-1',
				lookupId: 'archive-A1', verifiedItemId: itemId, verificationId: 'receipt-A1',
				access: 'read', reviewOn: '2027-01-01'
			} : null
		}
	};
	return reviewIdentities({
		scopeId, asOf: '2026-01-01',
		identities: [
			identity(sourceId, 'T1', 'stable-id'),
			identity(mapping === 'duplicate' ? sourceId : 'S2', mapping === 'shared' ? 'T1' : 'T2',
				mapping === 'name' ? 'display-name' : 'stable-id')
		],
		items: [item]
	});
}

export function previewPreflight(input: Preview) {
	const drive = drivePreview(input.drive);
	const teams = teamsPreview(input.teams);
	const identities = identityPreview(input.mapping, input.owner);
	const totals = sumCounts([drive, teams, identities.counts]);
	return { drive, teams, identities, totals, blocked: totals === null || totals.blockers > 0 };
}
