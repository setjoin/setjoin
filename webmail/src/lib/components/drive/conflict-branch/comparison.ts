import type { DriveBranch, DriveNode, DriveVersion, ResolveVerb } from '$lib/drive/api';

type Version = Pick<DriveVersion, 'id' | 'branchId' | 'authorName' | 'createdAt' | 'size' | 'note'>;

/** The host supplies one file's authorized versions and current branch metadata. */
export interface ConflictSnapshot {
	file: Pick<DriveNode, 'id' | 'name' | 'headVersionId'>;
	branch: Pick<DriveBranch, 'id' | 'name' | 'status' | 'headVersionId' | 'forkedFromVersionId' | 'ffEligible'>;
	versions: readonly Version[];
}

interface Refs {
	nodeId: number;
	branchId: number;
	baseVersionId: number;
	mainVersionId: number;
	branchVersionId: number;
}

type SafeVerb = Extract<ResolveVerb, 'keep_both' | 'ff'>;
export type Choice = SafeVerb | 'explicit_resolution';

/** Review is a handoff, never a wire verb or permission to adopt or discard. */
export type ConflictIntent = Refs & (
	| { kind: 'resolve'; verb: SafeVerb }
	| { kind: 'review' }
);

type Comparison =
	| { kind: 'closed' | 'unavailable' }
	| {
			kind: 'ready';
			refs: Refs;
			main: Version;
			branch: Version;
			canFastForward: boolean;
	  };

function validId(id: number | undefined): id is number {
	return id !== undefined && Number.isSafeInteger(id) && id > 0;
}

export function compareConflict({ file, branch, versions }: ConflictSnapshot): Comparison {
	if (branch.status === 'merged' || branch.status === 'discarded') return { kind: 'closed' };
	const mainVersionId = file.headVersionId;
	const branchVersionId = branch.headVersionId;
	const baseVersionId = branch.forkedFromVersionId;
	if (
		(branch.status !== 'open' && branch.status !== 'review') ||
		!validId(file.id) || !validId(branch.id) || !validId(mainVersionId) ||
		!validId(branchVersionId) || !validId(baseVersionId) ||
		branchVersionId === mainVersionId || branchVersionId === baseVersionId
	) return { kind: 'unavailable' };

	// A mismatch can mean the file and branch came from different refreshes.
	// Neither timestamps nor version number ordering establish ancestry.
	if (branch.ffEligible !== (mainVersionId === baseVersionId)) return { kind: 'unavailable' };
	const mainHeads = versions.filter((version) => version.id === mainVersionId);
	const branchHeads = versions.filter((version) => version.id === branchVersionId);
	if (mainHeads.length !== 1 || branchHeads.length !== 1 || branchHeads[0].branchId !== branch.id) {
		return { kind: 'unavailable' };
	}

	return {
		kind: 'ready',
		refs: { nodeId: file.id, branchId: branch.id, baseVersionId, mainVersionId, branchVersionId },
		main: mainHeads[0],
		branch: branchHeads[0],
		canFastForward: branch.ffEligible
	};
}

export function conflictIntent(comparison: Comparison, choice: unknown): ConflictIntent | null {
	if (comparison.kind !== 'ready') return null;
	if (choice === 'explicit_resolution') return { ...comparison.refs, kind: 'review' };
	if (choice === 'keep_both' || (choice === 'ff' && comparison.canFastForward)) {
		return { ...comparison.refs, kind: 'resolve', verb: choice };
	}
	return null;
}
