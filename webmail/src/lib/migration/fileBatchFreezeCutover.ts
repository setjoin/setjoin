import { canonicalStableId } from '../drive/sync/rootSelection';

/** Stage 0, synthetic evidence only. No command here changes a file or grants access. */
interface WindowKey {
	readonly batchId: string;
	/** Fresh for each freeze attempt, including a retry after cancellation. */
	readonly freezeId: string;
}

interface Scope extends WindowKey {
	readonly approvedFileIds: readonly string[];
	readonly retained: readonly Readonly<{
		fileId: string;
		approvedReadOnlyLocation: string;
	}>[];
}

export interface FileBatchPlan extends Scope {
	readonly fileCutoverApproved: boolean;
	readonly syntheticSource: boolean;
	readonly isolatedTarget: boolean;
}

export interface FreezeEvidence extends WindowKey {
	readonly sourceReadOnly: boolean;
	readonly targetReadOnly: boolean;
	readonly oldClientWrite: boolean;
	readonly offlineReplay: boolean;
	readonly browserWrite: boolean;
}

/** Each grant denotes one principal/right pair. SHA-256 history covers ordered versions. */
export interface FileSnapshot {
	readonly fileId: string;
	readonly contentDigest: string;
	readonly historyDigest: string;
	readonly grants: readonly string[];
}

interface Manifest extends WindowKey {
	/** Non-reusable snapshot revision, advanced on every write, including a restore. */
	readonly revision: string;
	readonly files: readonly FileSnapshot[];
}

export interface FinalFileReview {
	readonly freeze: FreezeEvidence | null;
	readonly scan: 'delta' | 'full';
	readonly deltaReliable: boolean;
	readonly complete: boolean;
	/** Both inventories cover the entire approved set, even after applying a delta. */
	readonly source: Manifest;
	readonly target: Manifest;
}

export interface RollbackCheckpoint extends WindowKey {
	readonly sourceRevision: string;
	readonly targetRevision: string;
}

type PauseReason = 'freeze-unconfirmed' | 'old-client-write' | 'offline-replay' | 'browser-write'
	| 'invalid-manifest' | 'content' | 'versions' | 'permissions' | 'expanded-permissions';

type SourceHeld = Readonly<{ scope: Scope; authority: 'source'; writer: null }>;
type Checkpointed = Readonly<{ scope: Scope; checkpoint: RollbackCheckpoint }>;

export type FileBatchState =
	| Readonly<{ phase: 'blocked'; authority: 'source'; writer: 'source';
		reason: 'not-approved' | 'unsafe-environment' | 'invalid-scope' | 'freeze-unconfirmed' }>
	| (SourceHeld & Readonly<{ phase: 'frozen' | 'full-scan-required' }>)
	| (SourceHeld & Readonly<{ phase: 'paused'; reason: PauseReason; fileId: string | null }>)
	| Readonly<{ scope: Scope; phase: 'cancelled'; authority: 'source'; writer: 'source' }>
	| (Checkpointed & Readonly<{ phase: 'cut-over'; authority: 'target'; writer: 'target';
		reason: 'reconciliation-required' | null }>)
	| (Checkpointed & Readonly<{ phase: 'rolled-back'; authority: 'source'; writer: 'source' }>);

function validId(id: string): boolean {
	return typeof id === 'string' && canonicalStableId(id) !== null;
}

const isArray: (value: unknown) => value is readonly unknown[] = Array.isArray;

function uniqueIds(ids: readonly string[]): boolean {
	return new Set(ids).size === ids.length && [...ids].every(validId);
}

function sameWindow(scope: WindowKey, evidence: WindowKey): boolean {
	return scope.batchId === evidence.batchId && scope.freezeId === evidence.freezeId;
}

function freezeProblem(scope: Scope, proof: FreezeEvidence | null): PauseReason | null {
	if (!proof || !sameWindow(scope, proof) || proof.sourceReadOnly !== true
		|| proof.targetReadOnly !== true) return 'freeze-unconfirmed';
	if (proof.oldClientWrite !== false) return 'old-client-write';
	if (proof.offlineReplay !== false) return 'offline-replay';
	if (proof.browserWrite !== false) return 'browser-write';
	return null;
}

function pause(scope: Scope, reason: PauseReason, fileId: string | null = null): FileBatchState {
	return Object.freeze({ phase: 'paused', scope, authority: 'source', writer: null, reason, fileId });
}

export function freezeFileBatch(plan: FileBatchPlan, proof: FreezeEvidence | null): FileBatchState {
	function block(reason: Extract<FileBatchState, { phase: 'blocked' }>['reason']): FileBatchState {
		return Object.freeze({ phase: 'blocked', authority: 'source', writer: 'source', reason });
	}
	if (plan.fileCutoverApproved !== true) return block('not-approved');
	if (plan.syntheticSource !== true || plan.isolatedTarget !== true) return block('unsafe-environment');
	const { batchId, freezeId, approvedFileIds, retained } = plan;
	if (!validId(batchId) || !validId(freezeId) || !isArray(approvedFileIds) || !approvedFileIds.length
		|| !isArray(retained) || retained.some(row => !row || !validId(row.approvedReadOnlyLocation))
		|| !uniqueIds([...approvedFileIds, ...retained.map((row) => row.fileId)])
	) return block('invalid-scope');

	const problem = freezeProblem(plan, proof);
	if (problem === 'freeze-unconfirmed') return block(problem);
	const scope = Object.freeze({
		batchId, freezeId,
		approvedFileIds: Object.freeze([...approvedFileIds]),
		retained: Object.freeze(retained.map(({ fileId, approvedReadOnlyLocation }) =>
			Object.freeze({ fileId, approvedReadOnlyLocation }))),
	});
	if (problem) return pause(scope, problem);
	return Object.freeze({ phase: 'frozen', scope, authority: 'source', writer: null });
}

function validDigest(value: string): boolean {
	return typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
}

function indexManifest(manifest: Manifest, scope: Scope): ReadonlyMap<string, FileSnapshot> | null {
	if (!manifest || !sameWindow(scope, manifest) || !validId(manifest.revision)
		|| !isArray(manifest.files) || manifest.files.length !== scope.approvedFileIds.length) return null;
	const files = new Map<string, FileSnapshot>();
	for (const file of manifest.files) {
		if (!file || files.has(file.fileId) || !validDigest(file.contentDigest)
			|| !validDigest(file.historyDigest) || !isArray(file.grants) || !uniqueIds(file.grants)) return null;
		files.set(file.fileId, file);
	}
	return files;
}

/** A pause invalidates the window. Cancel and freeze afresh before another attempt. */
export function cutoverFileBatch(state: FileBatchState, review: FinalFileReview): FileBatchState {
	if (state.phase !== 'frozen' && state.phase !== 'full-scan-required') return state;
	const { scope } = state;
	const problem = freezeProblem(scope, review.freeze);
	if (problem) return pause(scope, problem);
	const usableDelta = state.phase === 'frozen' && review.scan === 'delta' && review.deltaReliable === true;
	if (review.complete !== true || (review.scan !== 'full' && !usableDelta)) {
		return Object.freeze({ ...state, phase: 'full-scan-required' });
	}

	const source = indexManifest(review.source, scope);
	const target = indexManifest(review.target, scope);
	if (!source || !target) return pause(scope, 'invalid-manifest');
	for (const fileId of scope.approvedFileIds) {
		const before = source.get(fileId);
		const after = target.get(fileId);
		if (!before || !after) return pause(scope, 'invalid-manifest', fileId);
		if (before.contentDigest !== after.contentDigest) return pause(scope, 'content', fileId);
		if (before.historyDigest !== after.historyDigest) return pause(scope, 'versions', fileId);
		const grants = new Set(before.grants);
		if (after.grants.some((grant) => !grants.has(grant))) return pause(scope, 'expanded-permissions', fileId);
		if (after.grants.length !== grants.size) return pause(scope, 'permissions', fileId);
	}

	// Publish the sole writer and both retained snapshot references in one decision.
	const checkpoint = Object.freeze({
		batchId: scope.batchId, freezeId: scope.freezeId,
		sourceRevision: review.source.revision, targetRevision: review.target.revision,
	});
	return Object.freeze({ phase: 'cut-over', scope, authority: 'target', writer: 'target', checkpoint, reason: null });
}

export function cancelFileBatch(state: FileBatchState): FileBatchState {
	if (state.phase !== 'frozen' && state.phase !== 'full-scan-required' && state.phase !== 'paused') return state;
	return Object.freeze({ phase: 'cancelled', scope: state.scope, authority: 'source', writer: 'source' });
}

/** Compare current revisions under a write fence. Never overwrite newer target data. */
export function rollbackFileBatch(
	state: FileBatchState,
	current: (RollbackCheckpoint & Readonly<{ bothReadOnly: boolean }>) | null,
): FileBatchState {
	if (state.phase !== 'cut-over' || state.reason === 'reconciliation-required') return state;
	const { scope, checkpoint } = state;
	if (!current || current.bothReadOnly !== true || !sameWindow(scope, current)
		|| checkpoint.sourceRevision !== current.sourceRevision || checkpoint.targetRevision !== current.targetRevision) {
		return Object.freeze({ ...state, reason: 'reconciliation-required' });
	}
	return Object.freeze({ phase: 'rolled-back', scope, checkpoint, authority: 'source', writer: 'source' });
}

/** Writer routing only. Per-user authorization remains a separate server check. */
export function fileBatchWriteVerdict(
	state: FileBatchState,
	request: WindowKey & Readonly<{ fileId: string; side: 'source' | 'target' }>,
): 'allow' | 'reject' {
	if (state.phase === 'blocked' || state.writer === null || !sameWindow(state.scope, request)
		|| !state.scope.approvedFileIds.includes(request.fileId)) return 'reject';
	return state.writer === request.side ? 'allow' : 'reject';
}
