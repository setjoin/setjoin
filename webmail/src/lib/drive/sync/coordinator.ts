import { reconcileOfflineRestart, type ReconcileRequest } from './reconcile.js';
import {
	applyDispatchOutcome,
	applyReceiptVerification,
	operationScopeKey,
	planNextResumeAction,
	type DispatchOutcomeRequest,
	type OperationScope,
	type ReceiptVerificationRequest,
	type ResumeState,
} from './resume.js';
import {
	attachSession,
	authorizeAccess,
	revokeGrant,
	type AttachSessionInput,
	type RevocationState,
	type RevokeGrantInput,
	type SessionFenceInput,
} from './revocation.js';
import { preflightRootSelection, type RootSelectionRequest } from './rootSelection.js';

export interface DriveSyncPass {
	/** Fence and manager captured with this ledger, never inferred from the current login. */
	fence: SessionFenceInput;
	managerId: string;
	resume: ResumeState;
	root: RootSelectionRequest;
	/** F01 and F02 share one complete visibility snapshot (root.nodes). */
	restart: Omit<ReconcileRequest, 'identity' | 'remote'> & {
		remote: Omit<NonNullable<ReconcileRequest['remote']>, 'listing'> & { complete: boolean };
	};
	result?:
		| ({ kind: 'dispatch' } & DispatchOutcomeRequest)
		| ({ kind: 'verify_receipt' } & ReceiptVerificationRequest);
}

export type DriveSyncRequest = {
	revocation: RevocationState;
	nowMs: number;
} & (
	| { kind: 'revoke'; grant: RevokeGrantInput }
	| { kind: 'switch'; session: AttachSessionInput }
	| { kind: 'sync'; pass: DriveSyncPass }
);

/**
 * One pure transition for a bidirectional mirror. Replace the old ledger with
 * the returned resume state. Null discards the previous session's queue.
 * Only the resume stage exposes plans. F02's cursor is a proposal until its
 * actions settle, never a seed for F04's per-object confirmed cursors.
 */
export function DriveSyncCoordinator(request: DriveSyncRequest) {
	const { revocation, nowMs } = request;
	if (request.kind === 'revoke' || request.kind === 'switch') {
		const transition = request.kind === 'revoke'
			? revokeGrant(revocation, request.grant)
			: attachSession(revocation, { ...request.session, nowMs });
		return {
			stage: 'revocation', revocation: transition.state, decision: transition.decision,
			resume: null, action: null,
		} as const;
	}

	const { pass } = request;
	for (const operation of ['read', 'transfer', 'write'] as const) {
		const decision = authorizeAccess(revocation, { fence: pass.fence, operation, nowMs });
		if (!decision.allowed) {
			return { stage: 'revocation', revocation, decision, resume: null, action: null } as const;
		}
	}

	const fence = revocation.active?.fence;
	const root = preflightRootSelection(pass.root);
	const { resume } = pass;
	const retained = { revocation, resume, action: null } as const;
	if (!root.ok || !root.marker || !root.binding) {
		return { ...retained, stage: 'root', blockers: root.blockers } as const;
	}
	if (
		!fence ||
		root.binding.serverOrigin !== fence.sourceOrigin ||
		root.binding.accountId !== fence.accountId ||
		root.binding.spaceId !== fence.spaceId ||
		root.marker.managerId !== pass.managerId
	) {
		return { stage: 'identity', revocation, resume: null, action: null } as const;
	}

	const { remote, ...observations } = pass.restart;
	const plan = reconcileOfflineRestart({
		...observations,
		identity: { ...fence, syncRootId: pass.managerId, rootBinding: root.binding },
		remote: {
			cursor: remote.cursor,
			changeFeed: remote.changeFeed,
			listing: { nodes: pass.root.nodes, complete: remote.complete },
		},
	});
	const feed = remote.changeFeed;
	const allowed = new Map(root.downloads.map((file) => [file.nodeId, file.relPath]));
	const outsideAllowlist = plan.actions.some((action) =>
		(action.kind === 'download_remote_modified' ||
			(action.kind === 'download_remote_new' && action.entryKind === 'file')) &&
		allowed.get(action.nodeId) !== action.relPath,
	);
	// F02 can withhold a cursor without halting, even with no affected local rows.
	if (
		!plan.ok || plan.halted || plan.resyncRequired || outsideAllowlist ||
		plan.conflicts.length || plan.blocked.length ||
		plan.diagnostics.some(({ code }) =>
			code === 'scan_integrity' || code === 'mapping_integrity' ||
			code === 'remote_snapshot_integrity' || code === 'remote_scope_mismatch' ||
			code === 'remote_partial_listing' || code === 'blocked_unreadable' ||
			code === 'deferred' || code === 'ambiguous_move') ||
		!remote.complete || !observations.localScan?.complete || observations.localScan.issues?.length ||
		feed?.status !== 'ok' || plan.cursor.next !== feed.nextCursor ||
		(feed.changes.length > 0 && !plan.cursor.advanced)
	) {
		return {
			...retained, stage: 'reconcile', diagnostics: plan.diagnostics,
			conflicts: plan.conflicts, blocked: plan.blocked, resyncRequired: plan.resyncRequired,
		} as const;
	}

	const next = planNextResumeAction(resume, nowMs);
	if (next.kind === 'none' && (next.reason === 'invalid_state' || next.reason === 'invalid_clock')) {
		return { ...retained, stage: 'rejected', error: next.reason } as const;
	}
	const matches = ({ scope, scopeKey }: { scope: OperationScope; scopeKey: string }) =>
		scope.source === fence.sourceOrigin && scope.accountId === fence.accountId &&
		scope.spaceId === fence.spaceId && operationScopeKey(scope) === scopeKey;
	if (
		!resume.operations.every(matches) ||
		Object.entries(resume.cursors).some(([key, cursor]) => key !== cursor.scopeKey || !matches(cursor))
	) {
		return { stage: 'identity', revocation, resume: null, action: null } as const;
	}
	const result = pass.result;
	if (result && (next.kind !== result.kind || next.operationId !== result.operationId)) {
		return { ...retained, stage: 'rejected', error: 'unexpected_result' } as const;
	}
	const mutation = !result ? null : result.kind === 'dispatch'
		? applyDispatchOutcome(resume, result, nowMs)
		: applyReceiptVerification(resume, result, nowMs);
	if (mutation && !mutation.ok) {
		return { ...retained, stage: 'rejected', error: mutation.error } as const;
	}
	const state = mutation?.state ?? resume;
	return {
		stage: 'resume', revocation, root, plan, resume: state,
		action: mutation ? planNextResumeAction(state, nowMs) : next,
	} as const;
}
