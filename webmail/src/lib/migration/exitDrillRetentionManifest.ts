import { SvelteSet } from 'svelte/reactivity';

/** Stage 0 uses synthetic identifiers and redacted evidence references only. */
export type ExitDecision = 'observe' | 'rollback' | 'request-source-exit';

export type ExitDrillScope = Readonly<{
	batchId: string;
	environmentId: string;
	migrationAuthorizationId: string;
	adminId: string;
	memberId: string;
	sampleId: string;
	sampleSha256: string;
	referenceBuild: string;
	candidateBuild: string;
	referenceCopyId: string;
	candidateCopyId: string;
	stepsRef: string;
	locale: string;
	region: string;
	configurationRef: string;
}>;

export type SourceRetentionEntry = Readonly<{
	objectId: string;
	evidencePath: string;
	approvalRef: string;
	readOnly: boolean;
	permissionsExpanded: boolean;
	ownerId: string;
	renewOn: string;
}>;

/** One stop/recovery cycle. Timestamps are UTC to the second. */
export type ExitDrill = Readonly<{
	stoppedAt: string;
	stopReceipt: string;
	restoredAt: string;
	restoreReceipt: string;
	maxRollbackSeconds: number;
	oldDeviceWriteAt: string;
	oldDeviceWriteReceipt: string;
	oldDeviceWrite: 'rejected' | 'accepted' | 'unknown';
	historicalPermissionsRef: string;
	historicalPermissions: 'preserved' | 'expanded' | 'unknown';
}>;

export type ExitDrillBatch = Readonly<{
	scope: ExitDrillScope;
	sourceIds: readonly string[];
	verifiedExportIds: readonly string[];
	migratedIds: readonly string[];
	unmigrated: readonly SourceRetentionEntry[];
	drill: Partial<ExitDrill>;
	decision: ExitDecision;
}>;

export type ExitDrillReview = Readonly<{
	reviewerId: string;
	target: string;
	receiptRef: string;
	conclusion: 'signed' | 'declined';
	referenceRef: string;
	observedRef: string;
	difference: 'none' | 'intentional' | 'unexplained';
	approvedDecisionRef?: string;
}>;

type Reviews = Readonly<Partial<Record<'admin' | 'member', ExitDrillReview>>>;

function identifier(value: unknown): value is string {
	return typeof value === 'string' && /^[A-Za-z0-9_-][A-Za-z0-9_.-]*$/.test(value);
}

function validDay(day: string): boolean {
	if (!/^\d{4}-\d{2}-\d{2}$/.test(day)) return false;
	const date = new Date(day + 'T00:00:00Z');
	return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === day;
}

function timestamp(value: string | undefined, asOf: string): number | null {
	if (!validDay(asOf) || !value || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(value)) return null;
	const time = Date.parse(value);
	if (!Number.isFinite(time) || new Date(time).toISOString() !== value.slice(0, -1) + '.000Z'
		|| value.slice(0, 10) > asOf) return null;
	return time;
}

function validScope(scope: ExitDrillScope): boolean {
	return [
		scope.batchId, scope.environmentId, scope.migrationAuthorizationId, scope.adminId,
		scope.memberId, scope.sampleId, scope.referenceBuild, scope.candidateBuild,
		scope.referenceCopyId, scope.candidateCopyId, scope.stepsRef, scope.locale,
		scope.region, scope.configurationRef
	].every(identifier) && /^[a-f0-9]{64}$/.test(scope.sampleSha256)
		&& scope.adminId.toLowerCase() !== scope.memberId.toLowerCase()
		&& scope.referenceCopyId !== scope.candidateCopyId;
}

function exactCoverage(source: ReadonlySet<string>, ids: readonly string[]): boolean {
	const remaining = new Set(source);
	for (const id of ids) {
		if (!remaining.delete(id)) return false;
	}
	return remaining.size === 0;
}

function retentionRow(row: SourceRetentionEntry, asOf: string) {
	const { objectId, evidencePath, approvalRef, readOnly, permissionsExpanded, ownerId, renewOn } = row;
	const issues: string[] = [];
	// Paths are relative labels in the approved evidence store, never URLs or filesystem paths.
	if (!evidencePath?.split('/').every(identifier) || !identifier(approvalRef)
		|| readOnly !== true) issues.push('unapproved-read-only-path');
	if (permissionsExpanded !== false) issues.push('unsafe-permissions');
	if (!identifier(ownerId)) issues.push('missing-owner');
	if (!validDay(asOf) || !validDay(renewOn) || renewOn < asOf) issues.push('invalid-or-overdue-renewal');
	return Object.freeze({
		objectId, evidencePath, approvalRef, readOnly, permissionsExpanded, ownerId, renewOn,
		issues: Object.freeze(issues)
	});
}

function assessDrill(drill: Partial<ExitDrill>, asOf: string) {
	const issues: string[] = [];
	const stop = timestamp(drill.stoppedAt, asOf);
	const restore = timestamp(drill.restoredAt, asOf);
	const lateWrite = timestamp(drill.oldDeviceWriteAt, asOf);
	if (stop === null || !identifier(drill.stopReceipt)) issues.push('missing-stop');
	if (restore === null || !identifier(drill.restoreReceipt)) issues.push('missing-recovery');
	if (lateWrite === null || stop === null || restore === null
		|| lateWrite <= stop || lateWrite >= restore
		|| !identifier(drill.oldDeviceWriteReceipt) || drill.oldDeviceWrite !== 'rejected') {
		issues.push('late-write-not-rejected');
	}
	if (!identifier(drill.historicalPermissionsRef) || drill.historicalPermissions !== 'preserved') {
		issues.push('historical-permissions-unverified');
	}
	const refs = [drill.stopReceipt, drill.restoreReceipt, drill.oldDeviceWriteReceipt,
		drill.historicalPermissionsRef].filter(identifier);
	if (new Set(refs).size !== refs.length) issues.push('reused-drill-evidence');

	const rollbackSeconds = stop !== null && restore !== null && restore > stop
		? (restore - stop) / 1000 : null;
	const limit = drill.maxRollbackSeconds;
	if (rollbackSeconds === null || limit === undefined || !Number.isSafeInteger(limit) || limit <= 0) {
		issues.push('invalid-rollback-window');
	} else if (rollbackSeconds > limit) {
		issues.push('rollback-too-slow');
	}
	return Object.freeze({ rollbackSeconds, issues: Object.freeze(issues) });
}

// Bind only declared evidence in a fixed key order, preserving the order of each list.
function reviewTargetFor(batch: ExitDrillBatch, asOf: string): string {
	const { scope, drill } = batch;
	const projected: ExitDrillBatch = {
		scope: {
			batchId: scope.batchId, environmentId: scope.environmentId,
			migrationAuthorizationId: scope.migrationAuthorizationId,
			adminId: scope.adminId, memberId: scope.memberId,
			sampleId: scope.sampleId, sampleSha256: scope.sampleSha256,
			referenceBuild: scope.referenceBuild, candidateBuild: scope.candidateBuild,
			referenceCopyId: scope.referenceCopyId, candidateCopyId: scope.candidateCopyId,
			stepsRef: scope.stepsRef, locale: scope.locale, region: scope.region,
			configurationRef: scope.configurationRef
		},
		sourceIds: [...batch.sourceIds],
		verifiedExportIds: [...batch.verifiedExportIds],
		migratedIds: [...batch.migratedIds],
		unmigrated: Array.from(batch.unmigrated, row => ({
			objectId: row.objectId, evidencePath: row.evidencePath, approvalRef: row.approvalRef,
			readOnly: row.readOnly, permissionsExpanded: row.permissionsExpanded,
			ownerId: row.ownerId, renewOn: row.renewOn
		})),
		drill: {
			stoppedAt: drill.stoppedAt, stopReceipt: drill.stopReceipt,
			restoredAt: drill.restoredAt, restoreReceipt: drill.restoreReceipt,
			maxRollbackSeconds: drill.maxRollbackSeconds, oldDeviceWriteAt: drill.oldDeviceWriteAt,
			oldDeviceWriteReceipt: drill.oldDeviceWriteReceipt, oldDeviceWrite: drill.oldDeviceWrite,
			historicalPermissionsRef: drill.historicalPermissionsRef,
			historicalPermissions: drill.historicalPermissions
		},
		decision: batch.decision
	};
	return JSON.stringify({ asOf, batch: projected });
}

function signed(review: ExitDrillReview | undefined, reviewerId: string, target: string | null): boolean {
	if (!review || target === null) return false;
	return review.target === target && review.reviewerId === reviewerId
		&& review.conclusion === 'signed' && identifier(review.receiptRef)
		&& identifier(review.referenceRef) && identifier(review.observedRef)
		&& (review.difference === 'none'
			|| (review.difference === 'intentional' && identifier(review.approvedDecisionRef)));
}

/** The target detects stale synthetic reviews. It cannot authenticate evidence or authorize an action. */
export function buildExitDrillRetentionManifest(batch: ExitDrillBatch, asOf: string, reviews: Reviews = {}) {
	const { scope, decision } = batch;
	const source = new SvelteSet<string>(Array.isArray(batch.sourceIds) ? batch.sourceIds : []);
	const validInventory = source.size > 0 && source.size === batch.sourceIds.length
		&& [...source].every(identifier);
	const exportComplete = validInventory && Array.isArray(batch.verifiedExportIds)
		&& exactCoverage(source, batch.verifiedExportIds);
	const unmigrated = Object.freeze(batch.unmigrated.map(row => retentionRow(row, asOf)));
	const accountedFor = validInventory && Array.isArray(batch.migratedIds) && exactCoverage(source, [
		...batch.migratedIds, ...unmigrated.map(row => row.objectId)
	]);
	const drill = assessDrill(batch.drill, asOf);
	const validReviewDay = validDay(asOf);
	const exitBlockers: string[] = [];
	if (!validReviewDay) exitBlockers.push('invalid-review-day');
	if (!exportComplete) exitBlockers.push('incomplete-export');
	if (!accountedFor) exitBlockers.push('unreconciled-inventory');
	if (unmigrated.some(row => row.issues.length)) exitBlockers.push('unsafe-retention');
	exitBlockers.push(...drill.issues);

	// Failed exit checks must still be reviewable for continued observation or rollback.
	const reviewBlockers: string[] = [];
	if (!validReviewDay || !validScope(scope) || !Array.isArray(batch.sourceIds)
		|| !Array.isArray(batch.verifiedExportIds) || !Array.isArray(batch.migratedIds)) {
		reviewBlockers.push('invalid-review-scope');
	}
	const reviewable = decision === 'observe' || decision === 'rollback'
		|| (decision === 'request-source-exit' && exitBlockers.length === 0);
	const reviewTarget = reviewable && !reviewBlockers.length ? reviewTargetFor(batch, asOf) : null;
	if (!signed(reviews.admin, scope.adminId, reviewTarget)) reviewBlockers.push('admin-review-required');
	if (!signed(reviews.member, scope.memberId, reviewTarget)) reviewBlockers.push('member-review-required');
	if (reviews.admin && reviews.admin.receiptRef === reviews.member?.receiptRef) {
		reviewBlockers.push('reused-review-receipt');
	}
	return Object.freeze({
		batchId: scope.batchId, asOf, exportComplete, accountedFor, unmigrated, drill,
		exitBlockers: Object.freeze(exitBlockers),
		reviewTarget, reviewBlockers: Object.freeze(reviewBlockers),
		syntheticDecision: reviewBlockers.length ? 'pending' : decision,
		externalDrill: 'pending',
		externalComparison: 'pending',
		retirementRecommended: false,
		canRetireSource: false
	} as const);
}
