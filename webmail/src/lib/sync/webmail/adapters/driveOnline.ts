import type { ScopeRevokedEvent, StepOutcome, SyncBudget, SyncScopeAdapter, SyncStepContext } from '../../core/types.js';
import { isValidSeq } from '../../core/validate.js';

export interface DriveChangesPage {
	changed: readonly unknown[];
	newState: number;
	hasMore: boolean;
	bytes: number;
}
export interface DriveTreePage<Node> {
	nodes: Node[];
	head: number;
	hasMore: boolean;
	bytes: number;
}
interface DriveOnlineSyncAdapterOptions<Node> {
	spaceId: number;
	getSinceSeq(): number;
	setSinceSeq(seq: number): void;
	viewKey(): string;
	fetchChanges(space: number, since: number, budget: SyncBudget, signal: AbortSignal): Promise<DriveChangesPage>;
	fetchTree(offset: number, budget: SyncBudget, signal: AbortSignal): Promise<DriveTreePage<Node>>;
	replaceListing(nodes: Node[]): boolean;
	clearSpaceView(): void;
	requestRefresh(): void;
}

export function createDriveOnlineSyncAdapter<Node>(options: DriveOnlineSyncAdapterOptions<Node>): SyncScopeAdapter {
	const { spaceId } = options;
	let scanned: number | undefined;
	let needsListing = false;
	let snapshot: { view: string; head?: number; nodes: Node[] } | undefined;

	async function step(ctx: SyncStepContext, full: boolean): Promise<StepOutcome> {
		const check = ctx.fence.assertCommitAllowed;
		check();
		try {
			if (!full && !snapshot) {
				const since = scanned ?? options.getSinceSeq();
				const page = await options.fetchChanges(spaceId, since, ctx.budget, ctx.signal);
				check();
				if (!isValidSeq(page.newState) || page.newState < since || (page.hasMore && page.newState === since)) {
					throw new Error('Invalid Drive change cursor');
				}
				scanned = page.newState;
				needsListing ||= page.changed.length > 0 || ctx.trigger === 'reconnect';
				const recordsProcessed = page.hasMore ? ctx.budget.maxRecords : Math.min(ctx.budget.maxRecords, Math.max(page.changed.length, page.newState - since));
				const progress = { recordsProcessed, bytesProcessed: page.bytes, cursor: 'changes:' + page.newState };
				if (page.hasMore) return { kind: 'partial', ...progress };
				if (!needsListing) {
					options.setSinceSeq(page.newState);
					scanned = undefined;
					return { kind: 'complete', ...progress };
				}
				snapshot = { view: options.viewKey(), nodes: [] };
				return { kind: 'partial', ...progress };
			}

			const view = options.viewKey();
			if (snapshot?.view !== view) snapshot = { view, nodes: [] };
			const batch = snapshot;
			const page = await options.fetchTree(batch.nodes.length, ctx.budget, ctx.signal);
			check();
			if (!isValidSeq(page.head)) throw new Error('Invalid Drive folder cursor');
			const progress = { recordsProcessed: page.nodes.length, bytesProcessed: page.bytes };
			if (view !== options.viewKey() || (batch.head !== undefined && batch.head !== page.head)) {
				// Folder navigation or journal churn invalidates positional pagination.
				snapshot = { view: options.viewKey(), nodes: [] };
				return { kind: 'partial', ...progress, cursor: 'restart:' + page.head };
			}
			batch.head = page.head;
			batch.nodes.push(...page.nodes);
			if (page.hasMore) {
				if (!page.nodes.length) throw new Error('Drive folder page made no progress');
				return { kind: 'partial', ...progress, cursor: 'tree:' + batch.nodes.length };
			}
			if (!options.replaceListing(batch.nodes)) {
				// Navigation still owns the view. Retry from the committed cursor
				// on the next wakeup, including refreshes forced by a full resync.
				snapshot = undefined;
				scanned = undefined;
				needsListing = true;
				return { kind: 'deferred', ...progress };
			}
			options.setSinceSeq(page.head);
			snapshot = undefined;
			scanned = undefined;
			needsListing = false;
			return { kind: 'complete', ...progress };
		} catch (error) {
			check();
			const status = (error as {status?: number} | null)?.status;
			if (status === 403 || status === 404) return { kind: 'scopeRevoked', detail: 'drive_http_' + status };
			if (status === 409) return { kind: 'cannotCalculateChanges' };
			if (status === 413) {
				return ctx.budget.maxBytes < 2 * 1024 * 1024 ? { kind: 'partial' }
					: { kind: 'capacityExceeded', detail: 'Drive item exceeds the sync page byte limit' };
			}
			throw error;
		}
	}

	return {
		consumerId: 'drive-online:' + spaceId, scope: {kind: 'space', id: String(spaceId)}, lane: 'background',
		runDeltaStep: ctx => step(ctx, false), runFullResyncStep: ctx => step(ctx, true),
		reconcileScopeMembership: ctx => step(ctx, true),
		purgeScopeCache(event: ScopeRevokedEvent) {
			snapshot = undefined;
			scanned = undefined;
			needsListing = false;
			options.clearSpaceView();
			options.setSinceSeq(0);
			if (event.subtreeAnchorId !== undefined) {
				snapshot = {view: options.viewKey(), nodes: []};
				options.requestRefresh();
			}
		},
	};
}
