import type { NoteSource } from './dualEndpointSync';
import { validConflictCopy, type ConflictCopy } from './types';

// Stage 0. A body contains only this source's text. Mail excerpts are separate
// read-only sources and must go through their own access check.
export type PageScope = NoteSource & Readonly<{ accountId: string; deviceId: string }>;
type Version = Readonly<{ revision: number; body: string }>;
type Draft = Readonly<{ operationId: string; body: string }>;
type Access = Readonly<{ scope: PageScope; permission: 'read' | 'edit' }>;
export type OfflineGrant = Access & Readonly<{ expiresAtMs: number }>;

export type CachedPage = Readonly<{
	scope: PageScope;
	base: Version;
	local: Draft | null;
}>;

export type Comparison = Readonly<{
	scope: PageScope;
	base: Version;
	local: Draft;
	remote: Version;
}>;

export type Resolution = Readonly<{ reviewed: Comparison } & (
	| { kind: 'keep-local' | 'keep-remote' | 'keep-both' }
	| { kind: 'merge'; body: string }
)>;

type Write = Readonly<{
	kind: 'update' | 'create-copy';
	operationId: string;
	expectedRevision: number;
	body: string;
}>;

type Receipt = Readonly<{ comparison: Comparison; write: Write } & Partial<ConflictCopy>>;

// The receipt lookup is scoped to this page and draft operation. Only a
// confirmed commit can supply a receipt. Null means confirmed absent.
export type Recheck = null | 'revoked' | (Access & Readonly<{
	remote: Version;
	receipt: 'unknown' | null | Receipt;
}>);

const hidden = Object.freeze({ state: 'hidden' } as const);

function validId(id: string): boolean {
	return typeof id === 'string' && id.length > 0 && id.trim() === id;
}

function sameScope(a: PageScope, b: PageScope): boolean {
	return a.accountId === b.accountId && a.deviceId === b.deviceId
		&& a.mailboxId === b.mailboxId && a.itemId === b.itemId && a.surface === b.surface;
}

function allowed(active: PageScope, page: CachedPage, access: Access): boolean {
	if (!active || !page?.scope || !access.scope) return false;
	return [active.accountId, active.deviceId, active.mailboxId, active.itemId].every(validId)
		&& ['private', 'shared', 'mail-reference'].includes(active.surface)
		&& sameScope(active, access.scope) && sameScope(active, page.scope)
		&& (access.permission === 'read' || access.permission === 'edit');
}

function editable(access: Access): boolean {
	return access.permission === 'edit' && access.scope.surface !== 'mail-reference';
}

function validVersion(value: Version): boolean {
	return Number.isSafeInteger(value?.revision) && value.revision > 0 && typeof value.body === 'string';
}

function validDraft(value: Draft): boolean {
	return validId(value?.operationId) && typeof value.body === 'string';
}

function scopeSnapshot({ accountId, deviceId, mailboxId, itemId, surface }: PageScope): PageScope {
	return Object.freeze({ accountId, deviceId, mailboxId, itemId, surface });
}

function versionSnapshot({ revision, body }: Version): Version {
	return Object.freeze({ revision, body });
}

function draftSnapshot({ operationId, body }: Draft): Draft {
	return Object.freeze({ operationId, body });
}

/** Replace only the pending text. Each changed draft needs a fresh operation ID. */
export function openOfflinePage(
	active: PageScope, page: CachedPage, grant: OfflineGrant | null, nowMs: number, edit?: Draft
) {
	if (!grant || !allowed(active, page, grant) || !Number.isSafeInteger(nowMs) || nowMs < 0
		|| !Number.isSafeInteger(grant.expiresAtMs) || nowMs >= grant.expiresAtMs) return hidden;
	const canEdit = editable(grant);
	// Only an explicit null represents a clean snapshot. Check it before replacing a draft.
	if (!validVersion(page.base) || (page.local !== null && !validDraft(page.local))
		|| (edit !== undefined && !validDraft(edit))) return hidden;
	if (edit && (!canEdit || (page.local?.operationId === edit.operationId && page.local.body !== edit.body))) {
		return Object.freeze({ state: 'edit-refused' } as const);
	}
	const local = edit ?? page.local;
	const snapshot = Object.freeze({
		scope: scopeSnapshot(active), base: versionSnapshot(page.base),
		local: local ? draftSnapshot(local) : null
	});
	return Object.freeze({ state: 'offline', page: snapshot, canEdit } as const);
}

function sameVersion(a: Version, b: Version): boolean {
	return a.revision === b.revision && a.body === b.body;
}

function atOrBefore(a: Version, b: Version): boolean {
	return a.revision < b.revision || sameVersion(a, b);
}

function sameDraft(a: Comparison, b: Comparison): boolean {
	return sameScope(a.scope, b.scope) && sameVersion(a.base, b.base)
		&& a.local.operationId === b.local.operationId && a.local.body === b.local.body;
}

function sameReview(a: Comparison, b: Comparison): boolean {
	if (!b?.scope || !b.base || !b.local || !b.remote) return false;
	return sameDraft(a, b) && sameVersion(a.remote, b.remote);
}

function plan(comparison: Comparison, choice?: Resolution): Write | null {
	const { local, remote } = comparison;
	if (!choice && comparison.base.revision !== remote.revision) return null;
	if (choice?.kind === 'keep-both' && comparison.base.revision === remote.revision) return null;
	if (choice && choice.kind !== 'keep-both' && choice.kind !== 'keep-local'
		&& !(choice.kind === 'merge' && typeof choice.body === 'string')) return null;
	return Object.freeze({
		kind: choice?.kind === 'keep-both' ? 'create-copy' : 'update',
		operationId: local.operationId,
		expectedRevision: remote.revision,
		body: choice?.kind === 'merge' ? choice.body : local.body
	} as const);
}

function matchesReceipt(current: Comparison, receipt: Receipt, choice?: Resolution): boolean {
	const { comparison, write } = receipt;
	// A retry can see a newer head, including the result of its own write.
	if (!comparison?.scope || !comparison.base || !comparison.local || !comparison.remote || !validVersion(comparison.remote)
		|| !atOrBefore(current.base, comparison.remote) || !atOrBefore(comparison.remote, current.remote)
		|| !sameDraft(current, comparison) || write?.operationId !== current.local.operationId
		|| write.expectedRevision !== comparison.remote.revision || typeof write.body !== 'string') return false;
	if (write.kind === 'create-copy') {
		if (!validConflictCopy(receipt, current.scope.itemId, current.base.revision)
			|| receipt.currentRevision !== write.expectedRevision) return false;
	} else if (receipt.conflictCopyId !== undefined || receipt.conflictCopyRevision !== undefined) return false;
	if (!choice && comparison.base.revision !== comparison.remote.revision) {
		// A previously resolved conflict can be reopened without the original
		// choice. A separate copy must still contain the exact offline draft.
		return write.kind === 'update' || (write.kind === 'create-copy' && write.body === current.local.body);
	}
	if (choice && !sameReview(comparison, choice.reviewed)) return false;
	const expected = plan(comparison, choice);
	return expected !== null && write.kind === expected.kind && write.body === expected.body;
}

/**
 * Evaluate a fresh authoritative observation, including on every resolution.
 * A plan is conditional on the observed head, never evidence of a successful
 * write. Retain the draft until explicit dismissal or a confirmed receipt.
 */
export function reconnectPage(
	active: PageScope, page: CachedPage, check: Recheck, choice?: Resolution
) {
	if (!check || check === 'revoked' || !allowed(active, page, check)) return hidden;
	const { base, local } = page;
	const { remote, receipt } = check;
	if (!validVersion(base) || !validVersion(remote) || (local !== null && !validDraft(local))
		|| !atOrBefore(base, remote)) {
		return Object.freeze({ state: 'inconsistent-revision' } as const);
	}
	if (!local) return Object.freeze({ state: 'current', remote: versionSnapshot(remote) } as const);

	const comparison = Object.freeze({
		scope: scopeSnapshot(active), base: versionSnapshot(base),
		local: draftSnapshot(local), remote: versionSnapshot(remote)
	});
	if (receipt === 'unknown' || receipt === undefined) {
		return Object.freeze({ state: 'await-receipt', comparison } as const);
	}
	if (receipt !== null) {
		if (!matchesReceipt(comparison, receipt, choice)) {
			return Object.freeze({ state: 'operation-collision', comparison } as const);
		}
		if (receipt.write.kind === 'create-copy') {
			return Object.freeze({ state: 'replayed', comparison, conflictCopyId: receipt.conflictCopyId } as const);
		}
		return Object.freeze({ state: 'replayed', comparison } as const);
	}
	if (!choice && (local.body === remote.body || local.body === base.body)) {
		return Object.freeze({ state: 'no-change', comparison } as const);
	}
	if (!editable(check)) return Object.freeze({ state: 'read-only', comparison } as const);

	// Never apply a decision made against a different fork, even if only the
	// text changed under a reused revision or operation ID.
	if (choice && !sameReview(comparison, choice.reviewed)) {
		return Object.freeze({ state: 'stale-review', comparison } as const);
	}
	if (choice?.kind === 'keep-remote') {
		return Object.freeze({ state: 'keep-remote', comparison } as const);
	}
	const write = plan(comparison, choice);
	if (!write) return Object.freeze({ state: 'conflict', comparison } as const);
	return Object.freeze({ state: 'planned', comparison, write } as const);
}
