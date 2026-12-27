// F13 synthetic preflight only. The caller retains the draft until a confirmed
// receipt. A server must repeat the checks atomically with acquisition or save.
import type { OfficeChoice } from './api';
import { isIgnoredName, splitExt } from './sync/names';
import { isSafeWindowsSegment } from './sync/rootSelection';

type Family = OfficeChoice['fileFamily'];
type Editor = 'desktop' | 'cloud';

interface Scope {
	readonly spaceId: number;
	readonly nodeId: number;
	readonly branchId: number | null;
	readonly userId: number;
	readonly sessionId: string;
}

export interface CollabOpenRequest extends Scope {
	readonly baseVersionId: number;
	readonly app: Family;
	readonly editor: Editor;
}

export interface CollabSession extends CollabOpenRequest {
	readonly fenceGeneration: number;
}

export interface CollabLock {
	readonly holderId: number;
	readonly sessionId: string;
	readonly mode: 'soft' | 'hard';
	readonly expiresAtMs: number;
	/** Stable across renewals, replaced on every new acquisition. */
	readonly fenceGeneration: number;
	readonly revoked: boolean;
}

/** One fresh, actor-specific observation. Head and lock both refer to this exact ref. */
export interface CollabSnapshot extends Scope {
	readonly name: string;
	readonly fileFamily: Family;
	readonly headVersionId: number;
	readonly access: 'edit' | 'view' | 'revoked';
	readonly allowedEditors: readonly Editor[];
	readonly canCompare: boolean;
	/** Includes source copy policy and permission to create a sibling. */
	readonly canSaveAs: boolean;
	readonly nowMs: number;
	readonly lock: CollabLock | null;
}

export type CollabSaveRequest =
	| { readonly kind: 'save'; readonly draftId: string }
	| {
			readonly kind: 'save-as';
			readonly draftId: string;
			readonly name: string;
			readonly siblingNames: readonly string[];
	  };

type Action = 'refresh' | 'request-access' | 'choose-editor' | 'open-latest'
	| 'acquire' | 'reclaim' | 'wait' | 'reopen' | 'compare' | 'save-as' | 'choose-name';

type Refusal = 'invalid' | 'scope-changed' | 'revoked' | 'read-only' | 'app-mismatch'
	| 'editor-denied' | 'version-changed' | 'lock-revoked';

function blocked(reason: Refusal, action: Action) {
	return Object.freeze({ kind: 'blocked' as const, reason, actions: Object.freeze([action]) });
}

function positive(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

function validText(value: string): boolean {
	if (typeof value !== 'string' || !value || value !== value.trim()) return false;
	for (const character of value) {
		const code = character.charCodeAt(0);
		if (code < 32 || (code >= 127 && code <= 159)) return false;
	}
	return true;
}

const extensions: Record<Family, string> = {
	word: '.docx',
	sheet: '.xlsx',
	presentation: '.pptx',
};

function inspect(request: CollabOpenRequest, current: CollabSnapshot) {
	if (current.access === 'revoked') return blocked('revoked', 'request-access');
	if (current.access !== 'edit') return blocked('read-only', 'request-access');
	if (!positive(request.spaceId) || !positive(request.nodeId) || !positive(request.userId)
		|| (request.branchId !== null && !positive(request.branchId)) || !validText(request.sessionId)
		|| !positive(request.baseVersionId) || !positive(current.headVersionId)
		|| !Number.isSafeInteger(current.nowMs) || current.nowMs < 0 || !validText(current.name)) {
		return blocked('invalid', 'refresh');
	}
	if (request.spaceId !== current.spaceId || request.nodeId !== current.nodeId
		|| request.branchId !== current.branchId || request.userId !== current.userId
		|| request.sessionId !== current.sessionId) {
		return blocked('scope-changed', 'refresh');
	}
	if (request.app !== current.fileFamily || splitExt(current.name)[1].toLowerCase() !== extensions[request.app]) {
		return blocked('app-mismatch', 'choose-editor');
	}
	if ((request.editor !== 'desktop' && request.editor !== 'cloud')
		|| !Array.isArray(current.allowedEditors) || !current.allowedEditors.includes(request.editor)) {
		return blocked('editor-denied', 'choose-editor');
	}

	const { lock } = current;
	if (lock === null) return { kind: 'free' } as const;
	if (!lock || !positive(lock.holderId) || !validText(lock.sessionId) || !positive(lock.expiresAtMs)
		|| !positive(lock.fenceGeneration) || typeof lock.revoked !== 'boolean'
		|| (lock.mode !== 'soft' && lock.mode !== 'hard')) {
		return blocked('invalid', 'refresh');
	}
	const mine = lock.holderId === request.userId && lock.sessionId === request.sessionId;
	if (lock.revoked && mine) return blocked('lock-revoked', 'reopen');
	if (lock.revoked) return { kind: 'released' } as const;
	if (lock.expiresAtMs <= current.nowMs) return { kind: 'expired' } as const;
	if (!mine) {
		const holder = lock.holderId === request.userId ? 'other-session' : 'other-user';
		return { kind: 'occupied', holder, mode: lock.mode, expiresAtMs: lock.expiresAtMs } as const;
	}
	return { kind: 'owned', fenceGeneration: lock.fenceGeneration } as const;
}

// Project only the binding. Never retain a mutable snapshot or extra launch fields.
function binding(request: CollabOpenRequest, fenceGeneration: number): CollabSession {
	const { spaceId, nodeId, branchId, userId, sessionId, baseVersionId, editor, app } = request;
	return Object.freeze({ spaceId, nodeId, branchId, userId, sessionId, baseVersionId, editor, app, fenceGeneration });
}

/** Free and expired locks require a new authoritative observation before editing. */
export function planCollabOpen(request: CollabOpenRequest, current: CollabSnapshot) {
	const lock = inspect(request, current);
	if (lock.kind === 'blocked') return lock;
	if (request.baseVersionId !== current.headVersionId) return blocked('version-changed', 'open-latest');
	if (lock.kind === 'owned') {
		return Object.freeze({ kind: 'ready' as const, session: binding(request, lock.fenceGeneration) });
	}
	const action: Action = lock.kind === 'occupied' ? 'wait' : lock.kind === 'free' ? 'acquire' : 'reclaim';
	return Object.freeze({ kind: 'pending' as const, lock: Object.freeze(lock), actions: Object.freeze([action]) });
}

function checkName(request: Extract<CollabSaveRequest, { kind: 'save-as' }>, current: CollabSnapshot) {
	const { name, siblingNames } = request;
	if (!validText(name) || !isSafeWindowsSegment(name) || isIgnoredName(name)
		|| splitExt(name)[1].toLowerCase() !== extensions[current.fileFamily]) return 'invalid-name';
	if (!Array.isArray(siblingNames) || !siblingNames.every(validText)) return 'unknown-names';
	const key = name.normalize('NFC').toLowerCase();
	const matches = (other: string) => other.normalize('NFC').toLowerCase() === key;
	if (matches(current.name) || siblingNames.some(matches)) return 'name-taken';
	return null;
}

/** A draft ID references caller-owned edits. No decision moves bytes or advances a head. */
export function planCollabSave(session: CollabSession, current: CollabSnapshot, request: CollabSaveRequest) {
	const lock = inspect(session, current);
	if (lock.kind === 'blocked') return lock;
	if (!positive(session.fenceGeneration) || !validText(request.draftId)
		|| (request.kind !== 'save' && request.kind !== 'save-as')) return blocked('invalid', 'refresh');

	const source = binding(session, session.fenceGeneration);
	const { headVersionId, nowMs } = current;
	const lockConflict = lock.kind === 'owned'
		? session.fenceGeneration === lock.fenceGeneration ? null : 'lock-replaced'
		: lock.kind;
	const conflict = session.baseVersionId !== headVersionId ? 'version-changed' : lockConflict;
	const history = Object.freeze({ source, headVersionId, observedAtMs: nowMs, conflict, lock: Object.freeze(lock) });
	const draft = Object.freeze({ draftId: request.draftId, history });

	const actions: Action[] = [];
	if (current.canCompare === true) actions.push('compare');
	if (request.kind === 'save-as') {
		if (current.canSaveAs !== true) {
			actions.push('request-access');
			return Object.freeze({ kind: 'preserve' as const, reason: 'copy-denied' as const, draft, actions: Object.freeze(actions) });
		}
		const reason = checkName(request, current);
		if (reason === null) {
			return Object.freeze({ kind: 'create-only' as const, draft, name: request.name, actions: Object.freeze(actions) });
		}
		actions.push(reason === 'unknown-names' ? 'refresh' : 'choose-name');
		return Object.freeze({ kind: 'preserve' as const, reason, draft, actions: Object.freeze(actions) });
	}
	if (conflict === null) return Object.freeze({ kind: 'append-version' as const, draft });
	if (current.canSaveAs === true) actions.push('save-as');
	if (conflict === 'version-changed') actions.push('open-latest');
	else if (lock.kind === 'occupied') actions.push('wait');
	else if (lock.kind === 'expired' || lock.kind === 'released') actions.push('reclaim');
	else actions.push('reopen');
	return Object.freeze({ kind: 'preserve' as const, reason: conflict, draft, actions: Object.freeze(actions) });
}
