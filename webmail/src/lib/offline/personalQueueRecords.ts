// The renderer never treats stored metadata as login authority. These decoders
// compare it to an independently issued lease before returning a protected row.
import type { PersonalLease, QueuedMail } from './personalQueue';

export type Owner = { origin: string; userId: number; mailboxId: string } &
	({ v: 1 } | { v: 2; targetId: string });
export type Source = { id: number; type: string; raw: string; at: number; error: string };
export type Operation = Source & { status: string; attempts: number };
export type Issue = Source & { kind: 'stale' | 'rejected' };
type ObjectRow = Record<string, unknown>;

export function unavailable(): never {
	throw new Error('Mail queue unavailable');
}

function plain(value: unknown): value is ObjectRow {
	if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
	const proto = Object.getPrototypeOf(value);
	return proto === Object.prototype || proto === null;
}

const unicode = (s: string) => !/[\uD800-\uDFFF]/u.test(s);
const nonempty = (s: unknown): s is string => typeof s === 'string' && s.trim().length > 0 && unicode(s);

// A delegated submission needs an existing server draft. A local mapping
// cannot prove that a temporary ID belongs to the target mailbox.
export function validDelegatedEmailId(value: unknown): value is string {
	return nonempty(value) && value === value.trim() && !value.startsWith('tmp_') && !value.startsWith('#');
}

function inspect(value: unknown, ancestors: Set<object>): void {
	if (value === null || typeof value === 'boolean') return;
	if (typeof value === 'string' && unicode(value)) return;
	if (typeof value === 'number' && Number.isFinite(value) && !Object.is(value, -0) &&
		(!Number.isInteger(value) || Number.isSafeInteger(value))) return;
	if (!plain(value) && !Array.isArray(value)) unavailable();
	if (ancestors.has(value)) unavailable();
	ancestors.add(value);
	const keys = Reflect.ownKeys(value);
	if (Array.isArray(value) && (Object.getPrototypeOf(value) !== Array.prototype ||
		keys.length !== value.length + 1)) unavailable();
	for (const key of keys) {
		if (typeof key !== 'string' || !unicode(key) ||
			['_sjOwner', '__proto__', 'constructor', 'prototype'].includes(key)) unavailable();
		if (Array.isArray(value)) {
			if (key === 'length') continue;
			if (!/^(0|[1-9][0-9]*)$/.test(key) || Number(key) >= value.length) unavailable();
		}
		const entry = Object.getOwnPropertyDescriptor(value, key);
		if (!entry?.enumerable || !('value' in entry)) unavailable();
		inspect(entry.value, ancestors);
	}
	ancestors.delete(value);
}

export function assertQueueInput(value: unknown): void {
	try {
		inspect(value, new Set());
	} catch {
		unavailable();
	}
}

function exact(object: ObjectRow, keys: string[]): boolean {
	return keys.length === Object.keys(object).length &&
		keys.every((key) => Object.hasOwn(object, key));
}

function mailboxId(value: unknown): value is string {
	return typeof value === 'string' && /^[1-9][0-9]{0,18}$/.test(value) &&
		(value.length < 19 || value <= '9223372036854775807');
}

export function validOwner(value: unknown): value is Owner {
	if (!plain(value) || (value.v !== 1 && value.v !== 2) ||
		typeof value.userId !== 'number' || !Number.isSafeInteger(value.userId) || value.userId <= 0 ||
		!mailboxId(value.mailboxId) || typeof value.origin !== 'string') return false;
	const keys = ['v', 'origin', 'userId', 'mailboxId'];
	if (value.v === 2) {
		if (!mailboxId(value.targetId) || value.targetId === value.mailboxId) return false;
		keys.push('targetId');
	}
	if (!exact(value, keys)) return false;
	try {
		const url = new URL(value.origin);
		return url.protocol === 'https:' && url.origin === value.origin;
	} catch {
		return false;
	}
}

export function sameOwner(owner: Owner, lease: PersonalLease): boolean {
	return owner.origin === lease.origin && owner.userId === lease.userId &&
		owner.mailboxId === lease.mailboxId;
}

function command(type: string, data: ObjectRow, owner?: Owner): void {
	const keys = Object.hasOwn(data, 'acct') ? ['acct'] : [];
	if (owner) {
		if (!keys.length) unavailable();
		if (owner.v === 2) {
			if (data.acct !== owner.targetId) unavailable();
		} else if (data.acct !== null && data.acct !== owner.mailboxId) unavailable();
	} else if (keys.length && data.acct !== null && !nonempty(data.acct)) unavailable();
	switch (type) {
		case 'emailSetUpdate':
			if (!nonempty(data.id) || !plain(data.patch)) unavailable();
			keys.push('id','patch');
			break;
		case 'emailSetDestroy':
			if (!nonempty(data.id)) unavailable();
			keys.push('id');
			break;
		case 'emailSetCreate':
			if (!nonempty(data.key) || !plain(data.msg)) unavailable();
			keys.push('key','msg');
			break;
		case 'emailSubmissionSet':
			if (!nonempty(data.key) || !plain(data.sub) || !nonempty(data.idempotencyKey)) unavailable();
			if (owner?.v === 2 && (!Object.hasOwn(data.sub, 'emailId') ||
				!validDelegatedEmailId(data.sub.emailId))) unavailable();
			keys.push('key','sub','idempotencyKey');
			break;
		default: unavailable();
	}
	if (!exact(data, keys)) unavailable();
}

export function encodeAction(action: QueuedMail, owner: Owner): string {
	if (!plain(action) || !exact(action, ['type','payload']) || !plain(action.payload) ||
		(owner.v === 1 && action.payload.acct !== null)) unavailable();
	command(action.type, action.payload, owner);
	return JSON.stringify({ ...action.payload, _sjOwner: owner });
}

// SQL returns hex for TEXT only. A BLOB cannot masquerade as a base64 string,
// and invalid UTF-8 damages one row instead of failing native string conversion.
function text(value: unknown): string {
	if (typeof value !== 'string' || value.length % 2 !== 0 || /[^A-F0-9]/.test(value)) unavailable();
	const bytes = new Uint8Array(value.length / 2);
	for (let i = 0; i < bytes.length; i++) {
		bytes[i] = Number.parseInt(value.slice(i * 2, i * 2 + 2), 16);
	}
	return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
}

function integer(value: unknown, min = 0): number {
	if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < min) unavailable();
	return value;
}

function freeze(value: unknown): void {
	if (value && typeof value === 'object') {
		for (const child of Object.values(value)) freeze(child);
		Object.freeze(value);
	}
}

function payload(row: ObjectRow) {
	assertQueueInput(row);
	const raw = text(row.payload);
	const parsed: unknown = JSON.parse(raw);
	if (!plain(parsed) || JSON.stringify(parsed) !== raw) unavailable();
	const { _sjOwner, ...data } = parsed;
	assertQueueInput(data);
	let owner: Owner | undefined;
	if (Object.hasOwn(parsed, '_sjOwner')) {
		if (!validOwner(_sjOwner)) unavailable();
		owner = _sjOwner;
	}
	freeze(data);
	return { raw, data, owner };
}

export function operation(row: ObjectRow, barrierOnly = false) {
	const { raw, data, owner } = payload(row);
	const source: Operation = {
		id: integer(row.id, 1), type: text(row.type), raw, at: integer(row.created_at),
		status: text(row.status), attempts: integer(row.attempts), error: text(row.last_error)
	};
	// A pre-existing, non-executable edit can still protect its message in F2.
	if (owner || !barrierOnly) command(source.type, data, owner);
	const { attempts, status, error } = source;
	if (status === 'failed') {
		if (attempts !== 3) unavailable();
	} else if (attempts > 2 || (status !== 'pending' && !(owner && status === 'awaiting_receipt'))) {
		unavailable();
	}
	if (owner && error !== (attempts === 0 ? '' : 'transport')) unavailable();
	return { source, data, owner };
}

export function issue(row: ObjectRow) {
	const { raw, data, owner } = payload(row);
	// Historical diagnostics are outside this projection, irrespective of their
	// old error vocabulary. Never promote them to retryable commands.
	if (!owner) return null;
	const kind = text(row.kind);
	const error = text(row.error);
	if (kind !== 'stale' && kind !== 'rejected') unavailable();
	if (kind === 'stale' ? error !== 'stateMismatch' : !['forbidden','rejected'].includes(error)) unavailable();
	const source: Issue = {
		id: integer(row.id, 1), type: text(row.action_type), raw, at: integer(row.created_at), kind, error
	};
	command(source.type, data, owner);
	// Validate the whole record before hiding private delegated diagnostics.
	// Damaged storage still makes the scan incomplete.
	if (owner.v === 2) return null;
	const body = data.patch ?? data.msg;
	const subject = plain(body) && typeof body.subject === 'string'
		? Array.from(body.subject).slice(0, 256).join('') : undefined;
	return { source, subject, owner };
}

export function legacyIssue(row: ObjectRow) {
	const { raw, data, owner } = payload(row);
	if (owner || Object.hasOwn(data, 'acct')) return null;
	const kind = text(row.kind);
	if (kind !== 'stale' && kind !== 'rejected') unavailable();
	const source: Issue = {
		id: integer(row.id, 1), type: text(row.action_type), raw, at: integer(row.created_at),
		kind, error: text(row.error)
	};
	return { source, data };
}
