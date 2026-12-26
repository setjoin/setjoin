import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex } from '@noble/hashes/utils.js';

// Synthetic preflight only. A server must supply a fresh, complete snapshot
// on every use and retire the grant revision on cancellation or revocation.
interface Mailbox {
	readonly tenantId: string;
	readonly mailboxId: string;
}

interface Grant extends Mailbox {
	readonly userId: string;
	readonly grantId: string;
	readonly revision: string;
	readonly status: 'active' | 'cancelled' | 'revoked' | 'unknown';
	readonly permission: 'compliance.write' | 'mail.export';
	readonly preservesOriginals: boolean;
	/** Exact authorized selection in [from, before), in UTC calendar days. */
	readonly from: string;
	readonly before: string;
	readonly messageIds: readonly string[];
}

/** Whole MIME message, including attachments. SHA-256 is supplied metadata. */
export interface ManifestEntry extends Mailbox {
	readonly id: string;
	readonly bytes: number;
	readonly attachmentCount: number;
	readonly sha256: string;
}

type ExportDecision = 'allow' | 'block' | 'unknown';

export interface PolicyMessage extends ManifestEntry {
	readonly receivedOn: string;
	readonly held: boolean | null;
	/** Inclusive UTC day, 'permanent', 'none', or null for unknown. */
	readonly retainThrough: string | null;
	// Effective export decisions, never inferred from advisory message labels.
	readonly sensitivity: ExportDecision;
	readonly dlp: ExportDecision;
}

export interface PolicySnapshot {
	readonly operation: 'archive' | 'export';
	readonly actor: Mailbox & { readonly userId: string; readonly role: 'admin' | 'member' | 'guest' };
	readonly grant: Grant | null;
	readonly asOf: string;
	readonly messages: readonly PolicyMessage[];
}

type Refusal =
	| 'incomplete-policy' | 'unauthorized' | 'cancelled' | 'revoked'
	| 'invalid-scope' | 'preservation-required' | 'invalid-metadata'
	| 'sensitivity-blocked' | 'dlp-blocked' | 'stale-preview' | 'manifest-mismatch';

function refuse(reason: Refusal) {
	return Object.freeze({ kind: 'refused' as const, reason });
}

function validId(value: string) {
	return typeof value === 'string' && /^[A-Za-z0-9._:@-]+$/.test(value);
}

function validDay(value: string | null): value is string {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
	const time = Date.parse(value);
	return Number.isFinite(time) && new Date(time).toISOString().slice(0, 10) === value;
}

function nonempty(values: readonly unknown[]): boolean {
	return Array.isArray(values) && values.length > 0;
}

function digest(fields: readonly unknown[]) {
	return bytesToHex(sha256(new TextEncoder().encode(JSON.stringify(fields))));
}

function assess(snapshot: PolicySnapshot | null) {
	if (!snapshot) return refuse('incomplete-policy');
	const { actor, grant, operation, asOf, messages } = snapshot;
	if (!actor || !grant || !validId(actor.tenantId) || !validId(actor.mailboxId) ||
		!validId(actor.userId) || !validId(grant.grantId) || !validId(grant.revision) ||
		!validDay(asOf)) return refuse('incomplete-policy');
	if (actor.tenantId !== grant.tenantId || actor.mailboxId !== grant.mailboxId ||
		actor.userId !== grant.userId) return refuse('unauthorized');
	if (grant.status === 'cancelled' || grant.status === 'revoked') return refuse(grant.status);
	if (grant.status !== 'active') return refuse('incomplete-policy');
	const archive = operation === 'archive' && actor.role === 'admin' && grant.permission === 'compliance.write';
	const canExport = operation === 'export' && (actor.role === 'member' || actor.role === 'admin') &&
		grant.permission === 'mail.export';
	if (!archive && !canExport) return refuse('unauthorized');
	if (grant.preservesOriginals !== true) return refuse('preservation-required');

	const { from, before, messageIds } = grant;
	if (!validDay(from) || !validDay(before) || from >= before || before > asOf ||
		!nonempty(messageIds) || !nonempty(messages) ||
		messageIds.length !== messages.length) return refuse('invalid-scope');
	const remaining = new Set(messageIds);
	if (remaining.size !== messageIds.length) return refuse('invalid-scope');

	const selected: PolicyMessage[] = [];
	let bytes = 0;
	let attachmentCount = 0;
	let heldCount = 0;
	let retainedCount = 0;
	for (const message of messages) {
		if (!message || message.tenantId !== actor.tenantId || message.mailboxId !== actor.mailboxId ||
			!validId(message.id) || !remaining.delete(message.id) || !validDay(message.receivedOn) ||
			message.receivedOn < from || message.receivedOn >= before) return refuse('invalid-scope');

		const { held, retainThrough, sensitivity, dlp } = message;
		if (typeof held !== 'boolean' || (retainThrough !== 'none' && retainThrough !== 'permanent' &&
			!validDay(retainThrough))) return refuse('incomplete-policy');
		if (held) heldCount++;
		if (retainThrough === 'permanent' || (retainThrough !== 'none' && retainThrough >= asOf)) retainedCount++;
		if (canExport) {
			if (sensitivity === 'block') return refuse('sensitivity-blocked');
			if (dlp === 'block') return refuse('dlp-blocked');
			if (sensitivity !== 'allow' || dlp !== 'allow') return refuse('incomplete-policy');
		}
		if (!Number.isSafeInteger(message.bytes) || message.bytes <= 0 ||
			!Number.isSafeInteger(message.attachmentCount) || message.attachmentCount < 0 ||
			typeof message.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(message.sha256)) {
			return refuse('invalid-metadata');
		}
		bytes += message.bytes;
		attachmentCount += message.attachmentCount;
		if (!Number.isSafeInteger(bytes) || !Number.isSafeInteger(attachmentCount)) return refuse('invalid-metadata');
		selected.push(message);
	}

	// Bind the review to the exact identities, policy and content without
	// depending on input order, locale, or extra properties on caller objects.
	selected.sort((a, b) => a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
	const scopeDigest = digest([
		'mail-scope-v1', operation, actor.tenantId, actor.mailboxId, actor.userId, actor.role,
		grant.grantId, grant.revision, asOf, from, before,
		selected.map(({ id, receivedOn, held, retainThrough }) => [id, receivedOn, held, retainThrough]),
	]);
	const entries = Object.freeze(selected.map(({ tenantId, mailboxId, id, bytes, attachmentCount, sha256 }) =>
		Object.freeze({ tenantId, mailboxId, id, bytes, attachmentCount, sha256 })));
	const manifestDigest = digest(['mail-manifest-v1', scopeDigest, entries]);
	const preview = Object.freeze({
		kind: 'preview' as const, operation, tenantId: actor.tenantId, mailboxId: actor.mailboxId,
		from, before, asOf, messageIds: Object.freeze(entries.map(entry => entry.id)),
		messageCount: entries.length, bytes, attachmentCount, heldCount, retainedCount,
		scopeDigest, manifestDigest,
	});
	return { kind: 'ready' as const, preview, entries };
}

export function previewPolicyOperation(snapshot: PolicySnapshot | null) {
	const result = assess(snapshot);
	return result.kind === 'refused' ? result : result.preview;
}

export type PolicyPreview = Extract<ReturnType<typeof previewPolicyOperation>, { kind: 'preview' }>;

function samePreview(expected: PolicyPreview, reviewed: PolicyPreview) {
	if (!reviewed || !nonempty(reviewed.messageIds) ||
		reviewed.messageIds.length !== expected.messageIds.length) return false;
	for (const key of Object.keys(expected) as (keyof PolicyPreview)[]) {
		if (key !== 'messageIds' && reviewed[key] !== expected[key]) return false;
	}
	return expected.messageIds.every((id, index) => reviewed.messageIds[index] === id);
}

/** Re-evaluate at confirmation. Neither result moves, deletes or downloads mail. */
export function confirmPolicyOperation(current: PolicySnapshot | null, reviewed: PolicyPreview) {
	const result = assess(current);
	if (result.kind === 'refused') return result;
	const { preview, entries } = result;
	if (!samePreview(preview, reviewed)) return refuse('stale-preview');
	if (preview.operation === 'archive') {
		return Object.freeze({ kind: 'server-archive' as const, preserveOriginals: true as const, preview });
	}
	return Object.freeze({ kind: 'export-manifest' as const, preview, entries });
}

export type ExportManifest = Extract<ReturnType<typeof confirmPolicyOperation>, { kind: 'export-manifest' }>;

function matches(expected: readonly ManifestEntry[], actual: readonly ManifestEntry[]) {
	if (!nonempty(actual) || actual.length !== expected.length) return false;
	const remaining = new Map(expected.map(entry => [entry.id, entry]));
	for (const item of actual) {
		const entry = remaining.get(item?.id);
		if (!entry || entry.tenantId !== item.tenantId || entry.mailboxId !== item.mailboxId ||
			entry.bytes !== item.bytes || entry.attachmentCount !== item.attachmentCount ||
			entry.sha256 !== item.sha256) return false;
		remaining.delete(item.id);
	}
	return remaining.size === 0;
}

/** Compare independent synthetic observations while the exact grant is still active. */
export function verifyExportMetadata(
	current: PolicySnapshot | null, manifest: ExportManifest, observed: readonly ManifestEntry[],
) {
	if (manifest?.kind !== 'export-manifest') return refuse('manifest-mismatch');
	const result = confirmPolicyOperation(current, manifest.preview);
	if (result.kind === 'refused') return result;
	if (result.kind !== 'export-manifest' || !matches(result.entries, manifest.entries) ||
		!matches(result.entries, observed)) return refuse('manifest-mismatch');
	return Object.freeze({ kind: 'metadata-match' as const, manifestDigest: result.preview.manifestDigest });
}
