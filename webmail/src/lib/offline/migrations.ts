/**
 * Bundled mail schema mirrored by offline-core/migrations.rs. The base and
 * queue groups describe retained v1 and v2 objects. Fresh installs create
 * only these objects and the v3 attachment cache. Older encrypted files
 * require native inspection and an atomic cutover before they can be opened.
 * No migration SQL is accepted from the renderer.
 */

import type { NativeDbAppKey, OfflineDbBridge } from '$lib/native/types';

/** Version of the manifest envelope itself (not the schema version). */
export const MAIL_MANIFEST_VERSION = 1 as const;
/** Current mail schema version produced by this manifest. */
export const MAIL_SCHEMA_VERSION = 3 as const;

export interface MailMigrationStep {
	/** Stable step identity used in audits and refusal causes. */
	id: string;
	/** Schema version AFTER this step commits. Ordered, no gaps. */
	targetVersion: number;
	/** Statements executed in ONE atomic native transaction with the version row. */
	statements: readonly string[];
}

export interface MailMigrationManifest {
	appKey: NativeDbAppKey;
	manifestVersion: typeof MAIL_MANIFEST_VERSION;
	schemaVersion: typeof MAIL_SCHEMA_VERSION;
	steps: readonly MailMigrationStep[];
}

/** The bundled trusted manifest. Never accepted from callers at runtime. */
export const MAIL_MIGRATION_MANIFEST: MailMigrationManifest = {
	appKey: 'mail',
	manifestVersion: MAIL_MANIFEST_VERSION,
	schemaVersion: MAIL_SCHEMA_VERSION,
	steps: [
		{
			id: 'mail-v1-base',
			targetVersion: 1,
			statements: [
				`CREATE TABLE IF NOT EXISTS messages (
  id TEXT PRIMARY KEY,
  thread_id TEXT NOT NULL DEFAULT '',
  received_at INTEGER NOT NULL DEFAULT 0,
  flags TEXT NOT NULL DEFAULT '[]',
  has_attachment INTEGER NOT NULL DEFAULT 0,
  cache_state TEXT NOT NULL DEFAULT 'meta',
  synced_at INTEGER NOT NULL DEFAULT 0,
  from_ TEXT NOT NULL DEFAULT '',
  to_ TEXT NOT NULL DEFAULT '',
  cc TEXT NOT NULL DEFAULT '',
  bcc TEXT NOT NULL DEFAULT '',
  subject TEXT NOT NULL DEFAULT '',
  preview TEXT NOT NULL DEFAULT '',
  version INTEGER NOT NULL DEFAULT 0,
  dirty_fields TEXT NOT NULL DEFAULT '[]'
)`,
				`CREATE INDEX IF NOT EXISTS idx_messages_received ON messages(received_at DESC)`,
				`CREATE INDEX IF NOT EXISTS idx_messages_thread ON messages(thread_id)`,
				`CREATE TABLE IF NOT EXISTS message_tags (
  message_id TEXT NOT NULL,
  tag_id TEXT NOT NULL,
  received_at INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (message_id, tag_id)
)`,
				`CREATE INDEX IF NOT EXISTS idx_message_tags_tag ON message_tags(tag_id, received_at DESC)`,
				`CREATE TABLE IF NOT EXISTS bodies (
  id TEXT PRIMARY KEY,
  html_body TEXT NOT NULL DEFAULT '',
  text_body TEXT NOT NULL DEFAULT '',
  inline_refs TEXT NOT NULL DEFAULT '[]'
)`,
				`CREATE TABLE IF NOT EXISTS mailboxes (
  id TEXT PRIMARY KEY,
  role TEXT NOT NULL DEFAULT '',
  name TEXT NOT NULL DEFAULT '',
  counts TEXT NOT NULL DEFAULT '{}'
)`,
				`CREATE TABLE IF NOT EXISTS sync_issues (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL,
  action_type TEXT NOT NULL,
  payload TEXT NOT NULL DEFAULT '{}',
  error TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL DEFAULT 0
)`,
				`CREATE TABLE IF NOT EXISTS meta_mail (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL DEFAULT ''
)`,
				`CREATE TABLE IF NOT EXISTS action_queue (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  type TEXT NOT NULL,
  payload TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'pending',
  attempts INTEGER NOT NULL DEFAULT 0,
  last_error TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL DEFAULT 0
)`,
				`CREATE INDEX IF NOT EXISTS idx_action_queue_status ON action_queue(status, created_at)`,
				`CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(
  id UNINDEXED, subject, body, addrs, tokenize = 'unicode61'
)`,
			],
		},
		{
			id: 'mail-v2-optional-work',
			targetVersion: 2,
			statements: [
				`CREATE TABLE IF NOT EXISTS optional_jobs (
  job_id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL,
  work_class TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT 'queued',
  trigger_generation INTEGER NOT NULL DEFAULT 0,
  coalescing_key TEXT NOT NULL UNIQUE,
  attempts INTEGER NOT NULL DEFAULT 0,
  deadline_utc TEXT NOT NULL,
  queued_at_utc_ms INTEGER NOT NULL DEFAULT 0,
  retry_at_utc_ms INTEGER,
  step_kind TEXT NOT NULL DEFAULT 'delta',
  checkpoint_version INTEGER,
  checkpoint_cursor TEXT,
  lease_owner TEXT,
  lease_expires_at_ms INTEGER,
  result_state TEXT,
  result_json TEXT
)`,
				`CREATE INDEX IF NOT EXISTS idx_optional_jobs_due ON optional_jobs(state, retry_at_utc_ms)`,
				`CREATE INDEX IF NOT EXISTS idx_optional_jobs_account ON optional_jobs(account_id, state)`,
				`CREATE TABLE IF NOT EXISTS attachment_transfers (
  job_id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL,
  blob_sha256 TEXT NOT NULL,
  etag TEXT NOT NULL,
  expected_size INTEGER NOT NULL,
  expected_sha256 TEXT NOT NULL,
  committed_bytes INTEGER NOT NULL DEFAULT 0,
  state TEXT NOT NULL DEFAULT 'queued',
  deadline_utc TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  checkpoint_version INTEGER NOT NULL DEFAULT 1
)`,
				`CREATE INDEX IF NOT EXISTS idx_attachment_transfers_account ON attachment_transfers(account_id, state)`,
			],
		},
		{
			id: 'mail-v3-attachments',
			targetVersion: 3,
			statements: [
				`CREATE TABLE IF NOT EXISTS oc_attachments (
  sha256 TEXT PRIMARY KEY, size INTEGER NOT NULL, created_at INTEGER NOT NULL
)`,
				`CREATE TABLE IF NOT EXISTS oc_attachment_chunks (
  sha256 TEXT NOT NULL, offset INTEGER NOT NULL, bytes BLOB NOT NULL,
  PRIMARY KEY(sha256,offset)
)`,
				`CREATE TABLE IF NOT EXISTS oc_attachment_writes (
  sha256 TEXT PRIMARY KEY, size INTEGER NOT NULL,
  next_offset INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL
)`,
				`CREATE TABLE IF NOT EXISTS oc_attachment_parts (
  sha256 TEXT NOT NULL, offset INTEGER NOT NULL, bytes BLOB NOT NULL,
  PRIMARY KEY(sha256,offset)
)`,
			],
		},
	],
};

/** Stable, deterministic JSON for digest binding (sorted keys, no whitespace). */
export function stableManifestJson(value: unknown): string {
	return JSON.stringify(value, (_key, val) => {
		if (val !== null && typeof val === 'object' && !Array.isArray(val)) {
			const out: Record<string, unknown> = {};
			for (const k of Object.keys(val).sort()) out[k] = (val as Record<string, unknown>)[k];
			return out;
		}
		return val;
	});
}

/** FNV-1a 32-bit over the stable JSON — a binding/comparison digest only.
 *  Cryptographic signature/digest validation stays on the native trust path. */
export function migrationManifestDigest(manifest: MailMigrationManifest): string {
	const text = stableManifestJson(manifest);
	let hash = 0x811c9dc5;
	for (let i = 0; i < text.length; i += 1) {
		hash ^= text.charCodeAt(i);
		hash = Math.imul(hash, 0x01000193) >>> 0;
	}
	return hash.toString(16).padStart(8, '0');
}

export const BUNDLED_MANIFEST_DIGEST = migrationManifestDigest(MAIL_MIGRATION_MANIFEST);

/** Detection of the current on-disk schema generation. */
export interface DetectedSchema {
	version: number;
}

export type MigrationRefusalReason =
	| 'unknown-version'
	| 'ahead-version'
	| 'downgrade'
	| 'digest-mismatch'
	| 'foreign-app';

export type MigrationPlan =
	| { kind: 'ok'; steps: readonly MailMigrationStep[] }
	| { kind: 'refused'; reason: MigrationRefusalReason };

/**
 * Pure admission planner. Refuses unknown, ahead and downgrade targets,
 * caller-supplied manifests whose digest does not match the bundled manifest
 * (forged registration), and manifests naming another app's namespace —
 * before any statement is produced.
 */
export function planMigration(
	current: DetectedSchema,
	targetVersion: number,
	manifest: MailMigrationManifest = MAIL_MIGRATION_MANIFEST,
	requestedAppKey: NativeDbAppKey = 'mail',
): MigrationPlan {
	if (manifest.appKey !== requestedAppKey) return { kind: 'refused', reason: 'foreign-app' };
	if (manifest !== MAIL_MIGRATION_MANIFEST) {
		// Only the bundled manifest is trusted; a caller-supplied copy must at
		// least bind to the bundled digest, otherwise it is forged registration.
		if (migrationManifestDigest(manifest) !== BUNDLED_MANIFEST_DIGEST) {
			return { kind: 'refused', reason: 'digest-mismatch' };
		}
	}
	if (!Number.isSafeInteger(targetVersion) || targetVersion < 1 ||
		!Number.isSafeInteger(current.version) || current.version < 0) {
		return { kind: 'refused', reason: 'unknown-version' };
	}
	if (targetVersion > MAIL_SCHEMA_VERSION || current.version > MAIL_SCHEMA_VERSION) {
		return { kind: 'refused', reason: 'ahead-version' };
	}
	if (targetVersion < MAIL_SCHEMA_VERSION) return { kind: 'refused', reason: 'downgrade' };
	return { kind: 'ok', steps: MAIL_MIGRATION_MANIFEST.steps.filter(step => step.targetVersion > current.version) };
}

/** Diagnostic shape probe. Native code additionally checks the complete DDL
 * and marker inside the upgrade transaction. This probe cannot authorize DDL. */
export async function detectMailSchemaVersion(db: OfflineDbBridge): Promise<DetectedSchema> {
	const rows = await db.query<{ name: string; sql: string | null }>(
		'mail',
		"SELECT name, sql FROM sqlite_master WHERE type='table' AND name IN ('messages','recovery_artifacts','optional_jobs','attachment_transfers','oc_attachments','oc_attachment_chunks','oc_attachment_writes','oc_attachment_parts')",
	);
	const names = new Set(rows.map(row => row.name));
	const v2 = names.has('optional_jobs') && names.has('attachment_transfers');
	const cache = ['oc_attachments','oc_attachment_chunks','oc_attachment_writes','oc_attachment_parts'];
	if (cache.some(name => names.has(name))) {
		if (!v2 || !names.has('messages') || names.has('recovery_artifacts') || !cache.every(name => names.has(name))) {
			throw new Error('incomplete mail schema');
		}
		const marker = await db.query<{ value: string }>('mail','SELECT value FROM meta_mail WHERE key=?',['schema_version']);
		if (marker.length !== 1 || marker[0].value !== '3') throw new Error('unknown mail schema version');
		return { version: 3 };
	}
	if (names.has('recovery_artifacts')) return { version: v2 ? 2 : 1 };
	if (names.size) throw new Error('unknown mail schema');
	return { version: 0 };
}

/** The host verifies and migrates before publishing an open connection. Ask
 * for this exact version too, so a mismatched binding cannot silently proceed. */
export async function applyMailMigrations(db: OfflineDbBridge) {
	if (typeof db.migrateStore !== 'function') {
		throw new Error('offline store init: authorized native migrateStore is required');
	}
	const result = await db.migrateStore('mail', MAIL_SCHEMA_VERSION);
	if (result.version !== MAIL_SCHEMA_VERSION) throw new Error('unexpected native mail schema version');
	return { version: result.version, via: 'migrateStore' as const };
}
