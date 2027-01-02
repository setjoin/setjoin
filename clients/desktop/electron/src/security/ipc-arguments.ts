import { offlineIpcChecks } from '../handlers/offlineIpcRouter';

// Wire shapes only. Native statement, mirror membership, session and rollout
// checks remain authoritative. Optional positions are sent as undefined.
type Check = (value: unknown) => boolean;
const text = (value: unknown): value is string => typeof value === 'string';
const nonempty = (value: unknown) => text(value) && value.length > 0 && !value.includes('\0');
const bool: Check = value => typeof value === 'boolean';
const natural = (value: unknown): value is number =>
	typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
const positive: Check = value => natural(value) && value > 0;
const decimal: Check = value => text(value) && /^\d+$/.test(value) && natural(Number(value));
const digest: Check = value => text(value) && /^[a-f0-9]{64}$/.test(value);
const appKey: Check = value => value === 'mail' || value === 'drive';
const optional = (check: Check): Check => value => value === undefined || check(value);
const record = (value: unknown): value is Record<string, unknown> =>
	typeof value === 'object' && value !== null && Object.getPrototypeOf(value) === Object.prototype;

function list(check: Check): Check {
	return value => {
		if (!Array.isArray(value)) return false;
		const keys = Object.keys(value);
		return keys.length === value.length && keys.every((key, i) => key === String(i) && check(value[i]));
	};
}

function shape(fields: Record<string, Check>): Check {
	const entries = Object.entries(fields);
	return value => record(value) && Object.keys(value).every(key => Object.hasOwn(fields, key)) &&
		entries.every(([key, check]) => check(Object.hasOwn(value, key) ? value[key] : undefined));
}

const statement = shape({ sql: nonempty, params: optional(Array.isArray) });
const range = shape({ accountId: nonempty, sha: digest, size: positive, start: natural, length: positive });
const transfer = [nonempty, nonempty, range, optional(text)];
const space = shape({ spaceId: positive, excludes: list(text), acceptUnmanagedAclRisk: optional(bool) });
const scope = { scopeKind: (value: unknown) => value === 'space', scopeId: decimal };
const meeting = { meetingId: positive };
const recording = { ...meeting, recordingId: positive };
const surfaces = list(value => value === 'microphone' || value === 'systemAudio');
const consent = shape({ ...meeting, surfaces });

const schemas: Record<string, readonly Check[]> = {
	...offlineIpcChecks,
	network_cost: [],
	notify: [nonempty, optional(text)],
	pick_file: [],
	open_external: [nonempty],
	secure_store_get: [nonempty],
	secure_store_set: [nonempty, text],
	secure_store_remove: [nonempty],
	vault_open: [],
	vault_is_unlocked: [],
	vault_list_totp: [],
	vault_generate_totp: [nonempty],
	db_open: [appKey, value => value === 'standard' || value === 'SMx'],
	db_is_open: [appKey],
	db_exec: [appKey, nonempty, Array.isArray],
	db_exec_schema_init: [appKey, nonempty],
	db_transaction_batch: [appKey, list(statement), shape({ maxStatements: positive, maxParamBytes: positive })],
	db_migrate_store: [appKey, positive],
	db_query: [appKey, nonempty, Array.isArray],
	db_wipe: [appKey],
	mam_enroll: [nonempty, value => natural(value) || decimal(value), nonempty],
	mam_checkin: [],
	mam_get_policy: [],
	mam_is_wiped: [],
	device_proof: [decimal, decimal],
	attachment_transfer_context: [],
	attachment_transfer_read: transfer,
	attachment_transfer_cancel: [nonempty],
	attachment_cache_offset: [digest, positive],
	attachment_cache_stage: transfer,
	attachment_cache_commit: [nonempty],
	native_mail_read: [nonempty, nonempty, shape({
		path: nonempty, method: nonempty, body: optional(text),
		headers: value => record(value) && Object.values(value).every(text),
	})],
	drive_mirror_status: [],
	drive_mirror_configure: [shape({ serverOrigin: nonempty, spaces: list(space), expectedRevision: optional(natural) })],
	drive_mirror_refresh_token: [nonempty, nonempty, bool],
	drive_mirror_set_paused: [bool],
	drive_mirror_resync: [optional(positive)],
	drive_mirror_open_root: [positive],
	drive_mirror_office_choices: [],
	drive_mirror_open_office: [positive, positive, value => text(value) &&
		['microsoft-office', 'wps-office', 'libreoffice', 'collabora-office'].includes(value)],
	drive_mirror_wakeup_nudge: [shape({ ...scope, seq: natural })],
	drive_mirror_wakeup_state: [bool, optional(positive)],
	drive_mirror_scope_revoked_nudge: [shape({ ...scope, subtreeAnchorId: optional(text), reason: optional(text) })],
	drive_import_file: [nonempty],
	drive_fetch_chunk: [nonempty, value => value === null, digest, positive],
	drive_push_chunk: [nonempty, value => value === null, digest],
	drive_has_chunk: [digest],
	drive_delete_chunks: [list(digest)],
	drive_serve_start: [],
	drive_serve_grant: [shape({
		contentSha256: digest, size: natural, contentType: optional(text),
		chunks: list(shape({ sha256: digest, size: positive })),
	})],
	drive_serve_revoke: [nonempty],
	meet_local_preflight: [shape({
		...meeting, surfaces, plannedDurationMs: positive, estimatedBitsPerSecond: positive, captureDir: nonempty,
	})],
	meet_local_consent_ask: [shape(meeting)],
	meet_local_consent_grant: [consent],
	meet_local_consent_deny: [shape(meeting)],
	meet_local_consent_revoke: [shape(meeting)],
	meet_local_consent_end_meeting: [shape(meeting)],
	meet_local_consent_verdict: [consent],
	meet_local_lease_acquire: [shape({ ...meeting, surfaces, heartbeatSeconds: optional(positive) })],
	meet_local_heartbeat: [shape({
		...recording, leaseGeneration: positive, seq: positive, schema: optional(nonempty),
		sentAtUnixMs: optional(natural), captureState: optional(nonempty), surfaces: optional(surfaces),
		producerVersion: optional(nonempty), diskFreeBytes: optional(value => value === null || natural(value)),
	})],
	meet_local_stop: [shape({ ...recording, leaseGeneration: optional(positive), reason: optional(text) })],
	meet_local_register: [shape({ ...recording, descriptor: record })],
};

export function checksFor(channel: string): readonly Check[] {
	if (!Object.hasOwn(schemas, channel)) throw new Error('ipc: missing channel schema');
	return schemas[channel];
}
