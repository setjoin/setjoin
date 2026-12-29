// T54: route-local state machine for the admin migration console.
//
// The page keeps three independent authorities that must never bleed into each
// other: the jobs list read, the per-source configuration/connection slot, and
// the start-migration command. Every async result is fenced by a monotonically
// increasing request token *and* by the context (source key, input revision,
// target snapshot) that produced it, so a late response can neither mark a
// newer input as saved nor show an old receipt on the currently selected source.
import { requiresPassword } from './migrationCsv';
import { parseAdminTimestamp } from '../../adminTimestamp';
import { createResponseStatusError, getUnavailableStatus, isUnavailableError } from '$lib/admin/unavailable';

export type SourceKey = 'imap' | 'ews' | 'm365';
export type AuthMode = 'impersonation' | 'per_user';
export type ImapTlsMode = 'tls' | 'starttls' | 'none';

export interface JobRow {
	id: number;
	user_id: number;
	source_type: string;
	status: string;
	conflict_strategy: string;
	progress: Record<string, unknown>;
	error_log: string[];
	started_at: string | null;
	completed_at: string | null;
	created_at: string;
}

export interface TargetEntry {
	sourceEmail: string;
	targetEmail: string;
	password?: string;
}

export interface ImapDraft {
	host: string;
	port: number;
	tlsMode: string;
}

/**
 * The backend normalizes legacy "ssl" to "tls" and empty to "tls". Keep any
 * other non-empty value verbatim so an unknown future mode fails closed instead
 * of silently becoming plaintext "none".
 */
export function normalizeImapTlsMode(value: unknown): string {
	if (typeof value === 'string') {
		if (value === '') return 'tls';
		return value === 'ssl' ? 'tls' : value;
	}
	if (value === null || value === undefined) return 'tls';
	return 'invalid';
}

export function isSupportedImapTlsMode(value: unknown): value is ImapTlsMode {
	return value === 'tls' || value === 'starttls' || value === 'none';
}

export interface EwsDraft {
	url: string;
	domain: string;
	user: string;
	password: string;
}

export interface M365Draft {
	cloud: 'global' | 'china';
	clientId: string;
	clientSecret: string;
	tenantId: string;
}

export type SavePhase = 'idle' | 'saving' | 'saved' | 'rejected' | 'unconfirmed';

export interface SaveReceipt {
	phase: SavePhase;
	revision: string | null;
	errorKey: string | null;
	status: number | null;
}

export interface SourceReadState {
	phase: 'idle' | 'loading' | 'loaded' | 'empty' | 'error';
	errorKey: string | null;
}

export type DisconnectPhase =
	| 'idle'
	| 'disconnecting'
	| 'failed'
	| 'unconfirmed'
	| 'rechecking'
	| 'still_connected'
	| 'disconnected';

export interface DisconnectReceipt {
	phase: DisconnectPhase;
	errorKey: string | null;
	status: number | null;
}

export type StartPhase = 'idle' | 'submitting' | 'accepted' | 'partial' | 'rejected' | 'unconfirmed';

export interface StartState {
	phase: StartPhase;
	expected: number;
	status: number | null;
	errorKey: string | null;
	checked: boolean;
	checkFailed: boolean;
	foundIds: string[];
}

export interface AcceptedReceipt {
	ids: string[];
	expected: number;
	partial: boolean;
}

export type RetryGate = 'none' | 'unconfirmed' | 'partial';

export type JobsPhase = 'loading' | 'ready' | 'empty' | 'stale' | 'error' | 'unavailable';

export interface MigrationAdminDeps {
	getSourceConfig(
		key: SourceKey,
		request?: { signal?: AbortSignal; stillCurrent?: () => boolean }
	): Promise<unknown>;
	saveImap(config: { host: string; port: number; tls_mode: string }): Promise<void>;
	saveEws(config: {
		serverURL: string;
		username: string;
		password: string;
		authMode: AuthMode;
		insecureSkipVerify: boolean;
	}): Promise<void>;
	saveM365(config: { client_id: string; client_secret: string; cloud: string }): Promise<void>;
	deleteSource(key: SourceKey): Promise<void>;
	readJobs(request: { signal: AbortSignal; allowStatuses: number[] }): Promise<Response>;
	startMigration(payload: Record<string, unknown>, signal: AbortSignal): Promise<Response>;
	onCredentialsCleared?: () => void;
	onEwsCredentialsChanged?: () => void;
	onAcceptedAll?: () => void;
	now?: () => number;
}

function idleSave(): SaveReceipt {
	return { phase: 'idle', revision: null, errorKey: null, status: null };
}

function idleStart(): StartState {
	return { phase: 'idle', expected: 0, status: null, errorKey: null, checked: false, checkFailed: false, foundIds: [] };
}

function statusOf(error: unknown): number | null {
	if (!error || typeof error !== 'object' || !('status' in error)) return null;
	const status = (error as { status?: unknown }).status;
	return typeof status === 'number' && Number.isInteger(status) ? status : null;
}

function isAbortError(error: unknown): boolean {
	return typeof error === 'object' && error !== null && (error as { name?: unknown }).name === 'AbortError';
}

function isPositiveSafeInt(value: unknown): value is number {
	return typeof value === 'number' && Number.isSafeInteger(value) && value > 0;
}

function isNullableIsoDate(value: unknown): value is string | null {
	return value === null || isIsoDate(value);
}

function isIsoDate(value: unknown): value is string {
	return Number.isFinite(parseAdminTimestamp(value));
}

/**
 * T54-R3: accept only the complete job-list contract. Anything else is a read
 * failure ("malformed"), never an empty list and never a renderable row. An
 * already confirmed list stays in place on the caller's side.
 */
export function validateJobsPayload(value: unknown): JobRow[] | null {
	if (!Array.isArray(value)) return null;
	const seenIds: Record<number, boolean> = {};
	const items: JobRow[] = [];
	for (const raw of value) {
		if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
		const row = raw as Record<string, unknown>;
		if (!isPositiveSafeInt(row.id) || seenIds[row.id]) return null;
		if (!isPositiveSafeInt(row.user_id)) return null;
		if (typeof row.source_type !== 'string' || row.source_type.length === 0) return null;
		if (typeof row.status !== 'string' || row.status.length === 0) return null;
		if (typeof row.conflict_strategy !== 'string') return null;
		if (!row.progress || typeof row.progress !== 'object' || Array.isArray(row.progress)) return null;
		if (!Array.isArray(row.error_log) || row.error_log.some((entry) => typeof entry !== 'string')) return null;
		if (!isNullableIsoDate(row.started_at) || !isNullableIsoDate(row.completed_at)) return null;
		if (!isIsoDate(row.created_at)) return null;
		seenIds[row.id] = true;
		items.push({
			id: row.id,
			user_id: row.user_id,
			source_type: row.source_type,
			status: row.status,
			conflict_strategy: row.conflict_strategy,
			progress: row.progress as Record<string, unknown>,
			error_log: row.error_log as string[],
			started_at: row.started_at,
			completed_at: row.completed_at,
			created_at: row.created_at,
		});
	}
	return items;
}

/**
 * T54-St1/St4: the 201 receipt is `{status:'pending', ids:[...]}`. The server
 * stringifies ids; numeric ids are normalized to the same string form. A nil
 * or malformed receipt is an unconfirmed outcome, never "accepted 0".
 */
export function parseStartReceipt(value: unknown): { ids: string[] } | null {
	if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
	const body = value as Record<string, unknown>;
	if (body.status !== 'pending' || !Array.isArray(body.ids) || body.ids.length === 0) return null;
	const ids: string[] = [];
	for (const raw of body.ids) {
		if (isPositiveSafeInt(raw)) ids.push(String(raw));
		else if (typeof raw === 'string' && /^[1-9]\d*$/.test(raw)) ids.push(raw);
		else return null;
	}
	return ids.some((id, index) => ids.indexOf(id) !== index) ? null : { ids };
}

/** Stable, non-reversible-enough revision token for input/snapshot comparison. */
function digest(value: unknown): string {
	const text = typeof value === 'string' ? value : JSON.stringify(value);
	let h = 0x811c9dc5;
	let g = 0x9e3779b9;
	for (let i = 0; i < text.length; i += 1) {
		const code = text.charCodeAt(i);
		h = Math.imul(h ^ code, 0x01000193);
		g = Math.imul(g ^ code, 0x85ebca6b);
	}
	return `${(h >>> 0).toString(16)}${(g >>> 0).toString(16)}-${text.length}`;
}

function copyTargets(list: TargetEntry[]): TargetEntry[] {
	return list.map((entry) => ({
		sourceEmail: entry.sourceEmail,
		targetEmail: entry.targetEmail,
		...(entry.password !== undefined ? { password: entry.password } : {}),
	}));
}

export function createMigrationAdmin(deps: MigrationAdminDeps) {
	const clock = deps.now ?? (() => Date.now());
	let disposed = false;

	// ── Source selection and drafts ────────────────────────────────────────
	let sourceKey = $state<SourceKey>('imap');
	let sourceEpoch = 0;
	// Intercept both form writes and config reloads synchronously, before a
	// caller can submit or confirm a CSV against the changed endpoint.
	function endpointDraft<T extends object>(draft: T, fields: (keyof T)[], reset: (field: keyof T) => void): T {
		return new Proxy(draft, {
			set(target, field, value) {
				if (fields.includes(field as keyof T) && target[field as keyof T] !== value) reset(field as keyof T);
				return Reflect.set(target, field, value);
			},
		});
	}

	const imap = $state<ImapDraft>({ host: '', port: 993, tlsMode: 'tls' });
	const ews = $state<EwsDraft>({ url: '', domain: '', user: '', password: '' });
	const m365 = $state<M365Draft>({ cloud: 'global', clientId: '', clientSecret: '', tenantId: '' });
	let authMode = $state<AuthMode | null>('impersonation');
	let savedEws = $state<{ mode: AuthMode; url: string } | null>(null);
	let ewsSaveTail: Promise<void> | null = null;
	const forms = {
		get authMode() { return authMode; },
		imap: endpointDraft(imap, ['host', 'port', 'tlsMode'], clearCredentials),
		ews: endpointDraft(ews, ['url', 'domain', 'user', 'password'], (field) => {
			if (field !== 'url') {
				deps.onEwsCredentialsChanged?.();
				return;
			}
			ews.password = '';
			clearCredentials();
		}),
		m365: endpointDraft(m365, ['cloud'], () => {
			m365.clientSecret = '';
			if (sourceKey === 'm365') clearCredentials();
		}),
	};

	let sourceReadSeq = 0;
	let m365ReadSeq = 0;
	let sourceReadController: AbortController | null = null;
	const readStates = $state<Record<SourceKey, SourceReadState>>({
		imap: { phase: 'idle', errorKey: null },
		ews: { phase: 'idle', errorKey: null },
		m365: { phase: 'idle', errorKey: null },
	});

	// ── Save receipts ──────────────────────────────────────────────────────
	const saveSeq: Record<SourceKey, number> = { imap: 0, ews: 0, m365: 0 };
	const saveReceipts = $state<Record<SourceKey, SaveReceipt>>({
		imap: idleSave(),
		ews: idleSave(),
		m365: idleSave(),
	});

	// ── Disconnect / recheck ───────────────────────────────────────────────
	let disconnectSeq = 0;
	let disconnect = $state<DisconnectReceipt>({ phase: 'idle', errorKey: null, status: null });

	// ── Targets and start command ──────────────────────────────────────────
	let targets = $state<TargetEntry[]>([]);
	let start = $state<StartState>(idleStart());
	let lastAccepted = $state<AcceptedReceipt | null>(null);
	let retryGate = $state<RetryGate>('none');
	let retryArmed = $state(false);
	let checkingTasks = $state(false);
	let startSeq = 0;
	let startController: AbortController | null = null;
	let startKnownIds: string[] = [];

	// ── Jobs read state ────────────────────────────────────────────────────
	let jobs = $state<JobRow[]>([]);
	let jobsPhase = $state<JobsPhase>('loading');
	let jobsLastSuccessAt = $state<number | null>(null);
	let jobsErrorKind = $state<string | null>(null);
	let jobsBusy = $state(false);
	let jobsUnavailable = $state<unknown>(null);
	let jobsSeq = 0;
	let jobsController: AbortController | null = null;
	let pollingPaused = false;

	// ── Payload snapshots / revisions ──────────────────────────────────────
	function imapPayload() {
		const port = Number(forms.imap.port);
		return {
			host: forms.imap.host,
			port: Number.isFinite(port) ? port : 0,
			tls_mode: forms.imap.tlsMode,
		};
	}

	function imapTlsModeValid(): boolean {
		return isSupportedImapTlsMode(forms.imap.tlsMode);
	}

	function ewsUsername(): string {
		const { domain, user } = forms.ews;
		return domain ? `${domain}\\${user}` : user;
	}

	function ewsPayload() {
		return {
			serverURL: forms.ews.url,
			username: ewsUsername(),
			password: forms.ews.password,
			authMode: forms.authMode,
			insecureSkipVerify: false,
		};
	}

	function m365Payload() {
		return {
			client_id: forms.m365.clientId,
			client_secret: forms.m365.clientSecret,
			cloud: forms.m365.cloud,
		};
	}

	function payloadFor(key: SourceKey): Record<string, unknown> {
		if (key === 'imap') return imapPayload();
		if (key === 'ews') return ewsPayload();
		return m365Payload();
	}

	function draftFor(key: SourceKey): Record<string, unknown> {
		if (key === 'imap') return { host: forms.imap.host, port: Number(forms.imap.port), tlsMode: forms.imap.tlsMode };
		if (key === 'ews') {
			return {
				url: forms.ews.url,
				domain: forms.ews.domain,
				user: forms.ews.user,
				password: forms.ews.password,
				authMode: forms.authMode,
			};
		}
		return { cloud: forms.m365.cloud, clientId: forms.m365.clientId, clientSecret: forms.m365.clientSecret, tenantId: forms.m365.tenantId };
	}

	function applySourceConfig(key: SourceKey, raw: Record<string, unknown>) {
		if (key === 'imap') {
			forms.imap.host = typeof raw.host === 'string' ? raw.host : '';
			forms.imap.port = typeof raw.port === 'number' && Number.isFinite(raw.port) ? raw.port : 993;
			// Preserve the real mode (including "starttls"); legacy "ssl" maps to
			// "tls", while an unknown non-empty mode is kept and fails closed.
			forms.imap.tlsMode = normalizeImapTlsMode(raw.tls_mode);
		} else if (key === 'ews') {
			forms.ews.url = typeof raw.serverURL === 'string' ? raw.serverURL : '';
			const username = typeof raw.username === 'string' ? raw.username : '';
			if (username.includes('\\')) {
				const [domain, ...rest] = username.split('\\');
				forms.ews.domain = domain;
				forms.ews.user = rest.join('\\');
			} else {
				forms.ews.domain = '';
				forms.ews.user = username;
			}
			// Secrets are redacted on GET and never bound back into editable state.
		} else {
			forms.m365.clientId = typeof raw.client_id === 'string' ? raw.client_id : '';
			forms.m365.tenantId = typeof raw.tenant_id === 'string' ? raw.tenant_id : '';
			forms.m365.cloud = raw.cloud === 'china' ? 'china' : 'global';
		}
	}

	/**
	 * Read the saved configuration for one source. The response is interpreted
	 * with the captured key, and is applied only while that key, its epoch, the
	 * read token and the draft revision still match. A 404 is "confirmed not
	 * configured"; every other failure stays a read error and never confirms a
	 * value.
	 */
	async function loadSource(key: SourceKey = sourceKey) {
		if (disposed) return;
		const epoch = sourceEpoch;
		const seq = ++sourceReadSeq;
		if (key === 'm365') m365ReadSeq = seq;
		sourceReadController?.abort();
		const own = new AbortController();
		sourceReadController = own;
		const capturedDraft = digest(draftFor(key));
		const ewsReadRevision = ewsSaveTail === null ? saveSeq.ews : null;
		readStates[key] = { phase: 'loading', errorKey: null };
		try {
			const cfg = await deps.getSourceConfig(key, {
				signal: own.signal,
				stillCurrent: () =>
					!own.signal.aborted && own === sourceReadController && epoch === sourceEpoch && key === sourceKey,
			});
			if (disposed || seq !== sourceReadSeq || epoch !== sourceEpoch || key !== sourceKey || own !== sourceReadController) {
				return;
			}
			if (key === 'ews') savedEws = null;
			if (cfg === null || cfg === undefined) {
				readStates[key] = { phase: 'empty', errorKey: null };
				return;
			}
			if (typeof cfg !== 'object' || Array.isArray(cfg)) {
				readStates[key] = { phase: 'error', errorKey: 'source.read_invalid' };
				return;
			}
			const raw = cfg as Record<string, unknown>;
			const unchanged = digest(draftFor(key)) === capturedDraft;
			if (unchanged) applySourceConfig(key, raw);
			if (key === 'ews') {
				if (raw.authMode !== 'per_user' && raw.authMode !== 'impersonation') {
					setAuthMode(null);
					readStates[key] = { phase: 'error', errorKey: 'source.read_invalid' };
					return;
				}
				if (unchanged) setAuthMode(raw.authMode);
				// A GET overlapping a write can describe the previous ews.global.
				if (ewsReadRevision === saveSeq.ews) {
					savedEws = { mode: raw.authMode, url: typeof raw.serverURL === 'string' ? raw.serverURL : '' };
				}
			}
			readStates[key] = { phase: 'loaded', errorKey: null };
		} catch (err) {
			if (disposed || seq !== sourceReadSeq || epoch !== sourceEpoch || key !== sourceKey || own !== sourceReadController) {
				return;
			}
			if (isAbortError(err) && own.signal.aborted) return;
			readStates[key] = { phase: 'error', errorKey: 'source.read_error' };
		} finally {
			if (sourceReadController === own) sourceReadController = null;
		}
	}

	// The IMAP runner always logs in as the source mailbox. Only EWS
	// supports the service-account choice in the configuration form.
	const targetAuthMode = $derived(sourceKey === 'imap' ? 'per_user' : sourceKey === 'ews' ? forms.authMode : 'impersonation');
	const needsPassword = $derived(targetAuthMode !== null && requiresPassword(sourceKey, targetAuthMode));
	// The runner resolves the endpoint and auth mode from ews.global.
	const ewsStartBlocked = $derived(sourceKey === 'ews' && (
		readStates.ews.phase !== 'loaded' || saveReceipts.ews.phase === 'saving' ||
		!savedEws?.url || savedEws.mode !== authMode || savedEws.url !== forms.ews.url
	));
	const credentialsMissing = $derived(needsPassword && targets.some(entry => !entry.password));

	function clearCredentials() {
		// Rows are keyed by entry. Replace them so an uncommitted password
		// still in an input cannot be applied on blur after a reload.
		targets = targets.map(({ sourceEmail, targetEmail }) => ({ sourceEmail, targetEmail }));
		deps.onCredentialsCleared?.();
		onContextChanged();
	}

	function setAuthMode(mode: AuthMode | null) {
		if (authMode === mode) return;
		authMode = mode;
		clearCredentials();
	}

	function switchSource(next: SourceKey) {
		if (disposed || next === sourceKey) return;
		clearCredentials();
		sourceKey = next;
		sourceEpoch += 1;
		sourceReadController?.abort();
		sourceReadController = null;
		void loadSource(next);
	}

	// ── Save: per-source sequence + input revision ─────────────────────────
	function receiptFor(key: SourceKey): SaveReceipt {
		const receipt = saveReceipts[key];
		if (receipt.phase === 'idle') return receipt;
		// Any edit changes the payload revision, so the visible receipt belongs
		// only to the exact input that produced it. A save still in flight for
		// an older revision no longer disables the button for the new revision.
		if (receipt.revision !== digest(payloadFor(key))) {
			return { phase: 'idle', revision: null, errorKey: null, status: null };
		}
		return receipt;
	}

	async function writeEws(payload: Parameters<MigrationAdminDeps['saveEws']>[0], seq: number) {
		// The previous caller handles its own failure. Only send the newest queued draft.
		if (ewsSaveTail) await ewsSaveTail.catch(() => undefined);
		if (!disposed && seq === saveSeq.ews) await deps.saveEws(payload);
	}

	async function saveSource(key: SourceKey = sourceKey) {
		if (disposed) return;
		let payload: Record<string, unknown>;
		if (key === 'ews') {
			if (authMode === null) return;
			if (!forms.ews.password.trim()) {
				// Supersede any in-flight save for an older revision; its late
				// response must not overwrite this local rejection.
				saveSeq[key] += 1;
				saveReceipts[key] = {
					phase: 'rejected',
					revision: digest(ewsPayload()),
					errorKey: 'source.ews_password_required',
					status: null,
				};
				return;
			}
			payload = ewsPayload();
		} else if (key === 'imap') {
			if (!imapTlsModeValid()) {
				// Fail closed: never turn an unsupported saved mode into plaintext.
				// Supersede any in-flight save for an older revision.
				saveSeq[key] += 1;
				saveReceipts[key] = {
					phase: 'rejected',
					revision: digest(imapPayload()),
					errorKey: 'source.imap_tls_mode_unsupported',
					status: null,
				};
				return;
			}
			payload = imapPayload();
		} else {
			payload = m365Payload();
		}
		const revision = digest(payload);
		// Duplicate clicks for the same revision produce exactly one request.
		// A different revision supersedes the older receipt immediately.
		if (saveReceipts[key].phase === 'saving' && saveReceipts[key].revision === revision) return;
		const seq = ++saveSeq[key];
		if (key === 'ews') savedEws = null;
		saveReceipts[key] = { phase: 'saving', revision, errorKey: null, status: null };
		try {
			if (key === 'imap') await deps.saveImap(payload as { host: string; port: number; tls_mode: string });
			else if (key === 'ews') {
				const write = writeEws(payload as Parameters<MigrationAdminDeps['saveEws']>[0], seq);
				ewsSaveTail = write;
				try {
					await write;
				} finally {
					if (ewsSaveTail === write) ewsSaveTail = null;
				}
			} else {
				await deps.saveM365(payload as { client_id: string; client_secret: string; cloud: string });
			}
			if (disposed || seq !== saveSeq[key]) return;
			if (key === 'ews') {
				// A concurrent GET may still describe the pre-save mode.
				if (sourceKey === key) {
					sourceReadSeq += 1;
					sourceReadController?.abort();
				}
				savedEws = { mode: payload.authMode as AuthMode, url: payload.serverURL as string };
				readStates.ews = { phase: 'loaded', errorKey: null };
			}
			saveReceipts[key] = { phase: 'saved', revision, errorKey: null, status: 200 };
			if (readStates[key].phase !== 'loading') readStates[key] = { phase: 'loaded', errorKey: null };
			// Keep the tenant id picked up by the OAuth consent callback fresh,
			// but only for this source and only while the saved draft is intact.
			if (key === 'm365' && key === sourceKey && revision === digest(m365Payload())) void loadSource('m365');
		} catch (err) {
			if (disposed || seq !== saveSeq[key]) return;
			const status = statusOf(err);
			if (key === 'ews') savedEws = null;
			const rejected = status !== null && status >= 400 && status < 500;
			saveReceipts[key] = {
				phase: rejected ? 'rejected' : 'unconfirmed',
				revision,
				errorKey: rejected ? 'source.rejected' : 'source.unconfirmed',
				status,
			};
		}
	}

	// ── M365 disconnect / recheck ──────────────────────────────────────────
	function clearM365Connection() {
		forms.m365.tenantId = '';
		forms.m365.clientId = '';
		forms.m365.clientSecret = '';
	}

	function adoptM365Connection(raw: Record<string, unknown>) {
		// 200 means the saved config still exists. Keep the last confirmed tenant
		// if the payload omits it; only a confirmed 404/DELETE clears it.
		if (typeof raw.client_id === 'string') forms.m365.clientId = raw.client_id;
		if (typeof raw.tenant_id === 'string' && raw.tenant_id.length > 0) forms.m365.tenantId = raw.tenant_id;
		if (raw.cloud === 'china' || raw.cloud === 'global') forms.m365.cloud = raw.cloud;
	}

	function disconnectBusy(): boolean {
		return disconnect.phase === 'disconnecting' || disconnect.phase === 'rechecking';
	}

	async function disconnectM365() {
		if (disposed || disconnectBusy()) return;
		const seq = ++disconnectSeq;
		disconnect = { phase: 'disconnecting', errorKey: null, status: null };
		try {
			await deps.deleteSource('m365');
			if (disposed || seq !== disconnectSeq) return;
			clearM365Connection();
			disconnect = { phase: 'disconnected', errorKey: null, status: 204 };
		} catch (err) {
			if (disposed || seq !== disconnectSeq) return;
			const status = statusOf(err);
			const rejected = status !== null && status >= 400 && status < 500;
			disconnect = {
				phase: rejected ? 'failed' : 'unconfirmed',
				errorKey: rejected ? 'disconnect.rejected' : 'disconnect.unconfirmed',
				status,
			};
		}
	}

	async function recheckM365() {
		if (disposed || disconnectBusy()) return;
		if (saveReceipts.m365.phase === 'saving') {
			disconnect = { phase: 'failed', errorKey: 'disconnect.recheck_failed', status: null };
			return;
		}
		const seq = ++disconnectSeq;
		if (sourceKey === 'm365' && readStates.m365.phase === 'loading') {
			sourceReadSeq += 1;
			sourceReadController?.abort();
			readStates.m365 = { phase: 'idle', errorKey: null };
		}
		const read = m365ReadSeq;
		const save = saveSeq.m365;
		const draft = digest(draftFor('m365'));
		const stillCurrent = () => !disposed && seq === disconnectSeq && read === m365ReadSeq
			&& save === saveSeq.m365 && draft === digest(draftFor('m365'));
		disconnect = { phase: 'rechecking', errorKey: null, status: null };
		try {
			const cfg = await deps.getSourceConfig('m365', { stillCurrent });
			if (disposed || seq !== disconnectSeq) return;
			const missing = cfg === null || cfg === undefined;
			if (!stillCurrent() || (!missing && (typeof cfg !== 'object' || Array.isArray(cfg)))) {
				disconnect = { phase: 'failed', errorKey: 'disconnect.recheck_failed', status: null };
				return;
			}
			if (missing) {
				clearM365Connection();
				disconnect = { phase: 'disconnected', errorKey: null, status: 404 };
				return;
			}
			adoptM365Connection(cfg as Record<string, unknown>);
			disconnect = { phase: 'still_connected', errorKey: null, status: 200 };
		} catch (err) {
			if (disposed || seq !== disconnectSeq) return;
			disconnect = { phase: 'failed', errorKey: 'disconnect.recheck_failed', status: statusOf(err) };
		}
	}

	// ── Jobs read state ────────────────────────────────────────────────────
	function jobsFailed(kind: string) {
		jobsErrorKind = kind;
		pollingPaused = true;
		if (jobsLastSuccessAt === null) {
			jobsPhase = 'error';
			jobsUnavailable = null;
		} else {
			jobsPhase = 'stale';
		}
	}

	function jobsUnavailableOrStale(status: number, error: unknown) {
		const kind = status === 404 ? 'not_found' : 'unavailable';
		jobsErrorKind = kind;
		pollingPaused = true;
		if (jobsLastSuccessAt === null) {
			jobsUnavailable = error;
			jobsPhase = 'unavailable';
		} else {
			jobsPhase = 'stale';
		}
	}

	/**
	 * Manual read/retry: supersedes any in-flight read (new seq + abort), so an
	 * older response that still lands can never overwrite the newer result.
	 * Returns 'loaded' only when a complete, valid list arrived (including the
	 * confirmed empty list).
	 */
	async function refreshJobs(): Promise<'loaded' | 'failed' | 'ignored'> {
		if (disposed) return 'ignored';
		pollingPaused = false;
		jobsController?.abort();
		const own = new AbortController();
		jobsController = own;
		const seq = ++jobsSeq;
		jobsBusy = true;
		if (jobsLastSuccessAt === null) {
			jobsPhase = 'loading';
			jobsUnavailable = null;
		}
		try {
			const res = await deps.readJobs({ signal: own.signal, allowStatuses: [404, 503] });
			if (disposed || seq !== jobsSeq || jobsController !== own) return 'ignored';
			if (res.status === 404 || res.status === 503) {
				jobsUnavailableOrStale(res.status, createResponseStatusError(res));
				return 'failed';
			}
			if (!res.ok) {
				jobsFailed('server');
				return 'failed';
			}
			let body: unknown;
			try {
				body = await res.json();
			} catch {
				body = undefined;
			}
			if (disposed || seq !== jobsSeq || jobsController !== own) return 'ignored';
			const items = validateJobsPayload(body);
			if (items === null) {
				jobsFailed('malformed');
				return 'failed';
			}
			jobsUnavailable = null;
			jobs = items;
			jobsLastSuccessAt = clock();
			jobsErrorKind = null;
			jobsPhase = items.length === 0 ? 'empty' : 'ready';
			pollingPaused = false;
			return 'loaded';
		} catch (err) {
			if (disposed || seq !== jobsSeq || jobsController !== own) return 'ignored';
			if (isAbortError(err) && own.signal.aborted) return 'ignored';
			const status = statusOf(err);
			if (status === 404 || status === 503) {
				jobsUnavailableOrStale(status, err);
			} else if (isUnavailableError(err)) {
				jobsUnavailableOrStale(getUnavailableStatus(err) ?? 503, err);
			} else {
				jobsFailed(status !== null && status >= 400 ? 'server' : 'network');
			}
			return 'failed';
		} finally {
			if (jobsController === own) {
				jobsController = null;
				jobsBusy = false;
			}
		}
	}

	/** Poll tick: never overlaps, and stays quiet after a failure until Retry. */
	async function pollJobs(): Promise<'loaded' | 'failed' | 'ignored'> {
		if (disposed || pollingPaused || jobsBusy || jobsController !== null) return 'ignored';
		return refreshJobs();
	}

	// ── Targets ────────────────────────────────────────────────────────────
	function onContextChanged() {
		if (disposed) return;
		// An in-flight command decides at settle time whether its context still
		// matches; never mutate that state early. A still-unconfirmed command is
		// an explicit warning that must survive edits until the operator resolves it.
		if (start.phase === 'submitting' || start.phase === 'unconfirmed') return;
		start = idleStart();
	}

	function addTarget(entry: TargetEntry) {
		if (disposed) return;
		targets = [...targets, copyTargets([entry])[0]];
		onContextChanged();
	}

	function addTargets(entries: TargetEntry[]) {
		if (disposed) return;
		targets = [...targets, ...copyTargets(entries)];
		onContextChanged();
	}

	function removeTarget(index: number) {
		if (disposed) return;
		targets = targets.filter((_, i) => i !== index);
		onContextChanged();
	}

	// ── Start command ──────────────────────────────────────────────────────
	function startPayload(key: SourceKey, snapshot: TargetEntry[]): Record<string, unknown> {
		const payload: Record<string, unknown> = {
			source_type: key,
			auth_mode: targetAuthMode,
			targets: snapshot.map((entry) => ({
				source_email: entry.sourceEmail,
				target_email: entry.targetEmail,
				password: needsPassword ? entry.password : '',
			})),
		};
		if (key === 'imap') {
			payload.imap_host = forms.imap.host;
			payload.imap_port = forms.imap.port;
			// StartBody's legacy boolean only distinguishes "none" from encrypted
			// transport; send the exact mode too so starttls is preserved.
			payload.imap_ssl = forms.imap.tlsMode !== 'none';
			payload.tls_mode = forms.imap.tlsMode;
		} else if (key === 'ews') {
			payload.ews_url = forms.ews.url;
			payload.ews_username = ewsUsername();
			payload.ews_password = forms.ews.password;
		}
		return payload;
	}

	function startContextDigest(): string {
		return digest({
			key: sourceKey,
			authMode: forms.authMode,
			config: draftFor(sourceKey),
			targets: targets.map((entry) => ({
				sourceEmail: entry.sourceEmail,
				targetEmail: entry.targetEmail,
				password: entry.password ?? '',
			})),
		});
	}

	function discardLateStart(gate: RetryGate) {
		start = idleStart();
		retryGate = gate;
		retryArmed = false;
	}

	async function startMigration() {
		if (disposed || targets.length === 0 || credentialsMissing || ewsStartBlocked || start.phase === 'submitting') return;
		if (retryGate !== 'none' && !retryArmed) return;
		const key = sourceKey;
		if (key === 'imap' && !imapTlsModeValid()) {
			start = {
				...idleStart(),
				phase: 'rejected',
				expected: targets.length,
				status: null,
				errorKey: 'start.imap_tls_mode_unsupported',
			};
			retryArmed = false;
			return;
		}
		const snapshot = copyTargets(targets);
		const contextDigest = startContextDigest();
		const payload = startPayload(key, snapshot);
		const seq = ++startSeq;
		startController?.abort();
		const own = new AbortController();
		startController = own;
		startKnownIds = jobs.map((job) => String(job.id));
		const previousGate = retryGate;
		retryGate = 'none';
		retryArmed = false;
		start = { ...idleStart(), phase: 'submitting', expected: snapshot.length };
		const contextStillMatches = () => key === sourceKey && startContextDigest() === contextDigest;
		const isDefiniteRejectStatus = (status: number | null) =>
			status !== null && status >= 400 && status < 500 && status !== 408 && status !== 429;
		let refreshAfter = false;
		try {
			let res: Response;
			try {
				res = await deps.startMigration(payload, own.signal);
			} catch (err) {
				if (disposed || seq !== startSeq || startController !== own) return;
				if (isAbortError(err) && own.signal.aborted) return;
				const status = statusOf(err);
				const definiteReject = isDefiniteRejectStatus(status);
				if (!contextStillMatches()) {
					if (definiteReject) {
						discardLateStart(previousGate);
					} else {
						start = { ...idleStart(), phase: 'unconfirmed', expected: snapshot.length, status, errorKey: 'start.unconfirmed' };
						retryGate = 'unconfirmed';
						retryArmed = false;
						if (!disposed) await refreshJobs();
					}
					return;
				}
				if (definiteReject) {
					start = { ...idleStart(), phase: 'rejected', expected: snapshot.length, status, errorKey: 'start.rejected' };
					retryGate = previousGate;
					retryArmed = false;
				} else {
					start = { ...idleStart(), phase: 'unconfirmed', expected: snapshot.length, status, errorKey: 'start.unconfirmed' };
					retryGate = 'unconfirmed';
					retryArmed = false;
				}
				return;
			}
			if (disposed || seq !== startSeq || startController !== own) return;
			const matchedAtResponse = contextStillMatches();
			let body: unknown = undefined;
			try {
				if (matchedAtResponse || res.status === 201) body = await res.json();
			} catch {
				body = undefined;
			}
			if (disposed || seq !== startSeq || startController !== own) return;
			const receipt = res.status === 201 ? parseStartReceipt(body) : null;
			if (!matchedAtResponse || !contextStillMatches()) {
				if (isDefiniteRejectStatus(res.status)) {
					discardLateStart(previousGate);
					return;
				}
				if (receipt?.ids.length === snapshot.length) {
					discardLateStart(previousGate);
				} else {
					start = { ...idleStart(), phase: 'unconfirmed', expected: snapshot.length, status: res.status, errorKey: 'start.unconfirmed' };
					retryGate = 'unconfirmed';
					retryArmed = false;
				}
				await refreshJobs();
				return;
			}
			if (!res.ok) {
				const definiteReject = isDefiniteRejectStatus(res.status);
				if (definiteReject) {
					start = { ...idleStart(), phase: 'rejected', expected: snapshot.length, status: res.status, errorKey: 'start.rejected' };
					retryGate = previousGate;
					retryArmed = false;
				} else {
					start = { ...idleStart(), phase: 'unconfirmed', expected: snapshot.length, status: res.status, errorKey: 'start.unconfirmed' };
					retryGate = 'unconfirmed';
					retryArmed = false;
				}
				return;
			}
			if (receipt && receipt.ids.length <= snapshot.length) {
				const partial = receipt.ids.length < snapshot.length;
				lastAccepted = { ids: receipt.ids, expected: snapshot.length, partial };
				start = {
					...idleStart(),
					phase: partial ? 'partial' : 'accepted',
					expected: snapshot.length,
					status: res.status,
				};
				if (partial) {
					retryGate = 'partial';
					retryArmed = false;
				} else {
					// Only a complete acknowledgement clears the submitted list.
					targets = [];
					deps.onAcceptedAll?.();
				}
				refreshAfter = true;
			} else {
				start = { ...idleStart(), phase: 'unconfirmed', expected: snapshot.length, status: res.status, errorKey: 'start.receipt_invalid' };
				retryGate = 'unconfirmed';
				retryArmed = false;
			}
		} finally {
			if (startController === own) startController = null;
		}
		if (refreshAfter && !disposed) await refreshJobs();
	}

	/**
	 * T54-St3: only a GET refreshes the tasks and reports new job ids against the
	 * snapshot taken at submit time. The list endpoint has no target-email field,
	 * so this is a new-id reconciliation, not a claim that each job matches a row.
	 */
	async function checkTasks() {
		if (disposed || start.phase !== 'unconfirmed' || checkingTasks) return;
		const seq = startSeq;
		checkingTasks = true;
		try {
			const outcome = await refreshJobs();
			if (disposed || seq !== startSeq || start.phase !== 'unconfirmed') return;
			if (outcome === 'loaded') {
				start.checked = true;
				start.checkFailed = false;
				start.foundIds = jobs.filter((job) => !startKnownIds.includes(String(job.id))).map((job) => String(job.id));
			} else if (outcome === 'failed') {
				start.checked = false;
				start.checkFailed = true;
			}
		} finally {
			checkingTasks = false;
		}
	}

	function setRetryArmed(value: boolean) {
		retryArmed = value;
	}

	function init() {
		if (disposed) return;
		void refreshJobs();
		void loadSource(sourceKey);
	}

	function destroy() {
		disposed = true;
		jobsController?.abort();
		sourceReadController?.abort();
		startController?.abort();
		jobsController = null;
		sourceReadController = null;
		startController = null;
	}

	return {
		setAuthMode,
		ewsUsername,
		get ewsStartBlocked() { return ewsStartBlocked; },
		get targetAuthMode() { return targetAuthMode; },
		get needsPassword() { return needsPassword; },
		get sourceKey() {
			return sourceKey;
		},
		get forms() {
			return forms;
		},
		get imapTlsModeValid() {
			return imapTlsModeValid();
		},
		get sourceRead() {
			return readStates[sourceKey];
		},
		receiptFor,
		get saveReceipt() {
			return receiptFor(sourceKey);
		},
		get disconnect() {
			return disconnect;
		},
		get disconnectBusy() {
			return disconnectBusy();
		},
		get m365Connected() {
			return forms.m365.tenantId !== '';
		},
		get targets() {
			return targets;
		},
		get jobs() {
			return jobs;
		},
		get jobsPhase() {
			return jobsPhase;
		},
		get jobsLastSuccessAt() {
			return jobsLastSuccessAt;
		},
		get jobsErrorKind() {
			return jobsErrorKind;
		},
		/** Monotonic read token; T55 batches snapshot it for reference. */
		get jobsReadSeq() {
			return jobsSeq;
		},
		get jobsBusy() {
			return jobsBusy;
		},
		get unavailableError() {
			return jobsUnavailable;
		},
		get start() {
			return start;
		},
		get lastAccepted() {
			return lastAccepted;
		},
		get retryGate() {
			return retryGate;
		},
		get retryArmed() {
			return retryArmed;
		},
		get checkingTasks() {
			return checkingTasks;
		},
		get canStart() {
			return (
				targets.length > 0 && !credentialsMissing && !ewsStartBlocked &&
				start.phase !== 'submitting' &&
				(retryGate === 'none' || retryArmed) &&
				(sourceKey !== 'imap' || imapTlsModeValid())
			);
		},
		init,
		destroy,
		switchSource,
		loadSource,
		saveSource,
		disconnectM365,
		recheckM365,
		refreshJobs,
		retryJobs: refreshJobs,
		pollJobs,
		addTarget,
		addTargets,
		removeTarget,
		startMigration,
		checkTasks,
		setRetryArmed,
	};
}

export type MigrationAdmin = ReturnType<typeof createMigrationAdmin>;
