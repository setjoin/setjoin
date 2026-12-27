// rootSelection.ts — pure root-selection and preflight policy for the desktop
// Drive mirror on Windows (#1000, Electron's drive/windowsRoot.ts).
//
// This file deliberately contains NO filesystem, Electron, Node, Svelte or
// network imports. A native probe collects one immutable observation
// (`LocalTargetObservation` + the epoch-consistent visibility snapshot) and
// this module turns it into a fail-closed decision: which stable server
// identity a local directory may bind to, which files are confirmed
// downloadable, how many bytes they need and, when anything is wrong, why the
// selection is refused.
//
// The policy NEVER creates, moves, overwrites or deletes anything. A rejected
// or blocked decision always preserves existing data (`existingDataPreserved`).
// Writing the returned marker, creating the directory, and applying the
// returned download allowlist are the caller's job and are only permitted when
// `ok === true`.
//
// Identity is (serverOrigin, accountId, spaceId, rootObject), never a display
// name. `spaceId`/`accountId` must be stable server ids; `space.name`,
// `accountLabel` and node `name`s are display/transport data only. The same
// identity tuple is mirrored in the on-disk marker (`ROOT_MARKER_FILE_NAME`)
// and in the deterministic, identity-derived directory name
// (`rootDirectoryName`), so two same-named spaces/accounts can never share a
// root and a directory bound to one identity is refused for any other.
//
// Permissions come from the server-authoritative visibility snapshot
// (`NodeMeta.capabilities` / `traverseOnly` / `rootCapabilities`), matching
// the Drive capability vocabulary used by #903 and ARCH-020: a file is
// "confirmed downloadable" only when its OWN capability array explicitly
// contains `download`; missing/unknown capabilities, traverse-only rows,
// deleted rows and rows whose parent chain is not confirmed are excluded and
// reported. The engine's live revocation logic remains authoritative; this
// module only defines the preflight allowlist and must be re-run against a
// fresh snapshot before materializing.
//
// Windows specifics: paths are compared with Windows semantics (separators,
// exact 1-to-1 case folding, drive letters, UNC, `\\?\` long-path prefix,
// `.`/`..`). Path folding is deliberately NOT the JavaScript/Unicode
// multi-code-point fold (`ß` never expands to `ss`) and NOT the volume-
// specific NTFS `$UpCase` table: non-ASCII case equality requires native
// `canonicalPath` resolution, and a selected/canonical case mismatch fails
// closed. DOS 8.3 short-name alias shapes (`SETJOI~1.JSO`, `ONEDRI~1`) are
// never materialized or accepted. Symlinks/junctions/8.3 short names must be
// resolved by the native probe; `reparsePoint` must be observed explicitly as
// `false` (true, missing/null or non-boolean values fail closed) and a missing
// `canonicalPath` blocks the selection rather than guessing. Markers of other
// sync providers are recognized from
// the caller-observed entry names; the real OneDrive shell-sync root registry
// is NOT verified here (see the #1000 report: native OneDrive comparison is
// unverified). `otherSyncRoots` lets the probe supply those roots.
//
// Remote content is never allowed to write into the local control namespace
// at any path depth: a snapshot file with the marker name or a foreign
// sync-manager marker as ANY path segment (root or nested, e.g.
// `Docs/.stfolder` or `Docs/.dropbox/x.txt`) is excluded with
// `reserved-local-name`, so applying the allowlist cannot overwrite the
// marker, materialize a nested sync-control marker, or make the next
// preflight mistake the root for another provider's. Observations that
// contradict themselves (unknown marker state, a "missing" target that lists
// entries, a present marker omitted from the entry list, non-boolean
// traverseOnly) fail closed rather than being guessed at.

/** Name of the marker file a successful selection writes inside the root. */
export const ROOT_MARKER_FILE_NAME = '.setjoin-sync-root.json';

/** Marker format version. A future root-object shape needs a schema bump. */
export const ROOT_MARKER_SCHEMA = 'setjoin.sync-root/1';

/** Well-known non-Setjoin sync markers, keyed by lowercase entry name. These
 *  are deliberately conservative: only names that unambiguously belong to one
 *  sync product are listed (plain `desktop.ini` is NOT treated as a marker,
 *  because ordinary Windows special folders carry it too). */
export const FOREIGN_SYNC_MARKER_NAMES: Readonly<Record<string, string>> = Object.freeze({
	'.dropbox': 'Dropbox',
	'.dropbox.cache': 'Dropbox',
	'.dropbox.attr': 'Dropbox',
	'.stfolder': 'Syncthing',
	'.stignore': 'Syncthing',
	'.sync': 'Resilio Sync',
	'.onedrive': 'OneDrive',
});

/** Entry names owned by Setjoin's local mirror or foreign sync managers.
 *  Remote content with one of these names at ANY path segment (root or
 *  nested) must never be materialized: the root marker proves this
 *  directory's identity, and foreign sync markers are what the target scan
 *  later refuses. Matching is case-insensitive (Windows semantics). */
export const RESERVED_ROOT_ENTRY_NAMES: readonly string[] = Object.freeze([
	ROOT_MARKER_FILE_NAME,
	...Object.keys(FOREIGN_SYNC_MARKER_NAMES),
]);

const RESERVED_ROOT_ENTRY_NAME_SET: ReadonlySet<string> = new Set(
	RESERVED_ROOT_ENTRY_NAMES.map((name) => foldWindowsCase(name)),
);

/** True when a root-level entry name cannot be materialized from remote data. */
export function isReservedRootEntryName(name: string): boolean {
	if (typeof name !== 'string') return false;
	return RESERVED_ROOT_ENTRY_NAME_SET.has(foldWindowsCase(name)) || isDos83ShortNameAlias(name);
}

export type RootObjectKind = 'space';

/** Stable identity of the server object a local root is bound to. v1 roots
 *  are always the whole space; the root object id therefore equals spaceId. */
export interface RootObjectRef {
	kind: RootObjectKind;
	id: string;
}

/** Canonical identity of one sync root. Every field is a stable server fact,
 *  never a mutable display name. */
export interface RootBinding {
	/** Canonical origin, e.g. `https://drive.example.test`. */
	serverOrigin: string;
	/** Stable account/user id (not an email or display name). */
	accountId: string;
	/** Stable space id (not the space name). */
	spaceId: string;
	/** Stable root object identity (v1: the space itself). */
	rootObject: RootObjectRef;
}

/** The on-disk proof of ownership written after `ok === true`. */
export interface RootMarker {
	schema: typeof ROOT_MARKER_SCHEMA;
	/** Stable identity of this local sync-manager installation. */
	managerId: string;
	binding: RootBinding;
}

export type RootMarkerParseResult =
	| { ok: true; marker: RootMarker }
	| { ok: false; reason: string };

/** Per-install identity used to tell "my root" from another Setjoin manager's. */
export type RootManagerId = string;

/** Space row (see DriveSpace in `$lib/drive/api.ts`). `rootCapabilities` must
 *  come from the SAME epoch-consistent visibility snapshot as `nodes`; never
 *  from a role, a name or an earlier page. */
export interface SpaceSnapshot {
	id: string | number;
	name: string;
	/** "Internal space" for the plaintext desktop mirror means `regular`.
	 *  `secure`/`gxp` and unknown classifications are refused. */
	classification: string;
	/** Authoritative root capability projection from the visibility snapshot.
	 *  Must be present (even if empty); missing means "unconfirmed". */
	rootCapabilities?: readonly string[] | null;
}

/** Epoch-consistent visibility row (`NodeMeta` shape). `capabilities` and
 *  `traverseOnly` are only trusted when explicitly supplied; they are never
 *  inferred from role, name or parent. */
export interface NodeSnapshot {
	nodeId: number;
	spaceId: string | number;
	parentId: number | null;
	kind: 'folder' | 'file';
	name: string;
	deletedAt?: string | null;
	headVersionId?: number | null;
	contentSha256?: string | null;
	sizeBytes?: number | null;
	capabilities?: readonly string[] | null;
	traverseOnly?: boolean;
}

/** A root this device's managers already own (persisted registry), including
 *  roots owned by another Setjoin manager installation. */
export interface KnownRoot {
	managerId: RootManagerId;
	binding: RootBinding;
	/** Path as recorded by the registry; normalized by the policy. */
	path: string;
}

export type ObservedRootMarker =
	| { state: 'absent' }
	| { state: 'present'; value: unknown }
	| { state: 'unreadable' };

/** One immutable observation of the selected local directory, made by the
 *  native probe. Nothing in this object is trusted as a decision. */
export interface LocalTargetObservation {
	/** Absolute Windows path selected by the member. */
	path: string;
	/** Filesystem-resolved canonical absolute Windows path (realpath/long
	 *  name). Required: the policy refuses unresolved or reparse-point paths. */
	canonicalPath: string | null;
	kind: 'missing' | 'directory' | 'file' | 'other';
	/** Direct entry names observed when `kind === 'directory'` (including our
	 *  marker). Required for a directory observation. */
	entryNames?: readonly string[] | null;
	/** Parsed content of ROOT_MARKER_FILE_NAME, when it exists. */
	rootMarker?: ObservedRootMarker;
	/** True when the target or an ancestor path component is a symlink,
	 *  junction or other reparse point — lexical containment cannot be trusted.
	 *  Must be observed explicitly: only `false` is accepted; `true`, missing,
	 *  null and any non-boolean value fail closed. */
	reparsePoint?: boolean;
}

export type CapacityObservation = { freeBytes: number | null };

export interface RootSelectionRequest {
	/** Stable id of the local sync manager that would own the root. */
	managerId: RootManagerId;
	serverOrigin: string;
	accountId: string | number;
	/** Display only; never part of identity. */
	accountLabel?: string;
	space: SpaceSnapshot;
	nodes: readonly NodeSnapshot[];
	target: LocalTargetObservation;
	capacity: CapacityObservation;
	knownRoots?: readonly KnownRoot[];
	/** Roots owned by other sync providers (e.g. OneDrive/Dropbox), learned
	 *  from OS sync-root registration or a caller scan. Overlapping paths are
	 *  refused. */
	otherSyncRoots?: readonly string[];
	/** OS/system locations that must never become a sync root (e.g.
	 *  `C:\Windows`). Volume roots are always refused. */
	protectedPaths?: readonly string[];
}

export type RootSelectionBlockerCode =
	| 'invalid-manager-id'
	| 'invalid-server-origin'
	| 'invalid-identity'
	| 'space-not-regular'
	| 'root-capabilities-unconfirmed'
	| 'download-not-confirmed'
	| 'snapshot-integrity'
	| 'size-unconfirmed'
	| 'ancestor-unconfirmed'
	| 'capacity-unknown'
	| 'capacity-shortfall'
	| 'name-collision'
	| 'target-path-invalid'
	| 'target-path-unresolved'
	| 'target-reparse-point'
	| 'target-volume-root'
	| 'protected-path'
	| 'root-registry-invalid'
	| 'target-not-directory'
	| 'target-contents-unconfirmed'
	| 'target-not-empty'
	| 'root-marker-invalid'
	| 'root-bound-to-other-identity'
	| 'root-managed-by-other-manager'
	| 'other-sync-manager'
	| 'nested-root';

export interface RootSelectionBlocker {
	code: RootSelectionBlockerCode;
	/** English diagnostic detail; UI copy should map `code` to localized text. */
	detail: string;
	/** Related local path, when applicable. */
	path?: string;
	/** Related remote relative path, when applicable. */
	relPath?: string;
	nodeIds?: readonly number[];
}

export type ExcludedReason =
	| 'deleted'
	| 'traverse-only'
	| 'download-not-granted'
	| 'capabilities-unconfirmed'
	| 'ancestor-unconfirmed'
	| 'no-content'
	| 'content-unconfirmed'
	| 'size-unconfirmed'
	| 'unsafe-local-name'
	| 'selective-sync'
	| 'reserved-local-name';

export interface ExcludedFile {
	nodeId: number;
	name: string;
	relPath: string | null;
	bytes: number | null;
	reason: ExcludedReason;
}

export interface StorageAffectedFile {
	nodeId: number;
	relPath: string;
	bytes: number;
}

/** What the member must be able to see before committing: required space and,
 *  on a shortfall, the files that cannot be covered. */
export interface StorageRequirement {
	/** Sum of `bytes` for files requiring new allocation. When the
	 *  sum would exceed a safe integer this is the safe partial sum and
	 *  `size-unconfirmed` blocks the decision. */
	requiredBytes: number;
	fileCount: number;
	/** Observed free bytes on the target volume, or null when unknown/invalid. */
	freeBytes: number | null;
	/** `max(0, requiredBytes - freeBytes)` when both are known and the required
	 *  total did not overflow, else null. */
	shortfallBytes: number | null;
	/** Deterministic path-ordered subset of scope files that do not fit in the
	 *  observed free space. Files are visited in path order and greedily
	 *  accepted when they fit the remaining free bytes; a file that does not
	 *  fit is listed here without consuming budget, so later, smaller files
	 *  may still fit and are not listed. Empty unless `shortfallBytes > 0`. */
	affectedFiles: readonly StorageAffectedFile[];
}

/** The exact file allowlist the preflight authorizes. Stable object identity
 *  is `{ spaceId, nodeId }`; `headVersionId` + `contentSha256` pin the version
 *  whose size was counted so a later refresh cannot silently substitute bytes. */
export interface PlannedDownload {
	nodeId: number;
	spaceId: string;
	relPath: string;
	headVersionId: number;
	contentSha256: string;
	bytes: number;
}

export interface RootSelectionDecision {
	/** True only when every blocker is clear. Never act on a false decision. */
	ok: boolean;
	binding: RootBinding | null;
	/** Marker to write exactly as returned, only when `ok === true`. */
	marker: RootMarker | null;
	/** Normalized canonical target path, or null when unresolvable/invalid. */
	targetPath: string | null;
	/** Deterministic identity-derived directory name (not from the space name). */
	suggestedDirectoryName: string | null;
	storage: StorageRequirement;
	/** Authorized download allowlist; empty whenever `ok === false`. */
	downloads: readonly PlannedDownload[];
	/** Every snapshot file that will not be materialized, with its reason. */
	excluded: readonly ExcludedFile[];
	blockers: readonly RootSelectionBlocker[];
	/** Always true: a refused or blocked selection never licenses deleting,
	 *  moving or overwriting the directory that already exists there. */
	existingDataPreserved: true;
}

// ── canonical identity ──────────────────────────────────────────────────────

/** Canonicalize an opaque stable server id. Numbers must be positive safe
 *  integers; strings must be already-trimmed, non-empty and whitespace-free.
 *  Digit-only ids must be canonical decimal (no leading zero). Case is
 *  preserved: ids are opaque and case-sensitive. */
export function canonicalStableId(value: string | number | null | undefined): string | null {
	if (typeof value === 'number') {
		return Number.isSafeInteger(value) && value > 0 ? String(value) : null;
	}
	if (typeof value !== 'string') return null;
	if (value.length === 0 || value.length > 512) return null;
	if (value !== value.trim()) return null;
	if (/\s/.test(value) || hasControlCharacter(value)) return null;
	if (/^\d+$/.test(value)) {
		if (!/^[1-9]\d*$/.test(value)) return null;
		return Number.isSafeInteger(Number(value)) ? value : null;
	}
	return value;
}

/** Canonicalize a server origin: http(s) only, no credentials, no path/query/
 *  hash, default port removed, host lowercased. Anything else is rejected so
 *  two textual forms can never create two identities for one service. */
export function normalizeServerOrigin(value: string): string | null {
	if (typeof value !== 'string' || value.length === 0 || value.length > 2048) return null;
	if (value !== value.trim()) return null;
	// Reject raw delimiters and ASCII control characters before WHATWG URL
	// parsing: the parser silently strips trailing `?`/`#`, empty userinfo `@`
	// and embedded tabs/newlines, which would let invalid text canonicalize to
	// a different origin instead of being refused.
	if (value.includes('?') || value.includes('#') || value.includes('@') || hasControlCharacter(value)) {
		return null;
	}
	let parsed: URL;
	try {
		parsed = new URL(value);
	} catch {
		return null;
	}
	if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return null;
	if (parsed.username !== '' || parsed.password !== '') return null;
	if (parsed.pathname !== '/' || parsed.search !== '' || parsed.hash !== '') return null;
	return parsed.origin.toLowerCase();
}

/** Unambiguous canonical key for a binding. Labels never enter it. */
export function rootBindingKey(binding: RootBinding): string {
	return JSON.stringify([
		'setjoin.sync-root.binding/1',
		binding.serverOrigin,
		binding.accountId,
		binding.spaceId,
		binding.rootObject.kind,
		binding.rootObject.id,
	]);
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Describe an untrusted value without invoking object coercion hooks
 *  (`toString`/`valueOf`/`Symbol.toPrimitive`) that could throw. */
function formatUntrustedValue(value: unknown): string {
	if (value === null) return 'null';
	if (value === undefined) return 'undefined';
	switch (typeof value) {
		case 'string':
			return JSON.stringify(value);
		case 'number':
		case 'boolean':
		case 'bigint':
			return String(value);
		default:
			return `<${typeof value}>`;
	}
}

/** Validate + canonicalize an untrusted binding-shaped value (marker file or
 *  persisted registry entry). Returns null when anything is not canonical. */
function canonicalizeBindingValue(value: unknown): RootBinding | null {
	if (!isRecord(value)) return null;
	const serverOrigin = typeof value.serverOrigin === 'string' ? normalizeServerOrigin(value.serverOrigin) : null;
	const accountId = canonicalStableId(value.accountId as string | number | null | undefined);
	const spaceId = canonicalStableId(value.spaceId as string | number | null | undefined);
	const rootObject = value.rootObject;
	if (!serverOrigin || !accountId || !spaceId || !isRecord(rootObject)) return null;
	if (rootObject.kind !== 'space') return null;
	const objectId = canonicalStableId(rootObject.id as string | number | null | undefined);
	if (!objectId || objectId !== spaceId) return null;
	return { serverOrigin, accountId, spaceId, rootObject: { kind: 'space', id: objectId } };
}

function describeBinding(binding: RootBinding): string {
	return `${binding.serverOrigin} account ${binding.accountId} space ${binding.spaceId} object ${binding.rootObject.kind}:${binding.rootObject.id}`;
}

/** Deterministic, identity-derived directory name. Same identity → same name;
 *  two same-named spaces/accounts/origins → different names. No display name
 *  is read, so renaming a space never moves or collides its root. */
export function rootDirectoryName(binding: RootBinding): string {
	return `setjoin-root-${fnv1a64Hex(rootBindingKey(binding))}`;
}

/** Suggested default target path under a base directory (e.g. the app's
 *  mirror base). Returns null when `basePath` is not an absolute Windows path. */
export function suggestRootPath(basePath: string, binding: RootBinding): string | null {
	const base = normalizeWindowsPath(basePath);
	if (!base) return null;
	const name = rootDirectoryName(binding);
	return base.endsWith('\\') ? `${base}${name}` : `${base}\\${name}`;
}

/** Build the marker a caller may write only after the preflight returned
 *  `ok === true`. Returns null for a non-canonical binding/manager id. */
export function createRootMarker(binding: RootBinding, managerId: RootManagerId): RootMarker | null {
	const canonical = canonicalizeBindingValue(binding);
	if (!canonical) return null;
	if (typeof managerId !== 'string' || canonicalStableId(managerId) !== managerId) return null;
	return { schema: ROOT_MARKER_SCHEMA, managerId, binding: canonical };
}

/** Validate a parsed marker file. Extra properties are ignored so a future
 *  additive field does not require a schema bump; identity fields are strict. */
export function parseRootMarker(value: unknown): RootMarkerParseResult {
	if (!isRecord(value)) return { ok: false, reason: 'marker is not an object' };
	if (value.schema !== ROOT_MARKER_SCHEMA) return { ok: false, reason: 'marker schema is not supported' };
	const managerId = value.managerId;
	if (typeof managerId !== 'string' || canonicalStableId(managerId) !== managerId) {
		return { ok: false, reason: 'marker managerId is not canonical' };
	}
	const binding = canonicalizeBindingValue(value.binding);
	if (!binding) return { ok: false, reason: 'marker binding is not a canonical root identity' };
	return { ok: true, marker: { schema: ROOT_MARKER_SCHEMA, managerId, binding } };
}

/** Serialize the marker in the exact on-disk form the probe parses back. */
export function serializeRootMarker(marker: RootMarker): string {
	return `${JSON.stringify(marker, null, 2)}\n`;
}

// ── Windows path normalization ─────────────────────────────────────────────

// Windows also accepts superscript ¹/²/³ as device-number digits (`COM¹.txt`).
const RESERVED_WINDOWS_NAME = /^(con|prn|aux|nul|com[1-9\u00b9\u00b2\u00b3]|lpt[1-9\u00b9\u00b2\u00b3]|conin\$|conout\$)$/i;
const INVALID_WINDOWS_SEGMENT_CHARS = /[<>:"/\\|?*]/;
const SHA256_HEX_PATTERN = /^[0-9a-f]{64}$/i;
const DOS_83_SHORT_ALIAS_PATTERN = /^[^~.]{1,6}~[1-9][0-9]*(?:\.[^~.]{1,3})?$/;

/** True when a segment has the lexical shape of a DOS 8.3 short-name alias
 *  (`SETJOI~1.JSO`, `ONEDRI~1`): a 1-6 character stem, `~`, a non-zero
 *  numeric suffix and an optional 1-3 character extension. Harmless long
 *  names such as `notes~draft.txt` do not match because `~` is not followed
 *  by digits. On NTFS a short alias can resolve to the root marker or a
 *  foreign sync marker even though its text differs from the long name, so
 *  alias-shaped segments are refused at every path depth. */
function isDos83ShortNameAlias(segment: string): boolean {
	return typeof segment === 'string' && DOS_83_SHORT_ALIAS_PATTERN.test(segment);
}

function hasControlCharacter(value: string): boolean {
	for (let i = 0; i < value.length; i++) {
		const code = value.charCodeAt(i);
		if (code < 0x20 || code === 0x7f) return true;
	}
	return false;
}

/** One safe Windows path segment: no separator, no reserved device name, no
 *  trailing dot/space (which Win32 silently strips), no illegal character. */
export function isSafeWindowsSegment(segment: string): boolean {
	if (typeof segment !== 'string' || segment.length === 0 || segment.length > 255) return false;
	if (segment === '.' || segment === '..') return false;
	if (INVALID_WINDOWS_SEGMENT_CHARS.test(segment) || hasControlCharacter(segment)) return false;
	if (/[ .]$/.test(segment)) return false;
	// Win32 strips trailing spaces before the extension, so `CON .txt` resolves
	// to the reserved device `CON`; trim before matching the reserved name.
	const base = segment.split('.')[0].trimEnd();
	if (RESERVED_WINDOWS_NAME.test(base)) return false;
	// NTFS can resolve a DOS 8.3 short alias like `SETJOI~1.JSO` to a reserved
	// control name even though the alias text differs from the long name.
	if (isDos83ShortNameAlias(segment)) return false;
	return true;
}

/** Normalize an absolute Windows path lexically. Returns null for relative,
 *  drive-relative, rooted-without-drive, device-namespace or otherwise
 *  ambiguous input. Long-path (`\\?\`) and UNC prefixes are canonicalized to
 *  plain drive/UNC form; `.`/`..` are resolved and `..` may never escape the
 *  volume root. Drive roots keep their trailing `\` (`C:\`); UNC share roots
 *  have none (`\\server\share`). */
export function normalizeWindowsPath(raw: string): string | null {
	if (typeof raw !== 'string' || raw.length === 0 || raw.length > 32767) return null;
	if (raw.includes('\u0000')) return null;
	let value = raw;

	// Verbatim long-path prefixes. Volume-GUID / GLOBALROOT device paths are
	// intentionally unsupported (refused) — they have no drive-letter volume
	// containment story the policy could verify.
	if (value.startsWith('\\\\?\\')) {
		const rest = value.slice(4);
		if (/^UNC\\/i.test(rest)) value = `\\\\${rest.slice(4)}`;
		else if (/^[A-Za-z]:\\/.test(rest)) value = rest;
		else return null;
	}
	if (value.includes('/')) value = value.replace(/\//g, '\\');
	if (value.startsWith('\\\\.\\') || value.startsWith('\\\\?\\')) return null;

	let root: string;
	let remainderParts: string[];
	if (/^[A-Za-z]:\\/.test(value)) {
		root = `${value[0].toUpperCase()}:\\`;
		remainderParts = value.slice(3).split('\\');
	} else if (/^[A-Za-z]:/.test(value)) {
		return null; // drive-relative (`C:foo`)
	} else if (value.startsWith('\\\\')) {
		const parts = value.slice(2).split('\\');
		const server = parts[0] ?? '';
		const share = parts[1] ?? '';
		if (!isSafeWindowsSegment(server) || !isSafeWindowsSegment(share)) return null;
		root = `\\\\${server}\\${share}`;
		remainderParts = parts.slice(2);
	} else {
		// Relative or rooted-without-drive (`\foo`) paths are not absolute.
		return null;
	}

	const segments: string[] = [];
	for (const segment of remainderParts) {
		if (segment === '' || segment === '.') continue;
		if (segment === '..') {
			if (segments.length === 0) return null; // escapes the volume root
			segments.pop();
			continue;
		}
		if (!isSafeWindowsSegment(segment)) return null;
		segments.push(segment);
	}

	if (root.endsWith('\\')) return segments.length === 0 ? root : `${root}${segments.join('\\')}`;
	return segments.length === 0 ? root : `${root}\\${segments.join('\\')}`;
}

/** Exact 1-to-1 case folding for Windows comparison keys. Each UTF-16 code
 *  unit is folded only when both its uppercase and lowercase mappings stay a
 *  single code unit; multi-code-point expansions are never applied (`ß` stays
 *  `ß`, not `SS`; `İ` stays `İ`, not `i` + combining dot), so `Straße` and
 *  `Strasse` remain distinct paths. One-to-one mappings still unify Greek
 *  final sigma (`ΟΣ`/`οσ`/`ος`).
 *
 *  This is NOT the full per-volume NTFS `$UpCase` table: non-ASCII case
 *  equality depends on the mounted volume, so non-ASCII case variants must be
 *  resolved by the native probe's `canonicalPath`; any selected/canonical
 *  mismatch fails closed as `target-path-unresolved`. */
function foldWindowsCase(value: string): string {
	let folded = '';
	for (let i = 0; i < value.length; i++) {
		const unit = value[i];
		const upper = unit.toUpperCase();
		if (upper.length !== 1) {
			folded += unit;
			continue;
		}
		const lower = upper.toLowerCase();
		folded += lower.length === 1 ? lower : unit;
	}
	return folded;
}

/** Windows comparison key: canonical form case-folded for case-insensitive
 *  volume semantics. Null when the path is invalid. */
export function windowsPathKey(path: string): string | null {
	const normalized = normalizeWindowsPath(path);
	return normalized === null ? null : foldWindowsCase(normalized);
}

/** True only for a drive root (`C:\`) or a UNC share root (`\\server\share`). */
export function isWindowsVolumeRoot(path: string): boolean {
	const normalized = normalizeWindowsPath(path);
	if (normalized === null) return false;
	return /^[A-Z]:\\$/.test(normalized) || /^\\\\[^\\]+\\[^\\]+$/.test(normalized);
}

function keyContains(ancestorKey: string, descendantKey: string): boolean {
	if (ancestorKey === descendantKey) return true;
	const prefix = ancestorKey.endsWith('\\') ? ancestorKey : `${ancestorKey}\\`;
	return descendantKey.startsWith(prefix);
}

export type WindowsPathRelation =
	| 'same'
	| 'first-contains-second'
	| 'second-contains-first'
	| 'disjoint'
	| 'invalid';

/** Boundary-aware nesting relation on normalized, case-insensitive Windows
 *  paths: `C:\Sync` is NOT an ancestor of `C:\Sync2`. */
export function windowsPathRelation(first: string, second: string): WindowsPathRelation {
	const a = normalizeWindowsPath(first);
	const b = normalizeWindowsPath(second);
	if (a === null || b === null) return 'invalid';
	const ka = foldWindowsCase(a);
	const kb = foldWindowsCase(b);
	if (ka === kb) return 'same';
	if (keyContains(ka, kb)) return 'first-contains-second';
	if (keyContains(kb, ka)) return 'second-contains-first';
	return 'disjoint';
}

/** FNV-1a 64-bit digest (hex, 16 chars) over the UTF-8 binding key. This is
 *  only a collision-resistant directory-name derivation, not a secret or an
 *  authentication primitive; the full identity still lives in the marker. */
function fnv1a64Hex(text: string): string {
	const bytes = new TextEncoder().encode(text);
	let hash = 0xcbf29ce484222325n;
	const prime = 0x100000001b3n;
	const mask = 0xffffffffffffffffn;
	for (const byte of bytes) {
		hash ^= BigInt(byte);
		hash = (hash * prime) & mask;
	}
	return hash.toString(16).padStart(16, '0');
}

// ── foreign-sync marker recognition ─────────────────────────────────────────

export interface ForeignSyncMarkerMatch {
	name: string;
	manager: string;
}

/** Find well-known foreign sync markers among observed entry names
 *  (case-insensitive, ordered, de-duplicated). */
export function detectForeignSyncMarkers(entryNames: readonly string[]): ForeignSyncMarkerMatch[] {
	const found = new Map<string, ForeignSyncMarkerMatch>();
	for (const name of entryNames) {
		if (typeof name !== 'string') continue;
		const folded = foldWindowsCase(name);
		// Look up own keys only: `constructor`, `toString` or `__proto__` are
		// legal Windows file/folder names and inherited Object.prototype members
		// must never masquerade as a sync-provider marker.
		if (!Object.hasOwn(FOREIGN_SYNC_MARKER_NAMES, folded)) continue;
		const manager = FOREIGN_SYNC_MARKER_NAMES[folded];
		if (manager !== undefined && !found.has(folded)) found.set(folded, { name, manager });
	}
	return [...found.values()].sort((a, b) => compareText(foldWindowsCase(a.name), foldWindowsCase(b.name)));
}

// ── preflight ──────────────────────────────────────────────────────────────

interface Candidate {
	nodeId: number;
	relPath: string;
	headVersionId: number;
	contentSha256: string;
	bytes: number;
	/** Ancestor folder nodes with their own relative paths (for collision checks). */
	ancestors: ReadonlyArray<{ nodeId: number; relPath: string }>;
}

type ChainResult = { ok: true; nodes: NodeSnapshot[] } | { ok: false; error: string };

function compareText(a: string, b: string): number {
	return a < b ? -1 : a > b ? 1 : 0;
}

function normalizeFreeBytes(value: unknown): number | null {
	return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : null;
}

/**
 * Decide whether the selected space may be bound to the selected Windows
 * directory and, if so, exactly which files may materialize and how many
 * bytes they require.
 *
 * This function is pure and total: it never throws for invalid policy input
 * and never mutates its arguments. A blocked decision still returns the
 * computed byte requirement and exclusion/permission ledger so the UI can
 * explain the outcome and list affected files.
 */
export function preflightRootSelection(
	request: RootSelectionRequest,
	local?: {
		excludes: readonly string[];
		/** Exact indexed versions already resident on this volume need no new allocation. */
		resident: ReadonlyMap<number, PlannedDownload>;
	},
): RootSelectionDecision {
	// The function is total: a stale/native caller may hand over a missing or
	// non-object request. Treat that as an empty request so every required
	// observation is reported missing (fail closed) instead of throwing.
	if (request === null || request === undefined || typeof request !== 'object' || Array.isArray(request)) {
		return preflightRootSelection({} as RootSelectionRequest);
	}
	const blockers: RootSelectionBlocker[] = [];
	const seenBlockers = new Set<string>();

	function addBlocker(
		code: RootSelectionBlockerCode,
		detail: string,
		extra: { path?: string; relPath?: string; nodeIds?: readonly number[] } = {},
	): void {
		const blocker: RootSelectionBlocker = { code, detail };
		if (extra.path !== undefined) blocker.path = extra.path;
		if (extra.relPath !== undefined) blocker.relPath = extra.relPath;
		if (extra.nodeIds !== undefined) blocker.nodeIds = extra.nodeIds;
		const dedupe = [code, detail, blocker.path ?? '', blocker.relPath ?? '', (blocker.nodeIds ?? []).join(',')].join('|');
		if (seenBlockers.has(dedupe)) return;
		seenBlockers.add(dedupe);
		blockers.push(blocker);
	}

	const excluded: ExcludedFile[] = [];
	const managerId = canonicalStableId(request.managerId);
	if (managerId === null) {
		addBlocker('invalid-manager-id', 'managerId must be a stable, canonical, non-empty identifier');
	}

	const origin = normalizeServerOrigin(request.serverOrigin);
	if (origin === null) {
		// Never echo the raw invalid origin: it may embed credentials or query
		// tokens. Keep only the structural reason and a redaction placeholder.
		addBlocker('invalid-server-origin', 'server origin is not a bare http(s) origin: <redacted>');
	}
	const accountId = canonicalStableId(request.accountId);
	const spaceId = canonicalStableId(request.space?.id);
	if (accountId === null || spaceId === null) {
		addBlocker('invalid-identity', 'accountId and space.id must be stable canonical ids (not display names)');
	}

	if (request.space?.classification !== 'regular') {
		addBlocker(
			'space-not-regular',
			`only regular (plaintext) internal spaces can be mirrored; got ${formatUntrustedValue(request.space?.classification)}`,
		);
	}
	const rootCaps = request.space?.rootCapabilities;
	const rootCapsConfirmed = Array.isArray(rootCaps);
	if (!rootCapsConfirmed) {
		addBlocker('root-capabilities-unconfirmed', 'space rootCapabilities were not supplied; download permission cannot be confirmed');
	}
	const rootHasDownload = Array.isArray(rootCaps) && rootCaps.includes('download');

	const freeBytes = normalizeFreeBytes(request.capacity?.freeBytes);
	if (freeBytes === null) {
		addBlocker('capacity-unknown', 'free space on the target volume was not reported as a non-negative safe integer');
	}

	// Defensive array normalization for optional policy arrays: the public
	// types require arrays, but a stale caller must fail closed instead of
	// throwing part-way through.
	const arrayOr = <T,>(value: readonly T[] | undefined, onInvalid: () => void): readonly T[] => {
		if (value === undefined) return [];
		if (!Array.isArray(value)) {
			onInvalid();
			return [];
		}
		return value;
	};
	// `nodes` is the visibility evidence for every decision: an omitted or
	// missing snapshot must fail closed, never be read as an empty space.
	const rawNodes: unknown = request.nodes;
	let nodesInput: readonly NodeSnapshot[];
	if (Array.isArray(rawNodes)) {
		nodesInput = rawNodes as readonly NodeSnapshot[];
	} else {
		addBlocker(
			'snapshot-integrity',
			rawNodes === undefined || rawNodes === null
				? 'nodes snapshot was not supplied; visibility evidence is required'
				: 'nodes snapshot is not an array',
		);
		nodesInput = [];
	}
	const knownRootsInput = arrayOr(request.knownRoots, () =>
		addBlocker('root-registry-invalid', 'knownRoots registry is not an array'),
	);
	const otherSyncRootsInput = arrayOr(request.otherSyncRoots, () =>
		addBlocker('root-registry-invalid', 'otherSyncRoots is not an array'),
	);
	const protectedPathsInput = arrayOr(request.protectedPaths, () =>
		addBlocker('root-registry-invalid', 'protectedPaths is not an array'),
	);

	const canonicalSelected = normalizeWindowsPath(request.target?.path);
	const canonicalTargetRaw = request.target?.canonicalPath;
	let targetPath: string | null = null;
	if (request.target !== undefined && request.target !== null) {
		const reparsePoint = request.target.reparsePoint;
		if (reparsePoint === true) {
			addBlocker(
				'target-reparse-point',
				'target or an ancestor is a symlink/junction/reparse point; resolve it before selecting',
			);
		} else if (reparsePoint !== false) {
			// Only an explicit boolean `false` proves the path is not a reparse
			// point; malformed or missing observations must never fail open.
			if (reparsePoint === undefined || reparsePoint === null) {
				addBlocker(
					'target-path-unresolved',
					'the native probe did not confirm that the target path is free of reparse points',
				);
			} else {
				addBlocker(
					'target-reparse-point',
					`reparsePoint observation must be explicitly boolean false; got ${typeof reparsePoint}`,
				);
			}
		}
		if (canonicalSelected === null) {
			addBlocker('target-path-invalid', `selected target is not an absolute Windows path: ${formatUntrustedValue(request.target.path)}`);
		}
		if (canonicalTargetRaw === null || canonicalTargetRaw === undefined) {
			addBlocker('target-path-unresolved', 'the native probe did not resolve the target to a canonical path');
		} else {
			targetPath = normalizeWindowsPath(canonicalTargetRaw);
			if (targetPath === null) {
				addBlocker('target-path-invalid', `resolved target is not an absolute Windows path: ${formatUntrustedValue(canonicalTargetRaw)}`);
			}
		}
		// The probe observed `path` and `canonicalPath` independently; both must
		// name the same location. `reparsePoint === false` excludes symlinks and
		// junctions, so native probes must supply the expanded long path for
		// both fields (including 8.3 short names), which normalize to one key.
		if (canonicalSelected !== null && targetPath !== null && windowsPathRelation(canonicalSelected, targetPath) !== 'same') {
			addBlocker(
				'target-path-unresolved',
				`selected target ${formatUntrustedValue(request.target.path)} and resolved canonical path ${formatUntrustedValue(canonicalTargetRaw)} refer to different locations`,
			);
		}
	} else {
		addBlocker('target-path-invalid', 'no target directory observation was supplied');
	}

	const binding: RootBinding | null =
		origin !== null && accountId !== null && spaceId !== null
			? { serverOrigin: origin, accountId, spaceId, rootObject: { kind: 'space', id: spaceId } }
			: null;

	const emptyStorage = (): StorageRequirement => ({
		requiredBytes: 0,
		fileCount: 0,
		freeBytes,
		shortfallBytes: freeBytes !== null ? 0 : null,
		affectedFiles: [],
	});

	if (binding === null) {
		// Identity is unusable; nothing below can be evaluated safely.
		return {
			ok: false,
			binding: null,
			marker: null,
			targetPath,
			suggestedDirectoryName: null,
			storage: emptyStorage(),
			downloads: [],
			excluded: [],
			blockers,
			existingDataPreserved: true,
		};
	}

	// ── node snapshot classification ────────────────────────────────────────
	const byId = new Map<number, NodeSnapshot>();
	for (const node of nodesInput) {
		if (!isRecord(node)) {
			addBlocker('snapshot-integrity', 'node snapshot contains a non-object row');
			continue;
		}
		if (!Number.isSafeInteger(node.nodeId) || node.nodeId <= 0) {
			addBlocker('snapshot-integrity', `invalid nodeId ${formatUntrustedValue(node.nodeId)} in snapshot`);
			continue;
		}
		if (byId.has(node.nodeId)) {
			addBlocker('snapshot-integrity', `duplicate nodeId ${node.nodeId} in snapshot`, { nodeIds: [node.nodeId] });
			continue;
		}
		if (node.kind !== 'file' && node.kind !== 'folder') {
			addBlocker('snapshot-integrity', `node ${node.nodeId} has invalid kind ${formatUntrustedValue(node.kind)}`, {
				nodeIds: [node.nodeId],
			});
			continue;
		}
		if (typeof node.name !== 'string' || node.name.length === 0) {
			addBlocker('snapshot-integrity', `node ${node.nodeId} has no usable name`, { nodeIds: [node.nodeId] });
			continue;
		}
		if (canonicalStableId(node.spaceId) !== spaceId) {
			addBlocker(
				'snapshot-integrity',
				`node ${node.nodeId} belongs to space ${formatUntrustedValue(node.spaceId)}, not selected space ${spaceId}`,
				{ nodeIds: [node.nodeId] },
			);
			continue;
		}
		if (node.traverseOnly !== undefined && typeof node.traverseOnly !== 'boolean') {
			// A malformed flag (including explicit `null`) must never be read as
			// "false": `traverseOnly` removes download permission, so only an
			// explicit boolean is safe.
			addBlocker('snapshot-integrity', `node ${node.nodeId} has a non-boolean traverseOnly flag`, {
				nodeIds: [node.nodeId],
			});
			continue;
		}
		byId.set(node.nodeId, node);
	}

	function walkChain(start: NodeSnapshot): ChainResult {
		const chain: NodeSnapshot[] = [];
		const seen = new Set<number>();
		let current: NodeSnapshot | undefined = start;
		while (current !== undefined) {
			if (seen.has(current.nodeId)) return { ok: false, error: 'parent chain contains a cycle' };
			seen.add(current.nodeId);
			chain.push(current);
			if (!Object.hasOwn(current, 'parentId')) {
				return { ok: false, error: 'parentId is missing; only an explicit null marks a root node' };
			}
			const parentId: unknown = current.parentId;
			if (parentId === null) break;
			if (typeof parentId !== 'number' || !Number.isSafeInteger(parentId) || parentId <= 0) {
				const described =
					typeof parentId === 'number' || typeof parentId === 'string' ? String(parentId) : typeof parentId;
				return {
					ok: false,
					error: `parentId ${described} is invalid; expected null or a positive safe integer node id`,
				};
			}
			const parent = byId.get(parentId);
			if (parent === undefined) return { ok: false, error: `parent ${parentId} is missing from the snapshot` };
			if (parent.kind !== 'folder') return { ok: false, error: `parent ${parent.nodeId} is not a folder` };
			current = parent;
		}
		chain.reverse();
		return { ok: true, nodes: chain };
	}

	const candidates: Candidate[] = [];
	let explicitDownloadSeen = false;

	for (const node of byId.values()) {
		const chain = walkChain(node);
		if (!chain.ok) {
			addBlocker('snapshot-integrity', `node ${node.nodeId} path cannot be resolved: ${chain.error}`, {
				nodeIds: [node.nodeId],
			});
			if (node.kind === 'file') {
				excluded.push({ nodeId: node.nodeId, name: node.name, relPath: null, bytes: null, reason: 'ancestor-unconfirmed' });
			}
			continue;
		}
		if (node.kind === 'folder') continue; // folders are path structure, not download items

		const chainNodes = chain.nodes;
		const names = chainNodes.map((n) => n.name);
		const relPath = names.join('/');
		const bytesMaybe =
			typeof node.sizeBytes === 'number' && Number.isSafeInteger(node.sizeBytes) && node.sizeBytes >= 0
				? node.sizeBytes
				: null;
		const exclude = (reason: ExcludedReason): void => {
			excluded.push({ nodeId: node.nodeId, name: node.name, relPath, bytes: bytesMaybe, reason });
		};

		if (node.deletedAt !== null && node.deletedAt !== undefined) {
			exclude('deleted');
			continue;
		}
		if (node.traverseOnly === true) {
			exclude('traverse-only');
			continue;
		}
		const caps = node.capabilities;
		if (!Array.isArray(caps)) {
			exclude('capabilities-unconfirmed');
			continue;
		}
		if (!caps.includes('download')) {
			exclude('download-not-granted');
			continue;
		}
		explicitDownloadSeen = true;
		if (local?.excludes.some((prefix) => relPath === prefix || relPath.startsWith(prefix + '/'))) {
			exclude('selective-sync');
			continue;
		}

		const headVersionId = node.headVersionId;
		const contentSha256 = node.contentSha256;
		if (headVersionId === null || headVersionId === undefined || contentSha256 === null || contentSha256 === undefined) {
			if (
				(headVersionId === null || headVersionId === undefined) &&
				(contentSha256 === null || contentSha256 === undefined) &&
				node.sizeBytes === 0
			) {
				// Only a zero-byte file with no version/hash at all is genuinely
				// contentless. Missing metadata on a non-empty file, or partial
				// version/hash metadata, must fail closed instead of silently
				// dropping the file from the allowlist and byte requirement.
				exclude('no-content');
				continue;
			}
			exclude('content-unconfirmed');
			addBlocker(
				'snapshot-integrity',
				`file ${relPath} has incomplete or contradictory content identity: headVersionId=${formatUntrustedValue(headVersionId)} contentSha256=${formatUntrustedValue(contentSha256)} sizeBytes=${formatUntrustedValue(node.sizeBytes)}`,
				{ nodeIds: [node.nodeId], relPath },
			);
			continue;
		}
		if (
			!Number.isSafeInteger(headVersionId) ||
			headVersionId <= 0 ||
			typeof contentSha256 !== 'string' ||
			!SHA256_HEX_PATTERN.test(contentSha256)
		) {
			// Content identity must be an exact 64-character hexadecimal SHA-256
			// digest (no whitespace, prefix or truncation) so malformed evidence
			// can never enter an authorized download plan.
			exclude('content-unconfirmed');
			addBlocker('snapshot-integrity', `file ${relPath} has a malformed head version/content identity`, {
				nodeIds: [node.nodeId],
				relPath,
			});
			continue;
		}
		if (bytesMaybe === null) {
			exclude('size-unconfirmed');
			addBlocker('size-unconfirmed', `file ${relPath} has no usable sizeBytes; the disk requirement cannot be confirmed`, {
				nodeIds: [node.nodeId],
				relPath,
			});
			continue;
		}

		let ancestorProblem: string | null = null;
		const ancestors: Array<{ nodeId: number; relPath: string }> = [];
		for (let i = 0; i < chainNodes.length - 1; i++) {
			const ancestor = chainNodes[i];
			ancestors.push({ nodeId: ancestor.nodeId, relPath: names.slice(0, i + 1).join('/') });
			if (ancestor.deletedAt !== null && ancestor.deletedAt !== undefined) {
				ancestorProblem = `ancestor ${ancestor.name} is deleted`;
				break;
			}
			if (ancestor.traverseOnly === true) {
				ancestorProblem = `ancestor ${ancestor.name} is traverse-only`;
				break;
			}
			const ancestorCaps = ancestor.capabilities;
			if (!Array.isArray(ancestorCaps) || !ancestorCaps.includes('read_metadata')) {
				ancestorProblem = `ancestor ${ancestor.name} has no confirmed read_metadata capability`;
				break;
			}
		}
		if (ancestorProblem !== null) {
			exclude('ancestor-unconfirmed');
			addBlocker('ancestor-unconfirmed', `file ${relPath}: ${ancestorProblem}`, { nodeIds: [node.nodeId], relPath });
			continue;
		}

		if (!names.every(isSafeWindowsSegment)) {
			exclude('unsafe-local-name');
			continue;
		}

		// A remote file that would land on the root marker or on a foreign
		// sync marker at any path depth (root or nested) would overwrite this
		// root's proof of identity, materialize a nested sync-control marker,
		// or make the next preflight refuse the root. It is never part of the
		// materializable allowlist.
		if (names.some((segment) => isReservedRootEntryName(segment))) {
			exclude('reserved-local-name');
			continue;
		}

		candidates.push({
			nodeId: node.nodeId,
			relPath,
			headVersionId,
			contentSha256,
			bytes: bytesMaybe,
			ancestors,
		});
	}

	// Download confirmation: the root or some file must explicitly grant it.
	if (!rootHasDownload && !explicitDownloadSeen) {
		addBlocker(
			'download-not-confirmed',
			'neither the space root nor any visible file confirms the download capability',
		);
	}

	// Case-insensitive path collisions among files that would materialize and
	// their ancestor folders. Windows cannot hold both; report instead of
	// silently choosing a winner or overwriting.
	const pathOwners = new Map<string, { nodeIds: Set<number>; relPaths: Set<string> }>();
	const notePath = (relPath: string, nodeId: number): void => {
		const key = foldWindowsCase(relPath);
		let owner = pathOwners.get(key);
		if (owner === undefined) {
			owner = { nodeIds: new Set<number>(), relPaths: new Set<string>() };
			pathOwners.set(key, owner);
		}
		owner.nodeIds.add(nodeId);
		owner.relPaths.add(relPath);
	};
	for (const candidate of candidates) {
		notePath(candidate.relPath, candidate.nodeId);
		for (const ancestor of candidate.ancestors) notePath(ancestor.relPath, ancestor.nodeId);
	}
	for (const owner of pathOwners.values()) {
		if (owner.nodeIds.size <= 1) continue;
		const ids = [...owner.nodeIds].sort((a, b) => a - b);
		const relPaths = [...owner.relPaths].sort(compareText);
		addBlocker('name-collision', `paths collide case-insensitively on Windows: ${relPaths.join(', ')}`, {
			nodeIds: ids,
			relPath: relPaths[0],
		});
	}

	candidates.sort((a, b) => compareText(a.relPath, b.relPath) || a.nodeId - b.nodeId);

	const pending = candidates.filter((file) => {
		const prior = local?.resident.get(file.nodeId);
		return !prior || prior.nodeId !== file.nodeId || prior.spaceId !== spaceId || prior.relPath !== file.relPath ||
			prior.headVersionId !== file.headVersionId || prior.contentSha256 !== file.contentSha256 || prior.bytes !== file.bytes;
	});
	let requiredBytes = 0;
	let overflow = false;
	for (const candidate of pending) {
		const next = requiredBytes + candidate.bytes;
		if (!Number.isSafeInteger(next)) {
			overflow = true;
			break;
		}
		requiredBytes = next;
	}
	if (overflow) {
		addBlocker('size-unconfirmed', 'the total required bytes exceed the safe integer range');
	}

	// On overflow the total is unconfirmed, so neither a zero shortfall nor an
	// affected-file split may be inferred from the partial sum.
	let shortfallBytes: number | null = freeBytes !== null && !overflow ? 0 : null;
	const affectedFiles: StorageAffectedFile[] = [];
	if (freeBytes !== null && !overflow && requiredBytes > freeBytes) {
		shortfallBytes = requiredBytes - freeBytes;
		let remaining = freeBytes;
		for (const candidate of pending) {
			if (candidate.bytes <= remaining) {
				remaining -= candidate.bytes;
			} else {
				affectedFiles.push({ nodeId: candidate.nodeId, relPath: candidate.relPath, bytes: candidate.bytes });
			}
		}
		addBlocker(
			'capacity-shortfall',
			`${requiredBytes} bytes are required but only ${freeBytes} are free; ${affectedFiles.length} file(s) do not fit`,
			{ nodeIds: affectedFiles.map((f) => f.nodeId) },
		);
	}

	// ── local target, markers and registry ─────────────────────────────────
	// Validate the observation itself before trusting any branch of it. An
	// unknown state/shape used to skip the "unmarked non-empty directory"
	// check, so it must be an explicit blocker (fail closed).
	let markerState: ObservedRootMarker = { state: 'absent' };
	let markerObservationInvalid = false;
	const rawMarkerObservation = request.target?.rootMarker;
	if (rawMarkerObservation === undefined || rawMarkerObservation === null) {
		markerState = { state: 'absent' };
	} else if (!isRecord(rawMarkerObservation)) {
		markerObservationInvalid = true;
		addBlocker('root-marker-invalid', 'root marker observation has an unrecognized shape');
	} else if (rawMarkerObservation.state === 'absent') {
		markerState = { state: 'absent' };
	} else if (rawMarkerObservation.state === 'unreadable') {
		markerState = { state: 'unreadable' };
	} else if (rawMarkerObservation.state === 'present') {
		markerState = { state: 'present', value: rawMarkerObservation.value };
	} else {
		markerObservationInvalid = true;
		addBlocker('root-marker-invalid', 'root marker observation has an unrecognized state');
	}
	let observedMarker: RootMarker | null = null;
	if (markerObservationInvalid) {
		// Already blocked; no marker evidence from this observation is trusted.
	} else if (markerState.state === 'unreadable') {
		addBlocker('root-marker-invalid', 'the root marker exists but could not be read/parsed');
	} else if (markerState.state === 'present') {
		const parsed = parseRootMarker(markerState.value);
		if (!parsed.ok) {
			addBlocker('root-marker-invalid', `root marker is invalid: ${parsed.reason}`);
		} else {
			observedMarker = parsed.marker;
			if (rootBindingKey(parsed.marker.binding) !== rootBindingKey(binding)) {
				addBlocker(
					'root-bound-to-other-identity',
					`target directory is already bound to ${describeBinding(parsed.marker.binding)}`,
					{ path: targetPath ?? undefined },
				);
			}
			if (managerId !== null && parsed.marker.managerId !== managerId) {
				addBlocker(
					'root-managed-by-other-manager',
					`target directory is managed by another sync manager (${parsed.marker.managerId})`,
					{ path: targetPath ?? undefined },
				);
			}
		}
	}
	const markerMatchesOwn =
		observedMarker !== null &&
		managerId !== null &&
		observedMarker.managerId === managerId &&
		rootBindingKey(observedMarker.binding) === rootBindingKey(binding);

	if (targetPath !== null) {
		if (isWindowsVolumeRoot(targetPath)) {
			addBlocker('target-volume-root', 'a volume root or UNC share root cannot be a sync root', { path: targetPath });
		}

		for (const protectedRaw of protectedPathsInput) {
			const protectedPath = normalizeWindowsPath(protectedRaw);
			if (protectedPath === null) {
				addBlocker('root-registry-invalid', `protected path is not a valid Windows path: ${formatUntrustedValue(protectedRaw)}`);
				continue;
			}
			const relation = windowsPathRelation(targetPath, protectedPath);
			if (relation !== 'disjoint' && relation !== 'invalid') {
				addBlocker('protected-path', `target overlaps protected location ${protectedPath}`, { path: targetPath });
			}
		}

		const targetKind = request.target?.kind;
		if (targetKind === 'directory') {
			const entries = request.target.entryNames;
			if (!Array.isArray(entries)) {
				addBlocker('target-contents-unconfirmed', 'probe did not report the target directory entries');
			} else {
				if (entries.some((name) => typeof name !== 'string')) {
					addBlocker('target-contents-unconfirmed', 'directory entries contain a non-string name', {
						path: targetPath,
					});
				}
				for (const match of detectForeignSyncMarkers(entries)) {
					addBlocker('other-sync-manager', `target contains a ${match.manager} sync marker (${match.name})`, {
						path: targetPath,
					});
				}
				const markerNameFolded = foldWindowsCase(ROOT_MARKER_FILE_NAME);
				const markerInEntries = entries.some(
					(name) => typeof name === 'string' && foldWindowsCase(name) === markerNameFolded,
				);
				if (!markerObservationInvalid && markerState.state === 'absent' && markerInEntries) {
					addBlocker(
						'root-marker-invalid',
						'entryNames report our root marker file but its contents were not read',
						{ path: targetPath },
					);
				}
				if (!markerObservationInvalid && markerState.state === 'present' && !markerInEntries) {
					addBlocker(
						'root-marker-invalid',
						'marker contents were observed but the directory entry listing does not include the marker',
						{ path: targetPath },
					);
				}
				const nonMarkerEntries = entries.filter(
					(name) => typeof name === 'string' && foldWindowsCase(name) !== markerNameFolded,
				);
				if (
					!markerMatchesOwn &&
					(markerState.state === 'absent' || markerObservationInvalid) &&
					nonMarkerEntries.length > 0
				) {
					addBlocker(
						'target-not-empty',
						`target contains ${nonMarkerEntries.length} existing entr${nonMarkerEntries.length === 1 ? 'y' : 'ies'} and no matching root marker`,
						{ path: targetPath },
					);
				}
			}
		} else if (targetKind === 'missing') {
			const entries = request.target?.entryNames;
			if (entries !== undefined && entries !== null && (!Array.isArray(entries) || entries.length > 0)) {
				addBlocker(
					'target-contents-unconfirmed',
					'target was reported missing but the probe reported directory entries for it',
					{ path: targetPath },
				);
			}
		} else {
			const kind = targetKind === 'file' || targetKind === 'other' ? targetKind : 'unknown';
			addBlocker('target-not-directory', `target must be a directory or not exist yet; probe observed ${kind}`, {
				path: targetPath,
			});
		}
		if (targetKind !== 'directory' && markerState.state !== 'absent') {
			addBlocker('root-marker-invalid', 'a root marker was observed for a target that is not a directory', {
				path: targetPath,
			});
		}

		// Roots this device already knows (our managers, including another
		// Setjoin installation) — equal, parent or child paths are all checked.
		for (const known of knownRootsInput) {
			const knownPath = normalizeWindowsPath(known?.path);
			const knownBinding = canonicalizeBindingValue(known?.binding);
			const knownManager = typeof known?.managerId === 'string' ? canonicalStableId(known.managerId) : null;
			if (knownPath === null || knownBinding === null || knownManager === null) {
				addBlocker('root-registry-invalid', `known root entry is malformed: ${formatUntrustedValue(known?.path)}`);
				continue;
			}
			const relation = windowsPathRelation(targetPath, knownPath);
			if (relation === 'same') {
				if (rootBindingKey(knownBinding) !== rootBindingKey(binding)) {
					addBlocker(
						'root-bound-to-other-identity',
						`known root at ${knownPath} is bound to ${describeBinding(knownBinding)}`,
						{ path: targetPath },
					);
				}
				if (managerId !== null && knownManager !== managerId) {
					addBlocker(
						'root-managed-by-other-manager',
						`known root at ${knownPath} is owned by sync manager ${knownManager}`,
						{ path: targetPath },
					);
				}
			} else if (relation === 'first-contains-second') {
				addBlocker('nested-root', `target directory contains an existing sync root at ${knownPath}`, {
					path: targetPath,
				});
			} else if (relation === 'second-contains-first') {
				addBlocker('nested-root', `target directory is inside an existing sync root at ${knownPath}`, {
					path: targetPath,
				});
			}
		}

		for (const otherRaw of otherSyncRootsInput) {
			const otherPath = normalizeWindowsPath(otherRaw);
			if (otherPath === null) {
				addBlocker('root-registry-invalid', `other sync root is not a valid Windows path: ${formatUntrustedValue(otherRaw)}`);
				continue;
			}
			const relation = windowsPathRelation(targetPath, otherPath);
			if (relation !== 'disjoint' && relation !== 'invalid') {
				addBlocker('other-sync-manager', `target overlaps another sync manager's root at ${otherPath}`, {
					path: targetPath,
				});
			}
		}
	}

	excluded.sort((a, b) => compareText(a.relPath ?? a.name, b.relPath ?? b.name) || a.nodeId - b.nodeId);

	const ok = blockers.length === 0;
	const marker = ok && managerId !== null ? createRootMarker(binding, managerId) : null;
	const downloads: PlannedDownload[] = ok
		? candidates.map((candidate) => ({
				nodeId: candidate.nodeId,
				spaceId: binding.spaceId,
				relPath: candidate.relPath,
				headVersionId: candidate.headVersionId,
				contentSha256: candidate.contentSha256,
				bytes: candidate.bytes,
			}))
		: [];

	return {
		ok,
		binding,
		marker,
		targetPath,
		suggestedDirectoryName: rootDirectoryName(binding),
		storage: {
			requiredBytes,
			fileCount: candidates.length,
			freeBytes,
			shortfallBytes,
			affectedFiles,
		},
		downloads,
		excluded,
		blockers,
		existingDataPreserved: true,
	};
}
