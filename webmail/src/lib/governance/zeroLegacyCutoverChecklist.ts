import { SvelteMap } from 'svelte/reactivity';

type Wave = 1 | 2 | 3 | 4;
type Expectation = 'absent' | 'present' | 'pass';

function check<Id extends string>(wave: Wave, id: Id, expected: Expectation, scope: string) {
	return Object.freeze({ wave, id, expected, scope });
}

// Local #756 waves. Each observation covers the entire named scope.
export const ZERO_LEGACY_CHECKS = Object.freeze([
	check(1, 'pre-ga-lock', 'absent', '365-day oasdiff window before first GA'),
	check(1, 'contract-drift', 'pass', 'TypeSpec to OpenAPI to Rust and TypeScript drift checks'),
	check(1, 'go-tooling', 'absent', 'Go OpenAPI, coverage thresholds, go-json adapters and obsolete guards'),
	check(1, 'prototypes', 'absent', 'pilot and schema-simulation workspaces'),
	check(1, 'dox-trim', 'pass', '#757 ownership indexes and Harness ledger'),

	check(2, 'legacy-jwt', 'absent', 'HS256 user JWT signing and dual verification'),
	check(2, 'user-jwt', 'pass', 'ES256-only user JWT signing and verification via KeySet/JWKS'),
	check(2, 'active-signing', 'present', 'GuoMi SM2 and Drive native HMAC verification'),
	check(2, 'single-server', 'pass', '#759 unified setjoind startup and routing'),
	check(2, 'split-runtime', 'absent', 'Split binaries, systemd shims and route-inventory'),
	check(2, 'old-updater', 'absent', 'Binary .prev copies and frozen-Go updater journals'),
	check(2, 'signed-delivery', 'pass', '#778 signed packages, OCI, offline delivery and recovery'),
	check(2, 'go-proxy', 'absent', 'Go reverse proxy, metrics and GO_* switches'),
	check(2, 'legacy-storage', 'absent', 'Legacy pool, unused receipt wrappers, plaintext reseal and SCIM fallback'),
	check(2, 'frozen-go', 'absent', 'Go golden replay suites, adequacy and mutant scripts'),
	check(2, 'wire-shims', 'absent', 'Silent row truncation, go_uuid, Go casing, HTML escaping and bare errors'),
	check(2, 'http-errors', 'pass', 'RFC 9457 Problem Details and complete query results'),
	check(2, 'rust-infrastructure', 'present', 'Shared integration helpers, bench-mark-read and ACME startup refusal'),

	check(3, 'old-sync', 'absent', 'IndexedDB action_queue, PushHandlerStore and mixed-version push bridges'),
	check(3, 'native-sync', 'pass', 'Sync issues and optimistic edit enqueue through SQLCipher'),
	check(3, 'old-client', 'absent', 'Drive legacy/shadow modes, newsletter preference and welcome route alias'),
	check(3, 'old-native', 'absent', 'Passphrase unlock, dev-store replay and retired Tauri code'),
	check(3, 'model-m', 'pass', 'OS-keystore-only native unlock'),
	check(3, 'shared-http', 'pass', 'Shared DPoP and 401 handling through HTTP or EdgeContract clients'),

	check(4, 'schema-inputs', 'pass', '#771 in-scope schema changes merged and retirement callers verified'),
	check(4, 'sql-shims', 'absent', 'Zero-caller wrappers, tombstones, orphan pruners and backfills'),
	check(4, 'shadow-rails', 'absent', 'Identity comparison, Drive ACL shadow functions and p_account_id exceptions'),
	check(4, 'dead-columns', 'absent', 'users.webauthn_credentials and rules.user_id'),
	check(4, 'live-schema', 'present', 'Active legacy enum values and directory, Office, meeting and Exchange substrates'),
	check(4, 'pre-cut-history', 'absent', 'Superseded pre-cut migrations and archives'),
	check(4, 'v001-bootstrap', 'pass', 'Fresh V001__baseline install with reducer replay and role grants'),
	check(4, 'schema-parity', 'pass', 'Normalized pre-cut and V001 schema byte equality on PG17 and PG18'),
	check(4, 'schema-tests', 'pass', 'pgTAP, SQL contracts and live RLS denial checks'),
	check(4, 'lineage', 'pass', 'Reject pre-cut catalogs and verify ordered, repeatable forward migrations')
]);

type Check = (typeof ZERO_LEGACY_CHECKS)[number];
export type ZeroLegacyCheckId = Check['id'];

export interface ZeroLegacyTarget {
	readonly candidateSha256: string;
	readonly v001Sha256: string;
}

export interface ZeroLegacyEvidence {
	/** Incoming reports can name unknown checks. These block the entire assessment. */
	readonly id: string;
	readonly observed: Expectation | 'fail' | 'pending';
	readonly candidateSha256: string;
	/** Required for wave 4. This is the raw baseline file digest, not a normalized dump. */
	readonly v001Sha256?: string;
}

function digest(value: unknown): string | null {
	return typeof value === 'string' && /^[a-f0-9]{64}$/.test(value) ? value : null;
}

function resultFor(
	check: Check,
	evidence: ZeroLegacyEvidence | 'duplicate' | undefined,
	candidateSha256: string | null,
	v001Sha256: string | null
) {
	if (evidence === 'duplicate') return 'duplicate';
	if (!evidence || evidence.observed === 'pending') return 'pending';
	if (!candidateSha256 || evidence.candidateSha256 !== candidateSha256) return 'candidate-mismatch';
	const needsBaseline = check.wave === 4 || evidence.v001Sha256 !== undefined;
	if (needsBaseline && (!v001Sha256 || evidence.v001Sha256 !== v001Sha256)) {
		return 'baseline-mismatch';
	}
	return evidence.observed === check.expected ? 'passed' : 'failed';
}

/** Synthetic evidence only. No repository scan, digest computation or release authority. */
export function buildZeroLegacyCutoverChecklist(
	target: ZeroLegacyTarget,
	evidence: readonly ZeroLegacyEvidence[] = []
) {
	const candidateSha256 = digest(target?.candidateSha256);
	const v001Sha256 = digest(target?.v001Sha256);
	const byId = new SvelteMap<string, ZeroLegacyEvidence | 'duplicate'>();
	let invalidEvidence = !Array.isArray(evidence);
	if (!invalidEvidence) {
		for (const item of evidence) {
			if (!item || !ZERO_LEGACY_CHECKS.some((check) => check.id === item.id)) {
				invalidEvidence = true;
				continue;
			}
			byId.set(item.id, byId.has(item.id) ? 'duplicate' : item);
		}
	}

	const rows = Object.freeze(ZERO_LEGACY_CHECKS.map((check) => Object.freeze({
		...check,
		result: resultFor(check, byId.get(check.id), candidateSha256, v001Sha256)
	})));
	const pendingChecks = Object.freeze(rows.filter((row) => row.result === 'pending').map((row) => row.id));
	const blockers = Object.freeze(rows.filter((row) => row.result !== 'passed').map((row) => row.id));
	return Object.freeze({
		enabled: false as const,
		candidateSha256,
		v001Sha256,
		stage0Ready: !invalidEvidence && blockers.length === 0,
		invalidEvidence,
		rows,
		pendingChecks,
		blockers
	});
}
