import {
	defaultSidecarPolicy,
	SIDECAR_LICENSE,
	type CraftAppTier,
	type SidecarAppId,
} from '$lib/admin/sidecarPolicy';

export const tiers = ['CoreOfficeEngine', 'ThirdPartySidecar', 'OperatorDesktopOnly'] as const;

const wireTier = {
	CoreOfficeEngine: 'core_office_engine',
	ThirdPartySidecar: 'third_party_sidecar',
	OperatorDesktopOnly: 'operator_desktop_only',
} satisfies Record<CraftAppTier, string>;

type State = 'disabled' | 'shadow' | 'canary' | 'enabled';

export interface App {
	readonly id: SidecarAppId;
	readonly tier: CraftAppTier;
	readonly state: State;
	readonly digest: string | null;
	readonly revision: number;
	readonly qualified: boolean;
}

export interface Catalog {
	readonly domain: string;
	readonly apps: readonly App[];
	readonly forbiddenDepClasses: readonly string[];
}

const policy = defaultSidecarPolicy().entries;

// craft_sidecar_catalog::FORBIDDEN_DEP_CLASSES is identical and ordered across all tiers.
const forbiddenDepClasses = Object.freeze([
	'egui', 'eframe', 'winit', 'artcraft-account', 'suite-account', 'cloud', 'http-server',
]);

export const defaults: readonly App[] = policy.map(({ appId, tier }) => ({
	id: appId, tier, state: 'disabled', digest: null, revision: 0, qualified: false,
}));

export function validDomain(id: string): boolean {
	return typeof id === 'string' && /^[1-9][0-9]{0,18}$/.test(id) &&
		(id.length < 19 || id <= '9223372036854775807');
}

// The source archive SHA-256 is a different pin. Only the host can verify runtime bytes.
export function validDigest(value: unknown): value is string {
	return typeof value === 'string' && /^sha256:[0-9a-f]{64}$/.test(value);
}

export function validReason(reason: string): boolean {
	// X-Audit-Reason is optional and must be representable as a visible HTTP header.
	return reason === '' || (/^[ -~]+$/.test(reason) && reason.trim() !== '');
}

function record(value: unknown): value is Record<string, unknown> {
	return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Stage B returns the entire catalog in canonical order, including BoxCraft. */
export function readCatalog(domain: string, data: unknown): Catalog | null {
	if (!validDomain(domain) || !Array.isArray(data) || data.length !== policy.length) return null;

	const apps: App[] = [];
	for (const [index, expected] of policy.entries()) {
		const row: unknown = data[index];
		if (!record(row) || row.app_id !== expected.appId || row.repo !== expected.repoName ||
			row.license !== SIDECAR_LICENSE || row.tier !== wireTier[expected.tier] ||
			row.server_eligible !== expected.serverEligible) return null;

		const classes = row.forbidden_dep_classes;
		if (!Array.isArray(classes) || classes.length !== forbiddenDepClasses.length ||
			!forbiddenDepClasses.every((name, i) => classes[i] === name)) return null;

		const { state, digest, revision, qualification_status: status } = row;
		if (typeof revision !== 'number' || !Number.isSafeInteger(revision) || revision < 0 ||
			(status !== 'qualified' && status !== 'unqualified')) return null;

		if (digest !== null && !validDigest(digest)) return null;
		if (state === 'disabled') {
			if (digest !== null || status !== 'unqualified') return null;
		} else {
			if (state !== 'shadow' && state !== 'canary' && state !== 'enabled') return null;
			if (!expected.serverEligible || revision === 0 || digest === null) return null;
		}

		apps.push({
			id: expected.appId, tier: expected.tier, state, digest, revision,
			qualified: status === 'qualified',
		});
	}
	return { domain, apps, forbiddenDepClasses };
}

export interface Review {
	readonly domain: string;
	readonly id: SidecarAppId;
	readonly revision: number;
	readonly digest: string | null;
	readonly reason: string;
}

/** A withdrawn release can still be disabled. A new pin always starts from OFF. */
export function prepareChange(
	catalog: Catalog | null, id: SidecarAppId, digest: string | null, reason: string,
): Review | null {
	if (!catalog || !validDomain(catalog.domain) || !validReason(reason)) return null;
	const app = catalog.apps.find(item => item.id === id);
	const expected = policy.find(item => item.appId === id);
	if (!app || !expected?.serverEligible || app.tier !== expected.tier ||
		app.revision >= Number.MAX_SAFE_INTEGER) return null;

	if (app.state === 'disabled' ? !validDigest(digest) : digest !== null) return null;
	return Object.freeze({ domain: catalog.domain, id, revision: app.revision, digest, reason });
}

type Update = { expected_revision: number } & (
	| { state: 'enabled'; digest: string }
	| { state: 'disabled' }
);

export function confirmChange(
	catalog: Catalog | null, review: Review | null, acknowledged: boolean,
): Update | null {
	if (!review || catalog?.domain !== review.domain || acknowledged !== true) return null;
	const { id, revision, digest, reason } = review;
	const current = prepareChange(catalog, id, digest, reason);
	if (!current || current.revision !== revision) return null;
	return digest === null
		? { state: 'disabled', expected_revision: revision }
		: { state: 'enabled', expected_revision: revision, digest };
}

export function matchesReceipt(review: Review, value: unknown): boolean {
	return record(value) && value.revision === review.revision + 1 &&
		value.state === (review.digest === null ? 'disabled' : 'enabled') &&
		value.digest === review.digest;
}

export function verifiedChange(review: Review, catalog: Catalog): boolean {
	const app = catalog.apps.find(item => item.id === review.id);
	return catalog.domain === review.domain && !!app && matchesReceipt(review, app) &&
		app.qualified === (review.digest !== null);
}
