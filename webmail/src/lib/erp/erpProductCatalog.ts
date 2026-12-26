/** T02 is a Stage-0 pure synthetic TypeScript ERP boundary model. */
const posture = Object.freeze({
	enabled: false,
	g0Status: 'no-go',
	liveVerification: 'pending'
} as const);

type Language = 'en' | 'zh' | 'de';
type Contract = Readonly<{ id: string; version: string }>;
type Requirement = Contract & Readonly<{ provider: string }>;

export interface ErpCatalogApp {
	readonly id: string;
	readonly version: string;
	readonly namespace: string;
	readonly domain: string;
	readonly feature: string;
	readonly labels: Readonly<Record<Language, string>>;
	readonly grant: 'direct' | 'derived' | 'none';
	readonly path: string | null;
	readonly dependencies: readonly string[];
	readonly provides: readonly Contract[];
	readonly requires: readonly Requirement[];
}

/** The two historical orders are independent of the release's dependency order. */
export interface ErpCatalogReceipt {
	readonly id: string;
	readonly decision: 'approved' | 'withdrawn';
	readonly companyId: string;
	readonly grantId: string;
	readonly version: string;
	readonly revision: number;
	readonly directGrantIds: readonly string[];
	readonly entries: readonly Readonly<{ id: string; path: string }>[];
	readonly approvalSources: readonly string[];
}

export interface ErpProductCatalogInput {
	readonly companyId: string;
	readonly actorId: string;
	readonly asOfMs: number;
	readonly grant: Readonly<{
		id: string;
		actorId: string;
		companyId: string;
		role: 'app-admin' | 'member';
		status: 'active' | 'expired' | 'revoked';
		expiresAtMs: number;
	}> | null;
	readonly receipt: ErpCatalogReceipt | null;
	readonly release: Readonly<{
		version: string;
		revision: number;
		apps: readonly ErpCatalogApp[];
	}>;
	readonly language: Language;
	/** Hypothetical direct choices for the compatibility preview only. */
	readonly selectedDirectIds: readonly string[];
}

function validId(value: string): boolean {
	return typeof value === 'string' && /^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/.test(value);
}

function validKey(value: string): boolean {
	return typeof value === 'string' && value.split('.').every(validId);
}

function validVersion(value: string): boolean {
	return typeof value === 'string' && /^(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*)){2}$/.test(value);
}

function isList(value: unknown): value is readonly unknown[] {
	return Array.isArray(value);
}

function uniqueIds(ids: readonly string[]): boolean {
	return isList(ids) && new Set(ids).size === ids.length && [...ids].every(validId);
}

function positiveInteger(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

function canInspect(input: ErpProductCatalogInput): boolean {
	const { actorId, companyId, grant, asOfMs } = input;
	return validId(actorId) && validId(companyId) && positiveInteger(asOfMs) &&
		grant?.role === 'app-admin' && grant.status === 'active' && validId(grant.id) &&
		grant.actorId === actorId && grant.companyId === companyId &&
		positiveInteger(grant.expiresAtMs) && asOfMs < grant.expiresAtMs;
}

function validLabels(labels: ErpCatalogApp['labels']): boolean {
	if (!labels || Object.keys(labels).length !== 3) return false;
	return (['en', 'zh', 'de'] as const).every((key) => {
		const text = labels[key];
		return Object.hasOwn(labels, key) && typeof text === 'string' &&
			text.length > 0 && text.trim() === text;
	});
}

function validEntry(app: ErpCatalogApp): boolean {
	if (app.grant === 'none') return app.path === null;
	if (app.grant !== 'direct' && app.grant !== 'derived') return false;
	return typeof app.path === 'string' && app.path.startsWith('/erp/') &&
		validId(app.path.slice('/erp/'.length));
}

function validContracts(contracts: readonly Contract[]): boolean {
	if (!isList(contracts)) return false;
	const ids = new Set<string>();
	for (const contract of contracts) {
		if (!contract || !validId(contract.id) || !validVersion(contract.version) ||
			ids.has(contract.id)) return false;
		ids.add(contract.id);
	}
	return true;
}

function indexApps(apps: readonly ErpCatalogApp[]) {
	if (!isList(apps)) return null;
	const byId = new Map<string, ErpCatalogApp>();
	const namespaces = new Set<string>();
	const features = new Set<string>();
	const paths = new Set<string>();
	const contracts = new Set<string>();
	for (const app of apps) {
		if (!app || !validId(app.id) || byId.has(app.id) || !validVersion(app.version) ||
			!validKey(app.namespace) || namespaces.has(app.namespace) ||
			!validKey(app.feature) || features.has(app.feature) || !validId(app.domain) ||
			!validLabels(app.labels) || !validEntry(app) || !uniqueIds(app.dependencies) ||
			!validContracts(app.provides) || !validContracts(app.requires)) return null;
		if (app.path !== null) {
			if (paths.has(app.path)) return null;
			paths.add(app.path);
		}
		for (const contract of app.provides) {
			if (contracts.has(contract.id)) return null;
			contracts.add(contract.id);
		}
		byId.set(app.id, app);
		namespaces.add(app.namespace);
		features.add(app.feature);
	}
	return byId;
}

function declaredProviders(app: ErpCatalogApp, byId: ReadonlyMap<string, ErpCatalogApp>): boolean {
	return app.dependencies.every((id) => byId.has(id)) &&
		app.requires.every(({ id, provider, version }) =>
			app.dependencies.includes(provider) &&
			byId.get(provider)?.provides.some((offer) => offer.id === id && offer.version === version)
		);
}

// Visit the entire release, including disconnected bridges. Never expand the preview here.
function installOrder(byId: ReadonlyMap<string, ErpCatalogApp>): readonly string[] | null {
	const remaining = new Map<string, number>();
	const consumers = new Map<string, string[]>();
	const order: string[] = [];
	for (const app of byId.values()) {
		remaining.set(app.id, app.dependencies.length);
		if (!app.dependencies.length) order.push(app.id);
		for (const id of app.dependencies) {
			const list = consumers.get(id) ?? [];
			list.push(app.id);
			consumers.set(id, list);
		}
	}
	for (const id of order) {
		for (const consumer of consumers.get(id) ?? []) {
			const count = remaining.get(consumer)! - 1;
			remaining.set(consumer, count);
			if (count === 0) order.push(consumer);
		}
	}
	return order.length === byId.size ? Object.freeze(order) : null;
}

function compatible(receipt: ErpCatalogReceipt, byId: ReadonlyMap<string, ErpCatalogApp>): boolean {
	const { directGrantIds, entries, approvalSources } = receipt;
	if (!uniqueIds(directGrantIds) || directGrantIds.length !== 7 ||
		!directGrantIds.every((id) => byId.get(id)?.grant === 'direct') ||
		!uniqueIds(approvalSources) || !approvalSources.length ||
		!approvalSources.every((id) => directGrantIds.includes(id)) ||
		byId.get('approvals')?.grant !== 'derived' ||
		!isList(entries) || entries.length !== 8) return false;

	const expected = new Set([...directGrantIds, 'approvals']);
	for (const entry of entries) {
		if (!entry || !expected.delete(entry.id) || byId.get(entry.id)?.path !== entry.path) return false;
	}
	return [...byId.values()].filter((app) => app.grant !== 'none').length === entries.length;
}

function projectApp(app: ErpCatalogApp, language: Language) {
	return Object.freeze({
		id: app.id,
		version: app.version,
		namespace: app.namespace,
		domain: app.domain,
		feature: app.feature,
		label: app.labels[language],
		grant: app.grant,
		path: app.path,
		dependencies: Object.freeze([...app.dependencies]),
		provides: Object.freeze(app.provides.map(({ id, version }) => Object.freeze({ id, version }))),
		requires: Object.freeze(app.requires.map(({ id, provider, version }) =>
			Object.freeze({ id, provider, version }))),
		disabledReason: app.grant === 'none' ? 'technical-bridge' : 'stage-0-off'
	} as const);
}

type Rejection = 'access-denied' | 'invalid-receipt' | 'invalid-release' | 'invalid-language' |
	'unknown-dependency-or-provider' | 'dependency-cycle' | 'incompatible-entries' | 'invalid-selection';

function reject(reason: Rejection) {
	return Object.freeze({ ...posture, ok: false, reason } as const);
}

/** A receipt names one immutable synthetic release revision. No authority or live routes are issued. */
export function projectErpProductCatalog(input: ErpProductCatalogInput) {
	if (!input || !canInspect(input)) return reject('access-denied');
	const { language, release, receipt, selectedDirectIds } = input;
	if (language !== 'en' && language !== 'zh' && language !== 'de') return reject('invalid-language');
	if (!release || !validVersion(release.version) || !positiveInteger(release.revision)) {
		return reject('invalid-release');
	}
	if (receipt?.decision !== 'approved' || !validId(receipt.id) ||
		receipt.companyId !== input.companyId || receipt.grantId !== input.grant?.id ||
		receipt.version !== release.version || receipt.revision !== release.revision) {
		return reject('invalid-receipt');
	}
	const byId = indexApps(release.apps);
	if (!byId) return reject('invalid-release');
	for (const app of byId.values()) {
		if (!declaredProviders(app, byId)) return reject('unknown-dependency-or-provider');
	}
	const order = installOrder(byId);
	if (!order) return reject('dependency-cycle');
	if (!compatible(receipt, byId)) return reject('incompatible-entries');
	if (!uniqueIds(selectedDirectIds) ||
		!selectedDirectIds.every((id) => receipt.directGrantIds.includes(id))) {
		return reject('invalid-selection');
	}

	const apps = Object.freeze(release.apps.map((app) => projectApp(app, language)));
	const projected = new Map(apps.map((app) => [app.id, app] as const));
	const entries = Object.freeze(receipt.entries.map(({ id }) => projected.get(id)!));
	const deriveApprovals = receipt.approvalSources.some((id) => selectedDirectIds.includes(id));
	return Object.freeze({
		...posture,
		ok: true,
		version: release.version,
		revision: release.revision,
		language,
		apps,
		installOrder: order,
		directGrantIds: Object.freeze([...receipt.directGrantIds]),
		approvalSources: Object.freeze([...receipt.approvalSources]),
		entries,
		preview: Object.freeze(entries.filter(({ id }) =>
			id === 'approvals' ? deriveApprovals : selectedDirectIds.includes(id)))
	} as const);
}
