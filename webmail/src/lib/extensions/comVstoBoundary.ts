import type { ExtensionPermission } from './extensionApproval';

const hosts = ['Word', 'Excel', 'PowerPoint', 'Outlook'] as const;
// Functional counterparts only. A separate Office.js review must verify the actual host build.
const webHooks = ['ribbon-command', 'task-pane'] as const;
const nativeApis = [
	'IDTExtensibility2', 'IRibbonExtensibility', 'Office.ObjectModel', 'COM.Activation',
	'ThisAddIn.Startup', 'ThisAddIn.Shutdown', 'VSTO.CustomTaskPanes'
] as const;
const knownHooks: readonly string[] = [...webHooks, ...nativeApis];
const scopes: readonly ExtensionPermission[] = ['document.read', 'document.write', 'content.send'];

export interface ComVstoSample {
	readonly id: string;
	readonly sha256: string;
	readonly kind: 'com' | 'vsto';
	readonly version: string;
	readonly host: (typeof hosts)[number];
	readonly officeVersion: string;
	readonly processBits: 32 | 64;
	readonly progId: string;
	/** Exact synthetic profile IDs, including required runtime versions. */
	readonly dependencies: readonly string[];
	readonly hooks: readonly string[];
	readonly permissions: readonly string[];
}

/** Supplied independently by the reviewer. No package field can establish trust. */
export interface ComVstoReview {
	readonly expected: ComVstoSample;
	readonly approval: 'approved-synthetic' | 'pending' | 'denied' | 'revoked';
	readonly signature: 'trusted' | 'unsigned' | 'untrusted' | 'unknown';
	readonly grants: readonly ExtensionPermission[];
}

export type ComVstoTarget =
	| { readonly environment: 'browser' | 'electron' | 'production-office' }
	| {
		readonly environment: 'isolated-windows-office';
		readonly host: ComVstoSample['host'];
		readonly officeVersion: string;
		readonly processBits: 32 | 64;
		readonly dependencies: readonly string[];
		readonly registration: 'user-com' | 'user-vsto' | 'machine' | 'missing';
		readonly progId: string | null;
		readonly restorePoint: string | null;
	};

const labels = {
	invalidPackage: { en: 'Unknown or malformed package', zh: '未知或格式错误的包', de: 'Unbekanntes oder fehlerhaftes Paket' },
	approval: { en: 'Synthetic sample approval required', zh: '合成样本尚未获批', de: 'Freigabe des Testmusters erforderlich' },
	changed: { en: 'Package differs from review', zh: '包与审核记录不符', de: 'Paket weicht von der Prüfung ab' },
	signature: { en: 'Trusted signature required', zh: '需要可信签名', de: 'Vertrauenswürdige Signatur erforderlich' },
	permission: { en: 'Permission outside approved scope', zh: '权限超出批准范围', de: 'Berechtigung nicht freigegeben' },
	unknownHook: { en: 'Unknown hook or API', zh: '未知钩子或 API', de: 'Unbekannter Hook oder API-Aufruf' },
	webHost: {
		en: 'Browser and Electron cannot load or run COM/VSTO add-ins.',
		zh: '浏览器和 Electron 无法加载或运行 COM/VSTO 加载项。',
		de: 'Browser und Electron können COM/VSTO-Add-Ins weder laden noch ausführen.'
	},
	isolation: { en: 'Isolated Windows Office required', zh: '需要隔离的 Windows Office 环境', de: 'Isoliertes Office unter Windows erforderlich' },
	host: { en: 'Wrong Office application', zh: 'Office 应用不匹配', de: 'Falsche Office-Anwendung' },
	version: { en: 'Office build mismatch', zh: 'Office 构建版本不匹配', de: 'Abweichende Office-Version' },
	bitness: { en: 'Office process bitness mismatch', zh: 'Office 进程位数不匹配', de: 'Falsche Bitbreite des Office-Prozesses' },
	runtime: { en: 'Missing or incompatible runtime', zh: '运行库缺失或不兼容', de: 'Fehlende oder inkompatible Laufzeitumgebung' },
	dependency: { en: 'Required dependency missing', zh: '缺少必要依赖', de: 'Erforderliche Abhängigkeit fehlt' },
	registration: { en: 'User registration mismatch', zh: '用户注册信息不匹配', de: 'Benutzerregistrierung stimmt nicht überein' },
	restore: { en: 'Restore point required', zh: '需要还原点', de: 'Wiederherstellungspunkt erforderlich' },
	nativeOnly: {
		en: 'Native Office APIs have no web execution path.',
		zh: '原生 Office API 无法在网页中执行。',
		de: 'Native Office-APIs können im Web nicht ausgeführt werden.'
	},
	unverified: {
		en: 'Inventory only. Nothing loaded or run. A web replacement does not verify the original.',
		zh: '仅盘点，未加载或执行。网页替代方案不能证明原件兼容。',
		de: 'Nur Bestandsaufnahme. Nichts geladen oder ausgeführt. Ein Webersatz belegt keine Kompatibilität des Originals.'
	}
} as const;

export type ComVstoReason = keyof typeof labels;

export function comVstoReasonLabel(code: ComVstoReason, locale: 'en' | 'zh' | 'de'): string {
	return labels[code][locale];
}

const fields = [
	'id', 'sha256', 'kind', 'version', 'host', 'officeVersion', 'processBits', 'progId',
	'dependencies', 'hooks', 'permissions'
] as const satisfies readonly (keyof ComVstoSample)[];

function identifier(value: unknown): value is string {
	return typeof value === 'string' && /^[a-zA-Z0-9_][a-zA-Z0-9_.:-]{0,127}$/.test(value);
}

function version(value: unknown): value is string {
	return typeof value === 'string' && /^\d{1,9}(?:\.\d{1,9}){0,3}$/.test(value);
}

// Read own data properties only, without invoking package getters or iterators.
function valueAt(source: object, key: string | number): unknown {
	return Object.getOwnPropertyDescriptor(source, key)?.value;
}

function identifiers(input: unknown): readonly string[] | null {
	if (!Array.isArray(input) || input.length > 256 || Reflect.ownKeys(input).length !== input.length + 1) return null;
	const result: string[] = [];
	for (let i = 0; i < input.length; i++) {
		const value = valueAt(input, i);
		if (!identifier(value) || result.includes(value)) return null;
		result.push(value);
	}
	return Object.freeze(result);
}

function snapshot(input: unknown): ComVstoSample | null {
	if (!input || typeof input !== 'object' || Array.isArray(input) ||
		(Object.getPrototypeOf(input) !== Object.prototype && Object.getPrototypeOf(input) !== null) ||
		Reflect.ownKeys(input).length !== fields.length) return null;
	const id = valueAt(input, 'id');
	const sha256 = valueAt(input, 'sha256');
	const kind = valueAt(input, 'kind');
	const build = valueAt(input, 'version');
	const host = hosts.find(name => name === valueAt(input, 'host'));
	const officeVersion = valueAt(input, 'officeVersion');
	const processBits = valueAt(input, 'processBits');
	const progId = valueAt(input, 'progId');
	const dependencies = identifiers(valueAt(input, 'dependencies'));
	const hooks = identifiers(valueAt(input, 'hooks'));
	const permissions = identifiers(valueAt(input, 'permissions'));
	if (!identifier(id) || typeof sha256 !== 'string' || !/^[a-f\d]{64}$/i.test(sha256) ||
		(kind !== 'com' && kind !== 'vsto') || !version(build) || !host || !version(officeVersion) ||
		(processBits !== 32 && processBits !== 64) || !identifier(progId) || !dependencies ||
		!hooks?.length || !permissions) return null;
	return Object.freeze({
		id, sha256, kind, version: build, host, officeVersion, processBits, progId, dependencies, hooks, permissions
	});
}

function matches(sample: ComVstoSample, expected: ComVstoSample): boolean {
	return fields.every(key => {
		const actual = sample[key];
		const reviewed = expected[key];
		if (typeof actual !== 'object' || typeof reviewed !== 'object') return actual === reviewed;
		return actual.length === reviewed.length && actual.every((value, i) => value === reviewed[i]);
	});
}

/** Synthetic readiness only. Even a candidate has no loader, execution grant or verified parity. */
export function inspectComVsto(input: unknown, target: ComVstoTarget, review: ComVstoReview | null = null) {
	const sample = snapshot(input);
	const blockers: ComVstoReason[] = [];
	const hooks = sample?.hooks ?? [];
	const webEquivalents = webHooks.filter(name => hooks.includes(name));
	const nativeOnly = nativeApis.filter(name => hooks.includes(name));
	const unknownHooks = hooks.filter(name => !knownHooks.includes(name));
	const missingDependencies: string[] = [];
	let restorePoint: string | null = null;

	if (!sample) blockers.push('invalidPackage');
	if (unknownHooks.length) blockers.push('unknownHook');
	if (review?.approval !== 'approved-synthetic') blockers.push('approval');
	if (review?.signature !== 'trusted') blockers.push('signature');
	if (sample && review) {
		const expected = snapshot(review.expected);
		if (!expected || !matches(sample, expected)) blockers.push('changed');
		const grants = identifiers(review.grants);
		if (!grants || grants.some(p => !scopes.some(scope => scope === p)) ||
			sample.permissions.some(p => !grants.includes(p))) {
			blockers.push('permission');
		}
	}

	if (target.environment === 'browser' || target.environment === 'electron') {
		blockers.push('webHost');
	} else if (target.environment !== 'isolated-windows-office') {
		blockers.push('isolation');
	} else if (sample) {
		if (target.host !== sample.host) blockers.push('host');
		if (target.officeVersion !== sample.officeVersion) blockers.push('version');
		if (target.processBits !== sample.processBits) blockers.push('bitness');
		if (target.registration !== 'user-' + sample.kind || target.progId !== sample.progId) blockers.push('registration');
		if (!identifier(target.restorePoint)) blockers.push('restore');
		else restorePoint = target.restorePoint;

		const installed = identifiers(target.dependencies);
		const required = sample.dependencies;
		// The synthetic matrix covers native COM, managed COM and VSTO 4 on .NET Framework 4.8.
		const runtimeReady = (id: string) => required.includes(id) && installed?.includes(id);
		const vstoApi = hooks.some(name => name.startsWith('ThisAddIn.') || name.startsWith('VSTO.'));
		const compatible = sample.kind === 'vsto'
			? runtimeReady('vsto-4') && runtimeReady('netfx-4.8')
			: !vstoApi && !required.includes('vsto-4') && (runtimeReady('native-com') || runtimeReady('netfx-4.8'));
		if (!compatible) blockers.push('runtime');
		for (const id of required) {
			if (!installed?.includes(id)) missingDependencies.push(id);
		}
		if (missingDependencies.length) blockers.push('dependency');
	}

	const diagnostics = [...blockers];
	if (nativeOnly.length) diagnostics.push('nativeOnly');
	diagnostics.push('unverified');
	return Object.freeze({
		sample, environment: target.environment,
		status: blockers.length ? 'inventory-only' : 'isolated-trial-candidate',
		loadAllowed: false, executionAllowed: false, originalCompatibility: 'unverified',
		webEquivalents: Object.freeze(webEquivalents), nativeOnly: Object.freeze(nativeOnly),
		unknownHooks: Object.freeze(unknownHooks), missingDependencies: Object.freeze(missingDependencies),
		blockers: Object.freeze(blockers), diagnostics: Object.freeze(diagnostics),
		restorePoint: blockers.length ? null : restorePoint
	} as const);
}

export type ComVstoInspection = ReturnType<typeof inspectComVsto>;

/** Record the proposed disposition and cleanup obligation. Never assert that cleanup ran. */
export function recordComVstoExit(
	inspection: ComVstoInspection, decision: 'retain-inactive' | 'retire' | 'review-web-replacement', decisionId: string
) {
	const canReview = inspection.webEquivalents.length > 0 && inspection.blockers.every(code => code === 'webHost');
	if (!identifier(decisionId) || !inspection.sample ||
		(decision !== 'retain-inactive' && decision !== 'retire' && !(decision === 'review-web-replacement' && canReview))) {
		throw new TypeError('Invalid COM/VSTO exit decision');
	}
	return Object.freeze({
		inspection, decisionId, decision, originalPolicy: 'keep-inactive',
		restoration: inspection.restorePoint ? 'restore-isolated-baseline-and-verify' : 'no-trial',
		productionOffice: 'leave-unchanged'
	} as const);
}
