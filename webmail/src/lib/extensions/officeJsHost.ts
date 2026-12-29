import { SvelteSet } from 'svelte/reactivity';

const hosts = ['Word', 'Excel', 'PowerPoint', 'Outlook'] as const;
type OfficeHost = (typeof hosts)[number];
const lists = ['commands', 'taskPanes', 'permissions', 'lifecycleHooks'] as const;

/** Requirement versions are minima in a manifest and maxima in a host profile. */
export interface OfficeJsCapabilities {
	readonly requirements: Readonly<Record<string, string>>;
	readonly commands: readonly string[];
	readonly taskPanes: readonly string[];
	readonly permissions: readonly string[];
	readonly lifecycleHooks: readonly string[];
}

export interface OfficeJsManifest extends OfficeJsCapabilities {
	readonly kind: 'office-js';
	readonly id: string;
	readonly source: string;
	readonly version: string;
	readonly host: OfficeHost;
	readonly minHostVersion: string;
}

/** Only the trusted host supplies the active build and its verified profiles. */
export interface OfficeJsTarget {
	readonly host: OfficeHost;
	readonly version: string;
	readonly matrix: Partial<Record<OfficeHost, Readonly<Record<string, OfficeJsCapabilities>>>>;
}

function record(value: unknown): Record<string, unknown> {
	if (!value || typeof value !== 'object' || Array.isArray(value) ||
		(Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null)) {
		throw new TypeError('Expected an Office.js record');
	}
	return value as Record<string, unknown>;
}

function identifier(value: unknown): string {
	if (typeof value !== 'string' || !/^[a-zA-Z0-9_][a-zA-Z0-9_.:-]*$/.test(value)) {
		throw new TypeError('Invalid Office.js identifier');
	}
	return value;
}

function identifiers(value: unknown): readonly string[] {
	if (!Array.isArray(value)) throw new TypeError('Expected an Office.js list');
	const count = value.length;
	if (!Number.isSafeInteger(count) || count < 0) throw new TypeError('Invalid Office.js list length');
	const ids: string[] = [];
	for (let i = 0; i < count; i++) ids.push(identifier(Object.getOwnPropertyDescriptor(value, i)?.value));
	if (new SvelteSet(ids).size !== ids.length) throw new TypeError('Duplicate Office.js identifier');
	return Object.freeze(ids);
}

function version(value: unknown): string {
	if (typeof value !== 'string' || !/^\d{1,9}(?:\.\d{1,9}){0,3}$/.test(value)) {
		throw new TypeError('Invalid Office.js version');
	}
	return value;
}

function meets(actual: string, minimum: string): boolean {
	const a = actual.split('.').map(Number);
	const b = minimum.split('.').map(Number);
	for (let i = 0; i < 4; i++) {
		const delta = (a[i] ?? 0) - (b[i] ?? 0);
		if (delta !== 0) return delta > 0;
	}
	return true;
}

function capabilities(data: Record<string, unknown>): OfficeJsCapabilities {
	const sets = Object.entries(record(data.requirements));
	return {
		requirements: Object.freeze(Object.fromEntries(sets.map(([name, v]) => [identifier(name), version(v)]))),
		commands: identifiers(data.commands),
		taskPanes: identifiers(data.taskPanes),
		permissions: identifiers(data.permissions),
		lifecycleHooks: identifiers(data.lifecycleHooks)
	};
}

export function parseOfficeJsManifest(input: unknown): OfficeJsManifest {
	const data = record(input);
	const fields = ['kind', 'id', 'source', 'version', 'host', 'minHostVersion', 'requirements', ...lists];
	if (Object.keys(data).length !== fields.length || !fields.every(key => Object.hasOwn(data, key)) ||
		data.kind !== 'office-js') {
		throw new TypeError('Expected an original Office.js manifest');
	}
	const host = hosts.find(name => name === data.host);
	if (!host) throw new TypeError('Invalid Office.js host');
	const source = data.source;
	if (typeof source !== 'string' || !/^https:\/\/[^/]/i.test(source) || /[\s\\\p{Cc}\p{Cf}]/u.test(source)) {
		throw new TypeError('Expected an HTTPS add-in source');
	}
	const url = new URL(source);
	if (url.username || url.password) throw new TypeError('Unexpected add-in source credentials');
	return Object.freeze({
		kind: 'office-js',
		id: identifier(data.id),
		source,
		version: version(data.version),
		host,
		minHostVersion: version(data.minHostVersion),
		...capabilities(data)
	} as const);
}

const labels = {
	host: { en: 'Unsupported host', zh: '不支持的宿主应用', de: 'Nicht unterstützte Hostanwendung' },
	hostVersion: { en: 'Host version too old', zh: '宿主版本过低', de: 'Hostversion zu alt' },
	unverifiedVersion: { en: 'Unverified host version', zh: '未经验证的宿主版本', de: 'Ungeprüfte Hostversion' },
	requirement: { en: 'Missing requirement set', zh: '缺少 API 要求集', de: 'Fehlender Anforderungssatz' },
	requirementVersion: { en: 'Requirement set too old', zh: 'API 要求集版本过低', de: 'Anforderungssatz zu alt' },
	commands: { en: 'Unsupported command', zh: '不支持的命令', de: 'Nicht unterstützter Befehl' },
	taskPanes: { en: 'Unsupported task pane', zh: '不支持的任务窗格', de: 'Nicht unterstützter Aufgabenbereich' },
	permissions: { en: 'Unsupported permission', zh: '不支持的权限', de: 'Nicht unterstützte Berechtigung' },
	lifecycleHooks: { en: 'Unsupported lifecycle hook', zh: '不支持的生命周期钩子', de: 'Nicht unterstütztes Lebenszyklusereignis' }
} as const;

export interface OfficeJsDiagnostic {
	readonly code: keyof typeof labels;
	readonly name: string;
	readonly required?: string;
	readonly available?: string;
}

export function officeJsReasonLabel(code: OfficeJsDiagnostic['code'], locale: 'en' | 'zh' | 'de'): string {
	return labels[code][locale];
}

export interface OfficeJsInspection {
	readonly manifest: OfficeJsManifest;
	readonly status: 'supported' | 'partial' | 'unsupported';
	readonly missing: readonly OfficeJsDiagnostic[];
}

export function inspectOfficeJsManifest(input: unknown, target: OfficeJsTarget): OfficeJsInspection {
	const manifest = parseOfficeJsManifest(input);
	const { host, matrix } = target;
	const build = version(target.version);
	const builds = Object.hasOwn(matrix, host) ? matrix[host] : undefined;
	const profile = builds && Object.hasOwn(builds, build) ? builds[build] : undefined;
	const missing: OfficeJsDiagnostic[] = [];
	let matched = 0;
	if (manifest.host !== host) {
		missing.push({ code: 'host', name: manifest.host, available: host });
	} else if (!meets(build, manifest.minHostVersion)) {
		missing.push({ code: 'hostVersion', name: host, required: manifest.minHostVersion, available: build });
	} else if (!profile) {
		missing.push({ code: 'unverifiedVersion', name: host, available: build });
	} else {
		const supported = capabilities(record(profile));
		for (const [name, required] of Object.entries(manifest.requirements)) {
			const available = supported.requirements[name];
			if (!Object.hasOwn(supported.requirements, name)) {
				missing.push({ code: 'requirement', name, required });
			} else if (!meets(available, required)) {
				missing.push({ code: 'requirementVersion', name, required, available });
			} else {
				matched++;
			}
		}
		for (const code of lists) {
			for (const name of manifest[code]) {
				if (supported[code].includes(name)) matched++;
				else missing.push({ code, name });
			}
		}
	}
	const status: OfficeJsInspection['status'] = !missing.length ? 'supported' : matched ? 'partial' : 'unsupported';
	return Object.freeze({ manifest, status, missing: Object.freeze(missing) });
}

export interface OfficeJsIdentity {
	readonly tenantId: string;
	readonly accountId: string;
}

export interface OfficeJsSession {
	open(identity: OfficeJsIdentity, kind: 'commands' | 'taskPanes', id: string):
		{ signal: AbortSignal; close(): void } | null;
	dispatch(identity: OfficeJsIdentity, hook: string, deliver: (signal: AbortSignal) => void): boolean;
}

/** Trusted shell only. A session is valid for exactly one approval. */
export function createOfficeJsHost(input: unknown, target: OfficeJsTarget, owner: OfficeJsIdentity) {
	const { tenantId, accountId } = owner;
	if (!tenantId.trim() || !accountId.trim()) throw new TypeError('Missing Office.js identity');
	let review: OfficeJsInspection | null = inspectOfficeJsManifest(input, target);
	const id = review.manifest.id;
	let installed = true;
	let active: AbortController | null = null;
	const entries = new SvelteSet<AbortController>();

	function shutdown() {
		const lifetime = active;
		// Invalidate pending approvals before any synchronous abort listener runs.
		review = null;
		active = null;
		const closing = [...entries];
		entries.clear();
		lifetime?.abort();
		for (const entry of closing) entry.abort();
	}

	function uninstall() {
		installed = false;
		shutdown();
	}

	function changeIdentity(identity: OfficeJsIdentity | null): boolean {
		if (!identity || identity.tenantId !== tenantId || identity.accountId !== accountId) uninstall();
		return installed;
	}

	function approve(
		identity: OfficeJsIdentity, inspected: OfficeJsInspection, grants: readonly string[]
	): OfficeJsSession | null {
		if (!changeIdentity(identity) || active || !review || review !== inspected ||
			review.status !== 'supported') return null;
		const { manifest } = review;
		if (!Array.isArray(grants) || grants.length !== manifest.permissions.length) return null;
		const granted: unknown[] = manifest.permissions.map((_, i) => Object.getOwnPropertyDescriptor(grants, i)?.value);
		if (!manifest.permissions.every(permission => granted.includes(permission)) ||
			review !== inspected || active) return null;

		const lifetime = new AbortController();
		active = lifetime;
		const authorized = (who: OfficeJsIdentity) =>
			active === lifetime && changeIdentity(who) && !lifetime.signal.aborted;
		return {
			open(who, kind, name) {
				if (!authorized(who) || (kind !== 'commands' && kind !== 'taskPanes') ||
					!manifest[kind].includes(name)) return null;
				const entry = new AbortController();
				entries.add(entry);
				return {
					signal: entry.signal,
					close() {
						entries.delete(entry);
						entry.abort();
					}
				};
			},
			dispatch(who, hook, deliver) {
				if (!authorized(who) || !manifest.lifecycleHooks.includes(hook)) return false;
				deliver(lifetime.signal);
				return true;
			}
		};
	}

	return {
		get review() { return review; },
		approve,
		changeIdentity,
		revokePermission(permission: string) {
			if (!review || !review.manifest.permissions.includes(permission)) return;
			const previous = review;
			shutdown();
			if (installed) review = Object.freeze({ ...previous });
		},
		replaceManifest(next: unknown) {
			if (!installed || !review) throw new Error('Office.js add-in unavailable');
			shutdown();
			if (!installed) throw new Error('Office.js add-in uninstalled');
			const replacement = inspectOfficeJsManifest(next, target);
			if (!installed) throw new Error('Office.js add-in uninstalled');
			if (replacement.manifest.id !== id) throw new TypeError('Office.js add-in ID changed');
			review = replacement;
			return review;
		},
		uninstall
	};
}
