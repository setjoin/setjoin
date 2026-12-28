import type { AdminSwitch } from '$lib/admin/switches';

// Only the default-off workloads from the typed switch registry are editable here.
export const workloadKeys = [
	'feature.meet',
	'feature.meet_breakouts',
	'feature.meet_captions',
	'feature.meet_document_presentation',
	'feature.meet_local_recording',
	'feature.meet_recording',
	'feature.meet_semantic_recording',
	'feature.office_editing',
	'feature.office_local_open',
	'feature.office_managed_delivery',
	'feature.notes'
] as const;

type Sidecar = AdminSwitch['sidecars'][number]['name'];
export const services = [
	'LiveKit', 'Egress', 'Valkey', 'FunASR', 'Collabora', 'feature.drive'
] as const satisfies readonly (Sidecar | 'feature.drive')[];
export type WorkloadKey = (typeof workloadKeys)[number];
export type Service = (typeof services)[number];
export type Dependency = WorkloadKey | Service;

// Presence means enabled (workload) or assumed available (service). Nothing is
// inferred from the browser environment or persisted between page visits.
export type Preview = readonly Dependency[];
export const defaults: Preview = [];

export const requirements = {
	'feature.meet': ['LiveKit'],
	'feature.meet_breakouts': ['feature.meet'],
	'feature.meet_captions': ['feature.meet', 'FunASR'],
	'feature.meet_document_presentation': ['feature.meet', 'feature.drive'],
	'feature.meet_local_recording': ['feature.meet'],
	'feature.meet_recording': ['feature.meet', 'Egress', 'Valkey'],
	'feature.meet_semantic_recording': ['feature.meet', 'FunASR'],
	'feature.office_editing': ['Collabora'],
	'feature.office_local_open': ['Collabora'],
	'feature.office_managed_delivery': ['Collabora'],
	'feature.notes': []
} as const satisfies Record<WorkloadKey, readonly Dependency[]>;

type Graph = Readonly<Record<string, readonly string[]>>;
type Invalid = { ok: false; error: 'unknown' | 'cycle' | 'missingDefinition' };
type Inspection = Invalid | { ok: true; required: Dependency[]; missing: Dependency[] };
type Change = Invalid | { ok: false; error: 'missing' | 'confirmation' } | { ok: true; next: Preview };
export type WorkloadError = Extract<Change, { ok: false }>['error'];

function isWorkload(key: string): key is WorkloadKey {
	return workloadKeys.some(known => known === key);
}

function isService(key: string): key is Service {
	return services.some(known => known === key);
}

/** Visit even enabled ancestors. A checked parent alone cannot satisfy its children. */
export function inspectWorkload(active: Preview, key: string, graph: Graph = requirements): Inspection {
	if (!isWorkload(key) || Object.keys(graph).some(name => !isWorkload(name))
		|| active.some(name => !isWorkload(name) && !isService(name))) {
		return { ok: false, error: 'unknown' };
	}
	const visiting = new Set<WorkloadKey>();
	const required = new Set<Dependency>();

	function visit(name: string): Invalid | undefined {
		if (isService(name)) {
			required.add(name);
			return;
		}
		if (!isWorkload(name)) return { ok: false, error: 'unknown' };
		if (visiting.has(name)) return { ok: false, error: 'cycle' };
		if (required.has(name)) return;
		if (!Object.hasOwn(graph, name) || !Array.isArray(graph[name])) {
			return { ok: false, error: 'missingDefinition' };
		}
		visiting.add(name);
		for (const dependency of graph[name]) {
			const failure = visit(dependency);
			if (failure) return failure;
		}
		// A partial definition must not silently drop a hard prerequisite.
		if (requirements[name].some(dependency => !graph[name].includes(dependency))) {
			return { ok: false, error: 'missingDefinition' };
		}
		visiting.delete(name);
		if (name !== key) required.add(name);
	}

	const failure = visit(key);
	if (failure) return failure;
	const ordered = [...required];
	return { ok: true, required: ordered, missing: ordered.filter(name => !active.includes(name)) };
}

// Removing a prerequisite also turns off its dependents. Walk in reverse
// without validating the graph so even a cycle cannot block emergency disable.
function remove(active: Preview, key: Dependency, graph: Graph): Preview {
	const removed = new Set<Dependency>([key]);
	for (const prerequisite of removed) {
		for (const name of workloadKeys) {
			const deps = graph[name];
			if (Array.isArray(deps) && deps.includes(prerequisite)) removed.add(name);
		}
	}
	return active.filter(name => !removed.has(name));
}

export function setAvailability(active: Preview, service: Service, available: boolean): Preview {
	if (!isService(service)) return active;
	if (!available) return remove(active, service, requirements);
	return active.includes(service) ? active : [...active, service];
}

export function changeWorkload(
	active: Preview,
	change: { key: string; enabled: boolean; confirmed?: boolean },
	graph: Graph = requirements
): Change {
	const { key, enabled, confirmed } = change;
	if (!isWorkload(key)) return { ok: false, error: 'unknown' };
	if (!enabled) return { ok: true, next: remove(active, key, graph) };

	const check = inspectWorkload(active, key, graph);
	if (!check.ok) return check;
	if (check.missing.length) return { ok: false, error: 'missing' };
	if (confirmed !== true) return { ok: false, error: 'confirmation' };
	return { ok: true, next: active.includes(key) ? active : [...active, key] };
}
