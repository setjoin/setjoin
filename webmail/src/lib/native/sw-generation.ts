import { isSensitivePath } from './sw-strategy';

export const SHELL_PROTOCOL_VERSION = 1 as const;
export { SHELL_MANIFEST_PATH } from './sw-strategy';
export const SHELL_CACHE_PREFIX = 'setjoin-shell-v1-';
export const SHELL_STATE_CACHE = 'setjoin-shell-state-v1';
export const SHELL_STATE_KEY = '/__setjoin/service-worker-generation-state-v1';

export interface CriticalShellMember {
	path: string;
	identityBytes: number;
	sha256: string;
}

export interface CriticalShellManifest {
	schemaVersion: 1;
	protocolVersion: 1;
	buildId: string;
	members: CriticalShellMember[];
}

export interface RetainedShellGeneration {
	buildId: string;
	members: string[];
	acknowledged: boolean;
}

export interface ShellGenerationState {
	protocolVersion: 1;
	currentBuildId: string | null;
	previousBuildId: string | null;
	candidateBuildId: string | null;
	candidateActivatedAtMs: number | null;
	failedBuildId: string | null;
	generations: Record<string, RetainedShellGeneration>;
}

export type ShellGenerationEvent =
	| { type: 'installed'; buildId: string; members: string[] }
	| { type: 'activated'; buildId: string; activatedAtMs: number }
	| { type: 'mounted'; buildId: string }
	| { type: 'failed'; buildId: string };

export function emptyShellGenerationState(): ShellGenerationState {
	return {
		protocolVersion: SHELL_PROTOCOL_VERSION,
		currentBuildId: null,
		previousBuildId: null,
		candidateBuildId: null,
		candidateActivatedAtMs: null,
		failedBuildId: null,
		generations: {},
	};
}

export function shellCacheName(buildId: string): string {
	return `${SHELL_CACHE_PREFIX}${buildId}`;
}

export function normalizePublicPath(input: string, origin = 'https://setjoin.invalid'): string | null {
	if (typeof input !== 'string' || !input.trim()) return null;
	try {
		const url = new URL(input, origin);
		if (url.origin !== new URL(origin).origin || url.username || url.password) return null;
		if (url.href.includes('?') || url.href.includes('#')) return null;
		// The stored pathname must still resolve to this origin when fetched.
		if (!url.pathname.startsWith('/') || url.pathname.startsWith('//')) return null;
		if (url.pathname.includes('\\') || url.pathname.split('/').includes('..')) return null;
		return url.pathname;
	} catch {
		return null;
	}
}

function isBuildId(id: unknown): id is string {
	return typeof id === 'string' && id.length > 0;
}

export function validateCriticalShellManifest(
	value: unknown,
	expectedBuildId: string,
	origin: string,
): CriticalShellManifest | null {
	if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
	const candidate = value as Partial<CriticalShellManifest>;
	if (
		candidate.schemaVersion !== 1 ||
		candidate.protocolVersion !== SHELL_PROTOCOL_VERSION ||
		!isBuildId(candidate.buildId) ||
		candidate.buildId !== expectedBuildId ||
		!Array.isArray(candidate.members) ||
		candidate.members.length === 0
	) return null;
	const seen = new Set<string>();
	const members: CriticalShellMember[] = [];
	for (const raw of candidate.members) {
		if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
		const member = raw as Partial<CriticalShellMember>;
		const path = typeof member.path === 'string' ? normalizePublicPath(member.path, origin) : null;
		if (
			!path ||
			isSensitivePath(path) ||
			seen.has(path) ||
			!Number.isSafeInteger(member.identityBytes) ||
			(member.identityBytes ?? -1) < 0 ||
			typeof member.sha256 !== 'string' ||
			!/^[a-f0-9]{64}$/.test(member.sha256)
		) return null;
		seen.add(path);
		members.push({ path, identityBytes: member.identityBytes!, sha256: member.sha256 });
	}
	return { schemaVersion: 1, protocolVersion: 1, buildId: expectedBuildId, members };
}

function retainedIds(state: ShellGenerationState): string[] {
	return [state.currentBuildId, state.previousBuildId, state.candidateBuildId].filter(isBuildId);
}

function hasMemberList(members: unknown): members is string[] {
	return Array.isArray(members) && members.length > 0 && members.every(path => typeof path === 'string' && path.startsWith('/'));
}

function hasPublicMembers(generation: RetainedShellGeneration): boolean {
	return generation.members.every(path => normalizePublicPath(path) === path && !isSensitivePath(path));
}

export function reduceShellGenerationState(
	input: ShellGenerationState,
	event: ShellGenerationEvent,
): ShellGenerationState {
	const state: ShellGenerationState = {
		...input,
		generations: Object.fromEntries(Object.entries(input.generations)
			.filter(([, generation]) => hasMemberList(generation?.members))
			.map(([id, generation]) => [id, { ...generation, members: [...generation.members] }])),
	};
	if (!isBuildId(event.buildId)) return state;
	if (event.type === 'installed') {
		if (state.candidateBuildId === event.buildId && state.candidateActivatedAtMs !== null) return state;
		if (!hasMemberList(event.members)) return state;
		const retained = state.generations[event.buildId];
		const members = [...event.members].sort().filter((path, index, sorted) => index === 0 || path !== sorted[index - 1]);
		if (retained?.acknowledged === true && (
			retained.buildId !== event.buildId || retained.members.length !== members.length ||
			retained.members.some((path, index) => path !== members[index])
		)) return state;
		state.candidateBuildId = event.buildId;
		state.candidateActivatedAtMs = null;
		state.failedBuildId = state.failedBuildId === event.buildId ? null : state.failedBuildId;
		state.generations = {
			...state.generations,
			[event.buildId]: {
				buildId: event.buildId,
				members,
				acknowledged: retained?.acknowledged === true,
			},
		};
	} else if (
		event.type === 'activated' &&
		state.candidateBuildId === event.buildId &&
		state.generations[event.buildId]?.buildId === event.buildId &&
		state.candidateActivatedAtMs === null &&
		Number.isFinite(event.activatedAtMs)
	) {
		state.candidateActivatedAtMs = event.activatedAtMs;
	} else if (
		event.type === 'mounted' &&
		state.candidateBuildId === event.buildId &&
		state.generations[event.buildId]?.buildId === event.buildId &&
		hasPublicMembers(state.generations[event.buildId]) &&
		Number.isFinite(state.candidateActivatedAtMs)
	) {
		state.previousBuildId = [state.currentBuildId, state.previousBuildId].find((id) => {
			if (!isBuildId(id) || id === event.buildId) return false;
			const generation = state.generations[id];
			return generation?.buildId === id && generation.acknowledged === true && hasPublicMembers(generation);
		}) ?? null;
		state.currentBuildId = event.buildId;
		state.candidateBuildId = null;
		state.candidateActivatedAtMs = null;
		state.failedBuildId = null;
		state.generations[event.buildId].acknowledged = true;
	} else if (event.type === 'failed' && state.candidateBuildId === event.buildId) {
		state.candidateBuildId = null;
		state.candidateActivatedAtMs = null;
		state.failedBuildId = event.buildId;
	}
	const keep = retainedIds(state);
	state.generations = Object.fromEntries(Object.entries(state.generations).filter(([id]) => keep.includes(id)));
	return state;
}

export function candidateExpired(state: ShellGenerationState, nowMs: number, timeoutMs: number): boolean {
	if (!state.candidateBuildId) return false;
	if (!Number.isFinite(nowMs) || !Number.isFinite(timeoutMs) || timeoutMs < 0) return true;
	const activatedAt = state.candidateActivatedAtMs;
	if (activatedAt === null || !Number.isFinite(activatedAt)) return true;
	const elapsed = nowMs - activatedAt;
	return elapsed < 0 || elapsed >= timeoutMs;
}

export function retainedMemberBuilds(state: ShellGenerationState, path: string): string[] {
	const normalized = normalizePublicPath(path);
	if (!normalized || normalized !== path || isSensitivePath(normalized)) return [];
	return [state.candidateBuildId, state.currentBuildId, state.previousBuildId]
		.filter(isBuildId)
		.filter((id, index, ids) => ids.indexOf(id) === index)
		.filter((id) => {
			const generation = state.generations[id];
			return generation?.buildId === id &&
				(id === state.candidateBuildId || generation.acknowledged === true) &&
				hasMemberList(generation.members) && generation.members.includes(normalized);
		});
}

export function retainedCacheNames(state: ShellGenerationState): Set<string> {
	return new Set([...retainedIds(state)].map(shellCacheName));
}
