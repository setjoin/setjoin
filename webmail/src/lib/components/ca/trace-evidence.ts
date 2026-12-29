// Shared normalisation for conditional-access sign-in evidence.
//
// The service emits evaluated rows as
//   { policy_id, name, priority, scope, outcome, first_failed? }
// while the legacy UI fixture used { policy_name, scope_type, first_failed_key }.
// Why and simulate both consume this module so their wire mapping cannot drift
// apart again. This is display-only normalisation: it never decides a policy.
import { SvelteSet } from 'svelte/reactivity';
import type { TraceRow } from './PolicyTraceRow.svelte';
import { OUTCOME_LEGEND } from '../admin/signin-trace';

export type DecisionTone = 'neutral' | 'success' | 'warning' | 'danger' | 'info';

export type WouldOutcome = 'would_block' | 'would_step_up' | 'would_notify';
export type WouldDecision = 'block' | 'step_up' | 'notify';

export interface ReportOnlyFinding {
	/** First `would_*` outcome in evaluated order — the same row evaluate() picks for would_decision. */
	outcome: WouldOutcome;
	/** Decision verb behind the would_* outcome. */
	decision: WouldDecision;
	policyId: number;
	policyName: string;
}

export interface SimulateEvidence {
	/** The service's matched_policy: null means no policy matched (default allow). */
	matchedPolicyId: number | null;
	/** Service decision verbatim: allow | block | step_up | notify | applied. */
	decision: string;
	/** Ordered evaluated rows, normalised for PolicyTraceRow. */
	trace: TraceRow[];
	/** Matched policy's name from its evaluated row, when present. */
	matchedPolicyName?: string;
	/** False when a matched policy has no corresponding evaluated row. */
	matchedPolicyFound: boolean;
	/**
	 * When no enforced policy matched, the first report-only `would_*` row. The
	 * simulate response omits report_only/would_decision, so the client derives
	 * it from evaluated exactly as evaluate() selects would_decision.
	 */
	reportOnly: ReportOnlyFinding | null;
}

export function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Positive, safely representable integer or undefined. */
export function safePositiveInt(value: unknown): number | undefined {
	return typeof value === 'number' && Number.isSafeInteger(value) && value > 0
		? value
		: undefined;
}

/**
 * The server reports one `first_failed` string: either a condition key such as
 * `country_in` or a scope gate such as `scope:user`. PolicyTraceRow wants an
 * i18n-safe condition key plus optional raw detail, so split the scope prefix
 * instead of constructing a nonexistent `trace.condition.scope:user` key.
 */
export function mapFirstFailed(
	raw: string
): Pick<TraceRow, 'first_failed_key' | 'first_failed_detail'> {
	const value = raw.trim();
	if (!value) return {};
	if (value.startsWith('scope:')) {
		const detail = value.slice('scope:'.length);
		return detail
			? { first_failed_key: 'scope', first_failed_detail: detail }
			: { first_failed_key: 'scope' };
	}
	return { first_failed_key: value };
}

/**
 * Normalise service `evaluated` rows (and the older UI fixture shape) into
 * PolicyTraceRow rows. Invalid entries are ignored rather than rendered as
 * authoritative evidence. Order is preserved exactly as the service returned it.
 *
 * `matched` follows the authoritative matched_policy_id when present. Without
 * one, explicit legacy flags win; otherwise highlight the applied row, falling
 * back to the first would_* row only when no policy was enforced.
 */
export function readTraceRows(raw: unknown, matchedPolicyId?: number | null): TraceRow[] {
	if (!Array.isArray(raw)) return [];
	const rows: TraceRow[] = [];
	const matchedId = typeof matchedPolicyId === 'number' ? matchedPolicyId : null;
	for (const item of raw) {
		if (!isRecord(item)) continue;
		const policyId = safePositiveInt(item.policy_id);
		const priority = item.priority;
		const name = typeof item.name === 'string' ? item.name : item.policy_name;
		const outcome = item.outcome;
		if (policyId === undefined) continue;
		if (typeof priority !== 'number' || !Number.isSafeInteger(priority)) continue;
		if (typeof name !== 'string' || typeof outcome !== 'string' || !outcome.trim()) continue;

		const row: TraceRow = {
			policy_id: policyId,
			priority,
			policy_name: name,
			outcome
		};
		const scope = item.scope ?? item.scope_type;
		if (typeof scope === 'string' && scope) row.scope_type = scope;

		if (matchedId !== null) {
			row.matched = policyId === matchedId;
		} else if (typeof item.matched === 'boolean') {
			row.matched = item.matched;
		}

		if (typeof item.first_failed === 'string' && item.first_failed.trim()) {
			Object.assign(row, mapFirstFailed(item.first_failed));
		} else {
			if (typeof item.first_failed_key === 'string' && item.first_failed_key.trim()) {
				row.first_failed_key = item.first_failed_key;
			}
			if (typeof item.first_failed_detail === 'string') {
				row.first_failed_detail = item.first_failed_detail;
			}
		}
		rows.push(row);
	}
	if (matchedId === null && !rows.some((row) => row.matched === true)) {
		const deciding = rows.find((row) => row.outcome === 'applied') ??
			rows.find((row) => row.outcome.startsWith('would_'));
		if (deciding && deciding.matched === undefined) deciding.matched = true;
	}
	return rows;
}

const DECISION_KEYS: Record<string, string> = {
	allow: 'admin.conditional_access.decision.allow',
	block: 'admin.conditional_access.decision.block',
	step_up: 'admin.conditional_access.decision.step_up',
	notify: 'admin.conditional_access.decision.notify',
	applied: 'ca.outcome.applied'
};

/** i18n key for a known decision, or null so callers preserve the raw value. */
export function decisionKey(decision: string): string | null {
	return Object.hasOwn(DECISION_KEYS, decision) ? DECISION_KEYS[decision] : null;
}

export function decisionTone(decision: string): DecisionTone {
	switch (decision) {
		case 'block':
			return 'danger';
		case 'step_up':
			return 'warning';
		case 'notify':
			return 'info';
		case 'allow':
		case 'applied':
			return 'success';
		default:
			return 'neutral';
	}
}

const WOULD_OUTCOMES = {
	block: 'would_block',
	step_up: 'would_step_up',
	notify: 'would_notify'
} as const;

const WOULD_DECISIONS: Record<WouldOutcome, WouldDecision> = {
	would_block: 'block',
	would_step_up: 'step_up',
	would_notify: 'notify'
};

/** Map report-only would_decision (block/step_up/notify or would_*) to the chip vocabulary. */
export function reportOnlyOutcome(value: unknown): string | undefined {
	if (typeof value !== 'string' || !value) return undefined;
	const key = value.startsWith('would_') ? value.slice('would_'.length) : value;
	return Object.hasOwn(WOULD_OUTCOMES, key)
		? WOULD_OUTCOMES[key as keyof typeof WOULD_OUTCOMES]
		: undefined;
}

/**
 * Mirror evaluate(): the service derives report_only/would_decision from the
 * FIRST evaluated row whose outcome starts with `would_`. A leading
 * `would_allow` therefore means would_decision="allow" and yields no finding,
 * even if a later row says would_block.
 */
export function readReportOnlyFinding(trace: TraceRow[]): ReportOnlyFinding | null {
	const first = trace.find((row) => row.outcome.startsWith('would_'));
	if (!first) return null;
	const decision = WOULD_DECISIONS[first.outcome as WouldOutcome];
	if (!decision) return null;
	return {
		outcome: first.outcome as WouldOutcome,
		decision,
		policyId: first.policy_id,
		policyName: first.policy_name
	};
}

export function isTraceOutcome(value: string): boolean {
	return OUTCOME_LEGEND.some((o) => o.outcome === value);
}

/** Legacy fixtures called the record outcome blocked/allowed; map only those verbs. */
export function mapLegacyOutcome(outcome: string): string {
	if (outcome === 'blocked') return 'block';
	if (outcome === 'allowed') return 'allow';
	return outcome;
}

/**
 * Parse POST /admin/conditional-access/simulate's real body:
 *   { matched_policy: number|null, decision: string, grants?: unknown[], evaluated: [...] }
 * Returns null when required evidence (matched_policy, decision, evaluated) is absent,
 * malformed, or contradictory (null matched_policy must be "applied"; a matched
 * policy is never "applied") so callers can show a distinct "incomplete" state,
 * never no-match.
 */
export function readSimulateEvidence(value: unknown): SimulateEvidence | null {
	if (!isRecord(value)) return null;
	if (!Object.hasOwn(value, 'matched_policy')) return null;
	const rawMatched = value.matched_policy;
	let matchedPolicyId: number | null;
	if (rawMatched === null) {
		matchedPolicyId = null;
	} else {
		const id = safePositiveInt(rawMatched);
		if (id === undefined) return null;
		matchedPolicyId = id;
	}
	if (typeof value.decision !== 'string' || !value.decision || value.decision !== value.decision.trim()) return null;
	if (!Array.isArray(value.evaluated)) return null;
	// Contract: simulate_json emits "applied" when matched_policy is null and
	// the enforced decision otherwise. Contradictory evidence is incomplete,
	// never silently reported as a no-match or a matched decision.
	if (matchedPolicyId === null ? value.decision !== 'applied' : value.decision === 'applied') return null;
	if (value.decision.startsWith('would_') || value.decision === 'skipped' || value.decision === 'excluded') return null;
	// The display parser drops malformed flags and failure fields before inferring a match.
	for (const row of value.evaluated) {
		if (!isRecord(row)) return null;
		if (row.matched != null) {
			if (typeof row.matched !== 'boolean') return null;
			if (matchedPolicyId !== null && row.matched !== (row.policy_id === matchedPolicyId)) return null;
		}
		for (const field of [row.first_failed, row.first_failed_key, row.first_failed_detail]) {
			if (field != null && typeof field !== 'string') return null;
		}
	}
	const trace = readTraceRows(value.evaluated, matchedPolicyId);
	// Dropping a row can change the first would_* decision or fabricate an empty trace.
	if (trace.length !== value.evaluated.length) return null;
	if (trace.some((row) => row.outcome !== row.outcome.trim())) return null;
	if (trace.some((row) => row.outcome === 'applied'
		? row.policy_id !== matchedPolicyId
		: Object.hasOwn(DECISION_KEYS, mapLegacyOutcome(row.outcome)))) return null;
	if (trace.some((row) => (row.first_failed_key || row.first_failed_detail?.trim()) &&
		(row.policy_id === matchedPolicyId || row.outcome.startsWith('would_')))) return null;
	if (new SvelteSet(trace.map((row) => row.policy_id)).size !== trace.length) return null;
	if (matchedPolicyId === null) {
		const deciding = trace.find((row) => row.outcome.startsWith('would_'));
		if (deciding && deciding.outcome !== 'would_allow' && !Object.hasOwn(WOULD_DECISIONS, deciding.outcome)) return null;
		if (deciding?.matched === false) return null;
		if (trace.some((row) => row.matched && row !== deciding)) return null;
	}
	const matchedRow = trace.find((row) => row.policy_id === matchedPolicyId);
	if (matchedRow && (matchedRow.outcome === 'skipped' || matchedRow.outcome === 'excluded' ||
		matchedRow.outcome.startsWith('would_'))) return null;
	return {
		matchedPolicyId,
		decision: value.decision,
		trace,
		matchedPolicyName: matchedRow?.policy_name,
		matchedPolicyFound: matchedRow !== undefined,
		reportOnly: matchedPolicyId === null ? readReportOnlyFinding(trace) : null
	};
}
