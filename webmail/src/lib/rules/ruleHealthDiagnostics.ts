// Stage 0 only. Inputs describe synthetic personal delivery in one mailbox.
export interface RuleHealthScope {
	readonly tenantId: string;
	readonly userId: string;
	readonly mailboxId: string;
}

export interface RuleHealthRule {
	readonly scope: RuleHealthScope;
	readonly id: number;
	readonly enabled: boolean;
	readonly priority: number;
	readonly stopProcessing: boolean;
	/** Exhaustive, disjoint message classes matched in the fixture. Empty means unknown. */
	readonly matchClasses: readonly string[];
	/** Canonical final location, including archive. Omit for unrelated actions. */
	readonly locationKey?: string;
	/** Explicit synthetic forwarding transition on a new delivery. */
	readonly reentersRuleId?: number;
	/** Complete history since the last enable, in whole days. */
	readonly history?: Readonly<{ enabledDays: number; matches: number }>;
	/** Matched applications and deduplicated rescues over the same recent window. */
	readonly attribution?: Readonly<{ matches: number; rescues: number }>;
}

const recommendations = {
	'high-regret': ['narrow', 'exclude'],
	dead: ['disable', 'delete'],
	shadowed: ['reorder', 'merge'],
	conflicting: ['reorder', 'merge'],
	looping: ['narrow', 'disable']
} as const;

type Kind = keyof typeof recommendations;
type Cleanup = (typeof recommendations)[Kind][number];

export interface RuleHealthDismissal {
	readonly scope: RuleHealthScope;
	readonly ruleId: number;
	readonly kind: Kind;
}

export interface RuleHealthSnapshot {
	readonly diagnosticsEnabled?: boolean;
	readonly scope: RuleHealthScope;
	/** Change when the reviewed rule set or evidence changes. */
	readonly revision: string;
	readonly rules: readonly RuleHealthRule[];
	readonly dismissals?: readonly RuleHealthDismissal[];
}

export interface RuleHealthFinding extends RuleHealthDismissal {
	readonly revision: string;
	readonly relatedRuleIds: readonly number[];
	readonly recommendations: readonly Cleanup[];
}

function sameScope(a: RuleHealthScope, b: RuleHealthScope): boolean {
	return a.tenantId === b.tenantId && a.userId === b.userId && a.mailboxId === b.mailboxId;
}

function isCount(value: number): boolean {
	return Number.isSafeInteger(value) && value >= 0;
}

// Each rule has at most one synthetic transition. Only the repeated suffix of
// a walk forms a cycle. A rule leading into a loop is not itself looping.
function cycleMembers(next: ReadonlyMap<number, number>): ReadonlySet<number> {
	const visited = new Set<number>();
	const members = new Set<number>();
	for (const start of next.keys()) {
		const path = new Set<number>();
		let id: number | undefined = start;
		while (id !== undefined && !visited.has(id)) {
			visited.add(id);
			path.add(id);
			id = next.get(id);
		}
		while (id !== undefined && path.delete(id)) {
			members.add(id);
			id = next.get(id);
		}
	}
	return members;
}

/** Pure, opt-in preview. No message matching, storage or rule writes. */
export function diagnoseRuleHealth(snapshot: RuleHealthSnapshot): readonly RuleHealthFinding[] {
	const { tenantId, userId, mailboxId } = snapshot.scope;
	const { revision } = snapshot;
	if (snapshot.diagnosticsEnabled !== true || !revision.trim() ||
		!tenantId.trim() || !userId.trim() || !mailboxId.trim()) return Object.freeze([]);

	const scope = Object.freeze({ tenantId, userId, mailboxId });
	const rules = snapshot.rules.filter(rule => sameScope(scope, rule.scope));
	const ids = new Set<number>();
	for (const rule of rules) {
		if (!Number.isSafeInteger(rule.id) || rule.id <= 0 || ids.has(rule.id) ||
			!Number.isSafeInteger(rule.priority)) return Object.freeze([]);
		ids.add(rule.id);
	}
	rules.sort((a, b) => a.priority - b.priority || a.id - b.id);

	const findings: RuleHealthFinding[] = [];
	function report(ruleId: number, kind: Kind, related: Iterable<number> = []): void {
		if (snapshot.dismissals?.some(d => sameScope(scope, d.scope) &&
			d.ruleId === ruleId && d.kind === kind)) return;
		findings.push(Object.freeze({
			scope, revision, ruleId, kind,
			relatedRuleIds: Object.freeze([...related].sort((a, b) => a - b)),
			recommendations: Object.freeze([...recommendations[kind]])
		}));
	}

	const stoppedBy = new Map<string, number>();
	const locations = new Map<string, { readonly key: string; readonly ruleId: number }>();
	const next = new Map<number, number>();
	for (const rule of rules) {
		if (!rule.enabled) continue;
		const { id, history, attribution } = rule;
		if (attribution && isCount(attribution.matches) && isCount(attribution.rescues) &&
			attribution.rescues >= 3 && attribution.rescues <= attribution.matches &&
			attribution.rescues / attribution.matches >= 0.1) {
			report(id, 'high-regret');
		}
		// Seven-day attribution alone cannot establish 60 days of inactivity.
		if (history && isCount(history.enabledDays) && history.enabledDays >= 60 &&
			history.matches === 0 && (!attribution ||
				(attribution.matches === 0 && attribution.rescues === 0))) {
			report(id, 'dead');
		}

		const classes = new Set(rule.matchClasses);
		if (!classes.size || rule.matchClasses.some(key => !key.trim())) continue;
		const blockers = new Set<number>();
		const conflicts = new Set<number>();
		let reachable = false;
		for (const key of classes) {
			const blocker = stoppedBy.get(key);
			if (blocker !== undefined) {
				blockers.add(blocker);
				continue;
			}
			reachable = true;
			if (rule.locationKey?.trim()) {
				const previous = locations.get(key);
				if (previous && previous.key !== rule.locationKey) conflicts.add(previous.ruleId);
				locations.set(key, { key: rule.locationKey, ruleId: id });
			}
			if (rule.stopProcessing) stoppedBy.set(key, id);
		}
		if (!reachable) {
			report(id, 'shadowed', blockers);
			continue;
		}
		if (conflicts.size) report(id, 'conflicting', conflicts);
		if (rule.reentersRuleId !== undefined) next.set(id, rule.reentersRuleId);
	}
	for (const id of cycleMembers(next)) {
		const target = next.get(id);
		if (target !== undefined) report(id, 'looping', [target]);
	}
	return Object.freeze(findings);
}

export type RuleHealthIntent =
	| Readonly<{ action: 'dismiss'; dismissal: RuleHealthDismissal }>
	| Readonly<{ action: Cleanup; finding: RuleHealthFinding }>;

/** Recheck the selected recommendation. Even a confirmed intent performs no I/O. */
export function confirmRuleHealthAction(
	snapshot: RuleHealthSnapshot,
	selection: Readonly<{ finding: RuleHealthFinding; action: Cleanup | 'dismiss'; confirmed: boolean }>
): RuleHealthIntent | null {
	const { finding, action, confirmed } = selection;
	if (confirmed !== true || !sameScope(snapshot.scope, finding.scope) ||
		snapshot.revision !== finding.revision) return null;
	const current = diagnoseRuleHealth(snapshot).find(item =>
		item.ruleId === finding.ruleId && item.kind === finding.kind);
	if (!current || current.relatedRuleIds.length !== finding.relatedRuleIds.length ||
		current.relatedRuleIds.some((id, index) => id !== finding.relatedRuleIds[index])) return null;
	if (action === 'dismiss') {
		const { scope, ruleId, kind } = current;
		return Object.freeze({ action, dismissal: Object.freeze({ scope, ruleId, kind }) });
	}
	if (!current.recommendations.includes(action)) return null;
	return Object.freeze({ action, finding: current });
}
