import { SvelteMap } from 'svelte/reactivity';
import {
	diagnoseRuleHealth,
	type RuleHealthRule,
	type RuleHealthScope,
	type RuleHealthSnapshot
} from '$lib/rules/ruleHealthDiagnostics';

export interface InboxRule extends RuleHealthRule {
	readonly name: string;
	/** One classification per destination. Silent means no notice to the mailbox owner. */
	readonly forwards: readonly Readonly<{ external: boolean; silent: boolean }>[];
}

export interface InboxRuleSnapshot extends RuleHealthSnapshot {
	readonly rules: readonly InboxRule[];
}

export type FindingKind = 'conflicting' | 'looping' | 'shadowed' | 'silent-external-forward';

interface Finding {
	readonly kind: FindingKind;
	readonly ruleId: number;
	readonly relatedRuleIds: readonly number[];
}

function sameScope(a: RuleHealthScope, b: RuleHealthScope): boolean {
	return a?.tenantId === b.tenantId && a.userId === b.userId && a.mailboxId === b.mailboxId;
}

function validRule(rule: InboxRule, viewer: RuleHealthScope): boolean {
	if (!rule || !sameScope(rule.scope, viewer) ||
		!Array.isArray(rule.matchClasses) || !Array.isArray(rule.forwards)) return false;
	for (const key of rule.matchClasses) {
		if (typeof key !== 'string') return false;
	}
	for (const forward of rule.forwards) {
		if (typeof forward?.external !== 'boolean' || typeof forward.silent !== 'boolean') return false;
	}
	return Number.isSafeInteger(rule.id) && rule.id > 0 &&
		Number.isSafeInteger(rule.priority) && typeof rule.enabled === 'boolean' &&
		typeof rule.stopProcessing === 'boolean' && typeof rule.name === 'string' &&
		(rule.locationKey === undefined || typeof rule.locationKey === 'string') &&
		(rule.reentersRuleId === undefined || (Number.isSafeInteger(rule.reentersRuleId) && rule.reentersRuleId > 0));
}

/**
 * Preview only. The parent supplies the active scope independently of the snapshot.
 * A missing or ambiguous review must never look like a clean result.
 */
export function reviewInboxRules(viewer: RuleHealthScope | null, snapshot: InboxRuleSnapshot | null) {
	if (!viewer || snapshot?.diagnosticsEnabled !== true || !sameScope(snapshot.scope, viewer) ||
		![viewer.tenantId, viewer.userId, viewer.mailboxId, snapshot.revision].every(value =>
			typeof value === 'string' && value.trim()) || !Array.isArray(snapshot.rules)) return null;

	const rules: readonly InboxRule[] = snapshot.rules;
	const entries: [number, string][] = [];
	const findings: Finding[] = [];
	let enabled = 0;
	for (const rule of rules) {
		if (!validRule(rule, viewer)) return null;
		entries.push([rule.id, rule.name.trim()]);
		if (!rule.enabled) continue;
		enabled++;

		// Check the configuration even when an earlier stop currently hides this rule.
		// External and silent must describe the same forward, never two different ones.
		if (rule.forwards.some(forward => forward.external === true && forward.silent === true)) {
			findings.push({ kind: 'silent-external-forward', ruleId: rule.id, relatedRuleIds: [] });
		}
	}

	const names = new SvelteMap(entries);
	if (names.size !== rules.length) return null;
	const incomplete = rules.some(rule => rule.enabled && (
		!rule.matchClasses.length || rule.matchClasses.some(key => !key.trim()) ||
		(rule.reentersRuleId !== undefined && !names.has(rule.reentersRuleId))
	));

	for (const { kind, ruleId, relatedRuleIds } of diagnoseRuleHealth(snapshot)) {
		if (kind === 'conflicting' || kind === 'looping' || kind === 'shadowed') {
			findings.push({ kind, ruleId, relatedRuleIds });
		}
	}
	return { enabled, incomplete, findings, names };
}
