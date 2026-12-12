import type { RuleConditionGroup, RuleConditionNode, RuleConditionProgram } from '$lib/api/rules';

export function isException(node: RuleConditionNode): boolean {
	if (!node || typeof node !== 'object' || !('conditions' in node)
		|| node.operator !== 'NOT' || !Array.isArray(node.conditions)
		|| node.conditions.length !== 1 || Object.keys(node).length !== 2) return false;
	const leaf = node.conditions[0];
	return !!leaf && typeof leaf === 'object' && 'field' in leaf && leaf.field === 'protected'
		&& leaf.op === 'is_true' && Object.keys(leaf).length === 2;
}

export function exceptionOf(program: RuleConditionProgram | null): RuleConditionGroup | null {
	const last = Array.isArray(program) ? program.at(-1) : null;
	return last && typeof last === 'object' && 'conditions' in last && isException(last) ? last : null;
}

function programEntries(node: RuleConditionNode, depth = 1): number {
	if (!node || typeof node !== 'object') return Infinity;
	if ('conditions' in node) {
		if (depth > 8 || !Array.isArray(node.conditions)) return Infinity;
		return 1 + node.conditions.reduce((sum, child) => sum + programEntries(child, depth + 1), 0);
	}
	return typeof node.field === 'string' && typeof node.op === 'string' ? 1 : Infinity;
}

export function fitsConditions(conditions: RuleConditionProgram): boolean {
	const nodes = Array.isArray(conditions) ? conditions : [conditions];
	return nodes.reduce((sum, node) => sum + programEntries(node), 0) <= 20
		&& new TextEncoder().encode(JSON.stringify(conditions)).length <= 16 * 1024;
}

// A root array means AND without adding group depth to the existing program.
export function withException(conditions: RuleConditionProgram, group: RuleConditionGroup): RuleConditionNode[] {
	const nodes = Array.isArray(conditions) ? conditions : [conditions];
	return exceptionOf(conditions) ? nodes : [...nodes, group];
}
