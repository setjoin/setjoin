import type { RuleConditionGroup, RuleConditionNode, RuleConditionProgram, RuleReplayResult } from '$lib/api/rules';

export function groupOperator(node: RuleConditionGroup): string | null {
	const op = node.operator ?? 'AND';
	if (typeof op !== 'string') return null;
	const normalized = op.toUpperCase();
	return ['AND', 'OR', 'NOT'].includes(normalized) ? normalized : null;
}

// Check every branch, including ones the matcher could short-circuit. Whitespace
// inside a nonblank string (especially a regex) must reach the server unchanged.
export function completeOperands(program: RuleConditionProgram | null): boolean {
	function complete(node: RuleConditionNode, depth: number): boolean {
		if (!node || typeof node !== 'object') return false;
		if ('conditions' in node) {
			return depth <= 8 && groupOperator(node) !== null && Array.isArray(node.conditions)
				&& node.conditions.every(child => complete(child, depth + 1));
		}
		if (node.op === 'is_true') return true;
		return typeof node.value === 'string' ? node.value.trim().length > 0
			: typeof node.value === 'number' || typeof node.value === 'boolean';
	}
	return Array.isArray(program) ? program.every(node => complete(node, 1)) : !!program && complete(program, 1);
}

export function isException(node: RuleConditionNode): boolean {
	if (!node || typeof node !== 'object' || !('conditions' in node)
		|| node.operator !== 'NOT' || !Array.isArray(node.conditions)
		|| node.conditions.length !== 1 || Object.keys(node).length !== 2) return false;
	const leaf = node.conditions[0];
	return !!leaf && typeof leaf === 'object' && 'field' in leaf && leaf.field === 'protected'
		&& leaf.op === 'is_true' && Object.keys(leaf).length === 2;
}

// Generated types describe the wire format, but a partial response must
// never present a guessed match count or become part of the saved program.
export function validPreview(data: RuleReplayResult): boolean {
	if (!data) return false;
	const { totalScanned, matchCount, hurtCount, sampleMatches, hurtMatches, suggestedException } = data;
	const safeHeaders = (rows: RuleReplayResult['sampleMatches'], total: number) =>
		Array.isArray(rows) && rows.length <= Math.min(total, 25)
		&& rows.every(row => row && Number.isSafeInteger(row.messageId) && row.messageId > 0
			&& typeof row.receivedAt === 'string' && typeof row.fromAddr === 'string' && typeof row.subject === 'string')
		&& new Set(rows.map(row => row.receivedAt + '/' + row.messageId)).size === rows.length;
	return [totalScanned, matchCount, hurtCount].every(n => Number.isInteger(n) && n >= 0)
		&& totalScanned <= 1000 && totalScanned >= matchCount && matchCount >= hurtCount
		&& safeHeaders(sampleMatches, matchCount) && safeHeaders(hurtMatches, hurtCount)
		&& hurtMatches.every(row => Array.isArray(row.reasons) && row.reasons.length >= 1 && row.reasons.length <= 4
			&& row.reasons.every(reason => ['replied', 'marked', 'trusted', 'rescued'].includes(reason)))
		&& (hurtCount ? !!suggestedException && isException(suggestedException) : suggestedException === null);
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
