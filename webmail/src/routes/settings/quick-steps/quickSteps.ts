import { SvelteSet } from 'svelte/reactivity';
import type { QuickStep, QuickStepAction } from '$lib/types/jmap';

export type ActionType = QuickStepAction['type'];
export const limits = { steps: 50, actions: 8, name: 120, target: 320, signature: 2000, lines: 12 } as const;
export const actionTypes: readonly ActionType[] = ['move_to', 'categorize', 'flag', 'mark_read', 'forward_to'];
export const targetKeys = {
	move_to: 'folder', categorize: 'category', forward_to: 'address', flag: null, mark_read: null
} as const satisfies Record<ActionType, string | null>;

export function actionValue(action: QuickStepAction): string {
	const key = targetKeys[action.type];
	return key ? action.params?.[key] ?? '' : '';
}

export function actionRole(action: QuickStepAction): string {
	return action.type === 'move_to' ? action.params?.role ?? '' : '';
}

// Sending is not currently a QuickStep/set verb. Keep the review rule separate
// from the wire allowlist so a send-capable editor cannot silently skip review.
export function requiresConfirmation(actions: readonly { type: ActionType | 'send' }[]): boolean {
	return actions.some(({ type }) => type === 'forward_to' || type === 'send');
}

export function moveItem<T>(items: readonly T[], index: number, delta: -1 | 1): T[] {
	const next = items.slice();
	const to = index + delta;
	if (Number.isInteger(index) && index >= 0 && index < next.length && to >= 0 && to < next.length) {
		[next[index], next[to]] = [next[to], next[index]];
	}
	return next;
}

function normalized(value: string): string {
	return value.normalize('NFKC').trim().replace(/\s+/gu, ' ').toLowerCase();
}

export type DraftIssue =
	| { code: 'nameRequired' | 'nameLong' | 'duplicateName' | 'stepLimit' | 'actionRequired' | 'actionLimit' }
	| { code: 'duplicateAction' | 'invalidTarget' | 'targetRequired' | 'singleAddress' | 'unsupported'; position: number };

const hidden = /[\p{Cc}\u200b\u200e\u200f\u202a-\u202e\u2066-\u2069\ufeff]/gu;

export function validateDraft(draft: QuickStep, steps: readonly QuickStep[]): DraftIssue | null {
	if (!draft.name.trim()) return { code: 'nameRequired' };
	if (draft.name.length > limits.name || draft.name.search(hidden) >= 0) return { code: 'nameLong' };
	if (!draft.id && steps.length >= limits.steps) return { code: 'stepLimit' };
	const name = normalized(draft.name);
	if (steps.some(step => step.id !== draft.id && normalized(step.name) === name)) return { code: 'duplicateName' };
	if (!draft.actions.length) return { code: 'actionRequired' };
	if (draft.actions.length > limits.actions) return { code: 'actionLimit' };

	const seen = new Set<string>();
	for (const [index, action] of draft.actions.entries()) {
		const position = index + 1;
		if (!actionTypes.includes(action.type)) return { code: 'unsupported', position };
		const value = actionValue(action);
		const role = actionRole(action);
		if ([value, role].some(text => text.length > limits.target || text.search(hidden) >= 0)) {
			return { code: 'invalidTarget', position };
		}
		if (targetKeys[action.type] && !value.trim() && !role.trim()) return { code: 'targetRequired', position };
		if (action.type === 'forward_to' && !/^[^\s@,;<>:]+@[^\s@,;<>:]+$/u.test(value.trim())) {
			return { code: 'singleAddress', position };
		}
		const key = JSON.stringify([action.type, value.trim() ? 'value' : 'role', normalized(value.trim() || role)]);
		if (seen.has(key)) return { code: 'duplicateAction', position };
		seen.add(key);
	}
	return null;
}

// Reject an invalid response before it can replace the last good list or
// produce duplicate Svelte keys. Never truncate an existing macro on edit.
export function validList(steps: readonly QuickStep[]): boolean {
	if (!Array.isArray(steps) || steps.length > limits.steps) return false;
	const ids = new SvelteSet<string>();
	for (const step of steps) {
		if (!step || typeof step.id !== 'string' || !step.id.trim() || ids.has(step.id)
			|| typeof step.name !== 'string' || !Array.isArray(step.actions) || step.actions.length > limits.actions) return false;
		ids.add(step.id);
		for (const action of step.actions) {
			if (!action || !actionTypes.includes(action.type)
				|| typeof actionValue(action) !== 'string' || typeof actionRole(action) !== 'string') return false;
		}
	}
	return true;
}

export function signaturePreview(input: string) {
	const sample = input.slice(0, limits.signature);
	const lines = sample.replace(/\r\n?/gu, '\n').split('\n');
	const visible: string[] = [];
	let duplicates = 0;
	let removed = 0;
	let separators = 0;
	for (const line of lines.slice(0, limits.lines)) {
		const plain = line.replace(/\t/gu, ' ').replace(hidden, () => {
			removed++;
			return '';
		});
		// Keep the significant trailing space in a plain-text signature delimiter.
		const clean = plain === '-- ' ? plain : plain.trimEnd();
		if (clean === '-- ' || clean === '--') separators++;
		if (!clean && !visible.at(-1)) continue;
		if (clean && clean === visible.at(-1)) {
			duplicates++;
			continue;
		}
		visible.push(clean);
	}
	return {
		text: visible.join('\n').trimEnd(),
		duplicates,
		removed,
		multipleSignatures: separators > 1,
		truncated: input.length > limits.signature || lines.length > limits.lines,
		markup: /<\/?[a-z][^>]*>/iu.test(sample),
		unsafeLink: /\b(?:javascript|data|file|http):/iu.test(sample)
	};
}
