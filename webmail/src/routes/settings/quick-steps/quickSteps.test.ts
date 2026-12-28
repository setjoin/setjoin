import { describe, expect, it } from 'vitest';
import type { QuickStep, QuickStepAction } from '$lib/types/jmap';
import { messages } from './copy';
import {
	limits, moveItem, requiresConfirmation, signaturePreview, validateDraft, validList
} from './quickSteps';

const draft: QuickStep = {
	id: '', name: 'File receipts', icon: 'Archive', position: 0, actions: [{ type: 'mark_read' }]
};
const stored = { ...draft, id: '1' };
const category = (value: string): QuickStepAction => ({ type: 'categorize', params: { category: value } });
const forward = (address: string): QuickStepAction => ({ type: 'forward_to', params: { address } });

describe('quick step builder', () => {
	it('rejects blank names and normalized collisions but permits keeping the original name', () => {
		expect(validateDraft({ ...draft, name: '  ' }, [])).toStrictEqual({ code: 'nameRequired' });
		expect(validateDraft({ ...draft, name: ' ＦILE  receipts ' }, [stored])).toStrictEqual({ code: 'duplicateName' });
		expect(validateDraft(stored, [stored])).toBeNull();
		expect(validateDraft({ ...draft, name: 'a'.repeat(limits.name) }, [])).toBeNull();
		expect(validateDraft({ ...draft, name: 'a'.repeat(limits.name + 1) }, [])).toStrictEqual({ code: 'nameLong' });
	});

	it('bounds record and action counts before editing, without truncating stored actions', () => {
		const full = Array.from({ length: limits.steps }, (_, i) => ({ ...stored, id: String(i), name: String(i) }));
		expect(validList(full)).toBe(true);
		expect(validateDraft(draft, full)).toStrictEqual({ code: 'stepLimit' });
		expect(validateDraft(full[0], full)).toBeNull();
		expect(validList([...full, { ...stored, id: 'extra' }])).toBe(false);
		expect(validList([stored, { ...stored }])).toBe(false);
		expect(validList([{ ...stored, id: ' ' }])).toBe(false);
		expect(validateDraft({ ...draft, actions: [] }, [])).toStrictEqual({ code: 'actionRequired' });
		const actions = Array.from({ length: limits.actions }, (_, i) => category(String(i)));
		expect(validateDraft({ ...draft, actions }, [])).toBeNull();
		actions.push({ type: 'flag' });
		expect(validateDraft({ ...draft, actions }, [])).toStrictEqual({ code: 'actionLimit' });
		expect(validList([{ ...stored, actions }])).toBe(false);
		expect(actions).toHaveLength(limits.actions + 1);
	});

	it('compares the effective target, including stored folder roles', () => {
		const validate = (...actions: QuickStepAction[]) => validateDraft({ ...draft, actions }, []);
		const duplicate = { code: 'duplicateAction', position: 2 };
		expect(validate({ type: 'flag' }, { type: 'flag' })).toStrictEqual(duplicate);
		expect(validate(category('Orders'), category(' orders '))).toStrictEqual(duplicate);
		expect(validate(category('Orders'), category('Receipts'))).toBeNull();
		expect(validate(forward('a@example.test'), forward('A@example.test'))).toStrictEqual(duplicate);
		expect(validate({ type: 'move_to', params: { role: 'archive' } })).toBeNull();
		expect(validate({ type: 'move_to', params: { folder: ' ' } })).toStrictEqual({ code: 'targetRequired', position: 1 });
		expect(validate(category('a'.repeat(limits.target + 1)))).toStrictEqual({ code: 'invalidTarget', position: 1 });
	});

	it.each(['missing', 'x@y;z@y', 'x@y,z@y', 'a@@b', 'Name <a@b>', 'a b@c'])('rejects invalid forwarding target %s', address => {
		expect(validateDraft({ ...draft, actions: [forward(address)] }, [])).toStrictEqual({
			code: 'singleAddress', position: 1
		});
	});

	it('requires explicit review for every outbound action, irrespective of position', () => {
		expect(requiresConfirmation(draft.actions)).toBe(false);
		expect(requiresConfirmation([{ type: 'send' }])).toBe(true);
		expect(requiresConfirmation([...draft.actions, forward('a@example.test')])).toBe(true);
		expect(validateDraft({ ...draft, actions: [forward('x@y\nbcc:z@y')] }, [])).toStrictEqual({
			code: 'invalidTarget', position: 1
		});
	});

	it('swaps adjacent entries without changing the input or wrapping at either boundary', () => {
		const items = Object.freeze([category('A'), category('B'), category('C')]);
		expect(moveItem(items, 1, -1)).toStrictEqual([category('B'), category('A'), category('C')]);
		expect(moveItem(items, 1, 1)).toStrictEqual([category('A'), category('C'), category('B')]);
		expect(moveItem(items, 0, -1)).toStrictEqual(items);
		expect(moveItem(items, 2, 1)).toStrictEqual(items);
		expect(moveItem(items, -1, 1)).toStrictEqual(items);
		expect(moveItem([], 0, 1)).toStrictEqual([]);
	});
});

describe('signature hygiene', () => {
	it('normalizes line endings, blank runs, repeated lines and unsafe invisible characters', () => {
		expect(signaturePreview('\r\n您好  \r\n您好\r\n\r\n\r\nGrüße\u202e\u0000  \n')).toStrictEqual({
			text: '您好\n\nGrüße', removed: 2, duplicates: 1, multipleSignatures: false,
			truncated: false, markup: false, unsafeLink: false
		});
		expect(signaturePreview('  \n\n').text).toBe('');
	});

	it('keeps plain-text signature delimiters and flags repeated signature blocks', () => {
		const blocks = '-- \nTeam\n-- \nTeam';
		expect(signaturePreview(blocks)).toMatchObject({ text: blocks, multipleSignatures: true });
	});

	it('retains markup as literal text, flags risky links and does not flag HTTPS', () => {
		const sample = '<a href="javascript:void(0)">Open</a>';
		expect(signaturePreview(sample)).toStrictEqual({
			text: sample, removed: 0, duplicates: 0, multipleSignatures: false,
			truncated: false, markup: true, unsafeLink: true
		});
		expect(signaturePreview('https://example.test').unsafeLink).toBe(false);
	});

	it('bounds preview content by both lines and characters and reports clipping', () => {
		const lines = Array.from({ length: limits.lines }, (_, index) => String(index)).join('\n');
		expect(signaturePreview(lines).truncated).toBe(false);
		expect(signaturePreview(lines + '\nextra')).toMatchObject({ text: lines, truncated: true });
		const long = 'a'.repeat(limits.signature);
		expect(signaturePreview(long).truncated).toBe(false);
		expect(signaturePreview(long + 'b')).toMatchObject({ text: long, truncated: true });
	});
});

it('keeps all route copy keys aligned and uses formal address', () => {
	for (const copy of [messages.zh, messages.de]) {
		expect(Object.keys(copy).sort()).toStrictEqual(Object.keys(messages.en).sort());
	}
	expect(messages.zh.reviewHint).toContain('您');
	expect(messages.de.sampleHint).toContain('Sie');
});
