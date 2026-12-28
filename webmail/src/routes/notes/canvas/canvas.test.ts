import { describe, expect, it } from 'vitest';
import { previewSharedPageCopy } from '$lib/notes/sharedPageCopy';
import {
	compareFork, confirmCopy, copyInput, fitsPage, pageBounds, preserveFork, printDocument,
	quickCapture, type Note
} from './canvas';
import { copy } from './copy';

const note: Note = Object.freeze({ id: 'original', body: '  One\nTwo  ', taskId: 'task-7' });

describe('quick capture', () => {
	it('keeps exact text and accepts a note with no task', () => {
		expect(quickCapture(note.body, '')).toStrictEqual({
			kind: 'ready', body: note.body, taskId: null
		});
		expect(quickCapture(' \n\t', 'abc')).toStrictEqual({ kind: 'empty' });
	});

	it.each(['a', 'A_b-01', 'X'.repeat(255)])('retains a valid task ID %s', taskId => {
		expect(quickCapture(note.body, taskId)).toStrictEqual({
			kind: 'ready', body: note.body, taskId
		});
	});

	it.each([
		' ', ' task', 'task ', 'task\n', 'a b', 'a/b', '../task', 'a%2fb', 'a?b', '#ref',
		'https://example.invalid/tasks', 'javascript:void(0)', 'a\u200bb', 'a\u202eb', 'X'.repeat(256)
	])('rejects an invalid task link %j without producing a page', taskId => {
		expect(quickCapture(' \n\t', taskId)).toStrictEqual({ kind: 'invalidTask' });
		expect(quickCapture(note.body, taskId)).toStrictEqual({ kind: 'invalidTask' });
	});
});

describe('copy to a shared page', () => {
	const input = copyInput(note, 'planning', 'copy-1');
	const review = previewSharedPageCopy(input);
	if (review.kind !== 'preview' || !input.target) throw new Error('Expected an audience review');
	const target = input.target;

	it('binds consent to the complete audience and copies only the selected text', () => {
		expect(review.members).toStrictEqual([
			{ userId: 'Alex', role: 'editor' }, { userId: 'Sam', role: 'viewer' }
		]);
		expect(confirmCopy(review, input, false)).toBeNull();
		const page = confirmCopy(review, input, true);
		expect(page).toStrictEqual({
			pageId: 'copy-1', notebookId: 'sample', sectionId: 'planning', body: note.body, mailRefIds: []
		});
		expect(Object.isFrozen(page)).toBe(true);
		expect(note.taskId).toBe('task-7');
	});

	it('rejects unknown, partial or duplicate audiences even before confirmation', () => {
		for (const audienceIds of [null, [], ['Alex'], ['Alex', 'Alex'], ['Alex', 'Kim']]) {
			expect(previewSharedPageCopy({ ...input, audienceIds })).toStrictEqual({
				kind: 'blocked', reason: 'invalid-audience'
			});
		}
	});

	it('requires a fresh review after any destination, ACL, role or content change', () => {
		for (const current of [
			copyInput(note, 'minutes', 'copy-1'),
			copyInput(note, 'planning', 'copy-2'),
			copyInput({ ...note, body: 'Edited' }, 'planning', 'copy-1'),
			{ ...input, source: { ...input.source, revision: 2 } },
			{ ...input, target: { ...target, aclVersion: '2' } },
			{ ...input, target: { ...target, canEdit: false } },
			{ ...input, target: { ...target, members: target.members.map(member => ({
				...member, role: 'viewer' as const
			})) } }
		]) {
			expect(confirmCopy(review, current, true)).toBeNull();
		}
	});
});

describe('offline recovery', () => {
	const fork = Object.freeze({ offline: 'Local\n ', remote: ' Remote' });
	const reviewed = compareFork(note, fork);
	if (!reviewed) throw new Error('Expected a conflict');

	it('keeps the original, offline and other-device versions distinct and deterministic', () => {
		const pair = preserveFork(note, fork, reviewed);
		expect(pair).toStrictEqual({
			offline: { id: 'original-offline', body: fork.offline, taskId: note.taskId },
			remote: { id: 'original-remote', body: fork.remote, taskId: note.taskId }
		});
		expect(preserveFork(note, fork, reviewed)).toStrictEqual(pair);
		expect(reviewed.base).toStrictEqual({ revision: 1, body: note.body });
		expect(reviewed.remote.revision).toBe(2);
		expect(Object.isFrozen(pair?.offline)).toBe(true);
		expect(Object.isFrozen(pair?.remote)).toBe(true);
	});

	it('retains a deliberate deletion and the competing edit', () => {
		const deleted = { ...fork, offline: '' };
		const comparison = compareFork(note, deleted);
		if (!comparison) throw new Error('Expected a deletion conflict');
		const pair = preserveFork(note, deleted, comparison);
		expect(pair?.offline.body).toBe('');
		expect(pair?.remote.body).toBe(fork.remote);
	});

	it('never applies a choice to another page, another base or a changed fork', () => {
		expect(preserveFork({ ...note, id: 'different' }, fork, reviewed)).toBeNull();
		expect(preserveFork({ ...note, body: 'different' }, fork, reviewed)).toBeNull();
		expect(preserveFork(note, { ...fork, offline: 'changed' }, reviewed)).toBeNull();
		expect(preserveFork(note, { ...fork, remote: 'changed' }, reviewed)).toBeNull();
	});

	it('does not invent a conflict for identical or one-sided changes', () => {
		for (const current of [
			{ offline: 'same', remote: 'same' },
			{ ...fork, offline: note.body },
			{ ...fork, remote: note.body }
		]) {
			expect(compareFork(note, current)).toBeNull();
			expect(preserveFork(note, current, reviewed)).toBeNull();
		}
	});
});

describe('print layout', () => {
	it('rotates the sheet before applying margins', () => {
		expect(pageBounds('a4', false)).toStrictEqual({
			width: 210, height: 297, margin: 15, printableWidth: 180, printableHeight: 267
		});
		const page = pageBounds('letter', true, 10);
		expect(page.width).toBe(279.4);
		expect(page.height).toBe(215.9);
		expect(page.printableWidth).toBeCloseTo(259.4, 8);
		expect(page.printableHeight).toBeCloseTo(195.9, 8);
	});

	it('allows exact edges and rejects every kind of overrun', () => {
		const page = pageBounds('a4', true);
		expect(fitsPage(page, 15, 15, 267, 180)).toBe(true);
		expect(fitsPage(page, 14.99, 15, 1, 1)).toBe(false);
		expect(fitsPage(page, 15, 14.99, 1, 1)).toBe(false);
		expect(fitsPage(page, 15, 15, 267.01, 180)).toBe(false);
		expect(fitsPage(page, 15, 15, 267, 180.01)).toBe(false);
		expect(fitsPage(page, 15, 15, 0, 1)).toBe(false);
		expect(fitsPage(page, 15, 15, 1, -1)).toBe(false);
		expect(fitsPage(page, 15, NaN, 1, 1)).toBe(false);
		expect(fitsPage(page, 15, 15, Infinity, 1)).toBe(false);
	});

	it.each([-1, 105, 200, NaN, Infinity])('refuses unusable margin %d', margin => {
		expect(() => pageBounds('a4', false, margin)).toThrow(RangeError);
	});

	it('escapes the selected page and prints all lines without exposing task metadata', () => {
		const body = '<section> & "text"\n'.repeat(150);
		const doc = printDocument({ ...note, body }, '<title>', 'en', pageBounds('a4', true), 'medium "Sample"');
		expect(doc).toContain('font: medium &quot;Sample&quot;');
		expect(doc).toContain('@page { size: 297mm 210mm; margin: 15mm; }');
		expect(doc).toContain('<title>&lt;title&gt;</title>');
		expect(doc).toContain('&lt;section&gt; &amp; &quot;text&quot;\n'.repeat(150));
		expect(doc).not.toContain('<section>');
		expect(doc).not.toContain(note.taskId);
	});
});

describe('local copy', () => {
	it('covers every label in all three languages with formal address', () => {
		for (const labels of Object.values(copy)) {
			expect(Object.keys(labels).sort()).toStrictEqual(Object.keys(copy.en).sort());
			for (const value of Object.values(labels)) expect(value.trim()).not.toBe('');
		}
		expect(copy.zh.preview).toContain('您');
		expect(copy.de.preview).toContain('Sie');
	});
});
