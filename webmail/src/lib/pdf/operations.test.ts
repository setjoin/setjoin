import { describe, expect, it } from 'vitest';
import {
	applyCommand, createHistory, redo, redactionStatus, reorderPages, rotatePage,
	toggleDeletePage, undo
} from './operations';
import type { PdfPages } from './types';

const pages: PdfPages = [
	{ id: 'a', sourceIndex: 0, rotationDeg: 0, deleted: false },
	{ id: 'b', sourceIndex: 1, rotationDeg: 270, deleted: false },
	{ id: 'c', sourceIndex: 2, rotationDeg: 90, deleted: true }
];

describe('PDF page references', () => {
	it('moves in either direction using final list positions, preserving source metadata', () => {
		const moved = reorderPages(pages, 0, 2);
		expect(moved).toEqual([pages[1], pages[2], pages[0]]);
		expect(moved[2]).toBe(pages[0]);
		expect(reorderPages(moved, 2, 0)).toEqual(pages);
		expect(reorderPages(pages, 1, 1)).toBe(pages);
		expect(pages.map(page => page.id)).toEqual(['a', 'b', 'c']);
	});

	it('rotates clockwise through four quarter turns without changing prior snapshots', () => {
		const first = rotatePage(pages, 0);
		const second = rotatePage(first, 0);
		const third = rotatePage(second, 0);
		const fourth = rotatePage(third, 0);
		expect([pages, first, second, third, fourth].map(list => list[0].rotationDeg))
			.toEqual([0, 90, 180, 270, 0]);
		expect(rotatePage(pages, 1)[1]).toEqual({ ...pages[1], rotationDeg: 0 });
		expect(fourth).toEqual(pages);
		expect(first[1]).toBe(pages[1]);
	});

	it('restores a deleted page after moving it, retaining rotation and ID', () => {
		const deleted = toggleDeletePage(pages, 1);
		expect(deleted[1]).toEqual({ ...pages[1], deleted: true });
		expect(pages[1].deleted).toBe(false);
		const restored = toggleDeletePage(reorderPages(deleted, 1, 0), 0);
		expect(restored).toEqual([pages[1], pages[0], pages[2]]);
		expect(deleted[1].deleted).toBe(true);
	});

	it.each([-1, 3, 99, 0.5, NaN, Infinity, -Infinity])('rejects invalid index %s', (index) => {
		expect(() => reorderPages(pages, index, 0)).toThrow(RangeError);
		expect(() => reorderPages(pages, 0, index)).toThrow(RangeError);
		expect(() => reorderPages(pages, index, index)).toThrow(RangeError);
		expect(() => rotatePage(pages, index)).toThrow(RangeError);
		expect(() => toggleDeletePage(pages, index)).toThrow(RangeError);
	});

	it('rejects page commands on an empty list and moves past either end', () => {
		const empty = createHistory([]);
		expect(() => applyCommand(empty, 'rotate', 0)).toThrow(RangeError);
		expect(() => applyCommand(empty, 'toggleDelete', 0)).toThrow(RangeError);
		const initial = createHistory(pages);
		expect(() => applyCommand(initial, 'moveEarlier', 0)).toThrow(RangeError);
		expect(() => applyCommand(initial, 'moveLater', 2)).toThrow(RangeError);
		expect(initial.past).toEqual([]);
	});

	it('rejects ambiguous IDs and invalid source metadata on entry', () => {
		expect(() => createHistory([pages[0], pages[0]])).toThrow(TypeError);
		expect(() => createHistory([{ ...pages[0], id: ' ' }])).toThrow(TypeError);
		for (const sourceIndex of [-1, 0.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1]) {
			expect(() => createHistory([{ ...pages[0], sourceIndex }])).toThrow(TypeError);
		}
		expect(() => createHistory([{ ...pages[0], rotationDeg: 45 as never }])).toThrow(TypeError);
		expect(() => createHistory([{ ...pages[0], deleted: 1 as never }])).toThrow(TypeError);
	});
});

describe('PDF command history', () => {
	it('isolates the initial snapshot from the caller', () => {
		const input = [{ ...pages[0] }];
		const initial = createHistory(input);
		input[0].deleted = true;
		input.pop();
		expect(initial.present).toEqual([pages[0]]);
	});

	it('undoes and redoes mixed edits in order and stops at stack boundaries', () => {
		const initial = createHistory(pages);
		const moved = applyCommand(initial, 'moveLater', 0);
		const rotated = applyCommand(moved, 'rotate', 0);
		const deleted = applyCommand(rotated, 'toggleDelete', 0);
		expect(deleted.present[0]).toEqual({ ...pages[1], rotationDeg: 0, deleted: true });
		expect(undo(initial)).toBe(initial);
		expect(redo(deleted)).toBe(deleted);
		const back = applyCommand(deleted, 'undo', 0);
		expect(back.present).toBe(rotated.present);
		expect(undo(back).present).toBe(moved.present);
		const start = undo(undo(back));
		expect(start.present).toBe(initial.present);
		expect(undo(start)).toBe(start);
		expect(redo(start).present).toBe(moved.present);
		expect(redo(redo(start)).present).toBe(rotated.present);
		expect(applyCommand(redo(redo(start)), 'redo', 0)).toEqual(deleted);
	});

	it('drops only the abandoned redo branch after a new edit', () => {
		const initial = createHistory(pages);
		const previous = undo(applyCommand(initial, 'toggleDelete', 1));
		const branch = applyCommand(previous, 'moveEarlier', 1);
		expect(branch.present[0]).toEqual(pages[1]);
		expect(redo(branch)).toBe(branch);
		expect(redo(previous).present[1].deleted).toBe(true);
	});
});

describe('zero faux redactions', () => {
	const clean = { passed: true, fauxRedactionCount: 0, recoverableTextCount: 0 };

	it('distinguishes absent evidence from a burn awaiting its audit', () => {
		expect(redactionStatus()).toBe('none');
		expect(redactionStatus({ method: 'true_burn' })).toBe('pending_true_burn');
	});

	it('rejects a visual overlay even with an apparently clean audit', () => {
		expect(redactionStatus({ method: 'overlay' })).toBe('rejected_faux_overlay');
		expect(redactionStatus({ method: 'overlay', audit: clean })).toBe('rejected_faux_overlay');
	});

	it.each([
		{ ...clean, passed: false },
		{ ...clean, fauxRedactionCount: 1 },
		{ ...clean, recoverableTextCount: 1 },
		{ ...clean, fauxRedactionCount: -1 },
		{ ...clean, recoverableTextCount: NaN },
		{ ...clean, fauxRedactionCount: '0' as never },
		{ ...clean, passed: 'true' as never }
	])('rejects failed or malformed audit %j', (audit) => {
		expect(redactionStatus({ method: 'true_burn', audit })).toBe('rejected_faux_overlay');
	});

	it('verifies only an audited burn with neither covers nor recoverable text', () => {
		expect(redactionStatus({ method: 'true_burn', audit: clean })).toBe('verified_zero_text');
	});
});
