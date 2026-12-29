import { describe, expect, it } from 'vitest';
import { createDocxEditorStore, type SaveDocxVersion } from './docxEditorStore.svelte';

function editor() {
	return createDocxEditorStore({
		nodeId: 7, versionId: 10, name: 'Draft.docx',
		sections: [{ title: '', blocks: [{ kind: 'paragraph', runs: [{ text: 'Draft' }] }] }]
	}, () => true);
}

describe('DOCX editor', () => {
	it.each([[4, 1], [-1, 1], [1, 6], [6, 6], [NaN, 2], [1, 2.5]])(
		'ignores invalid formatting offsets %s to %s without changing text or history', (start, end) => {
			const store = editor();
			store.toggle('bold', start, end);
			expect(store.active.runs).toEqual([{ text: 'Draft' }]);
			expect(store.dirty).toBe(false);
			expect(store.canUndo).toBe(false);
		}
	);

	it('formats a selection ending at the block boundary without changing text', () => {
		const store = editor();
		store.toggle('bold', 1, 5);
		expect(store.active.runs).toEqual([{ text: 'D' }, { text: 'raft', bold: true }]);
		store.undo();
		expect(store.active.runs).toEqual([{ text: 'Draft' }]);
	});

	it('keeps edits pending when a save returns an earlier intermediate version', async () => {
		const store = editor();
		const bases: number[] = [];
		const receipt = (versionId: number): SaveDocxVersion => async request => {
			bases.push(request.baseVersionId);
			return { versionId };
		};
		store.replaceText('First', 5);
		await store.save(receipt(11));
		store.replaceText('Second', 6);
		await store.save(receipt(12));
		expect(store.dirty).toBe(false);

		store.replaceText('Third', 5);
		await store.save(receipt(11));
		expect(store.versionId).toBe(12);
		expect(store.text).toBe('Third');
		expect(store.dirty).toBe(true);
		expect(store.error).toBe('No new version was confirmed. Check version history.');
		expect(store.saving).toBe(false);

		await store.save(receipt(13));
		expect(bases).toEqual([10, 11, 12, 12]);
		expect(store.versionId).toBe(13);
		expect(store.dirty).toBe(false);
		expect(store.error).toBe('');
	});
});
