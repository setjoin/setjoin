import { SvelteSet } from 'svelte/reactivity';

export type BlockKind = 'heading' | 'paragraph' | 'quote' | 'list';
export type InlineStyle = 'bold' | 'italic' | 'underline';
export type DocxRun = { text: string } & Partial<Record<InlineStyle, boolean>>;
export interface DocxBlock {
	kind: BlockKind;
	runs: readonly DocxRun[];
}
export interface DocxSection {
	title: string;
	blocks: readonly DocxBlock[];
}
export interface DocxDocument {
	nodeId: number;
	versionId: number;
	name: string;
	sections: readonly DocxSection[];
}
export type DocxAdmission =
	| { mode: 'edit' }
	| { mode: 'read-only' | 'revoked'; reasons: readonly string[] };

export interface NewDocxVersion {
	nodeId: number;
	baseVersionId: number;
	sections: readonly DocxSection[];
}
export type SaveDocxVersion = (request: NewDocxVersion) => Promise<{ versionId: number }>;

interface Snapshot {
	sections: readonly DocxSection[];
	section: number;
	block: number;
}

const historyLimit = 100;
const emptyBlock = (): DocxBlock => ({ kind: 'paragraph', runs: [{ text: '' }] });

function sameStyle(a: DocxRun, b: DocxRun) {
	return !!a.bold === !!b.bold && !!a.italic === !!b.italic && !!a.underline === !!b.underline;
}

// Coalesce adjacent runs so reversing a format change also restores the clean state.
function compact(runs: readonly DocxRun[]): DocxRun[] {
	const result: DocxRun[] = [];
	for (const run of runs) {
		if (!run.text) continue;
		const last = result.at(-1);
		if (last && sameStyle(last, run)) last.text += run.text;
		else result.push({ ...run });
	}
	return result.length ? result : [{ ...runs[0], text: '' }];
}

function copySections(sections: readonly DocxSection[]): DocxSection[] {
	return sections.map(({ title, blocks }) => ({
		title,
		blocks: blocks.length ? blocks.map(({ kind, runs }) => ({ kind, runs: compact(runs) })) : [emptyBlock()]
	}));
}

function sameBlock(a: DocxBlock, b: DocxBlock) {
	return a === b || (a.kind === b.kind && a.runs.length === b.runs.length &&
		a.runs.every((run, i) => run.text === b.runs[i].text && sameStyle(run, b.runs[i])));
}

function unchanged(sections: readonly DocxSection[], saved: readonly DocxSection[]) {
	return sections.every((section, i) => {
		const other = saved[i];
		return section === other || (section.blocks.length === other.blocks.length &&
			section.blocks.every((block, j) => sameBlock(block, other.blocks[j])));
	});
}

// Offsets use the same UTF-16 units as textarea selectionStart and selectionEnd.
function slice(runs: readonly DocxRun[], start: number, end = Infinity): DocxRun[] {
	let offset = 0;
	const result: DocxRun[] = [];
	for (const run of runs) {
		const text = run.text.slice(Math.max(0, start - offset), Math.max(0, end - offset));
		if (text) result.push({ ...run, text });
		offset += run.text.length;
		if (offset >= end) break;
	}
	return result;
}

function blockText(block: DocxBlock) {
	return block.runs.map(run => run.text).join('');
}

export function createDocxEditorStore(source: DocxDocument, editable: () => boolean) {
	const { nodeId, versionId: originalVersionId } = source;
	const confirmedVersions = new SvelteSet([originalVersionId]);
	const initial = copySections(source.sections.length ? source.sections : [{ title: '', blocks: [] }]);
	let saved = $state.raw<readonly DocxSection[]>(initial);
	let current = $state.raw<Snapshot>({ sections: initial, section: 0, block: 0 });
	let past = $state.raw<Snapshot[]>([]);
	let future = $state.raw<Snapshot[]>([]);
	let versionId = $state(originalVersionId);
	let saving = $state(false);
	let error = $state('');
	const writable = $derived(editable() && !saving);
	const dirty = $derived(!unchanged(current.sections, saved));
	const blocks = $derived(current.sections[current.section].blocks);
	const active = $derived(blocks[current.block]);
	const text = $derived(blockText(active));
	const counts = $derived.by(() => {
		let words = 0;
		let characters = 0;
		for (const section of current.sections) {
			for (const block of section.blocks) {
				const value = blockText(block);
				words += value.match(/\S+/gu)?.length ?? 0;
				characters += Array.from(value).length;
			}
		}
		return { words, characters };
	});

	function change(next: DocxBlock[], block = current.block) {
		if (!writable) return;
		past = [...past.slice(1 - historyLimit), current];
		future = [];
		const sections = current.sections.slice();
		sections[current.section] = { ...sections[current.section], blocks: next };
		current = { ...current, sections, block };
		error = '';
	}

	function update(block: DocxBlock) {
		const next = blocks.slice();
		next[current.block] = block;
		change(next);
	}

	function replaceText(value: string, caret: number) {
		if (!writable || value === text) return;
		// Bound the diff by the caret to distinguish edits within repeated text.
		let suffix = 0;
		while (suffix < value.length - caret && text.at(-1 - suffix) === value.at(-1 - suffix)) suffix++;
		let start = 0;
		while (start < caret && start < text.length - suffix && text[start] === value[start]) start++;
		const before = slice(active.runs, 0, start);
		const after = slice(active.runs, text.length - suffix);
		const replaced = start < text.length - suffix ? slice(active.runs, start, start + 1)[0] : undefined;
		const style = replaced ?? before.at(-1) ?? active.runs[0];
		const inserted = { ...style, text: value.slice(start, value.length - suffix) };
		update({ ...active, runs: compact([...before, inserted, ...after]) });
	}

	function selection(start: number, end: number) {
		return start === end ? active.runs : slice(active.runs, start, end);
	}

	function toggle(style: InlineStyle, start: number, end: number) {
		if (!writable || !Number.isInteger(start) || !Number.isInteger(end) ||
			start < 0 || start > end || end > text.length) return;
		const selected = selection(start, end);
		const enabled = !selected.every(run => run[style]);
		const changed = selected.map(run => ({ ...run, [style]: enabled }));
		const runs = start === end ? changed : [
			...slice(active.runs, 0, start), ...changed, ...slice(active.runs, end)
		];
		update({ ...active, runs: compact(runs) });
	}

	async function save(onSave: SaveDocxVersion) {
		if (!writable || !dirty) return;
		if (!counts.words) {
			error = 'Enter some document text before saving.';
			return;
		}
		saving = true;
		error = '';
		const submitted = current.sections;
		try {
			const { versionId: next } = await onSave({
				nodeId, baseVersionId: versionId, sections: copySections(submitted)
			});
			if (!Number.isSafeInteger(next) || next <= 0 || confirmedVersions.has(next)) {
				error = 'No new version was confirmed. Check version history.';
				return;
			}
			confirmedVersions.add(next);
			versionId = next;
			saved = submitted;
		} catch {
			error = 'Could not confirm the save. Check version history before retrying.';
		} finally {
			saving = false;
		}
	}

	return {
		get current() { return current; },
		get active() { return active; },
		get text() { return text; },
		get counts() { return counts; },
		get dirty() { return dirty; },
		get versionId() { return versionId; },
		get saving() { return saving; },
		get error() { return error; },
		get writable() { return writable; },
		get canUndo() { return writable && past.length > 0; },
		get canRedo() { return writable && future.length > 0; },
		get canRemove() { return writable && blocks.length > 1; },
		select(section: number, block: number) {
			if (current.sections[section]?.blocks[block]) current = { ...current, section, block };
		},
		setKind(kind: BlockKind) {
			if (writable && kind !== active.kind) update({ ...active, kind });
		},
		add() {
			const next = blocks.slice();
			next.splice(current.block + 1, 0, emptyBlock());
			change(next, current.block + 1);
		},
		remove() {
			if (blocks.length < 2) return;
			const next = blocks.slice();
			next.splice(current.block, 1);
			change(next, Math.min(current.block, next.length - 1));
		},
		undo() {
			if (!writable || !past.length) return;
			future = [...future, current];
			current = past[past.length - 1];
			past = past.slice(0, -1);
			error = '';
		},
		redo() {
			if (!writable || !future.length) return;
			past = [...past, current];
			current = future[future.length - 1];
			future = future.slice(0, -1);
			error = '';
		},
		selection, toggle, replaceText, save
	};
}
