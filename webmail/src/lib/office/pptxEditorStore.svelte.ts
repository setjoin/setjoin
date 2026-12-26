import { SvelteSet } from 'svelte/reactivity';

/** Text projections for preview. The host owns the PPTX package and version writes. */
export interface PptxSlide {
	readonly id: string;
	readonly title: string;
	readonly layout: string;
	readonly section?: string;
	readonly elements: readonly string[];
	readonly notes?: string;
}

export type SavePptxVersion = (slides: readonly PptxSlide[]) => void | Promise<void>;
export type SlideAction = 'add' | 'duplicate' | 'up' | 'down' | 'delete';
type TextField = 'title' | 'notes';
type Snapshot = { slides: readonly PptxSlide[]; index: number };

function copySlides(slides: readonly PptxSlide[]): PptxSlide[] {
	return slides.map(slide => ({ ...slide, elements: [...slide.elements] }));
}

export function createPptxEditorStore(initial: readonly PptxSlide[], readOnly: () => boolean) {
	const ids = new SvelteSet(initial.map(slide => slide.id));
	const invalid = ids.size !== initial.length || initial.some(slide => !slide.id.trim());
	const original = invalid ? [] : copySlides(initial);
	let slides = $state.raw<readonly PptxSlide[]>(original);
	let saved = $state.raw<readonly PptxSlide[]>(original);
	let index = $state(original.length ? 0 : -1);
	let zoom = $state(100);
	let past = $state.raw<Snapshot[]>([]);
	let future = $state.raw<Snapshot[]>([]);
	let saving = $state(false);
	let saveFailed = $state(false);
	let editing: TextField | undefined;
	let sequence = 0;

	const locked = $derived(invalid || readOnly() || saving);
	const current = $derived<PptxSlide | undefined>(slides[index]);
	// Layout, section and elements are immutable for each id. Compare editable
	// fields too so typing back the original text clears the dirty indicator.
	const dirty = $derived(slides.length !== saved.length || slides.some((slide, i) =>
		slide.id !== saved[i].id || slide.title !== saved[i].title ||
		(slide.notes ?? '') !== (saved[i].notes ?? '')
	));

	function select(next: number) {
		if (!slides[next]) return;
		editing = undefined;
		index = next;
	}

	function commit(next: PptxSlide[], selected: number, field?: TextField) {
		// A single visit to a text field is one undo step, including IME input.
		if (!field || field !== editing) {
			past = [...past.slice(-99), { slides, index }];
		}
		editing = field;
		future = [];
		saveFailed = false;
		slides = next;
		index = selected;
	}

	function update(field: TextField, value: string) {
		if (locked || !current || (current[field] ?? '') === value) return;
		const next = [...slides];
		next[index] = { ...current, [field]: value };
		commit(next, index, field);
	}

	function can(action: SlideAction) {
		if (locked) return false;
		switch (action) {
			case 'add': return true;
			case 'duplicate': return !!current;
			case 'delete': return slides.length > 1;
			case 'up': return index > 0;
			case 'down': return index >= 0 && index < slides.length - 1;
		}
	}

	function apply(action: SlideAction) {
		if (!can(action)) return;
		const next = [...slides];
		if (action === 'delete') {
			next.splice(index, 1);
			commit(next, Math.min(index, next.length - 1));
		} else if (action === 'up' || action === 'down') {
			const to = index + (action === 'up' ? -1 : 1);
			[next[index], next[to]] = [next[to], next[index]];
			commit(next, to);
		} else {
			let id: string;
			do { id = `slide-${++sequence}`; } while (ids.has(id));
			const slide = action === 'duplicate' && current
				? { ...current, id }
				: { id, title: 'New slide', layout: 'Title and content', section: current?.section, elements: [] };
			next.splice(index + 1, 0, slide);
			commit(next, index + 1);
		}
	}

	function restore(direction: 'undo' | 'redo') {
		if (locked) return;
		const undo = direction === 'undo';
		const target = (undo ? past : future).at(-1);
		if (!target) return;
		const here = { slides, index };
		past = undo ? past.slice(0, -1) : [...past, here];
		future = undo ? [...future, here] : future.slice(0, -1);
		editing = undefined;
		saveFailed = false;
		slides = target.slides;
		index = target.index;
	}

	async function save(onSave?: SavePptxVersion) {
		if (!onSave || locked || !dirty || !current) return;
		editing = undefined;
		saving = true;
		saveFailed = false;
		const submitted = slides;
		try {
			await onSave(copySlides(submitted));
			saved = submitted;
		} catch {
			saveFailed = true;
		} finally {
			saving = false;
		}
	}

	return {
		invalid,
		get slides() { return slides; },
		get index() { return index; },
		get current() { return current; },
		get dirty() { return dirty; },
		get locked() { return locked; },
		get saving() { return saving; },
		get saveFailed() { return saveFailed; },
		get canUndo() { return !locked && past.length > 0; },
		get canRedo() { return !locked && future.length > 0; },
		get zoom() { return zoom; },
		changeZoom(step: -1 | 1) { zoom = Math.max(50, Math.min(200, zoom + step * 25)); },
		endEdit() { editing = undefined; },
		select, can, apply, update, restore, save
	};
}
