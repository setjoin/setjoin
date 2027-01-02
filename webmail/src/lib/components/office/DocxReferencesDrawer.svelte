<svelte:options runes={true} />

<script module lang="ts">
	type NoteKind = 'footnote' | 'endnote';
	type ReferenceKind = 'object' | 'text' | 'pageNumber';
	type CitationStyle = 'APA' | 'MLA' | 'Chicago' | 'GB-T 7714';

	/** The editor owns the selection, resolves insertion positions and refreshes the snapshot. */
	export type ReferenceEdit =
		| { type: 'insertNote'; kind: NoteKind; text: string }
		| { type: 'setStyle'; style: CitationStyle }
		| { type: 'insertCitation'; sourceId: string }
		| { type: 'insertBibliography' }
		| { type: 'insertCaption'; label: 'Figure' | 'Table'; text: string }
		| { type: 'insertReference'; target: string; kind: ReferenceKind };
</script>

<script lang="ts">
	import { tick } from 'svelte';
	import { Badge, Button, Drawer, Input, Select, Textarea } from '$lib/components/ui';
	import { uniqueBindings } from './uniqueBindings';

	interface Props {
		open?: boolean;
		readOnly?: boolean;
		revoked?: boolean;
		notes?: readonly { id: number; kind: NoteKind; number: number; text: string }[];
		citationStyle?: CitationStyle;
		sources?: readonly { id: string; title: string }[];
		bibliography?: readonly { sourceId: string; display: string }[];
		hasBibliography?: boolean;
		/** Use stable bookmark targets and the editor's rendered object numbers. */
		captions?: readonly { target: string; object: string; text: string; page?: number }[];
		brokenReferences?: readonly { id: string; description: string }[];
		onSave?: (edit: ReferenceEdit) => void | Promise<void>;
		onClose: () => void;
	}

	let {
		open = true, readOnly = false, revoked = false, notes = [], citationStyle = 'APA',
		sources: sourceRows = [], bibliography = [], hasBibliography = false, captions: captionRows = [],
		brokenReferences = [], onSave, onClose,
	}: Props = $props();

	const uid = $props.id();
	const tabs = ['Footnotes & endnotes', 'Citations & bibliography', 'Captions & cross-references'];
	const styles: CitationStyle[] = ['APA', 'MLA', 'Chicago', 'GB-T 7714'];
	let active = $state(0);
	let noteKind = $state<NoteKind>('footnote');
	let noteText = $state('');
	let captionLabel = $state<'Figure' | 'Table'>('Figure');
	let captionText = $state('');
	let sourceId = $state('');
	let target = $state('');
	let referenceKind = $state<ReferenceKind>('object');
	let style = $derived(citationStyle);
	const sources = $derived(uniqueBindings(sourceRows, item => item.id));
	const captions = $derived(uniqueBindings(captionRows, item => item.target));
	let selectedCaption = $derived(captions.find((item) => item.target === target));
	let selectedSource = $derived(sources.find((item) => item.id === sourceId));
	let noteError = $state('');
	let captionError = $state('');
	let failure = $state('');
	let status = $state('');
	let pending = $state<symbol>();
	let locked = $derived(readOnly || !onSave);
	let disabled = $derived(!open || revoked || locked || !!pending);

	// A late editor reply must never clear a new draft or announce a stale success.
	$effect(() => {
		if (!open || revoked || locked) {
			pending = undefined;
			status = failure = noteError = captionError = '';
			noteText = captionText = sourceId = target = '';
			style = citationStyle;
			if (!open || revoked) {
				active = 0;
				noteKind = 'footnote';
				captionLabel = 'Figure';
				referenceKind = 'object';
			}
		}
	});

	function switchTab(event: KeyboardEvent, index: number) {
		if (event.isComposing || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
		let next: number;
		switch (event.key) {
			case 'ArrowRight': next = (index + 1) % tabs.length; break;
			case 'ArrowLeft': next = (index + tabs.length - 1) % tabs.length; break;
			case 'Home': next = 0; break;
			case 'End': next = tabs.length - 1; break;
			default: return;
		}
		event.preventDefault();
		active = next;
		document.getElementById(`${uid}-tab-${next}`)?.focus();
	}

	function validateText(text: string, field: 'note' | 'caption') {
		if (!text) return `Enter ${field} text.`;
		const limit = field === 'note' ? 65536 : 4096;
		if (new TextEncoder().encode(text).length > limit) {
			return `Shorten the ${field} to ${limit} UTF-8 bytes or fewer.`;
		}
		for (const char of text) {
			if (field === 'note' && ['\n', '\r', '\t'].includes(char)) continue;
			if (char < ' ' || (char.length === 1 && char >= '\uD800' && char <= '\uDFFF')
				|| char === '\uFFFE' || char === '\uFFFF') {
				return `Remove unsupported characters from the ${field}.`;
			}
		}
		return '';
	}

	function insertText(event: SubmitEvent & { currentTarget: HTMLFormElement }, field: 'note' | 'caption') {
		event.preventDefault();
		if (disabled) return;
		status = failure = '';
		const text = (field === 'note' ? noteText : captionText).trim();
		const error = validateText(text, field);
		if (field === 'note') noteError = error;
		else captionError = error;
		if (error) {
			const input = event.currentTarget.querySelector<HTMLElement>('textarea, input');
			void tick().then(() => input?.focus());
			return;
		}
		if (field === 'note') {
			void save({ type: 'insertNote', kind: noteKind, text }, noteKind === 'footnote' ? 'Footnote added.' : 'Endnote added.');
		} else {
			void save({ type: 'insertCaption', label: captionLabel, text }, 'Caption added.');
		}
	}

	async function save(edit: ReferenceEdit, message: string) {
		if (disabled || !onSave) return;
		if (edit.type === 'insertCitation' && !selectedSource) return;
		if (edit.type === 'insertReference' && !selectedCaption) return;
		const request = Symbol();
		pending = request;
		failure = status = '';
		try {
			await onSave(edit);
			if (pending !== request) return;
			if (edit.type === 'insertNote') noteText = '';
			if (edit.type === 'insertCaption') captionText = '';
			status = message;
		} catch {
			if (pending !== request) return;
			if (edit.type === 'setStyle') style = citationStyle;
			failure = 'Could not save this change. Try again.';
		} finally {
			if (pending === request) pending = undefined;
		}
	}
</script>

<Drawer {open} title="References" mode="overlay" size="wide" {onClose}>
	{#if !revoked}
		{#if brokenReferences.length}
			<details>
				<summary>
					<Badge variant="warning" dot label={`${brokenReferences.length} broken reference${brokenReferences.length === 1 ? '' : 's'}`} />
				</summary>
				<ul>
					{#each brokenReferences as item (item.id)}
						<li>{item.description}</li>
					{/each}
				</ul>
			</details>
		{/if}
		<div role="tablist" aria-label="Reference types">
			{#each tabs as label, index (label)}
				<button
					type="button" role="tab" id="{uid}-tab-{index}" aria-controls="{uid}-panel-{index}"
					aria-selected={active === index} tabindex={active === index ? 0 : -1}
					onclick={() => active = index} onkeydown={(event) => switchTab(event, index)}
				>{label}</button>
			{/each}
		</div>

		<div role="tabpanel" id="{uid}-panel-0" aria-labelledby="{uid}-tab-0" hidden={active !== 0} tabindex={locked ? 0 : undefined}>
			{#if active === 0}
				<form novalidate onsubmit={(event) => insertText(event, 'note')}>
					<Select label="Note type" bind:value={noteKind} {disabled} options={[
						{ value: 'footnote', label: 'Footnote' }, { value: 'endnote', label: 'Endnote' },
					]} />
					<Textarea label="Note text" bind:value={noteText} rows={4} required {disabled}
						error={noteError} oninput={() => noteError = ''} />
					<Button type="submit" {disabled}>Add {noteKind}</Button>
				</form>
				<h3>Notes in this document</h3>
				{#if notes.length}
					<ul>
						{#each notes as note (`${note.kind}-${note.id}`)}
							<li>
								<strong>{note.kind === 'footnote' ? 'Footnote' : 'Endnote'} {note.number}</strong>
								<p class="note">{note.text}</p>
							</li>
						{/each}
					</ul>
				{:else}
					<p>No notes yet.</p>
				{/if}
			{/if}
		</div>

		<div role="tabpanel" id="{uid}-panel-1" aria-labelledby="{uid}-tab-1" hidden={active !== 1} tabindex={locked ? 0 : undefined}>
			{#if active === 1}
				<Select label="Citation style" options={styles} bind:value={style} {disabled}
					onchange={(event) => {
						const value = event.currentTarget.value;
						const next = styles.find((item) => item === value);
						if (next) void save({ type: 'setStyle', style: next }, 'Citation style updated.');
					}} />
				<Select label="Source" bind:value={sourceId} disabled={disabled || !sources.length}>
					<option value="">{sources.length ? 'Choose a source' : 'No sources available'}</option>
					{#each sources as source (source.id)}
						<option value={source.id}>{source.title} ({source.id})</option>
					{/each}
				</Select>
				{#if locked && sources.length}
					<ul aria-label="Document sources">
						{#each sources as source (source.id)}
							<li>{source.title} ({source.id})</li>
						{/each}
					</ul>
				{/if}
				<div>
					<Button disabled={disabled || !selectedSource}
						onclick={() => void save({ type: 'insertCitation', sourceId }, 'Citation inserted.')}>
						Insert citation
					</Button>
				</div>
				<h3>Bibliography</h3>
				{#if bibliography.length}
					<ul>
						{#each bibliography as entry (entry.sourceId)}
							<li>{entry.display}</li>
						{/each}
					</ul>
				{:else}
					<p>Cite a source to include it here.</p>
				{/if}
				{#if !hasBibliography}
					<div>
						<Button variant="secondary" disabled={disabled || !bibliography.length}
							onclick={() => void save({ type: 'insertBibliography' }, 'Bibliography inserted.')}>
							Insert bibliography
						</Button>
					</div>
				{/if}
			{/if}
		</div>

		<div role="tabpanel" id="{uid}-panel-2" aria-labelledby="{uid}-tab-2" hidden={active !== 2} tabindex={locked ? 0 : undefined}>
			{#if active === 2}
				<form novalidate onsubmit={(event) => insertText(event, 'caption')}>
					<Select label="Caption label" options={['Figure', 'Table']} bind:value={captionLabel} {disabled} />
					<Input label="Caption text" bind:value={captionText} required {disabled}
						hint="Select a figure or table in the document before adding its caption."
						error={captionError} oninput={() => captionError = ''} />
					<Button type="submit" variant="secondary" {disabled}>Add caption</Button>
				</form>
				<h3>Cross-reference</h3>
				{#if locked && captions.length}
					<ul aria-label="Document captions">
						{#each captions as caption (caption.target)}
							<li><strong>{caption.object}</strong> — {caption.text}</li>
						{/each}
					</ul>
				{/if}
				<Select label="Reference target" bind:value={target} disabled={disabled || !captions.length}>
					<option value="">{captions.length ? 'Choose a caption' : 'No captions available'}</option>
					{#each captions as caption (caption.target)}
						<option value={caption.target}>{caption.object} — {caption.text}</option>
					{/each}
				</Select>
				<Select label="Show" bind:value={referenceKind} disabled={disabled || !selectedCaption} options={[
					{ value: 'object', label: 'Label and number' },
					{ value: 'text', label: 'Caption text' },
					{ value: 'pageNumber', label: 'Page number' },
				]} />
				{#if selectedCaption}
					<p>Preview — {referenceKind === 'object' ? selectedCaption.object
						: referenceKind === 'text' ? selectedCaption.text : selectedCaption.page ?? 'Pending pagination'}</p>
				{/if}
				<div>
					<Button disabled={disabled || !selectedCaption}
						onclick={() => void save({ type: 'insertReference', target, kind: referenceKind }, 'Cross-reference inserted.')}>
						Insert cross-reference
					</Button>
				</div>
			{/if}
		</div>
	{/if}

	{#snippet footer()}
		<div class="feedback">
			<p role="status" aria-live="polite" aria-atomic="true">
				{#if revoked}Access to this document was revoked.
				{:else if locked}Read-only. Editing is unavailable.
				{:else if pending}Saving…
				{:else}{status}{/if}
			</p>
			{#if failure && !revoked}<p role="alert">{failure}</p>{/if}
		</div>
		<Button variant="secondary" onclick={onClose}>Done</Button>
	{/snippet}
</Drawer>

<style>
	[role="tablist"] {
		display: grid;
		grid-template-columns: repeat(3, minmax(0, 1fr));
		border-bottom: 1px solid var(--border-default);
	}
	button {
		padding: var(--space-2) var(--space-1);
		background: transparent;
		border: 0;
		border-bottom: var(--space-0-5) solid transparent;
		color: var(--text-secondary);
		font: inherit;
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
		cursor: pointer;
		text-wrap: balance;
	}
	button:hover, summary:hover { background: var(--surface-hover); }
	button:active { background: var(--surface-pressed); }
	button[aria-selected="true"] {
		color: var(--accent-fg-on-subtle);
		background: var(--surface-selected);
		border-bottom-color: var(--accent);
	}
	:focus-visible { outline: none; box-shadow: var(--focus-ring); }
	[role="tabpanel"]:not([hidden]), form {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
	}
	[role="tabpanel"] { padding-block: var(--space-4); }
	form :global(.sj-btn) { justify-self: start; }
	h3 {
		margin: var(--space-1) 0 0;
		padding-top: var(--space-4);
		border-top: 1px solid var(--border-subtle);
		font-size: var(--text-sm);
		font-weight: var(--weight-semibold);
	}
	p, ul { margin: 0; color: var(--text-secondary); font-size: var(--text-sm); }
	ul { padding: 0; list-style: none; }
	li { padding-block: var(--space-2); }
	li + li { border-top: 1px solid var(--border-subtle); }
	.note { white-space: pre-wrap; }
	summary { cursor: pointer; padding-block: var(--space-2); }
	.feedback { flex: 1; }
	[role="alert"] { color: var(--danger-fg); }

	@media (pointer: coarse), (max-width: 767px) {
		button, summary { min-height: var(--touch-target-min); }
	}

	@media (forced-colors: active) {
		button[aria-selected="true"] { border-bottom-color: Highlight; }
		:focus-visible { outline: 2px solid Highlight; outline-offset: 2px; }
	}
</style>
