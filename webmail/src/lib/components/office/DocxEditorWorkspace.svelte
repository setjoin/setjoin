<svelte:options runes={true} />

<script lang="ts">
	import { tick, untrack } from 'svelte';
	import { on } from 'svelte/events';
	import {
		createDocxEditorStore, type BlockKind, type DocxAdmission, type DocxDocument,
		type InlineStyle, type SaveDocxVersion
	} from '$lib/office/docxEditorStore.svelte';

	interface Props {
		document: DocxDocument;
		admission: DocxAdmission;
		onSave: SaveDocxVersion;
		onCancel?: (dirty: boolean) => void;
	}

	let { document: source, admission, onSave, onCancel }: Props = $props();
	const id = $props.id();
	const kinds: Record<BlockKind, string> = {
		paragraph: 'Paragraph', heading: 'Heading', quote: 'Quote', list: 'List item'
	};
	const styles = ['bold', 'italic', 'underline'] as const;
	const labels = { bold: 'Bold', italic: 'Italic', underline: 'Underline' };
	const revoked = $derived(admission.mode === 'revoked');
	// Keep the draft across permission updates and equivalent parent rerenders.
	// A different source version or revocation starts a separate editing session.
	const identity = $derived(revoked ? null : source.nodeId + '/' + source.versionId);
	const editor = $derived(identity === null ? null : untrack(() =>
		createDocxEditorStore(source, () => admission.mode === 'edit')
	));
	let root!: HTMLDivElement;
	let field: HTMLTextAreaElement | undefined = $state();
	let range = $state({ start: 0, end: 0 });
	let tool = $state<InlineStyle>('bold');
	const selected = $derived(editor?.selection(range.start, range.end) ?? []);

	function pressed(style: InlineStyle): boolean | 'mixed' {
		if (selected.every(run => run[style])) return true;
		return selected.some(run => run[style]) ? 'mixed' : false;
	}

	function readRange() {
		if (field) range = { start: field.selectionStart, end: field.selectionEnd };
	}

	function resetRange() {
		range = { start: 0, end: 0 };
		field?.setSelectionRange(0, 0);
	}

	function format(style: InlineStyle) {
		if (!field || !editor?.writable) return;
		readRange();
		editor.toggle(style, range.start, range.end);
		field.focus();
	}

	async function editBlock(action: () => void) {
		action();
		await tick();
		resetRange();
		field?.focus();
	}

	function save() {
		if (editor) void editor.save(onSave);
	}

	function keydown(event: KeyboardEvent) {
		if (!editor || event.isComposing || event.defaultPrevented || event.altKey) return;
		const key = event.key.toLowerCase();
		if (event.ctrlKey || event.metaKey) {
			if (key !== 'z' && (key !== 's' || event.shiftKey)) return;
			event.preventDefault();
			event.stopPropagation();
			if (key === 's') save();
			else if (event.shiftKey ? editor.canRedo : editor.canUndo) {
				void editBlock(event.shiftKey ? editor.redo : editor.undo);
			}
			return;
		}
		const target = event.target;
		if (!(target instanceof HTMLElement)) return;
		if (event.key === 'Escape' && target === field) {
			event.preventDefault();
			event.stopPropagation();
			resetRange();
			root.querySelector<HTMLButtonElement>('[data-current]')?.focus();
			return;
		}
		const toolbar = target.hasAttribute('data-style');
		if (!toolbar && !target.hasAttribute('data-block')) return;
		const next = toolbar ? 'ArrowRight' : 'ArrowDown';
		const previous = toolbar ? 'ArrowLeft' : 'ArrowUp';
		if (![next, previous, 'Home', 'End'].includes(event.key)) return;
		event.preventDefault();
		const buttons = Array.from(root.querySelectorAll<HTMLElement>(toolbar ? '[data-style]' : '[data-block]'));
		const step = event.key === next ? 1 : -1;
		const index = event.key === 'Home' ? 0 : event.key === 'End' ? buttons.length - 1
			: (buttons.indexOf(target) + step + buttons.length) % buttons.length;
		buttons[index].focus();
	}

	$effect(() => on(root, 'keydown', keydown));
	$effect(() => {
		if (editor) resetRange();
	});
</script>

<div bind:this={root} class="workspace" role="region" aria-label="Word document editor">
	{#if admission.mode !== 'edit'}
		<div class="notice" role="alert">
			<strong>{revoked ? 'Access revoked' : 'Read-only'}</strong>
			{#each admission.reasons as reason, index (index)}
				<p>{reason}</p>
			{/each}
		</div>
	{/if}
	{#if editor}
		{@const session = editor}
		{@const current = session.current}
		<header>
			<div class="title">
				<h2>{source.name}</h2>
				<div role="status" aria-live="polite" aria-atomic="true">
					Version {session.versionId} ·
					{session.saving ? 'Saving new version…' : session.dirty ? 'Unsaved changes' : 'No unsaved changes'}
				</div>
			</div>
			{#if onCancel}
				<button type="button" disabled={session.saving} onclick={() => onCancel?.(session.dirty)}>Close</button>
			{/if}
			<button type="button" class="save" disabled={!session.writable || !session.dirty}
				aria-keyshortcuts="Control+s Meta+s" onclick={save}>Save new version</button>
		</header>
		{#if session.error}
			<p class="error" role="alert">{session.error}</p>
		{/if}
		<div class="panes" aria-busy={session.saving}>
			<div class="paper">
				{#each current.sections as section, s (s)}
					<h3>{section.title || 'Section ' + (s + 1)}</h3>
					<ol aria-label={section.title || 'Section ' + (s + 1)}>
						{#each section.blocks as block, b (b)}
							{@const active = current.section === s && current.block === b}
							<li>
								<button type="button" data-block data-current={active ? '' : undefined}
									class="block {block.kind}" aria-current={active ? 'true' : undefined}
									aria-controls="{id}-text" onclick={() => {
										void editBlock(() => session.select(s, b));
									}}>
									<span class="number" aria-hidden="true">{b + 1}</span>
									<span class="content">
										{#if !block.runs[0].text}
											<span class="empty">Empty {kinds[block.kind].toLowerCase()}</span>
										{:else}
											{#each block.runs as run, r (r)}
												<span class:bold={run.bold} class:italic={run.italic}
													class:underline={run.underline}>{run.text}</span>
											{/each}
										{/if}
									</span>
								</button>
							</li>
						{/each}
					</ol>
				{/each}
			</div>
			<div class="panel">
				<div class="row">
					<button type="button" disabled={!session.canUndo} aria-keyshortcuts="Control+z Meta+z"
						onclick={() => void editBlock(session.undo)}>Undo</button>
					<button type="button" disabled={!session.canRedo} aria-keyshortcuts="Control+Shift+z Meta+Shift+z"
						onclick={() => void editBlock(session.redo)}>Redo</button>
				</div>
				<div class="row">
					<label for="{id}-kind">Block type</label>
					<select id="{id}-kind" value={session.active.kind} disabled={!session.writable}
						onchange={event => session.setKind(event.currentTarget.value as BlockKind)}>
						{#each Object.entries(kinds) as [value, label] (value)}
							<option {value}>{label}</option>
						{/each}
					</select>
				</div>
				<div class="row" role="toolbar" aria-label="Text formatting">
					{#each styles as style (style)}
						<button type="button" data-style class={style} tabindex={tool === style ? 0 : -1}
							aria-pressed={pressed(style)} disabled={!session.writable}
							onfocus={() => tool = style} onclick={() => format(style)}>{labels[style]}</button>
					{/each}
				</div>
				<label for="{id}-text">Section {current.section + 1} · Paragraph {current.block + 1}</label>
				<textarea id="{id}-text" bind:this={field} rows="7" readonly={!session.writable}
					aria-describedby="{id}-hint" value={session.text}
					onselect={readRange} onkeyup={readRange} onclick={readRange}
					oninput={event => {
						const input = event.currentTarget;
						session.replaceText(input.value, input.selectionStart);
						readRange();
					}}></textarea>
				<p id="{id}-hint">{session.writable ? 'Select text to format it, or format the whole paragraph. ' : ''}Press Escape to return to the document.</p>
				<div class="row">
					<button type="button" disabled={!session.writable}
						onclick={() => void editBlock(session.add)}>Add paragraph</button>
					<button type="button" disabled={!session.canRemove}
						onclick={() => void editBlock(session.remove)}>Remove paragraph</button>
				</div>
			</div>
		</div>
		<footer>
			<span>{session.counts.words} {session.counts.words === 1 ? 'word' : 'words'}</span>
			<span>{session.counts.characters} {session.counts.characters === 1 ? 'character' : 'characters'}</span>
			<span>Saving creates a new version. The original stays unchanged.</span>
		</footer>
	{:else if onCancel}
		<button type="button" onclick={() => onCancel?.(false)}>Close</button>
	{/if}
</div>

<style>
	.workspace {
		container-type: inline-size;
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
	}
	header, footer, .row {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
	}
	header, footer, .notice, .error { padding: var(--space-3) var(--space-4); }
	.title { flex: 1; min-width: 0; overflow-wrap: anywhere; }
	h2, h3, p, ol { margin: 0; }
	h2 { font-size: var(--text-lg); }
	h3, footer, p, [role="status"], .number, .empty { color: var(--text-secondary); }
	h3 { font-size: var(--text-sm); overflow-wrap: anywhere; }
	ol { list-style: none; padding: var(--space-2) 0 var(--space-4); }
	footer { gap: var(--space-4); }
	.notice { color: var(--warning-fg); background: var(--warning-bg); }
	.error { color: var(--danger-fg); background: var(--danger-bg); }
	.panes {
		display: grid;
		grid-template-columns: minmax(0, 1fr) var(--drawer-width-compact);
		border-block: 1px solid var(--border-default);
	}
	.paper { padding: var(--space-6); max-height: 65vh; overflow: auto; }
	.panel {
		display: flex;
		flex-direction: column;
		gap: var(--space-3);
		padding: var(--space-4);
		border-inline-start: 1px solid var(--border-default);
		background: var(--surface-page);
	}
	button, textarea, select {
		font: inherit;
		color: inherit;
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		min-height: var(--control-height);
		padding: var(--space-1) var(--space-3);
	}
	textarea { resize: vertical; font-size: var(--text-md); line-height: var(--leading-relaxed); }
	button { cursor: pointer; font-weight: var(--weight-medium); }
	button:enabled:hover { background: var(--surface-hover); }
	button:enabled:active { background: var(--surface-active); }
	button:disabled, select:disabled { opacity: 0.5; cursor: not-allowed; }
	:is(button, textarea, select):focus-visible { outline: none; box-shadow: var(--focus-ring); }
	.save { color: var(--text-inverse); background: var(--accent); border-color: transparent; }
	.save:enabled:hover { background: var(--accent-solid-hover); }
	.save:enabled:active { background: var(--accent-solid-active); }
	.block {
		display: flex;
		align-items: baseline;
		width: 100%;
		gap: var(--space-3);
		padding: var(--space-2);
		border-color: transparent;
		text-align: start;
		font-size: var(--text-lg);
		font-weight: var(--weight-regular);
		line-height: var(--leading-relaxed);
	}
	.number { font-size: var(--text-xs); font-variant-numeric: tabular-nums; }
	.content { white-space: pre-wrap; overflow-wrap: anywhere; }
	.heading { font-size: var(--text-xl); font-weight: var(--weight-semibold); }
	.list .content::before { content: '• '; }
	.quote .content { border-inline-start: 2px solid var(--border-accent); padding-inline-start: var(--space-3); }
	.bold { font-weight: var(--weight-bold); }
	.italic { font-style: italic; }
	.underline { text-decoration: underline; }
	[data-current], [aria-pressed="true"], [aria-pressed="mixed"] {
		color: var(--accent-fg-on-subtle);
		background: var(--surface-selected);
		border-color: var(--border-accent);
	}
	[data-current] { border-inline-start: 3px solid var(--accent); }
	[aria-pressed="mixed"] { border-style: dashed; }

	@container (max-width: 767px) {
		.panes { grid-template-columns: minmax(0, 1fr); }
		.paper { max-height: 32vh; padding: var(--space-3); }
		.panel { border-inline-start: none; border-top: 1px solid var(--border-default); }
		.title { flex-basis: 100%; }
	}

	@media (pointer: coarse), (max-width: 767px) {
		button, select { min-height: var(--touch-target-min); min-width: var(--touch-target-min); }
	}

	@media (forced-colors: active) {
		:is(button, textarea, select):focus-visible { outline: 2px solid Highlight; outline-offset: 2px; }
		.workspace, .panes, .panel, button, textarea, select { border-color: ButtonBorder; }
		[data-current], [aria-pressed="true"], [aria-pressed="mixed"] { border-color: Highlight; }
		button:disabled, select:disabled { opacity: 1; color: GrayText; border-color: GrayText; }
	}
</style>
