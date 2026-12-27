<svelte:options runes={true} />

<script lang="ts">
	import { untrack } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';

	// Inspection can precede bookmark creation. Paragraph indexes are document-wide.
	interface Heading {
		paragraph: number;
		level: number;
		text: string;
		page_number: number;
	}

	interface Branch {
		heading: Heading;
		children: Branch[];
	}

	interface Row {
		heading: Heading;
		parent?: number;
		expanded?: boolean;
		position: number;
		size: number;
	}

	let {
		headings, activeParagraph, dirty = false, readOnly = false, revoked = false,
		onJump, onRegenerate,
	}: {
		headings: readonly Heading[];
		activeParagraph?: number | null;
		/** The editor owns the dirty flag until the refreshed report arrives. */
		dirty?: boolean;
		readOnly?: boolean;
		revoked?: boolean;
		onJump: (paragraph: number) => void;
		onRegenerate?: () => void | Promise<void>;
	} = $props();

	const id = $props.id();
	let search = $state<HTMLInputElement>();
	let query = $state('');
	let focused = $state<number>();
	let refresh = $state<'idle' | 'pending' | 'done' | 'failed'>('idle');
	let request = 0;
	const collapsed = new SvelteSet<number>();
	const filteredCollapsed = new SvelteSet<number>();
	const term = $derived(query.trim().toLowerCase());
	const hiddenBranches = $derived(term ? filteredCollapsed : collapsed);

	const outline = $derived.by(() => {
		const roots: Branch[] = [];
		const stack: Branch[] = [];
		let previous = -1;
		for (const heading of headings) {
			const { paragraph, level, text, page_number } = heading;
			if (!Number.isSafeInteger(paragraph) || paragraph <= previous ||
				!Number.isInteger(level) || level < 1 || level > 9 ||
				!Number.isSafeInteger(page_number) || page_number < 1 ||
				typeof text !== 'string' || !text.trim()) {
				return null;
			}
			previous = paragraph;
			// Word also supports levels 7–9, outside this panel's display range.
			if (level > 6) continue;
			while (stack.length && stack[stack.length - 1].heading.level >= level) stack.pop();
			const branch: Branch = { heading, children: [] };
			const siblings = stack.at(-1)?.children ?? roots;
			siblings.push(branch);
			stack.push(branch);
		}
		return roots;
	});

	const results = $derived.by(() => {
		let matches = 0;
		function filter(branches: Branch[]): Branch[] {
			const kept: Branch[] = [];
			for (const { heading, children } of branches) {
				const hit = heading.text.toLowerCase().includes(term);
				if (hit) matches++;
				const descendants = filter(children);
				if (hit || descendants.length) kept.push({ heading, children: descendants });
			}
			return kept;
		}
		const roots = outline ?? [];
		const branches = term ? filter(roots) : roots;
		return { branches, matches };
	});

	const rows = $derived.by(() => {
		const visible: Row[] = [];
		function append(branches: Branch[], parent?: number) {
			branches.forEach(({ heading, children }, index) => {
				const expanded = children.length ? !hiddenBranches.has(heading.paragraph) : undefined;
				visible.push({ heading, parent, expanded, position: index + 1, size: branches.length });
				if (expanded) append(children, heading.paragraph);
			});
		}
		append(results.branches);
		return visible;
	});

	const tabStop = $derived(
		rows.find(row => row.heading.paragraph === focused) ??
		rows.find(row => row.heading.paragraph === activeParagraph) ?? rows[0]
	);
	const canRefresh = $derived(!revoked && !readOnly && !!outline?.length && refresh !== 'pending');
	const status = $derived.by(() => {
		const messages: string[] = [];
		if (term && outline?.length) {
			const count = results.matches;
			messages.push(count ? `${count} ${count === 1 ? 'match' : 'matches'}.` : 'No matching headings.');
		}
		if (refresh === 'pending') messages.push('Regenerating table of contents…');
		if (refresh === 'done' && !dirty) messages.push('Table of contents regenerated.');
		return messages.join(' ');
	});

	function dismissSuccess() {
		if (refresh === 'done') refresh = 'idle';
	}

	$effect(() => {
		// A refresh can finish while the editor is still confirming the new report.
		if (dirty) untrack(dismissSuccess);
	});

	$effect(() => {
		if (revoked || readOnly) {
			request++;
			refresh = 'idle';
		}
		if (revoked) {
			query = '';
			focused = undefined;
			collapsed.clear();
			filteredCollapsed.clear();
		}
	});

	async function regenerate() {
		if (!canRefresh || !onRegenerate) return;
		const current = ++request;
		refresh = 'pending';
		try {
			await onRegenerate();
			if (current === request) refresh = 'done';
		} catch {
			if (current === request) refresh = 'failed';
		}
	}

	function focusRow(paragraph?: number) {
		if (paragraph !== undefined) document.getElementById(`${id}-row-${paragraph}`)?.focus();
	}

	function toggle(row: Row) {
		const { paragraph } = row.heading;
		focusRow(paragraph);
		if (row.expanded) hiddenBranches.add(paragraph);
		else hiddenBranches.delete(paragraph);
	}

	function searchChanged() {
		dismissSuccess();
		filteredCollapsed.clear();
	}

	function clearSearch(event: KeyboardEvent) {
		event.preventDefault();
		event.stopPropagation();
		query = '';
		searchChanged();
		search?.focus();
	}

	function rowKey(event: KeyboardEvent, row: Row, index: number) {
		if (event.target !== event.currentTarget || revoked || event.isComposing) return;
		if (event.altKey || event.ctrlKey || event.metaKey) return;
		switch (event.key) {
			case 'ArrowDown': focusRow(rows[index + 1]?.heading.paragraph); break;
			case 'ArrowUp': focusRow(rows[index - 1]?.heading.paragraph); break;
			case 'Home': focusRow(rows[0]?.heading.paragraph); break;
			case 'End': focusRow(rows.at(-1)?.heading.paragraph); break;
			case 'ArrowRight':
				if (row.expanded === false) toggle(row);
				else if (row.expanded) focusRow(rows[index + 1]?.heading.paragraph);
				break;
			case 'ArrowLeft':
				if (row.expanded) toggle(row);
				else focusRow(row.parent);
				break;
			case 'Enter':
			case ' ':
				if (!event.repeat) onJump(row.heading.paragraph);
				break;
			case 'Escape': clearSearch(event); return;
			default: return;
		}
		event.preventDefault();
		event.stopPropagation();
	}
</script>

<aside aria-labelledby="{id}-title">
	<header>
		<h2 id="{id}-title">Document outline</h2>
		{#if readOnly && !revoked}<span>Read only</span>{/if}
	</header>
	{#if revoked}
		<p role="alert">Access to this document was revoked.</p>
	{:else}
		<label class="sj-filter-field" for="{id}-search">
			Search headings
			<input
				class="input"
				type="search"
				id="{id}-search"
				bind:this={search}
				bind:value={query}
				disabled={!outline?.length}
				oninput={searchChanged}
				onkeydown={(event) => {
					if (event.isComposing) return;
					if (event.key === 'Escape' && query) clearSearch(event);
					if (event.key === 'ArrowDown' && rows.length) {
						event.preventDefault();
						focusRow(rows[0].heading.paragraph);
					}
				}}
			/>
		</label>

		{#if !outline}
			<p role="alert">Invalid heading data. Reload the document to refresh the outline.</p>
		{:else if !outline.length}
			<p>Apply a Heading 1–6 style to see it here.</p>
		{:else if rows.length}
			<div class="tree" role="tree" aria-label="Headings">
				{#each rows as row, index (row.heading.paragraph)}
					{@const heading = row.heading}
					{@const current = activeParagraph === heading.paragraph}
					<div
						role="treeitem"
						id="{id}-row-{heading.paragraph}"
						aria-label="{heading.text}, page {heading.page_number}"
						aria-level={heading.level}
						aria-posinset={row.position}
						aria-setsize={row.size}
						aria-current={current ? 'location' : undefined}
						aria-selected={current}
						aria-expanded={row.expanded}
						tabindex={row === tabStop ? 0 : -1}
						class="row"
						style:padding-inline-start="calc({heading.level - 1} * var(--space-3))"
						onfocus={() => focused = heading.paragraph}
						onkeydown={(event) => rowKey(event, row, index)}
						onclick={(event) => {
							event.currentTarget.focus();
							if (!revoked) onJump(heading.paragraph);
						}}
					>
						{#if row.expanded !== undefined}
							<button
								type="button"
								class="btn btn--ghost toggle"
								tabindex="-1"
								aria-label="{row.expanded ? 'Collapse' : 'Expand'} {heading.text}"
								aria-expanded={row.expanded}
								onclick={(event) => {
									event.stopPropagation();
									toggle(row);
								}}
							>
								<svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24"
									fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">
									<path d={row.expanded ? 'm6 9 6 6 6-6' : 'm9 6 6 6-6 6'} />
								</svg>
							</button>
						{:else}
							<span class="toggle"></span>
						{/if}
						<span class="text" dir="auto">{heading.text}</span>
						<span class="page">{heading.page_number}</span>
					</div>
				{/each}
			</div>
		{/if}

		<p role="status" aria-live="polite" aria-atomic="true">{#if status}{status}{/if}</p>
		{#if refresh === 'failed'}
			<p role="alert">Could not regenerate the table of contents. Try again.</p>
		{/if}
		<footer>
			<h3>Table of contents</h3>
			{#if dirty}<span class="badge badge--pending">Out of date</span>{/if}
			<button class="btn btn--secondary" type="button" disabled={!canRefresh || !onRegenerate}
				aria-busy={refresh === 'pending'} onclick={() => void regenerate()}>
				Regenerate TOC
			</button>
		</footer>
	{/if}
</aside>

<style>
	aside {
		display: flex;
		flex-direction: column;
		min-width: 0;
		min-height: 0;
		max-height: 100%;
		padding: var(--space-3);
		gap: var(--space-3);
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
	}
	header, footer {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
	}
	h2, h3 {
		margin: 0;
		font-size: var(--text-md);
		font-weight: var(--weight-semibold);
	}
	h2 { font-size: var(--text-lg); }
	footer {
		border-top: 1px solid var(--border-default);
		padding-top: var(--space-3);
	}
	footer button { width: 100%; }
	.badge {
		font-size: var(--text-sm);
		text-transform: none;
		letter-spacing: normal;
		height: var(--tag-height);
	}
	.badge::before {
		content: '';
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		background: var(--warning-solid);
	}
	p { margin: 0; color: var(--text-secondary); }
	[role="alert"] { color: var(--danger-fg); }
	[role="status"]:empty { position: absolute; }
	.tree { overflow-y: auto; padding: var(--space-1); }
	.row {
		display: flex;
		align-items: center;
		min-height: var(--row-height);
		border-inline-start: var(--space-0-5) solid transparent;
		border-radius: var(--radius-sm);
		cursor: pointer;
		transition: background var(--duration-fast) var(--ease-out);
	}
	.row:hover { background: var(--surface-hover); }
	.row:active { background: var(--surface-pressed); }
	.row[aria-current] {
		background: var(--surface-selected);
		border-inline-start-color: var(--accent);
		color: var(--accent-fg-on-subtle);
		font-weight: var(--weight-semibold);
	}
	.row:focus-visible { outline: none; box-shadow: var(--focus-ring); }
	.toggle { flex: 0 0 var(--control-height); padding: 0; }
	.text { flex: 1; overflow-wrap: anywhere; }
	.page {
		padding-inline: var(--space-2);
		font-family: var(--font-mono);
		font-variant-numeric: tabular-nums;
		color: var(--text-secondary);
	}

	@media (pointer: coarse), (max-width: 767px) {
		.row, button, input { min-height: var(--touch-target-min); }
		.toggle { flex-basis: var(--touch-target-min); }
	}

	@media (forced-colors: active) {
		button, input, footer { border-color: ButtonBorder; }
		.row[aria-current] { border-inline-start-color: Highlight; }
		.row:focus-visible, button:focus-visible, input:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: 2px;
		}
		:disabled { color: GrayText; border-color: GrayText; }
	}
</style>
