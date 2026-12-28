<svelte:options runes={true} />

<script lang="ts">
	import { SvelteSet } from 'svelte/reactivity';
	import Icon from '$lib/components/Icon.svelte';
	import { Badge, Checkbox, IconButton } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { copy } from './copy';
	import { buildOutline, validateReferences, validateToc } from './validator';
	import type { Caption, CrossReference, Heading, OutlineNode, TocEntry } from './validator';

	interface Props {
		headings: readonly Heading[];
		/** Omit when the editor has no cached full-depth TOC to compare. */
		entries?: readonly TocEntry[];
		captions: readonly Caption[];
		references: readonly CrossReference[];
		activeParagraph?: number | null;
		onJump: (paragraph: number) => void;
	}

	interface Row {
		heading: Heading;
		parent?: number;
		depth: number;
		position: number;
		size: number;
		expanded?: boolean;
	}

	let { headings, entries, captions, references, activeParagraph, onJump }: Props = $props();
	const id = $props.id();
	const labels = $derived(copy[$locale]);
	const tone = { current: 'success', stale: 'warning', broken: 'danger', pending: 'info' } as const;
	const outline = $derived(buildOutline(headings));
	const toc = $derived(outline && entries ? validateToc(headings, entries) : null);
	const report = $derived(validateReferences(captions, references));
	let issuesOnly = $state(false);
	const shown = $derived(issuesOnly
		? report.results.filter(({ check }) => check.state !== 'current')
		: report.results);

	let focused = $state<number>();
	const collapsed = new SvelteSet<number>();
	const rows = $derived.by(() => {
		const visible: Row[] = [];
		function append(nodes: OutlineNode[], depth: number, parent?: number) {
			nodes.forEach(({ heading, children }, index) => {
				const expanded = children.length ? !collapsed.has(heading.paragraph) : undefined;
				visible.push({ heading, parent, depth, position: index + 1, size: nodes.length, expanded });
				if (expanded) append(children, depth + 1, heading.paragraph);
			});
		}
		append(outline ?? [], 1);
		return visible;
	});
	const tabStop = $derived(rows.find(row => row.heading.paragraph === focused) ??
		rows.find(row => row.heading.paragraph === activeParagraph) ?? rows[0]);

	function focusRow(paragraph?: number) {
		if (paragraph !== undefined) document.getElementById(`${id}-row-${paragraph}`)?.focus();
	}

	function toggle(row: Row) {
		const paragraph = row.heading.paragraph;
		focusRow(paragraph);
		if (row.expanded) collapsed.add(paragraph);
		else collapsed.delete(paragraph);
	}

	function navigate(event: KeyboardEvent, row: Row, index: number) {
		if (event.target !== event.currentTarget || event.isComposing ||
			event.ctrlKey || event.metaKey || event.altKey || event.shiftKey) return;
		switch (event.key) {
			case 'ArrowDown': focusRow(rows[index + 1]?.heading.paragraph); break;
			case 'ArrowUp': focusRow(rows[index - 1]?.heading.paragraph); break;
			case 'Home': focusRow(rows[0].heading.paragraph); break;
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
			default: return;
		}
		event.preventDefault();
		event.stopPropagation();
	}
</script>

<aside lang={$locale} aria-labelledby="{id}-title">
	<header>
		<h2 id="{id}-title">{labels.title}</h2>
		{#if toc}
			<Badge variant={tone[toc]} dot label={labels.toc[toc]} />
		{/if}
	</header>

	{#if !outline}
		<p role="alert">{labels.invalid}</p>
	{:else if !rows.length}
		<p>{labels.empty}</p>
	{:else}
		<div role="tree" aria-label={labels.headings}>
			{#each rows as row, index (row.heading.paragraph)}
				{@const heading = row.heading}
				{@const active = activeParagraph === heading.paragraph}
				<div
					role="treeitem"
					id="{id}-row-{heading.paragraph}"
					aria-label={labels.row(heading)}
					aria-level={row.depth}
					aria-posinset={row.position}
					aria-setsize={row.size}
					aria-expanded={row.expanded}
					aria-current={active ? 'location' : undefined}
					aria-selected={active}
					tabindex={tabStop === row ? 0 : -1}
					style:padding-inline-start="calc({row.depth - 1} * var(--space-3))"
					onfocus={() => focused = heading.paragraph}
					onkeydown={event => navigate(event, row, index)}
					onclick={event => {
						event.currentTarget.focus();
						onJump(heading.paragraph);
					}}
				>
					<span class="disclosure">
						{#if row.expanded !== undefined}
							<IconButton
								label={`${row.expanded ? labels.collapse : labels.expand} ${heading.text}`}
								tabindex={-1}
								aria-expanded={row.expanded}
								onclick={event => {
									event.stopPropagation();
									toggle(row);
								}}
							>
								<Icon name={row.expanded ? 'ChevronDown' : 'ChevronRight'} size={16} strokeWidth={1.75} />
							</IconButton>
						{/if}
					</span>
					<bdi>{heading.text}</bdi>
					<span class="page">{heading.page_number}</span>
				</div>
			{/each}
		</div>
	{/if}

	<section aria-labelledby="{id}-references">
		<header>
			<h3 id="{id}-references">{labels.references}</h3>
			{#if references.length}
				<Checkbox label={labels.issuesOnly} bind:checked={issuesOnly} />
			{/if}
		</header>
		<p role="status" aria-live="polite" aria-atomic="true">
			{#if !references.length}
				{labels.none}
			{:else if !shown.length}
				{labels.clear}
			{:else}
				{labels.summary(shown.length, references.length, report.counts)}
			{/if}
		</p>
		{#if shown.length}
			<ul>
				{#each shown as result (result)}
					{@const { reference, check } = result}
					<li>
						<div class="field">
							<strong>{labels[reference.label]} · {labels[reference.kind]}</strong>
							<Badge dot variant={tone[check.state]} label={labels[check.state]} />
						</div>
						<p class="meta"><bdi>{reference.id}</bdi> · <bdi>{reference.target}</bdi></p>
						<p class="value"><span>{labels.cached}</span> <bdi>{reference.cached || labels.blank}</bdi></p>
						{#if check.state === 'stale'}
							<p class="value"><span>{labels.expected}</span> <strong><bdi>{check.expected || labels.blank}</bdi></strong></p>
						{:else if check.state === 'broken'}
							<p class="problem">{labels[check.reason]}</p>
						{/if}
					</li>
				{/each}
			</ul>
		{/if}
	</section>
</aside>

<style>
	aside, section, li {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-2);
	}
	aside {
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
		padding: var(--space-3);
		overflow-wrap: anywhere;
	}
	header, .field {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
	}
	h2, h3, p, ul { margin: 0; }
	h2 { font-size: var(--text-lg); }
	h3 { font-size: var(--text-md); }
	h2, h3, strong { font-weight: var(--weight-semibold); }
	p { color: var(--text-secondary); }
	[role="alert"], .problem { color: var(--danger-fg); }
	[role="tree"] {
		padding: var(--space-1);
		max-block-size: calc(10 * var(--row-height));
		overflow-y: auto;
	}
	[role="treeitem"] {
		display: flex;
		align-items: center;
		min-height: var(--row-height);
		border-radius: var(--radius-sm);
		cursor: pointer;
		transition: background-color var(--duration-fast) var(--ease-out);
	}
	[role="treeitem"]:hover { background-color: var(--surface-hover); }
	[role="treeitem"]:active { background-color: var(--surface-pressed); }
	[role="treeitem"][aria-current] {
		background-color: var(--surface-selected);
		color: var(--accent-fg-on-subtle);
		font-weight: var(--weight-semibold);
	}
	[role="treeitem"]:focus-visible { outline: none; box-shadow: var(--focus-ring); }
	.disclosure { flex: 0 0 var(--control-height); }
	.page {
		margin-inline-start: auto;
		padding-inline: var(--space-2);
		font-variant-numeric: tabular-nums;
	}
	section, li + li { border-block-start: var(--space-0-5) solid var(--border-subtle); }
	section { padding-block-start: var(--space-3); }
	ul { padding: 0; list-style: none; }
	li { padding-block: var(--space-2); gap: var(--space-1); }
	.meta, .value span { color: var(--text-caption); }
	.meta { font-family: var(--font-mono); }
	.value span { margin-inline-end: var(--space-1); }
	.value bdi { white-space: pre-wrap; }
	aside :global(.badge) { font-size: var(--text-sm); white-space: normal; height: auto; }

	@media (pointer: coarse), (width < 48rem) {
		[role="treeitem"], header :global(.sj-check) { min-height: var(--touch-target-min); }
		.disclosure { flex-basis: var(--touch-target-min); }
	}

	@media (forced-colors: active) {
		section, li + li { border-color: ButtonBorder; }
		[role="treeitem"][aria-current] { text-decoration: underline; }
		[role="treeitem"]:focus-visible {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
		}
	}
</style>
