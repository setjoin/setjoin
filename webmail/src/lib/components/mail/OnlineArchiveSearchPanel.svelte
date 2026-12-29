<svelte:options runes={true} />

<script lang="ts">
	import { SvelteSet } from 'svelte/reactivity';
	import { Badge, Button, Input } from '$lib/components/ui';
	import {
		revalidateOnlineArchiveSearch, searchOnlineArchive,
		type OnlineArchiveBatch, type OnlineArchiveMessage, type OnlineArchiveResult,
		type OnlineArchiveSession
	} from '$lib/mail/onlineArchiveSearch';

	// Folder metadata comes from the same snapshot. Only supply discoverable folders.
	interface ArchiveBatch extends OnlineArchiveBatch {
		readonly folders?: readonly { id: string; name: string }[];
		readonly rows: readonly (OnlineArchiveMessage & { readonly folderId?: string })[];
	}

	let { session, batch, pageSize = 20 }: {
		session: OnlineArchiveSession | null;
		batch: ArchiveBatch | null;
		pageSize?: number;
	} = $props();

	const id = $props.id();
	let query = $state('');
	let from = $state('');
	let before = $state('');
	let folder = $state('');
	let result = $state.raw<OnlineArchiveResult | null>(null);
	let cursors = $state.raw<OnlineArchiveResult['nextCursor'][]>([]);

	function validFolders(folders: ArchiveBatch['folders']) {
		if (folders === undefined) return true;
		if (!Array.isArray(folders)) return false;
		const ids = new SvelteSet<string>();
		for (const folder of folders) {
			if (typeof folder?.id !== 'string' || !folder.id.trim() || ids.has(folder.id)
				|| typeof folder.name !== 'string' || !folder.name.trim()) return false;
			ids.add(folder.id);
		}
		return true;
	}

	const available = $derived(session?.scope === 'online-archive' &&
		session.source?.scope === 'online-archive' && session.source.canRead === true &&
		batch?.scope === 'online-archive' && validFolders(batch.folders));
	const page = $derived(result && revalidateOnlineArchiveSearch(session, result));
	const tabs = $derived([{ id: '', name: 'All folders' }, ...(available ? batch?.folders ?? [] : [])]);
	const active = $derived(tabs.findIndex(tab => tab.id === folder));
	const invalid = $derived(page?.ok === false && page.reason === 'invalid-filter');
	const badRange = $derived(Boolean(from && before && from >= before));

	function clearPage() {
		result = null;
		cursors = [];
		folder = '';
	}

	function reset() {
		clearPage();
		query = from = before = '';
	}

	// A replacement snapshot must never inherit a query, count or continuation.
	const context = $derived({ session, batch, pageSize, available });
	let previous: typeof context | undefined;
	$effect.pre(() => {
		if (previous !== context || (result?.ok && !page?.ok)) {
			previous = context;
			reset();
		}
	});

	function search(history: typeof cursors = []) {
		if (!available || !batch) return;
		const scoped = folder
			? { ...batch, rows: batch.rows.filter(row => row.folderId === folder) }
			: batch;
		result = searchOnlineArchive(session, scoped, {
			text: query, from: from || undefined, before: before || undefined, limit: pageSize
		}, history.at(-1) ?? undefined);
		cursors = result.ok ? history : [];
	}

	function choose(index: number) {
		folder = tabs[index].id;
		search();
	}

	function navigate(event: KeyboardEvent) {
		if (event.defaultPrevented || event.isComposing || event.keyCode === 229) return;
		let next: number;
		switch (event.key) {
			case 'ArrowRight': next = (active + 1) % tabs.length; break;
			case 'ArrowLeft': next = (active + tabs.length - 1) % tabs.length; break;
			case 'Home': next = 0; break;
			case 'End': next = tabs.length - 1; break;
			default: return;
		}
		event.preventDefault();
		choose(next);
		document.getElementById(id + '-tab-' + next)?.focus();
	}
</script>

<section aria-labelledby="{id}-title">
	<header>
		<h2 id="{id}-title">Search archived mail</h2>
		<Badge variant="accent" dot label="Online archive" />
		<span class="lock">
			<svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none"
				stroke="currentColor" stroke-width="1.75" stroke-linecap="round">
				<rect x="4" y="10" width="16" height="11" rx="2" />
				<path d="M7 10V7a5 5 0 0 1 10 0v3M12 15v2" />
			</svg>
			Retention lock · Read-only
		</span>
	</header>
	<form role="search" aria-label="Online archive" novalidate
		onsubmit={event => { event.preventDefault(); search(); }}>
		<div class="query">
			<Input type="search" label="Search subject or message" required maxlength={256}
				bind:value={query} disabled={!available} autocomplete="off" oninput={clearPage}
				aria-invalid={invalid && !badRange} aria-describedby="{id}-status"
				onkeydown={event => {
					if (event.defaultPrevented || event.isComposing || event.keyCode === 229) return;
					if (event.key === 'Escape' && (query || from || before || result)) {
						event.preventDefault();
						event.stopPropagation();
						reset();
					}
				}} />
		</div>
		<div class="sj-filter-field">
			<Input type="date" label="Received from" bind:value={from} disabled={!available}
				oninput={clearPage} aria-invalid={invalid && badRange} aria-describedby="{id}-status" />
		</div>
		<div class="sj-filter-field">
			<Input type="date" label="Before" bind:value={before} disabled={!available}
				oninput={clearPage} aria-invalid={invalid && badRange} aria-describedby="{id}-status" />
		</div>
		<Button type="submit" disabled={!available}>Search</Button>
		<Button variant="ghost" disabled={!available} onclick={reset}>Clear</Button>
	</form>

	{#if page?.ok && tabs.length > 1}
		<div role="tablist" aria-label="Archive folders">
			{#each tabs as tab, index (tab.id)}
				<button type="button" role="tab" id="{id}-tab-{index}" aria-controls="{id}-results"
					aria-selected={active === index} tabindex={active === index ? 0 : -1}
					onclick={() => choose(index)} onkeydown={navigate}>{tab.name}</button>
			{/each}
		</div>
	{/if}
	<p id="{id}-status" role="status" aria-live="polite" aria-atomic="true">
		{#if !available}
			Online archive unavailable. Check your access.
		{:else if !page}
			Search only the online archive. Your live inbox is excluded.
		{:else if invalid}
			{badRange ? 'Choose a start date earlier than the end date.' : 'Enter a search term of 1 to 256 characters.'}
		{:else if !page.ok}
			Archive data changed or is unavailable. Refresh the archive and try again.
		{:else if !page.total}
			No matching messages. Try another folder or date range.
		{:else}
			{cursors.length * pageSize + 1}–{cursors.length * pageSize + page.hits.length} of {page.total}
			{page.total === 1 ? 'message' : 'messages'}
		{/if}
	</p>
	{#if available && page?.ok}
		{#snippet results()}
			{#if page?.ok && page.total}
				<ol aria-label="Archive results" start={cursors.length * pageSize + 1}>
					{#each page.hits as hit (hit.id)}
						<li>
							<div class="subject">
								<strong dir="auto">{hit.subject || '(No subject)'}</strong>
								<time datetime={hit.receivedOn}>{hit.receivedOn}</time>
							</div>
							<p dir="auto">{hit.snippet}</p>
						</li>
					{/each}
				</ol>
			{/if}
		{/snippet}
		{#if tabs.length > 1}
			<div id="{id}-results" role="tabpanel" tabindex="0" aria-labelledby="{id}-tab-{active}">
				{@render results()}
			</div>
		{:else}
			{@render results()}
		{/if}
		{#if page.total > pageSize}
			<nav aria-label="Archive pages">
				<Button variant="secondary" disabled={!cursors.length}
					onclick={() => search(cursors.slice(0, -1))}>Previous page</Button>
				<Button variant="secondary" disabled={!page.nextCursor}
					onclick={() => { if (page?.nextCursor) search([...cursors, page.nextCursor]); }}>Next page</Button>
			</nav>
		{/if}
	{/if}
</section>

<style>
	section {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		padding: var(--space-4);
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-inline-start: var(--space-1) solid var(--accent);
		border-radius: var(--radius-md);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	header, form, nav, .subject, [role="tablist"] {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	h2, p, ol { margin: 0; }
	h2 { font-size: var(--text-lg); }
	.lock {
		display: inline-flex;
		align-items: center;
		gap: var(--space-1);
		padding: var(--space-1) var(--space-2);
		border-radius: var(--radius-sm);
		color: var(--warning-fg);
		background: var(--warning-bg);
	}
	form { align-items: end; }
	.query { flex: 2 1 var(--drawer-width-compact); min-width: 0; }
	.sj-filter-field { flex: 1 1 var(--menu-min-width); }
	[role="tablist"] { border-bottom: 1px solid var(--border-default); }
	[role="tab"] {
		padding: 0 var(--space-3);
		min-height: var(--tab-height);
		font: inherit;
		color: var(--text-secondary);
		background: transparent;
		border: 0;
		border-bottom: 2px solid transparent;
		cursor: pointer;
	}
	[role="tab"]:hover { background: var(--surface-hover); }
	[role="tab"][aria-selected="true"] {
		border-bottom-color: var(--accent);
		color: var(--accent-fg-on-subtle);
		background: var(--surface-selected);
		font-weight: var(--weight-semibold);
	}
	[role="tab"]:active { background: var(--surface-pressed); }
	:focus-visible { outline: none; box-shadow: var(--focus-ring); }
	ol { padding: 0; list-style: none; }
	li { padding: var(--list-item-py) 0; border-top: 1px solid var(--border-subtle); }
	.subject { justify-content: space-between; margin-bottom: var(--space-1); }
	p, time { color: var(--text-secondary); }
	time { font-variant-numeric: tabular-nums; }
	nav { justify-content: flex-end; }

	@media (pointer: coarse), (width <= 767px) {
		[role="tab"] { min-height: var(--touch-target-min); min-width: var(--touch-target-min); }
	}

	@media (forced-colors: active) {
		section, .lock { border: 1px solid ButtonBorder; }
		[role="tab"][aria-selected="true"] { border-bottom-color: Highlight; }
		:focus-visible { outline: 2px solid Highlight; outline-offset: 2px; }
	}
</style>
