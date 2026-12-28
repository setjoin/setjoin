<svelte:options runes={true} />

<script lang="ts">
	import { Button, Input, Select } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { pageSize, searchMailbox, type PageCursor, type SearchScope, type SearchSession } from './archiveSearch';
	import { copy } from './copy';

	let { session }: { session: SearchSession | null } = $props();

	const id = $props.id();
	const labels = $derived(copy[$locale]);
	const number = $derived(new Intl.NumberFormat($locale));
	const date = $derived(new Intl.DateTimeFormat($locale, { dateStyle: 'medium', timeZone: 'UTC' }));
	let scope = $state<SearchScope>('primary');
	let query = $state('');
	let history = $state.raw<PageCursor[]>([]);

	const identity = $derived(session && JSON.stringify([
		session.userId, session.accountId, session.primaryMailboxId, session.generation
	]));
	// Continuations belong to a single query and discovery snapshot.
	const mailbox = $derived(session?.mailboxes[scope]);
	const request = $derived({
		identity, scope, query, mailbox, revision: mailbox?.source?.revision, canRead: mailbox?.source?.canRead
	});
	let previousIdentity: string | null | undefined;
	$effect.pre(() => {
		if (request.identity !== previousIdentity) {
			previousIdentity = request.identity;
			query = '';
			scope = 'primary';
		}
		history = [];
	});

	const page = $derived(searchMailbox(session, request.scope, request.query, history.at(-1)));
	const offset = $derived(history.length * pageSize);

	function nextPage() {
		if (page?.nextCursor) history = [...history, page.nextCursor];
	}
</script>

<section lang={$locale} aria-labelledby="{id}-heading">
	<h2 id="{id}-heading">{labels.title}</h2>
	<div class="filters" role="search" aria-labelledby="{id}-heading">
		<div class="sj-filter-field">
			<Select
				label={labels.scope}
				value={scope}
				options={[
					{ value: 'primary', label: labels.primary },
					{ value: 'online-archive', label: labels['online-archive'] }
				]}
				onchange={(event) => {
					const value = event.currentTarget.value;
					if (value === 'primary' || value === 'online-archive') scope = value;
				}}
			/>
		</div>
		<div class="query">
			<Input
				type="search"
				label={labels.query}
				bind:value={query}
				autocomplete="off"
				maxlength={256}
				aria-describedby="{id}-status"
			/>
		</div>
	</div>
	<p id="{id}-status" role="status" aria-live="polite" aria-atomic="true">
		{#if page}
			{labels.results}
			{#if page.total > pageSize}
				{number.format(offset + 1)}–{number.format(offset + page.hits.length)} / {number.format(page.total)}
			{:else}
				({number.format(page.total)})
			{/if}
		{:else if query.trim()}
			{labels.empty}
		{/if}
	</p>
	{#if page}
		<ol aria-label={labels.results} start={offset + 1}>
			{#each page.hits as hit (hit.id)}
				<li>
					<div class="summary">
						<strong dir="auto">{hit.subject || labels.noSubject}</strong>
						<time datetime={hit.receivedOn}>{date.format(Date.parse(hit.receivedOn))}</time>
					</div>
					{#if hit.snippet}
						<p dir="auto">{hit.snippet}</p>
					{/if}
					{#if hit.retentionTag}
						<div class="retention">
							{labels.retention}
							<bdi>{hit.retentionTag}</bdi>
						</div>
					{/if}
				</li>
			{/each}
		</ol>
		{#if history.length || page.nextCursor}
			<nav aria-label={labels.results}>
				<Button variant="secondary" disabled={!history.length}
					onclick={() => history = history.slice(0, -1)}>{labels.previous}</Button>
				<Button variant="secondary" disabled={!page.nextCursor} onclick={nextPage}>
					{labels.next}
				</Button>
			</nav>
		{/if}
	{/if}
</section>

<style>
	section {
		min-width: 0;
		font-size: var(--text-sm);
		color: var(--text-primary);
		overflow-wrap: anywhere;
	}

	h2, p, ol {
		margin: 0;
	}

	h2 {
		font-size: var(--text-lg);
		margin-block-end: var(--space-3);
	}

	.filters, .summary, .retention, nav {
		display: flex;
		align-items: baseline;
		flex-wrap: wrap;
		gap: var(--space-2);
	}

	.filters {
		align-items: end;
		gap: var(--space-3);
	}

	.sj-filter-field {
		flex: 1 1 24ch;
	}

	.query {
		flex: 3 1 32ch;
		min-width: 0;
	}

	p, time, .retention {
		color: var(--text-secondary);
	}

	[role="status"]:not(:empty), nav {
		margin-block-start: var(--space-3);
	}

	ol {
		padding: 0;
		list-style: none;
	}

	li {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-1);
		padding-block: var(--space-3);
		border-block-end: 1px solid var(--border-default);
	}

	.summary {
		justify-content: space-between;
	}

	strong, bdi {
		font-weight: var(--weight-semibold);
	}

	bdi {
		color: var(--text-primary);
	}

	@media (forced-colors: active) {
		li {
			border-color: CanvasText;
		}
	}
</style>
