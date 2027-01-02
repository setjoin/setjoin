<svelte:options runes={true} />

<script lang="ts">
	import { page as route } from '$app/state';
	import { onMount } from 'svelte';
	import { get } from 'svelte/store';
	import { Button, Checkbox, Dialog, Input, ListSkeleton, Select } from '$lib/components/ui';
	import ErrorFallback from '$lib/components/ErrorFallback.svelte';
	import { useUnsavedGuard } from '$lib/composables/unsaved-guard.svelte';
	import UnsavedGuardDialog from '$lib/composables/UnsavedGuardDialog.svelte';
	import { quickCategory } from '$lib/notes/categories';
	import { NotesStore } from '$lib/notes/store.svelte';
	import { outline } from '$lib/notes/outline';
	import { discoveryRevision } from '$lib/stores/session';
	import { getWebmailSyncCoordinator } from '$lib/sync/webmail/runtime.svelte';
	import { t } from '$lib/i18n';
	import NotePageEditor from './NotePageEditor.svelte';
	import NotebookMembersDialog from './NotebookMembersDialog.svelte';

	let { generation }: { generation: number } = $props();
	const store = new NotesStore(() => get(discoveryRevision) === generation);
	const guard = useUnsavedGuard(() => store.dirty && get(discoveryRevision) === generation);
	let creating = $state<'book' | 'section'>();
	let shared = $state(false);
	let title = $state('');
	let category = $state('');
	const categoryFilter = $derived(quickCategory(category));
	// Typing overrides the submitted query until the store clears or restores it.
	let search = $derived(store.query);
	const locked = $derived(store.blocked || store.dirty);

	function reset(refresh = true) {
		creating = undefined;
		category = '';
		search = '';
		title = '';
		store.invalidate(refresh);
	}

	onMount(() => {
		const off = getWebmailSyncCoordinator('member').onNotesInvalidated(() => reset());
		const hide = () => reset(false);
		const show = (event: PageTransitionEvent) => {
			if (event.persisted) reset();
		};
		window.addEventListener('pagehide', hide);
		window.addEventListener('pageshow', show);
		const id = route.url.searchParams.get('page');
		store.load(undefined, id && /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i.test(id) ? id : undefined);
		return () => {
			off();
			window.removeEventListener('pagehide', hide);
			window.removeEventListener('pageshow', show);
			store.dispose();
		};
	});

	function create() {
		const id = store.tree?.notebook.id;
		const name = title.trim();
		const isShared = shared;
		const section = creating === 'section';
		creating = undefined;
		store.write(api => section && id ? api.createSection(id, name) : api.createBook(name, isShared));
	}
</script>

<div class="workspace">
	<aside>
		<h1>{t('app.notes')}</h1>
		<Button disabled={locked} onclick={() => store.newQuick()}>{t('notes.newQuick')}</Button>
		<form onsubmit={e => {
			e.preventDefault();
			if (!locked && !categoryFilter.error) store.listQuick(categoryFilter.value);
		}}>
			<Input label={t('notes.category')} bind:value={category} disabled={locked} error={categoryFilter.error}/>
			<Button type="submit" variant="secondary" disabled={locked || !!categoryFilter.error}>{t('notes.listQuick')}</Button>
		</form>
		{#if store.quick}
			{#each store.quick.items as item (item.pageId)}
				<Button variant="ghost" disabled={locked} aria-current={store.page?.id === item.pageId ? 'page' : undefined}
					onclick={() => store.load(undefined, item.pageId)}>{item.title || t('notes.untitled')}</Button>
			{:else}
				<p>{t('notes.noResults')}</p>
			{/each}
			{#if store.quick.nextCursor}
				<Button variant="secondary" disabled={locked}
					onclick={() => store.listQuick(store.category, store.quick?.nextCursor)}>{t('common.more')}</Button>
			{/if}
		{/if}
		<form onsubmit={e => { e.preventDefault(); store.search(search.trim()); }}>
			<Input type="search" label={t('notes.search')} bind:value={search} disabled={locked}/>
			<Button type="submit" disabled={locked} variant="secondary">{t('common.search')}</Button>
		</form>
		{#if store.hits}
			{#each store.hits.items as hit (hit.pageId)}
				<Button variant="ghost" disabled={locked}
					onclick={() => store.load(hit.containerKind === 'quick_notes' ? undefined : hit.notebookId, hit.pageId, store.query)}>{hit.title || t('notes.untitled')}</Button>
				{#if hit.snippet}<small>{hit.snippet}</small>{/if}
			{:else}
				<p>{t('notes.noResults')}</p>
			{/each}
		{/if}
		{#if store.books.length}
			<Select label={t('notes.book')} value={store.tree?.notebook.id ?? ''}
				options={[...(store.tree ? [] : [{ value: '', label: t('notes.choose') }]),
					...store.books.map(book => ({ value: book.id, label: book.title }))]}
				disabled={locked} onchange={e => store.load(e.currentTarget.value)}/>
		{/if}
		<Button variant="secondary" disabled={locked}
			onclick={() => { creating = 'book'; title = ''; shared = false; }}>{t('notes.newBook')}</Button>
		{#if store.tree}
			{@const book = store.tree.notebook}
			<strong>{book.title} · {t('notes.' + book.role)}</strong>
			{#if book.permissions.canManage}
				{#if book.isShared}
					<Button variant="secondary" disabled={locked}
						onclick={() => store.manage(book.id)}>{t('notes.members')}</Button>
				{/if}
				<Button variant="secondary" disabled={locked}
					onclick={() => { creating = 'section'; title = ''; }}>{t('notes.newSection')}</Button>
			{/if}
			{#each store.tree.sections as section (section.id)}
				<h2>{section.title}</h2>
				{#if book.permissions.canManage}
					<Button variant="secondary" disabled={locked}
						onclick={() => store.newPage(section.id)}>{t('notes.newPage')}</Button>
				{/if}
				{#each outline(section) as page (page.id)}
					<div style:padding-inline-start={`calc(var(--space-3) * ${page.depth})`}>
						<Button variant="ghost" disabled={locked}
							aria-current={store.page?.id === page.id ? 'page' : undefined}
							onclick={() => store.load(book.id, page.id)}>{page.title || t('notes.untitled')}</Button>
					</div>
				{/each}
			{/each}
		{/if}
	</aside>
	<section aria-busy={store.busy}>
		{#if store.notice}<p role="status">{store.notice}</p>{/if}
		{#if store.problem}
			<ErrorFallback title={t('app.notes')} description={store.problem} onRetry={store.retry}
				onDismiss={store.retry ? undefined : () => { store.problem = ''; }}/>
		{/if}
		{#if store.busy}<ListSkeleton rows={2} />{/if}
		{#if store.page || store.draftSection || store.draftQuick}
			{#key store.page ?? store.draftSection}
				<NotePageEditor {store} />
			{/key}
		{:else if !store.busy}
			<p>{t('notes.start')}</p>
		{/if}
	</section>
</div>

{#if creating}
	<Dialog open title={t(creating === 'book' ? 'notes.newBook' : 'notes.newSection')}
		onClose={() => { creating = undefined; }}>
		<form onsubmit={e => { e.preventDefault(); create(); }}>
			<Input label={t('notes.title')} bind:value={title} maxlength={200} required />
			{#if creating === 'book'}
				<Checkbox bind:checked={shared} label={t('notes.shared')} />
			{/if}
			<Button type="submit" disabled={locked || !title.trim()}>{t('common.save')}</Button>
		</form>
	</Dialog>
{/if}
{#if store.members && store.tree}
	<NotebookMembersDialog {store} id={store.tree.notebook.id} list={store.members}/>
{/if}
<UnsavedGuardDialog {guard}/>

<style>
	.workspace {
		display: grid;
		grid-template-columns: var(--sidebar-width) minmax(0, 1fr);
		height: 100%;
		overflow: auto;
		background: var(--surface-page);
		overflow-wrap: anywhere;
	}
	aside, section, form { display: flex; flex-direction: column; gap: var(--space-3); }
	aside, section { padding: var(--space-4); overflow: auto; }
	aside { background: var(--surface-card); border-inline-end: 1px solid var(--border-default); }
	h1, h2, p { margin: 0; }
	h1 { font-size: var(--text-xl); }
	h2 { font-size: var(--text-md); margin-block-start: var(--space-3); }
	small { color: var(--text-secondary); }
	aside :global(.sj-btn) { white-space: normal; height: auto; min-height: var(--control-height); }
	aside :global([aria-current]) { outline: 1px solid var(--accent); }

	@media (max-width: 767px) {
		.workspace { display: block; }
		aside { max-height: 40vh; }
	}
</style>
