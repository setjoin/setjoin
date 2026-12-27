<script lang="ts">
	import { untrack } from 'svelte';
	import { Button, Input, Select, Textarea } from '$lib/components/ui';
	import type { NotesStore } from '$lib/notes/store.svelte';
	import { hasRichText, noteText, plainDocument, textSegments, withSegments } from '$lib/notes/types';
	import { localeCode, t } from '$lib/i18n';
	import ShareNoteDialog from './ShareNoteDialog.svelte';
	import NoteAttachments from './NoteAttachments.svelte';

	let { store }: { store: NotesStore } = $props();
	const page = untrack(() => store.page);
	const quick = untrack(() => store.draftQuick || page?.containerKind === 'quick_notes');
	const initialCategories = page?.categories.join('\n') ?? '';
	let categories = $state(initialCategories);
	let color = $state(page?.color ?? '');
	const colors = ['yellow', 'green', 'blue', 'pink', 'purple', 'white'];
	const date = new Intl.DateTimeFormat(localeCode(), { dateStyle: 'medium', timeStyle: 'medium', hour12: false });
	const original = noteText(page?.content);
	const rich = !!page && hasRichText(page);
	const initial = rich && page ? textSegments(page.content) : [];
	let segments = $state([...initial]);
	let title = $state(page?.title ?? '');
	let text = $state(original);
	let files = $state.raw<File[]>([]);
	let sharing = $state(false);
	const canEdit = $derived(page ? page.permissions.canEdit : quick || !!store.draftSection);
	const destinations = $derived(store.books.filter(book =>
		book.isShared && book.role === 'owner' && book.id !== page?.notebookId));

	$effect(() => {
		store.dirty = title !== (page?.title ?? '') || text !== original || files.length > 0
			|| categories !== initialCategories || color !== (page?.color ?? '')
			|| segments.some((part, index) => part !== initial[index]);
	});

	function save() {
		const content = page && rich ? withSegments(page.content, segments)
			: page && original === text ? page.content : plainDocument(text);
		const body = { title, content };
		const metadata = quick
			? { categories: categories.split('\n').map(item => item.trim()).filter(Boolean), color: color || null }
			: { categories: page?.categories ?? [], color: page?.color ?? null };
		const section = store.draftSection;
		const selected = files;
		store.write(api => page ? api.save(page.id, {
			...body, ...metadata, baseRevision: page.revision
		}) : quick ? api.createQuick({ ...body, ...metadata }) : api.create(section, body, selected));
	}
</script>

{#if page}
	<div>
		{t('notes.creator')} {page.createdBy?.displayName ?? t('notes.unavailable')}
		· {t('notes.lastEdit')} {page.updatedBy?.displayName ?? t('notes.unavailable')}
	</div>
{/if}
{#if page && quick}
	<div>
		{t('notes.created')} <time datetime={page.createdAt}>{date.format(new Date(page.createdAt))}</time>
		· {t('notes.modified')} <time datetime={page.updatedAt}>{date.format(new Date(page.updatedAt))}</time>
	</div>
	{#each page.mailRefs as ref (ref.id)}
		<p>{t(ref.state === 'available' ? 'notes.linked' : 'notes.inaccessible')}</p>
	{/each}
{/if}
{#if canEdit}
	<Input label={t('notes.title')} bind:value={title} maxlength={200} disabled={store.blocked}/>
	{#if rich}
		<p>{t('notes.rich')}</p>
		{#each segments as segment, i (i)}
			<Textarea label={t('notes.body') + ' ' + (i + 1)} rows={2}
				value={segment} oninput={e => { segments[i] = e.currentTarget.value; }} disabled={store.blocked}/>
		{/each}
	{:else}
		<Textarea label={t('notes.body')} bind:value={text} rows={12} disabled={store.blocked}/>
	{/if}
	{#if quick}
		<Textarea label={t('notes.categories')} bind:value={categories} rows={2} disabled={store.blocked}/>
		<Select label={t('notes.color')} bind:value={color} disabled={store.blocked}
			options={[{ value: '', label: t('notes.noColor') },
				...colors.map(value => ({ value, label: t('notes.color.' + value) }))]}/>
	{:else if !page}
		<label>{t('notes.files')}
			<input type="file" multiple disabled={store.blocked}
				onchange={e => { files = Array.from(e.currentTarget.files ?? []); }}/>
		</label>
	{/if}
	<div>
		<Button disabled={store.blocked || (!quick && !title.trim()) || !store.dirty} onclick={save}>{t('common.save')}</Button>
		<Button variant="secondary" disabled={store.blocked}
			onclick={() => store.load(quick ? undefined : store.tree?.notebook.id, page?.id)}>{t('common.cancel')}</Button>
	</div>
{:else}
	<h2>{title}</h2>
	<div class="content">{text}</div>
{/if}
{#if page && store.files}
	<NoteAttachments {store} {page} list={store.files} />
{/if}
{#if page?.role === 'owner' && destinations.length}
	<Button variant="secondary" disabled={store.dirty || store.blocked} onclick={() => { sharing = true; }}>
		{t('notes.share')}
	</Button>
	{#if sharing}
		<ShareNoteDialog {store} {page} {destinations} close={() => { sharing = false; }}/>
	{/if}
{/if}

<style>
	.content { white-space: pre-wrap; overflow-wrap: anywhere; }
</style>
