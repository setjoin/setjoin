<svelte:options runes={true} />

<script lang="ts">
	import { untrack } from 'svelte';
	import { SvelteDate, SvelteMap } from 'svelte/reactivity';
	import { Button, Checkbox, Input, Select, Textarea } from '$lib/components/ui';
	import { quickCategory } from '$lib/notes/categories';
	import type { NotesStore } from '$lib/notes/store.svelte';
	import { draftDocument, hasRichText, linksValid, MAX_NOTE_NODES, nodeCount, noteDisplayBlocks, noteText, plainDocument, validLink, type NoteNode } from '$lib/notes/types';
	import { localeCode, t } from '$lib/i18n';
	import { outline, parentOptions } from '$lib/notes/outline';
	import MoveNotePage from './MoveNotePage.svelte';
	import ShareNoteDialog from './ShareNoteDialog.svelte';
	import NoteAttachments from './NoteAttachments.svelte';

	let { store }: { store: NotesStore } = $props();
	const page = untrack(() => store.page);
	const quick = untrack(() => store.draftQuick || page?.containerKind === 'quick_notes');
	const initialCategories = page?.categories.join('\n') ?? '';
	let categories = $state(initialCategories);
	const categoryInput = $derived.by(() => {
		const values: string[] = [];
		if (!quick) return { values };
		// Count the submitted lines before the server deduplicates by case.
		for (const [line] of categories.matchAll(/[^\n]+/g)) {
			const { value, error } = quickCategory(line);
			if (!value) continue;
			if (values.length >= 20) return { error: t('notes.tooManyCategories') };
			if (error) return { error };
			values.push(value);
		}
		return { values };
	});
	let color = $state(page?.color ?? '');
	const colors = ['yellow', 'green', 'blue', 'pink', 'purple', 'white'];
	const date = new Intl.DateTimeFormat(localeCode(), { dateStyle: 'medium', timeStyle: 'medium', hour12: false });
	const original = noteText(page?.content);
	const draft = draftDocument(page?.content ?? plainDocument(''));
	const initial = JSON.stringify(draft);
	const emptyBeforeFormat = new SvelteMap<NoteNode, NoteNode>();
	let doc = $state(draft);
	let rich = $state(!!page && hasRichText(page));
	let parent = $state('');
	const section = $derived(store.tree?.sections.find(s => s.id === (page?.sectionId ?? store.draftSection)));
	let title = $state(page?.title ?? '');
	let text = $state(original);
	const remaining = $derived(MAX_NOTE_NODES - nodeCount(rich ? doc : plainDocument(text)));
	let files = $state.raw<File[]>([]);
	let sharing = $state(false);
	const canEdit = $derived(page ? page.permissions.canEdit : quick || !!store.draftSection);
	const destinations = $derived(store.books.filter(book =>
		book.isShared && book.role === 'owner' && book.id !== page?.notebookId));

	$effect(() => {
		store.dirty = title !== (page?.title ?? '') || files.length > 0
			|| categories !== initialCategories || color !== (page?.color ?? '')
			|| !!parent || (rich ? JSON.stringify(doc) !== initial : text !== original);
	});

	function format() {
		if (!rich) {
			doc = draftDocument(plainDocument(text));
			if (text !== original) {
				doc.content?.forEach((node, i) => {
					const before = draft.content?.[i];
					if (before && !before.content?.length && node.content?.length) emptyBeforeFormat.set(node, before);
				});
			}
			rich = true;
		}
	}

	function canAppend(kind: string) {
		const cost = kind === 'paragraph' ? 1 : rich && doc.content?.at(-1)?.type === kind ? 2 : 3;
		return !store.blocked && remaining >= cost;
	}

	function append(kind: string) {
		if (!canAppend(kind)) return;
		format();
		const blocks = doc.content ??= [];
		const paragraph = { type: 'paragraph', content: [] };
		if (kind === 'paragraph') blocks.push(paragraph);
		else {
			const list = blocks.at(-1);
			const item = { type: kind === 'taskList' ? 'taskItem' : 'listItem',
				content: [paragraph] };
			if (list?.type === kind) (list.content ??= []).push(item);
			else blocks.push({ type: kind, content: [item] });
		}
	}

	function leafEditor(node: NoteNode, initialLeaf: NoteNode | undefined) {
		const originalContent = (emptyBeforeFormat.get(node) ?? node).content;
		const originalMarks = initialLeaf?.marks;
		const originalLink = originalMarks?.find(mark => mark.type === 'link')?.attrs?.href ?? '';
		return (leaf: NoteNode | undefined, field: 'text' | 'link', value: string) => {
			if (!leaf) {
				node.content = [{ type: 'text', text: '' }];
				leaf = node.content[0];
			}
			if (field === 'text') leaf.text = value;
			else if (value !== originalLink) setLink(leaf, value);
			else if (originalMarks) leaf.marks = originalMarks;
			else delete leaf.marks;
			if (node.type === 'paragraph' && !originalContent?.length && !leaf.text && !leaf.marks?.length) {
				if (originalContent) node.content = originalContent;
				else delete node.content;
			}
		};
	}

	function setLink(node: NoteNode, href: string) {
		const marks = node.marks?.filter(mark => mark.type !== 'link') ?? [];
		if (href) marks.push({ type: 'link', attrs: { href } });
		if (marks.length) node.marks = marks;
		else delete node.marks;
	}

	function save() {
		if (remaining < 0 || !categoryInput.values) return;
		const content = rich ? (page && JSON.stringify(doc) === initial ? page.content : $state.snapshot(doc))
			: page && original === text ? page.content : plainDocument(text);
		const body = { title, content, ...(parent ? { parentPageId: parent } : {}) };
		const metadata = quick
			? { categories: categoryInput.values, color: color || null }
			: { categories: page?.categories ?? [], color: page?.color ?? null };
		const sectionId = store.draftSection;
		const selected = files;
		store.write(api => page ? api.save(page.id, {
			...body, ...metadata, baseRevision: page.revision
		}) : quick ? api.createQuick({ ...body, ...metadata }) : api.create(sectionId, body, selected));
	}
</script>

{#snippet renderNode(node: NoteNode)}
	{#if node.type === 'paragraph' || node.type === 'text'}
		{@const leaves = node.type === 'text' ? [node] : node.content}
		{#each leaves?.length ? leaves : [undefined] as leaf, i (i)}
			{@const edit = untrack(() => leafEditor(node, leaf))}
			{@const disabled = store.blocked || (!leaf && remaining <= 0)}
			{@const href = leaf?.marks?.find(mark => mark.type === 'link')?.attrs?.href ?? ''}
			{#if canEdit}
				<Textarea label={t('notes.body')} rows={2} value={leaf?.text ?? ''}
					oninput={e => { if (!disabled) edit(leaf, 'text', e.currentTarget.value); }} {disabled} />
				<Input label={t('notes.link')} value={href} maxlength={2048} {disabled}
					error={href && !validLink(href) ? t('notes.invalidLink') : undefined}
					oninput={e => { if (!disabled) edit(leaf, 'link', e.currentTarget.value); }} />
			{:else if validLink(href)}
				<a {href} rel="noreferrer noopener" target="_blank">{leaf?.text}</a>
			{:else}
				{leaf?.text}
			{/if}
		{/each}
	{:else}
		{#if node.type === 'taskItem'}
			{@const initialAttrs = untrack(() => node.attrs)}
			<Checkbox label={t('notes.done')} disabled={!canEdit || store.blocked}
				checked={node.attrs?.checked ?? false}
				onchange={e => {
					const checked = e.currentTarget.checked;
					if (checked !== (initialAttrs?.checked ?? false)) node.attrs = { ...initialAttrs, checked };
					else if (initialAttrs) node.attrs = initialAttrs;
					else delete node.attrs;
				}} />
		{/if}
		{@const children = node.content ?? []}
		{@const blocks = canEdit ? children : noteDisplayBlocks(node.type, children)}
		{#each blocks as child, i (child)}
			{@const item = child.type === 'listItem' || child.type === 'taskItem'}
			<div class="block">
				{#if node.type === 'orderedList'}{(node.attrs?.start ?? 1) + i}.
				{:else if node.type === 'bulletList'}•{/if}
				{@render renderNode(child)}
				{#if canEdit && (node.type === 'doc' || (item && (node.content?.length ?? 0) > 1))}
					<Button variant="ghost" disabled={store.blocked}
						onclick={() => { node.content?.splice(i, 1); }}>{t('common.remove')}</Button>
				{/if}
			</div>
		{/each}
	{/if}
{/snippet}

{#if page}
	<div>
		{t('notes.creator')} {page.createdBy?.displayName ?? t('notes.unavailable')}
		· {t('notes.lastEdit')} {page.updatedBy?.displayName ?? t('notes.unavailable')}
	</div>
	{#if quick}
		<div>
			{t('notes.created')} <time datetime={page.createdAt}>{date.format(new SvelteDate(page.createdAt))}</time>
			· {t('notes.modified')} <time datetime={page.updatedAt}>{date.format(new SvelteDate(page.updatedAt))}</time>
		</div>
	{/if}
	{#each page.mailRefs as ref (ref.id)}
		<p>{t(ref.state === 'available' ? 'notes.linked' : 'notes.inaccessible')}</p>
	{/each}
{/if}
{#if canEdit}
	<Input label={t('notes.title')} bind:value={title} maxlength={200} disabled={store.blocked}/>
	{#if rich}
		<p>{t('notes.rich')}</p>
		{@render renderNode(doc)}
	{:else}
		<Textarea label={t('notes.body')} bind:value={text} rows={12} disabled={store.blocked}/>
		<Button variant="secondary" disabled={store.blocked} onclick={format}>{t('notes.links')}</Button>
	{/if}
	<div>
		<Button variant="secondary" disabled={!canAppend('paragraph')} onclick={() => append('paragraph')}>{t('notes.paragraph')}</Button>
		<Button variant="secondary" disabled={!canAppend('bulletList')} onclick={() => append('bulletList')}>{t('notes.bullet')}</Button>
		<Button variant="secondary" disabled={!canAppend('orderedList')} onclick={() => append('orderedList')}>{t('notes.number')}</Button>
		<Button variant="secondary" disabled={!canAppend('taskList')} onclick={() => append('taskList')}>{t('notes.task')}</Button>
	</div>
	{#if !quick && !page && section?.pages.length}
		<Select label={t('notes.parent')} bind:value={parent} disabled={store.blocked || !!files.length}
			options={parentOptions(outline(section), t('notes.root'))} />
	{/if}
	{#if quick}
		<Textarea label={t('notes.categories')} bind:value={categories} rows={2}
			error={categoryInput.error} disabled={store.blocked}/>
		<Select label={t('notes.color')} bind:value={color} disabled={store.blocked}
			options={[{ value: '', label: t('notes.noColor') },
				...colors.map(value => ({ value, label: t('notes.color.' + value) }))]}/>
	{:else if !page && parent}
		<p>{t('notes.subpageFiles')}</p>
	{:else if !page}
		<label>{t('notes.files')}
			<input type="file" multiple disabled={store.blocked}
				onchange={e => { files = Array.from(e.currentTarget.files ?? []); }}/>
		</label>
	{/if}
	<div>
		<Button disabled={store.blocked || (!quick && !title.trim()) || !store.dirty || !categoryInput.values
			|| remaining < 0 || (rich && !linksValid(doc))}
			onclick={save}>{t('common.save')}</Button>
		<Button variant="secondary" disabled={store.blocked}
			onclick={() => store.load(quick ? undefined : store.tree?.notebook.id, page?.id)}>{t('common.cancel')}</Button>
	</div>
{:else}
	<h2>{title}</h2>
	<div class="content">{#if rich}{@render renderNode(doc)}{:else}{text}{/if}</div>
{/if}
{#if page?.permissions.canManage && section && store.tree && section.pages.some(row => row.id === page.id)}
	<MoveNotePage {store} {page} source={section} sections={store.tree.sections} />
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
	.block { margin-block: var(--space-2); padding-inline-start: var(--space-2); }
	.content { white-space: pre-wrap; overflow-wrap: anywhere; }
</style>
