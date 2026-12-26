<script lang="ts">
	import { Button, Dialog } from '$lib/components/ui';
	import { t } from '$lib/i18n';
	import type { NotesStore } from '$lib/notes/store.svelte';
	import type { Note, Attachment, Attachments } from '$lib/notes/types';

	let { store, page, list }: { store: NotesStore; page: Note; list: Attachments } = $props();
	let selected = $state.raw<File[]>([]);
	let removing = $state<Attachment>();

	function remove(id: string) {
		const { etag } = list;
		const pageId = page.id;
		removing = undefined;
		store.write(api => api.remove(pageId, id, etag));
	}

	function add() {
		const files = selected;
		const { id, revision } = page;
		store.write(api => api.add(id, revision, files));
	}
</script>

<h3>{t('notes.files')}</h3>
{#each list.attachments as file (file.id)}
	<div>
		<Button variant="secondary" disabled={store.blocked}
			onclick={() => store.download(page.id, file)}>{file.filename}</Button>
		{file.uploadedBy?.displayName ?? t('notes.unavailable')}
		{#if file.canRemove}
			<Button variant="ghost" disabled={store.dirty || store.blocked}
				onclick={() => { removing = file; }}>{t('common.remove')}</Button>
		{/if}
	</div>
{/each}
{#if page.permissions.canAddAttachments}
	<label>{t('notes.addFiles')}
		<input type="file" multiple disabled={store.dirty || store.blocked}
			onchange={e => { selected = Array.from(e.currentTarget.files ?? []); }} />
	</label>
	<Button disabled={!selected.length || store.dirty || store.blocked} onclick={add}>{t('notes.addFiles')}</Button>
{/if}
{#if removing}
	{@const file = removing}
	<Dialog open title={t('common.remove')} onClose={() => { removing = undefined; }}>
		<p>{file.filename}</p>
		<Button variant="danger" disabled={store.blocked} onclick={() => remove(file.id)}>{t('common.remove')}</Button>
	</Dialog>
{/if}
