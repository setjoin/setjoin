<script lang="ts">
	import { Button, Checkbox, Dialog, Select } from '$lib/components/ui';
	import { t } from '$lib/i18n';
	import type { NotesStore } from '$lib/notes/store.svelte';
	import type { Members, Note, Notebook, Tree } from '$lib/notes/types';

	let { store, page, destinations, close }: {
		store: NotesStore; page: Note; destinations: Notebook[]; close: () => void
	} = $props();
	let destination = $state.raw<Tree>();
	let audience = $state.raw<Members>();
	let section = $state('');
	let selected = $state<string[]>([]);
	let confirmed = $state(false);

	function select(id: string) {
		confirmed = false;
		audience = undefined;
		destination = undefined;
		section = '';
		if (!id) return;
		void store.run(async api => {
			const [tree, list] = await Promise.all([api.tree(id), api.members(id)]);
			return () => {
				destination = tree;
				section = tree.sections[0]?.id ?? '';
				audience = list;
			};
		});
	}

	function share() {
		if (!audience || !section || !confirmed) return;
		const target = section;
		const source = page.id;
		const share = {
			confirmed: true as const, sourceRevision: page.revision,
			expectedAclVersion: audience.aclVersion, attachmentIds: [...selected]
		};
		close();
		store.write(api => api.share(source, target, share));
	}
</script>

<Dialog open title={t('notes.share')} onClose={close}>
	<strong>{page.title} · {t('notes.revision')} {page.revision}</strong>
	<Select label={t('notes.destination')} disabled={store.blocked}
		options={[{label:t('notes.choose'),value:''}, ...destinations.map(book => ({label:book.title,value:book.id}))]}
		onchange={e => select(e.currentTarget.value)}/>
	{#if destination && audience}
		<Select label={t('notes.section')} bind:value={section}
			options={destination.sections.map(s => ({value:s.id,label:s.title}))}
			onchange={() => { confirmed = false; }}/>
		<p>{t('notes.members')}</p>
		<ul>
			{#each audience.members as person (person.userId)}
				<li>{person.displayName ?? t('notes.unavailable')} · {t('notes.' + person.role)}
					· {t(person.canDownloadAttachments ? 'notes.allowFiles' : 'notes.noFiles')}</li>
			{/each}
		</ul>
		{#each store.files?.attachments ?? [] as file (file.id)}
			<Checkbox label={file.filename} checked={selected.includes(file.id)} onchange={e => {
				selected = e.currentTarget.checked ? [...selected, file.id] : selected.filter(id => id !== file.id);
				confirmed = false;
			}}/>
		{/each}
		<Checkbox label={t('notes.confirmShare', { book: destination.notebook.title })} bind:checked={confirmed}/>
		<Button disabled={!section || !confirmed || store.blocked || selected.length > 8} onclick={share}>
			{t('notes.share')}
		</Button>
	{/if}
	{#if store.problem}
		<p role="alert">{store.problem}</p>
		{#if store.retry}<Button onclick={store.retry}>{t('common.retry')}</Button>{/if}
	{/if}
</Dialog>
