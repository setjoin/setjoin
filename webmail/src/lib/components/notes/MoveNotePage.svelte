<svelte:options runes={true} />

<script lang="ts">
	import { untrack } from 'svelte';
	import { Button, Select } from '$lib/components/ui';
	import { t } from '$lib/i18n';
	import { outline, parentOptions, type Section } from '$lib/notes/outline';
	import type { NotesStore } from '$lib/notes/store.svelte';
	import { validTreeVersion, type Note } from '$lib/notes/types';

	let { store, page, source, sections }: {
		store: NotesStore; page: Note; source: Section; sections: Section[];
	} = $props();
	let sectionId = $state(untrack(() => source.id));
	let parent = $state(untrack(() => page.parentPageId ?? ''));
	const target = $derived(sections.find(section => section.id === sectionId));
	const validTarget = $derived(validTreeVersion(target?.treeVersion));
	const rows = $derived(target ? outline(target, page.id) : []);
	const siblings = $derived(rows.filter(row => row.parent === parent));
	const origin = $derived.by(() => {
		if (page.sectionId !== source.id || page.treeVersion !== source.treeVersion
			|| !validTreeVersion(source.treeVersion)) return;
		const peers = outline(source).filter(row => row.parent === (page.parentPageId ?? ''));
		const index = peers.findIndex(row => row.id === page.id);
		if (index < 0) return;
		return { next: peers[index + 1]?.id ?? '', height: peers[index].height };
	});
	let before = $state(untrack(() => origin?.next ?? ''));
	const locked = $derived(!origin || store.blocked || store.dirty);
	const unchanged = $derived(sectionId === source.id && parent === (page.parentPageId ?? '') && before === origin?.next);

	function move() {
		if (!target || !validTarget || locked || unchanged) return;
		const body = {
			targetSectionId: target.id, targetParentPageId: parent || null,
			beforePageId: before || null,
			expectedSourceTreeVersion: source.treeVersion,
			expectedTargetTreeVersion: target.treeVersion
		};
		store.write(api => api.move(page.id, page.notebookId, body));
	}
</script>

<details>
	<summary>{t('notes.move')}</summary>
	{#if !origin || !validTarget}
		<p role="status">{t('notes.stale')}</p>
	{/if}
	<Select label={t('notes.section')} value={sectionId} disabled={locked}
		options={sections.map(section => ({ value: section.id, label: section.title }))}
		onchange={e => { sectionId = e.currentTarget.value; parent = ''; before = ''; }} />
	<Select label={t('notes.parent')} value={parent} disabled={locked}
		options={parentOptions(rows, t('notes.root'), origin?.height)}
		onchange={e => { parent = e.currentTarget.value; before = ''; }} />
	<Select label={t('notes.before')} bind:value={before} disabled={locked}
		options={[{ value: '', label: t('notes.end') },
			...siblings.map(row => ({ value: row.id, label: row.title }))]} />
	<Button variant="secondary" disabled={locked || !validTarget || unchanged} onclick={move}>
		{t('notes.move')}
	</Button>
</details>
