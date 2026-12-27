<svelte:options runes={true} />

<script lang="ts">
	import { untrack } from 'svelte';
	import { Button, Select } from '$lib/components/ui';
	import { t } from '$lib/i18n';
	import { outline, parentOptions, type Section } from '$lib/notes/outline';
	import type { NotesStore } from '$lib/notes/store.svelte';
	import type { Note } from '$lib/notes/types';

	let { store, page, source, sections }: {
		store: NotesStore; page: Note; source: Section; sections: Section[];
	} = $props();
	let sectionId = $state(untrack(() => source.id));
	let parent = $state(untrack(() => page.parentPageId ?? ''));
	const target = $derived(sections.find(section => section.id === sectionId));
	const rows = $derived(target ? outline(target, page.id) : []);
	const siblings = $derived(rows.filter(row => row.parent === parent));
	const next = untrack(() => {
		const peers = outline(source).filter(row => row.parent === parent);
		return peers[peers.findIndex(row => row.id === page.id) + 1]?.id ?? '';
	});
	let before = $state(next);
	const locked = $derived(store.blocked || store.dirty);
	const unchanged = $derived(sectionId === source.id && parent === (page.parentPageId ?? '') && before === next);

	function move() {
		if (!target || locked || unchanged) return;
		const body = {
			targetSectionId: target.id, targetParentPageId: parent || null,
			beforePageId: before || null,
			expectedSourceTreeVersion: source.treeVersion,
			expectedTargetTreeVersion: target.treeVersion
		};
		store.write(api => api.move(page.id, body));
	}
</script>

<details>
	<summary>{t('notes.move')}</summary>
	<Select label={t('notes.section')} value={sectionId} disabled={locked}
		options={sections.map(section => ({ value: section.id, label: section.title }))}
		onchange={e => { sectionId = e.currentTarget.value; parent = ''; before = ''; }} />
	<Select label={t('notes.parent')} value={parent} disabled={locked}
		options={parentOptions(rows, t('notes.root'))}
		onchange={e => { parent = e.currentTarget.value; before = ''; }} />
	<Select label={t('notes.before')} bind:value={before} disabled={locked}
		options={[{ value: '', label: t('notes.end') },
			...siblings.map(row => ({ value: row.id, label: row.title }))]} />
	<Button variant="secondary" disabled={locked || !target || unchanged} onclick={move}>
		{t('notes.move')}
	</Button>
</details>
