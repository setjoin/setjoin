<script lang="ts">
	import { Button, Checkbox, Dialog, Input, Select } from '$lib/components/ui';
	import { directorySearch, type DirectoryMember } from '$lib/stores/directory';
	import type { NotesStore } from '$lib/notes/store.svelte';
	import type { Members, Member } from '$lib/notes/types';
	import { t } from '$lib/i18n';

	let { store, id, list }: { store: NotesStore; id: string; list: Members } = $props();
	let query = $state('');
	let people = $state.raw<DirectoryMember[]>([]);
	let subject = $state<Member>();
	let removing = $state<Member>();
	const close = () => { store.members = undefined; };

	function search() {
		const term = query.trim();
		void store.run(async () => {
			const matches = await directorySearch(term, 12);
			return () => {
				people = matches.filter(m => !m.external && !m.federated
					&& !list.members.some(member => member.userId === m.id));
			};
		});
	}

	function apply(member: Member) {
		const body = {
			userId: member.userId, role: member.role,
			canDownloadAttachments: member.canDownloadAttachments, expectedAclVersion: list.aclVersion
		};
		close();
		store.write(api => api.setMember(id, body));
	}

	function revoke(userId: string) {
		const etag = list.etag;
		close();
		store.write(api => api.revoke(id, userId, etag));
	}
</script>

<Dialog open title={t('notes.members')} onClose={close}>
	{#if removing}
		{@const member = removing}
		<p>{t('notes.confirmRevoke', { person: member.displayName ?? t('notes.unavailable') })}</p>
		<Button variant="danger" disabled={store.blocked} onclick={() => revoke(member.userId)}>{t('notes.revoke')}</Button>
		<Button variant="secondary" onclick={() => { removing = undefined; }}>{t('common.cancel')}</Button>
	{:else if subject}
		{@const selected = subject}
		<strong>{subject.displayName ?? t('notes.unavailable')}</strong>
		<Select label={t('notes.role')} value={subject.role}
			options={[{value:'viewer', label:t('notes.viewer')}, {value:'editor', label:t('notes.editor')}]}
			onchange={e => { selected.role = e.currentTarget.value === 'editor' ? 'editor' : 'viewer'; }}/>
		<Checkbox label={t('notes.allowFiles')} bind:checked={subject.canDownloadAttachments}/>
		<Button disabled={store.blocked} onclick={() => apply(selected)}>{t('common.save')}</Button>
	{:else}
		{#each list.members as member (member.userId)}
			<div>
				<strong>{member.displayName ?? t('notes.unavailable')}</strong>
				{t('notes.' + member.role)} · {t(member.canDownloadAttachments ? 'notes.allowFiles' : 'notes.noFiles')}
				<Button variant="secondary" disabled={store.blocked}
					onclick={() => { subject = { ...member }; }}>{t('common.edit')}</Button>
				<Button variant="ghost" disabled={store.blocked}
					onclick={() => { removing = member; }}>{t('notes.revoke')}</Button>
			</div>
		{/each}
		<form onsubmit={e => { e.preventDefault(); search(); }}>
			<Input label={t('notes.directory')} bind:value={query} disabled={store.blocked}/>
			<Button type="submit" disabled={!query.trim() || store.blocked}>{t('common.search')}</Button>
		</form>
		{#if store.problem}
			<p role="alert">{store.problem}</p>
			{#if store.retry}<Button onclick={store.retry}>{t('common.retry')}</Button>{/if}
		{/if}
		{#each people as person (person.id)}
			<Button variant="secondary" disabled={store.blocked} onclick={() => {
				subject = { userId: person.id, displayName: person.displayName, role: 'viewer', canDownloadAttachments: false };
			}}>{person.displayName} ({person.email})</Button>
		{/each}
	{/if}
</Dialog>

<style>
	form, div { display: grid; gap: var(--space-2); margin-block: var(--space-3); }
</style>
