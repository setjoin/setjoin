<svelte:options runes={true} />

<script lang="ts">
	import { tick, untrack } from 'svelte';
	import { loadSession } from '$lib/jmap/client';
	import { captureMailLogin, mailLoginGeneration } from '$lib/offline/personalSession';
	import { directoryTree, setDirectoryAccountId, type DirectoryNode } from '$lib/stores/directory';
	import DirectorySidebar, { validDepartments } from '$lib/components/DirectorySidebar.svelte';
	import DirectoryMemberList from '$lib/components/DirectoryMemberList.svelte';
	import OrgChart from '$lib/components/OrgChart.svelte';
	import { Button, Input, ListSkeleton, Tabs } from '$lib/components/ui';
	import { t } from '$lib/i18n';

	let tab = $state<'browse' | 'org'>('browse');
	let nodes = $state<DirectoryNode[]>([]);
	let selectedId = $state<string | null>(null);
	let query = $state('');
	let loading = $state(true);
	let failed = $state(false);
	let request = 0;
	let search = $state<HTMLDivElement>();
	let heading = $state<HTMLHeadingElement>();

	const selected = $derived(nodes.find((node) => node.id === selectedId));
	const visible = $derived(nodes.filter((node) => node.name.toLowerCase().includes(query.trim().toLowerCase())));
	const tabItems = $derived([
		{ id: 'browse', label: t('directory.tab.browse') },
		{ id: 'org', label: t('directory.tab.org') }
	]);

	async function load() {
		const seq = ++request;
		const currentLogin = captureMailLogin();
		const current = () => seq === request && currentLogin();
		loading = true;
		failed = false;
		try {
			await loadSession();
			if (!current()) return;
			setDirectoryAccountId('-1');
			const list = await directoryTree();
			if (!current()) return;
			if (!Array.isArray(list)) {
				failed = true;
				return;
			}
			nodes = validDepartments(list);
			failed = list.length > 0 && nodes.length === 0;
		} catch {
			if (current()) failed = true;
		} finally {
			if (current()) loading = false;
		}
	}

	$effect(() => {
		void $mailLoginGeneration;
		selectedId = null;
		query = '';
		nodes = [];
		untrack(() => void load());
		return () => { request++; };
	});

	async function selectDepartment(id: string) {
		if (!nodes.some((node) => node.id === id)) return;
		selectedId = id;
		await tick();
		heading?.focus();
	}

	async function back() {
		selectedId = null;
		await tick();
		search?.querySelector('input')?.focus();
	}
</script>

<div class="directory-page">
	<h1>{t('directory.title')}</h1>
	<div class="tab-bar">
		<Tabs items={tabItems} active={tab} onChange={(id) => (tab = id as 'browse' | 'org')} />
	</div>
	{#if tab === 'browse'}
		<div class="browse-layout" class:chosen={!!selected}>
			<aside class="sidebar">
				{#if loading}
					<ListSkeleton label={t('directory.members.loading')} />
				{:else if failed}
					<div role="alert">
						<p>{t('directory.load_error')}</p>
						<Button variant="secondary" onclick={() => void load()}>{t('common.retry')}</Button>
					</div>
				{:else if !nodes.length}
					<p>{t('directory.tree.empty')}</p>
				{:else}
					<div bind:this={search}>
						<Input label={t('directory.tree.search')} value={query} oninput={(event) => {
							query = event.currentTarget.value;
							selectedId = null;
						}} />
					</div>
					{#if visible.length}
						<DirectorySidebar nodes={visible} {selectedId} onsetSelect={(id) => void selectDepartment(id)} />
					{:else}
						<p role="status">{t('directory.tree.noMatch')}</p>
					{/if}
				{/if}
			</aside>
			{#if !failed && !loading && visible.length}
				<section class="members" aria-label={selected?.name ?? t('directory.members.choose')}>
					{#if selected}
						<Button variant="secondary" onclick={() => void back()}>{t('directory.tree.back')}</Button>
						<h2 bind:this={heading} tabindex="-1">{selected.name}</h2>
					{/if}
					<DirectoryMemberList departmentId={selected ? Number(selected.id) : 0} />
				</section>
			{/if}
		</div>
	{:else}
		<section class="org-layout" aria-label={t('directory.tab.org')}>
			<OrgChart userId="" />
		</section>
	{/if}
</div>

<style>
	.directory-page {
		container-type: inline-size;
		display: flex;
		flex-direction: column;
		height: 100%;
		overflow-wrap: anywhere;
	}

	.tab-bar {
		padding: 0 var(--space-3);
	}

	.tab-bar :global(.tabs) {
		flex-wrap: wrap;
	}

	.browse-layout {
		display: flex;
		flex: 1;
		min-height: 0;
	}

	.sidebar,
	.members,
	.org-layout {
		flex: 1;
		min-width: 0;
		padding: var(--space-4);
		overflow-y: auto;
	}

	.sidebar:has(+ .members) {
		flex: 0 0 32%;
		border-inline-end: 1px solid var(--border-default);
	}

	h1 {
		padding: var(--space-3) var(--space-4) 0;
	}

	h1,
	h2 {
		color: var(--text-primary);
		font-size: var(--text-lg);
		margin: 0 0 var(--space-3);
	}

	h2 {
		margin-top: var(--space-3);
	}

	[role="alert"] {
		color: var(--danger-fg);
	}

	@container (max-width: 767px) {
		.chosen .sidebar,
		.browse-layout:not(.chosen) .members {
			display: none;
		}

		.sidebar:has(+ .members) {
			flex: 1;
			border: none;
		}
	}

	@media (max-width: 767px), (pointer: coarse) {
		.directory-page :global(button),
		.directory-page :global(input) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}
</style>
