<svelte:options runes={true} />

<script lang="ts">
	import { adminConsoles, adminPermissions, hasPermission } from '$lib/stores/auth';
	import AuthenticationEventsPanel from '$lib/admin/AuthenticationEventsPanel.svelte';
	import { Input, Tabs } from '$lib/components/ui';
	import type { TabItem } from '$lib/components/ui/Tabs.svelte';
	import { t } from '$lib/i18n';

	let activeTab = $state('system');
	let messageSearch = $state('');
	// Mount the authentication panel on first visit, then keep it alive while
	// switching tabs so its draft/applied filters and results survive the switch.
	let authVisited = $state(false);

	const canReadAuth = $derived(
		$adminConsoles.includes('system') &&
			$adminConsoles.includes('logs') &&
			hasPermission($adminPermissions, 'audit.read'),
	);

	const tabs = $derived<TabItem[]>([
		{ id: 'system', label: t('admin.logs_review.tab_system') },
		...(canReadAuth ? [{ id: 'auth', label: t('admin.logs_review.tab_auth') }] : []),
	]);

	$effect(() => {
		if (!canReadAuth) {
			activeTab = 'system';
			authVisited = false;
		}
	});

	function onTabChange(id: string): void {
		activeTab = id;
		if (id === 'auth' && canReadAuth) authVisited = true;
	}
</script>

<div class="sj-page">
	<header class="sj-page-head">
		<h1>{t('admin.logs_review.page_title')}</h1>
	</header>

	<Tabs items={tabs} active={activeTab} onChange={onTabChange} />

	{#if activeTab === 'system'}
		<section class="sj-unavailable" role="status">
			<p>{t('admin.logs_review.system_unavailable')}</p>
			<div class="sj-message-search">
				<Input
					label={t('admin.logs_review.message_search')}
					placeholder={t('admin.logs_review.message_search_placeholder')}
					bind:value={messageSearch}
					disabled={true}
				/>
			</div>
		</section>
	{/if}

	{#if canReadAuth && authVisited}
		<div hidden={activeTab !== 'auth'}>
			<AuthenticationEventsPanel requireSystem={true} active={activeTab === 'auth'} />
		</div>
	{/if}
</div>

<style>
	.sj-page {
		max-width: 980px;
	}

	.sj-page-head {
		margin-bottom: var(--space-4);
	}

	.sj-page-head h1 {
		margin: 0;
		font-family: var(--font-sans);
		font-size: var(--text-2xl);
		font-weight: var(--weight-semibold);
		letter-spacing: var(--tracking-heading);
		color: var(--text-primary);
	}

	.sj-unavailable {
		display: flex;
		flex-direction: column;
		gap: var(--space-3);
		padding: var(--space-4);
		margin-top: var(--space-3);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		background: var(--surface-card);
		color: var(--text-secondary);
		font-size: var(--text-sm);
		line-height: var(--leading-normal);
	}

	.sj-unavailable p {
		margin: 0;
	}

	.sj-message-search {
		max-width: 38ch;
	}
</style>
