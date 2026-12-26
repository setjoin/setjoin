<svelte:options runes={true} />

<script lang="ts">
	import { onMount } from 'svelte';
	import { get } from 'svelte/store';
	import { adminExchangeRegistry, type ExchangeRegistryProjection, type FeatureToggle } from '$lib/admin/client';
	import { mailJson, verifyReceipt } from '$lib/admin/mailReceipts';
	import { classifyAdminUnavailable, getUnavailableStatus } from '$lib/admin/unavailable';
	import AdminUnavailableState from '$lib/components/admin/AdminUnavailableState.svelte';
	import ExchangeSeParityDashboard from '$lib/components/admin/ExchangeSeParityDashboard.svelte';
	import SendConnectorEditor from '$lib/components/admin/SendConnectorEditor.svelte';
	import MigrationBatchConsole from '$lib/components/migration/MigrationBatchConsole.svelte';
	import { ListSkeleton } from '$lib/components/ui';
	import { locale, t } from '$lib/i18n';
	import { adminConsoles, authenticated, authInitializing, impersonating } from '$lib/stores/auth';
	import { sessionResolved } from '$lib/stores/session';
	import { bindMailScope, type MailScope } from '../mailScope';

	const copy = {
		en: {
			title: 'Exchange migration', readiness: 'Readiness', connector: 'Send connector', batches: 'Migration batches',
			drafts: 'Version rules are drafts only. They are discarded when you leave this page.',
			defaults: 'Live connector settings are unavailable. The form shows read-only defaults.',
			unavailable: 'Batch status and actions are unavailable here.'
		},
		zh: {
			title: 'Exchange 迁移', readiness: '就绪评估', connector: '发送连接器', batches: '迁移批次',
			drafts: '版本规则仅为草稿，离开此页面后将丢弃。',
			defaults: '无法获取当前连接器设置。表单仅显示只读的默认值。',
			unavailable: '此处无法查看批次状态或执行批次操作。'
		},
		de: {
			title: 'Exchange-Migration', readiness: 'Bereitschaft', connector: 'Sendeconnector', batches: 'Migrationsbatches',
			drafts: 'Versionsregeln sind Entwürfe. Beim Verlassen dieser Seite werden sie verworfen.',
			defaults: 'Die aktuellen Connectoreinstellungen sind nicht verfügbar. Das Formular zeigt schreibgeschützte Standardwerte.',
			unavailable: 'Batchstatus und Aktionen sind hier nicht verfügbar.'
		}
	};
	const labels = $derived(copy[$locale]);
	const uid = $props.id();
	const sections = ['readiness', 'connector', 'batches'] as const;
	type Section = typeof sections[number];
	type View =
		| { status: 'loading' | 'denied' }
		| { status: 'feature-off'; error?: unknown }
		| { status: 'service-unavailable'; error: unknown }
		| { status: 'ready'; registry: ExchangeRegistryProjection };

	let scope = $state.raw<MailScope | null>(null);
	let view = $state.raw<View>({ status: 'loading' });
	let active = $state<Section>('readiness');
	const tabs = $derived(scope?.can('mail.pipeline') ? sections : sections.slice(0, 1));
	const buttons = $state<HTMLButtonElement[]>([]);

	onMount(() => bindMailScope(current => {
		active = 'readiness';
		// Only the System console can read the effective feature registry.
		scope = current?.can('exchange.assessment.read') && get(adminConsoles).includes('system')
			&& !get(impersonating) ? current : null;
		if (scope) void load(scope);
		else view = { status: 'denied' };
	}));

	async function load(current: MailScope) {
		view = { status: 'loading' };
		try {
			// Registry reads alone do not prove the default-off assessment switch is on.
			const rows = await mailJson<FeatureToggle[]>('/admin/features', current, 200);
			if (!current.stillCurrent()) return;
			const matches = rows.filter(row => row.key === 'feature.exchange_replacement_assessment');
			const [feature] = matches;
			verifyReceipt(matches.length === 1 && feature.classification === 'known'
				&& typeof feature.enabled === 'boolean' && typeof feature.gatewayEffective === 'boolean');
			if (!feature.enabled || !feature.gatewayEffective) {
				view = { status: 'feature-off' };
				return;
			}
			const registry = await adminExchangeRegistry(current);
			if (!current.stillCurrent()) return;
			verifyReceipt(registry.schemaVersion === 'setjoin.exchange.projection/v1' && registry.capabilities.length > 0);
			view = { status: 'ready', registry };
		} catch (error) {
			if (!current.stillCurrent()) return;
			const status = getUnavailableStatus(error);
			if (status === 401 || status === 403) current.deny();
			else if (classifyAdminUnavailable(error) === 'feature-off') view = { status: 'feature-off', error };
			else view = { status: 'service-unavailable', error };
		}
	}

	function retry() {
		if (scope?.stillCurrent() && view.status === 'service-unavailable') void load(scope);
	}

	function move(event: KeyboardEvent, index: number) {
		let next: number;
		switch (event.key) {
			case 'ArrowRight': next = (index + 1) % tabs.length; break;
			case 'ArrowLeft': next = (index + tabs.length - 1) % tabs.length; break;
			case 'Home': next = 0; break;
			case 'End': next = tabs.length - 1; break;
			default: return;
		}
		event.preventDefault();
		active = tabs[next];
		buttons[next]?.focus();
	}

	function rejectSave(): never {
		throw new Error(labels.defaults);
	}
</script>

<svelte:head><title>{labels.title} · Setjoin</title></svelte:head>

<div class="migration">
	<h1>{labels.title}</h1>
	{#if $authInitializing || ($authenticated && !$sessionResolved) || view.status === 'loading'}
		<ListSkeleton rows={3} label={t('loading.admin')} />
	{:else if view.status === 'denied'}
		<p role="alert">{t('admin.transfer.unavailable')}</p>
	{:else if view.status === 'feature-off'}
		<AdminUnavailableState kind="feature-off" error={view.error} />
	{:else if view.status === 'service-unavailable'}
		<AdminUnavailableState kind="service-unavailable" error={view.error} onRetry={retry} />
	{:else if view.status === 'ready' && scope}
		<div class="tabs" role="tablist" aria-label={labels.title}>
			{#each tabs as tab, index (tab)}
				<button type="button" role="tab" bind:this={buttons[index]}
					id="{uid}-{tab}" aria-controls="{uid}-{tab}-panel"
					aria-selected={active === tab} tabindex={active === tab ? 0 : -1}
					onclick={() => active = tab} onkeydown={event => move(event, index)}>
					{labels[tab]}
				</button>
			{/each}
		</div>
		{#key scope}
			<div role="tabpanel" id="{uid}-readiness-panel" aria-labelledby="{uid}-readiness" hidden={active !== 'readiness'}>
				<p>{t('admin.assessment.unreviewed')} <a href="/admin/exchange-replacement">{t('admin.assessment.title')}</a></p>
				<details>
					<summary>{t('admin.assessment.registry_outcomes')} · v{view.registry.registryVersion} ({view.registry.capabilities.length})</summary>
					<ul lang={$locale === 'zh' ? 'zh' : 'en'}>
						{#each view.registry.capabilities as item (item.id)}
							<li>{item.outcome[$locale === 'zh' ? 'zh' : 'en']}</li>
						{/each}
					</ul>
				</details>
				<p>{labels.drafts}</p>
				<!-- Registry ceilings are not assessed mappings. No waiver snapshot is available. -->
				<div lang="en"><ExchangeSeParityDashboard cells={{}} asOf="" /></div>
			</div>
			{#if scope.can('mail.pipeline')}
				<div role="tabpanel" id="{uid}-connector-panel" aria-labelledby="{uid}-connector" hidden={active !== 'connector'}>
					<p>{labels.defaults}</p>
					<div lang="en"><SendConnectorEditor readOnly onsave={rejectSave} /></div>
				</div>
				<div role="tabpanel" id="{uid}-batches-panel" aria-labelledby="{uid}-batches" hidden={active !== 'batches'}>
					<MigrationBatchConsole batches={[]} readOnly error={labels.unavailable} />
					<a href="/admin/migration">{t('admin.migration.subtitle')}</a>
				</div>
			{/if}
		{/key}
	{/if}
</div>

<style>
	.migration, [role="tabpanel"]:not([hidden]) {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-4);
		color: var(--text-primary);
		overflow-wrap: anywhere;
	}
	h1, p { margin: 0; }
	h1 { font-size: var(--text-2xl); }
	p, details { color: var(--text-secondary); }
	.tabs {
		display: flex;
		flex-wrap: wrap;
		border-bottom: 1px solid var(--border-default);
	}
	button, summary, a { cursor: pointer; }
	button {
		background: transparent;
		color: var(--text-secondary);
		border: 0;
		border-bottom: var(--space-0-5) solid transparent;
		min-height: var(--tab-height);
		padding: var(--space-2) var(--space-3);
		font: inherit;
	}
	button:hover { background: var(--surface-hover); }
	button:active { background: var(--surface-pressed); }
	button[aria-selected="true"] {
		border-bottom-color: var(--accent);
		color: var(--text-accent);
		font-weight: var(--weight-semibold);
	}
	:is(button, summary, a):focus-visible { outline: none; box-shadow: var(--focus-ring); }

	@media (pointer: coarse), (max-width: 767px) {
		button, summary, a { min-height: var(--touch-target-min); }
		a { display: inline-flex; align-items: center; }
	}

	@media (forced-colors: active) {
		.tabs { border-color: ButtonBorder; }
		button[aria-selected="true"] { border-bottom-color: Highlight; }
		:is(button, summary, a):focus-visible { outline: 2px solid Highlight; outline-offset: 2px; }
	}
</style>
