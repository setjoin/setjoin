<svelte:options runes={true} />

<script lang="ts">
	import { Card, SidebarItem } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import { validateErpShell, type ErpModule, type ErpShellSnapshot } from './shellGate';

	interface Props {
		snapshot?: ErpShellSnapshot | null;
		onPreview?: (module: ErpModule) => void;
	}

	let { snapshot, onPreview }: Props = $props();
	const labels = $derived(copy[$locale]);
	const view = $derived(validateErpShell(snapshot));
	// A selection belongs to one validated snapshot, even if the next company
	// offers the same module. Locale changes leave the snapshot intact.
	let selection = $state.raw<{ modules: readonly ErpModule[]; module: ErpModule } | null>(null);
	const selected = $derived(
		view.state === 'ready' && selection?.modules === view.modules ? selection.module : null
	);

	function preview(module: ErpModule) {
		if (view.state !== 'ready' || !view.modules.includes(module)) return;
		selection = { modules: view.modules, module };
		onPreview?.(module);
	}

	function formatTime(instant: string) {
		return new Intl.DateTimeFormat(localeCode(), {
			timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'short'
		}).format(Date.parse(instant));
	}
</script>

<section lang={$locale} aria-label={labels.title}>
	<Card title={labels.title}>
		{#if view.state === 'ready'}
			<div class="company">
				<strong><bdi>{view.companyName}</bdi></strong>
				<span>
					{labels.asOf}
					{#key $locale}
						<time datetime={view.asOf}>{formatTime(view.asOf)} UTC</time>
					{/key}
				</span>
			</div>
		{/if}
		<div class="shell">
			{#if view.state === 'ready'}
				<nav aria-label={labels.navigation}>
					{#each view.modules as module (module)}
						<SidebarItem
							label={labels.modules[module][0]}
							active={selected === module}
							onclick={() => preview(module)}
						/>
					{/each}
				</nav>
			{/if}
			<div role="status" aria-live="polite" aria-atomic="true">
				{#if view.state !== 'ready'}
					{labels[view.state]}
				{:else if selected}
					<h3>{labels.modules[selected][0]}</h3>
					{labels.modules[selected][1]}
				{:else}
					{labels.choose}
				{/if}
			</div>
		</div>
	</Card>
</section>

<style>
	section {
		overflow-wrap: anywhere;
		color: var(--text-primary);
	}

	.company,
	.shell {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-4);
	}

	.company {
		align-items: baseline;
		justify-content: space-between;
		row-gap: var(--space-1);
		margin-block-end: var(--space-4);
	}

	.company span {
		color: var(--text-caption);
		font-size: var(--text-sm);
	}

	nav {
		flex: 1 1 var(--sidebar-width);
		min-inline-size: 0;
	}

	[role='status'] {
		flex: 2 1 var(--sidebar-width);
		color: var(--text-secondary);
		line-height: var(--leading-normal);
	}

	h3 {
		margin: 0 0 var(--space-1);
		color: var(--text-primary);
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
	}
</style>
