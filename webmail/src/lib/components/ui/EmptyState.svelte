<svelte:options runes={true} />

<script lang="ts">
	import type { Snippet } from 'svelte';
	import Icon, { type IconName } from '$lib/components/Icon.svelte';

	let {
		title,
		description,
		icon,
		watermark = false,
		action
	}: {
		title: string;
		description?: string;
		icon?: IconName | Snippet;
		watermark?: boolean;
		action?: Snippet;
	} = $props();
</script>

<div class="sj-empty">
	{#if watermark}
		<img class="sj-ink sj-empty__mark" src="/brand/logo-mark.svg" alt="" width="40" height="40" />
	{:else if icon}
		<div class="sj-empty__icon" aria-hidden="true">
			{#if typeof icon === 'string'}
				<Icon name={icon} size={28} strokeWidth={1.75} />
			{:else}
				{@render icon()}
			{/if}
		</div>
	{/if}
	<p class="sj-empty__title">{title}</p>
	{#if description}
		<p class="sj-empty__desc">{description}</p>
	{/if}
	{#if action}
		<div class="sj-empty__action">{@render action()}</div>
	{/if}
</div>

<style>
	.sj-empty {
		display: flex;
		flex-direction: column;
		align-items: center;
		justify-content: center;
		gap: calc(var(--space-2) + var(--space-0-5));
		padding: var(--space-8) var(--space-4);
		text-align: center;
		font-family: var(--font-sans);
	}
	.sj-empty__mark {
		width: var(--space-10);
		height: var(--space-10);
		opacity: 0.35;
	}
	.sj-empty__icon {
		display: flex;
		align-items: center;
		justify-content: center;
		color: var(--text-caption);
	}
	.sj-empty__title {
		margin: 0;
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
		color: var(--text-primary);
	}
	.sj-empty__desc {
		margin: 0;
		font-size: var(--text-sm);
		color: var(--text-caption);
		max-width: 42ch;
	}
	.sj-empty__action {
		display: flex;
	}

	@media (forced-colors: active) {
		.sj-empty__icon,
		.sj-empty__title,
		.sj-empty__desc {
			color: CanvasText;
		}
		.sj-empty__mark {
			opacity: 1;
		}
	}
</style>
