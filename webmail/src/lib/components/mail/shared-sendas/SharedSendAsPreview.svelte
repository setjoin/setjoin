<svelte:options runes={true} />

<script lang="ts">
	import { Badge } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { copy } from './copy';
	import { delegationPreview, type SharedMailboxSnapshot } from './preview';

	/** The parent withdraws the snapshot on scope changes or revocation. */
	let { mailbox }: { mailbox: SharedMailboxSnapshot | null } = $props();
	const uid = $props.id();
	const words = $derived(copy[$locale]);
	const view = $derived(delegationPreview(mailbox));
</script>

<section lang={$locale} aria-labelledby="{uid}-heading">
	<h2 id="{uid}-heading">
		{words.title}
		{#if view}<bdi dir="auto">{view.name}</bdi>{/if}
	</h2>
	{#if view}
		{#if view.legacy}
			<p role="note">{words.legacy}</p>
		{/if}
		{#each view.permissions as permission (permission.key)}
			<div class="permission" role="group" aria-labelledby="{uid}-{permission.key}">
				<div class="line">
					<h3 id="{uid}-{permission.key}">{words[permission.key]}</h3>
					<Badge dot variant={permission.granted ? 'success' : 'neutral'}
						label={permission.granted ? words.granted : words.denied} />
				</div>
				<p>{words[`${permission.key}Hint`]}</p>
				{#if permission.sentCopy !== null}
					<div class="line copy">
						<span>{words.sentCopy}</span>
						<strong>{words[permission.sentCopy]}</strong>
					</div>
				{/if}
			</div>
		{/each}
		<p>{words.policy}</p>
	{:else}
		<p role="status">{words.unavailable}</p>
	{/if}
</section>

<style>
	section {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		min-width: 0;
		gap: var(--space-3);
		padding: var(--space-4);
		background: var(--surface-card);
		color: var(--text-primary);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	h2, h3, p { margin: 0; }
	h2 { font-size: var(--text-xl); }
	h3 { font-size: var(--text-md); }
	bdi {
		display: block;
		margin-block-start: var(--space-1);
		font-size: var(--text-md);
		color: var(--text-secondary);
	}
	p { color: var(--text-secondary); }
	.permission {
		display: grid;
		gap: var(--space-1);
		padding-block-start: var(--space-3);
		border-block-start: 1px solid var(--border-default);
	}
	.line {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-1) var(--space-3);
	}
	.copy { margin-block-start: var(--space-1); }

	@media (forced-colors: active) {
		section, .permission { border-color: CanvasText; }
		section, bdi, p { color: CanvasText; }
	}
</style>
