<svelte:options runes={true} />

<script lang="ts">
	import { locale } from '$lib/i18n';
	import { Card, Button, Textarea } from '$lib/components/ui';
	import { messages } from './copy';
	import { limits, signaturePreview } from './quickSteps';

	const copy = $derived(messages[$locale]);
	let text = $state('');
	const preview = $derived(signaturePreview(text));
</script>

<Card title={copy.signature}>
	<Textarea label={copy.sample} hint={copy.sampleHint} bind:value={text} rows={4} maxlength={limits.signature} />
	<div class="summary">
		<span>{text.length} / {limits.signature}</span>
		<Button size="sm" variant="ghost" disabled={!text} onclick={() => { text = ''; }}>{copy.clear}</Button>
	</div>
	{#if text}
		<figure>
			<figcaption>{copy.preview}</figcaption>
			<p dir="auto">{preview.text || copy.empty}</p>
		</figure>
		<div role="status" aria-atomic="true">
			{#if preview.truncated || text.length === limits.signature}<p>{copy.truncated}</p>{/if}
			{#if preview.multipleSignatures}<p>{copy.multipleSignatures}</p>{/if}
			{#if preview.removed}<p>{copy.removed} · {preview.removed}</p>{/if}
			{#if preview.duplicates}<p>{copy.duplicates} · {preview.duplicates}</p>{/if}
			{#if preview.markup}<p>{copy.markup}</p>{/if}
			{#if preview.unsafeLink}<p>{copy.unsafeLink}</p>{/if}
		</div>
	{/if}
</Card>

<style>
	.summary, figure, [role="status"] {
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}
	.summary {
		display: flex;
		flex-wrap: wrap;
		justify-content: space-between;
		align-items: center;
		gap: var(--space-2);
		margin-top: var(--space-1);
		font-variant-numeric: tabular-nums;
	}
	figure {
		margin: var(--space-2) 0 0;
		padding: var(--space-3);
		border: 1px solid var(--border-subtle);
		border-radius: var(--radius-sm);
		background: var(--surface-page);
	}
	p { margin: var(--space-2) 0 0; }
	figure p { color: var(--text-primary); white-space: pre-wrap; overflow-wrap: anywhere; }
</style>
