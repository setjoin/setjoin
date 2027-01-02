<svelte:options runes={true} />

<script lang="ts">
	import { untrack } from 'svelte';
	import { SvelteMap } from 'svelte/reactivity';
	import { Button, Checkbox, Input } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import {
		previewDocument, validSequence, type DocumentSequence, type Party, type PreviewStep
	} from './partyMaster';

	let { companyId, identityId, party, sequence, highestIssued }: {
		companyId: string;
		identityId: string;
		party: Party;
		sequence: DocumentSequence;
		highestIssued: number;
	} = $props();

	const statusId = $props.id();
	const series = $derived(validSequence(sequence) ? sequence.series : '');
	// A refreshed snapshot can contain a new party object with the same fields.
	const { name, taxId, customer, vendor, employee } = $derived(party);
	const session = $derived({
		companyId, identityId,
		partner: { companyId, name, taxId, customer, vendor, employee },
		previews: new SvelteMap<string, PreviewStep>()
	});
	let draft = $state(untrack(() => ({ ...session.partner })));
	const previous = $derived(session.previews.get(series) ?? null);
	let showPreview = $state(false);
	let prevKey: { session: typeof session; series: string } | undefined;

	// Grant loss unmounts this editor. Reset all fields together on a direct
	// owner, partner or series switch, but keep edits through counter refreshes.
	$effect.pre(() => {
		const prior = prevKey?.session === session ? prevKey : null;
		if (prior?.series === series) return;
		// An invalid snapshot cannot establish a series change.
		const stale = series !== '' && sequence.lastNumber < highestIssued;
		if (prior && stale) return;
		if (!prior || (prior.series && series)) draft = { ...session.partner };
		prevKey = { session, series: stale ? '' : series || prior?.series || '' };
		showPreview = false;
	});

	const next = $derived(previewDocument(session.companyId, draft, sequence, previous, highestIssued));
	const error = $derived(next.ok ? null : next.error);
	const text = $derived(copy[$locale]);
	const asOf = $derived.by(() => {
		if (!series) return '';
		// localeCode reads the store synchronously. Track live switches explicitly.
		void $locale;
		return new Intl.DateTimeFormat(localeCode(), {
			timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'short', hourCycle: 'h23'
		}).format(sequence.asOfMs);
	});

	function advance() {
		if (!next.ok) return;
		session.previews.set(series, next);
		showPreview = true;
	}
</script>

<div class="editor">
	<p>{text.company} <bdi>{companyId}</bdi></p>
	<div class="fields">
		<Input
			label={text.name}
			bind:value={draft.name}
			required
			autocomplete="off"
			aria-invalid={error === 'missingName'}
			aria-describedby={error === 'missingName' ? statusId : undefined}
		/>
		<Input
			label={text.taxId}
			bind:value={draft.taxId}
			mono
			autocomplete="off"
			hint={text.taxHint}
			aria-invalid={error === 'invalidTaxId'}
			aria-describedby={error === 'invalidTaxId' ? statusId : undefined}
		/>
	</div>
	<fieldset aria-describedby={error === 'missingRole' ? statusId : undefined}>
		<legend>{text.roles}</legend>
		<div class="roles">
			<Checkbox label={text.customer} bind:checked={draft.customer} />
			<Checkbox label={text.vendor} bind:checked={draft.vendor} />
			<Checkbox label={text.employee} bind:checked={draft.employee} />
		</div>
	</fieldset>
	<div class="sequence">
		<h3>{text.sequence}{#if asOf} <bdi>{series}</bdi>{/if}</h3>
		{#if asOf && sequence.lastNumber >= highestIssued && error !== 'stale'}
			<p>
				{#if sequence.lastNumber > 0}
					{text.snapshot} <bdi>{sequence.series}-{sequence.lastNumber}</bdi>
				{:else}
					{text.none}
				{/if}
				<span>{text.asOf} {asOf} UTC</span>
			</p>
		{/if}
		<p>{text.notice}</p>
		<div class="actions">
			<Button disabled={!next.ok} onclick={advance}>{text.preview}</Button>
			<p id={statusId} role="status" aria-live="polite" aria-atomic="true">
				{#if showPreview && previous && (!error || error === 'exhausted') && previous.number > sequence.lastNumber}
					{text.result} <bdi>{previous.documentId}</bdi>
				{:else if !error}
					{text.ready}
				{/if}
				{#if error}{text[error]}{/if}
			</p>
		</div>
	</div>
</div>

<style>
	.editor,
	.sequence {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-4);
		font-size: var(--text-sm);
		color: var(--text-primary);
		overflow-wrap: anywhere;
	}
	.fields {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 28ch), 1fr));
		gap: var(--space-3);
	}
	p,
	h3,
	fieldset,
	legend {
		margin: 0;
		padding: 0;
	}
	fieldset {
		min-inline-size: 0;
		border: none;
	}
	legend {
		font-weight: var(--weight-medium);
	}
	.roles,
	.actions {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2) var(--space-4);
		margin-block-start: var(--space-2);
	}
	.roles :global(.sj-check) {
		min-block-size: var(--touch-target-min);
	}
	.sequence {
		gap: var(--space-2);
		padding-block-start: var(--space-4);
		border-block-start: thin solid var(--border-subtle);
	}
	h3 {
		font-size: var(--text-md);
		font-weight: var(--weight-semibold);
	}
	p {
		color: var(--text-secondary);
	}
	span {
		display: inline-block;
		color: var(--text-caption);
	}
	bdi {
		color: var(--text-primary);
		font-family: var(--font-mono);
		font-weight: var(--weight-semibold);
	}
</style>
