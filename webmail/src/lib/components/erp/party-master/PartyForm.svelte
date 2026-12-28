<svelte:options runes={true} />

<script lang="ts">
	import { untrack } from 'svelte';
	import { SvelteMap } from 'svelte/reactivity';
	import { Button, Card, Checkbox, Input } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import {
		previewDocument, validSequence, type DocumentSequence, type Party, type PreviewStep
	} from './partyMaster';

	let { companyId, identityId, party, sequence }: {
		companyId: string;
		identityId: string;
		party: Party;
		sequence: DocumentSequence;
	} = $props();

	// Local overrides follow a replacement party without writing through to the host.
	let name = $derived(party.name);
	let taxId = $derived(party.taxId);
	let customer = $derived(party.customer);
	let vendor = $derived(party.vendor);
	let employee = $derived(party.employee);
	const draft = $derived({ companyId: party.companyId, name, taxId, customer, vendor, employee });

	const statusId = $props.id();
	let previous = $state<PreviewStep | null>(null);
	const highestBySeries = new SvelteMap<string, number>();
	const highestIssued = $derived(highestBySeries.get(sequence.series) ?? 0);

	// Access loss unmounts the form. A direct switch between authorized owners
	// must also discard every override, even when the host retains the records.
	$effect.pre(() => {
		void companyId;
		void identityId;
		untrack(() => {
			name = party.name;
			taxId = party.taxId;
			customer = party.customer;
			vendor = party.vendor;
			employee = party.employee;
			previous = null;
			highestBySeries.clear();
			if (validSequence(sequence)) highestBySeries.set(sequence.series, sequence.lastNumber);
		});
	});

	// Observe snapshots independently of clicks, draft validation, and invalid series.
	$effect.pre(() => {
		if (validSequence(sequence)) {
			const seen = highestBySeries.get(sequence.series) ?? 0;
			if (sequence.lastNumber > seen) highestBySeries.set(sequence.series, sequence.lastNumber);
		}
	});

	const next = $derived(previewDocument(companyId, draft, sequence, previous, highestIssued));
	const error = $derived(next.ok ? null : next.error);
	const text = $derived(copy[$locale]);
	const asOf = $derived.by(() => {
		if (!validSequence(sequence)) return '';
		// localeCode reads the store synchronously. Track live switches explicitly.
		void $locale;
		return new Intl.DateTimeFormat(localeCode(), {
			timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'short', hourCycle: 'h23'
		}).format(sequence.asOfMs);
	});

	function advance() {
		if (next.ok) previous = next;
	}
</script>

<Card title={text.title}>
	<div class="editor">
		<p>{text.company} <bdi>{companyId}</bdi></p>
		<div class="fields">
			<Input
				label={text.name}
				bind:value={name}
				required
				autocomplete="off"
				aria-invalid={error === 'missingName'}
				aria-describedby={error === 'missingName' ? statusId : undefined}
			/>
			<Input
				label={text.taxId}
				bind:value={taxId}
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
				<Checkbox label={text.customer} bind:checked={customer} />
				<Checkbox label={text.vendor} bind:checked={vendor} />
				<Checkbox label={text.employee} bind:checked={employee} />
			</div>
		</fieldset>
		<div class="sequence">
			<h3>{text.sequence} <bdi>{sequence.series}</bdi></h3>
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
					{#if previous && previous.number > sequence.lastNumber && (!error || error === 'exhausted')}
						{text.result} <bdi>{previous.documentId}</bdi>
					{:else if !error}
						{text.ready}
					{/if}
					{#if error}{text[error]}{/if}
				</p>
			</div>
		</div>
	</div>
</Card>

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
