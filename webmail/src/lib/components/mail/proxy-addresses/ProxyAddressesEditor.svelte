<svelte:options runes={true} />

<script lang="ts">
	import { tick } from 'svelte';
	import { Button, Input, Select } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { copy } from './copy';
	import {
		maxAddresses, schemes, validateProxyAddresses,
		type Conflicts, type ProxyAddress, type ProxyAddresses
	} from './proxyAddresses';

	let { snapshot, conflicts }: {
		/** Replace on mailbox or session change. Null withdraws the draft. */
		snapshot: ProxyAddresses | null;
		/** An empty list means checked and clear. Null means unknown. */
		conflicts: Conflicts;
	} = $props();

	const id = $props.id();
	const text = $derived(copy[$locale]);
	const options = $derived(schemes.map(value => ({ value, label: text[value] })));

	type Draft = { rows: (ProxyAddress & { id: number })[]; history: string[]; nextId: number };

	// Only new X500 rows are editable. Keep all existing names across primary changes.
	function buildDraft(source: ProxyAddresses | null): Draft | null {
		if (!source || !Array.isArray(source.addresses) || !Array.isArray(source.legacyExchangeDNs)
			|| source.addresses.length + source.legacyExchangeDNs.length > maxAddresses) return null;
		const history: string[] = [...source.legacyExchangeDNs];
		const rows: (ProxyAddress & { id: number })[] = [];
		for (const address of source.addresses) {
			if (!address || !schemes.includes(address.scheme) || typeof address.value !== 'string') return null;
			if (address.scheme === 'X500') history.push(address.value);
			else rows.push({ id: rows.length, scheme: address.scheme, value: address.value });
		}
		return { rows, history, nextId: rows.length };
	}

	let draft = $state<Draft | null>(null);
	let lastSnapshot: ProxyAddresses | null | undefined;
	$effect.pre(() => {
		if (snapshot === lastSnapshot) return;
		lastSnapshot = snapshot;
		draft = buildDraft(snapshot);
	});
	const preview = $derived(draft && validateProxyAddresses({
		addresses: draft.rows, legacyExchangeDNs: draft.history
	}, conflicts));
	const full = $derived(draft !== null && draft.rows.length + draft.history.length >= maxAddresses);
	const issue = $derived(preview && !preview.ok ? preview : null);
	const historyError = $derived(issue?.index === null
		&& (issue.code === 'invalidDN' || issue.code === 'duplicate' || issue.code === 'collision'));

	async function focusRow(rowId?: number) {
		await tick();
		document.getElementById(id + (rowId === undefined ? '-add' : '-value-' + rowId))?.focus();
	}

	function add() {
		if (!draft || full) return;
		const rowId = draft.nextId++;
		const scheme = draft.rows.some(row => row.scheme === 'SMTP') ? 'smtp' : 'SMTP';
		draft.rows.push({ id: rowId, scheme, value: '' });
		void focusRow(rowId);
	}

	function remove(index: number) {
		if (!draft) return;
		draft.rows.splice(index, 1);
		void focusRow((draft.rows[index] ?? draft.rows[index - 1])?.id);
	}
</script>

<section aria-labelledby="{id}-title" lang={$locale}>
	<header>
		<h2 id="{id}-title">{text.title}</h2>
		<p>{text.intro}</p>
	</header>
	{#if !draft || !preview || issue?.code === 'unavailable'}
		<p role="status">{text.unavailable}</p>
	{:else if historyError}
		<p role="status" class="problem">{text.historyError}</p>
	{:else}
		{#each draft.rows as row, index (row.id)}
			{@const invalid = issue?.index === index}
			<div class="row">
				<div class="type">
					<Select label="{text.type} {index + 1}" {options} bind:value={row.scheme}
						aria-invalid={invalid && issue?.code === 'multiplePrimaries'}
						aria-describedby={invalid ? id + '-status' : undefined} />
				</div>
				<div class="value">
					<Input id="{id}-value-{row.id}" label="{text.value} {index + 1}"
						bind:value={row.value} mono autocomplete="off" spellcheck={false}
						aria-invalid={invalid && issue?.code !== 'multiplePrimaries'}
						aria-describedby={invalid ? id + '-status' : undefined} />
				</div>
				<Button variant="ghost" aria-label="{text.removeRow} {index + 1}"
					onclick={() => remove(index)}>{text.remove}</Button>
			</div>
		{/each}
		<div class="actions">
			<Button id="{id}-add" variant="secondary" disabled={full} onclick={add}>{text.add}</Button>
			{#if full}<p>{text.limit}</p>{/if}
		</div>

		<div class="preview">
			<h3 id="{id}-preview">{text.preview}</h3>
			<p id="{id}-status" role="status" aria-atomic="true" class:problem={!!issue}>
				{#if preview.ok}
					{text.total} {preview.addresses.length} · {text.replies} <bdi>{preview.primarySmtp}</bdi>
				{:else}
					{#if preview.index !== null}
						<strong>{text.value} {preview.index + 1}</strong> ·
					{/if}
					{text[preview.code]}
				{/if}
			</p>
			{#if preview.ok}
				<ul aria-labelledby="{id}-preview">
					{#each preview.addresses as address, index (address.scheme + ':' + address.value)}
						<li>
							<code dir="ltr">{address.scheme}:{address.value}</code>
							{#if index >= draft.rows.length}<span>{text.retained}</span>{/if}
						</li>
					{/each}
				</ul>
			{/if}
			{#if draft.history.length}<p>{text.history}</p>{/if}
		</div>
	{/if}
</section>

<style>
	section, header, .preview, ul {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-2);
	}
	section {
		min-width: 0;
		gap: var(--space-4);
		color: var(--text-primary);
		font-size: var(--text-sm);
		line-height: var(--leading-normal);
		overflow-wrap: anywhere;
	}
	h2, h3, p, ul { margin: 0; }
	h2 { font-size: var(--text-lg); }
	h3 { font-size: var(--text-md); }
	p, li span { color: var(--text-secondary); }
	.row, .actions, li {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2);
		align-items: center;
	}
	.row { align-items: flex-end; }
	.type, .value { min-width: 0; }
	.type { flex: 1 1 var(--menu-min-width); }
	.value { flex: 3 1 var(--sidebar-width); }
	section :global(button) {
		white-space: normal;
		height: auto;
		min-height: var(--control-height);
	}
	.preview {
		background: var(--surface-sunken);
		padding: var(--space-3);
		border-radius: var(--radius-md);
	}
	[role="status"] { color: var(--text-primary); }
	[role="status"].problem { color: var(--danger-fg); }
	ul { padding: 0; list-style: none; }
	li { justify-content: space-between; }
	code { font-family: var(--font-mono); white-space: pre-wrap; }

	@media (pointer: coarse), (width < 48rem) {
		section :global(:is(input, select, button)) {
			min-height: var(--touch-target-min);
			min-width: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		section :global(select[aria-invalid="true"]) { border-color: var(--danger-solid); }
		section :global(:is(input, select):not([aria-invalid="true"], :focus-visible)) {
			border-color: var(--border-hover);
		}
	}
</style>
