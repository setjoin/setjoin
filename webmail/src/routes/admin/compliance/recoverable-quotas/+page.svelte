<svelte:options runes={true} />

<script lang="ts">
	import { Button, Checkbox, Input } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { copy } from './copy';
	import {
		bytesPerMiB, folders, holdDecision, maxMiB, parseMiB, protections,
		quotaFields, quotaLevel, recoverableTotal, trackingPreview
	} from './recoverableQuotas';

	const uid = $props.id();
	const text = $derived(copy[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const sampleHolds = { litigationHold: true, inPlaceHold: false, worm: false, dpv: false };
	const sampleSizes = {
		Deletions: '640', Versions: '256', Purges: '96', DiscoveryHolds: '32',
		used: '4608', warning: '4096', prohibitSend: '5120', prohibitSendReceive: '5632'
	};
	const tracking = trackingPreview([
		{ status: 'bounced' }, { status: 'deferred' }, { status: 'queued' }, { status: 'delivered' }
	]);

	let holds = $state({ ...sampleHolds });
	let sizes = $state({ ...sampleSizes });

	const decision = $derived(holdDecision(holds));
	const activeHolds = $derived(new Intl.ListFormat($locale).format(decision.active.map(key => text[key])));
	const storage = $derived(recoverableTotal({
		Deletions: parseMiB(sizes.Deletions),
		Versions: parseMiB(sizes.Versions),
		Purges: parseMiB(sizes.Purges),
		DiscoveryHolds: parseMiB(sizes.DiscoveryHolds)
	}));
	const level = $derived(quotaLevel({
		used: parseMiB(sizes.used),
		warning: parseMiB(sizes.warning),
		prohibitSend: parseMiB(sizes.prohibitSend),
		prohibitSendReceive: parseMiB(sizes.prohibitSendReceive)
	}));

	function fieldError(field: keyof typeof sampleSizes) {
		const threshold = field === 'warning' || field === 'prohibitSend' || field === 'prohibitSendReceive';
		const bytes = parseMiB(sizes[field]);
		if (bytes === null || (threshold && bytes === 0)) {
			return text.range.replace('{min}', threshold ? '1' : '0').replace('{max}', numbers.format(maxMiB));
		}
	}

	function reset() {
		holds = { ...sampleHolds };
		sizes = { ...sampleSizes };
	}
</script>

<svelte:head>
	<title>{text.title}</title>
</svelte:head>

<div class="preview" lang={$locale}>
	<header>
		<div>
			<h1>{text.title}</h1>
			<p>{text.preview}</p>
		</div>
		<Button variant="secondary" onclick={reset}>{text.reset}</Button>
	</header>

	<section aria-labelledby="{uid}-holds">
		<h2 id="{uid}-holds">{text.holds}</h2>
		<p>{text.holdHint}</p>
		<div class="fields">
			{#each protections as key (key)}
				<Checkbox label={text[key]} bind:checked={holds[key]} />
			{/each}
		</div>
		<p class="result" class:blocked={decision.blocked} role="status" aria-atomic="true">
			{text[decision.reason]}
			{#if decision.active.length}
				<span>({activeHolds})</span>
			{/if}
		</p>
	</section>

	<section aria-labelledby="{uid}-storage">
		<h2 id="{uid}-storage">{text.storage}</h2>
		<p>{text.storageHint}</p>
		<div class="fields" class:invalid={'error' in storage && storage.error === 'invalidFolder'}>
			{#each folders as field (field)}
				<Input
					label="{text[field]} ({text.unit})" type="text" inputmode="numeric"
					pattern="[0-9]+" required maxlength={32} bind:value={sizes[field]}
					error={fieldError(field)}
				/>
			{/each}
		</div>
		<p class="result" class:blocked={'error' in storage} role="status" aria-atomic="true">
			{#if 'error' in storage}
				{text[storage.error]}
			{:else}
				{text.total} <strong>{numbers.format(storage.total / bytesPerMiB)} {text.unit}</strong>
			{/if}
		</p>
	</section>

	<section aria-labelledby="{uid}-quota">
		<h2 id="{uid}-quota">{text.quota}</h2>
		<p id="{uid}-order">{text.quotaHint}</p>
		<div class="fields" class:invalid={level === 'invalidQuota'}>
			{#each quotaFields as field (field)}
				{@const orderError = level === 'unordered' && field !== 'used'}
				<Input
					label="{text[field]} ({text.unit})" type="text" inputmode="numeric"
					pattern="[0-9]+" required maxlength={32} bind:value={sizes[field]}
					error={fieldError(field)} aria-invalid={orderError}
					aria-describedby={orderError ? uid + '-level' : field !== 'used' ? uid + '-order' : undefined}
				/>
			{/each}
		</div>
		<p
			id="{uid}-level" class="result" class:warning={level === 'warned'}
			class:blocked={level !== 'belowWarning' && level !== 'warned'}
			role="status" aria-atomic="true"
		>
			{text[level]}
		</p>
	</section>

	<section aria-labelledby="{uid}-tracking">
		<h2 id="{uid}-tracking">{text.tracking}</h2>
		<p id="{uid}-redaction">{text.redaction}</p>
		<table aria-labelledby="{uid}-tracking" aria-describedby="{uid}-redaction">
			<thead>
				<tr>
					<th scope="col">{text.recipient}</th>
					<th scope="col">{text.status}</th>
				</tr>
			</thead>
			<tbody>
				{#each tracking as row (row.ordinal)}
					<tr>
						<th scope="row">{text.recipient} {numbers.format(row.ordinal)}</th>
						<td class:blocked={row.status === 'bounced'} class:warning={row.status === 'deferred'}>
							{text[row.status]}
						</td>
					</tr>
				{/each}
			</tbody>
		</table>
	</section>
</div>

<style>
	.preview {
		container-type: inline-size;
		color: var(--text-primary);
		font-size: var(--text-md);
		font-variant-numeric: tabular-nums;
		overflow-wrap: anywhere;
	}

	header {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		justify-content: space-between;
		gap: var(--space-3);
		margin-block-end: var(--space-5);
	}

	h1, h2, p {
		margin: 0;
	}

	h1 {
		font-size: var(--text-2xl);
		letter-spacing: var(--tracking-display);
	}

	h2 {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
	}

	p {
		margin-block-start: var(--space-1);
		color: var(--text-secondary);
		line-height: var(--leading-normal);
	}

	section {
		padding: var(--space-5);
		background: var(--surface-card);
		border: 1px solid var(--border-default);
	}

	section + section {
		border-block-start: 0;
	}

	.fields {
		display: grid;
		grid-template-columns: repeat(4, minmax(0, 1fr));
		gap: var(--space-3);
		margin-block-start: var(--space-3);
	}

	.fields :global(.sj-check) {
		min-height: var(--control-height);
	}

	.fields :global(.sj-field__label) {
		flex: 1;
		display: flex;
		align-items: end;
	}

	.fields.invalid {
		align-items: start;
	}

	.result {
		margin-block-start: var(--space-3);
		font-weight: var(--weight-medium);
		color: var(--text-primary);
	}

	.result::before {
		content: '';
		display: inline-block;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		background: currentcolor;
		border-radius: var(--radius-full);
	}

	.blocked {
		color: var(--danger-fg);
	}

	.warning {
		color: var(--warning-fg);
	}

	table {
		width: 100%;
		table-layout: fixed;
		border-collapse: collapse;
		margin-block-start: var(--space-3);
	}

	th, td {
		padding: var(--space-2) 0;
		text-align: start;
		font-weight: var(--weight-medium);
	}

	thead {
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}

	tbody tr {
		border-block-start: 1px solid var(--border-default);
	}

	@container (max-width: 48rem) {
		.fields {
			grid-template-columns: repeat(2, minmax(0, 1fr));
		}
	}

	@container (max-width: 26rem) {
		.fields {
			grid-template-columns: minmax(0, 1fr);
		}

		section {
			padding: var(--space-3);
		}
	}

	@media (pointer: coarse), (max-width: 767px) {
		.fields :global(.sj-check) {
			min-height: var(--touch-target-min);
		}
	}
</style>
