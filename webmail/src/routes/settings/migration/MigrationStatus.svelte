<svelte:options runes={true} />

<script lang="ts">
	import { locale } from '$lib/i18n';
	import type { MigrationReview, migrationStatus } from './migrationStatus';
	import { statusCopy } from './migrationStatusCopy';

	interface Props {
		status: ReturnType<typeof migrationStatus>;
		review?: MigrationReview;
	}
	let { status, review }: Props = $props();
	const text = $derived(statusCopy[$locale]);
	const checkpoint = $derived(review?.checkpoint);
	const pst = $derived(review?.pst);
</script>

{#if status.exchange || status.diffs}
	<section>
		<h3>{text.delegates}</h3>
		{#if !status.diffs}
			<p>{text.unknown}</p>
		{:else}
			{#each status.diffs as diff (diff.mailbox + '/' + diff.delegate)}
				<table>
					<caption>
						{text.mailbox} {diff.mailbox} · {text.delegate} {diff.delegate}
						<strong class:issue={diff.state !== 'preserved'}>{text[diff.state]}</strong>
					</caption>
					<thead>
						<tr><th scope="col">{text.permission}</th><th scope="col">{text.source}</th><th scope="col">{text.target}</th></tr>
					</thead>
					<tbody>
						{#each diff.rows as row (row.permission)}
							<tr class:issue={row.source !== row.target}>
								<th scope="row">{text[row.permission]}</th>
								<td>{row.source ? text.yes : text.no}</td>
								<td>{row.target ? text.yes : text.no}</td>
							</tr>
						{/each}
					</tbody>
				</table>
			{:else}
				<p>{text.empty}</p>
			{/each}
		{/if}
	</section>
{/if}

{#if status.calendar || review?.recurring}
	<section>
		<h3>{text.series}</h3>
		<p class:issue={status.uid === 'mismatch'}>
			{text[status.uid]}
			{#if review?.recurring?.total}
				({review.recurring.preserved} / {review.recurring.total})
			{/if}
		</p>
	</section>
{/if}

<section>
	<h3>{text.checkpoint}</h3>
	{#if checkpoint}
		<dl>
			<div><dt>{text.watermark}</dt><dd>{checkpoint.watermark ?? text.unknown}</dd></div>
			<div><dt>{text.errors}</dt><dd class:issue={checkpoint.errors > 0}>{checkpoint.errors}</dd></div>
			<div><dt>{text.skipped}</dt><dd class:issue={checkpoint.skipped > 0}>{checkpoint.skipped}</dd></div>
		</dl>
		<p>{status.complete ? text.verified : status.resumable ? text.resumable : text.inactive}</p>
	{:else}
		<p>{text.unknown}</p>
	{/if}
</section>

{#if status.archive}
	<section>
		<h3>{text.pst}</h3>
		{#if pst && status.accounting}
			<dl>
				<div class="digest"><dt>{text.digest}</dt><dd><code>{pst.source_manifest_sha256}</code></dd></div>
				<div><dt>{text.total}</dt><dd>{pst.total}</dd></div>
				<div><dt>{text.imported}</dt><dd>{pst.imported}</dd></div>
				<div><dt>{text.corrupt}</dt><dd class:issue={pst.corrupt > 0}>{pst.corrupt}</dd></div>
				<div><dt>{text.skipped}</dt><dd>{pst.skipped}</dd></div>
				<div><dt>{text.remaining}</dt><dd>{status.accounting.pending}</dd></div>
			</dl>
			<p class:issue={status.accounting.blocked}>
				{text[status.accounting.state]}
				{#if pst.corrupt && pst.corrupt_acknowledged}{text.acknowledged}{/if}
			</p>
		{:else}
			<p>{text.unknown}</p>
		{/if}
	</section>
{/if}

<style>
	section {
		display: grid;
		gap: var(--space-2);
		min-width: 0;
		padding-top: var(--space-3);
		border-top: 1px solid var(--border-default);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
		font-variant-numeric: tabular-nums;
	}
	h3, p, dl, dd { margin: 0; }
	h3 { font-size: var(--text-md); font-weight: var(--weight-semibold); }
	p, dt, thead { color: var(--text-secondary); }
	dl { display: flex; flex-wrap: wrap; gap: var(--space-2) var(--space-4); }
	.digest { flex-basis: 100%; min-width: 0; }
	code { font-family: var(--font-mono); }
	table { width: 100%; table-layout: fixed; border-collapse: collapse; }
	caption, th, td { text-align: start; padding-block: var(--space-1); }
	th { font-weight: var(--weight-medium); }
	th:first-child { width: 44%; }
	strong { display: block; }
	.issue { color: var(--danger-fg); font-weight: var(--weight-semibold); }

	@media (forced-colors: active) {
		section { border-color: CanvasText; }
		.issue { text-decoration: underline; }
	}
</style>
