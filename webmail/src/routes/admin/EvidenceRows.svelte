<svelte:options runes={true} />

<script lang="ts">
	import { Checkbox } from '$lib/components/ui';
	import { formatDateTime, t } from '$lib/i18n';
	import type { MailRow } from './evidenceRows';

	interface Props {
		rows: MailRow[];
		selected: ReadonlySet<number>;
		disabled?: boolean;
		toggle: (id: number) => void;
		selectAll: (on: boolean) => void;
	}

	let { rows, selected, disabled = false, toggle, selectAll }: Props = $props();

	const allSelected = $derived(rows.length > 0 && rows.every((row) => selected.has(row.id)));
	const someSelected = $derived(rows.some((row) => selected.has(row.id)) && !allSelected);
</script>

<div class="evidence-rows">
	<table class="evidence-rows__table">
		<thead>
			<tr>
				<th class="evidence-rows__select" scope="col">
					<Checkbox
						checked={allSelected}
						indeterminate={someSelected}
						disabled={disabled || rows.length === 0}
						ariaLabel={t('admin.result_review.select_all')}
						onchange={(event) => selectAll(event.currentTarget.checked)}
					/>
				</th>
				<th scope="col">{t('admin.result_review.subject')}</th>
				<th scope="col">{t('admin.result_review.from')}</th>
				<th scope="col">{t('admin.result_review.mailbox')}</th>
				<th scope="col">{t('admin.result_review.received')}</th>
			</tr>
		</thead>
		<tbody>
			{#each rows as row (row.id)}
				<tr>
					<td class="evidence-rows__select">
						<Checkbox
							checked={selected.has(row.id)}
							{disabled}
							ariaLabel={t('admin.result_review.select_message', {
								subject: row.subject.trim() || t('admin.result_review.untitled'),
								mailbox: row.mailbox,
							})}
							onchange={() => toggle(row.id)}
						/>
					</td>
					<td data-label={t('admin.result_review.subject')}><span class="evidence-rows__text">{row.subject.trim() || t('admin.result_review.untitled')}</span></td>
					<td data-label={t('admin.result_review.from')}><span class="evidence-rows__text">{row.from}</span></td>
					<td data-label={t('admin.result_review.mailbox')}><span class="evidence-rows__text">{row.mailbox}</span></td>
					<td data-label={t('admin.result_review.received')}><span class="evidence-rows__text">{formatDateTime(row.receivedAt)}</span></td>
				</tr>
			{/each}
		</tbody>
	</table>
</div>

<style>
	.evidence-rows { max-width: 100%; min-width: 0; color: inherit; font-family: var(--font-sans); }
	.evidence-rows__table { width: 100%; border-collapse: collapse; table-layout: fixed; }
	.evidence-rows__table th, .evidence-rows__table td { padding: var(--space-2); text-align: start; vertical-align: top; border-block-end: thin solid var(--border-default); }
	.evidence-rows__table th { font-size: var(--text-sm); font-weight: 600; overflow-wrap: anywhere; }
	.evidence-rows__select { width: calc(var(--touch-target-min) + 2 * var(--space-2)); white-space: nowrap; }
	.evidence-rows__select :global(label) { min-width: var(--touch-target-min); min-height: var(--touch-target-min); align-items: center; justify-content: center; }
	.evidence-rows__text { display: block; min-width: 0; overflow-wrap: anywhere; }

	@media (max-width: 48rem) {
		.evidence-rows__table, .evidence-rows__table tbody, .evidence-rows__table tr, .evidence-rows__table td { display: block; width: 100%; }
		.evidence-rows__table thead, .evidence-rows__table thead tr { display: block; }
		.evidence-rows__table th, .evidence-rows__table td { display: block; padding: var(--space-1) 0; border: 0; }
		.evidence-rows__table thead th:not(.evidence-rows__select) { position: absolute; clip-path: inset(50%); width: 0; height: 0; overflow: hidden; }
		.evidence-rows__table tr { padding: var(--space-2); border-block-end: thin solid var(--border-default); }
		.evidence-rows__table td { min-height: var(--touch-target-min); }
		.evidence-rows__table td::before { content: attr(data-label); display: block; font-size: var(--text-sm); font-weight: 600; overflow-wrap: anywhere; }
		.evidence-rows__table .evidence-rows__select { display: flex; align-items: center; width: auto; }
	}

	@media (forced-colors: active) {
		.evidence-rows__table th, .evidence-rows__table td, .evidence-rows__table tr { border-color: ButtonBorder; }
		.evidence-rows__table :global(.sj-check:focus-within) { outline: 2px solid Highlight; outline-offset: var(--space-1); }
	}
</style>
