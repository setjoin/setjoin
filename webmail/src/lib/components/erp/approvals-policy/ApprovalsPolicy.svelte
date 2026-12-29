<svelte:options runes={true} />

<script lang="ts">
	import { Button, Card, Select, Table } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import { validatePolicy, type PolicyContext, type PolicySnapshot, type RoutingPreview } from './policy';

	interface Props {
		enabled?: boolean;
		context?: PolicyContext;
		snapshot?: PolicySnapshot;
		/** Synchronous local preview only. No approval or submission authority. */
		onPreview?: (preview: RoutingPreview) => void;
	}

	let { enabled = false, context, snapshot, onPreview }: Props = $props();
	let selections = $state<string[]>([]);
	let checked = $state(false);
	let draftOwner = $state<string | null>(null);

	const labels = $derived(copy[$locale]);
	const result = $derived(enabled === true ? validatePolicy(context, snapshot, selections) : null);
	const visible = $derived(result?.state === 'visible' ? result : null);
	const policy = $derived(visible?.policy);
	const owner = $derived.by(() => {
		if (!policy) return null;
		const { tenantId, companyId, identityId, requestId, revision } = policy;
		return JSON.stringify([tenantId, companyId, identityId, requestId, revision]);
	});

	function reset() {
		selections = [];
		checked = false;
	}

	// Only the scope and revision own a draft. Locale switches preserve it.
	$effect.pre(() => {
		if (draftOwner === owner) return;
		draftOwner = owner;
		reset();
	});

	function select(index: number, id: string) {
		if (selections[index] === id) return;
		selections[index] = id;
		checked = false;
	}

	function checkRouting() {
		const preview = visible?.preview;
		if (!preview || checked || draftOwner !== owner) return;
		checked = true;
		onPreview?.(preview);
	}

	const message = $derived.by(() => {
		if (!result) return '';
		if (result.state !== 'visible') return labels.message[result.state];
		return labels.message[checked && result.preview ? 'checked' : result.outcome];
	});

	function formatMinor(money: Intl.NumberFormat, minor: bigint): string {
		// All supported currencies use two decimal places. Keep grouping and currency placement local.
		const cents = (minor % 100n).toString().padStart(2, '0');
		return money.formatToParts(minor / 100n)
			.map((part) => part.type === 'fraction' ? cents : part.value)
			.join('');
	}

	const formats = $derived.by(() => {
		if (!policy) return null;
		// localeCode reads the store outside Svelte's reactive dependency tracking.
		void $locale;
		return {
			date: new Intl.DateTimeFormat(localeCode(), {
				timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'short', hourCycle: 'h23',
			}),
			money: new Intl.NumberFormat(localeCode(), {
				style: 'currency', currency: policy.currency, currencyDisplay: 'code',
			}),
		};
	});
</script>

{#if enabled === true}
	<section lang={$locale} aria-label={labels.title}>
		<Card title={labels.title}>
			<div class="policy">
				{#if visible && policy && formats}
					{@const money = formats.money}
					<div class="summary">
						<strong>{policy.subject}</strong>
						<dl>
							<div>
								<dt>{labels.amount}</dt>
								<dd>{formatMinor(money, policy.amountMinor)}</dd>
							</div>
							<div>
								<dt>{labels.created}</dt>
								<dd>{formats.date.format(policy.createdAtMs)}</dd>
							</div>
						</dl>
					</div>
					{#if visible.pending}
						<p>{labels.rule}</p>
					{/if}
					<Table
						scrollLabel={labels.matrix}
						columns={[
							{ key: 'tier', label: labels.tier },
							{ key: 'floor', label: labels.floor },
							{ key: 'approver', label: labels.approver },
							{ key: 'status', label: labels.status },
						]}
						rows={visible.rows}
						rowKey={(row) => row.tier.id}
					>
						{#snippet cell(row, column)}
							{@const conflict = row.status === 'self' || row.status === 'repeated' || row.status === 'ineligible'}
							{#if column.key === 'tier'}
								{row.tier.label}
							{:else if column.key === 'floor'}
								{formatMinor(money, row.tier.thresholdMinor)}
							{:else if column.key === 'status'}
								<span class:conflict>{labels.row[row.status]}</span>
							{:else if row.status === 'approved'}
								{row.approvedName}
							{:else if row.status !== 'below'}
								<Select
									aria-label={`${labels.approver} · ${row.tier.label}`}
									aria-invalid={conflict}
									options={[
										{ value: '', label: labels.choose },
										...row.tier.approvers.map((person) => ({ value: person.id, label: person.name })),
									]}
									bind:value={() => selections[row.index] ?? '', (id: string) => select(row.index, id)}
								/>
							{/if}
						{/snippet}
					</Table>
				{/if}
				<div class="actions">
					<p role="status" aria-live="polite" aria-atomic="true">{message}</p>
					{#if visible?.pending}
						<Button variant="secondary" disabled={!selections.some(Boolean)} onclick={reset}>
							{labels.reset}
						</Button>
						<Button disabled={!visible.preview || checked} onclick={checkRouting}>
							{labels.check}
						</Button>
					{/if}
				</div>
			</div>
		</Card>
	</section>
{/if}

<style>
	section {
		min-inline-size: 0;
	}

	.policy {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		font-size: var(--text-sm);
		color: var(--text-primary);
		font-variant-numeric: tabular-nums;
	}

	.summary,
	dl,
	.actions {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2) var(--space-4);
	}

	strong,
	.actions p {
		flex: 1 1 var(--menu-min-width);
		overflow-wrap: anywhere;
	}

	strong {
		font-size: var(--text-md);
		font-weight: var(--weight-semibold);
	}

	dl,
	dd,
	p {
		margin: 0;
	}

	dt,
	p {
		color: var(--text-secondary);
	}

	.conflict {
		color: var(--danger-fg);
		font-weight: var(--weight-semibold);
	}
</style>
