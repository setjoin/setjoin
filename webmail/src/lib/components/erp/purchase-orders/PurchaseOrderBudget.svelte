<svelte:options runes={true} />

<script lang="ts">
	import { Card, Input } from '$lib/components/ui';
	import { locale, localeCode, t } from '$lib/i18n';
	import { messages } from './messages';
	import { validatePurchaseOrder, type PurchaseOrderPolicy } from './purchaseOrder';

	interface Props {
		enabled?: boolean;
		policy?: PurchaseOrderPolicy | null;
		initialTotal?: string;
	}

	let { enabled = false, policy, initialTotal = '' }: Props = $props();

	// A new snapshot or revoked access discards edits. A locale change preserves them.
	let total = $derived(enabled === true && policy ? initialTotal : '');
	const check = $derived(validatePurchaseOrder({ enabled, policy, total }));
	const copy = $derived(messages[$locale]);
	const statusId = $props.id();
	const invalid = $derived(check.status === 'invalidAmount' || check.status === 'overBudget');
	const available = $derived(check.status !== 'disabled' && check.status !== 'invalidPolicy');

	const display = $derived.by(() => {
		if (!policy || !available) return null;
		// localeCode() reads the store synchronously. Subscribe for live switches as well.
		void $locale;
		const date = new Intl.DateTimeFormat(localeCode(), {
			timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'short', hourCycle: 'h23'
		});
		const currency = new Intl.NumberFormat(localeCode(), {
			style: 'currency', currency: policy.currency, currencyDisplay: 'code'
		});
		return {
			asOf: date.format(policy.asOfMs),
			money(minor: number): string {
				// Keep the final cent exact even at the safe integer limit.
				const cents = minor % 100;
				return currency.formatToParts((minor - cents) / 100)
					.map((part) => part.type === 'fraction' ? String(cents).padStart(2, '0') : part.value)
					.join('');
			}
		};
	});

	const status = $derived.by(() => {
		if (!display || check.status === 'disabled') return copy.invalidPolicy;
		if (check.status === 'overBudget') return copy.overBudget(display.money(check.excessMinor));
		if (check.status === 'approvals') {
			return copy.approvals(check.tier.approverName, display.money(check.remainingMinor));
		}
		return copy[check.status];
	});
</script>

{#if enabled === true}
	<section lang={$locale} aria-label={copy.title}>
		<Card title={copy.title}>
			<div class="budget">
				{#if display && policy}
					<dl>
						<div>
							<dt>{copy.cap}</dt>
							<dd class="cap">{display.money(policy.budgetCapMinor)}</dd>
						</div>
						<div>
							<dt>{copy.asOf}</dt>
							<dd>{display.asOf} UTC</dd>
						</div>
					</dl>
					<Input
						label={`${copy.total} (${policy.currency})`}
						bind:value={total}
						inputmode="decimal"
						autocomplete="off"
						aria-describedby={statusId}
						aria-invalid={invalid}
					/>
				{/if}

				<p
					id={statusId}
					role="status"
					aria-live="polite"
					aria-atomic="true"
					class:blocked={invalid || !display || check.status === 'selfApproval'}
				>{status}</p>

				{#if display && policy}
					{@const heading = copy.matrix(t('app.approvals'))}
					<div>
						<h3>{heading}</h3>
						<ol aria-label={heading}>
							{#each policy.tiers as tier (tier.upToMinor)}
								{@const selected = check.status === 'approvals' && tier.upToMinor === check.tier.upToMinor}
								<li aria-current={selected ? 'step' : undefined}>
									<span>{copy.upTo(display.money(tier.upToMinor))}</span>
									{#if tier.approverUserId === policy.requesterUserId}
										<span class="blocked">{copy.unavailable}</span>
									{:else}
										<bdi>{tier.approverName}</bdi>
									{/if}
								</li>
							{/each}
						</ol>
					</div>
				{/if}
				<p class="preview">{copy.preview}</p>
			</div>
		</Card>
	</section>
{/if}

<style>
	.budget {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		color: var(--text-primary);
		font-size: var(--text-sm);
		font-variant-numeric: tabular-nums;
		overflow-wrap: anywhere;
	}
	dl, dd, p, h3, ol {
		margin: 0;
	}
	dl, li {
		display: flex;
		flex-wrap: wrap;
		justify-content: space-between;
		gap: var(--space-2) var(--space-4);
	}
	dt, .preview {
		color: var(--text-caption);
	}
	dd {
		margin-block-start: var(--space-1);
	}
	h3, .cap {
		font-size: var(--text-md);
		font-weight: var(--weight-semibold);
	}
	ol {
		padding: 0;
		margin-block-start: var(--space-2);
	}
	li {
		padding: var(--space-2);
	}
	li[aria-current] {
		background: var(--surface-selected);
		color: var(--accent-fg-on-subtle);
		font-weight: var(--weight-semibold);
	}
	.blocked {
		color: var(--danger-fg);
	}
	@media (forced-colors: active) {
		li[aria-current] {
			outline: thin solid Highlight;
		}
	}
</style>
