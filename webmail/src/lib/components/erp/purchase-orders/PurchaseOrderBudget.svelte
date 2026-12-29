<svelte:options runes={true} />

<script lang="ts">
	import { untrack } from 'svelte';
	import { Card, Input } from '$lib/components/ui';
	import { locale, localeCode, t } from '$lib/i18n';
	import { messages } from './messages';
	import { validatePurchaseOrder, type PurchaseOrderContext } from './purchaseOrder';

	interface Props extends PurchaseOrderContext {
		initialTotal?: string;
	}

	let {
		enabled = false, activeCompanyId, authenticatedUserId, revoked, policy, initialTotal = ''
	}: Props = $props();

	const context = $derived({ enabled, activeCompanyId, authenticatedUserId, revoked, policy });
	let total = $state(untrack(() => singleLineTotal(initialTotal)));
	const check = $derived(validatePurchaseOrder({ ...context, total }));
	const copy = $derived(messages[$locale]);
	const statusId = $props.id();
	const invalid = $derived(check.status === 'invalidAmount' || check.status === 'overBudget');
	const available = $derived(
		check.status !== 'disabled' && check.status !== 'revoked' && check.status !== 'invalidPolicy'
	);

	// A single-line input strips CR and LF, which can join two amounts into one.
	function singleLineTotal(text: string): string {
		return typeof text === 'string' ? text.replace(/\r\n?|\n/g, ' ') : text;
	}

	function pasteTotal(event: ClipboardEvent) {
		const input = event.target;
		if (!(input instanceof HTMLInputElement) || !event.clipboardData) return;
		const text = event.clipboardData.getData('text/plain');
		const separated = singleLineTotal(text);
		if (separated === text) return;
		event.preventDefault();
		const { selectionStart, selectionEnd } = input;
		if (selectionStart === null || selectionEnd === null) return;
		input.setRangeText(separated, selectionStart, selectionEnd, 'end');
		total = input.value;
	}

	function dropTotal(event: DragEvent) {
		if (event.target instanceof HTMLInputElement && /[\r\n]/.test(event.dataTransfer?.getData('text/plain') ?? '')) {
			event.preventDefault();
		}
	}

	// Seed only the original authorized draft. Never replay it when access returns.
	let prevKey: string | null | undefined;
	$effect.pre(() => {
		const key = available ? JSON.stringify([activeCompanyId, authenticatedUserId, policy?.currency]) : null;
		if (key === prevKey) return;
		if (key === null || prevKey !== undefined) total = '';
		prevKey = key;
	});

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
			money(minor: bigint): string {
				const cents = minor % 100n;
				return currency.formatToParts(minor / 100n)
					.map((part) => part.type === 'fraction' ? String(cents).padStart(2, '0') : part.value)
					.join('');
			}
		};
	});

	const status = $derived.by(() => {
		if (check.status === 'revoked') return copy.revoked;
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
			<div class="budget" onpaste={pasteTotal} ondrop={dropTotal}>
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
