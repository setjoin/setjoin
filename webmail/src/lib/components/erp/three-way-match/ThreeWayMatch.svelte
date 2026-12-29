<svelte:options runes={true} />

<script lang="ts">
	import { Badge, Button, Card, Table } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import { validateThreeWayMatch, type ThreeWayMatchInput } from './threeWayMatch';

	let {
		enabled = false,
		activeCompanyId,
		match,
		onRequestRelease
	}: {
		enabled?: boolean;
		activeCompanyId?: string | null;
		match?: ThreeWayMatchInput | null;
		/** Local intent only. The host owns authorization, revalidation and execution. */
		onRequestRelease?: (billId: string) => void;
	} = $props();

	const labels = $derived(copy[$locale]);
	let scopeRevision = $state(0);
	const check = $derived.by(() => {
		void scopeRevision;
		return enabled === true ? validateThreeWayMatch(match, activeCompanyId) : null;
	});
	const details = $derived(check?.rows.length && match?.revoked === false ? match : null);
	let requestStatus = $state<'requested' | 'unconfirmed' | null>(null);
	let renderedCheck: typeof check = null;
	let prevKey: { snapshot: typeof match; send: typeof onRequestRelease } | null = null;
	let hasOfferedRelease = false;
	let releaseKey = $state(Symbol());

	$effect.pre(() => {
		// Each enabled snapshot, company and release callback owns its own request state.
		renderedCheck = check;
		const snapshot = check?.canRelease ? match : null;
		const send = onRequestRelease;
		if (prevKey && prevKey.snapshot === snapshot && prevKey.send === send) return;
		if (snapshot && typeof send === 'function') {
			// Retire the previous clickable button even after an intervening blocked render.
			if (hasOfferedRelease) releaseKey = Symbol();
			hasOfferedRelease = true;
		}
		prevKey = { snapshot, send };
		requestStatus = null;
	});

	const columns = $derived(Object.entries(labels.columns).map(([key, label]) => ({ key, label })));

	const formats = $derived.by(() => {
		void $locale;
		if (!details) return null;
		const money = new Intl.NumberFormat(localeCode(), {
			style: 'currency', currency: details.purchaseOrder.currency, currencyDisplay: 'code'
		});
		const digits = money.resolvedOptions().maximumFractionDigits ?? 0;
		const scale = 10n ** BigInt(digits);
		return {
			date: new Intl.DateTimeFormat(localeCode(), { timeZone: 'UTC', dateStyle: 'medium' }),
			quantity: new Intl.NumberFormat(localeCode()),
			percent: new Intl.NumberFormat(localeCode(), { style: 'percent', maximumFractionDigits: 2 }),
			// Keep the least significant minor unit visible even at the safe-integer limit.
			price(minor: number): string {
				const amount = BigInt(minor);
				const fraction = (amount % scale).toString().padStart(digits, '0');
				return money.formatToParts(amount / scale)
					.map(part => part.type === 'fraction' ? fraction : part.value).join('');
			}
		};
	});

	function recheckScope(snapshot: typeof match): boolean {
		if (enabled === true && snapshot?.revoked === false && snapshot.companyId === activeCompanyId &&
			snapshot === match && snapshot === details) return true;
		// A host getter can change without invalidating the rendered assessment.
		scopeRevision++;
		return false;
	}

	function requestRelease(event: MouseEvent): void {
		// A synchronous render during capture can replace the button before this click bubbles.
		if (!(event.currentTarget instanceof HTMLElement) || !event.currentTarget.isConnected) return;
		const assessment = check;
		const send = onRequestRelease;
		const key = prevKey;
		if (!key || !recheckScope(key.snapshot) || assessment !== renderedCheck || send !== key.send) return;
		const billId = details?.vendorBill.id;
		if (!assessment?.canRelease || !billId || requestStatus || typeof send !== 'function') return;
		// A throw can happen after the host accepted the intent. Never replay it here.
		requestStatus = 'unconfirmed';
		try {
			send(billId);
		} catch {
			recheckScope(key.snapshot);
			return;
		}
		if (prevKey === key && recheckScope(key.snapshot) && check?.canRelease && onRequestRelease === send) {
			requestStatus = 'requested';
		}
	}
</script>

{#if check}
	<section lang={$locale} aria-label={labels.title}>
		<Card>
			<div class="assessment">
				<header>
					<h2>{labels.title}</h2>
					{#if formats && details}
						<span>{labels.tolerance} ±{formats.percent.format(details.toleranceBps / 10_000)}</span>
					{/if}
				</header>

				{#if formats && details}
					<dl>
						<div>
							<dt>{labels.order}</dt>
							<dd>{details.purchaseOrder.id}</dd>
						</div>
						<div>
							<dt>{labels.receipt}</dt>
							<dd>{details.receipt.id}</dd>
						</div>
						<div>
							<dt>{labels.bill}</dt>
							<dd>
								{details.vendorBill.id}
								<time datetime={details.vendorBill.issuedOn}>
									{formats.date.format(Date.parse(details.vendorBill.issuedOn + 'T00:00:00Z'))}
								</time>
							</dd>
						</div>
					</dl>

					<Table {columns} rows={check.rows} rowKey={(row) => row.lineId} scrollLabel={labels.table}>
						{#snippet cell(row, column)}
							{@const key = column.key}
							{#if key === 'result'}
								<Badge dot variant={row.result === 'matched' ? 'success' : 'warning'} label={labels.line[row.result]} />
							{:else if key === 'orderPrice' || key === 'billPrice'}
								<span class="number">{formats?.price(row[key])}</span>
							{:else if key === 'ordered' || key === 'received' || key === 'billed'}
								<span class="number">{formats?.quantity.format(row[key])}</span>
							{:else}
								{row.lineId}
							{/if}
						{/snippet}
					</Table>
				{/if}

				<footer>
					<p role="status" aria-live="polite" aria-atomic="true" class:blocked={!check.canRelease || requestStatus === 'unconfirmed'}>
						{requestStatus ? labels[requestStatus] : labels.status[check.result]}
					</p>
					{#if check.result !== 'unavailable' && typeof onRequestRelease === 'function'}
						{#key releaseKey}
							<Button disabled={!check.canRelease || requestStatus !== null} onclick={requestRelease}>
								{labels.request}
							</Button>
						{/key}
					{/if}
				</footer>
			</div>
		</Card>
	</section>
{/if}

<style>
	.assessment {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-4);
		color: var(--text-primary);
		font-size: var(--text-md);
	}

	header, dl, footer {
		display: flex;
		flex-wrap: wrap;
		align-items: baseline;
		justify-content: space-between;
		gap: var(--space-2) var(--space-5);
	}

	h2, dl, dd, p {
		margin: 0;
	}

	h2 {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
	}

	header span, dt, time {
		color: var(--text-secondary);
		font-size: var(--text-sm);
	}

	dl {
		justify-content: flex-start;
		overflow-wrap: anywhere;
	}

	dd {
		margin-block-start: var(--space-1);
		font-variant-numeric: tabular-nums;
	}

	time {
		display: inline-block;
		margin-inline-start: var(--space-1);
	}

	.number {
		display: block;
		text-align: end;
		font-variant-numeric: tabular-nums;
	}

	footer {
		align-items: center;
	}

	p {
		color: var(--success-fg);
		font-weight: var(--weight-medium);
	}

	.blocked {
		color: var(--danger-fg);
	}
</style>
