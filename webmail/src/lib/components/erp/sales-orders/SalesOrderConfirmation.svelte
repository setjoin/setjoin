<svelte:options runes={true} />

<script lang="ts">
	import { onDestroy } from 'svelte';
	import { Button, Card } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import { validateSalesOrder, type ConfirmationRequest, type SalesOrderInput } from './salesOrder';

	interface Props extends SalesOrderInput {
		/** Omit for a local review. Only a validated reference set leaves the component. */
		onConfirm?: (request: ConfirmationRequest) => void | Promise<void>;
	}

	let { enabled = false, access, order, fulfillment, onConfirm }: Props = $props();
	const statusId = $props.id();
	let validationRevision = $state(0);
	const view = $derived.by(() => {
		void validationRevision;
		const input = { enabled, access, order, fulfillment };
		const result = validateSalesOrder(input);
		if (!result.request || !result.review || !input.access || !input.order) {
			return { ...result, confirmationKey: null };
		}
		// A grant change must refresh the review and its submission key together.
		const { orderId, deliveryId, deliveryDate, invoiceId, currency } = result.review;
		// Line IDs are unique. A different presentation order is still the same request.
		const lines = input.order.lines.slice().sort((a, b) =>
			a.lineId < b.lineId ? -1 : a.lineId > b.lineId ? 1 : 0
		);
		const confirmationKey = JSON.stringify([
			input.access.tenantId, input.access.companyId, input.access.identityKey, input.access.sessionGeneration,
			input.access.canConfirmBelowCost === true,
			orderId, deliveryId, deliveryDate, invoiceId, currency,
			lines.map(line => [line.lineId, line.quantity, line.unitPriceMinor, line.unitCostMinor])
		]);
		return { ...result, confirmationKey };
	});
	const labels = $derived(copy[$locale]);
	const display = $derived.by(() => {
		const details = view.review;
		if (!details) return null;
		// Track labels here since localeCode() reads a synchronous store snapshot.
		const text = labels;
		const date = new Intl.DateTimeFormat(localeCode(), { timeZone: 'UTC', dateStyle: 'medium' });
		const currency = new Intl.NumberFormat(localeCode(), {
			style: 'currency', currency: details.currency, currencyDisplay: 'code'
		});
		const digits = currency.resolvedOptions().maximumFractionDigits ?? 0;
		const scale = 10n ** BigInt(digits);

		function money(minor: bigint): string {
			const whole = minor / scale;
			const fraction = String((minor < 0n ? -minor : minor) % scale).padStart(digits, '0');
			// BigInt has no negative zero. Let Intl place the sign for a subunit loss.
			return currency.formatToParts(minor < 0n && whole === 0n ? -0 : whole)
				.map(part => part.type === 'fraction' ? fraction : part.value).join('');
		}

		return {
			...details,
			date: date.format(Date.parse(details.deliveryDate + 'T00:00:00Z')),
			amounts: [
				{ label: text.revenue, value: money(details.revenueMinor) },
				{ label: text.cost, value: money(details.costMinor) },
				{ label: text.margin, value: money(details.marginMinor) }
			]
		};
	});

	type Phase = 'checked' | 'pending' | 'requested' | 'failed';
	let phase = $state<Phase | null>(null);
	const canSubmit = $derived(!!view.request && (phase === null || phase === 'failed'));
	const message = $derived(view.state === 'off' ? '' : labels[phase ?? view.state]);
	let revision = 0;
	let prevKey: string | null = null;
	let prevHasCallback = false;
	$effect.pre(() => {
		// A restored grant or draft must not accept a completion from its previous lifetime.
		const key = view.confirmationKey;
		if (prevKey !== key) {
			prevKey = key;
			revision++;
			phase = null;
		}
		prevHasCallback = !!onConfirm;
		if (prevHasCallback ? phase === 'checked' : phase === 'failed') phase = null;
	});
	onDestroy(() => { revision++; });

	async function submit() {
		if (!canSubmit) return;
		// Plain props can change in place without invalidating the cached review.
		validationRevision++;
		const request = view.request;
		const send = onConfirm;
		if (!request) return;
		// Props can change before the displayed review and button label update.
		if (view.confirmationKey !== prevKey || !!send !== prevHasCallback) return;
		if (!send) {
			phase = 'checked';
			return;
		}

		const submittedRevision = revision;
		phase = 'pending';
		try {
			await send({ ...request });
			if (submittedRevision === revision) phase = 'requested';
		} catch {
			if (submittedRevision === revision) phase = 'failed';
		} finally {
			if (submittedRevision === revision) validationRevision++;
		}
	}
</script>

{#if view.state !== 'off'}
	<section lang={$locale} aria-label={labels.title}>
		<Card title={labels.title}>
			<div class="review">
				{#if display}
					<dl>
						<div><dt>{labels.order}</dt><dd><bdi>{display.orderId}</bdi></dd></div>
						<div><dt>{labels.delivery}</dt><dd><bdi>{display.deliveryId}</bdi></dd></div>
						<div>
							<dt>{labels.date}</dt>
							<dd><time datetime={display.deliveryDate}>{display.date}</time></dd>
						</div>
						{#if display.invoiceId}
							<div><dt>{labels.invoice}</dt><dd><bdi>{display.invoiceId}</bdi></dd></div>
						{/if}
					</dl>
					<dl class="amounts">
						{#each display.amounts as amount (amount.label)}
							<div><dt>{amount.label}</dt><dd>{amount.value}</dd></div>
						{/each}
					</dl>
					{#if display.belowCostLines.length}
						<p class="losses">
							<strong>{labels.losses}</strong>
							{#each display.belowCostLines as line (line)}
								<bdi>{line}</bdi>
							{/each}
						</p>
					{/if}
				{/if}
				<div class="actions">
					<p id={statusId} role="status" aria-live="polite" aria-atomic="true"
						class:blocked={!view.request || phase === 'failed'}>
						{message}
					</p>
					{#if display}
						<Button
							aria-describedby={statusId}
							disabled={!canSubmit}
							onclick={() => void submit()}
						>
							{onConfirm ? labels.submit : labels.check}
						</Button>
					{/if}
				</div>
			</div>
		</Card>
	</section>
{/if}

<style>
	section {
		color: var(--text-primary);
		font-size: var(--text-md);
		overflow-wrap: anywhere;
	}
	.review {
		display: grid;
		gap: var(--space-4);
	}
	dl, p {
		margin: 0;
	}
	dl, .losses, .actions {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2) var(--space-4);
	}
	dl > div {
		flex: 1 1 calc(2 * var(--space-16));
	}
	dt {
		color: var(--text-caption);
		font-size: var(--text-sm);
	}
	dd {
		margin: var(--space-1) 0 0;
		font-weight: var(--weight-medium);
		font-variant-numeric: tabular-nums;
	}
	bdi {
		font-family: var(--font-mono);
	}
	.amounts {
		padding: var(--space-3);
		background: var(--surface-page);
		border-radius: var(--radius-sm);
	}
	.amounts > div:last-child dd {
		font-weight: var(--weight-semibold);
	}
	.losses {
		color: var(--warning-fg);
	}
	.actions {
		align-items: center;
		justify-content: space-between;
	}
	.actions p {
		flex: 1 1 var(--menu-min-width);
	}
	.blocked {
		color: var(--danger-fg);
	}
</style>
