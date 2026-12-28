<svelte:options runes={true} />

<script lang="ts">
	import { Badge, Button, Card, Input } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import {
		dunningHold, previewPriceChange, transition, validateSubscription, validPrice,
		type CompanyScope, type LifecycleAction, type PreviewEvent, type Proration,
		type Subscription, type SubscriptionSnapshot
	} from './subscription';

	interface Props {
		enabled?: boolean;
		/** Active session scope and a server-scoped snapshot, never editable identity fields. */
		scope?: CompanyScope | null;
		subscription?: SubscriptionSnapshot | null;
		onPreview?: (event: PreviewEvent) => void;
	}

	let { enabled = false, scope, subscription, onPreview }: Props = $props();
	const { labels, dates, amounts } = $derived({
		labels: copy[$locale],
		dates: new Intl.DateTimeFormat(localeCode(), { timeZone: 'UTC', dateStyle: 'medium' }),
		amounts: new Intl.NumberFormat(localeCode())
	});

	const initial = $derived(enabled === true ? validateSubscription(scope, subscription) : null);
	// Local overrides expire when the gate, session or source snapshot changes.
	let scenario = $derived<{ next: Subscription; proration?: Proration } | null>(
		initial ? { next: initial } : null
	);
	const current = $derived(scenario?.next);
	const held = $derived(current?.status === 'paused' && dunningHold(current));
	let price = $derived(current?.priceMinor.toString() ?? '');
	let effectiveOn = $derived(current?.priceSince ?? '');
	const change = $derived(current && previewPriceChange(current, price, effectiveOn));
	const priceError = $derived(!validPrice(price));
	const dateError = $derived(!priceError && !change);
	const changed = $derived(change && change.next.priceMinor !== current?.priceMinor);

	function simulate(action: LifecycleAction) {
		if (!current) return;
		const next = transition(current, action);
		if (!next) return;
		scenario = { next };
		onPreview?.({ action, next });
	}

	function applyPrice() {
		const event = change;
		if (!event || !changed) return;
		scenario = event;
		onPreview?.(event);
	}

	function reset() {
		if (initial) scenario = { next: { ...initial } };
	}
</script>

{#if current}
	<section lang={$locale} aria-label={labels.title}>
		<Card title={labels.title}>
			<div class="preview">
				<p>{labels.notice}</p>
				<div role="status" aria-live="polite" aria-atomic="true">
					<div class="line">
						<Badge dot variant={held ? 'warning' : current.status === 'active' ? 'success' : 'neutral'}
							label={labels[current.status]} />
						<strong>{labels[current.cadence]}</strong>
					</div>
					<dl>
						<div>
							<dt>{labels.period}</dt>
							<dd>
								<time datetime={current.periodStart}>{dates.format(Date.parse(current.periodStart))}</time>
								–
								<time datetime={current.periodEnd}>{dates.format(Date.parse(current.periodEnd))}</time>
							</dd>
						</div>
						<div>
							<dt>{labels.price}</dt>
							<dd>{current.currency} {amounts.format(current.priceMinor)}</dd>
						</div>
						<div>
							<dt>{labels.failures}</dt>
							<dd>{current.failedPayments} / {current.pauseAfter}</dd>
						</div>
					</dl>
					{#if held}
						<strong>{labels.hold}</strong>
					{:else if current.status === 'active'}
						{#if priceError || dateError}
							<span class="sr-only">{priceError ? labels.invalidPrice : labels.invalidDate}</span>
						{:else if change && changed}
							<p>{labels.days} · {change.proration.remainingDays} / {change.proration.totalDays}</p>
							<strong>{labels.adjustment} · {current.currency} {amounts.format(change.proration.adjustmentMinor)}</strong>
						{:else if scenario?.proration}
							<p>{labels.applied} · {current.currency} {amounts.format(scenario.proration.adjustmentMinor)}</p>
						{/if}
					{/if}
				</div>

				{#if current.status === 'active'}
					<div class="line fields">
						<Input label={labels.newPrice} inputmode="numeric" value={price}
							oninput={(event) => { price = event.currentTarget.value; }}
							error={priceError ? labels.invalidPrice : undefined} />
						<Input type="date" label={labels.effective} min={current.priceSince} max={current.periodEnd}
							value={effectiveOn} oninput={(event) => { effectiveOn = event.currentTarget.value; }}
							error={dateError ? labels.invalidDate : undefined} />
						<Button variant="secondary" disabled={!changed} onclick={applyPrice}>{labels.change}</Button>
					</div>
				{/if}

				<div class="line">
					{#if current.status === 'draft'}
						<Button onclick={() => simulate('activate')}>{labels.activate}</Button>
					{:else if current.status === 'active'}
						<Button disabled={!transition(current, 'renew')} onclick={() => simulate('renew')}>{labels.renew}</Button>
						<Button variant="secondary" onclick={() => simulate('pause')}>{labels.pause}</Button>
						<Button variant="secondary" onclick={() => simulate('fail')}>{labels.fail}</Button>
					{:else if current.status === 'paused'}
						<Button disabled={held} onclick={() => simulate('resume')}>{labels.resume}</Button>
					{/if}
					{#if current.status !== 'cancelled'}
						{#if current.failedPayments > 0}
							<Button variant="secondary" onclick={() => simulate('settle')}>{labels.settle}</Button>
						{/if}
						<Button variant="ghost" onclick={() => simulate('cancel')}>{labels.cancel}</Button>
					{/if}
					<Button variant="ghost" onclick={reset}>{labels.reset}</Button>
				</div>
			</div>
		</Card>
	</section>
{/if}

<style>
	.preview,
	[role='status'] {
		display: grid;
		gap: var(--space-3);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}

	[role='status'] {
		padding: var(--space-3);
		background: var(--surface-page);
		border-radius: var(--radius-sm);
	}

	.line,
	dl {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
	}

	dl {
		align-items: start;
		gap: var(--space-4);
	}

	p,
	dl,
	dd {
		margin: 0;
	}

	p,
	dt {
		color: var(--text-secondary);
	}

	dd {
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}

	.fields {
		align-items: end;
	}

	.fields :global(.sj-field) {
		flex: 1 1 auto;
		min-width: 0;
	}

	.line :global(button) {
		height: auto;
		padding-block: var(--space-2);
		white-space: normal;
	}
</style>
