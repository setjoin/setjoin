<svelte:options runes={true} />

<script lang="ts">
	import { SvelteDate } from 'svelte/reactivity';
	import { Badge, Button, Card, Input } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import {
		hasRateLists, nextState, scopedPeriod, transitionPeriod, utcInstant,
		validateFxRates, validateTransition, validPeriod
	} from './validator';
	import type { AuditEntry, CompanyScope, FiscalPeriod, FxSnapshot } from './validator';

	interface Props extends CompanyScope {
		enabled?: boolean;
		period?: FiscalPeriod;
		canReopen?: boolean;
		fx?: FxSnapshot;
	}

	let {
		enabled = false, activeCompanyId, actorId = '', membership, period: suppliedPeriod, canReopen = false, fx: suppliedFx
	}: Props = $props();

	const labels = $derived(copy[$locale]);
	const formats = $derived.by(() => {
		void $locale;
		return {
			day: new Intl.DateTimeFormat(localeCode(), { timeZone: 'UTC', dateStyle: 'medium' }),
			instant: new Intl.DateTimeFormat(localeCode(), {
				timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'medium', hourCycle: 'h23'
			})
		};
	});

	function readAccess() {
		return { enabled, activeCompanyId, actorId, membership, canReopen };
	}
	let validationRevision = $state(0);
	const access = $derived.by(() => {
		void validationRevision;
		return readAccess();
	});
	const { period, fx } = $derived.by(() => {
		if (access.enabled !== true) return { period: undefined, fx: undefined };
		const source = suppliedFx;
		const period = scopedPeriod(access, suppliedPeriod, source);
		if (!validPeriod(period) || !source) return { period, fx: undefined };
		const companyId = source.companyId;
		if (companyId !== period.companyId) return { period: undefined, fx: undefined };
		const { rates, requiredCurrencies, baseCurrency, asOf, maxAgeMs } = source;
		if (!hasRateLists({ rates, requiredCurrencies })) return { period, fx: undefined };
		return {
			period,
			fx: {
				companyId, baseCurrency, asOf, maxAgeMs, requiredCurrencies: [...requiredCurrencies],
				rates: Array.from(rates, (quote) => ({
					currency: quote?.currency, rate: quote?.rate, quotedAt: quote?.quotedAt
				}))
			}
		};
	});
	const authorized = $derived(period !== undefined);

	// Only a change in access or period should discard local transitions.
	// A same-company quote refresh leaves the authorization result unchanged.
	let preview = $state<{
		period: FiscalPeriod;
		actorId: string;
		history: readonly AuditEntry[];
	} | null>(null);
	function previewKey(period: FiscalPeriod, current: ReturnType<typeof readAccess>) {
		return JSON.stringify([
			current.enabled,
			current.activeCompanyId,
			current.actorId,
			current.membership?.companyId,
			current.membership?.actorId,
			current.membership?.revoked,
			period.companyId,
			period.id,
			period.state,
			period.start,
			period.end
		]);
	}
	let lastPreviewKey = '';
	$effect.pre(() => {
		if (!authorized || !validPeriod(period)) {
			if (!lastPreviewKey) return;
			lastPreviewKey = '';
			preview = null;
			return;
		}
		const key = previewKey(period, access);
		if (key === lastPreviewKey) return;
		lastPreviewKey = key;
		preview = { period, actorId: access.actorId, history: [] };
	});
	let reason = $state('');
	let advancing = false;
	let prevKey: { period: FiscalPeriod | undefined; canReopen: boolean } | undefined;
	$effect.pre(() => {
		// Reset before rendering a new company, actor, period state or permission.
		const current = preview?.period;
		if (prevKey && prevKey.period === current && prevKey.canReopen === access.canReopen) return;
		prevKey = { period: current, canReopen: access.canReopen };
		reason = '';
		advancing = false;
	});
	const change = $derived(preview && {
		...access, actorId: preview.actorId,
		period: preview.period, to: nextState[preview.period.state],
		reason, fx
	});
	const blocker = $derived(change && validateTransition(change));
	const fxIssue = $derived(preview && validateFxRates(fx));

	function preventRepeatedEnter(event: KeyboardEvent) {
		if (event.key === 'Enter' && event.repeat) event.preventDefault();
	}

	function advance(event?: MouseEvent) {
		// The same button hosts the next action after a successful transition.
		if (advancing || (event && event.detail > 1) || !authorized || !preview || !change || blocker) return;
		const current = readAccess();
		const source = suppliedFx;
		const live = current.enabled === true ? scopedPeriod(current, suppliedPeriod, source) : undefined;
		const result = validPeriod(live) && previewKey(live, current) === lastPreviewKey
			? transitionPeriod({ ...change, ...current, fx: source, at: new SvelteDate().toISOString() })
			: null;
		if (!result?.ok || current.canReopen !== access.canReopen || current.membership !== access.membership) {
			validationRevision++;
		}
		if (!result?.ok) return;
		advancing = true;
		preview = {
			period: result.period,
			actorId: preview.actorId,
			history: [...preview.history, result.audit]
		};
	}
</script>

<section lang={$locale} aria-label={labels.title}>
	<Card title={labels.title}>
		<div class="stack">
			{#if preview}
				{@const current = preview.period}
				<div class="row">
					<strong>{current.id}</strong>
					<span>
						<time datetime={current.start}>{formats.day.format(Date.parse(current.start))}</time>
						–
						<time datetime={current.end}>{formats.day.format(Date.parse(current.end))}</time>
						UTC
					</span>
				</div>
				<p>{labels.preview}</p>
			{/if}

			<div class="row" role="status" aria-live="polite" aria-atomic="true">
				{#if preview}
					{@const state = preview.period.state}
					<Badge
						dot
						variant={state === 'open' ? 'success' : state === 'closing' ? 'warning' : 'info'}
						label={labels.state[state]}
					/>
					{#if blocker && blocker.code !== fxIssue?.code}
						<span>{labels[blocker.code]}</span>
					{/if}
					{#if fxIssue}
						<span class="warning">
							{#if fxIssue.currency}<strong>{fxIssue.currency}</strong> · {/if}
							{labels[fxIssue.code]}
						</span>
					{:else}
						<span>{labels.validRates}</span>
					{/if}
				{:else}
					{access.enabled !== true ? labels.disabled : authorized ? labels.invalidPeriod : labels.unavailable}
				{/if}
			</div>

			{#if preview}
				{#if hasRateLists(fx) && typeof fx.baseCurrency === 'string' && Number.isFinite(utcInstant(fx.asOf))}
					<div class="details">
						<h3>{labels.rates} · {fx.baseCurrency}</h3>
						<p>
							{labels.valuation}
							<time datetime={fx.asOf}>{formats.instant.format(utcInstant(fx.asOf))} UTC</time>
						</p>
						{#if fx.rates.length}
							<ul>
								{#each fx.rates as quote, index (index)}
									{#if quote && typeof quote.currency === 'string' &&
										(typeof quote.rate === 'number' || typeof quote.rate === 'string')}
										<li class="row">
											<strong>1 {quote.currency} = {quote.rate} {fx.baseCurrency}</strong>
											{#if Number.isFinite(utcInstant(quote.quotedAt))}
												<time datetime={quote.quotedAt}>
													{formats.instant.format(utcInstant(quote.quotedAt))} UTC
												</time>
											{/if}
										</li>
									{/if}
								{/each}
							</ul>
						{/if}
					</div>
				{/if}

				{#if preview.period.state === 'closed' && access.canReopen === true}
					<Input label={labels.reason} required bind:value={reason} />
				{/if}
				<div class="row" onkeydowncapture={preventRepeatedEnter}>
					<Button disabled={blocker !== null} onclick={advance}>
						{labels.action[preview.period.state]}
					</Button>
				</div>

				{#if preview.history.length}
					<div class="details">
						<h3>{labels.history}</h3>
						<ol aria-label={labels.history}>
							{#each preview.history as entry (entry)}
								<li>
									<div class="row">
										<strong>{labels.state[entry.from]} → {labels.state[entry.to]}</strong>
										<span>{entry.actorId}</span>
										<time datetime={entry.at}>{formats.instant.format(utcInstant(entry.at))} UTC</time>
									</div>
									{#if entry.reason}<p>{entry.reason}</p>{/if}
								</li>
							{/each}
						</ol>
					</div>
				{/if}
			{/if}
		</div>
	</Card>
</section>

<style>
	.stack, .details, ul, ol {
		display: grid;
		gap: var(--space-2);
	}

	.stack {
		gap: var(--space-4);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}

	.row {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2) var(--space-3);
	}

	h3, p, ul, ol {
		margin: 0;
	}

	h3 {
		font-size: var(--text-md);
	}

	ul, ol {
		padding: 0;
		list-style: none;
		font-variant-numeric: tabular-nums;
	}

	p {
		color: var(--text-secondary);
	}

	time {
		color: var(--text-caption);
	}

	.warning {
		color: var(--warning-fg);
	}
</style>
