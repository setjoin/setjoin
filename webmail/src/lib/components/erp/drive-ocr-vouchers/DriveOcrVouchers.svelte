<svelte:options runes={true} />

<script lang="ts">
	import { SvelteSet } from 'svelte/reactivity';
	import { Badge, Button, Card, Checkbox, Select } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import {
		DEFAULT_MIN_CONFIDENCE_BPS, reviewableVouchers, validateVoucher, voucherFields,
		type GlDraftPreview, type VoucherExtraction, type VoucherField, type VoucherReview,
	} from './voucher';

	interface Props {
		enabled?: boolean;
		/** Host rotates this key on identity, company or capability changes. */
		activeScope?: string;
		vouchers?: readonly VoucherExtraction[];
		minimumBps?: number;
		/** Optional host preview only. No posting or persistence. */
		onDraft?: (draft: GlDraftPreview) => void | Promise<void>;
	}

	let {
		enabled = false, activeScope = '', vouchers = [],
		minimumBps = DEFAULT_MIN_CONFIDENCE_BPS, onDraft,
	}: Props = $props();

	const labels = $derived(copy[$locale]);
	const available = $derived(enabled === true ? reviewableVouchers(vouchers, activeScope) : []);

	let selection = $state.raw<{ scope: string; id: string } | null>(null);
	const selected = $derived(selection?.scope === activeScope
		? available.find((item) => item.extractionId === selection?.id)
		: undefined);
	const review = $derived(validateVoucher(enabled === true ? selected : undefined, activeScope, minimumBps));

	// Each validation produces a fresh object. Consent follows that exact review,
	// including its policy and source, and survives display-only locale changes.
	type Phase = 'confirmed' | 'prepared' | 'failed';
	let decision = $state.raw<{ review: VoucherReview; phase: Phase } | null>(null);
	const phase = $derived(decision?.review === review ? decision.phase : null);
	const confirmed = $derived(phase === 'confirmed' || phase === 'prepared');
	const draft = $derived(confirmed ? validateVoucher(selected, activeScope, minimumBps, true).draft : null);

	// Replacing a review clears consent but cannot cancel an outstanding host callback.
	const pending = new SvelteSet<string>();
	const previewKey = $derived(selected && JSON.stringify([activeScope, selected.extractionId]));
	const preparing = $derived(previewKey !== undefined && pending.has(previewKey));

	$effect.pre(() => {
		// Forget a lost selection even if the host later restores the same ID and scope.
		if (selection && (enabled !== true || selection.scope !== activeScope || !selected)) {
			selection = null;
			decision = null;
		} else if (decision && decision.review !== review) {
			decision = null;
		}
	});

	const formats = $derived.by(() => {
		// localeCode reads the store synchronously. Subscribe for live switches.
		void $locale;
		return {
			date: new Intl.DateTimeFormat(localeCode(), { timeZone: 'UTC', dateStyle: 'medium' }),
			score: new Intl.NumberFormat(localeCode(), { style: 'percent', maximumFractionDigits: 2 }),
		};
	});

	function percent(bps: number): string {
		return Number.isInteger(bps) && bps >= 0 && bps <= 10000
			? formats.score.format(bps / 10000) : labels.missing;
	}

	function displayValue(key: VoucherField, value?: string): string {
		if (typeof value !== 'string' || !value.trim()) return labels.missing;
		if (key === 'date' && review.issues.date !== 'invalid') {
			return formats.date.format(Date.parse(value + 'T00:00:00Z'));
		}
		return value;
	}

	async function preview(): Promise<void> {
		const payload = draft;
		const current = review;
		const key = previewKey;
		if (!payload || phase !== 'confirmed' || key === undefined || pending.has(key)) return;
		pending.add(key);
		try {
			await onDraft?.(payload);
			if (review === current) decision = { review: current, phase: 'prepared' };
		} catch {
			if (review === current) decision = { review: current, phase: 'failed' };
		} finally {
			pending.delete(key);
		}
	}
</script>

{#if enabled === true}
	<section lang={$locale} aria-label={labels.title}>
		<Card title={labels.title}>
			<div class="review">
				{#if available.length}
					<Select
						label={labels.source}
						options={[
							{ value: '', label: labels.choose },
							...available.map((item) => ({ value: item.extractionId, label: item.fileName })),
						]}
						value={selected?.extractionId ?? ''}
						disabled={preparing && confirmed}
						onchange={(event) => {
							selection = { scope: activeScope, id: event.currentTarget.value };
						}}
					/>
				{/if}

				{#if selected}
					<p class="threshold">{labels.minimum} <strong>{percent(minimumBps)}</strong></p>
					<dl>
						{#each voucherFields as key (key)}
							{@const field = selected.fields?.[key]}
							{@const issue = review.issues[key]}
							<div class="row">
								<dt>{labels[key]}</dt>
								<dd>
									<bdi>{displayValue(key, field?.value)}</bdi>
									<span class="score">
										{#if issue}
											<Badge dot variant="warning" label={issue === 'low' ? labels.lowField : labels.invalidField} />
										{/if}
										{field ? percent(field.confidenceBps) : labels.missing}
									</span>
								</dd>
							</div>
						{/each}
					</dl>
					<Checkbox
						label={labels.confirm}
						checked={confirmed}
						disabled={review.status !== 'unconfirmed' || preparing || phase === 'prepared'}
						onchange={(event) => {
							decision = event.currentTarget.checked ? { review, phase: 'confirmed' } : null;
						}}
					/>
				{/if}

				<p role="status" aria-live="polite" aria-atomic="true">
					{#if !available.length}
						{labels.empty}
					{:else if !selected}
						{labels.choose}
					{:else if review.status === 'invalid' || review.status === 'low'}
						{labels[review.status]}
					{:else if preparing}
						{labels.preparing}
					{:else if phase}
						{labels[phase]}
					{:else}
						{labels.unconfirmed}
					{/if}
				</p>
				{#if selected}
					<div>
						<Button disabled={!draft || preparing || phase !== 'confirmed'} onclick={() => void preview()}>
							{labels.preview}
						</Button>
					</div>
				{/if}
				{#if phase === 'prepared' && draft}
					<strong><bdi>{draft.reference}</bdi> · {draft.total} {draft.currency}</strong>
				{/if}
			</div>
		</Card>
	</section>
{/if}

<style>
	.review {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		overflow-wrap: anywhere;
		color: var(--text-primary);
		font-size: var(--text-sm);
		font-variant-numeric: tabular-nums;
	}

	p, dl, dd {
		margin: 0;
	}

	.row, dd, .score {
		display: flex;
		flex-wrap: wrap;
		align-items: baseline;
		gap: var(--space-2);
	}

	.row {
		padding-block: var(--space-2);
		border-bottom: thin solid var(--border-subtle);
	}

	dt {
		flex: 1 1 10ch;
	}

	dd {
		flex: 3 1 24ch;
		justify-content: space-between;
		font-weight: var(--weight-medium);
	}

	dt, .threshold, .score {
		color: var(--text-secondary);
	}

	.score {
		margin-inline-start: auto;
	}
</style>
