<svelte:options runes={true} />

<script lang="ts">
	import { Badge, Button, Card, Input } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import {
		canPreview, validateConsumption,
		type CompanyScope, type ConsumptionDraft, type ConsumptionPreview, type ManufacturingOrder
	} from './consumption';

	interface Props {
		enabled?: boolean;
		/** Opaque host key that changes with the effective identity or session. */
		identityKey?: string | null;
		hasPreviewCapability?: boolean;
		/** The host must withdraw this context on revocation and replace snapshots on refresh. */
		activeCompany?: CompanyScope | null;
		order?: ManufacturingOrder | null;
		/** Optional local review only. No transaction or posting is implied. */
		onPreview?: (preview: ConsumptionPreview) => void | Promise<void>;
	}

	let {
		enabled = false, identityKey = null, hasPreviewCapability = false,
		activeCompany = null, order = null, onPreview
	}: Props = $props();
	const { text, numbers, dates } = $derived({
		text: copy[$locale],
		numbers: new Intl.NumberFormat(localeCode()),
		dates: new Intl.DateTimeFormat(localeCode(), { timeZone: 'UTC', dateStyle: 'medium' })
	});

	// A fresh snapshot or permission change invalidates edits and outstanding reviews.
	const source = $derived.by(() => {
		if (enabled !== true || hasPreviewCapability !== true ||
			typeof identityKey !== 'string' || !identityKey.trim() ||
			!canPreview(activeCompany, order)) return null;
		const initial = order.materials.map(({ materialId }) => ({
			materialId, consumed: '0', scrap: '0', reason: ''
		}));
		return { order, initial };
	});
	let edits = $state.raw<ConsumptionDraft[] | null>(null);
	const drafts = $derived(edits ?? source?.initial ?? []);
	const result = $derived(source && validateConsumption(activeCompany, source.order, drafts));
	const preview = $derived(result?.ok ? result.preview : null);
	const issue = $derived(result && !result.ok && 'index' in result ? result : null);

	type Review = { preview: ConsumptionPreview; phase: 'pending' | 'reviewed' | 'failed' };
	let review = $state.raw<Review | null>(null);
	const phase = $derived.by(() => {
		if (!review || !preview) return undefined;
		if (review.preview === preview) return review.phase;
		// The snapshot is fixed until reset. Compare normalized inputs after a successful review.
		const previous = review.preview.lines;
		if (review.phase !== 'reviewed' || previous.length !== preview.lines.length) return undefined;
		return preview.lines.every((line, index) => {
			const prior = previous[index];
			return line.materialId === prior.materialId && line.consumed === prior.consumed &&
				line.scrap === prior.scrap && line.reason === prior.reason;
		}) ? 'reviewed' : undefined;
	});
	const busy = $derived(phase === 'pending');

	function reset() {
		edits = null;
		review = null;
	}

	$effect.pre(() => {
		void source;
		reset();
	});

	function edit(index: number, field: 'consumed' | 'scrap' | 'reason', value: string) {
		if (busy) return;
		edits = drafts.map((draft, i) => {
			if (i !== index) return draft;
			const next = { ...draft, [field]: value };
			if (field === 'scrap' && value === '0') next.reason = '';
			return next;
		});
	}

	async function reviewPreview() {
		const selected = preview;
		if (!selected || !onPreview || busy || phase === 'reviewed') return;
		review = { preview: selected, phase: 'pending' };
		try {
			await onPreview(selected);
			if (preview === selected) review = { preview: selected, phase: 'reviewed' };
		} catch {
			if (preview === selected) review = { preview: selected, phase: 'failed' };
		}
	}
</script>

{#if enabled === true}
	<section lang={$locale} aria-label={text.title}>
		<Card title={text.title}>
			{#snippet actions()}
				<Badge variant="info" dot label={text.preview} />
			{/snippet}
			{#if source}
				{@const snapshot = source.order}
				<div class="context">
					<span>{text.order} <strong><bdi>{snapshot.orderId}</bdi></strong></span>
					<span>{text.asOf} <time datetime={snapshot.asOf}>{dates.format(Date.parse(snapshot.asOf))}</time></span>
				</div>
				<p>{text.instructions}</p>
				<p>{text.units} <strong>{snapshot.currency}</strong></p>

				{#each snapshot.materials as item, index (item.materialId)}
					{@const draft = drafts[index]}
					{@const error = issue?.index === index ? issue.error : null}
					<fieldset disabled={busy}>
						<legend><bdi>{item.materialId}</bdi></legend>
						<div class="context">
							<span>{text.available} <bdi>{numbers.format(item.available)} {item.unit}</bdi></span>
							<span>{text.unitCost} {numbers.format(item.unitCostMinor)}</span>
						</div>
						<div class="fields">
							<Input
								label={text.consumed} inputmode="numeric" value={draft.consumed}
								error={error === 'quantity' || error === 'stock' ? text[error] : undefined}
								oninput={(event) => edit(index, 'consumed', event.currentTarget.value)}
							/>
							<Input
								label={text.scrap} inputmode="numeric" value={draft.scrap}
								error={error === 'scrapQuantity' || error === 'excessScrap' ? text[error] : undefined}
								oninput={(event) => edit(index, 'scrap', event.currentTarget.value)}
							/>
							{#if draft.scrap !== '0' && draft.scrap !== ''}
								<Input
									label={text.reason} value={draft.reason}
									error={error === 'missingReason' ? text.missingReason : undefined}
									oninput={(event) => edit(index, 'reason', event.currentTarget.value)}
								/>
							{/if}
						</div>
					</fieldset>
				{/each}
			{/if}

			<div role="status" aria-live="polite" aria-atomic="true">
				{#if preview}
					<dl>
						<div><dt>{text.production}</dt><dd>{numbers.format(preview.productionMinor)}</dd></div>
						<div><dt>{text.loss}</dt><dd>{numbers.format(preview.scrapMinor)}</dd></div>
						<div class="total"><dt>{text.total}</dt><dd>{numbers.format(preview.totalMinor)}</dd></div>
					</dl>
					{#if phase}<p class:failure={phase === 'failed'}>{text[phase]}</p>{/if}
				{:else if issue}
					<p class="failure"><bdi>{drafts[issue.index].materialId}</bdi> — {text[issue.error]}</p>
				{:else}
					<p>{result && !result.ok ? text[result.error] : text.unavailable}</p>
				{/if}
			</div>
			{#if source}
				<div class="actions">
					<Button variant="secondary" disabled={busy} onclick={reset}>
						{text.reset}
					</Button>
					{#if onPreview}
						<Button
							disabled={!preview || busy || phase === 'reviewed'} aria-busy={busy}
							onclick={() => void reviewPreview()}
						>{text.review}</Button>
					{/if}
				</div>
			{/if}
		</Card>
	</section>
{/if}

<style>
	section {
		color: var(--text-primary);
		font-size: var(--text-md);
		font-variant-numeric: tabular-nums;
		overflow-wrap: anywhere;
	}

	.context, .actions, .fields, dl > div {
		display: flex;
		flex-wrap: wrap;
		justify-content: space-between;
		gap: var(--space-2) var(--space-4);
	}

	.context, p {
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}

	p {
		margin: var(--space-2) 0 0;
	}

	fieldset {
		min-inline-size: 0;
		margin: var(--space-4) 0;
		padding: var(--space-2) var(--space-3) var(--space-3);
		border: thin solid var(--border-default);
		border-radius: var(--radius-sm);
	}

	legend, .total {
		font-weight: var(--weight-semibold);
	}

	legend {
		padding-inline: var(--space-1);
		max-inline-size: 100%;
	}

	.fields, .actions {
		margin-block-start: var(--space-3);
	}

	.fields :global(.sj-field) {
		flex: 1 1 calc(var(--space-16) * 3);
		min-inline-size: 0;
	}

	dl {
		display: grid;
		gap: var(--space-2);
		margin: 0;
	}

	dd {
		margin: 0;
		margin-inline-start: auto;
		text-align: end;
	}

	.total {
		border-block-start: thin solid var(--border-subtle);
		padding-block-start: var(--space-2);
		font-size: var(--text-lg);
	}

	.failure {
		color: var(--danger-fg);
	}

	.actions {
		justify-content: flex-end;
	}
</style>
