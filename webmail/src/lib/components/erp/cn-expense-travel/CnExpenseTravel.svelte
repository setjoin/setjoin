<svelte:options runes={true} />

<script lang="ts">
	import { Badge, Button, Card, Input, Select } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import {
		eligibleCharges, validateTravel, visibleSnapshot,
		type ClaimPreview, type ExpenseLine, type Scope, type Snapshot
	} from './validator';

	interface Props {
		enabled?: boolean;
		canPreview?: boolean;
		scope?: Scope;
		snapshot?: Snapshot;
		/** Synchronous local preview observer. No submission or authorization. */
		onPreview?: (claim: ClaimPreview) => void;
	}

	let { enabled = false, canPreview = false, scope, snapshot, onPreview }: Props = $props();

	const text = $derived(copy[$locale]);
	const data = $derived(visibleSnapshot(enabled, canPreview, scope, snapshot));
	const fence = $derived(data && JSON.stringify([data.tenantId, data.companyId, data.identityId]));

	function blankLine(key: number): ExpenseLine & { key: number } {
		return { key, amount: '', fapiao: '', chargeId: '' };
	}

	function blankDraft() {
		return { start: '', end: '', dailyRate: '', lines: [blankLine(0)] };
	}

	let draft = $state(blankDraft());
	let nextKey = 1;
	let reviewed = $state(false);

	$effect.pre(() => {
		void fence;
		draft = blankDraft();
		nextKey = 1;
	});

	const result = $derived(validateTravel(draft, data));
	$effect.pre(() => {
		void result;
		reviewed = false;
	});

	const formats = $derived.by(() => {
		// localeCode() reads the store imperatively, so subscribe here too.
		void $locale;
		return {
			date: new Intl.DateTimeFormat(localeCode(), { timeZone: 'UTC', dateStyle: 'medium' }),
			currency: new Intl.NumberFormat(localeCode(), { style: 'currency', currency: 'CNY' })
		};
	});

	function money(fen: bigint): string {
		const yuan = fen / 100n;
		const fraction = ((fen < 0n ? -fen : fen) % 100n).toString().padStart(2, '0');
		// Keep Intl's sign for deductions below one yuan and supply the exact fen digits.
		return formats.currency.formatToParts(fen < 0n && yuan === 0n ? -0 : yuan)
			.map((part) => part.type === 'fraction' ? fraction : part.value)
			.join('');
	}

	const payments = $derived([
		{ value: '', label: text.personal },
		...eligibleCharges(data?.charges ?? []).map((charge) => ({
			value: charge.id,
			label: [
				text.card, charge.reference,
				formats.date.format(Date.parse(charge.transactionDate + 'T00:00:00Z')),
				money(BigInt(charge.amountFen))
			].join(' · ')
		}))
	]);
	const replacements = $derived([{ value: '', label: text.missing }, ...payments.slice(1)]);

	function review() {
		if (!data || !result.ok || reviewed) return;
		const claim = result.preview;
		reviewed = true;
		onPreview?.(claim);
	}
</script>

{#if enabled === true}
	{#if data}
		<section lang={$locale} aria-label={text.title}>
			<Card title={text.title}>
				{#snippet actions()}
					<Badge variant="info" label={text.preview} />
				{/snippet}
				<div class="editor">
					<p>{text.note}</p>
					<div class="fields">
						<Input type="date" label={text.start} bind:value={draft.start} />
						<Input type="date" label={text.end} bind:value={draft.end} />
						<Input
							label={text.rate}
							inputmode="decimal"
							bind:value={draft.dailyRate}
							hint={text.cap + ' · ' + money(BigInt(data.dailyLimitFen))}
							aria-invalid={!result.ok && (result.issue === 'limit' || result.issue === 'rate')}
						/>
					</div>

					{#each draft.lines as line, index (line.key)}
						<fieldset>
							<legend>{text.receipt} {index + 1}</legend>
							<div class="fields">
								<Input
									label={text.amount}
									inputmode="decimal"
									bind:value={line.amount}
									aria-invalid={!result.ok && result.line === index && result.issue === 'amount'}
								/>
								<Input
									label={text.fapiao}
									hint={text.format}
									autocomplete="off"
									mono
									bind:value={line.fapiao}
									aria-invalid={!result.ok && result.line === index &&
										(result.issue === 'fapiao' || result.issue === 'duplicate')}
								/>
								{#if payments.some((option) => option.value === line.chargeId)}
									<Select
										label={text.payment}
										options={payments}
										bind:value={line.chargeId}
										aria-invalid={!result.ok && result.line === index &&
											['mismatch', 'outside', 'reused'].includes(result.issue)}
									/>
								{:else}
									<!-- Do not render a withdrawn reference or assume personal payment. -->
									<div class="withdrawn">
										{#if replacements.length > 1}
											<Select
												label={text.payment}
												options={replacements}
												onchange={(event) => {
													const id = event.currentTarget.value;
													if (id) line.chargeId = id;
												}}
											/>
										{:else}
											<p>{text.missing}</p>
										{/if}
										<Button variant="secondary" onclick={() => line.chargeId = ''}>
											{text.personal}
										</Button>
									</div>
								{/if}
							</div>
							<div class="remove">
								<Button
									variant="ghost"
									aria-label={text.remove + ' ' + (index + 1)}
									onclick={() => draft.lines.splice(index, 1)}
								>{text.remove}</Button>
							</div>
						</fieldset>
					{/each}

					<div class="actions">
						<Button variant="secondary" onclick={() => draft.lines.push(blankLine(nextKey++))}>
							{text.add}
						</Button>
						<Button disabled={!result.ok || reviewed} onclick={review}>{text.action}</Button>
					</div>
					<p role="status" aria-live="polite" aria-atomic="true">
						{#if result.ok}
							{#if reviewed}
								<strong>{text.total} · {money(result.preview.reimbursementFen)}</strong>
								{text.checked}
							{:else}
								{text.ready}
							{/if}
						{:else}
							{#if result.line !== undefined}
								<strong>{text.receipt} {result.line + 1} · </strong>
							{/if}
							{text.issues[result.issue]}
						{/if}
					</p>

					{#if result.ok && reviewed}
						{@const claim = result.preview}
						<dl>
							<dt>{text.days}</dt><dd>{claim.days}</dd>
							<dt>{text.allowance}</dt><dd>{money(claim.allowanceFen)}</dd>
							<dt>{text.expenses}</dt><dd>{money(claim.expensesFen)}</dd>
							<dt>{text.deduct}</dt><dd>{money(-claim.cardFen)}</dd>
							<dt><strong>{text.total}</strong></dt>
							<dd><strong>{money(claim.reimbursementFen)}</strong></dd>
						</dl>
					{/if}
				</div>
			</Card>
		</section>
	{:else}
		<p lang={$locale} role="status" aria-live="polite">{text.issues.unavailable}</p>
	{/if}
{/if}

<style>
	.editor {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-4);
		color: var(--text-primary);
		overflow-wrap: anywhere;
	}

	p {
		margin: 0;
		color: var(--text-secondary);
		font-size: var(--text-sm);
		line-height: var(--leading-normal);
	}

	.fields {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, var(--datetime-picker-min-width)), 1fr));
		gap: var(--space-3);
	}

	fieldset {
		min-inline-size: 0;
		margin: 0;
		padding: var(--space-3) 0 0;
		border: 0;
		border-block-start: thin solid var(--border-subtle);
	}

	legend {
		padding-inline: 0 var(--space-2);
		font-weight: var(--weight-semibold);
	}

	.withdrawn {
		display: grid;
		align-content: start;
		gap: var(--field-stack-gap);
	}

	.remove,
	.actions {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2);
		justify-content: space-between;
	}

	.remove {
		margin-block-start: var(--space-1);
		justify-content: flex-end;
	}

	dl {
		display: grid;
		grid-template-columns: minmax(0, 1fr) minmax(0, auto);
		gap: var(--space-2) var(--space-4);
		margin: 0;
		padding: var(--space-4);
		background: var(--surface-sunken);
		border-radius: var(--radius-md);
	}

	dd {
		margin: 0;
		text-align: end;
		font-variant-numeric: tabular-nums;
	}
</style>
