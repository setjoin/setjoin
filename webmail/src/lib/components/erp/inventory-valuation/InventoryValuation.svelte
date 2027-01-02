<svelte:options runes={true} />

<script lang="ts">
	import { Button, Card, Input, Select, Table } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { validateInventoryValuation, type Movement, type ValuationInput } from './inventoryValuation';
	import { messages } from './messages';

	interface Props {
		enabled?: boolean;
		activeCompanyId?: string | null;
		identityId?: string | null;
		/** The host supplies the effective valuation capability for this session. */
		capability?: {
			companyId: string;
			identityId: string;
			revoked: boolean;
		} | null;
	}

	let { enabled = false, activeCompanyId, identityId, capability }: Props = $props();
	const statusId = $props.id();

	function validId(value: unknown): value is string {
		return typeof value === 'string' && value.length > 0 && value === value.trim();
	}

	// Equivalent capability refreshes must preserve both the draft and its controls.
	const scopeKey = $derived(
		enabled === true && capability?.revoked === false
			&& validId(activeCompanyId) && capability.companyId === activeCompanyId
			&& validId(identityId) && capability.identityId === identityId
			? JSON.stringify([activeCompanyId, identityId])
			: null
	);

	function exampleMovements(): (Movement & { id: number })[] {
		return [
			{ id: 1, date: '2026-01-02', kind: 'receipt', quantity: '10', unitCostMinor: '100' },
			{ id: 2, date: '2026-01-03', kind: 'receipt', quantity: '5', unitCostMinor: '160' },
			{ id: 3, date: '2026-01-04', kind: 'issue', quantity: '12' }
		];
	}

	let method = $state<ValuationInput['method']>('fifo');
	let standardCostMinor = $state('125');
	let movements = $state(exampleMovements());
	let nextId = 4;
	let prevKey: string | null | undefined;

	$effect.pre(() => {
		if (scopeKey === prevKey) return;
		prevKey = scopeKey;
		movements = scopeKey ? exampleMovements() : [];
		method = 'fifo';
		standardCostMinor = '125';
		nextId = 4;
	});

	function add(kind: Movement['kind']) {
		const date = movements.at(-1)?.date ?? '';
		movements.push({ id: nextId++, date, kind, quantity: '', unitCostMinor: '' });
	}

	const ui = $derived({
		copy: messages[$locale],
		number: new Intl.NumberFormat(localeCode()),
		date: new Intl.DateTimeFormat(localeCode(), {
			timeZone: 'UTC', year: 'numeric', month: 'short', day: 'numeric'
		})
	});
	const copy = $derived(ui.copy);
	const result = $derived(validateInventoryValuation({ method, standardCostMinor, movements }));
	const rows = $derived(result.ok ? result.entries.flatMap((entry, index) =>
		entry.lines.map((line) => ({
			movement: (index + 1) + ' · ' + copy[entry.kind],
			date: ui.date.format(Date.parse(entry.date + 'T00:00:00Z')),
			account: copy[line.account],
			debit: line.side === 'debit' ? ui.number.format(line.amountMinor) : '',
			credit: line.side === 'credit' ? ui.number.format(line.amountMinor) : ''
		}))
	) : []);
</script>

{#if scopeKey}
	<section lang={$locale} aria-label={copy.title}>
		<Card>
			{#key scopeKey}
				{@render preview()}
			{/key}
		</Card>
	</section>
{:else if enabled === true && capability?.revoked === true}
	<p lang={$locale} role="status">{copy.unavailable}</p>
{/if}

{#snippet preview()}
	<div class="preview">
		<header>
			<h2>{copy.title}</h2>
			<p>{copy.guide}</p>
		</header>

		<div class="settings">
			<Select
				label={copy.method}
				bind:value={method}
				options={[
					{ value: 'fifo', label: copy.fifo },
					{ value: 'avco', label: copy.avco },
					{ value: 'standard', label: copy.standard }
				]}
			/>
			{#if method === 'standard'}
				<Input
					label={copy.standardCost}
					bind:value={standardCostMinor}
					inputmode="numeric"
					aria-invalid={!result.ok && result.error === 'invalidStandard'}
					aria-describedby={!result.ok && result.error === 'invalidStandard' ? statusId : undefined}
				/>
			{/if}
			{#if method !== 'fifo'}
				<p>{method === 'avco' ? copy.averageHint : copy.standardHint}</p>
			{/if}
		</div>

		<div class="movements">
			<h3>{copy.movements}</h3>
			{#each movements as move, index (move.id)}
				{@const error = !result.ok && result.index === index ? result.error : undefined}
				{@const badDate = error === 'invalidDate' || error === 'outOfOrder'}
				{@const badQuantity = error === 'invalidQuantity' || error === 'insufficientStock'}
				<fieldset>
					<legend>{index + 1} · {copy[move.kind]}</legend>
					<div class="fields">
						<Input
							type="date"
							label={copy.date}
							bind:value={move.date}
							aria-invalid={badDate}
							aria-describedby={badDate ? statusId : undefined}
						/>
						<Input
							label={copy.quantity}
							inputmode="numeric"
							bind:value={move.quantity}
							aria-invalid={badQuantity}
							aria-describedby={badQuantity ? statusId : undefined}
						/>
						{#if move.kind === 'receipt'}
							<Input
								label={copy.cost}
								inputmode="numeric"
								bind:value={move.unitCostMinor}
								aria-invalid={error === 'invalidCost'}
								aria-describedby={error === 'invalidCost' ? statusId : undefined}
							/>
						{/if}
						<div class="remove">
							<Button
								type="button"
								variant="ghost"
								aria-label={copy.remove + ' · ' + copy[move.kind] + ' ' + (index + 1)}
								onclick={() => movements.splice(index, 1)}
							>{copy.remove}</Button>
						</div>
					</div>
				</fieldset>
			{/each}
			<div class="actions">
				<Button type="button" onclick={() => add('receipt')}>{copy.addReceipt}</Button>
				<Button type="button" variant="secondary" onclick={() => add('issue')}>{copy.addIssue}</Button>
			</div>
		</div>

		<div
			id={statusId}
			role="status"
			aria-live="polite"
			aria-atomic="true"
			class:invalid={!result.ok || !result.balance.balanced}
		>
			{#if result.ok}
				<strong>{result.balance.balanced ? copy.balanced : copy.unbalanced}</strong>
				<dl>
					<div><dt>{copy.onHand}</dt><dd>{ui.number.format(result.quantity)}</dd></div>
					<div><dt>{copy.value}</dt><dd>{ui.number.format(result.valueMinor)}</dd></div>
					<div><dt>{copy.cogs}</dt><dd>{ui.number.format(result.cogsMinor)}</dd></div>
					<div><dt>{copy.debit}</dt><dd>{ui.number.format(result.balance.debitMinor)}</dd></div>
					<div><dt>{copy.credit}</dt><dd>{ui.number.format(result.balance.creditMinor)}</dd></div>
				</dl>
			{:else}
				{#if result.index !== undefined}
					<strong>{copy.movement} {result.index + 1}</strong>
				{/if}
				{copy[result.error]}
			{/if}
		</div>

		{#if result.ok}
			<div class="ledger">
				<h3>{copy.journal}</h3>
				<Table
					scrollLabel={copy.journal}
					{rows}
					columns={[
						{ key: 'movement', label: copy.movement },
						{ key: 'date', label: copy.date },
						{ key: 'account', label: copy.account },
						{ key: 'debit', label: copy.debit, mono: true },
						{ key: 'credit', label: copy.credit, mono: true }
					]}
				/>
			</div>
		{/if}
	</div>
{/snippet}

<style>
	.preview, header, .movements, .ledger, [role='status'] {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
	}

	.preview {
		gap: var(--space-5);
		font-size: var(--text-md);
		color: var(--text-primary);
		font-variant-numeric: tabular-nums;
		overflow-wrap: anywhere;
	}

	header {
		gap: var(--space-1);
	}

	h2, h3, p, fieldset, dl, dd {
		margin: 0;
	}

	h2 {
		font-size: var(--text-xl);
	}

	h3, dd {
		font-size: var(--text-lg);
	}

	p, dt {
		color: var(--text-secondary);
		font-size: var(--text-sm);
	}

	fieldset {
		min-inline-size: 0;
		border: 0;
		padding: 0;
	}

	legend {
		padding: 0;
		margin-block-end: var(--space-2);
		font-weight: var(--weight-semibold);
	}

	.settings, .fields, dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 18ch), 1fr));
		align-items: end;
		gap: var(--space-3);
	}

	.settings {
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 34ch), 1fr));
	}

	.settings p {
		grid-column: 1 / -1;
	}

	.movements {
		container-type: inline-size;
	}

	@container (min-width: 78ch) {
		.fields {
			grid-template-columns: repeat(3, minmax(0, 1fr)) auto;
		}

		.remove {
			grid-column: -2;
		}
	}

	.actions {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2);
	}

	[role='status'] {
		padding: var(--space-3);
		border-radius: var(--radius-sm);
		background: var(--surface-sunken);
	}

	strong {
		color: var(--success-fg);
	}

	.invalid, .invalid strong {
		color: var(--danger-fg);
	}

	.invalid {
		background: var(--danger-bg);
	}

	dd {
		font-weight: var(--weight-semibold);
	}
</style>
