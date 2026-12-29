<svelte:options runes={true} />

<script lang="ts">
	import { Button, Card, Input, Select, Table } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import {
		availableStock,
		hasIdentifierContent,
		moveKinds,
		postStockMove,
		type PostResult,
		type StockLedger
	} from './stockMoves';

	// The host supplies the session scope and its effective grant. This gates only the local preview.
	interface Props {
		enabled?: boolean;
		activeCompanyId?: string | null;
		actorId?: string | null;
		grant?: Readonly<{
			companyId: string;
			actorId: string;
			canPost: boolean;
			revoked: boolean;
		}> | null;
	}

	let { enabled = false, activeCompanyId, actorId, grant }: Props = $props();

	const scopedGrant = $derived(
		enabled === true &&
		typeof activeCompanyId === 'string' && hasIdentifierContent(activeCompanyId) &&
		typeof actorId === 'string' && hasIdentifierContent(actorId) &&
		grant?.companyId === activeCompanyId && grant.actorId === actorId
			? grant : null
	);
	const scope = $derived(
		scopedGrant?.canPost === true && scopedGrant.revoked === false
			? JSON.stringify([activeCompanyId, actorId]) : null
	);

	function emptyDraft() {
		return { reference: '', kind: 'receipt', sku: '', quantity: '', source: '', destination: '' };
	}

	let draft = $state(emptyDraft());
	let ledger = $state.raw<StockLedger>({ balances: [], moves: [] });
	let status = $state<PostResult['status'] | null>(null);

	let form = $state<HTMLFormElement>();
	let draftOwner: string | null = null;

	$effect.pre(() => {
		draftOwner = scope;
		draft = emptyDraft();
		ledger = { balances: [], moves: [] };
		status = null;
	});

	// Track the store explicitly so an open ledger is reformatted in place.
	const { labels, date, number } = $derived({
		labels: copy[$locale],
		date: new Intl.DateTimeFormat(localeCode(), {
			timeZone: 'UTC',
			dateStyle: 'medium',
			timeStyle: 'short',
			hourCycle: 'h23'
		}),
		number: new Intl.NumberFormat(localeCode())
	});

	const kinds = $derived(moveKinds.map((value) => ({ value, label: labels[value] })));
	const sourceStock = $derived(availableStock(ledger, draft.sku.trim(), draft.source.trim()));
	const balances = $derived(ledger.balances.map((row) => ({
		...row,
		available: number.format(row.available)
	})));
	const history = $derived(ledger.moves.map((move) => ({
		id: move.reference,
		kind: labels[move.kind],
		sku: move.sku,
		source: move.source || '—',
		destination: move.destination || '—',
		quantity: number.format(move.quantity),
		postedAt: date.format(move.postedAt)
	})));

	function clearStatus() {
		status = null;
	}

	function post(event: SubmitEvent) {
		event.preventDefault();
		if (scope === null || scope !== draftOwner || event.currentTarget !== form) return;
		const result = postStockMove(ledger, {
			...draft,
			source: draft.kind === 'receipt' ? '' : draft.source,
			destination: draft.kind === 'delivery' ? '' : draft.destination
		}, Date.now());
		ledger = result.ledger;
		status = result.status;
	}
</script>

{#if scopedGrant?.revoked === true}
	<section lang={$locale} aria-label={labels.unavailable}>
		<Card>
			<p role="status">{labels.unavailable}</p>
		</Card>
	</section>
{:else if scope !== null}
	{#key scope}
		<section lang={$locale} aria-label={labels.title}>
			<Card title={labels.title}>
				<div class="ledger">
					<p>{labels.preview}</p>

					<form bind:this={form} aria-label={labels.post} novalidate onsubmit={post} oninput={clearStatus}>
						<div class="fields">
							<Select label={labels.kind} options={kinds} bind:value={draft.kind} onchange={clearStatus} />
							<Input
								label={labels.reference}
								bind:value={draft.reference}
								hint={labels.referenceHint}
								aria-invalid={status === 'missingReference' || status === 'referenceConflict'}
								mono
								required
							/>
							<Input label={labels.sku} bind:value={draft.sku} aria-invalid={status === 'missingSku'} mono required />
							<Input
								label={labels.quantity}
								bind:value={draft.quantity}
								inputmode="numeric"
								hint={labels.units}
								aria-invalid={status === 'invalidQuantity' || status === 'insufficientStock' || status === 'stockOverflow'}
								required
							/>
							{#if draft.kind !== 'receipt'}
								<Input
									label={labels.source}
									bind:value={draft.source}
									hint={hasIdentifierContent(draft.sku) && hasIdentifierContent(draft.source) ? labels.available + ' · ' + number.format(sourceStock) : undefined}
									aria-invalid={status === 'invalidLocations' && !hasIdentifierContent(draft.source)}
									required
								/>
							{/if}
							{#if draft.kind !== 'delivery'}
								<Input
									label={labels.destination}
									bind:value={draft.destination}
									aria-invalid={status === 'sameLocation' || (status === 'invalidLocations' && !hasIdentifierContent(draft.destination))}
									required
								/>
							{/if}
						</div>
						<div class="actions">
							<Button type="submit">{labels.post}</Button>
							<p
								role="status"
								aria-live="polite"
								aria-atomic="true"
								class:error={status && status !== 'posted' && status !== 'replayed'}
							>{status ? labels[status] : ''}</p>
						</div>
					</form>

					{#if ledger.moves.length}
						<div class="records">
							<h3>{labels.available}</h3>
							<Table
								scrollLabel={labels.available}
								columns={[
									{ key: 'sku', label: labels.sku, mono: true },
									{ key: 'location', label: labels.location },
									{ key: 'available', label: labels.available, mono: true }
								]}
								rows={balances}
							/>
						</div>
						<div class="records">
							<h3>{labels.history}</h3>
							<Table
								scrollLabel={labels.history}
								columns={[
									{ key: 'id', label: labels.reference, mono: true },
									{ key: 'kind', label: labels.kind },
									{ key: 'sku', label: labels.sku, mono: true },
									{ key: 'source', label: labels.source },
									{ key: 'destination', label: labels.destination },
									{ key: 'quantity', label: labels.quantity, mono: true },
									{ key: 'postedAt', label: labels.postedAt }
								]}
								rows={history}
							/>
						</div>
					{:else}
						<p>{labels.empty}</p>
					{/if}
				</div>
			</Card>
		</section>
	{/key}
{/if}

<style>
	section {
		min-width: 0;
		color: var(--text-primary);
	}
	.ledger,
	form,
	.fields,
	.records {
		display: grid;
		min-width: 0;
		gap: var(--space-3);
	}
	.ledger {
		gap: var(--space-5);
	}
	h3,
	p {
		margin: 0;
	}
	h3 {
		font-size: var(--text-lg);
	}
	p {
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}
	.fields {
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 24ch), 1fr));
		align-items: start;
	}
	.actions {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-3);
	}
	.error {
		color: var(--danger-fg);
	}
</style>
