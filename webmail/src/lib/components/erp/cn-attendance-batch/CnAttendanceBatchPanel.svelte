<svelte:options runes={true} />

<script lang="ts">
	import { Badge, Button, Card, Input, Select, Tabs, Textarea } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import {
		batchRows, noteLimit, previewData, validateDistribution, validateReview,
		type Context, type PreviewIntent, type Snapshot
	} from './validator';

	interface Props {
		enabled?: boolean;
		context?: Context;
		snapshot?: Snapshot;
		/** Local preview observer only. No persistence or authority is implied. */
		onPreview?: (intent: PreviewIntent) => void | Promise<void>;
	}

	let { enabled = false, context, snapshot, onPreview }: Props = $props();

	const text = $derived({
		...copy[$locale],
		day: new Intl.DateTimeFormat(localeCode(), { timeZone: 'UTC', dateStyle: 'medium' }),
		instant: new Intl.DateTimeFormat(localeCode(), {
			timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'short', hourCycle: 'h23'
		}),
		number: new Intl.NumberFormat(localeCode())
	});
	const data = $derived(enabled === true ? previewData(context, snapshot) : null);
	let tab = $state('attendance');
	const area = $derived(data?.exceptions ? tab : 'distribution');
	let selected = $state('');
	let decision = $state('');
	let note = $state('');
	let quantity = $state('');
	let feedback = $state<'pending' | 'done' | 'failed' | null>(null);
	const pending = $derived(feedback === 'pending');

	function clearDetails() {
		decision = '';
		note = '';
		quantity = '';
		feedback = null;
	}

	function clearDraft() {
		selected = '';
		clearDetails();
	}

	function switchArea(next: string) {
		if (pending || next === area) return;
		clearDraft();
		tab = next;
	}

	// Reproject on scope, grants, revocation or snapshot replacement. A locale
	// switch only changes the formatters, so an in-progress draft survives it.
	$effect.pre(() => {
		// Reading the projection here also resets drafts when both companies
		// have the same grants and record IDs.
		tab = data?.exceptions ? 'attendance' : 'distribution';
		clearDraft();
	});

	const exception = $derived(area === 'attendance'
		? data?.exceptions?.find((row) => row.id === selected) : undefined);
	const order = $derived(area === 'distribution'
		? data?.orders?.find((row) => row.id === selected) : undefined);
	const result = $derived(exception ? validateReview(exception, decision, note)
		: order ? validateDistribution(order, quantity) : null);
	const batches = $derived(order ? batchRows(order, result) : []);
	const status = $derived.by(() => {
		if (feedback) return text[feedback];
		if (result) return 'error' in result ? text[result.error] : text.ready;
		if (area === 'attendance' && !data?.exceptions?.length) return text.noExceptions;
		if (area === 'distribution' && !data?.orders?.length) return text.noOrders;
		return text.select;
	});

	async function preview() {
		const source = data;
		if (!source || pending || !result || !('intent' in result)) return;
		const intent = result.intent;
		feedback = 'pending';
		try {
			// Keep the validated draft intact if the observer mutates its copy and fails.
			await onPreview?.(structuredClone(intent));
			if (source !== data) return;
			clearDraft();
			feedback = 'done';
		} catch {
			// A late completion must never write into a different projection.
			if (source === data) feedback = 'failed';
		}
	}
</script>

{#if enabled === true}
	{#if data}
		<section lang={$locale} aria-label={text.title}>
			<Card title={text.title}>
				<div class="panel">
					<p class="hint">{text.preview}</p>
					{#if data.exceptions && data.orders}
						<Tabs
							items={[
								{ id: 'attendance', label: text.attendance, count: data.exceptions.length },
								{ id: 'distribution', label: text.distribution, count: data.orders.length }
							]}
							active={area}
							disabled={pending}
							onChange={switchArea}
						/>
					{/if}

					{#if area === 'attendance' && data.exceptions?.length}
						<Select
							label={text.exception}
							bind:value={selected}
							disabled={pending}
							onchange={clearDetails}
							options={[
								{ value: '', label: text.select },
								...data.exceptions.map((row) => ({
									value: row.id,
									label: [row.employee, text[row.kind], text.instant.format(Date.parse(row.startUtc)), row.shift].join(' · ')
								}))
							]}
						/>
						{#if exception}
							<dl class="facts">
								<div><dt>{text.org}</dt><dd>{exception.orgPath}</dd></div>
								<div>
									<dt>{text.shift}</dt>
									<dd>{exception.shift} · {text.instant.formatRange(Date.parse(exception.startUtc), Date.parse(exception.endUtc))}</dd>
								</div>
								<div><dt>{text.correction}</dt><dd>{exception.proposedCorrection}</dd></div>
							</dl>
							<Select
								label={text.decision}
								bind:value={decision}
								disabled={pending}
								onchange={() => feedback = null}
								options={[
									{ value: '', label: text.chooseDecision },
									{ value: 'approve', label: text.approve },
									{ value: 'return', label: text.return }
								]}
							/>
							<Textarea
								label={text.note}
								bind:value={note}
								oninput={() => feedback = null}
								maxlength={noteLimit}
								disabled={pending}
								rows={2}
							/>
						{/if}
					{:else if area === 'distribution' && data.orders?.length}
						<Select
							label={text.order}
							bind:value={selected}
							disabled={pending}
							onchange={clearDetails}
							options={[
								{ value: '', label: text.select },
								...data.orders.map((row) => ({
									value: row.id, label: [row.id, row.product, row.destination].join(' · ')
								}))
							]}
						/>
						{#if order}
							<dl class="facts">
								<div><dt>{text.dispatch}</dt><dd>{text.day.format(Date.parse(order.dispatchOn))}</dd></div>
								<div><dt>{text.minShelf}</dt><dd>{text.number.format(order.minShelfDays)}</dd></div>
								<div><dt>{text.outstanding}</dt><dd>{text.number.format(order.outstanding)}</dd></div>
							</dl>
							<Input
								label={text.units}
								bind:value={quantity}
								oninput={() => feedback = null}
								inputmode="numeric"
								maxlength={16}
								disabled={pending}
								hint={text.fefo}
							/>
							<ul>
								{#each batches as { batch, state, allocated } (batch.id)}
									<li>
										<div class="batch">
											<strong>{batch.id}</strong>
											<Badge dot variant={state === 'eligible' ? 'success' : 'warning'} label={text[state]} />
										</div>
										<dl class="facts">
											<div><dt>{text.expiry}</dt><dd>{text.day.format(Date.parse(batch.expiresOn))}</dd></div>
											<div><dt>{text.available}</dt><dd>{text.number.format(batch.available)}</dd></div>
											<div><dt>{text.allocated}</dt><dd><strong>{text.number.format(allocated)}</strong></dd></div>
										</dl>
									</li>
								{/each}
							</ul>
						{/if}
					{/if}

					<div class="actions">
						<p role="status" aria-live="polite" aria-atomic="true">{status}</p>
						<Button variant="secondary" disabled={pending || !selected} onclick={clearDraft}>{text.clear}</Button>
						<Button disabled={pending || !result || 'error' in result} onclick={() => void preview()}>
							{text.action}
						</Button>
					</div>
				</div>
			</Card>
		</section>
	{:else}
		<p lang={$locale} role="status" aria-live="polite">{text.unavailable}</p>
	{/if}
{/if}

<style>
	section {
		min-width: 0;
		overflow-wrap: anywhere;
		color: var(--text-primary);
		font-size: var(--text-sm);
		font-variant-numeric: tabular-nums;
	}

	.panel {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-4);
	}

	.panel > :global(*) {
		min-width: 0;
	}

	p, dl, dd, ul {
		margin: 0;
	}

	.hint, dt {
		color: var(--text-caption);
	}

	.facts, .batch, .actions {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2) var(--space-3);
	}

	.facts > div {
		flex: 1 1 var(--menu-min-width);
	}

	dd {
		margin-top: var(--space-1);
	}

	ul {
		padding: 0;
		list-style: none;
	}

	li {
		display: grid;
		gap: var(--space-2);
		padding-block: var(--space-3);
		border-block-start: thin solid var(--border-subtle);
	}

	.actions p {
		flex: 1 1 var(--menu-min-width);
	}
</style>
