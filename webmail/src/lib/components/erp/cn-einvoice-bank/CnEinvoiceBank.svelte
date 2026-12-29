<svelte:options runes={true} />

<script lang="ts">
	import { Badge, Button, Card, Select } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import {
		reasons, validateDraft, vatRates, visibleSnapshot,
		type CompanyScope, type InvoicePreview, type Snapshot
	} from './validator';

	interface Props {
		enabled?: boolean;
		canPreview?: boolean;
		scope?: CompanyScope | null;
		snapshot?: Snapshot | null;
		/** Local preview observer only. No issuance, banking or persistence. */
		onPreview?: (preview: InvoicePreview) => void | Promise<void>;
	}

	let {
		enabled = false, canPreview = false, scope = null, snapshot = null, onPreview
	}: Props = $props();

	const labels = $derived(copy[$locale]);
	const view = $derived(enabled === true ? visibleSnapshot(scope, canPreview, snapshot) : null);
	// Bank polling and language changes must not discard work. Changes to
	// the authorized invoice set invalidate even a still-selected number.
	const fence = $derived(view && JSON.stringify([
		view.scope.tenantId, view.scope.companyId, view.scope.identityId,
		view.originals
			.map(item => [item.number, item.vatRate, item.redLetterStatus] as const)
			.sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
	]));

	let kind = $state('blue');
	let vat = $state('');
	let originalNumber = $state('');
	let reason = $state('');
	let feedback = $state<'editing' | 'pending' | 'failed' | 'ready'>('editing');
	let generation = 0;

	const pending = $derived(feedback === 'pending');
	const red = $derived(kind === 'red');
	const originals = $derived(view?.originals ?? []);
	const original = $derived(originals.find(item => item.number === originalNumber));
	const rate = $derived(red ? String(original?.vatRate ?? '') : vat);
	const result = $derived(validateDraft({ kind, vat: rate, originalNumber, reason }, originals));

	const percent = $derived.by(() => {
		void $locale;
		return new Intl.NumberFormat(localeCode(), { style: 'percent' });
	});
	const checked = $derived.by(() => {
		void $locale;
		const ms = view?.bank.checkedAtMs;
		if (ms == null || !Number.isSafeInteger(ms) || Math.abs(ms) > 8.64e15) return null;
		return new Intl.DateTimeFormat(localeCode(), {
			timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'short', hourCycle: 'h23'
		}).format(ms);
	});

	function reset() {
		kind = 'blue';
		resetFields();
	}

	function resetFields() {
		vat = '';
		originalNumber = '';
		reason = '';
		feedback = 'editing';
	}

	$effect.pre(() => {
		void fence;
		reset();
		return () => { generation += 1; };
	});

	async function preview() {
		if (!view || pending || !result.ok) return;
		const selection = { ...result.preview };
		const started = generation;
		feedback = 'pending';
		try {
			await onPreview?.(selection);
			if (started === generation) feedback = 'ready';
		} catch {
			if (started === generation) feedback = 'failed';
		}
	}
</script>

{#if enabled === true}
	{#if view}
		<section lang={$locale} aria-label={labels.title}>
			<Card title={labels.title}>
				<div class="stack">
					<p>{labels.notice}</p>
					<div class="fields">
						<Select
							label={labels.kind}
							options={[
								{ value: 'blue', label: labels.blue },
								{ value: 'red', label: labels.red }
							]}
							bind:value={kind}
							onchange={resetFields}
							disabled={pending}
						/>
						{#if red}
							<Select
								label={labels.original}
								options={[
									{ value: '', label: originals.length ? labels.choose : labels.empty },
									...originals.map(item => ({ value: item.number, label: item.number }))
								]}
								bind:value={originalNumber}
								onchange={() => { reason = ''; feedback = 'editing'; }}
								disabled={pending || !originals.length}
							/>
						{/if}
						<Select
							label={labels.vat}
							options={[
								{ value: '', label: labels.choose },
								...vatRates.map(value => ({
									value: String(value), label: percent.format(value / 100)
								}))
							]}
							value={rate}
							onchange={(event) => { vat = event.currentTarget.value; feedback = 'editing'; }}
							disabled={pending || red}
						/>
						{#if red}
							<Select
								label={labels.reason}
								options={[
									{ value: '', label: labels.choose },
									...reasons.map(value => ({ value, label: labels.reasons[value] }))
								]}
								bind:value={reason}
								onchange={() => { feedback = 'editing'; }}
								disabled={pending || original?.redLetterStatus !== 'eligible'}
							/>
						{/if}
					</div>
					<div class="actions">
						<Button disabled={pending || !result.ok} onclick={() => void preview()}>
							{labels.preview}
						</Button>
						<Button variant="secondary" disabled={pending} onclick={reset}>{labels.reset}</Button>
					</div>
					<p role="status" aria-live="polite" aria-atomic="true">
						{#if red && original}
							{labels.redStatus[original.redLetterStatus]} ·
						{/if}
						{#if pending}
							{labels.busy}
						{:else if feedback === 'failed'}
							{labels.failed}
						{:else if !result.ok}
							{red && !originals.length ? labels.empty : labels.issues[result.issue]}
						{:else}
							{#if feedback === 'ready'}{labels.ready} · {/if}
							{labels[result.preview.kind]} · {percent.format(result.preview.vatRate / 100)}
							{#if result.preview.kind === 'red'}
								· <bdi>{result.preview.originalNumber}</bdi> · {labels.reasons[result.preview.reason]}
							{/if}
						{/if}
					</p>
				</div>
			</Card>
		</section>
		<section lang={$locale} aria-label={labels.bank}>
			<Card title={labels.bank}>
				<div class="connection" aria-live="polite" aria-atomic="true">
					<Badge
						dot
						variant={view.bank.status === 'connected' ? 'success'
							: view.bank.status === 'error' ? 'danger' : 'warning'}
						label={labels.connection[view.bank.status]}
					/>
					<p>{checked ? `${labels.checked} ${checked} UTC` : labels.unknown}</p>
				</div>
			</Card>
		</section>
	{:else}
		<p lang={$locale} role="status" aria-live="polite">{labels.unavailable}</p>
	{/if}
{/if}

<style>
	section {
		min-width: 0;
		overflow-wrap: anywhere;
	}

	section + section {
		margin-block-start: var(--space-4);
	}

	.stack,
	.fields {
		display: grid;
		gap: var(--space-3);
		grid-template-columns: minmax(0, 1fr);
	}

	.fields {
		grid-template-columns: repeat(auto-fit, minmax(min(100%, calc(var(--space-16) * 4)), 1fr));
		align-items: start;
	}

	.actions,
	.connection {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
	}

	p {
		margin: 0;
		color: var(--text-secondary);
		font-size: var(--text-sm);
		font-variant-numeric: tabular-nums;
	}

	p[role='status'] {
		color: var(--text-primary);
	}
</style>
