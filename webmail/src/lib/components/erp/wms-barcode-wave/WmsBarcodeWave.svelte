<svelte:options runes={true} />

<script lang="ts">
	import { Badge, Button, Card, Input, Select } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import { products, rules, sampleWaves } from './preview';
	import { previewPutaway, validateScan, type PickLine, type PickPreview, type ScanError } from './validator';

	let {
		enabled = false,
		companyId,
		identityKey,
		capabilityKey,
		scopeKey,
		onPickPreview
	}: {
		enabled?: boolean;
		/** Supply stable, opaque keys for each context that can change while mounted. */
		companyId?: string;
		identityKey?: string;
		capabilityKey?: string;
		scopeKey?: string;
		/** Local preview observer only. This is not an inventory command. */
		onPickPreview?: (pick: PickPreview) => void;
	} = $props();

	const uid = $props.id();
	const labels = $derived(copy[$locale]);
	const timestamp = $derived.by(() => {
		void $locale;
		return new Intl.DateTimeFormat(localeCode(), {
			timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'short', hourCycle: 'h23'
		});
	});

	let waveId = $state(sampleWaves[0].id);
	let batchId = $state(sampleWaves[0].batches[0].id);
	let progress = $state<Partial<Record<string, PickLine[]>>>({});
	let barcode = $state('');
	let feedback = $state<ScanError | PickPreview | null>(null);
	let sku = $state(products[0].sku);
	let quantity = $state('1');

	const wave = $derived(sampleWaves.find(item => item.id === waveId) ?? sampleWaves[0]);
	const batch = $derived(wave.batches.find(item => item.id === batchId) ?? wave.batches[0]);
	const key = $derived(wave.id + '/' + batch.id);
	const queue = $derived(progress[key] ?? batch.lines);
	const next = $derived(queue.find(line => line.picked < line.required));
	const picked = $derived(queue.reduce((sum, line) => sum + line.picked, 0));
	const required = $derived(queue.reduce((sum, line) => sum + line.required, 0));
	const product = $derived(products.find(item => item.sku === sku) ?? products[0]);
	const destination = $derived(previewPutaway(product, quantity, rules));

	function clearScan() {
		barcode = '';
		feedback = null;
	}

	function reset() {
		waveId = sampleWaves[0].id;
		batchId = sampleWaves[0].batches[0].id;
		progress = {};
		sku = products[0].sku;
		quantity = '1';
		clearScan();
	}

	let previousContext: string | undefined;
	$effect.pre(() => {
		const context = JSON.stringify([enabled, companyId, identityKey, capabilityKey, scopeKey]);
		if (context === previousContext) return;
		previousContext = context;
		reset();
	});

	function scan(event: SubmitEvent & { currentTarget: HTMLFormElement }) {
		event.preventDefault();
		if (!enabled || !next) return;
		const input = event.currentTarget.elements.namedItem('barcode');
		// Only a fresh input event clears the previous pick for another unit.
		if (feedback && typeof feedback !== 'string') {
			if (input instanceof HTMLInputElement) input.focus();
			return;
		}
		const result = validateScan(barcode, queue, products);
		if (!result.ok) {
			feedback = result.error;
			if (input instanceof HTMLInputElement) {
				input.focus();
				input.select();
			}
			return;
		}

		// Snapshot the completed action before advancing to a different line.
		const line = result.line;
		const pick: PickPreview = {
			waveId: wave.id, batchId: batch.id, sku: line.sku, bin: line.bin,
			picked: line.picked, required: line.required
		};
		progress[key] = queue.map((item, index) => index === result.index ? line : item);
		feedback = pick;
		barcode = '';
		if (!next) {
			const selector = wave.batches.length > 1 ? '-batch' : '-wave';
			document.getElementById(uid + selector)?.focus();
		} else if (input instanceof HTMLInputElement) {
			input.focus();
		}
		onPickPreview?.(pick);
	}
</script>

{#if enabled}
	<div class="preview">
		<section lang={$locale} aria-label={labels.queue}>
			<Card title={labels.queue}>
				<div class="stack">
					<p class="hint">{labels.preview}</p>
					<div class="fields">
						<Select
							id="{uid}-wave"
							label={labels.wave}
							options={sampleWaves.map(item => item.id)}
							bind:value={waveId}
							onchange={(event) => {
								const id = event.currentTarget.value;
								const selected = sampleWaves.find(item => item.id === id);
								if (selected) batchId = selected.batches[0].id;
								clearScan();
							}}
						/>
						<Select
							id="{uid}-batch"
							label={labels.batch}
							options={wave.batches.map(item => item.id)}
							bind:value={batchId}
							onchange={clearScan}
						/>
					</div>
					<div class="row">
						<span>{labels.units} <strong>{picked} / {required}</strong></span>
						<span class="hint">
							{labels.due} <time datetime={wave.due}>{timestamp.format(Date.parse(wave.due))} UTC</time>
						</span>
					</div>
					<ol aria-label={labels.queue}>
						{#each queue as line (line.bin)}
							{@const done = line.picked === line.required}
							<li class="row" aria-current={line === next ? 'step' : undefined}>
								<div class="item">
									<strong>{line.sku}</strong>
									<span>{labels.bin} {line.bin}</span>
									<code>{line.gtin}</code>
								</div>
								<div class="item">
									<span>{line.picked} / {line.required}</span>
									<Badge
										dot
										variant={done ? 'success' : line === next ? 'accent' : 'neutral'}
										label={done ? labels.done : line === next ? labels.next : labels.waiting}
									/>
								</div>
							</li>
						{/each}
					</ol>
					<form onsubmit={scan} novalidate>
						<div class="entry">
							<Input
								label={labels.barcode}
								name="barcode"
								mono
								inputmode="numeric"
								autocomplete="off"
								bind:value={barcode}
								disabled={!next}
								aria-invalid={typeof feedback === 'string'}
								aria-describedby="{uid}-scan-status"
								oninput={() => { feedback = null; }}
							/>
						</div>
						<Button type="submit" disabled={!next}>{labels.scan}</Button>
						<Button variant="secondary" onclick={reset}>{labels.reset}</Button>
					</form>
					<p id="{uid}-scan-status" role="status" aria-live="polite" aria-atomic="true"
						class:error={typeof feedback === 'string'}>
						{#if typeof feedback === 'string'}
							{labels[feedback]}
						{:else if feedback}
							{labels.accepted(feedback.sku, feedback.picked, feedback.required)}
						{:else if next}
							{labels.ready}
						{/if}
						{#if !next}{labels.complete}{/if}
					</p>
				</div>
			</Card>
		</section>

		<section lang={$locale} aria-label={labels.putaway}>
			<Card title={labels.putaway}>
				<div class="stack">
					<div class="fields">
						<Select label={labels.product} options={products.map(item => item.sku)} bind:value={sku} />
						<Input
							label={labels.quantity}
							inputmode="numeric"
							bind:value={quantity}
							aria-invalid={destination.kind === 'invalidQuantity'}
							aria-describedby="{uid}-putaway-status"
						/>
					</div>
					<p id="{uid}-putaway-status" role="status" aria-live="polite" aria-atomic="true"
						class:error={!('bin' in destination)}>
						{#if 'bin' in destination}
							<strong>{labels.bin} {destination.bin}</strong>
							· {labels[destination.kind]} · {labels.available} {destination.available}
						{:else}
							{labels[destination.kind]}
						{/if}
					</p>
				</div>
			</Card>
		</section>
	</div>
{/if}

<style>
	.preview, .stack, .fields, ol {
		display: grid;
		gap: var(--space-3);
		min-width: 0;
	}

	.preview {
		color: var(--text-primary);
		overflow-wrap: anywhere;
	}

	.fields {
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 20ch), 1fr));
	}

	.row, .item, form {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
	}

	.row {
		justify-content: space-between;
	}

	form {
		align-items: end;
	}

	.entry {
		flex: 1 1 20ch;
		min-width: 0;
	}

	p, ol {
		margin: 0;
		padding: 0;
	}

	ol {
		list-style: none;
		gap: var(--space-1);
	}

	li {
		padding: var(--space-2) var(--space-3);
		border-radius: var(--radius-sm);
		background: var(--surface-page);
	}

	li[aria-current] {
		background: var(--surface-selected);
		color: var(--accent-fg-on-subtle);
	}

	code {
		font-family: var(--font-mono);
	}

	.hint {
		font-size: var(--text-sm);
		color: var(--text-caption);
	}

	.error {
		color: var(--danger-fg);
	}
</style>
