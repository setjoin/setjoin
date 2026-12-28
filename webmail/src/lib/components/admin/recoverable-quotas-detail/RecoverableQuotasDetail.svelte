<svelte:options runes={true} />

<script lang="ts">
	import { Button, Card, Checkbox, Input } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import { sample, type Preview } from './preview';
	import { inspectChain, maxMiB, resetOverrides, thresholds, validateQuota, type Threshold } from './validator';

	let { snapshot }: { snapshot?: Preview } = $props();
	const uid = $props.id();
	const source = $derived(snapshot ?? sample);
	const text = $derived(copy[$locale]);
	const formats = $derived({
		language: $locale,
		number: new Intl.NumberFormat(localeCode()),
		list: new Intl.ListFormat(localeCode()),
		date: new Intl.DateTimeFormat(localeCode(), {
			dateStyle: 'medium', timeStyle: 'medium', timeZone: 'UTC'
		})
	});

	const chain = $derived(inspectChain(source.versions));
	let selected = $derived(chain.rows?.at(-1)?.revision);
	const current = $derived(chain.rows?.find(row => row.revision === selected));

	// Local replacements leave the supplied snapshot untouched. A new snapshot
	// starts a fresh draft, while changing language keeps the current inspection.
	let used = $derived(source.quota.used);
	let overrides = $derived(source.quota.overrides);
	const result = $derived(validateQuota(source.defaults, { used, overrides }));
	const inherited = $derived(thresholds.filter(key => overrides[key] === null).length);
	const origin = $derived(inherited === thresholds.length ? text.inherited
		: inherited === 0 ? text.custom : text.mixed);

	function setLimit(key: Threshold, value: string | null) {
		overrides = { ...overrides, [key]: value };
	}

	function range(min: number) {
		return text.range.replace('{min}', String(min)).replace('{max}', formats.number.format(maxMiB));
	}
</script>

<div class="detail" lang={formats.language}>
	<p class="hint">
		{#if !snapshot}<strong>{text.sample}</strong> · {/if}{text.preview}
	</p>

	<section aria-labelledby="{uid}-chain">
		<h2 id="{uid}-chain">{text.chain}</h2>
		{#if chain.rows}
			<ol>
				{#each chain.rows as row (row.revision)}
					<li>
						<Button
							variant={selected === row.revision ? 'primary' : 'secondary'}
							aria-pressed={selected === row.revision}
							onclick={() => selected = row.revision}
						>
							{text.version} {formats.number.format(row.revision)}
						</Button>
						<span>{text[row.folder]}</span>
						<span>{formats.date.format(row.capturedAt * 1000)} UTC</span>
						<span>{formats.number.format(row.bytes)} {text.bytes}</span>
					</li>
				{/each}
			</ol>
		{/if}
		<p role="status" aria-live="polite" aria-atomic="true"
			class:blocked={current?.holds.blocked || chain.error === 'brokenChain'}>
			{#if current}
				<strong>{text.version} {formats.number.format(current.revision)}</strong>
				· {current.holds.blocked ? text.blocked : text.clear}
				{#if current.holds.active.length}
					<span>{text.active} · {formats.list.format(current.holds.active.map(key => text[key]))}</span>
				{/if}
				{#if current.holds.unknown.length}
					<span>{text.unknown} · {formats.list.format(current.holds.unknown.map(key => text[key]))}</span>
				{/if}
			{:else if chain.error}
				{text[chain.error]}
			{/if}
		</p>
	</section>

	<section aria-labelledby="{uid}-quota">
		<Card>
			<div class="header">
				<h2 id="{uid}-quota">{text.quota}</h2>
				<Button variant="secondary" disabled={inherited === thresholds.length}
					onclick={() => overrides = resetOverrides()}>{text.reset}</Button>
			</div>
			<div class="usage">
				<Input label={text.used} type="text" inputmode="numeric" pattern="[0-9]+" required
					bind:value={used} error={result.level === 'invalid' && result.invalidUsage ? range(0) : undefined} />
				<p id="{uid}-result" role="status" aria-live="polite" aria-atomic="true"
					class:warning={result.level === 'IssueWarning'}
					class:blocked={result.level !== 'normal' && result.level !== 'IssueWarning'}>
					<strong>{origin}</strong> · {text.levels[result.level]}
				</p>
			</div>
			<p class="hint" id="{uid}-order">{text.order}</p>
			<div class="limits">
				{#each thresholds as key (key)}
					{@const fromDefault = overrides[key] === null}
					{@const invalid = result.invalid.includes(key)}
					{@const orderError = result.level === 'unordered' && invalid}
					<div class="limit">
						<Input label="{text.labels[key]} (MiB)" type="text" inputmode="numeric"
							pattern="[0-9]+" required disabled={fromDefault}
							value={overrides[key] ?? source.defaults[key]}
							oninput={event => setLimit(key, event.currentTarget.value)}
							error={result.level === 'invalid' && invalid ? (fromDefault ? text.badDefault : range(1)) : undefined}
							aria-invalid={orderError}
							aria-describedby={uid + (orderError ? '-result' : '-order')}
						/>
						<div class="inheritance">
							<Checkbox label={text.inherit} ariaLabel="{text.inherit} · {text.labels[key]}"
								checked={fromDefault}
								onchange={event => setLimit(key, event.currentTarget.checked ? null : source.defaults[key])}
							/>
							<span class="hint">{source.defaults[key]} MiB</span>
						</div>
					</div>
				{/each}
			</div>
		</Card>
	</section>
</div>

<style>
	.detail {
		display: grid;
		gap: var(--space-4);
		color: var(--text-primary);
		font-size: var(--text-md);
		line-height: var(--leading-normal);
		font-variant-numeric: tabular-nums;
		overflow-wrap: anywhere;
	}

	section, .limit { min-width: 0; }

	h2, p, ol { margin: 0; }

	h2 {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
	}

	.hint, li {
		color: var(--text-secondary);
		font-size: var(--text-sm);
	}

	ol {
		list-style: none;
		padding: 0;
		margin-block: var(--space-2);
	}

	li, .header, .usage, .inheritance {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2) var(--space-4);
	}

	li {
		padding-block: var(--list-item-py);
		border-block-end: thin solid var(--border-subtle);
	}

	li span:first-of-type { flex: 1 1 var(--menu-min-width); color: var(--text-primary); }
	li span:last-of-type { text-align: end; min-width: var(--space-16); }

	.header { justify-content: space-between; }
	.inheritance { gap: var(--space-1) var(--space-2); }
	.usage { margin-block: var(--space-4); }
	.usage p { flex: 1 1 var(--sidebar-width); }
	[role='status'] span { display: block; }

	[role='status']::before {
		content: '';
		display: inline-block;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: currentcolor;
	}

	.blocked { color: var(--danger-fg); }
	.warning { color: var(--warning-fg); }

	.limits {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, var(--sidebar-width)), 1fr));
		gap: var(--space-3);
		margin-block-start: var(--space-3);
	}

	.limit {
		display: grid;
		align-content: start;
		gap: var(--space-2);
	}

	@media (pointer: coarse), (max-width: 48rem) {
		.limit :global(.sj-check) { min-height: var(--touch-target-min); }
	}
</style>
