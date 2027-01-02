<svelte:options runes={true} />

<script lang="ts">
	import { Badge, Card, Checkbox } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import {
		discrepancies, rollbackWindow, totals, validDigest, validateCutover, verifyEvidence,
		type Check, type CutoverBatch, type CutoverEvidence, type Review
	} from './cutover';

	interface Props {
		batch: CutoverBatch;
		evidence: CutoverEvidence;
	}

	let { batch: batchProp, evidence: evidenceProp }: Props = $props();
	const batch = $derived(batchProp);
	const evidence = $derived(evidenceProp);
	const text = $derived(copy[$locale]);
	const formats = $derived({
		lang: $locale,
		time: new Intl.DateTimeFormat(localeCode(), {
			dateStyle: 'medium', timeStyle: 'medium', timeZone: 'UTC', hourCycle: 'h23'
		}),
		number: new Intl.NumberFormat(localeCode())
	});

	const report = $derived(verifyEvidence(batch, evidence));
	let now = $state(Math.floor(Date.now() / 1000));
	const windowState = $derived(rollbackWindow(batch, now));
	// Align with Unix-second boundaries even when mounted partway through a second.
	$effect.pre(() => {
		let timer: ReturnType<typeof setTimeout>;
		function update() {
			const ms = Date.now();
			const seconds = Math.floor(ms / 1000);
			now = seconds;
			const state = rollbackWindow(batch, seconds);
			if (state !== 'scheduled' && state !== 'open') return;
			const boundary = state === 'scheduled' ? batch.cutoverAt : batch.rollbackUntil;
			timer = setTimeout(update, Math.min(boundary * 1000 - ms, 60_000));
		}
		update();
		return () => clearTimeout(timer);
	});

	// Scope confirmations to the exact evidence and window, independent of locale and clock ticks.
	const scope = $derived({ report, windowState });
	let review = $state.raw<{ scope: typeof scope; answers: Review }>();
	const answers: Review = $derived(review?.scope === scope ? review.answers : {});
	const result = $derived(validateCutover(report, windowState, answers));

	function mark(key: Check, input: HTMLInputElement) {
		now = Math.floor(Date.now() / 1000);
		if (!result.blocker) review = { scope, answers: { ...answers, [key]: input.checked } };
		else input.checked = answers[key] === true;
	}
</script>

<section lang={formats.lang} aria-label={text.title}>
<Card title={text.title}>
	<div class="checklist">
		<p>{text.intro}</p>
		<div class="summary" role="status" aria-live="polite" aria-atomic="true">
			{#if result.blocker}
				<Badge dot variant="danger" label={text.blocked} />
				<span>{text[result.blocker]}</span>
			{:else if result.ready}
				<Badge dot variant="success" label={text.ready} />
				<span>{text.clean}</span>
			{:else}
				<Badge dot variant="info" label={text.progress} />
				<strong>{result.completed} / {report.required.length}</strong>
			{/if}
		</div>

		<section>
			<h3>{evidence.phase === 'postCutover' ? text.postCutover : text.cutover}</h3>
			<dl>
				<div><dt>{text.batch}</dt><dd><code>{batch.batchId}</code></dd></div>
				<div><dt>{text.run}</dt><dd><code>{batch.runId}</code></dd></div>
				<div><dt>{text.epoch}</dt><dd>{batch.authorityEpoch}</dd></div>
			</dl>
			<dl class="digests">
				<div>
					<dt>{text.pinned}</dt>
					<dd><code>{validDigest(batch.sha256) ? batch.sha256 : text.unknown}</code></dd>
				</div>
				<div>
					<dt>{text.measured}</dt>
					<dd><code>{validDigest(evidence.measuredSha256) ? evidence.measuredSha256 : text.unknown}</code></dd>
				</div>
			</dl>
			{#if report.blocker !== 'scope' && report.blocker !== 'digest'}
				<strong class="match">{text.match}</strong>
			{/if}
		</section>

		<section>
			<h3>{text.window}</h3>
			{#if windowState !== 'invalidWindow'}
				<dl>
					<div><dt>{text.start}</dt><dd>{formats.time.format(batch.cutoverAt * 1000)}</dd></div>
					<div><dt>{text.end}</dt><dd>{formats.time.format(batch.rollbackUntil * 1000)}</dd></div>
				</dl>
			{/if}
			{#if windowState === 'open'}
				<strong class="match">{text.open}</strong>
			{:else if result.blocker !== windowState}
				<p>{text[windowState]}</p>
			{/if}
		</section>

		{#if report.counts}
			{@const counts = report.counts}
			<section>
				<h3>{text.inventory}</h3>
				<dl>
					{#each totals as key (key)}
						<div><dt>{text[key]}</dt><dd>{formats.number.format(counts[key])}</dd></div>
					{/each}
				</dl>
				<dl>
					{#each discrepancies as key (key)}
						<div>
							<dt>{text[key]}</dt>
							<dd class:problem={counts[key] > 0}>{formats.number.format(counts[key])}</dd>
						</div>
					{/each}
				</dl>
			</section>
		{/if}

		<section>
			<h3>{text.review}</h3>
			{#each report.required as key (key)}
				<Checkbox
					label={text.checks[key]}
					disabled={result.blocker !== null}
					checked={answers[key] === true}
					onchange={(event) => mark(key, event.currentTarget)}
				/>
			{/each}
		</section>
	</div>
</Card>
</section>

<style>
	.checklist {
		display: grid;
		gap: var(--space-4);
		color: var(--text-primary);
		font-size: var(--text-sm);
		line-height: var(--leading-normal);
		overflow-wrap: anywhere;
	}
	p, h3, dl, dd {
		margin: 0;
	}
	p, dt {
		color: var(--text-secondary);
	}
	h3, dd {
		font-size: var(--text-md);
		font-weight: var(--weight-semibold);
	}
	.summary {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2);
		padding: var(--space-3);
		background: var(--surface-sunken);
		border-radius: var(--radius-sm);
	}
	section {
		display: grid;
		gap: var(--space-2);
		min-width: 0;
	}
	section + section {
		padding-block-start: var(--space-3);
		border-block-start: thin solid var(--border-subtle);
	}
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, var(--menu-min-width)), 1fr));
		gap: var(--space-2);
		font-variant-numeric: tabular-nums;
	}
	.digests {
		grid-template-columns: minmax(0, 1fr);
	}
	code {
		font: var(--text-sm) var(--font-mono);
	}
	.match {
		color: var(--success-fg);
	}
	.problem {
		color: var(--danger-fg);
	}
	.checklist :global(.sj-check) {
		min-height: var(--touch-target-min);
	}
</style>
