<svelte:options runes={true} />

<script lang="ts">
	import { Card, Select } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import {
		isJournalFailurePolicy, validateJournalEvidence,
		type JournalEvidence, type JournalFailurePolicy
	} from './journalPolicy';
	import { messages } from './messages';

	interface Props {
		evidence: JournalEvidence | null;
		/** Local draft, defaulting to the worker's dead-letter policy. */
		policy?: JournalFailurePolicy;
	}

	let { evidence, policy = $bindable('defer') }: Props = $props();
	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const summary = $derived(validateJournalEvidence(evidence));
	const selection = $derived(isJournalFailurePolicy(policy) ? policy : '');
	const options = $derived([
		...(selection ? [] : [{ value: '', label: copy.choose }]),
		{ value: 'defer', label: copy.defer },
		{ value: 'fail_closed', label: copy.fail_closed }
	]);
	const review = $derived(summary?.missing.map(key => copy[key]).join($locale === 'zh' ? '、' : ', '));
	const effect = $derived(selection === 'defer' ? copy.deferHint
		: selection === 'fail_closed' ? copy.failClosedHint : copy.invalidPolicy);

	function selectPolicy(value: string) {
		if (isJournalFailurePolicy(value)) policy = value;
	}
</script>

<section lang={$locale} aria-label={copy.title}>
	<Card title={copy.title}>
		<div class="policy">
			<Select label={copy.policy} {options} bind:value={() => selection, selectPolicy}
				aria-invalid={!selection} aria-describedby="{uid}-effect {uid}-draft" />
			<p id="{uid}-draft">{copy.draft}</p>
		</div>
		<div role="status" aria-live="polite" aria-atomic="true">
			<p id="{uid}-effect" class:warning={!selection}>{effect}</p>
			<div class="evidence">
				{#if summary}
					<h3 class="result" class:warning={!summary.complete}>
						{summary.complete ? copy.complete : copy.incomplete}
					</h3>
					{#if review}
						<p>{copy.review}{$locale === 'zh' ? '：' : ': '}{review}</p>
					{/if}
					<dl class="counts">
						{#each summary.counts as entry (entry.role)}
							<div>
								<dt>{copy[entry.role]}</dt>
								<dd>{entry.count === null ? copy.unknown : copy.numbers.format(entry.count)}</dd>
							</div>
						{/each}
					</dl>
					<dl class="digest">
						<dt>{copy.digest}</dt>
						<dd class="result" class:warning={summary.digest !== 'match'}
							class:pending={summary.digest === 'uncompared'}>
							{copy[summary.digest]}
						</dd>
					</dl>
				{:else}
					<p>{copy.unavailable}</p>
				{/if}
			</div>
		</div>
	</Card>
</section>

<style>
	section {
		min-width: 0;
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	.policy, .evidence {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-2);
	}
	.policy { margin-block-end: var(--space-1); }
	p, h3, dl, dd { margin: 0; }
	p, dt { color: var(--text-secondary); }
	p { max-width: 72ch; }
	.evidence {
		margin-block-start: var(--space-4);
		padding-block-start: var(--space-3);
		border-block-start: thin solid var(--border-subtle);
	}
	h3 { font-size: var(--text-md); }
	.counts {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(15ch, 100%), 1fr));
		gap: var(--space-2);
		padding-block: var(--space-1);
	}
	.counts dd {
		font-variant-numeric: tabular-nums;
		font-size: var(--text-md);
		font-weight: var(--weight-semibold);
	}
	.digest {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-1) var(--space-3);
	}
	.result {
		display: flex;
		align-items: center;
		gap: var(--space-2);
	}
	.result::before {
		content: '';
		flex: none;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		background: var(--success-solid);
	}
	.warning { color: var(--danger-fg); }
	.result.warning::before { background: var(--danger-solid); }
	.pending { color: var(--text-secondary); }
	.result.pending::before { background: var(--warning-solid); }
</style>
