<svelte:options runes={true} />

<script lang="ts">
	import { replayRule, type RuleReplayInput, type RuleReplayResult, type RuleConditionGroup } from '$lib/api/rules';
	import { Button } from '$lib/components/ui';
	import { t } from '$lib/i18n';
	import { authGeneration } from '$lib/stores/auth';
	import { fitsConditions, validPreview, withException } from './program';
	import Icon from '$lib/components/Icon.svelte';

	let { candidate, excluded, onexclude, locked, requireClear = false, incomplete, reviewed = $bindable(null) }: {
		candidate: RuleReplayInput | null;
		requireClear?: boolean;
		incomplete?: string;
		reviewed: RuleReplayInput | null;
		excluded: boolean;
		locked: boolean;
		onexclude?: (group: RuleConditionGroup | null) => void;
	} = $props();
	let result = $state.raw<RuleReplayResult | null>(null);
	let failed = $state(false);
	let retry = $state(0);
	const overLimit = $derived(!!candidate && !excluded && !!result?.suggestedException &&
		!fitsConditions(withException(candidate.conditions, result.suggestedException)));

	$effect(() => {
		const current = candidate;
		const input = $state.snapshot(current);
		const strict = requireClear;
		void $authGeneration;
		void retry;
		result = null;
		failed = false;
		reviewed = null;
		if (!input) return;
		const request = new AbortController();
		const timer = setTimeout(() => {
			void replayRule(input, request.signal).then(
				(data) => {
					if (request.signal.aborted) return;
					const valid = validPreview(data);
					if (valid) result = data;
					else failed = true;
					const clear = valid && data.matchCount > 0 && data.hurtCount === 0;
					reviewed = !strict || clear ? current : null;
				},
				() => {
					if (request.signal.aborted) return;
					failed = true;
					reviewed = strict ? null : current;
				}
			);
		}, 250);
		return () => {
			clearTimeout(timer);
			request.abort();
		};
	});
</script>

<section aria-label={t('rules.preview.title')}>
	<strong>{t('rules.preview.title')}</strong>
	<p>{t('rules.preview.scope')}</p>
	<div aria-live="polite" aria-atomic="true">
		{#if !candidate}
			{incomplete ?? t('policyReplay.invalid')}
		{:else if failed}
			{t('rules.preview.failed')}
			<Button variant="secondary" disabled={locked} onclick={() => retry++}>{t('common.retry')}</Button>
		{:else if result}
			<p>{t('rules.preview.count', { count: String(result.matchCount), total: String(result.totalScanned) })}</p>
			{#if result.hurtCount > 0}
				<strong class="warning">{t('rules.preview.hurt', { count: String(result.hurtCount) })}</strong>
			{/if}
		{:else}
			{t('rules.preview.loading')}
		{/if}
	</div>
	{#if !onexclude}
		<p>{t('rules.preview.organizeOnly')}</p>
	{:else if excluded || result?.suggestedException}
		<div>
			<Button variant="secondary" aria-pressed={excluded} disabled={overLimit || locked}
				onclick={() => onexclude?.(excluded ? null : result?.suggestedException ?? null)}>
				{#if excluded}<Icon name="CheckCircle" size={16} strokeWidth={1.75} />{/if}
				{t('rules.preview.exclude')}
			</Button>
		</div>
		{#if overLimit}<p>{t('rules.preview.limit')}</p>{/if}
		{#if excluded}<p>{t('rules.preview.excluded')}</p>{/if}
	{/if}
	{#if result}
		{#if result.hurtMatches.length > 0}
			<ul>
				{#each result.hurtMatches as message (message.receivedAt + '/' + message.messageId)}
					<li>
						<bdi>{message.subject || t('rules.preview.noSubject')}</bdi>
						<bdi>{message.fromAddr}</bdi>
						<span>{message.reasons.map(reason => t('rules.preview.' + reason)).join(' · ')}</span>
					</li>
				{/each}
			</ul>
		{/if}
		{#if result.sampleMatches.length > 0}
			<details>
				<summary>{t('rules.preview.samples')}</summary>
				<ul>
					{#each result.sampleMatches as message (message.receivedAt + '/' + message.messageId)}
						<li>
							<bdi>{message.subject || t('rules.preview.noSubject')}</bdi>
							<bdi>{message.fromAddr}</bdi>
						</li>
					{/each}
				</ul>
			</details>
		{/if}
	{/if}
</section>

<style>
	section {
		display: grid;
		gap: var(--space-2);
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		padding: var(--space-3);
		font-size: var(--text-sm);
		color: var(--text-primary);
		overflow-wrap: anywhere;
	}

	p, ul {
		margin: 0;
	}

	section > p, li :last-child {
		color: var(--text-secondary);
	}

	.warning {
		display: block;
		color: var(--warning-fg);
		background: var(--warning-bg);
		margin-top: var(--space-2);
		padding: var(--space-2);
		border-radius: var(--radius-sm);
	}

	ul {
		max-height: calc(var(--row-height) * 5);
		overflow-y: auto;
		list-style: none;
		padding: 0;
	}

	li {
		display: grid;
		padding: var(--space-2) 0;
		border-bottom: 1px solid var(--border-subtle);
	}

	summary {
		cursor: pointer;
		color: var(--link);
	}
</style>
