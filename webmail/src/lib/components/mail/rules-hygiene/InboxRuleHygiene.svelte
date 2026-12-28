<svelte:options runes={true} />

<script lang="ts">
	import { Badge } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import type { RuleHealthScope } from '$lib/rules/ruleHealthDiagnostics';
	import { copy } from './copy';
	import { reviewInboxRules, type InboxRuleSnapshot } from './hygiene';

	let { viewer, snapshot }: {
		viewer: RuleHealthScope | null;
		snapshot: InboxRuleSnapshot | null;
	} = $props();

	const uid = $props.id();
	const words = $derived(copy[$locale]);
	const list = $derived(new Intl.ListFormat($locale));
	const review = $derived(reviewInboxRules(viewer, snapshot));

	function relatedRule(id: number): string {
		const name = review?.names.get(id);
		return name ? `${words.rule(id)} (${name})` : words.rule(id);
	}
</script>

{#if viewer && snapshot?.diagnosticsEnabled === true}
	<section lang={$locale} aria-labelledby={uid}>
		<h2 id={uid}>{words.title}</h2>
		<div role="status" aria-atomic="true">
			{#if !review}
				{words.unavailable}
			{:else if !review.enabled}
				{words.empty}
			{:else}
				{#if review.findings.length}
					{words.summary(review.findings.length)}
				{:else if !review.incomplete}
					{words.clear}
				{/if}
				{#if review.incomplete}
					<p>{words.incomplete}</p>
				{/if}
			{/if}
		</div>

		{#if review && review.findings.length}
			<ul>
				{#each review.findings as finding (finding.kind + '-' + finding.ruleId)}
					{@const blocked = finding.kind === 'silent-external-forward'}
					{@const message = words.findings[finding.kind]}
					{@const name = review.names.get(finding.ruleId)}
					<li>
						<div class="heading">
							<Badge dot variant={blocked ? 'danger' : 'warning'}
								label={blocked ? words.blocked : words.warning} />
							<h3>{message.title}</h3>
						</div>
						<strong>
							{words.rule(finding.ruleId)}
							{#if name}<bdi>{name}</bdi>{/if}
						</strong>
						<p>{message.detail(list.format(finding.relatedRuleIds.map(relatedRule)))}</p>
					</li>
				{/each}
			</ul>
		{/if}
	</section>
{/if}

<style>
	section {
		min-width: 0;
		padding: var(--space-3);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
		line-height: var(--leading-normal);
		overflow-wrap: anywhere;
	}

	h2,
	h3,
	p,
	ul {
		margin: 0;
	}

	h2 {
		font-size: var(--text-lg);
	}

	h3 {
		font-size: var(--text-md);
	}

	h2,
	h3,
	strong {
		font-weight: var(--weight-semibold);
	}

	[role="status"],
	p {
		color: var(--text-secondary);
	}

	ul {
		padding: 0;
		list-style: none;
	}

	li {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-1);
		margin-block-start: var(--space-3);
		padding-block-start: var(--space-3);
		border-block-start: 1px solid var(--border-default);
	}

	.heading,
	strong {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-1) var(--space-2);
	}

	@media (forced-colors: active) {
		section,
		li {
			border-color: CanvasText;
		}
	}
</style>
