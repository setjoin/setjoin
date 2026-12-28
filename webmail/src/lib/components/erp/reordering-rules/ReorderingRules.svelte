<svelte:options runes={true} />

<script lang="ts">
	import { SvelteDate } from 'svelte/reactivity';
	import { Button, Card, Input } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { messages } from './copy';
	import { bounds, stock, validateReorderingRule, type RuleDraft } from './reorderingRules';

	/** Host snapshot for the current session. Rotate capabilityKey on grant changes. */
	interface PreviewScope {
		companyId: string;
		identityKey: string;
		capabilityKey: string;
		canPreview: boolean;
		revoked: boolean;
	}

	let { enabled = false, activeCompanyId, scope }: {
		enabled?: boolean;
		activeCompanyId?: string | null;
		scope?: PreviewScope | null;
	} = $props();

	const scopeKey = $derived.by(() => {
		if (enabled !== true || scope?.canPreview !== true || scope.revoked !== false
			|| scope.companyId !== activeCompanyId) return null;

		const keys = [scope.companyId, scope.identityKey, scope.capabilityKey];
		if (!keys.every(key => typeof key === 'string' && key.trim().length > 0)) return null;
		return JSON.stringify(keys);
	});

	const groups = [
		{ title: 'rule', hint: 'trigger', fields: bounds },
		{ title: 'inventory', hint: 'buffer', fields: stock }
	] as const;
	const metrics = ['reserveNow', 'unfilled', 'projected'] as const;

	function initialDraft(): RuleDraft {
		return {
			minimum: '0', maximum: '0', safetyStock: '0',
			onHand: '0', reserved: '0', demand: '0',
			planningDate: new SvelteDate().toISOString().slice(0, 10)
		};
	}

	let draft = $state(initialDraft());
	const copy = $derived(messages[$locale]);
	const result = $derived(validateReorderingRule(draft));
	const formats = $derived.by(() => {
		void $locale;
		return {
			date: new Intl.DateTimeFormat(localeCode(), { timeZone: 'UTC', dateStyle: 'medium' }),
			units: new Intl.NumberFormat(localeCode())
		};
	});

	function errorFor(field: keyof RuleDraft) {
		return !result.ok && result.field === field ? copy[result.issue] : undefined;
	}

	function reset() {
		draft = initialDraft();
	}

	$effect.pre(() => {
		// Track the admitted values so refreshing an unchanged snapshot preserves edits.
		void scopeKey;
		reset();
	});
</script>

{#if scopeKey !== null}
	<section lang={$locale} aria-label={copy.title}>
		<Card title={copy.title}>
			{#snippet actions()}
				<Button variant="ghost" onclick={reset}>{copy.reset}</Button>
			{/snippet}
			<div class="planner">
				<p>{copy.preview}</p>
				{#each groups as group (group.title)}
					<fieldset>
						<legend>{copy[group.title]}</legend>
						<div class="columns">
							{#each group.fields as field (field)}
								<Input
									label={copy[field]}
									inputmode="numeric"
									required
									bind:value={draft[field]}
									error={errorFor(field)}
								/>
							{/each}
						</div>
						<p>{copy[group.hint]}</p>
					</fieldset>
				{/each}
				<Input
					type="date"
					label={copy.planningDate}
					required
					bind:value={draft.planningDate}
					error={errorFor('planningDate')}
				/>
				<div class="summary" role="status" aria-live="polite" aria-atomic="true">
					{#if result.ok}
						<div class="recommendation">
							<strong>
								{#if result.reorder > 0}
									{copy.reorder} <bdi>{formats.units.format(result.reorder)}</bdi>
								{:else}
									{copy.covered}
								{/if}
							</strong>
							<time datetime={draft.planningDate}>{formats.date.format(result.dateUtc)} UTC</time>
						</div>
						<dl class="columns">
							{#each metrics as key (key)}
								<div>
									<dt>{copy[key]}</dt>
									<dd>{formats.units.format(result[key])}</dd>
								</div>
							{/each}
						</dl>
					{:else}
						<strong class="invalid">{copy[result.field]} · {copy[result.issue]}</strong>
					{/if}
				</div>
			</div>
		</Card>
	</section>
{:else if enabled === true}
	<p lang={$locale} role="status">{copy.unavailable}</p>
{/if}

<style>
	.planner {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-4);
		color: var(--text-primary);
		font-size: var(--text-md);
		line-height: var(--leading-normal);
		overflow-wrap: anywhere;
	}
	fieldset, legend, p, dl, dd {
		margin: 0;
		padding: 0;
	}
	fieldset {
		min-inline-size: 0;
		border: none;
	}
	legend, strong {
		font-weight: var(--weight-semibold);
	}
	.columns {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, calc(3 * var(--space-16))), 1fr));
		gap: var(--space-3);
		margin-block-start: var(--space-2);
	}
	fieldset p {
		margin-block-start: var(--space-2);
	}
	p, time, dt {
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}
	.summary {
		background: var(--surface-sunken);
		padding: var(--space-3);
		border-radius: var(--radius-sm);
		font-variant-numeric: tabular-nums;
	}
	.recommendation {
		display: flex;
		flex-wrap: wrap;
		align-items: baseline;
		justify-content: space-between;
		gap: var(--space-2);
		font-size: var(--text-lg);
	}
	.invalid {
		color: var(--danger-fg);
	}
</style>
