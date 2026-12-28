<svelte:options runes={true} />

<script lang="ts">
	import { Card, Radio, Switch } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { copy } from './copy';
	import { createPreview, destinations, permissions, previewDelegation, sendModes } from './state';

	const uid = $props.id();
	const words = $derived(copy[$locale]);
	const draft = $state(createPreview());
	const preview = $derived(previewDelegation(draft));
</script>

<section lang={$locale} aria-label={words.title}>
	<Card title={words.title}>
		<p>{words.intro}</p>
		<div class="settings">
			<fieldset>
				<legend>{words.permissions}</legend>
				{#each permissions as permission (permission)}
					<Switch
						label={words.labels[permission]}
						aria-describedby="{uid}-{permission}"
						bind:checked={draft.grants[permission]}
					/>
					<p id="{uid}-{permission}" class="hint">{words.hints[permission]}</p>
				{/each}
			</fieldset>

			<fieldset>
				<legend>{words.copies}</legend>
				<div class="destinations">
					{#each destinations as destination (destination)}
						<Radio
							name="{uid}-destination"
							value={destination}
							label={words.destinations[destination]}
							checked={draft.destination === destination}
							onchange={() => (draft.destination = destination)}
						/>
					{/each}
				</div>
				<p id="{uid}-rule">{words.rule}</p>
				{#each sendModes as mode (mode)}
					<Switch
						label={words.flags[mode]}
						aria-describedby="{uid}-rule"
						bind:checked={draft.copyToDelegator[mode]}
					/>
				{/each}
			</fieldset>
		</div>

		<div role="status" aria-live="polite" aria-atomic="true" aria-label={words.result}>
			<h3>{words.result}</h3>
			<dl>
				<div>
					<dt>{words.labels.fullAccess}</dt>
					<dd>{preview.canManage ? words.manage : words.noManage}</dd>
				</div>
				{#each preview.sending as row (row.mode)}
					<div>
						<dt>{words.labels[row.mode]}</dt>
						<dd class:blocked={row.granted && !row.canSend}>
							{!row.granted ? words.denied : row.canSend ? words.allowed : words.blocked}
							{words.policy[row.policy]}
						</dd>
					</div>
				{/each}
			</dl>
		</div>
	</Card>
</section>

<style>
	section {
		min-width: 0;
		overflow-wrap: anywhere;
		color: var(--text-primary);
		font-size: var(--text-sm);
		line-height: var(--leading-normal);
	}

	h3, p, dl, dd, fieldset {
		margin: 0;
	}

	p, dd {
		color: var(--text-secondary);
	}

	.settings, dl {
		display: grid;
		gap: var(--space-3) var(--space-6);
	}

	.settings {
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 36ch), 1fr));
		margin-block: var(--space-4);
	}

	fieldset, legend {
		border: 0;
		padding: 0;
		min-width: 0;
	}

	legend, h3, dt {
		font-weight: var(--weight-semibold);
	}

	legend, h3 {
		font-size: var(--text-md);
		margin-bottom: var(--space-1);
	}

	.hint {
		margin-inline-start: calc(var(--switch-track-width) + var(--space-2));
	}

	.hint + :global(.sj-switch) {
		margin-top: var(--space-2);
	}

	.destinations {
		display: flex;
		flex-wrap: wrap;
		column-gap: var(--space-4);
		margin-bottom: var(--space-2);
	}

	fieldset :global(.sj-switch), .destinations :global(.radio) {
		display: flex;
		min-height: var(--touch-target-min);
		max-width: 100%;
	}

	[role="status"] {
		background: var(--surface-sunken);
		padding: var(--space-3);
		border-radius: var(--radius-sm);
	}

	dl {
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 24ch), 1fr));
	}

	.blocked {
		color: var(--danger-fg);
	}
</style>
