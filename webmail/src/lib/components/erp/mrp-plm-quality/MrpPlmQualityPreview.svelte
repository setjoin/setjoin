<svelte:options runes={true} />

<script lang="ts">
	import { Badge, Button, Card, Select } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { authGeneration, authIdentity, impersonating, user } from '$lib/stores/auth';
	import { copy } from './copy';
	import { canReview, validateGate } from './gate';
	import type { Decisions, ReleasePreview, ReviewContext, WorkOrder } from './gate';
	import { sampleContext, sampleOrder } from './sample';

	interface Props {
		enabled?: boolean;
		context?: ReviewContext;
		order?: WorkOrder;
		onPreview?: (preview: ReleasePreview) => void;
	}

	let { enabled = false, onPreview, ...snapshots }: Props = $props();

	// A session can change while both immutable preview snapshots stay mounted.
	const identity = $derived($user ? authIdentity($user) : null);
	const scope = $derived.by(() => {
		if (enabled !== true) return null;
		// Only omitted props use demo data. A cleared snapshot must stop the review.
		const context = 'context' in snapshots ? snapshots.context : sampleContext;
		const order = 'order' in snapshots ? snapshots.order : sampleOrder;
		if (!context || !order || !canReview(context, order)) return null;
		return { context, order, identity, generation: $authGeneration, impersonating: $impersonating };
	});

	class Draft implements Decisions {
		readonly owner: typeof scope;
		approval = $state<Decisions['approval']>('pending');
		quality = $state<Decisions['quality']>('unchecked');
		maintenance = $state<Decisions['maintenance']>('unknown');
		reviewed = $state(false);

		constructor(owner: typeof scope = null) {
			this.owner = owner;
		}
	}

	let draft = $state(new Draft());
	function reset() {
		draft = new Draft(scope);
	}
	$effect.pre(reset);

	const gate = $derived(scope && validateGate(scope.context, scope.order, draft));
	const labels = $derived(copy[$locale]);
	const dates = $derived.by(() => {
		void $locale;
		const order = scope?.order;
		if (order && (order.startAt % 60_000 !== 0 || order.equipment.maintenanceDueAt % 60_000 !== 0)) {
			return new Intl.DateTimeFormat(localeCode(), {
				timeZone: 'UTC', year: 'numeric', month: 'short', day: 'numeric', hourCycle: 'h23',
				hour: '2-digit', minute: '2-digit', second: '2-digit', fractionalSecondDigits: 3
			});
		}
		return new Intl.DateTimeFormat(localeCode(), {
			timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'short', hourCycle: 'h23'
		});
	});

	function options(...values: Decisions[keyof Decisions][]) {
		return values.map((value) => ({ value, label: labels.options[value] }));
	}

	function preview() {
		// The session may have changed before the pending pre-effect runs.
		if (draft.owner !== scope || draft.reviewed || gate?.kind !== 'ready') return;
		const receipt = gate.preview;
		draft.reviewed = true;
		onPreview?.(receipt);
	}
</script>

{#if enabled === true}
	<section lang={$locale} aria-label={labels.title}>
		<Card title={labels.title}>
			{#snippet actions()}
				<Badge variant="info" label={labels.preview} />
			{/snippet}
			{#if scope && gate && gate.kind !== 'unavailable'}
				{@const order = scope.order}
				<div class="review">
					<dl>
						<div>
							<dt>{labels.order}</dt>
							<dd>{order.id}</dd>
						</div>
						<div>
							<dt>{labels.revision}</dt>
							<dd>{order.revision}</dd>
						</div>
						<div>
							<dt>{labels.start}</dt>
							<dd>{dates.format(order.startAt)}</dd>
						</div>
						<div>
							<dt>{labels.due}</dt>
							<dd>{dates.format(order.equipment.maintenanceDueAt)}</dd>
						</div>
					</dl>
					<p>{labels.hint}</p>
					<div class="fields">
						<Select
							label={`${labels.approval} · ${order.eco.id}`}
							options={options('pending', 'approved', 'rejected')}
							bind:value={draft.approval}
							disabled={draft.reviewed}
						/>
						<Select
							label={`${labels.quality} · ${order.quality.id}`}
							options={options('unchecked', 'passed', 'failed')}
							bind:value={draft.quality}
							disabled={draft.reviewed}
						/>
						<Select
							label={`${labels.maintenance} · ${order.equipment.id}`}
							options={options('unknown', 'operational', 'servicing')}
							bind:value={draft.maintenance}
							disabled={draft.reviewed}
						/>
					</div>
					<div role="status" aria-live="polite" aria-atomic="true">
						{#if gate.kind === 'blocked'}
							<Badge variant="warning" dot label={labels.blocked} />
							<ul>
								{#each gate.blockers as reason (reason)}
									<li>{labels.reasons[reason]}</li>
								{/each}
							</ul>
						{:else}
							<strong>{draft.reviewed ? labels.reviewed : labels.ready}</strong>
						{/if}
					</div>
					<div class="actions">
						<Button onclick={preview} disabled={gate.kind !== 'ready' || draft.reviewed}>
							{labels.action}
						</Button>
						<Button variant="secondary" onclick={reset}>
							{labels.reset}
						</Button>
					</div>
				</div>
			{:else}
				<p role="status" aria-live="polite">{labels.unavailable}</p>
			{/if}
		</Card>
	</section>
{/if}

<style>
	section {
		overflow-wrap: anywhere;
		color: var(--text-primary);
		font-size: var(--text-sm);
	}

	.review {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-4);
	}

	dl,
	.fields,
	.actions {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-3) var(--space-4);
	}

	dl,
	p {
		margin: 0;
		color: var(--text-secondary);
	}

	dl > div {
		flex: 1 1 auto;
	}

	dd {
		margin: var(--space-1) 0 0;
		color: var(--text-primary);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}

	.fields {
		align-items: flex-end;
	}

	.fields > :global(.sj-select-wrap) {
		flex: 1 1 var(--menu-min-width);
		min-inline-size: 0;
	}

	ul {
		margin: var(--space-2) 0 0;
		padding-inline-start: var(--space-5);
	}

	.actions {
		gap: var(--space-2);
	}
</style>
