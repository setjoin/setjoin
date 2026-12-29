<svelte:options runes={true} />

<script lang="ts">
	import { Button, Card, Input, Select } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import {
		validateAllocation, validResources, visibleResources, type Allocation, type Schedule
	} from './capacity';
	import { copy } from './copy';

	let {
		enabled = false,
		companyId,
		identityKey,
		capabilityKey,
		scopeKey,
		revokedResourceIds = [],
		schedule = { resources: [], allocations: [] },
		onallocate
	}: {
		enabled?: boolean;
		/** Host-provided reset keys for the active session, grants and planning scope. */
		companyId?: string;
		identityKey?: string;
		capabilityKey?: string;
		scopeKey?: string;
		/** Live revocations can arrive before the next immutable schedule. */
		revokedResourceIds?: readonly string[];
		schedule?: Schedule;
		/** Local preview notification only. No identity fields or persistence. */
		onallocate?: (proposal: Allocation) => void;
	} = $props();

	// The store subscription also invalidates the formatter when the language changes.
	const view = $derived({
		text: copy[$locale],
		time: new Intl.DateTimeFormat(localeCode(), {
			timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'short', hourCycle: 'h23'
		}),
		precise: new Intl.DateTimeFormat(localeCode(), {
			timeZone: 'UTC', year: 'numeric', month: 'short', day: 'numeric', hourCycle: 'h23',
			hour: '2-digit', minute: '2-digit', second: '2-digit', fractionalSecondDigits: 3
		})
	});
	const text = $derived(view.text);

	function formatTime(at: number) {
		return (at % 60_000 === 0 ? view.time : view.precise).format(at);
	}

	function formatInterval(proposal: Allocation) {
		const start = Date.parse(proposal.startUtc);
		const end = Date.parse(proposal.endUtc);
		if (start % 60_000 === 0 && end % 60_000 === 0) return view.time.formatRange(start, end);
		return `${formatTime(start)} – ${formatTime(end)}`;
	}

	const resources = $derived(enabled === true ? visibleResources(schedule.resources, revokedResourceIds) : []);

	function createDraft() {
		return {
			resourceId: resources[0]?.id ?? '',
			start: '', end: '', units: '1', added: false,
			proposals: [] as Allocation[]
		};
	}

	let draft = $state(createDraft());
	$effect.pre(() => {
		// These keys can change independently of the enabled flag, snapshot and revocations.
		void companyId;
		void identityKey;
		void capabilityKey;
		void scopeKey;
		draft = createDraft();
	});

	const options = $derived(resources.map((item) => ({
		value: item.id,
		label: `${item.name} · ${text.capacity} ${item.capacity}`
	})));
	// datetime-local provides wall-clock fields. Interpret those fields directly as UTC.
	const request: Allocation = $derived({
		resourceId: draft.resourceId,
		startUtc: `${draft.start}Z`,
		endUtc: `${draft.end}Z`,
		// Check the original digits before Number can round a fraction to an integer.
		units: /^\d+$/.test(draft.units) ? Number(draft.units) : NaN
	});
	const check = $derived(validateAllocation({
		resources,
		allocations: [...schedule.allocations, ...draft.proposals]
	}, request));

	const message = $derived.by(() => {
		switch (check.kind) {
			case 'available':
				return text.available(check.available, check.available - request.units);
			case 'conflict':
				return text.conflict(formatTime(check.peakAt), check.available);
			case 'invalidRange':
				if (draft.added) return text.added;
				return draft.start && draft.end ? text.invalidRange : text.hint;
			default:
				return text[check.kind];
		}
	});

	function add(event: SubmitEvent) {
		event.preventDefault();
		if (enabled !== true || check.kind !== 'available') return;
		const proposal = { ...request };
		draft.proposals.push(proposal);
		draft.start = '';
		draft.end = '';
		draft.added = true;
		onallocate?.({ ...proposal });
	}

	function clearPreview() {
		draft.proposals = [];
		draft.added = false;
	}
</script>

{#if enabled === true}
	<section lang={$locale} aria-label={text.title}>
		<Card title={text.title}>
			{#if resources.length < schedule.resources.length}
				<p role="status">{text.revoked}</p>
			{/if}
			{#if !schedule.resources.length}
				<p role="status">{text.empty}</p>
			{:else if !validResources(resources)}
				<p role="status">{text.invalidSchedule}</p>
			{:else if resources.length}
				<form aria-label={text.add} onsubmit={add} oninput={() => { draft.added = false; }}
					onchange={() => { draft.added = false; }} novalidate>
					<p class="note">{text.preview}</p>
					<div class="fields">
						<Select label={text.resource} {options} bind:value={draft.resourceId} />
						<Input label={text.units} type="number" min="1" step="1" required
							aria-invalid={check.kind === 'invalidUnits'} bind:value={draft.units} />
					</div>
					<div class="fields">
						<Input label={text.start} type="datetime-local" required bind:value={draft.start} />
						<Input label={text.end} type="datetime-local" required bind:value={draft.end}
							aria-invalid={!!draft.start && !!draft.end && check.kind === 'invalidRange'} />
					</div>
					<p role="status" aria-live="polite" aria-atomic="true"
						class:conflict={check.kind === 'conflict'}
						class:available={check.kind === 'available'}>{message}</p>
					<div class="actions">
						<Button type="submit" disabled={check.kind !== 'available'}>{text.add}</Button>
						{#if draft.proposals.length}
							<Button variant="secondary" onclick={clearPreview}>
								{text.clear}
							</Button>
						{/if}
					</div>
				</form>
				{#if draft.proposals.length}
					<h3>{text.list}</h3>
					<ul>
						{#each draft.proposals as proposal (proposal)}
							{@const resource = resources.find((item) => item.id === proposal.resourceId)}
							{#if resource}
								<li>
									<strong>{resource.name}</strong>
									<span>{text.units} · {proposal.units}</span>
									<span>{formatInterval(proposal)} UTC</span>
								</li>
							{/if}
						{/each}
					</ul>
				{/if}
			{/if}
		</Card>
	</section>
{/if}

<style>
	section {
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	form, ul {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
	}
	.fields {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, var(--datetime-picker-min-width)), 1fr));
		gap: var(--space-3);
	}
	.actions, li {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2) var(--space-3);
	}
	.actions :global(button) {
		height: auto;
		min-height: var(--control-height);
		white-space: normal;
	}

	@media (pointer: coarse), (max-width: 48rem) {
		form :global(:is(button, input, select)) {
			min-height: var(--touch-target-min);
		}
	}
	p, ul {
		margin: 0;
	}
	.note, li {
		color: var(--text-secondary);
	}
	.conflict {
		color: var(--danger-fg);
	}
	.available {
		color: var(--success-fg);
	}
	h3 {
		font-size: var(--text-sm);
		margin: var(--space-5) 0 var(--space-2);
	}
	ul {
		list-style: none;
		padding: 0;
		font-variant-numeric: tabular-nums;
	}
	li {
		background: var(--surface-sunken);
		padding: var(--space-2) var(--space-3);
		border-radius: var(--radius-sm);
	}
</style>
