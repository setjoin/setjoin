<svelte:options runes={true} />

<script lang="ts">
	import { tick } from 'svelte';
	import { Badge, Button, Card, Checkbox } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { copy } from './copy';
	import {
		changeWorkload, defaults, inspectWorkload, services, setAvailability, workloadKeys,
		type Preview, type WorkloadError, type WorkloadKey
	} from './workloads';

	type Notice =
		| { kind: 'enabled'; key: WorkloadKey }
		| { kind: 'disabled'; keys: WorkloadKey[] }
		| { kind: 'error'; error: WorkloadError }
		| { kind: 'reset' };

	const id = $props.id();
	const text = $derived(copy[$locale]);
	let active = $state.raw<Preview>(defaults);
	let pending = $state<WorkloadKey | null>(null);
	let notice = $state<Notice | null>(null);
	const rows = $derived(workloadKeys.map(key => {
		const enabled = active.includes(key);
		const check = inspectWorkload(active, key);
		const off = enabled ? changeWorkload(active, { key, enabled: false }) : null;
		const affected = off?.ok ? removed(off.next).filter(name => name !== key) : [];
		return { key, enabled, check, affected };
	}));

	function names(keys: Preview) {
		return keys.map(key => text.names[key]).join($locale === 'zh' ? '、' : ' · ');
	}

	function removed(next: Preview) {
		return workloadKeys.filter(key => active.includes(key) && !next.includes(key));
	}

	function update(next: Preview, message: Notice | null = null) {
		const disabled = removed(next);
		notice = message ?? (disabled.length ? { kind: 'disabled', keys: disabled } : null);
		pending = null;
		active = next;
	}

	function reviewOrDisable(key: WorkloadKey) {
		notice = null;
		if (!active.includes(key)) {
			pending = pending === key ? null : key;
			return;
		}
		const result = changeWorkload(active, { key, enabled: false });
		if (result.ok) update(result.next);
		else notice = { kind: 'error', error: result.error };
	}

	async function enable(key: WorkloadKey) {
		if (pending !== key) return;
		const result = changeWorkload(active, { key, enabled: true, confirmed: true });
		if (!result.ok) {
			notice = { kind: 'error', error: result.error };
			return;
		}
		update(result.next, { kind: 'enabled', key });
		await tick();
		document.getElementById(`${id}-action-${key}`)?.focus();
	}
</script>

<svelte:head>
	<title>{text.title}</title>
</svelte:head>

<div class="workloads" lang={$locale}>
	<header>
		<h1>{text.title}</h1>
		<Button variant="secondary" onclick={() => update(defaults, { kind: 'reset' })}>
			{text.reset}
		</Button>
	</header>
	<p>{text.intro}</p>

	<Card title={text.availability}>
		<p id="{id}-availability">{text.assumptions}</p>
		<div class="services" role="group" aria-label={text.availability} aria-describedby="{id}-availability">
			{#each services as service (service)}
				<Checkbox
					label={text.names[service]}
					checked={active.includes(service)}
					onchange={event => update(setAvailability(active, service, event.currentTarget.checked))}
				/>
			{/each}
		</div>
	</Card>

	<div class="sr-only" role="status" aria-atomic="true">
		{#if notice?.kind === 'enabled'}{text.enabled(text.names[notice.key])}
		{:else if notice?.kind === 'disabled'}{text.disabled(names(notice.keys))}
		{:else if notice?.kind === 'reset'}{text.resetDone}{/if}
	</div>
	{#if notice?.kind === 'error'}
		<p class="warning" role="alert">{text.errors[notice.error]}</p>
	{/if}

	<Card title={text.switches} flush>
		<ul aria-label={text.switches}>
			{#each rows as row (row.key)}
				{@const key = row.key}
				{@const label = text.names[key]}
				{@const reviewing = pending === key}
				{@const action = row.enabled ? text.disable : reviewing ? text.cancel : text.review}
				<li>
					<div class="details">
						<div class="heading">
							<h3>{label}</h3>
							<Badge dot variant={row.enabled ? 'success' : 'neutral'} label={row.enabled ? text.on : text.off} />
						</div>
						<div id="{id}-details-{key}">
							{#if !row.check.ok}
								<p class="warning">{text.errors[row.check.error]}</p>
							{:else if row.check.required.length}
								{#if row.check.required.length !== row.check.missing.length}
									<p>{text.required} · {names(row.check.required)}</p>
								{/if}
								{#if row.check.missing.length}
									<p class="warning">{text.missing} · {names(row.check.missing)}</p>
								{/if}
							{:else}
								<p>{text.independent}</p>
							{/if}
							{#if row.affected.length}
								<p class="warning">{text.alsoOff} · {names(row.affected)}</p>
							{/if}
						</div>
					</div>
					<Button
						id="{id}-action-{key}"
						variant={row.enabled ? 'danger' : 'secondary'}
						aria-label="{action} · {label}"
						aria-describedby="{id}-details-{key}"
						aria-expanded={row.enabled ? undefined : reviewing}
						disabled={!row.enabled && (!row.check.ok || row.check.missing.length > 0)}
						onclick={() => reviewOrDisable(key)}
					>
						{action}
					</Button>
					{#if reviewing}
						<div class="review" role="group" aria-labelledby="{id}-question-{key}">
							<strong id="{id}-question-{key}">{text.question(label)}</strong>
							<Button
								aria-label="{text.enable} · {label}"
								aria-describedby="{id}-details-{key}"
								onclick={() => void enable(key)}
							>
								{text.enable}
							</Button>
						</div>
					{/if}
				</li>
			{/each}
		</ul>
	</Card>
</div>

<style>
	.workloads {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-4);
		overflow-wrap: anywhere;
	}

	header,
	li,
	.heading,
	.services,
	.review {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
	}

	header,
	.review {
		justify-content: space-between;
	}

	h1,
	h3,
	p,
	ul {
		margin: 0;
	}

	h1 {
		font-size: var(--text-2xl);
		letter-spacing: var(--tracking-heading);
	}

	h3 {
		font-size: var(--text-md);
		font-weight: var(--weight-semibold);
	}

	p {
		color: var(--text-secondary);
		font-size: var(--text-sm);
	}

	.warning {
		color: var(--warning-fg);
	}

	.services {
		column-gap: var(--space-5);
		margin-top: var(--space-2);
	}

	.services :global(.sj-check) {
		min-height: var(--touch-target-min);
	}

	ul {
		padding: 0;
		list-style: none;
	}

	li {
		padding: var(--space-3) var(--space-4);
	}

	li + li {
		border-top: 1px solid var(--border-subtle);
	}

	.details {
		flex: 1 1 32ch;
		min-width: 0;
	}

	.heading {
		margin-bottom: var(--space-1);
	}

	.review {
		flex-basis: 100%;
		padding: var(--space-3);
		background: var(--accent-subtle);
		color: var(--accent-fg-on-subtle);
		border-inline-start: var(--space-1) solid var(--accent);
	}

	@media (forced-colors: active) {
		li + li,
		.review {
			border-color: currentcolor;
		}
	}
</style>
