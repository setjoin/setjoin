<svelte:options runes={true} />

<script lang="ts">
	import { Badge, Button, Card, Select } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import { validateWarehouses, warehousePreview } from './warehouses';
	import type { CompanyScope, WarehouseRoute, WarehouseSnapshot } from './warehouses';

	let { enabled = false, scope, snapshot }: {
		enabled?: boolean;
		scope?: CompanyScope;
		snapshot?: WarehouseSnapshot;
	} = $props();

	const uid = $props.id();
	const text = $derived({
		...copy[$locale],
		date: new Intl.DateTimeFormat(localeCode(), {
			timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'short', hourCycle: 'h23'
		})
	});

	const preview = $derived(enabled === true && scope && snapshot
		? warehousePreview(scope, snapshot)
		: null);
	const data = $derived(preview?.data);

	// Replacing the scoped snapshot or closing the gate retires all local selections.
	class Draft {
		from = $state('');
		to = $state('');
		routes = $state.raw<readonly WarehouseRoute[]>([]);
	}
	const draft = $derived(data ? new Draft() : null);
	const routes = $derived(data && draft ? [...data.snapshot.routes, ...draft.routes] : []);
	const candidate = $derived(data && draft?.from && draft.to ? {
		tenantId: data.scope.tenantId,
		companyId: data.scope.companyId,
		fromLocationId: draft.from,
		toLocationId: draft.to
	} : null);
	const issue = $derived(data && candidate
		? validateWarehouses(data.scope, { ...data.snapshot, routes }, candidate)
		: null);

	const message = $derived.by(() => {
		if (!data || !draft) return text[preview?.issue ?? 'invalidData'];
		if (!data.warehouses.length) return text.empty;
		if (data.options.length < 2) return text.tooFew;
		if (issue) return text[issue];
		if (candidate) return text.valid;
		if (draft.from) return text.selectTo;
		if (draft.to) return text.selectFrom;
		return draft.routes.length ? text.added : text.start;
	});

	function addRoute() {
		if (!draft || !candidate || issue) return;
		draft.routes = [...draft.routes, candidate];
		draft.from = '';
		draft.to = '';
	}

	function clearPreview() {
		if (!draft) return;
		draft.routes = [];
		draft.from = '';
		draft.to = '';
	}
</script>

{#if enabled === true}
	<section lang={$locale} aria-label={text.title}>
		<Card title={text.title}>
			<div class="layout">
				{#if data}
					<p class="meta">{text.asOf} {text.date.format(data.snapshot.asOfMs)} UTC</p>
					{#if data.warehouses.length}
						<div>
							<h3>{text.hierarchy}</h3>
							<dl>
								{#each data.warehouses as warehouse (warehouse.id)}
									<div class="row">
										<dt>{warehouse.name}</dt>
										<dd>
											{#each warehouse.locations as id (id)}
												<div>{data.bins.get(id)}</div>
											{:else}
												{text.noLocations}
											{/each}
										</dd>
									</div>
								{/each}
							</dl>
						</div>
					{/if}
					{#if draft && data.options.length >= 2}
						<div>
							<h3>{text.routes}</h3>
							{#if routes.length}
								<ul aria-label={text.routes}>
									{#each routes as route, i (JSON.stringify([route.fromLocationId, route.toLocationId]))}
										<li>
											<bdi>{data.labels.get(route.fromLocationId)}</bdi>
											<span class="meta">{text.direction}</span>
											<bdi>{data.labels.get(route.toLocationId)}</bdi>
											{#if i >= data.snapshot.routes.length}
												<Badge variant="info" label={text.preview} />
											{/if}
										</li>
									{/each}
								</ul>
							{:else}
								<p class="meta">{text.none}</p>
							{/if}
						</div>
						{@const options = [{ value: '', label: text.choose }, ...data.options]}
						<div class="fields">
							<Select label={text.from} {options} bind:value={draft.from} />
							<Select label={text.to} {options} bind:value={draft.to} />
						</div>
					{/if}
				{/if}
				<p id="{uid}-status" role="status" aria-live="polite" aria-atomic="true"
					class:blocked={!data || issue !== null}>{message}</p>
				{#if data && draft && data.options.length >= 2}
					<div class="actions">
						<Button onclick={addRoute} disabled={!candidate || issue !== null}
							aria-describedby="{uid}-status">{text.add}</Button>
						<Button variant="secondary" onclick={clearPreview}
							disabled={!draft.routes.length && !draft.from && !draft.to}>{text.clear}</Button>
					</div>
					<p class="meta">{text.local}</p>
				{/if}
			</div>
		</Card>
	</section>
{/if}

<style>
	.layout {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		color: var(--text-primary);
		font-size: var(--text-md);
		line-height: var(--leading-normal);
		overflow-wrap: anywhere;
	}
	h3, dl, dd, p, ul {
		margin: 0;
	}
	h3 {
		margin-bottom: var(--space-1);
		font-size: var(--text-md);
		font-weight: var(--weight-semibold);
	}
	.meta, dd {
		color: var(--text-secondary);
		font-size: var(--text-sm);
	}
	.row, .fields {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, var(--sidebar-width)), 1fr));
		gap: var(--space-1) var(--space-4);
	}
	.row, li {
		padding-block: var(--space-1);
	}
	ul {
		padding: 0;
		list-style: none;
	}
	.actions, li {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
	}
	.fields > :global(.sj-select-wrap) {
		min-width: 0;
	}
	.blocked {
		color: var(--danger-fg);
	}
</style>
