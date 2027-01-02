<svelte:options runes={true} />

<script module lang="ts">
	export type PivotAggregation = 'SUM' | 'COUNT' | 'AVERAGE' | 'MIN' | 'MAX';

	/** Field placement subset of PivotDefinition. Report filters are page fields. */
	export interface PivotLayout {
		pages: string[];
		columns: string[];
		rows: string[];
		values: [string, PivotAggregation][];
	}

	export interface PivotSource {
		name: string;
		fields: readonly string[];
		rowCount?: number;
		valid?: boolean;
	}
</script>

<script lang="ts">
	import { untrack } from 'svelte';
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Drawer, IconButton, Input, Select, type DrawerMode } from '$lib/components/ui';

	let {
		source, initialLayout, stale = false, readOnly = false, revoked = false,
		open = true, mode = 'responsive', onSave, onRefresh, onCancel
	}: {
		source: PivotSource | null;
		initialLayout?: PivotLayout;
		/** The workbook owner clears this only after publishing a current snapshot. */
		stale?: boolean;
		readOnly?: boolean;
		revoked?: boolean;
		open?: boolean;
		mode?: DrawerMode;
		onSave: (layout: PivotLayout) => void | Promise<void>;
		onRefresh: () => void | Promise<void>;
		onCancel: () => void;
	} = $props();

	const zones = [
		{ key: 'pages', label: 'Filters', icon: 'ListFilter', hint: 'Limit included records' },
		{ key: 'columns', label: 'Columns', icon: 'Columns3', hint: 'Group across the top' },
		{ key: 'rows', label: 'Rows', icon: 'Rows3', hint: 'Group down the side' },
		{ key: 'values', label: 'Values', icon: 'Table', hint: 'Summarize a field' }
	] as const;
	type Zone = (typeof zones)[number];
	type Placement = { field: string; zone: keyof PivotLayout; aggregation: PivotAggregation };
	type PendingRequest = { action: 'save' | 'refresh'; savedSession?: string };
	const aggregations: PivotAggregation[] = ['SUM', 'COUNT', 'AVERAGE', 'MIN', 'MAX'];
	const uid = $props.id();

	let query = $state('');
	let selection = $state('');
	let dragging = $state('');
	let draft = $state<Placement[] | null>(null);
	let message = $state('');
	let error = $state('');
	let pending = $state.raw<PendingRequest | null>(null);
	let list = $state<HTMLDivElement>();

	const fields = $derived(source && Array.isArray(source.fields)
		? Array.from(source.fields, name => typeof name === 'string' ? name.trim() : '') : []);
	const original = $derived.by((): Placement[] => {
		if (!initialLayout) return [];
		const placements: Placement[] = [];
		for (const zone of ['pages', 'columns', 'rows'] as const) {
			for (const field of initialLayout[zone]) placements.push({ field, zone, aggregation: 'SUM' });
		}
		for (const [field, aggregation] of initialLayout.values) {
			placements.push({ field, zone: 'values', aggregation });
		}
		return placements;
	});
	const sourceError = $derived.by(() => {
		if (typeof source?.name !== 'string' || !source.name.trim() ||
			(source.valid !== undefined && source.valid !== true)) return 'Select a valid worksheet range or table.';
		const { rowCount } = source;
		if (!fields.length || (rowCount !== undefined && (!Number.isSafeInteger(rowCount) || rowCount < 1))) {
			return 'Select a source with headers and data rows.';
		}
		if (fields.length > 128) return 'Select a source with at most 128 fields.';
		if (rowCount !== undefined && (rowCount > 100_000 || rowCount * fields.length > 500_000)) {
			return 'Select a smaller source with at most 100,000 rows and 500,000 data cells.';
		}
		const names = fields.map((field) => field.toLowerCase());
		if (names.some((name, index) => !name || names.indexOf(name) !== index)) {
			return 'Give each source column a unique, non-empty header.';
		}
		if (original.some(({ field }) => !fields.includes(field))) {
			return 'Source headers changed. Rebind the pivot table to its source.';
		}
		if (original.some(({ aggregation }) => !aggregations.includes(aggregation))) {
			return 'This pivot table uses an unsupported aggregation.';
		}
		if (original.some(({ field }, index) => original.findIndex((item) => item.field === field) !== index)) {
			return 'This builder supports one placement per field.';
		}
		return '';
	});

	// Keep edits across data refreshes, but never carry them into a different schema or access session.
	function sessionKey(layout?: PivotLayout) {
		return JSON.stringify([
			open, revoked, readOnly, source?.name, fields, sourceError,
			layout?.pages ?? [], layout?.columns ?? [], layout?.rows ?? [], layout?.values ?? []
		]);
	}

	const session = $derived(sessionKey(initialLayout));
	$effect(() => {
		// A controlled parent can publish this save before onSave resolves.
		if (session === untrack(() => pending?.savedSession)) return;
		query = selection = dragging = message = error = '';
		draft = pending = null;
	});

	const blocked = $derived(!open || revoked || readOnly || !!sourceError || !!pending);
	const searchTerm = $derived(query.trim().toLowerCase());
	const visible = $derived(fields.filter((field) => field.toLowerCase().includes(searchTerm)));
	const selected = $derived(visible.includes(selection) ? selection : visible[0]);
	const placements = $derived(draft ?? original);
	const measures = $derived(placements.filter((item) => item.zone === 'values'));
	const layoutError = $derived(
		!measures.length ? 'Add at least one field to Values.' :
		measures.length > 32 ? 'Use at most 32 value fields.' :
		placements.length - measures.length > 16 ? 'Use at most 16 fields across Filters, Columns and Rows.' : ''
	);

	function placement(field: string) {
		return placements.find((item) => item.field === field);
	}

	function focusField(index: number) {
		const field = visible[index];
		if (!field || blocked) return;
		selection = field;
		list?.querySelectorAll('button')[index]?.focus();
	}

	function navigate(event: KeyboardEvent, index: number) {
		switch (event.key) {
			case 'ArrowDown': focusField((index + 1) % visible.length); break;
			case 'ArrowUp': focusField((index + visible.length - 1) % visible.length); break;
			case 'Home': focusField(0); break;
			case 'End': focusField(visible.length - 1); break;
			default: return;
		}
		event.preventDefault();
	}

	function move(field: string, zone: Zone) {
		if (blocked || !fields.includes(field)) return;
		const current = placement(field);
		if (current?.zone === zone.key) return;
		selection = field;
		draft = [
			...placements.filter((item) => item.field !== field),
			{ field, zone: zone.key, aggregation: current?.aggregation ?? 'SUM' }
		];
		error = '';
		message = `${field} moved to ${zone.label}.`;
	}

	function remove(field: string, zone: Zone) {
		if (blocked) return;
		draft = placements.filter((item) => item.field !== field);
		error = '';
		message = `${field} removed from ${zone.label}.`;
		if (visible.length) focusField(Math.max(0, visible.indexOf(field)));
		else document.getElementById(`${uid}-search`)?.focus();
	}

	function aggregate(field: string, value: string) {
		const aggregation = aggregations.find((option) => option === value);
		if (blocked || !aggregation) return;
		draft = placements.map((item) => item.field === field ? { ...item, aggregation } : item);
		error = '';
		message = `${field} summarized by ${aggregation}.`;
	}

	async function submit(action: PendingRequest['action']) {
		if (blocked || (action === 'save' && layoutError)) return;
		const request: PendingRequest = { action };
		pending = request;
		error = message = dragging = '';
		try {
			if (action === 'refresh') {
				await onRefresh();
			} else {
				const layout: PivotLayout = { pages: [], columns: [], rows: [], values: [] };
				for (const { field, zone, aggregation } of placements) {
					if (zone === 'values') layout.values.push([field, aggregation]);
					else layout[zone].push(field);
				}
				request.savedSession = sessionKey(layout);
				await onSave(layout);
			}
			if (pending === request) message = action === 'save' ? 'Pivot table saved.' : 'Refresh completed.';
		} catch {
			if (pending === request) error = `Could not ${action} the pivot table. Try again.`;
		} finally {
			if (pending === request) pending = null;
		}
	}
</script>

<Drawer {open} {mode} size="wide" title="Pivot table fields" onClose={onCancel}>
	<div class="builder">
		{#if !revoked && !sourceError}
			<div class="source">
				<div>
					<strong>{source?.name}</strong>
					<p class="freshness" class:stale aria-live="polite">{stale ? 'Source changed' : 'Up to date'}</p>
				</div>
				<Button variant="secondary" disabled={blocked} onclick={() => void submit('refresh')}>
					<Icon name="RefreshCw" size={16} aria-hidden="true" />
					Refresh
				</Button>
			</div>
		{/if}

		<p role="status" aria-live="polite" aria-atomic="true">
			{#if revoked}
				Access revoked. Close this panel to return to the workbook.
			{:else if sourceError}
				{sourceError}
			{:else if readOnly}
				Read-only. You can search fields and review the layout.
			{:else if pending}
				{pending.action === 'save' ? 'Saving pivot table…' : 'Refreshing pivot table…'}
			{:else}
				{message || (stale ? 'Refresh to update the pivot table.' : 'Select a field, then use + or drag it to an area.')}
			{/if}
		</p>
		{#if !revoked && !sourceError}
			{#if error}<p role="alert">{error}</p>{/if}
			<Input
				id="{uid}-search" type="search" label="Search fields" bind:value={query}
				oninput={() => message = ''}
				onkeydown={(event) => {
					if (event.key === 'Escape' && query) {
						event.preventDefault();
						event.stopPropagation();
						query = '';
					} else if (event.key === 'ArrowDown' && !blocked && visible.length) {
						event.preventDefault();
						focusField(0);
					}
				}}
			/>
			<div class="fields" role="group" aria-label="Source fields" bind:this={list}>
				{#each visible as field, index (field)}
					{@const current = placement(field)}
					{@const assigned = zones.find((zone) => zone.key === current?.zone)}
					<button
						type="button" disabled={blocked} draggable={!blocked}
						aria-pressed={field === selected} tabindex={field === selected ? 0 : -1}
						onclick={() => { if (!blocked) selection = field; }}
						onkeydown={(event) => navigate(event, index)}
						ondragstart={(event) => {
							if (blocked) return event.preventDefault();
							dragging = field;
							event.dataTransfer?.setData('application/x-setjoin-pivot-field', 'move');
						}}
						ondragend={() => dragging = ''}
					>
						<span>{field}</span>
						{#if assigned}<span class="tag">{assigned.label}</span>{/if}
					</button>
				{:else}
					<p aria-live="polite">No matching fields.</p>
				{/each}
			</div>
			<div class="summary">
				<strong>{readOnly ? 'Layout' : selected ? `Place ${selected}` : 'Select a field'}</strong>
				<span aria-live="polite">{visible.length} of {fields.length} fields</span>
			</div>
			<div class="zones">
				{#each zones as zone (zone.key)}
					{@const items = placements.filter((item) => item.zone === zone.key)}
					<section
						aria-labelledby="{uid}-{zone.key}" class:dragging={!!dragging && !blocked}
						ondragover={(event) => { if (dragging && !blocked) event.preventDefault(); }}
						ondrop={(event) => {
							event.preventDefault();
							move(dragging, zone);
							dragging = '';
						}}
					>
						<div class="row">
							<Icon name={zone.icon} size={16} aria-hidden="true" />
							<h2 id="{uid}-{zone.key}">{zone.label}</h2>
							<IconButton
								label={`Move ${selected ?? 'field'} to ${zone.label}`}
								disabled={blocked || !selected || placement(selected)?.zone === zone.key}
								onclick={() => {
									move(selected, zone);
									focusField(visible.indexOf(selected));
								}}
							>
								<Icon name="Plus" size={16} aria-hidden="true" />
							</IconButton>
						</div>
						{#each items as item (item.field)}
							<div class="item">
								<div class="row">
									<span>{item.field}</span>
									<IconButton
										label={`Remove ${item.field} from ${zone.label}`} disabled={blocked}
										onclick={() => remove(item.field, zone)}
									>
										<Icon name="X" size={16} aria-hidden="true" />
									</IconButton>
								</div>
								{#if zone.key === 'values'}
									<Select
										aria-label={`Aggregation for ${item.field}`} options={aggregations}
										value={item.aggregation} disabled={blocked}
										onchange={(event) => aggregate(item.field, event.currentTarget.value)}
									/>
								{/if}
							</div>
						{:else}
							<p>{zone.hint}</p>
						{/each}
					</section>
				{/each}
			</div>
		{/if}
	</div>

	{#snippet footer()}
		{#if !revoked && !sourceError && !readOnly && layoutError}
			<p class="hint" id="{uid}-hint" aria-live="polite">{layoutError}</p>
		{/if}
		<Button variant="ghost" onclick={onCancel}>Cancel</Button>
		{#if !revoked && !sourceError}
			<Button
				disabled={blocked || !!layoutError}
				aria-describedby={!readOnly && layoutError ? `${uid}-hint` : undefined}
				onclick={() => void submit('save')}
			>Save</Button>
		{/if}
	{/snippet}
</Drawer>

<style>
	.builder, .fields, section, .item {
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
		font-size: var(--text-sm);
	}
	.source, .row, .summary, .fields button {
		display: flex;
		align-items: center;
		gap: var(--space-2);
	}
	.source, .summary, .fields button { justify-content: space-between; }
	.source { padding-bottom: var(--space-3); border-bottom: 1px solid var(--border-subtle); }
	p, .summary span { margin: 0; color: var(--text-caption); }
	.freshness { color: var(--success-fg); }
	.freshness::before {
		content: '';
		display: inline-block;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		margin-right: var(--space-1);
		border-radius: var(--radius-full);
		background: currentcolor;
		vertical-align: middle;
	}
	.stale { color: var(--warning-fg); }
	[role='alert'] { color: var(--danger-fg); }
	.fields, section {
		min-width: 0;
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		padding: var(--space-2);
	}
	.fields { max-height: calc(5 * var(--row-height)); overflow-y: auto; gap: 0; }
	.fields button {
		flex: none;
		min-height: var(--row-height);
		padding: var(--space-1) var(--space-2);
		text-align: left;
		background: transparent;
		border: 0;
		color: var(--text-primary);
		font: inherit;
		border-left: 2px solid transparent;
		border-radius: var(--radius-sm);
		cursor: grab;
	}
	.fields button:hover:enabled { background: var(--surface-hover); }
	.fields button[aria-pressed='true']:enabled {
		background: var(--surface-selected);
		color: var(--accent-fg-on-subtle);
		border-color: var(--accent);
	}
	.fields button:active:enabled { background: var(--surface-selected-active); }
	.fields button:focus-visible { outline: none; box-shadow: var(--focus-ring); }
	.fields button:disabled { color: var(--text-secondary); cursor: not-allowed; }
	.tag { font-weight: var(--weight-medium); }
	.summary { padding-top: var(--space-1); flex-wrap: wrap; }
	.zones {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, var(--menu-min-width)), 1fr));
		gap: var(--space-2);
	}
	section.dragging { border-color: var(--accent); border-style: dashed; }
	h2, strong { font-size: var(--text-sm); font-weight: var(--weight-semibold); margin: 0; }
	.row h2, .row span { flex: 1; }
	.item { border-top: 1px solid var(--border-subtle); padding-top: var(--space-1); }
	.hint { margin-right: auto; font-size: var(--text-sm); }

	@media (max-width: 767px), (pointer: coarse) {
		.fields button { min-height: var(--touch-target-min); }
	}

	@media (forced-colors: active) {
		.fields, section { border-color: ButtonBorder; }
		.fields button[aria-pressed='true']:enabled { border-color: Highlight; }
		.fields button:focus-visible { outline: 2px solid Highlight; outline-offset: 2px; }
		.fields button:disabled { color: GrayText; }
	}
</style>
