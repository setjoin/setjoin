<svelte:options runes={true} />

<script lang="ts" module>
	export type MigrationBatch = {
		readonly batchId: string;
		readonly name: string;
		/** Changes whenever the scope, assessment or freeze window changes. */
		readonly revision: string;
		readonly status: 'preflight' | 'copying' | 'frozen' | 'cutover' | 'paused' | 'failed';
		/** Display-safe findings. Use null until the entire assessment is available. */
		readonly preflight: {
			readonly blockers: readonly string[];
			readonly warnings: readonly string[];
		} | null;
		readonly silentNotifications: boolean;
	};

	export type BatchCommand = Pick<MigrationBatch, 'batchId' | 'revision'> & {
		readonly action: 'freeze' | 'resume' | 'retry-failed';
	};
</script>

<script lang="ts">
	import { SvelteSet } from 'svelte/reactivity';
	import { Badge, Button, Dialog, ListSkeleton, Select, Table } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let {
		batches: inputBatches, loading = false, error = null, readOnly = false, revoked = false, onAction, onReload
	}: {
		batches: readonly MigrationBatch[];
		loading?: boolean;
		error?: string | null;
		readOnly?: boolean;
		revoked?: boolean;
		/** The host authorizes the command and supplies refreshed batch snapshots. */
		onAction?: (command: BatchCommand) => void | Promise<void>;
		onReload?: () => void;
	} = $props();

	const uid = $props.id();
	const statuses = {
		preflight: { label: 'Preflight', variant: 'info', action: null },
		copying: { label: 'Copying', variant: 'accent', action: 'freeze' },
		frozen: { label: 'Frozen', variant: 'info', action: 'resume' },
		cutover: { label: 'Cutover', variant: 'success', action: null },
		paused: { label: 'Paused', variant: 'warning', action: 'resume' },
		failed: { label: 'Failed', variant: 'danger', action: 'retry-failed' }
	} as const;
	const actions = {
		freeze: { label: 'Freeze', detail: 'Make the source and target read-only for final review. This does not start cutover.' },
		resume: { label: 'Resume', detail: 'Resume copying under source authority. End the current freeze window and require a new freeze before cutover.' },
		'retry-failed': { label: 'Retry failed', detail: 'Retry only the failed items. Completed items will be skipped.' }
	};
	const risks = ['All batches', 'Blockers', 'Warnings', 'Ready'] as const;
	type Risk = typeof risks[number];
	const columns = [
		{ key: 'name', label: 'Batch' },
		{ key: 'status', label: 'Status' },
		{ key: 'preflight', label: 'Preflight risk' },
		{ key: 'action', label: 'Action' }
	];

	let risk = $state<Risk>('All batches');
	let status = $state('');
	const tabs = $state<HTMLButtonElement[]>([]);
	type Review = BatchCommand & Pick<MigrationBatch, 'name' | 'status' | 'silentNotifications'> & {
		handler: NonNullable<typeof onAction>;
		warnings: readonly string[];
	};
	let review = $state.raw<Review | null>(null);
	let acknowledged = $state(false);
	let invalid = $state(false);
	let acknowledgement = $state<HTMLInputElement>();
	const pending = new SvelteSet<Review>();
	const busy = $derived(review !== null && pending.has(review));
	let failed = $state(false);
	let notice = $state.raw<{ message: string; target?: Review } | null>(null);

	function validFindings(findings: unknown) {
		if (!Array.isArray(findings)) return false;
		for (const finding of findings) {
			if (typeof finding !== 'string' || !finding.trim()) return false;
		}
		return true;
	}

	function validBatch(batch: MigrationBatch) {
		return batch && typeof batch.batchId === 'string' && typeof batch.revision === 'string' &&
			typeof batch.name === 'string' && typeof batch.silentNotifications === 'boolean' &&
			typeof batch.status === 'string' && Object.hasOwn(statuses, batch.status) &&
			(batch.preflight === null ||
				(validFindings(batch.preflight?.blockers) && validFindings(batch.preflight?.warnings)));
	}

	const malformed = $derived.by(() => {
		if (!Array.isArray(inputBatches)) return true;
		for (const batch of inputBatches) if (!validBatch(batch)) return true;
		return false;
	});
	const batches = $derived(malformed ? [] : inputBatches);

	// Count each batch once at its highest severity. Missing evidence never counts as ready.
	function severity(batch: MigrationBatch): Risk {
		if (!batch.preflight || batch.preflight.blockers.length) return 'Blockers';
		return batch.preflight.warnings.length ? 'Warnings' : 'Ready';
	}

	const counts = $derived.by(() => {
		const totals = { 'All batches': batches.length, Blockers: 0, Warnings: 0, Ready: 0 };
		for (const batch of batches) totals[severity(batch)]++;
		return totals;
	});
	const visible = $derived(batches.filter(batch =>
		(!status || status === batch.status) && (risk === 'All batches' || severity(batch) === risk)
	));
	// Filters must not hide a conflicting record for the same command target.
	const duplicateIds = $derived(new SvelteSet(batches.map(batch => batch.batchId)).size !== batches.length);
	const canManage = $derived(!revoked && !readOnly && !loading && error === null && !malformed && !duplicateIds && !!onAction);

	function allowed(batch: MigrationBatch) {
		return canManage && severity(batch) !== 'Blockers' && !!batch.revision.trim() && !!batch.batchId.trim();
	}

	function canBegin(batch: MigrationBatch) {
		return allowed(batch) && !busy && ![...pending].some(request =>
			request.batchId === batch.batchId && request.revision === batch.revision &&
			request.action === statuses[batch.status].action
		);
	}

	function moveTab(event: KeyboardEvent, index: number) {
		let next: number;
		switch (event.key) {
			case 'ArrowRight': next = (index + 1) % risks.length; break;
			case 'ArrowLeft': next = (index + risks.length - 1) % risks.length; break;
			case 'Home': next = 0; break;
			case 'End': next = risks.length - 1; break;
			default: return;
		}
		event.preventDefault();
		risk = risks[next];
		tabs[next].focus();
	}

	function clearFilters() {
		status = '';
		risk = 'All batches';
		tabs[0].focus();
	}

	function begin(batch: MigrationBatch) {
		const action = statuses[batch.status].action;
		if (!action || !onAction || !batch.preflight || !canBegin(batch) || review) return;
		notice = null;
		invalid = false;
		failed = false;
		acknowledged = false;
		const { batchId, revision, name, status, silentNotifications } = batch;
		review = {
			batchId, revision, name, status, silentNotifications, action,
			handler: onAction, warnings: [...batch.preflight.warnings]
		};
	}

	function matches(batch: MigrationBatch, target: Review) {
		return onAction === target.handler && batch.batchId === target.batchId && batch.revision === target.revision &&
			batch.status === target.status && batch.name === target.name &&
			batch.silentNotifications === target.silentNotifications && batch.preflight?.blockers.length === 0 &&
			batch.preflight.warnings.length === target.warnings.length &&
			batch.preflight.warnings.every((warning, index) => warning === target.warnings[index]);
	}

	const current = $derived(review && visible.find(batch => batch.batchId === review?.batchId));
	const valid = $derived(review && current && allowed(current) && matches(current, review));

	let prevKey: object | null = null;
	$effect(() => {
		const target = notice?.target;
		const staleNotice = !canManage || (target && !batches.some(batch => matches(batch, target))) ? notice : null;
		const staleReview = review && !valid ? review : null;
		const key = staleReview ?? staleNotice;
		if (key === prevKey) return;
		prevKey = key;
		if (staleNotice) notice = null;
		if (staleReview) {
			review = null;
			if (canManage) notice = { message: 'Batch changed. Review the latest details before trying again.' };
		}
	});

	async function submit() {
		if (!review || !valid || !onAction || busy) return;
		if (review.silentNotifications && !acknowledged) {
			invalid = true;
			acknowledgement?.focus();
			return;
		}
		const request = review;
		const { batchId, revision, action } = request;
		pending.add(request);
		failed = false;
		try {
			await onAction({ batchId, revision, action });
			if (review !== request || !valid) return;
			notice = { message: `${actions[action].label} requested for ${request.name}.`, target: request };
			review = null;
		} catch {
			if (review === request) failed = true;
		} finally {
			pending.delete(request);
		}
	}
</script>

<section aria-labelledby="{uid}-heading">
	<h2 id="{uid}-heading">Migration batches</h2>
	{#if revoked}
		<p role="alert">Access to migration batches has been revoked.</p>
	{:else if loading}
		<ListSkeleton variant="table" label="Loading migration batches" />
	{:else if error !== null || malformed || duplicateIds}
		{@const message = error?.trim()}
		{@const fallback = duplicateIds ? 'Duplicate batch IDs. Reload the batch list.' : 'Cannot load batches. Reload the batch list.'}
		<p role="alert" lang={message ? $locale : 'en'}>
			{message || fallback}
		</p>
		{#if onReload}<Button variant="secondary" onclick={onReload}>Reload batches</Button>{/if}
	{:else if !batches.length}
		<p role="status" aria-live="polite">No migration batches yet.</p>
	{:else}
		{#if !canManage}<p>Read-only access. Batch actions are unavailable.</p>{/if}
		<div class="risks" role="tablist" aria-label="Preflight risk">
			{#each risks as item, index (item)}
				<button
					bind:this={tabs[index]} type="button" role="tab" id="{uid}-risk-{index}"
					aria-selected={risk === item} aria-controls="{uid}-panel" tabindex={risk === item ? 0 : -1}
					onclick={() => risk = item} onkeydown={event => moveTab(event, index)}
				>
					{item} <strong>{counts[item]}</strong>
				</button>
			{/each}
		</div>
		<div role="tabpanel" id="{uid}-panel" aria-labelledby="{uid}-risk-{risks.indexOf(risk)}">
			<div class="filters">
				<Select label="Batch status" bind:value={status}>
					<option value="">All statuses</option>
					{#each Object.entries(statuses) as [value, meta] (value)}
						<option {value}>{meta.label}</option>
					{/each}
				</Select>
				{#if status || risk !== 'All batches'}
					<Button variant="ghost" onclick={clearFilters}>Clear filters</Button>
				{/if}
				<p role="status" aria-live="polite">
					{visible.length ? `Showing ${visible.length} of ${batches.length}` : 'No batches match these filters.'}
				</p>
			</div>
			{#if visible.length}
				<Table {columns} rows={visible} rowKey={batch => batch.batchId} scrollLabel="Migration batch list">
					{#snippet cell(batch, column)}
						{@const meta = statuses[batch.status]}
						{#if column.key === 'name'}
							<strong class="wrap">{batch.name}</strong>
							{#if batch.silentNotifications}
								<span class="silent">
									<svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">
										<path d="M12 3 2 21h20L12 3Z M12 9v5m0 3v.1" />
									</svg>
									Notifications silenced
								</span>
							{/if}
						{:else if column.key === 'status'}
							<Badge dot label={meta.label} variant={meta.variant} />
						{:else if column.key === 'preflight'}
							<div class="wrap">
								{#if !batch.preflight}
									<span class="danger">Assessment incomplete</span>
								{:else}
									{#if batch.preflight.blockers.length}
										<div class="danger">Blocked · {batch.preflight.blockers.join(', ')}</div>
									{/if}
									{#if batch.preflight.warnings.length}
										<div class="warning">Warning · {batch.preflight.warnings.join(', ')}</div>
									{/if}
									{#if severity(batch) === 'Ready'}Ready{/if}
								{/if}
							</div>
						{:else if meta.action}
							<Button
								size="sm" variant="secondary" aria-label="{actions[meta.action].label} {batch.name}"
								aria-haspopup="dialog" disabled={!canBegin(batch)} onclick={() => begin(batch)}
							>{actions[meta.action].label}</Button>
						{:else}
							—
						{/if}
					{/snippet}
				</Table>
			{/if}
		</div>
	{/if}
	<p role="status" aria-live="polite">{notice?.message ?? ''}</p>
</section>

{#if review && valid}
	{@const target = review}
	{@const action = actions[target.action]}
	<Dialog open title="{action.label} batch?" onClose={busy ? undefined : () => review = null}>
		{#snippet children()}
			<p><strong>{target.name}</strong> · {target.batchId}</p>
			<p>{action.detail}</p>
			{#if current?.preflight?.warnings.length}
				<p class="warning">Warning · {current.preflight.warnings.join(', ')}</p>
			{/if}
			{#if target.silentNotifications}
				<label for="{uid}-silent" class="ack">
					<input
						bind:this={acknowledgement} type="checkbox" id="{uid}-silent" bind:checked={acknowledged}
						disabled={busy} aria-invalid={invalid} aria-describedby={invalid ? uid + '-error' : undefined}
						onchange={() => invalid = false}
					/>
					I understand that users will receive no notifications.
				</label>
				{#if invalid}
					<p role="alert" id="{uid}-error">Acknowledge silent notifications before continuing.</p>
				{/if}
			{/if}
			{#if failed}<p role="alert">Request failed. Check the batch status before trying again.</p>{/if}
		{/snippet}
		{#snippet footer()}
			<Button variant="secondary" disabled={busy} onclick={() => review = null}>Cancel</Button>
			<Button disabled={busy} aria-busy={busy} onclick={() => void submit()}>
				{busy ? 'Submitting…' : `Confirm ${action.label.toLowerCase()}`}
			</Button>
		{/snippet}
	</Dialog>
{/if}

<style>
	section, [role='tabpanel'] {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		color: var(--text-primary);
		font-size: var(--text-sm);
	}
	h2, p { margin: 0; }
	h2 { font-size: var(--text-lg); font-weight: var(--weight-semibold); }
	p { color: var(--text-secondary); overflow-wrap: anywhere; }
	p + p { margin-top: var(--space-2); }
	.danger, [role='alert'] { color: var(--danger-fg); }
	.warning, .silent { color: var(--warning-fg); }
	.risks, .filters {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	.risks { border-bottom: 1px solid var(--border-default); }
	.risks button {
		font: inherit;
		font-weight: var(--weight-medium);
		cursor: pointer;
		color: var(--text-secondary);
		background: transparent;
		border: none;
		border-bottom: 2px solid transparent;
		min-height: var(--tab-height);
		padding: 0 var(--space-2);
	}
	.risks button:hover { background: var(--surface-hover); }
	.risks button[aria-selected='true'] { color: var(--link); border-color: var(--accent); }
	.risks button:focus-visible, input:focus-visible { outline: 2px solid var(--link); outline-offset: 2px; }
	.risks strong { margin-inline-start: var(--space-1); font-variant-numeric: tabular-nums; }
	.filters { align-items: flex-end; }
	.filters p { margin-inline-start: auto; line-height: var(--control-height); }
	.wrap { white-space: normal; overflow-wrap: anywhere; }
	.silent, .ack { display: flex; align-items: center; gap: var(--space-1); }
	.silent { margin-top: var(--space-1); }
	.ack { margin-top: var(--space-3); gap: var(--space-2); min-height: var(--control-height); }
	.ack input { accent-color: var(--accent); }

	@media (pointer: coarse), (max-width: 767px) {
		.risks button, .ack { min-height: var(--touch-target-min); }
	}

	@media (forced-colors: active) {
		.risks { border-color: ButtonBorder; }
		.risks button[aria-selected='true'] { color: Highlight; border-color: Highlight; }
		.risks button:focus-visible, input:focus-visible { outline-color: Highlight; }
	}
</style>
