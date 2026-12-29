<svelte:options runes={true} />

<script lang="ts">
	import { SvelteMap, SvelteSet } from 'svelte/reactivity';
	import { myDayKey, updateMyDayPlanner, type MyDayPlanner } from '$lib/tasks/myDayPlanner';
	import { myDayDue, type MyDayDetails } from '$lib/tasks/myDayPreview';

	// The planner owns status and order. Only join display fields from the current account.
	let { planner, tasks, atMs, readOnly = false, revoked = false, onChange }: {
		planner: MyDayPlanner;
		tasks: readonly MyDayDetails[];
		atMs: number;
		readOnly?: boolean;
		revoked?: boolean;
		onChange?: (next: MyDayPlanner) => void;
	} = $props();

	const uid = $props.id();
	const filters = ['Suggested', 'Overdue', 'Due today', 'Important', 'All open'] as const;
	let selected = $state(0);
	const tabs = $state<HTMLButtonElement[]>([]);
	let heading = $state<HTMLHeadingElement>();
	let focusAfterEdit = $state<'plan' | 'filter' | HTMLLIElement | null>(null);

	// Local edits last until the caller supplies a replacement snapshot or withdraws access.
	let editState = $state.raw<{ base: MyDayPlanner; next: MyDayPlanner }>();
	let current = $derived(revoked ? null : editState && editState.base === planner ? editState.next : planner);
	let accountId = $derived(planner?.accountId);
	let clock = $derived({ accountId, atMs });
	let day = $derived.by(() => {
		if (revoked || typeof accountId !== 'string' || !accountId.trim()
			|| typeof planner.timeZone !== 'string' || !planner.timeZone.trim()) return null;
		try {
			return myDayKey(atMs, planner.timeZone);
		} catch {
			return null;
		}
	});

	// Reclassify due dates only when the account calendar or task metadata changes.
	let details = $derived.by(() => {
		if (!day || !Array.isArray(tasks)) return null;
		const items = new SvelteMap<string, { title: string; reasons: string[] }>();
		for (const task of tasks) {
			if (!task || typeof task.accountId !== 'string' || !task.accountId.trim()) return null;
			if (task.accountId !== accountId) continue;
			if (typeof task.id !== 'string' || !task.id.trim() || items.has(task.id)
				|| typeof task.title !== 'string') return null;
			if (!Number.isInteger(task.priority) || task.priority < 0 || task.priority > 9) return null;
			const due = myDayDue(task.dueAt, planner.timeZone)?.day;
			const reasons: string[] = [];
			if (due && due < day) reasons.push('Overdue');
			if (due === day) reasons.push('Due today');
			if (task.priority === 9) reasons.push('Important');
			items.set(task.id, { title: task.title.trim() || 'Untitled task', reasons });
		}
		return items;
	});

	let view = $derived.by(() => {
		if (!day || !details || !current || typeof current.day !== 'string' || day < current.day) return null;
		if (!Array.isArray(current.sourceTasks) || !Array.isArray(current.taskIds)) return null;
		if (myDayDue(current.day, planner.timeZone)?.day !== current.day) return null;
		// Start fresh removes the displayed members. Never roll over a partially joined plan.
		const unmatched = new SvelteSet<string>();
		if (readOnly && details.size !== current.sourceTasks.length) return null;
		for (const source of current.sourceTasks) {
			if (!source || typeof source !== 'object'
				|| ('accountId' in source && source.accountId !== accountId)) return null;
			const { id, status } = source;
			if (typeof id !== 'string' || !id.trim() || unmatched.has(id)) return null;
			if (readOnly && !details.has(id)) return null;
			if (!['needs-action', 'in-progress', 'completed', 'cancelled'].includes(status)) return null;
			unmatched.add(id);
		}
		for (const id of current.taskIds) {
			if (!details.has(id) || !unmatched.delete(id)) return null;
		}
		const today = day === current.day ? current : updateMyDayPlanner(current, { ...clock, type: 'carry-over' });
		const members = new SvelteSet(today.taskIds);
		const rows = today.sourceTasks.flatMap(({ id, status }) => {
			const task = details?.get(id);
			if (!task || status === 'cancelled' || (status === 'completed' && !members.has(id))) return [];
			return [{ id, ...task, done: status === 'completed' }];
		});
		const byId = new SvelteMap(rows.map(row => [row.id, row]));
		const planned = today.taskIds.flatMap(id => byId.get(id) ?? []);
		const open = rows.filter(row => !members.has(row.id));
		const rollover = today.day !== current.day && planned.length > 0;
		const yesterday = Date.parse(today.day) - Date.parse(current.day) === 86_400_000;
		return { today, planned, open, rollover, yesterday, previousDay: current.day };
	});
	let notice = $state.raw<{ forView: typeof view; message: string }>();
	let locked = $derived(readOnly || revoked || !view || view.rollover);
	let completed = $derived(view?.planned.filter(row => row.done).length ?? 0);
	let results = $derived(view?.open.filter(row => {
		const filter = filters[selected];
		if (filter === 'All open') return true;
		return filter === 'Suggested' ? row.reasons.length > 0 : row.reasons.includes(filter);
	}) ?? []);

	let prevKey: string | null = null;
	$effect(() => {
		if (revoked || editState?.base !== planner) editState = undefined;
		const key = view ? accountId : null;
		if (key !== prevKey) {
			prevKey = key;
			selected = 0;
			notice = undefined;
		} else if (focusAfterEdit === 'plan') {
			heading?.focus();
		} else if (focusAfterEdit === 'filter') {
			tabs[selected]?.focus();
		} else if (focusAfterEdit && document.activeElement === document.body) {
			focusAfterEdit.querySelector('input')?.focus();
		}
		focusAfterEdit = null;
	});

	function publish(next: MyDayPlanner, message: string) {
		editState = { base: planner, next };
		notice = { forView: view, message };
		onChange?.(next);
	}

	function rollover(carry: boolean) {
		if (readOnly || revoked || !view?.rollover) return;
		let next = view.today;
		if (!carry) {
			for (const { id } of view.planned) {
				next = updateMyDayPlanner(next, { ...clock, type: 'remove', taskId: id });
			}
		}
		focusAfterEdit = 'plan';
		publish(next, carry ? 'Unfinished tasks carried over.' : 'Started a new day. Tasks are still open.');
	}

	function edit(type: 'add' | 'remove' | 'complete' | 'reopen', taskId: string) {
		if (!current || locked || !view) return;
		const row = (type === 'add' ? view.open : view.planned).find(item => item.id === taskId);
		if (!row) return;
		if (type === 'reopen') {
			if (!row.done) return;
			// MyDayAction has no reopen. Match the Tasks list checkbox on the synthetic source.
			const sourceTasks = current.sourceTasks.map(task => task.id === taskId
				? Object.freeze({ id: taskId, status: 'needs-action' as const }) : task);
			publish(Object.freeze({ ...current, sourceTasks: Object.freeze(sourceTasks) }), `Reopened ${row.title}.`);
			return;
		}
		const next = updateMyDayPlanner(current, { ...clock, type, taskId });
		if (next === current) return;
		if (type !== 'complete') focusAfterEdit = 'filter';
		const messages = {
			add: `Added ${row.title} to My Day.`,
			remove: `Removed ${row.title} from My Day.`,
			complete: `Completed ${row.title}.`,
		};
		publish(next, messages[type]);
	}

	function choose(index: number) {
		selected = index;
		tabs[index]?.focus();
		const message = `${filters[index]}, ${results.length} ${results.length === 1 ? 'task' : 'tasks'}.`;
		notice = { forView: view, message };
	}

	function navigate(event: KeyboardEvent) {
		switch (event.key) {
			case 'ArrowRight': choose((selected + 1) % filters.length); break;
			case 'ArrowLeft': choose((selected + filters.length - 1) % filters.length); break;
			case 'End': choose(filters.length - 1); break;
			case 'Home': choose(0); break;
			case 'Escape':
				if (!selected) return;
				event.stopPropagation();
				choose(0);
				break;
			default: return;
		}
		event.preventDefault();
	}
</script>

{#key accountId}
<section class="planner" aria-labelledby="{uid}-title">
	<header>
		<h2 id="{uid}-title">
			<svg aria-hidden="true" width="20" height="20" viewBox="0 0 24 24" fill="none"
				stroke="currentColor" stroke-width="1.75" stroke-linecap="round">
				<circle cx="12" cy="12" r="4" />
				<path d="M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5m11 11L19 19M5 19l1.5-1.5m11-11L19 5" />
			</svg>
			My Day
		</h2>
		{#if view}<time datetime={view.today.day}>{view.today.day}</time>{/if}
	</header>
	<p class="sr-only" role="status" aria-live="polite" aria-atomic="true">{notice?.forView === view ? notice.message : ''}</p>
	{#if revoked}
		<p role="alert">Access to My Day has been revoked.</p>
	{:else if !view}
		<p role="alert">My Day is unavailable. {readOnly
			? 'Open Tasks and clear any filters to refresh your suggestions.'
			: 'Check the account date, time zone and task IDs.'}</p>
	{:else if readOnly && !view.planned.length && !view.open.length}
		<p class="empty">No more open tasks.</p>
	{:else}
		{#if readOnly}<p class="hint">My Day is read-only.</p>{/if}
		{#if view.rollover}
			<div class="rollover" role="group" aria-labelledby="{uid}-rollover">
				<p id="{uid}-rollover">Bring unfinished tasks from {view.yesterday ? 'yesterday' : view.previousDay} into My Day?</p>
				{#key JSON.stringify([view.previousDay, view.today.day, view.today.taskIds])}
					<div class="actions">
						<button type="button" class="btn btn--primary" disabled={readOnly} onclick={() => rollover(true)}>Carry over</button>
						<button type="button" class="btn btn--secondary" disabled={readOnly} onclick={() => rollover(false)}>Start fresh</button>
					</div>
				{/key}
			</div>
		{/if}
		<div>
			<header>
				<h3 tabindex="-1" bind:this={heading}>{view.rollover ? 'Unfinished' : 'Planned'}</h3>
				{#if view.planned.length && !view.rollover}
					<span class="hint">{completed} of {view.planned.length} complete</span>
				{/if}
			</header>
			{#if view.planned.length}
				<ol aria-label={view.rollover ? 'Unfinished tasks' : 'Planned tasks'}>
					{#each view.planned as row, index (row.id)}
						<li>
							{#key row.done}
								<label for="{uid}-task-{index}" class:done={row.done}>
									<input type="checkbox" id="{uid}-task-{index}" checked={row.done} disabled={locked}
										aria-label="{row.done ? 'Reopen' : 'Complete'} — {row.title}"
										onchange={(event) => {
											const input = event.currentTarget;
											if (document.activeElement === input) focusAfterEdit = input.closest('li');
											edit(row.done ? 'reopen' : 'complete', row.id);
										}} />
									<span>{row.title}</span>
								</label>
							{/key}
							<button type="button" class="btn btn--ghost" aria-label="Remove from My Day — {row.title}"
								disabled={locked} onclick={() => edit('remove', row.id)}>Remove</button>
						</li>
					{/each}
				</ol>
			{:else}
				<p class="empty">{readOnly ? 'No tasks planned.' : 'Choose a task below to plan your day.'}</p>
			{/if}
		</div>

		<div class="suggestions">
			<h3 id="{uid}-suggestions">Suggestions</h3>
			<div class="actions" role="tablist" aria-labelledby="{uid}-suggestions">
				{#each filters as filter, index (filter)}
					<button type="button" class="btn btn--secondary" role="tab" id="{uid}-tab-{index}"
						bind:this={tabs[index]} aria-controls="{uid}-panel-{index}" aria-selected={selected === index}
						tabindex={selected === index ? 0 : -1} onclick={() => choose(index)} onkeydown={navigate}>
						{filter}
					</button>
				{/each}
			</div>
			{#each filters as filter, index (filter)}
				<div role="tabpanel" id="{uid}-panel-{index}" aria-labelledby="{uid}-tab-{index}"
					hidden={selected !== index} tabindex="0">
					{#if selected === index}
						{#if results.length}
							<ul>
								{#each results as row (row.id)}
									<li>
										<div class="detail">
											{row.title}
											{#if row.reasons.length}
												<span class="hint" class:overdue={row.reasons.includes('Overdue')}>{row.reasons.join(' · ')}</span>
											{/if}
										</div>
										<button type="button" class="btn btn--secondary" disabled={locked}
											aria-label="Add to My Day — {row.title}" onclick={() => edit('add', row.id)}>Add to My Day</button>
									</li>
								{/each}
							</ul>
						{:else}
							<p class="empty">{view.open.length ? 'No matches. Try another filter.' : 'No more open tasks.'}</p>
						{/if}
					{/if}
				</div>
			{/each}
		</div>
	{/if}
</section>
{/key}

<style>
	.planner {
		display: grid;
		gap: var(--space-4);
		padding: var(--space-4);
		color: var(--text-primary);
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		overflow-wrap: anywhere;
	}
	header, h2, li, .actions, label {
		display: flex;
		align-items: center;
		gap: var(--space-2);
	}
	header, li { justify-content: space-between; }
	header, .actions { flex-wrap: wrap; }
	h2 { font-size: var(--text-xl); }
	svg { color: var(--accent-fg-on-subtle); }
	h3 { font-size: var(--text-lg); }
	time, .hint, .empty {
		color: var(--text-secondary);
		font-size: var(--text-sm);
	}
	.empty { padding-block: var(--space-3); }
	.rollover {
		background: var(--accent-subtle);
		border-radius: var(--radius-md);
		padding: var(--space-3);
	}
	.actions { margin-block-start: var(--space-2); }
	.suggestions {
		border-top: 1px solid var(--border-default);
		padding-top: var(--space-3);
	}
	[role="tab"] { border-radius: var(--radius-full); }
	[aria-selected="true"] {
		background: var(--accent-subtle);
		color: var(--accent-fg-on-subtle);
		border-color: var(--accent);
		font-weight: var(--weight-semibold);
	}
	ol, ul { list-style: none; margin-top: var(--space-2); }
	li { padding-block: var(--list-item-py); }
	li + li { border-top: 1px solid var(--border-subtle); }
	li button { flex-shrink: 0; }
	label, .detail { flex: 1; min-width: 0; }
	label { min-height: var(--control-height); }
	input { flex-shrink: 0; accent-color: var(--accent); }
	.done { text-decoration: line-through; color: var(--text-caption); }
	.detail .hint { display: block; }
	.overdue, [role="alert"] { color: var(--danger-fg); }
	:focus-visible { outline: none; box-shadow: var(--focus-ring); }

	@media (pointer: coarse), (max-width: 767px) {
		label, button { min-height: var(--touch-target-min); min-width: var(--touch-target-min); }
	}

	@media (forced-colors: active) {
		[aria-selected="true"] { border-color: Highlight; text-decoration: underline; }
		:focus-visible { outline: 2px solid Highlight; outline-offset: 2px; }
	}
</style>
