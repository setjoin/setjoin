<svelte:options runes={true} />

<script lang="ts">
	import { SvelteMap } from 'svelte/reactivity';
	import { Button } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import type { MyDayPlanner } from '$lib/tasks/myDayPlanner';
	import { copy } from './copy';
	import { planFocus, type Completion, type FocusTask } from './planner';

	interface Props {
		planner: MyDayPlanner;
		tasks: readonly FocusTask[];
		/** The host advances this clock and keys the component by login. */
		atMs: number;
		readOnly?: boolean;
		revoked?: boolean;
		onComplete?: (request: Completion) => Promise<Completion>;
	}

	type Action = 'pending' | 'superseded' | 'failed' | { completedOn: string };

	let { planner, tasks, atMs, readOnly = false, revoked = false, onComplete }: Props = $props();
	const uid = $props.id();
	const labels = $derived(copy[$locale]);
	const accountId = $derived(revoked ? null : planner?.accountId);
	// Keep locks across clock ticks and snapshot refreshes. A retired account's
	// requests can settle only into the map they captured before submission.
	let prevKey: string | null = null;
	let actions = $state.raw<SvelteMap<string, Action> | null>(null);
	$effect.pre(() => {
		if (!revoked && (typeof accountId !== 'string' || !accountId.trim())) return;
		if (accountId === prevKey) return;
		prevKey = accountId;
		actions = accountId ? new SvelteMap<string, Action>() : null;
	});
	const view = $derived(accountId ? planFocus(planner, tasks, atMs) : null);
	const writable = $derived(!readOnly && !!onComplete);
	const rows = $derived.by(() => {
		if (!view) return [];
		const { day, rows: planned } = view;
		return planned.flatMap(row => {
			const action = actions?.get(row.id);
			if (typeof action === 'object' && action.completedOn < day) return [];
			return [{ ...row, action, done: row.done || typeof action === 'object' }];
		});
	});
	const completed = $derived(rows.filter(row => row.done).length);

	$effect(() => {
		if (!view || !actions?.size) return;
		// Once the planner confirms a terminal state, only the in-flight lock survives.
		for (const { id, status } of planner.sourceTasks) {
			if (status !== 'completed' && status !== 'cancelled') continue;
			const action = actions.get(id);
			if (action === 'pending') actions.set(id, 'superseded');
			else if (action && action !== 'superseded') actions.delete(id);
		}
	});

	async function complete(taskId: string, button: HTMLButtonElement) {
		const locks = actions;
		if (!locks || !accountId || accountId !== prevKey || !view || !onComplete || readOnly) return;
		const previous = locks.get(taskId);
		if (previous !== undefined && previous !== 'failed') return;
		if (!view.rows.some(row => row.id === taskId && !row.done)) return;

		const day = view.day;
		const request: Completion = Object.freeze({ accountId, taskId, status: 'completed' });
		locks.set(taskId, 'pending');
		// Keep keyboard focus in this row when the native button becomes disabled.
		if (document.activeElement === button) button.closest('li')?.focus();
		let result: Action;
		try {
			const receipt = await onComplete(request);
			const confirmed = receipt.accountId === request.accountId && receipt.taskId === taskId
				&& receipt.status === 'completed';
			result = confirmed ? { completedOn: day } : 'failed';
		} catch {
			result = 'failed';
		}
		if (locks.get(taskId) === 'superseded') locks.delete(taskId);
		else locks.set(taskId, result);
	}
</script>

{#key accountId}
<section lang={$locale} aria-labelledby="{uid}-title">
	<header>
		<h2 id="{uid}-title">{labels.title}</h2>
		{#if view}<time datetime={view.day}>{view.day} UTC</time>{/if}
	</header>
	{#if revoked}
		<p role="alert">{labels.revoked}</p>
	{:else if !view}
		<p role="alert">{labels.unavailable}</p>
	{:else}
		<p role="status" aria-atomic="true">
			{rows.length ? labels.progress(completed, rows.length) : labels.empty}
		</p>
		{#if rows.length}
			{#if !writable}<p>{labels.readOnly}</p>{/if}
			<ol aria-labelledby="{uid}-title">
				{#each rows as row (row.id)}
					{@const title = row.title || labels.untitled}
					{@const pending = row.action === 'pending' || row.action === 'superseded'}
					{@const failed = row.action === 'failed'}
					{@const action = pending ? labels.pending : failed ? labels.retry : labels.complete}
					<li tabindex="-1">
						<div class="detail">
							<bdi class:done={row.done}>{title}</bdi>
							{#if !row.done && (row.carried || row.due)}
								<div class="meta">
									{#if row.carried}<span>{labels.carried}</span>{/if}
									{#if row.due === view.day}
										<span>{labels.dueToday}</span>
									{:else if row.due}
										<span class:overdue={row.due < view.day}>
											{row.due < view.day ? labels.overdue : labels.due}
											<time datetime={row.due}>{row.due}</time>
										</span>
									{/if}
								</div>
							{/if}
							{#if row.href}
								{@const link = row.href === '/tasks' ? labels.tasks : labels.planner}
								<a href={row.href} aria-label="{link} — {title}">{link}</a>
							{/if}
							{#if failed && !row.done && writable}
								<p role="alert"><bdi class="sr-only">{title}</bdi> {labels.failed}</p>
							{/if}
						</div>
						{#if row.done}
							<span class="completed">{labels.done}</span>
						{:else if writable}
							<Button variant="secondary" disabled={pending} aria-busy={pending}
								aria-label="{action} — {title}"
								onclick={(event) => void complete(row.id, event.currentTarget)}>
								{action}
							</Button>
						{/if}
					</li>
				{/each}
			</ol>
		{/if}
	{/if}
</section>
{/key}

<style>
	section {
		padding: var(--space-4);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
		color: var(--text-primary);
		overflow-wrap: anywhere;
	}
	header, li, .meta {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-1) var(--space-3);
	}
	header, li { justify-content: space-between; }
	h2 { font-size: var(--text-xl); }
	p, .meta, header time, .completed, a { font-size: var(--text-sm); }
	p, .meta, header time, .done { color: var(--text-secondary); }
	p, .meta { margin-block-start: var(--space-1); }
	time { font-variant-numeric: tabular-nums; }
	ol { list-style: none; margin-block-start: var(--space-3); padding: 0; }
	li { border-top: 1px solid var(--border-subtle); padding-block: var(--list-item-py); }
	.detail { flex: 1 1 22ch; min-width: 0; }
	bdi { display: block; font-weight: var(--weight-medium); }
	.done { text-decoration: line-through; }
	.completed { color: var(--success-fg); }
	.overdue, [role="alert"] { color: var(--danger-fg); }
	a {
		display: inline-flex;
		align-items: center;
		min-height: var(--control-height);
		text-decoration: underline;
	}
	:focus-visible { outline: none; box-shadow: var(--focus-ring); }

	@media (pointer: coarse), (width < 768px) {
		a, li :global(button) {
			min-height: var(--touch-target-min);
			min-width: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		section, li { border-color: buttonborder; }
		:focus-visible { outline: 2px solid highlight; outline-offset: 2px; }
	}
</style>
