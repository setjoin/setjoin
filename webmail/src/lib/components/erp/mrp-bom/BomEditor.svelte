<svelte:options runes={true} />

<script lang="ts">
	import { Button, Input, Select } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { parseQuantity, planWorkOrder, type BomFailure, type BomNode, type WorkOrder } from './bom';
	import { copy } from './copy';

	interface Props {
		workOrder: WorkOrder;
		onPreview?: (order: WorkOrder) => void;
	}

	let { workOrder, onPreview }: Props = $props();

	// Rebuild both formatters when the live locale changes, even with the same order.
	const display = $derived({
		labels: copy[$locale],
		// Seventeen significant digits preserve round trips for finite JS numbers.
		number: new Intl.NumberFormat(localeCode(), { maximumSignificantDigits: 17 }),
		date: new Intl.DateTimeFormat(localeCode(), { timeZone: 'UTC', dateStyle: 'medium' })
	});
	const labels = $derived(display.labels);
	const statusId = $props.id();
	let draft = $derived(workOrder);
	let parentId = $derived(workOrder.productId.trim());
	let componentId = $state('');
	let quantity = $state('1');
	let message = $state<'valid' | 'added' | 'undone'>('valid');
	let rejected = $state<BomFailure>();
	const plan = $derived(planWorkOrder(draft));
	const problem = $derived(plan.ok ? rejected : plan);
	const canUndo = $derived(draft.edges.length > workOrder.edges.length);

	function add(event: SubmitEvent) {
		event.preventDefault();
		if (!(event.currentTarget instanceof HTMLFormElement)) return;
		// The bound number may already have lost digits present in the input.
		const field = event.currentTarget.elements.namedItem('quantity');
		const amount = parseQuantity(field instanceof HTMLInputElement ? field.value : '');
		const id = componentId.trim();
		if (typeof amount !== 'number') {
			rejected = id
				? { ...amount, path: [parentId, id] }
				: { ok: false, issue: 'missingPart', path: [] };
			return;
		}
		const candidate = { parentId, componentId: id, quantity: amount };
		const next = { ...draft, edges: [...draft.edges, candidate] };
		const checked = planWorkOrder(next);
		if (!checked.ok) {
			rejected = checked;
			return;
		}
		draft = next;
		rejected = undefined;
		message = 'added';
		componentId = '';
		quantity = '1';
		onPreview?.(next);
	}

	function undo() {
		if (!canUndo) return;
		const next = { ...draft, edges: draft.edges.slice(0, -1) };
		draft = next;
		parentId = next.productId.trim();
		rejected = undefined;
		message = 'undone';
		onPreview?.(next);
	}

	function clearFeedback() {
		rejected = undefined;
		message = 'valid';
	}
</script>

{#snippet branch(node: BomNode, depth: number, parentQuantity?: number)}
	<li>
		<div class="line" class:root={depth === 0}>
			<bdi>{node.id}</bdi>
			<span>
				{#if parentQuantity !== undefined}
					{display.number.format(parentQuantity)} × {display.number.format(node.quantity)} =
				{/if}
				<strong>{display.number.format(node.required)}</strong>
			</span>
		</div>
		{#if node.children.length}
			<ul class:indent={depth < 6}>
				{#each node.children as child (child)}
					{@render branch(child, depth + 1, node.required)}
				{/each}
			</ul>
		{/if}
	</li>
{/snippet}

<div class="preview">
	<div class="summary">
		<span>{labels.order} <strong><bdi>{draft.reference}</bdi></strong></span>
		{#if draft.dueAt !== undefined && Math.abs(draft.dueAt) <= 8.64e15}
			<span>{labels.due} {display.date.format(draft.dueAt)}</span>
		{/if}
	</div>
	{#if plan.ok}
		<div>
			<div class="line headings">
				<span>{labels.parts}</span>
				<span>{labels.required}</span>
			</div>
			<ul aria-label={labels.parts}>
				{@render branch(plan.root, 0)}
			</ul>
		</div>
		<form novalidate onsubmit={add} oninput={clearFeedback}>
			<div class="fields">
				<Select label={labels.parent} options={plan.parents} bind:value={parentId} />
				<Input
					label={labels.component}
					bind:value={componentId}
					aria-invalid={rejected?.issue === 'missingPart' || rejected?.issue === 'self' || rejected?.issue === 'cycle'}
					aria-describedby={statusId}
					autocomplete="off"
				/>
				<Input
					label={labels.quantityLabel}
					name="quantity"
					type="number"
					step="any"
					bind:value={quantity}
					aria-invalid={rejected?.issue === 'quantity' || rejected?.issue === 'range'}
					aria-describedby={statusId}
				/>
			</div>
			<div class="actions">
				<Button type="submit">{labels.add}</Button>
				{#if canUndo}
					<Button variant="secondary" onclick={undo}>{labels.undo}</Button>
				{/if}
				<span>{labels.local}</span>
			</div>
		</form>
	{/if}
	<p id={statusId} role="status" aria-live="polite" aria-atomic="true" class:error={!!problem}>
		{#if problem}
			{labels[problem.issue]}
			{#if problem.path.length}<bdi>{problem.path.join(' → ')}</bdi>{/if}
		{:else}
			{labels[message]}
		{/if}
	</p>
</div>

<style>
	.preview,
	form,
	.fields {
		display: grid;
		gap: var(--space-3);
	}

	.preview {
		color: var(--text-primary);
		font-size: var(--text-md);
		overflow-wrap: anywhere;
	}

	.fields {
		grid-template-columns: repeat(auto-fit, minmax(min(100%, var(--menu-min-width)), 1fr));
		align-items: end;
	}

	.summary,
	.actions,
	.line {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2) var(--space-3);
	}

	.summary,
	.headings,
	.actions {
		color: var(--text-secondary);
		font-size: var(--text-sm);
	}

	.summary,
	.line {
		justify-content: space-between;
	}

	.line {
		min-height: var(--row-height);
		padding-inline: var(--space-2);
		border-bottom: thin solid var(--border-subtle);
		font-variant-numeric: tabular-nums;
	}

	.root {
		background: var(--surface-page);
		font-weight: var(--weight-semibold);
	}

	.line strong {
		display: inline-block;
		min-width: var(--space-8);
		text-align: end;
	}

	ul,
	p {
		margin: 0;
		padding: 0;
		list-style: none;
	}

	.indent {
		margin-inline-start: var(--space-4);
		border-inline-start: thin solid var(--border-default);
	}

	.error {
		color: var(--danger-fg);
	}
</style>
