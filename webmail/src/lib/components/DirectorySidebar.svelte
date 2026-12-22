<svelte:options runes={true} />

<script module lang="ts">
	import type { DirectoryNode } from '$lib/stores/directory';

	export function validDepartments(nodes: DirectoryNode[]): DirectoryNode[] {
		return nodes.filter((node) => /^[1-9]\d*$/.test(node.id) && Number.isSafeInteger(Number(node.id)));
	}
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { t } from '$lib/i18n';

	let { nodes = [], onsetSelect, selectedId = $bindable(null) }: {
		nodes: DirectoryNode[];
		onsetSelect?: (id: string) => void;
		selectedId?: string | null;
	} = $props();

	let expanded = $state<Set<string>>(new Set());

	function toggle(id: string) {
		if (expanded.has(id)) expanded.delete(id); else expanded.add(id);
		expanded = new Set(expanded);
	}

	function select(id: string) {
		selectedId = id;
		onsetSelect?.(id);
	}

	function buildTree(): TreeNode[] {
		const map = new Map<string, TreeNode>();
		const roots: TreeNode[] = [];
		for (const n of nodes) {
			map.set(n.id, { ...n, children: [] });
		}
		for (const n of nodes) {
			const t = map.get(n.id)!;
			if (n.parentId && map.has(n.parentId)) {
				map.get(n.parentId)!.children.push(t);
			} else {
				roots.push(t);
			}
		}
		return roots;
	}

	interface TreeNode extends DirectoryNode {
		children: TreeNode[];
	}

	const tree = $derived(buildTree());
</script>

<div class="dir-tree" role="tree" aria-label={t('directory.tree.label')}>
	{#each tree as node (node.id)}
		{#snippet treenode(args: { node: TreeNode; depth: number })}
			{@const { node: n, depth } = args}
			{@const hasChildren = n.children.length > 0 || n.memberCount > 0}
			<div
				class="tree-row"
				class:selected={selectedId === n.id}
				role="treeitem"
				aria-level={depth + 1}
				aria-selected={selectedId === n.id}
				aria-expanded={hasChildren ? expanded.has(n.id) : undefined}
				style:padding-inline-start={'calc(var(--space-3) * ' + Math.min(depth, 5) + ')'}
			>
				{#if hasChildren}
					<button
						class="chevron"
						aria-label={expanded.has(n.id) ? t('directory.tree.collapse') : t('directory.tree.expand')}
						onclick={() => toggle(n.id)}
					>
						<Icon name={expanded.has(n.id) ? 'ChevronDown' : 'ChevronRight'} size={14} />
					</button>
				{:else}
					<span class="chevron-placeholder"></span>
				{/if}
				<button class="tree-label" onclick={() => select(n.id)}>
					<span class="dept-icon"><Icon name="Folder" size={14} /></span>
					<span class="dept-name">{n.name}</span>
					{#if n.memberCount > 0}
						<span class="dept-count">({n.memberCount})</span>
					{/if}
				</button>
			</div>
			{#if expanded.has(n.id) && n.children.length > 0}
				<div role="group">
					{#each n.children as child (child.id)}
						{@render treenode({ node: child, depth: depth + 1 })}
					{/each}
				</div>
			{/if}
		{/snippet}
		{@render treenode({ node, depth: 0 })}
	{/each}
</div>

<style>
	.dir-tree {
		display: flex;
		flex-direction: column;
		gap: 0;
	}
	.dir-tree :global([role='group']) {
		display: flex;
		flex-direction: column;
		gap: 0;
	}
	.tree-row {
		display: flex;
		align-items: center;
		gap: 0;
		padding: var(--space-1) var(--space-2);
		border-radius: var(--radius-sm);
		cursor: pointer;
	}
	.tree-row:hover {
		background: var(--surface-hover);
	}
	.tree-row.selected {
		background: var(--surface-selected);
	}
	.chevron {
		width: var(--control-height-sm);
		height: var(--control-height-sm);
		border: none;
		background: none;
		cursor: pointer;
		color: var(--text-secondary);
		padding: 0;
		display: flex;
		align-items: center;
		justify-content: center;
		flex-shrink: 0;
		border-radius: var(--radius-xs);
	}
	.chevron:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}
	.chevron-placeholder {
		width: var(--control-height-sm);
		flex-shrink: 0;
	}
	.tree-label {
		min-height: var(--control-height-sm);
		border: none;
		background: none;
		cursor: pointer;
		display: flex;
		align-items: center;
		gap: var(--space-1);
		min-width: 0;
		font-size: var(--text-sm);
		color: var(--text-primary);
		padding: 0;
		text-align: left;
		flex: 1;
		border-radius: var(--radius-xs);
	}
	.tree-label:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}
	.dept-icon {
		display: inline-flex;
		color: var(--text-secondary);
	}
	.dept-name {
		flex: 1;
		overflow-wrap: anywhere;
	}
	.dept-count {
		font-size: var(--text-xs);
		color: var(--text-caption);
	}

	@media (max-width: 767px), (pointer: coarse) {
		.chevron-placeholder {
			width: var(--touch-target-min);
		}

		.tree-label,
		.chevron {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		.tree-row.selected .tree-label,
		.tree-row.selected .dept-icon,
		.tree-row.selected .dept-count,
		.tree-row.selected .chevron {
			color: HighlightText;
		}

		.tree-label:focus-visible,
		.chevron:focus-visible {
			outline: 2px solid Highlight;
		}
	}
</style>
