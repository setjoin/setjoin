import { describe, expect, it, vi } from 'vitest';
import { tick } from 'svelte';
import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import type { DriveNode } from '$lib/drive/api';
import DriveTree from './DriveTree.svelte';

const tree = vi.fn();
vi.mock('$lib/drive/api', () => ({ tree: (...args: unknown[]) => tree(...args) }));

function folder(id: number, name: string, parentId: number | null = null): DriveNode {
	return { id, name, parentId, kind: 'folder', branchCount: 0, lock: null, capabilities: ['read_metadata'] };
}

describe('DriveTree', () => {
	it('keeps a pending collapse and shares one fetch across repeated ArrowRight presses', async () => {
		const children = Promise.withResolvers<DriveNode[]>();
		tree.mockReset().mockResolvedValueOnce([folder(1, 'Parent')]).mockReturnValueOnce(children.promise);
		render(DriveTree, { spaceId: 3, selectedFolderId: null, onSelect: vi.fn() });
		const row = await screen.findByRole('treeitem', { name: /Parent/ });
		await fireEvent.keyDown(row, { key: 'ArrowRight' });
		await fireEvent.keyDown(row, { key: 'ArrowRight' });
		expect(row).toHaveAttribute('aria-busy', 'true');
		expect(tree).toHaveBeenLastCalledWith(3, { parent: 1 });
		await fireEvent.keyDown(row, { key: 'ArrowLeft' });
		children.resolve([folder(2, 'Child', 1)]);
		await tick();
		expect(row).toHaveAttribute('aria-expanded', 'false');
		expect(screen.queryByText('Child')).toBeNull();
		await fireEvent.keyDown(row, { key: 'ArrowRight' });
		expect(screen.getByText('Child')).toBeTruthy();
		expect(tree).toHaveBeenCalledTimes(2);
	});

	it('skips a cached ancestor moved under its former child between expansions', async () => {
		tree.mockReset()
			.mockResolvedValueOnce([folder(1, 'Parent')])
			.mockResolvedValueOnce([folder(2, 'Child', 1)])
			.mockResolvedValueOnce([folder(1, 'Parent', 2), folder(3, 'Sibling', 2)]);
		render(DriveTree, { spaceId: 3, selectedFolderId: null, onSelect: vi.fn() });
		await fireEvent.keyDown(await screen.findByRole('treeitem', { name: /Parent/ }), { key: 'ArrowRight' });
		await fireEvent.keyDown(await screen.findByRole('treeitem', { name: /Child/ }), { key: 'ArrowRight' });
		expect(await screen.findByRole('treeitem', { name: /Sibling/ })).toHaveAttribute('aria-level', '4');
		expect(screen.getAllByText('Parent')).toHaveLength(1);
		expect(tree).toHaveBeenCalledTimes(3);
	});

	it('leaves Enter on nested buttons to their native click handler', async () => {
		tree.mockReset().mockResolvedValueOnce([folder(1, 'Parent')]).mockResolvedValueOnce([]);
		const onSelect = vi.fn();
		render(DriveTree, { spaceId: 3, selectedFolderId: null, onSelect });
		const row = await screen.findByRole('treeitem', { name: /Parent/ });
		const [chevron, label] = within(row).getAllByRole('button');
		await fireEvent.keyDown(chevron, { key: 'Enter' });
		await fireEvent.click(chevron);
		expect(onSelect).not.toHaveBeenCalled();
		expect(row).toHaveAttribute('aria-expanded', 'true');
		await fireEvent.keyDown(label, { key: 'Enter' });
		await fireEvent.click(label);
		expect(onSelect).toHaveBeenCalledOnce();
		expect(onSelect).toHaveBeenCalledWith(1);
		await fireEvent.keyDown(row, { key: 'Enter' });
		expect(onSelect).toHaveBeenCalledTimes(2);
		const root = screen.getByRole('treeitem', { selected: true });
		const rootLabel = within(root).getByRole('button');
		await fireEvent.keyDown(rootLabel, { key: 'Enter' });
		await fireEvent.click(rootLabel);
		expect(onSelect).toHaveBeenCalledTimes(3);
		expect(onSelect).toHaveBeenLastCalledWith(null);
	});
});
