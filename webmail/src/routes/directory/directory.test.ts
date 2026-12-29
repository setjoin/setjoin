import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/svelte/svelte5';
import DirectoryPage from './+page.svelte';
import OrgChart from '$lib/components/OrgChart.svelte';
import type { DirectoryNode } from '$lib/stores/directory';

const NODES: DirectoryNode[] = [
	{ id: '1', name: 'Engineering', parentId: null, memberCount: 2 } as DirectoryNode
];

const loadSession = vi.fn().mockResolvedValue({});
const directoryTree = vi.fn().mockResolvedValue(NODES);
const setDirectoryAccountId = vi.fn();
const directoryMembers = vi.fn().mockResolvedValue({ list: [], total: 0 });

vi.mock('$lib/jmap/client', () => ({ loadSession: () => loadSession() }));
vi.mock('$lib/stores/directory', () => ({
	directoryTree: () => directoryTree(),
	setDirectoryAccountId: (id: string) => setDirectoryAccountId(id),
	directoryMembers: (...a: unknown[]) => directoryMembers(...a)
}));
// OrgChart issues its own fetch on mount; stub it.
vi.mock('$lib/components/OrgChart.svelte', () => ({ default: vi.fn(() => null) }));

describe('directory page', () => {
	beforeEach(() => {
		vi.clearAllMocks();
		directoryTree.mockResolvedValue(NODES);
		vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: true, json: async () => ({}) }));
	});
	afterEach(() => vi.unstubAllGlobals());

	it('renders M1 Tabs with sentence-case, space-free labels', async () => {
		const { container } = render(DirectoryPage);
		await screen.findByText('Engineering');
		const tablist = container.querySelector('[role="tablist"]');
		expect(tablist).not.toBeNull();
		const tabs = container.querySelectorAll('[role="tab"]');
		const labels = Array.from(tabs).map((t) => t.textContent?.trim());
		expect(labels).toContain('Directory browser');
		expect(labels).toContain('Organization chart');
		// No stray leading space and no Title Case "Browser"/"Chart".
		expect(labels).not.toContain('Directory Browser');
	});

	it('defaults to the company-directory heading and switches to org via the tab', async () => {
		const { container } = render(DirectoryPage);
		expect(await screen.findByText('Company directory')).toBeTruthy();

		const orgTab = Array.from(container.querySelectorAll('[role="tab"]')).find(
			(t) => t.textContent?.trim() === 'Organization chart'
		) as HTMLButtonElement;
		await fireEvent.click(orgTab);
		expect(orgTab.getAttribute('aria-selected')).toBe('true');
		expect(OrgChart).toHaveBeenCalledOnce();
		expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('Company directory');
	});

	it('shows the localized error banner when the directory fails to load', async () => {
		directoryTree.mockRejectedValueOnce(new Error('boom'));
		render(DirectoryPage);
		expect(await screen.findByText('Failed to load directory. Please try again.')).toBeTruthy();
		expect(screen.getByRole('alert')).toHaveTextContent('Failed to load directory.');
		expect(screen.queryByText('No members in this department.')).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		await fireEvent.click(await screen.findByText('Engineering'));
		expect(await screen.findByText('No members in this department.')).toBeVisible();
		expect(screen.getByRole('heading', { name: 'Engineering' })).toBeVisible();
		await fireEvent.click(screen.getByRole('button', { name: 'Back to departments' }));
		expect(screen.queryByRole('treeitem', { selected: true })).toBeNull();
		expect(screen.queryByText('No members in this department.')).toBeNull();
	});

	it('shows the empty tree without an empty member list', async () => {
		directoryTree.mockResolvedValueOnce([]);
		render(DirectoryPage);
		expect(await screen.findByText('No departments available.')).toBeVisible();
		expect(screen.queryByText('No members in this department.')).toBeNull();
		expect(directoryMembers).not.toHaveBeenCalled();
	});

	it.each([
		{ reason: 'a non-array response', tree: { length: 0 } },
		{ reason: 'only invalid department IDs', tree: [{ ...NODES[0], id: '5-tail' }] }
	])('offers retry instead of an empty tree for $reason', async ({ tree }) => {
		directoryTree.mockResolvedValueOnce(tree);
		render(DirectoryPage);
		expect(await screen.findByRole('alert')).toHaveTextContent('Failed to load directory.');
		expect(screen.queryByText('No departments available.')).toBeNull();
		expect(directoryMembers).not.toHaveBeenCalled();

		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByText('Engineering')).toBeVisible();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(directoryTree).toHaveBeenCalledTimes(2);
		expect(directoryMembers).not.toHaveBeenCalled();
	});

	it('filters departments without requesting members for an invalid id', async () => {
		directoryTree.mockResolvedValueOnce([
			...NODES,
			{ ...NODES[0], id: '5-tail', name: 'Invalid prefix' },
			{ ...NODES[0], id: '9007199254740992', name: 'Invalid size' }
		]);
		render(DirectoryPage);
		await screen.findByText('Engineering');
		expect(screen.queryByRole('button', { name: /Invalid prefix/ })).toBeNull();
		expect(screen.queryByRole('button', { name: /Invalid size/ })).toBeNull();
		const filter = screen.getByRole('textbox', { name: 'Search departments' });
		await fireEvent.input(filter, { target: { value: 'No such department' } });
		expect(screen.getByText('No matching departments.')).toBeVisible();
		await fireEvent.input(filter, { target: { value: 'eng' } });
		expect(screen.getByText('Engineering')).toBeVisible();
		expect(screen.queryByText('Invalid prefix')).toBeNull();
		expect(directoryMembers).not.toHaveBeenCalled();
	});

	it('wires live presence lookup on directory page and omits external/federated members', async () => {
		directoryMembers.mockResolvedValueOnce({
			list: [
				{
					id: '7',
					displayName: 'Alice Intra',
					email: 'alice@corp.local',
					firstName: 'Alice',
					lastName: 'Intra',
					phone: null,
					jobTitle: 'Engineer',
					department: 'Engineering',
					isManager: false,
					avatar: null,
				},
				{
					id: '8',
					displayName: 'External Partner',
					email: 'partner@external.test',
					firstName: 'External',
					lastName: 'Partner',
					phone: null,
					jobTitle: null,
					department: null,
					isManager: false,
					avatar: null,
					external: true,
				},
			],
			total: 2,
			offset: 0,
		});
		vi.stubGlobal(
			'fetch',
			vi.fn(async (input: RequestInfo | URL) => {
				const url = String(input);
				if (url.includes('/api/chat/presence')) {
					expect(url).toContain('userIds=7');
					expect(url).not.toContain('8');
					return { ok: true, status: 200, json: async () => ({ '7': true }) };
				}
				return { ok: true, status: 200, json: async () => ({}) };
			}),
		);

		const { container } = render(DirectoryPage);
		await fireEvent.click(await screen.findByText('Engineering'));
		await screen.findByText('Alice Intra');

		await vi.waitFor(() => {
			expect(container.querySelector('[data-presence="available"]')).not.toBeNull();
		});
		expect(container.querySelectorAll('[data-presence]')).toHaveLength(1);
	});
});
