import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick, type ComponentProps } from 'svelte';
import { setLocale } from '$lib/i18n';
import DriveVersionGraphPanel from './DriveVersionGraphPanel.svelte';

type Props = ComponentProps<typeof DriveVersionGraphPanel>;
type Version = Props['versions'][number];

function version(id: number, parentVersionId: number | null, branchId: number | null, note: string): Version {
	return { id, parentVersionId, branchId, note };
}

const branch = {
	id: 7, name: 'Review', status: 'review', headVersionId: 4, forkedFromVersionId: 1,
} as const;
const refs = { branchId: 7, baseVersionId: 1, oursVersionId: 3, theirsVersionId: 4 };
const conflicts = [
	{ id: 'a', label: 'Heading', base: 'Draft', ours: 'Final', theirs: 'Review copy' },
	{ id: 'b', label: 'Summary', base: '', ours: 'Short', theirs: 'Long' },
	{ id: 'c', label: 'Body', base: 'Original', ours: 'First edit', theirs: '<strong>Second</strong>' },
];
const props = {
	// Intentionally shuffled. The branch's first commit has the larger ID.
	versions: [
		version(1, null, null, 'Start'),
		version(4, 9, 7, 'Revise'),
		version(3, 1, null, 'Publish'),
		version(9, 1, 7, 'Outline'),
	],
	branches: [branch],
	headVersionId: 3,
	mergePreviews: [{ ...refs, conflicts }],
} satisfies Props;

function mergeButton() {
	return screen.getByRole('button', { name: 'Merge into main' });
}

function choice(group: string, name: string) {
	return within(screen.getByRole('group', { name: group })).getByRole('radio', { name });
}

afterEach(() => setLocale('en'));

describe('DriveVersionGraphPanel', () => {
	it('connects both merge parents and describes fork edges without relying on the drawing', () => {
		const { container } = render(DriveVersionGraphPanel, {
			...props,
			versions: [...props.versions, { ...version(2, 3, null, 'Merge'), mergedFromVersionId: 4 }],
			headVersionId: 2,
			branches: [{ ...branch, status: 'merged' }],
		});
		const rows = screen.getAllByRole('listitem');
		expect(rows).toHaveLength(5);
		expect(rows[0]).toHaveAttribute('aria-current', 'true');
		expect(rows[0]).toHaveTextContent('Parent #3');
		expect(rows[0]).toHaveTextContent('Merged from #4');
		expect(rows[0].querySelectorAll('path')).toHaveLength(2);
		expect(rows.at(-1)).toHaveTextContent('Initial version');
		expect(screen.getByText('Forked from #1')).toBeVisible();
		expect(screen.getAllByText('Review')).toHaveLength(2);
		expect(container.querySelectorAll('svg[aria-hidden="true"], [aria-hidden="true"] svg')).toHaveLength(5);
		expect(screen.queryByRole('combobox')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('previews only branch commits, oldest first, and updates on branch selection', async () => {
		render(DriveVersionGraphPanel, {
			...props,
			branches: [branch, { ...branch, id: 8, name: 'Empty', headVersionId: 1 }],
		});
		expect(screen.getByText('Forked from #1 · New base Main #3')).toBeVisible();
		const replay = screen.getByRole('list', { name: 'Replay in this order' });
		expect(within(replay).getAllByRole('listitem').map((row) => row.textContent))
			.toEqual(['#9 Outline', '#4 Revise']);
		await fireEvent.change(screen.getByRole('combobox', { name: 'Branch' }), { target: { value: '8' } });
		expect(screen.getByText('No commits to replay.')).toBeVisible();
		expect(screen.queryByRole('group')).toBeNull();
	});

	it('omits commits already merged into main and never guesses pruned ancestors', async () => {
		const { rerender } = render(DriveVersionGraphPanel, {
			...props,
			versions: [...props.versions, { ...version(6, 3, null, 'Partial merge'), mergedFromVersionId: 9 }],
			headVersionId: 6,
		});
		const replay = screen.getByRole('list', { name: 'Replay in this order' });
		expect(within(replay).getAllByRole('listitem')).toHaveLength(1);
		expect(replay).toHaveTextContent('#4 Revise');
		await rerender({ versions: props.versions.filter((v) => v.id !== 9), headVersionId: 3 });
		expect(screen.getByText('Parent #9 · Unavailable')).toBeVisible();
		expect(screen.getByText('The history needed for this preview is unavailable.')).toBeVisible();
		expect(screen.queryByRole('list', { name: 'Replay in this order' })).toBeNull();
	});

	it('excludes main ancestors reached through a side branch that predates the fork', () => {
		render(DriveVersionGraphPanel, {
			versions: [
				version(1, null, null, 'Start'), version(2, 1, null, 'Fork'), version(3, 2, null, 'Publish'),
				version(4, 2, 7, 'Review'), version(5, 1, 8, 'Side'),
				{ ...version(6, 4, 7, 'Merge'), mergedFromVersionId: 5 },
			],
			branches: [{ ...branch, headVersionId: 6, forkedFromVersionId: 2 }],
			headVersionId: 3,
		});
		const replay = screen.getByRole('list', { name: 'Replay in this order' });
		expect(within(replay).getAllByRole('listitem').map(row => row.textContent).sort())
			.toEqual(['#4 Review', '#5 Side']);
	});

	it('reports empty, duplicate and cyclic histories without offering writes', async () => {
		const { rerender } = render(DriveVersionGraphPanel, {
			...props, versions: [], canWrite: true, onMerge: vi.fn(),
		});
		expect(screen.getByRole('status')).toHaveTextContent('No versions yet.');
		await rerender({ versions: [...props.versions, props.versions[0]] });
		expect(screen.getByRole('alert')).toHaveTextContent('Version history is inconsistent.');
		await rerender({ versions: [version(1, 2, null, 'One'), version(2, 1, null, 'Two')] });
		expect(screen.getByRole('alert')).toHaveTextContent('Version history is inconsistent.');
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('displays escaped base, ours and theirs for readers and hides write controls', () => {
		const { container } = render(DriveVersionGraphPanel, { ...props, onMerge: vi.fn() });
		const body = screen.getByRole('group', { name: 'Body' });
		expect(body).toHaveTextContent('Common base #1');
		expect(body).toHaveTextContent('Original');
		expect(body).toHaveTextContent('First edit');
		expect(body).toHaveTextContent('<strong>Second</strong>');
		expect(container.querySelector('dd strong')).toBeNull();
		expect(screen.queryByRole('radio')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('requires every choice, keeps significant manual whitespace and submits only once', async () => {
		const pending = Promise.withResolvers<void>();
		const onMerge = vi.fn(() => pending.promise);
		render(DriveVersionGraphPanel, { ...props, canWrite: true, onMerge });
		expect(mergeButton()).toBeDisabled();
		await fireEvent.click(choice('Heading', 'Ours'));
		await fireEvent.click(choice('Summary', 'Theirs'));
		await fireEvent.click(choice('Body', 'Manual'));
		expect(choice('Heading', 'Ours')).toBeChecked();
		expect(choice('Summary', 'Theirs')).toBeChecked();
		const editor = screen.getByRole('textbox', { name: 'Merged text' });
		await fireEvent.input(editor, { target: { value: '   ' } });
		expect(mergeButton()).toBeDisabled();
		expect(screen.getByRole('status')).toHaveTextContent('Unresolved conflicts · 1');
		const text = '  Combined\nvalue  ';
		await fireEvent.input(editor, { target: { value: text } });
		await fireEvent.click(mergeButton());
		expect(mergeButton()).toBeDisabled();
		expect(editor).toBeDisabled();
		await fireEvent.click(mergeButton());
		expect(onMerge).toHaveBeenCalledTimes(1);
		expect(onMerge).toHaveBeenCalledWith({
			...refs,
			resolutions: [
				{ id: 'a', choice: 'ours' },
				{ id: 'b', choice: 'theirs' },
				{ id: 'c', choice: 'manual', text },
			],
		});
		pending.resolve();
		expect(await screen.findByText('Merge complete.')).toHaveAttribute('role', 'status');
		expect(mergeButton()).toBeDisabled();
	});

	it('keeps manual edits and merge status when polling replaces an equivalent preview and callback', async () => {
		const pending = Promise.withResolvers<void>();
		const onMerge = vi.fn(() => pending.promise);
		const preview = { ...refs, conflicts: [conflicts[0]] };
		const { rerender } = render(DriveVersionGraphPanel, {
			...props, canWrite: true, onMerge: vi.fn(), mergePreviews: [preview],
		});
		await fireEvent.click(choice('Heading', 'Manual'));
		await fireEvent.input(screen.getByRole('textbox'), { target: { value: 'Combined' } });
		await rerender({ mergePreviews: [structuredClone(preview)], onMerge });
		expect(screen.getByRole('textbox')).toHaveValue('Combined');
		await fireEvent.click(mergeButton());
		expect(onMerge).toHaveBeenCalledWith({ ...refs, resolutions: [{ id: 'a', choice: 'manual', text: 'Combined' }] });

		const { id, label, base, ours, theirs } = conflicts[0];
		await rerender({ mergePreviews: [{ ...refs, conflicts: [{ label, id, base, ours, theirs }] }], onMerge: vi.fn() });
		expect(screen.getByRole('textbox')).toHaveValue('Combined');
		expect(screen.getByRole('status')).toHaveTextContent('Merging…');
		expect(mergeButton()).toBeDisabled();
		pending.resolve();
		await screen.findByText('Merge complete.');
		await rerender({ mergePreviews: [structuredClone(preview)] });
		expect(screen.getByRole('status')).toHaveTextContent('Merge complete.');
		expect(mergeButton()).toBeDisabled();

		await rerender({ mergePreviews: [{ ...refs, conflicts: [{ ...conflicts[0], theirs: 'Revised' }] }] });
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('Unresolved conflicts · 1');
	});

	it('preserves choices for a retry and excludes discarded manual text from the request', async () => {
		const onMerge = vi.fn().mockRejectedValueOnce(new Error('internal detail')).mockResolvedValueOnce(undefined);
		render(DriveVersionGraphPanel, {
			...props, canWrite: true, onMerge, mergePreviews: [{ ...refs, conflicts: [conflicts[0]] }],
		});
		await fireEvent.click(choice('Heading', 'Manual'));
		await fireEvent.input(screen.getByRole('textbox'), { target: { value: 'Unused' } });
		await fireEvent.click(choice('Heading', 'Theirs'));
		await fireEvent.click(mergeButton());
		expect(screen.getByRole('alert')).toHaveTextContent('Merge failed.');
		expect(screen.queryByText('internal detail')).toBeNull();
		expect(choice('Heading', 'Theirs')).toBeChecked();
		await fireEvent.click(mergeButton());
		expect(onMerge).toHaveBeenLastCalledWith({ ...refs, resolutions: [{ id: 'a', choice: 'theirs' }] });
		expect(screen.getByRole('status')).toHaveTextContent('Merge complete.');
	});

	it('rejects stale comparisons and drops drafts when the main head changes', async () => {
		const { rerender } = render(DriveVersionGraphPanel, { ...props, canWrite: true, onMerge: vi.fn() });
		await fireEvent.click(choice('Heading', 'Manual'));
		await fireEvent.input(screen.getByRole('textbox'), { target: { value: 'Old draft' } });
		await rerender({ headVersionId: 5, versions: [...props.versions, version(5, 3, null, 'Update')] });
		expect(screen.getByRole('alert')).toHaveTextContent('Refresh before merging.');
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ mergePreviews: [{ ...refs, oursVersionId: 5, conflicts }] });
		expect(choice('Heading', 'Manual')).not.toBeChecked();
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(mergeButton()).toBeDisabled();
	});

	it('keeps a delayed completion on the old comparison when a fresh preview arrives', async () => {
		const pending = Promise.withResolvers<void>();
		const onMerge = vi.fn(() => pending.promise);
		const { rerender } = render(DriveVersionGraphPanel, {
			...props, canWrite: true, onMerge, mergePreviews: [{ ...refs, conflicts: [] }],
		});
		expect(screen.getByText('Common base #1 · No conflicts.')).toBeVisible();
		await fireEvent.click(mergeButton());
		expect(onMerge).toHaveBeenCalledWith({ ...refs, resolutions: [] });
		await rerender({
			versions: [...props.versions, version(5, 3, null, 'Update')],
			headVersionId: 5,
			mergePreviews: [{ ...refs, oursVersionId: 5, conflicts }],
		});
		await fireEvent.click(choice('Heading', 'Ours'));
		pending.resolve();
		await pending.promise;
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent('Unresolved conflicts · 2');
		expect(choice('Heading', 'Ours')).toBeChecked();
		expect(choice('Body', 'Manual')).toBeEnabled();
	});

	it('switches languages in place without losing pending choices', async () => {
		render(DriveVersionGraphPanel, { ...props, canWrite: true, onMerge: vi.fn() });
		await fireEvent.click(choice('Heading', 'Ours'));
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region', { name: '版本图' })).toHaveAttribute('lang', 'zh');
		expect(screen.getByRole('heading', { name: '变基预览' })).toBeVisible();
		expect(choice('Heading', '我方')).toBeChecked();
		setLocale('de');
		await tick();
		expect(screen.getByRole('region', { name: 'Versionsgraph' })).toHaveAttribute('lang', 'de');
		expect(screen.getByRole('heading', { name: 'Drei-Wege-Merge' })).toBeVisible();
		expect(choice('Heading', 'Unsere Version')).toBeChecked();
	});
});
