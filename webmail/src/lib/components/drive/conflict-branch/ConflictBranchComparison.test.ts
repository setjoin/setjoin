import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import ConflictBranchComparison from './ConflictBranchComparison.svelte';
import type { ConflictSnapshot } from './comparison';
import { copy } from './copy';

const snapshot = {
	file: { id: 5, name: 'Report.xlsx', headVersionId: 14 },
	branch: {
		id: 3, name: 'Budget', status: 'review', headVersionId: 16,
		forkedFromVersionId: 12, ffEligible: false
	},
	versions: [
		{ id: 12, branchId: null, size: 200, createdAt: '2026-03-01T10:00:00Z' },
		{ id: 14, branchId: null, authorName: 'Luca', size: 225, createdAt: '2026-03-02T10:00:00Z' },
		{ id: 16, branchId: 3, authorName: 'Lin', size: 205, createdAt: '2026-03-02T11:00:00Z', note: '<b>Totals</b>' }
	]
} satisfies ConflictSnapshot;
const eligible = {
	...snapshot,
	file: { ...snapshot.file, headVersionId: 12 },
	branch: { ...snapshot.branch, ffEligible: true }
};
const refs = { nodeId: 5, branchId: 3, baseVersionId: 12, mainVersionId: 14, branchVersionId: 16 };

function next() {
	return screen.getByRole('button', { name: copy.en.continue });
}

afterEach(() => setLocale('en'));

describe('ConflictBranchComparison', () => {
	it('shows both heads and the fork without choosing the latest edit', async () => {
		const onContinue = vi.fn();
		render(ConflictBranchComparison, { snapshot, canResolve: true, onContinue });
		expect(screen.getByText('Report.xlsx')).toBeVisible();
		expect(screen.getByText('Budget')).toBeVisible();
		expect(screen.getByText('#12')).toBeVisible();
		expect(screen.getByText(/Version #14/)).toBeVisible();
		expect(screen.getByText(/Version #16/)).toBeVisible();
		expect(screen.getByText('Luca')).toBeVisible();
		expect(screen.getByText('Lin')).toBeVisible();
		expect(screen.getByText('<b>Totals</b>')).toBeVisible();
		expect(screen.getByRole('status')).toHaveTextContent(copy.en.safety);
		expect(screen.queryByRole('radio', { name: copy.en.ff })).toBeNull();
		expect(screen.getAllByRole('radio')).toHaveLength(2);
		for (const radio of screen.getAllByRole('radio')) expect(radio).not.toBeChecked();
		expect(next()).toBeDisabled();
		await fireEvent.click(screen.getByRole('radio', { name: copy.en.keep_both }));
		expect(next()).toHaveAccessibleDescription(copy.en.keepHint);
		expect(onContinue).not.toHaveBeenCalled();
		await fireEvent.click(next());
		expect(onContinue).toHaveBeenCalledExactlyOnceWith({ ...refs, kind: 'resolve', verb: 'keep_both' });
		expect(next()).toBeDisabled();
	});

	it('hands explicit resolution to the host without a write verb', async () => {
		const onContinue = vi.fn();
		render(ConflictBranchComparison, { snapshot, canResolve: true, onContinue });
		await fireEvent.click(screen.getByRole('radio', { name: copy.en.explicit_resolution }));
		expect(next()).toHaveAccessibleDescription(copy.en.reviewHint);
		await fireEvent.click(next());
		expect(onContinue).toHaveBeenCalledExactlyOnceWith({ ...refs, kind: 'review' });
	});

	it('requires an explicit choice even when a fast-forward is possible', async () => {
		const onContinue = vi.fn();
		render(ConflictBranchComparison, { snapshot: eligible, canResolve: true, onContinue });
		expect(next()).toBeDisabled();
		await fireEvent.click(screen.getByRole('radio', { name: copy.en.ff }));
		expect(next()).toHaveAccessibleDescription(copy.en.ffHint);
		expect(onContinue).not.toHaveBeenCalled();
		await fireEvent.click(next());
		expect(onContinue).toHaveBeenCalledExactlyOnceWith({
			...refs, mainVersionId: 12, kind: 'resolve', verb: 'ff'
		});
	});

	it('retires choices on head changes and loss of access', async () => {
		const onContinue = vi.fn();
		const { rerender } = render(ConflictBranchComparison, { snapshot: eligible, canResolve: true, onContinue });
		await fireEvent.click(screen.getByRole('radio', { name: copy.en.ff }));
		await rerender({ snapshot });
		expect(screen.queryByRole('radio', { name: copy.en.ff })).toBeNull();
		expect(next()).toBeDisabled();
		await fireEvent.click(screen.getByRole('radio', { name: copy.en.keep_both }));
		await rerender({
			snapshot: {
				...snapshot,
				branch: { ...snapshot.branch, headVersionId: 18 },
				versions: [...snapshot.versions, { ...snapshot.versions[2], id: 18 }]
			}
		});
		expect(screen.getByText(/Version #18/)).toBeVisible();
		expect(next()).toBeDisabled();
		await fireEvent.click(screen.getByRole('radio', { name: copy.en.keep_both }));
		await rerender({ canResolve: false });
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ canResolve: true });
		expect(next()).toBeDisabled();
		expect(screen.getByRole('radio', { name: copy.en.keep_both })).not.toBeChecked();
		expect(onContinue).not.toHaveBeenCalled();
	});

	it('defaults to read-only and withholds actions on incomplete or closed branches', async () => {
		const { rerender } = render(ConflictBranchComparison, { snapshot, onContinue: vi.fn() });
		expect(screen.getByText(copy.en.readOnly)).toBeVisible();
		expect(screen.queryByRole('radio')).toBeNull();
		await rerender({ canResolve: true, snapshot: { ...snapshot, versions: [] } });
		expect(screen.getByRole('status')).toHaveTextContent(copy.en.unavailable);
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ snapshot: { ...snapshot, branch: { ...snapshot.branch, status: 'merged' } } });
		expect(screen.getByRole('status')).toHaveTextContent(copy.en.closed);
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('isolates radio groups and translates the current choice with formal address', async () => {
		const props = { snapshot, canResolve: true, onContinue: vi.fn() };
		render(ConflictBranchComparison, props);
		render(ConflictBranchComparison, props);
		const [first, second] = screen.getAllByRole('region', { name: copy.en.title });
		for (const region of [first, second]) {
			await fireEvent.click(within(region).getByRole('radio', { name: copy.en.keep_both }));
		}
		for (const language of ['zh', 'de'] as const) {
			setLocale(language);
			await tick();
			const labels = copy[language];
			expect(labels.choose).toContain(language === 'zh' ? '您' : 'Sie');
			for (const region of [first, second]) {
				expect(region).toHaveAccessibleName(labels.title);
				expect(within(region).getByRole('group', { name: labels.choose })).toBeVisible();
				expect(within(region).getByRole('radio', { name: labels.keep_both })).toBeChecked();
			}
		}
		expect(props.onContinue).not.toHaveBeenCalled();
	});
});
