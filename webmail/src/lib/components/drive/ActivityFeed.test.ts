import { describe, it, expect, vi, beforeEach } from 'vitest';
import { tick } from 'svelte';
import { render, screen, fireEvent } from '@testing-library/svelte/svelte5';
import ActivityFeed from './ActivityFeed.svelte';
import type { DriveActivityItem } from '$lib/drive/api';

const activity = vi.fn();

vi.mock('$lib/drive/api', async () => {
	const actual = await vi.importActual<typeof import('$lib/drive/api')>('$lib/drive/api');
	return {
		...actual,
		activity: (...a: unknown[]) => activity(...a),
	};
});

function item(overrides: Partial<DriveActivityItem> = {}): DriveActivityItem {
	return {
		id: 1,
		action: 'branch.create',
		actorId: 1,
		actorName: 'Anna',
		targetType: 'branch',
		targetId: 3,
		at: '2026-07-10T07:00:00Z',
		notes: null,
		...overrides,
	};
}

describe('ActivityFeed', () => {
	beforeEach(() => {
		activity.mockReset();
	});

	it('renders items newest-first as "{actor} · {action} · {time}" with role=feed/article', async () => {
		activity.mockResolvedValue({ items: [item({ id: 2, action: 'lock.acquire' }), item({ id: 1 })] });
		const { container } = render(ActivityFeed, { spaceId: 1 });
		await vi.waitFor(() => expect(screen.getAllByRole('article')).toHaveLength(2));
		expect(container.querySelector('[role="feed"]')).toBeTruthy();
		expect(screen.getAllByText('Anna')).toHaveLength(2);
		expect(screen.getByText('checked out')).toBeTruthy();
		expect(screen.getByText('created branch')).toBeTruthy();
		expect(activity).toHaveBeenCalledWith(1, { node: undefined, max: 50 });
	});

	it('passes nodeId through for per-file mode', async () => {
		activity.mockResolvedValue({ items: [] });
		render(ActivityFeed, { spaceId: 1, nodeId: 501 });
		await vi.waitFor(() => expect(activity).toHaveBeenCalledWith(1, { node: 501, max: 50 }));
	});

	it('drops stale first pages and clears the previous space on a failed switch', async () => {
		const old = Promise.withResolvers<{ items: DriveActivityItem[] }>();
		activity.mockReturnValueOnce(old.promise).mockResolvedValueOnce({ items: [item({ actorName: 'Current' })] })
			.mockRejectedValueOnce(new Error('offline'));
		const { rerender } = render(ActivityFeed, { spaceId: 1 });
		await rerender({ spaceId: 2 });
		await screen.findByText('Current');
		old.resolve({ items: [item()] });
		await tick();
		expect(screen.queryByText('Anna')).toBeNull();
		expect(screen.getByText('Current')).toBeTruthy();
		await rerender({ spaceId: 3 });
		await screen.findByRole('alert');
		expect(screen.queryByRole('article')).toBeNull();
	});

	it('does not append an older page after changing files within a space', async () => {
		const old = Promise.withResolvers<{ items: DriveActivityItem[] }>();
		activity.mockResolvedValueOnce({ items: Array.from({ length: 50 }, (_, i) => item({ id: 100 - i })) })
			.mockReturnValueOnce(old.promise).mockResolvedValueOnce({ items: [item({ actorName: 'Current' })] });
		const { rerender } = render(ActivityFeed, { spaceId: 1, nodeId: 501 });
		await fireEvent.click(await screen.findByRole('button', { name: 'Load more' }));
		expect(activity).toHaveBeenLastCalledWith(1, { node: 501, max: 50, beforeId: 51 });
		await rerender({ spaceId: 1, nodeId: 502 });
		await screen.findByText('Current');
		old.resolve({ items: [item({ id: 10 })] });
		await tick();
		expect(screen.getAllByRole('article')).toHaveLength(1);
		expect(screen.queryByText('Anna')).toBeNull();
	});

	it('clears a paging error after retrying the same cursor successfully', async () => {
		activity.mockResolvedValueOnce({ items: Array.from({ length: 50 }, (_, i) => item({ id: 100 - i })) })
			.mockRejectedValueOnce(new Error('offline')).mockResolvedValueOnce({ items: [item({ id: 10, actorName: 'Older' })] });
		render(ActivityFeed, { spaceId: 1 });
		await fireEvent.click(await screen.findByRole('button', { name: 'Load more' }));
		await screen.findByRole('alert');
		await fireEvent.click(screen.getByRole('button', { name: 'Load more' }));
		await screen.findByText('Older');
		expect(activity).toHaveBeenLastCalledWith(1, { node: undefined, max: 50, beforeId: 51 });
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it('unknown/forward-compat actions fall back to the raw action key', async () => {
		activity.mockResolvedValue({ items: [item({ action: 'p6.someFutureAction' })] });
		render(ActivityFeed, { spaceId: 1 });
		await vi.waitFor(() => expect(screen.getByText('p6.someFutureAction')).toBeTruthy());
	});

	it('"load more" keyset-pages via beforeId using the oldest loaded item id', async () => {
		const page1 = Array.from({ length: 50 }, (_, i) => item({ id: 100 - i }));
		activity.mockResolvedValueOnce({ items: page1 });
		render(ActivityFeed, { spaceId: 1 });
		await vi.waitFor(() => expect(screen.getAllByRole('article')).toHaveLength(50));

		activity.mockResolvedValueOnce({ items: [item({ id: 10 })] });
		await fireEvent.click(screen.getByRole('button', { name: 'Load more' }));
		await vi.waitFor(() => expect(activity).toHaveBeenLastCalledWith(1, { node: undefined, max: 50, beforeId: 51 }));
	});
});
