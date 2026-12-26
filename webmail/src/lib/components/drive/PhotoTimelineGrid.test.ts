import { fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import PhotoTimelineGrid, { type PhotoTimelineItem } from './PhotoTimelineGrid.svelte';

const photo: PhotoTimelineItem = {
	id: 'coast', name: 'Coast.jpg', kind: 'photo',
	day: '2026-06-14', instant: '2026-06-14T17:00:00Z',
};
const scan: PhotoTimelineItem = {
	id: 'ticket', name: 'Ticket.pdf', kind: 'scan',
	day: '2026-06-15', instant: '2026-06-14T23:30:00Z',
};
const sunset: PhotoTimelineItem = {
	id: 'sunset', name: 'Sunset.jpg', kind: 'photo', source: 'upload',
	day: '2026-06-15', instant: '2026-06-15T18:30:00Z',
};
const items = Object.freeze([photo, sunset, scan]);

function button(name: string) {
	return screen.getByRole('button', { name });
}

function previews() {
	return screen.getAllByRole('button', { name: /^Preview / });
}

function dayOrder() {
	return screen.getAllByRole('heading', { level: 3 })
		.map((heading) => heading.querySelector('time')?.dateTime);
}

describe('PhotoTimelineGrid', () => {
	it('groups by recorded day, sorts instants within it and reverses both without mutating the snapshot', async () => {
		render(PhotoTimelineGrid, { items, onPreview: vi.fn() });
		expect(dayOrder()).toEqual(['2026-06-15', '2026-06-14']);
		expect(screen.getByText('June 15, 2026')).toBeInTheDocument();
		expect(previews().map((control) => control.getAttribute('aria-label')))
			.toEqual(['Preview Sunset.jpg', 'Preview Ticket.pdf', 'Preview Coast.jpg']);
		expect(button('Preview Sunset.jpg')).toHaveTextContent('Uploaded');
		expect(screen.getAllByText('Photo')).toHaveLength(2);
		expect(screen.getByText('Scan')).toBeInTheDocument();

		await fireEvent.click(button('Newest first'));
		expect(dayOrder()).toEqual(['2026-06-14', '2026-06-15']);
		expect(previews().map((control) => control.getAttribute('aria-label')))
			.toEqual(['Preview Coast.jpg', 'Preview Ticket.pdf', 'Preview Sunset.jpg']);
		await fireEvent.click(button('Oldest first'));
		expect(previews()[0]).toHaveAccessibleName('Preview Sunset.jpg');
	});

	it('filters both kinds, removes empty days and previews the exact item', async () => {
		const onPreview = vi.fn();
		render(PhotoTimelineGrid, { items, onPreview });
		await fireEvent.click(button('Scans'));
		expect(button('Scans')).toHaveAttribute('aria-pressed', 'true');
		expect(dayOrder()).toEqual(['2026-06-15']);
		expect(screen.getByRole('status')).toHaveTextContent('Scans · 1');
		await fireEvent.click(button('Preview Ticket.pdf'));
		expect(onPreview).toHaveBeenCalledExactlyOnceWith(scan);
		await fireEvent.click(button('Photos'));
		expect(previews()).toHaveLength(2);
		expect(screen.queryByText('Ticket.pdf')).toBeNull();
		await fireEvent.click(button('All'));
		expect(previews()).toHaveLength(3);
	});

	it('updates labels and recorded dates on a language change without losing selection', async () => {
		render(PhotoTimelineGrid, { items, onPreview: vi.fn() });
		await fireEvent.click(button('Select'));
		await fireEvent.click(screen.getByText('Ticket.pdf'));
		try {
			setLocale('zh');
			await tick();
			expect(screen.getByText('2026年6月15日')).toBeInTheDocument();
			expect(screen.getByRole('checkbox', { name: '选择 Ticket.pdf' })).toBeChecked();
		} finally {
			setLocale('en');
			await tick();
		}
	});

	it('moves a single tab stop across rows and dates, including a short final row', async () => {
		const extra = { ...scan, id: 'receipt', name: 'Receipt.pdf', instant: '2026-06-15T02:00:00Z' };
		render(PhotoTimelineGrid, { items: [...items, extra], onPreview: vi.fn() });
		const controls = previews();
		// jsdom has no layout. Two columns, then a single item and a day break.
		[[0, 0], [120, 0], [0, 100], [0, 260]].forEach(([x, y], index) => {
			vi.spyOn(controls[index], 'getBoundingClientRect').mockReturnValue(new DOMRect(x, y, 100, 80));
		});
		expect(controls.map((control) => control.tabIndex)).toEqual([0, -1, -1, -1]);
		controls[0].focus();
		await fireEvent.keyDown(controls[0], { key: 'ArrowRight' });
		expect(controls[1]).toHaveFocus();
		await fireEvent.keyDown(controls[1], { key: 'ArrowDown' });
		expect(controls[2]).toHaveFocus();
		await fireEvent.keyDown(controls[2], { key: 'ArrowDown' });
		expect(controls[3]).toHaveFocus();
		await fireEvent.keyDown(controls[3], { key: 'ArrowUp' });
		expect(controls[2]).toHaveFocus();
		await fireEvent.keyDown(controls[2], { key: 'ArrowLeft' });
		expect(controls[1]).toHaveFocus();
		await fireEvent.keyDown(controls[1], { key: 'End' });
		expect(controls.map((control) => control.tabIndex)).toEqual([-1, -1, -1, 0]);
		await fireEvent.keyDown(controls[3], { key: 'ArrowRight' });
		expect(controls[3]).toHaveFocus();
		await fireEvent.keyDown(controls[3], { key: 'Home' });
		expect(controls[0]).toHaveFocus();
	});

	it('selects with native checkboxes, keeps selections through sort and restores focus on Escape', async () => {
		const onPreview = vi.fn();
		const onSelectionChange = vi.fn();
		render(PhotoTimelineGrid, { items, onPreview, onSelectionChange });
		await fireEvent.click(button('Select'));
		const first = screen.getByRole('checkbox', { name: 'Select Sunset.jpg' });
		const second = screen.getByRole('checkbox', { name: 'Select Ticket.pdf' });
		expect(first).toHaveFocus();
		await fireEvent.click(first);
		await fireEvent.keyDown(first, { key: 'ArrowRight' });
		expect(second).toHaveFocus();
		await fireEvent.click(screen.getByText('Ticket.pdf'));
		expect(onSelectionChange).toHaveBeenLastCalledWith(['sunset', 'ticket']);
		expect(screen.getByRole('status')).toHaveTextContent('2 selected');
		await fireEvent.click(button('Newest first'));
		expect(second).toBeChecked();
		await fireEvent.click(first);
		expect(onSelectionChange).toHaveBeenLastCalledWith(['ticket']);
		await fireEvent.keyDown(second, { key: 'Escape' });
		expect(screen.queryByRole('checkbox')).toBeNull();
		expect(button('Select')).toHaveFocus();
		expect(onSelectionChange).toHaveBeenLastCalledWith([]);
		expect(onPreview).not.toHaveBeenCalled();
	});

	it('drops hidden and removed selections and cancels from the toolbar', async () => {
		const onSelectionChange = vi.fn();
		const { rerender } = render(PhotoTimelineGrid, { items, onPreview: vi.fn(), onSelectionChange });
		await fireEvent.click(button('Select'));
		await fireEvent.click(screen.getByText('Ticket.pdf'));
		await fireEvent.click(screen.getByText('Coast.jpg'));
		await fireEvent.click(button('Photos'));
		expect(onSelectionChange).toHaveBeenLastCalledWith(['coast']);
		await rerender({ items: [sunset] });
		expect(onSelectionChange).toHaveBeenLastCalledWith([]);
		await fireEvent.click(screen.getByText('Sunset.jpg'));
		await fireEvent.click(button('Cancel'));
		expect(button('Select')).toHaveFocus();
		expect(onSelectionChange).toHaveBeenLastCalledWith([]);
	});

	it('replaces stale content while loading and lets users recover from an empty filter', async () => {
		const { rerender } = render(PhotoTimelineGrid, { items, onPreview: vi.fn() });
		await rerender({ loading: true });
		expect(screen.getByRole('status', { name: 'Loading photos and scans' })).toHaveAttribute('aria-busy', 'true');
		expect(screen.queryByText('Ticket.pdf')).toBeNull();
		await rerender({ loading: false, items: [] });
		expect(screen.getByText('No photos or scans yet')).toBeInTheDocument();
		await rerender({ items: [photo] });
		await fireEvent.click(button('Scans'));
		expect(screen.getByText('No scans')).toBeInTheDocument();
		expect(button('Select')).toBeDisabled();
		await fireEvent.click(button('Show all'));
		expect(button('All')).toHaveFocus();
		expect(previews()).toHaveLength(1);
	});

	it('omits untrusted image sources without losing accessible controls', () => {
		const unsafe = [
			'javascript:alert(1)', ' JaVaScRiPt:alert(1)', 'data:image/svg+xml,<svg/>',
			'blob:https://example.invalid/id', '//example.invalid/path', '/\\example.invalid/path',
			'https://example.invalid/image', 'https://[', 'file:///image', null,
		];
		const { container } = render(PhotoTimelineGrid, {
			items: unsafe.map((thumbnailUrl, id) => ({ ...photo, id, thumbnailUrl, name: `Photo ${id}` })),
			onPreview: vi.fn(),
		});
		expect(container.querySelector('img')).toBeNull();
		expect(previews()).toHaveLength(unsafe.length);
	});

	it('renders local thumbnails and recovers after a broken image is replaced', async () => {
		const { container, rerender } = render(PhotoTimelineGrid, {
			items: [{ ...scan, thumbnailUrl: '/media/ticket' }], onPreview: vi.fn(),
		});
		const image = container.querySelector('img');
		if (!image) throw new Error('Missing scan thumbnail');
		expect(image.src).toBe(`${location.origin}/media/ticket`);
		await fireEvent.error(image);
		expect(image).not.toBeVisible();
		expect(button('Preview Ticket.pdf')).toBeVisible();
		await rerender({ items: [{ ...scan, thumbnailUrl: `${location.origin}/media/replacement` }] });
		expect(container.querySelector('img')).toBeVisible();
	});
});
