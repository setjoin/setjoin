import { fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { MediaScope } from '$lib/drive/photoScanTimeline';
import { setLocale } from '$lib/i18n';
import PhotoScanTimelinePanel from './PhotoScanTimelinePanel.svelte';
import type { TimelineMedia } from './timeline';

const original = { spaceId: 2, nodeId: 4, versionId: 1, contentSha256: 'a'.repeat(64) };
const shared = { ...original, nodeId: 5, contentSha256: 'b'.repeat(64) };
const owned = { ...original, ownerId: 3, activeShareUserIds: [] };
const scope: MediaScope = {
	viewerId: 3,
	readableBlobs: [owned, { ...shared, ownerId: 6, activeShareUserIds: [3] }]
};
const photo = { ...original, name: 'Sky.jpg', kind: 'photo', capturedAt: '2025-01-01T00:45:00+01:00' } satisfies TimelineMedia;
const scan = { ...shared, name: 'Notes.pdf', kind: 'scan', uploadedAt: '2025-01-01T00:00:00Z' } satisfies TimelineMedia;
const items = [photo, scan];

afterEach(() => {
	setLocale('en');
	vi.unstubAllGlobals();
});

describe('PhotoScanTimelinePanel', () => {
	it('labels UTC dates and times, filters by type and date together, and clears both', async () => {
		render(PhotoScanTimelinePanel, { scope, items });
		expect(screen.getByRole('region', { name: 'Photos and scans' })).toHaveAttribute('lang', 'en');
		expect(screen.getByRole('group', { name: 'Timeline filters' })).toBeVisible();
		expect(screen.getAllByRole('heading', { level: 3 }).map((node) => node.querySelector('time')?.dateTime))
			.toStrictEqual(['2025-01-01', '2024-12-31']);
		expect(screen.getByText('December 31, 2024')).toBeVisible();
		expect(screen.getByText('23:45 UTC')).toHaveAttribute('datetime', '2024-12-31T23:45:00.000Z');
		expect(screen.getByText('Scan · Uploaded')).toBeVisible();
		const kind = screen.getByRole('combobox', { name: 'File type' });
		const day = screen.getByLabelText('Date (UTC)');
		await fireEvent.change(kind, { target: { value: 'scan' } });
		expect(screen.getByRole('status')).toHaveTextContent('Files · 1');
		expect(screen.queryByText('Sky.jpg')).toBeNull();
		expect(screen.queryByText('December 31, 2024')).toBeNull();
		await fireEvent.input(day, { target: { value: '2024-12-31' } });
		expect(screen.getByRole('status')).toHaveTextContent('Files · 0');
		expect(screen.getByText('No matches. Try another date or file type.')).toBeVisible();
		expect(screen.queryByRole('list')).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }));
		expect(day).toHaveValue('');
		expect(kind).toHaveValue('all');
		expect(screen.getAllByRole('listitem')).toHaveLength(2);
	});

	it('removes revoked metadata even under an active filter and never requests media', async () => {
		const network = vi.fn();
		vi.stubGlobal('fetch', network);
		const extra = { ...scan, thumbnailUrl: '/thumbnail', ocrText: 'Hidden text', canPreview: true };
		const { container, rerender } = render(PhotoScanTimelinePanel, { scope, items: [photo, extra] });
		await fireEvent.change(screen.getByRole('combobox'), { target: { value: 'scan' } });
		expect(screen.getByText('Notes.pdf')).toBeVisible();
		expect(container.querySelector('img, a, iframe, embed, object')).toBeNull();
		expect(screen.queryByText('Hidden text')).toBeNull();
		expect(screen.getAllByRole('button')).toHaveLength(1);
		await rerender({ scope: { viewerId: 3, readableBlobs: [owned] } });
		expect(screen.queryByText('Notes.pdf')).toBeNull();
		expect(screen.queryByText('January 1, 2025')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('Files · 0');
		await fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }));
		expect(screen.getByRole('listitem')).toHaveTextContent('Sky.jpg');
		expect(network).not.toHaveBeenCalled();
	});

	it('replaces stale rows during loading, on invalid metadata and on loss of all access', async () => {
		const { rerender } = render(PhotoScanTimelinePanel, { scope, items });
		await rerender({ loading: true });
		expect(screen.getByRole('status', { name: 'Loading photos and scans' })).toHaveAttribute('aria-busy', 'true');
		expect(screen.queryByRole('listitem')).toBeNull();
		await rerender({ loading: false, items: [photo, { ...scan, uploadedAt: 'invalid' }] });
		expect(screen.getByRole('alert')).toHaveTextContent('The timeline is unavailable.');
		expect(screen.queryByRole('listitem')).toBeNull();
		await rerender({ scope: { viewerId: 3, readableBlobs: [] } });
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByText('No photos or scans to show.')).toBeVisible();
	});

	it('keeps the selected UTC day on live language changes and gives formal recovery guidance', async () => {
		render(PhotoScanTimelinePanel, { scope, items });
		await fireEvent.input(screen.getByLabelText('Date (UTC)'), { target: { value: '2024-12-31' } });
		setLocale('de');
		await tick();
		expect(screen.getByRole('region', { name: 'Fotos und Scans' })).toHaveAttribute('lang', 'de');
		expect(screen.getByText('31. Dezember 2024')).toBeVisible();
		expect(screen.getByLabelText('Datum (UTC)')).toHaveValue('2024-12-31');
		await fireEvent.change(screen.getByRole('combobox'), { target: { value: 'scan' } });
		expect(screen.getByText(/Wählen Sie/)).toBeVisible();
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region', { name: '照片和扫描件' })).toHaveAttribute('lang', 'zh');
		expect(screen.getByText(/请您/)).toBeVisible();
		expect(screen.getByRole('combobox', { name: '文件类型' })).toHaveValue('scan');
		await fireEvent.click(screen.getByRole('button', { name: '清除筛选条件' }));
		expect(screen.getByText('2024年12月31日')).toBeVisible();
	});
});
