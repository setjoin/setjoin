import { cleanup, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import MapiIcsWatermarks from './MapiIcsWatermarks.svelte';
import type { MapiIcsReport } from './validator';

const report: MapiIcsReport = {
	observation: 'commit',
	floor: [{ replica: 87421, first: 1, last: 72341 }],
	current: [{ replica: 87421, first: 1, last: 72342 }],
	conflicts: { concurrentEdit: 0, editVsDelete: 0, staleChangeKey: 0, duplicateMessageId: 0 },
	push: { delivered: 1234, pending: 0, failed: 0 }
};

const requests = vi.fn();

beforeEach(() => {
	requests.mockClear();
	vi.stubGlobal('fetch', requests);
	setLocale('en');
});

afterEach(() => {
	cleanup();
	setLocale('en');
	vi.unstubAllGlobals();
	expect(requests).not.toHaveBeenCalled();
});

function counts() {
	return screen.getAllByRole('definition').map(node => node.textContent);
}

describe('MAPI ICS health card', () => {
	it('shows only aggregate data, including each open conflict reason and push outcome', () => {
		const data = {
			...report,
			details: 'unlisted-detail',
			conflicts: { concurrentEdit: 1, editVsDelete: 2, staleChangeKey: 3, duplicateMessageId: 4 },
			push: { delivered: 1234, pending: 5, failed: 6 }
		};
		const { container } = render(MapiIcsWatermarks, { props: { report: data } });
		expect(screen.getByRole('heading', { level: 2 })).toHaveTextContent('MAPI ICS sync health');
		expect(screen.getAllByRole('term').map(node => node.textContent)).toEqual([
			'Concurrent edits', 'Edit and deletion of the same item', 'Outdated change keys',
			'Duplicate message IDs', 'Delivered', 'Pending', 'Failed'
		]);
		expect(counts()).toEqual(['1', '2', '3', '4', '1,234', '5', '6']);
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('Needs attention');
		expect(status).toHaveTextContent(/Open OST conflicts\s*10/);
		expect(status).toHaveTextContent('Some push notifications failed.');
		expect(container.innerHTML).not.toMatch(/unlisted-detail|87,?421|72,?34[12]/);
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('updates the same live region through recovery, regression, replay and withdrawal', async () => {
		const { rerender } = render(MapiIcsWatermarks, { props: { report: null } });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('Unavailable');
		expect(screen.queryAllByRole('definition')).toHaveLength(0);

		await rerender({ report });
		expect(status).toHaveTextContent('Healthy');
		expect(status).toHaveTextContent('The durable watermark advanced.');
		expect(status).toHaveTextContent('All reported push notifications were delivered.');
		await rerender({ report: { ...report, current: [] } });
		expect(status).toHaveTextContent('Critical');
		expect(status).toHaveTextContent('no longer covers all earlier changes');
		await rerender({ report: { ...report, current: report.floor } });
		expect(status).toHaveTextContent('The commit repeated the saved watermark.');

		const idle = {
			...report, observation: 'snapshot', current: report.floor,
			push: { delivered: 0, pending: 0, failed: 0 }
		} as const;
		await rerender({ report: idle });
		expect(status).toHaveTextContent('Idle');
		expect(status).toHaveTextContent('The durable watermark is unchanged.');
		expect(status).toHaveTextContent('No push activity reported.');
		await rerender({ report: { ...idle, push: { ...idle.push, pending: 1 } } });
		expect(status).toHaveTextContent('Push notifications are pending.');
		await rerender({ report: { ...report, push: { ...report.push, failed: -1 } } });
		expect(status).toHaveTextContent('Unavailable');
		expect(screen.queryByRole('definition')).toBeNull();
		await rerender({ report });
		expect(counts()).toContain('1,234');
		await rerender({ report: null });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Unavailable');
		expect(screen.queryByRole('definition')).toBeNull();
	});

	it('switches language, guidance and numeric grouping in place', async () => {
		const data = {
			...report, current: report.floor,
			conflicts: { ...report.conflicts, concurrentEdit: 2345 }
		};
		render(MapiIcsWatermarks, { props: { report: data } });
		const status = screen.getByRole('status');
		const region = screen.getByRole('region', { name: 'MAPI ICS sync health' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(status).toHaveTextContent('Please check the sync history.');
		expect(status).toHaveTextContent('2,345');

		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(status).toHaveTextContent('请您检查同步历史记录。');
		expect(screen.getByRole('heading', { name: 'OST 冲突队列' })).toBeInTheDocument();
		expect(screen.getByText('已送达')).toBeInTheDocument();

		setLocale('de');
		await tick();
		expect(screen.getByRole('status')).toBe(status);
		expect(region).toHaveAttribute('lang', 'de');
		expect(status).toHaveTextContent('Prüfen Sie den Synchronisierungsverlauf.');
		expect(status).toHaveTextContent('2.345');
		expect(screen.getByText('Zugestellt')).toBeInTheDocument();
		expect(counts()).toEqual(['2.345', '0', '0', '0', '1.234', '0', '0']);
	});
});
