import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import ResourcePlanning from './ResourcePlanning.svelte';
import type { Allocation, Schedule } from './capacity';

const schedule: Schedule = {
	resources: [
		{ id: 'room', name: 'Studio', capacity: 1 },
		{ id: 'pool', name: 'Workstations', capacity: 4 }
	],
	allocations: [
		{ resourceId: 'room', startUtc: '2028-03-01T00:15Z', endUtc: '2028-03-01T01:00Z', units: 1 },
		{ resourceId: 'pool', startUtc: '2028-03-01T00:00Z', endUtc: '2028-03-01T00:30Z', units: 2 }
	]
};
const start = '2028-02-29T23:45';
const end = '2028-03-01T00:45';
const network = vi.fn();

beforeEach(() => {
	network.mockClear();
	vi.stubGlobal('fetch', network);
	setLocale('en');
});

afterEach(() => {
	cleanup();
	setLocale('en');
	vi.unstubAllGlobals();
	expect(network).not.toHaveBeenCalled();
});

const add = () => screen.getByRole('button', { name: 'Add to preview' });
const units = () => screen.getByRole('spinbutton', { name: 'Units' });
const select = () => screen.getByRole('combobox', { name: 'Resource' });
const input = (field: HTMLElement, value: string) => fireEvent.input(field, { target: { value } });

async function interval(from = start, until = end) {
	await input(screen.getByLabelText('Start (UTC)'), from);
	await input(screen.getByLabelText('End (UTC)'), until);
}

async function preparePreview() {
	await fireEvent.change(select(), { target: { value: 'pool' } });
	await input(units(), '2');
	await interval();
	await fireEvent.click(add());
	expect(screen.getByRole('listitem')).toHaveTextContent('Workstations');
	await interval('2028-03-01T01:00', '2028-03-01T01:30');
	expect(add()).toBeEnabled();
}

function expectReset() {
	expect(screen.queryByRole('list')).toBeNull();
	expect(select()).toHaveValue('room');
	expect(units()).toHaveValue(1);
	expect(screen.getByLabelText('Start (UTC)')).toHaveValue('');
	expect(screen.getByLabelText('End (UTC)')).toHaveValue('');
	expect(screen.getByText(/Please enter the start and end times/)).toBeVisible();
	expect(add()).toBeDisabled();
}

describe('ResourcePlanning', () => {
	it('renders nothing by default, including when a schedule is present', () => {
		const { container } = render(ResourcePlanning, { schedule });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
	});

	it('keeps unavailable and ambiguous schedules out of the editor', async () => {
		const { rerender } = render(ResourcePlanning, { enabled: true });
		expect(screen.getByRole('status')).toHaveTextContent('No resources');
		await rerender({
			enabled: true,
			schedule: { resources: [...schedule.resources, ...schedule.resources], allocations: [] }
		});
		expect(screen.getByRole('status')).toHaveTextContent('schedule is incomplete');
		expect(screen.queryByRole('form')).toBeNull();
	});

	it('announces validation changes and blocks even a direct submit during a conflict', async () => {
		const onallocate = vi.fn();
		render(ResourcePlanning, { enabled: true, schedule, onallocate });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveTextContent('Please enter the start and end times');
		expect(add()).toBeDisabled();
		await interval(end, start);
		expect(status).toHaveTextContent('after the start time');
		await interval();
		expect(status).toHaveTextContent('Capacity exceeded');
		expect(status).toHaveTextContent('00:15 UTC');
		expect(add()).toBeDisabled();
		await fireEvent.submit(screen.getByRole('form'));
		expect(onallocate).not.toHaveBeenCalled();
		await interval('2028-03-01T01:00', '2028-03-01T01:30');
		expect(status).toHaveTextContent('1 unit is available');
		expect(add()).toBeEnabled();
		await input(units(), '0.5');
		expect(status).toHaveTextContent('positive whole number');
		expect(add()).toBeDisabled();
	});

	it('shows the exact UTC conflict and both endpoints within one minute', async () => {
		const from = '2028-03-01T00:15:01.123';
		const until = '2028-03-01T00:15:01.456';
		render(ResourcePlanning, {
			enabled: true,
			schedule: {
				resources: schedule.resources,
				allocations: [{ resourceId: 'room', startUtc: `${until}Z`, endUtc: `${end}Z`, units: 1 }]
			}
		});
		await interval();
		expect(screen.getByRole('status')).toHaveTextContent('00:15:01.456 UTC');
		expect(add()).toBeDisabled();

		await interval(from, until);
		expect(add()).toBeEnabled();
		await fireEvent.click(add());
		expect(screen.getByRole('listitem')).toHaveTextContent(/00:15:01\.123.*00:15:01\.456 UTC/);
	});

	it.each(['1.0000000000000001', '0.99999999999999999', '1e0', '9007199254740992'])(
		'rejects %s units before a direct submit can add a proposal', async (value) => {
			const onallocate = vi.fn();
			render(ResourcePlanning, { enabled: true, schedule, onallocate });
			await interval('2028-03-01T01:00', '2028-03-01T01:30');
			expect(add()).toBeEnabled();
			await input(units(), value);
			expect(units()).toHaveAttribute('aria-invalid', 'true');
			expect(screen.getByRole('status')).toHaveTextContent('positive whole number');
			expect(add()).toBeDisabled();
			await fireEvent.submit(screen.getByRole('form'));
			expect(screen.queryByRole('list')).toBeNull();
			expect(onallocate).not.toHaveBeenCalled();
		}
	);

	it('emits the chosen allocation once and counts local proposals until cleared', async () => {
		const onallocate = vi.fn<(proposal: Allocation) => void>();
		render(ResourcePlanning, { enabled: true, schedule, onallocate });
		await fireEvent.change(select(), { target: { value: 'pool' } });
		await interval();
		await input(units(), '3');
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('Capacity exceeded');
		expect(add()).toBeDisabled();
		await input(units(), '2');
		expect(status).toHaveTextContent('0 would remain');
		await fireEvent.click(add());
		expect(status).toHaveTextContent('Allocation added');
		expect(screen.getByRole('listitem')).toHaveTextContent('Workstations');
		expect(screen.getByRole('listitem')).toHaveTextContent('UTC');
		expect(screen.getByLabelText('Start (UTC)')).toHaveValue('');
		expect(add()).toBeDisabled();
		await input(screen.getByLabelText('Start (UTC)'), start);
		expect(status).toHaveTextContent('Please enter the start and end times');
		await input(screen.getByLabelText('End (UTC)'), end);
		expect(status).toHaveTextContent('0 units are available');
		await fireEvent.submit(screen.getByRole('form'));
		expect(onallocate).toHaveBeenCalledTimes(1);
		expect(onallocate).toHaveBeenCalledWith({
			resourceId: 'pool', units: 2, startUtc: `${start}Z`, endUtc: `${end}Z`
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Clear preview' }));
		expect(screen.queryByRole('listitem')).toBeNull();
		expect(add()).toBeEnabled();
		expect(schedule.allocations).toHaveLength(2);
	});

	it('switches language and UTC date formatting in place without losing the selection', async () => {
		render(ResourcePlanning, { enabled: true, schedule });
		const section = screen.getByRole('region', { name: 'Resource planning' });
		expect(section).toHaveAttribute('lang', 'en');
		await interval();
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('Mar 1, 2028');
		setLocale('zh');
		await tick();
		expect(section).toHaveAttribute('lang', 'zh');
		expect(section).toHaveAccessibleName('资源规划');
		expect(screen.getByRole('heading', { name: '资源规划' })).toBeVisible();
		expect(status).toHaveTextContent('2028年3月1日');
		expect(status).toHaveTextContent('请您调整');
		expect(screen.getByLabelText('开始时间（UTC）')).toHaveValue(start);
		setLocale('de');
		await tick();
		expect(section).toHaveAttribute('lang', 'de');
		expect(section).toHaveAccessibleName('Ressourcenplanung');
		expect(status).toHaveTextContent('01.03.2028');
		expect(status).toHaveTextContent('Bitte ändern Sie');
		expect(screen.getByLabelText('Ende (UTC)')).toHaveValue(end);
		expect(screen.getByRole('button', { name: 'Zur Vorschau hinzufügen' })).toBeDisabled();
	});

	it.each([
		{ companyId: 'company-b' },
		{ identityKey: 'user-b' },
		{ capabilityKey: 'grants-b' },
		{ scopeKey: 'team-b' }
	])('resets the same schedule when only %o changes', async (change) => {
		const onallocate = vi.fn();
		const { rerender } = render(ResourcePlanning, {
			enabled: true, schedule, onallocate,
			companyId: 'company-a', identityKey: 'user-a', capabilityKey: 'grants-a', scopeKey: 'team-a'
		});
		await preparePreview();
		await rerender(change);
		expectReset();
		await fireEvent.submit(screen.getByRole('form'));
		expect(onallocate).toHaveBeenCalledTimes(1);
	});

	it('redacts live revocations and resets the preview without replacing the schedule', async () => {
		const onallocate = vi.fn();
		const { container, rerender } = render(ResourcePlanning, { enabled: true, schedule, onallocate });
		await preparePreview();
		await rerender({ revokedResourceIds: ['pool'] });
		expectReset();
		expect(screen.getByText('Resource access revoked.')).toBeVisible();
		expect(screen.getAllByRole('option')).toHaveLength(1);
		expect(container.innerHTML).not.toMatch(/pool|Workstations|Capacity 4|2028/);
		await fireEvent.submit(screen.getByRole('form'));
		expect(onallocate).toHaveBeenCalledTimes(1);

		await interval();
		expect(screen.getByText(/Capacity exceeded/)).toHaveTextContent('00:15 UTC');
		await rerender({ revokedResourceIds: ['pool', 'room'] });
		expect(screen.queryByRole('form')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('Resource access revoked.');
		expect(container.innerHTML).not.toMatch(/pool|Workstations|room|Studio|Capacity|00:15|2028/);
		await rerender({ revokedResourceIds: [] });
		expect(screen.queryByText('Resource access revoked.')).toBeNull();
		expectReset();
	});

	it('lets an opaque snapshot tombstone override stale metadata for the same ID', async () => {
		const { container } = render(ResourcePlanning, {
			enabled: true,
			schedule: {
				resources: [...schedule.resources, { id: 'room', revoked: true }],
				allocations: schedule.allocations
			}
		});
		expect(screen.getByText('Resource access revoked.')).toBeVisible();
		expect(container.innerHTML).not.toMatch(/room|Studio|Capacity 1/);
		expect(select()).toHaveValue('pool');
		await interval();
		expect(add()).toBeEnabled();
		expect(screen.getByText(/2 units are available/)).toBeVisible();
	});

	it('drops proposals and draft values on snapshot replacement or disable', async () => {
		const { rerender } = render(ResourcePlanning, { enabled: true, schedule });
		await fireEvent.change(select(), { target: { value: 'pool' } });
		await interval();
		await fireEvent.click(add());
		expect(screen.getByRole('listitem')).toBeVisible();
		await interval();
		const replacement = { resources: [{ id: 'pool', name: 'Desk', capacity: 1 }], allocations: [] };
		await rerender({ enabled: true, schedule: replacement });
		expect(screen.queryByRole('option', { name: /Workstations/ })).toBeNull();
		expect(screen.queryByRole('listitem')).toBeNull();
		expect(screen.getByLabelText('Start (UTC)')).toHaveValue('');
		await interval();
		await rerender({ enabled: false, schedule: replacement });
		expect(screen.queryByRole('region')).toBeNull();
		await rerender({ enabled: true, schedule: replacement });
		expect(screen.getByLabelText('End (UTC)')).toHaveValue('');
		expect(add()).toBeDisabled();
	});
});
