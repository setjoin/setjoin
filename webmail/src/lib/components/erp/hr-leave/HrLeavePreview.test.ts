import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import HrLeavePreview from './HrLeavePreview.svelte';
import type { DirectorySnapshot, Employee, LeavePreview } from './hrLeave';

const lead: Employee = {
	id: 'lead',
	name: 'Toni Lin',
	department: 'Design',
	jobTitle: 'Team lead',
	managerId: 'head',
	availableDays: 2,
	timeOff: [{ start: '2028-03-07', endExclusive: '2028-03-09' }],
};
const snapshot: DirectorySnapshot = {
	scopeKey: 'first',
	employees: [
		lead,
		{ ...lead, id: 'head', name: 'Alex Park', jobTitle: 'Director', department: 'Operations', managerId: null },
		{ ...lead, id: 'member', name: 'Kai Hart', jobTitle: 'Designer', managerId: 'lead', availableDays: 0 },
	],
};
const props = { enabled: true, snapshot };

async function selectEmployee(value = 'lead') {
	await fireEvent.change(screen.getByRole('combobox', { name: 'Employee' }), { target: { value } });
}

async function enterDates(first: string, last: string) {
	await fireEvent.input(screen.getByLabelText('First day off'), { target: { value: first } });
	await fireEvent.input(screen.getByLabelText('Last day off'), { target: { value: last } });
}

async function expectDraftCleared() {
	expect(screen.getByRole('combobox')).toHaveValue('');
	expect(screen.queryByRole('status')).toBeNull();
	expect(screen.queryByLabelText('First day off')).toBeNull();
	await selectEmployee();
	expect(screen.getByLabelText('First day off')).toHaveValue('');
	expect(screen.getByLabelText('Last day off')).toHaveValue('');
}

beforeEach(() => {
	setLocale('en');
	vi.spyOn(globalThis, 'fetch');
});

afterEach(() => {
	cleanup();
	try {
		expect(globalThis.fetch).not.toHaveBeenCalled();
	} finally {
		vi.restoreAllMocks();
		setLocale('en');
	}
});

describe('HR leave preview', () => {
	it('stays off by default and drops the draft when re-enabled in the same scope', async () => {
		const { container, rerender } = render(HrLeavePreview, { props: { snapshot } });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		await rerender({ enabled: true });
		await selectEmployee();
		await enterDates('2028-03-03', '2028-03-06');
		await rerender({ enabled: false });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		await rerender({ enabled: true });
		await expectDraftCleared();
	});

	it('drops the draft when the scope changes with the same employees', async () => {
		const { rerender } = render(HrLeavePreview, { props });
		await selectEmployee();
		await enterDates('2028-03-03', '2028-03-06');
		await rerender({ snapshot: { ...snapshot, scopeKey: 'second' } });
		await expectDraftCleared();
	});

	it('drops the draft when the selected employee disappears and returns in the same scope', async () => {
		const { rerender } = render(HrLeavePreview, { props });
		await selectEmployee();
		await enterDates('2028-03-03', '2028-03-06');
		const employees = snapshot.employees.filter((person) => person.id !== lead.id);
		await rerender({ snapshot: { ...snapshot, employees } });
		expect(screen.getByRole('combobox')).toHaveValue('');
		expect(screen.queryByLabelText('First day off')).toBeNull();
		await rerender({ snapshot });
		await expectDraftCleared();
	});

	it('distinguishes empty and unavailable directories and hides ambiguous rows', async () => {
		const { rerender } = render(HrLeavePreview, { props: { enabled: true, snapshot: null } });
		expect(screen.getByRole('status')).toHaveTextContent('unavailable');
		await rerender({ snapshot: { ...snapshot, employees: [] } });
		expect(screen.getByRole('status')).toHaveTextContent('no employees');
		await rerender({ snapshot: { ...snapshot, scopeKey: ' ' } });
		expect(screen.getByRole('status')).toHaveTextContent('unavailable');
		expect(screen.queryByRole('combobox')).toBeNull();
		await rerender({ snapshot: { ...snapshot, employees: [lead, lead] } });
		expect(screen.getByRole('status')).toHaveTextContent('unavailable');
		expect(screen.queryByRole('combobox')).toBeNull();
		expect(screen.queryByText(/Toni Lin/)).toBeNull();
	});

	it('withholds invalid balances before date entry', async () => {
		render(HrLeavePreview, {
			props: { ...props, snapshot: { ...snapshot, employees: [{ ...lead, availableDays: NaN }] } },
		});
		await selectEmployee();
		expect(screen.getByRole('status')).toHaveTextContent('balance or Calendar data is unavailable');
		expect(screen.queryByText(/NaN/)).toBeNull();
	});

	it('summarizes the visible directory and follows the selected reporting line', async () => {
		render(HrLeavePreview, { props });
		const region = screen.getByRole('region', { name: 'Employee directory' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(within(region).getByRole('heading', { name: 'Employee directory' })).toBeVisible();
		expect(within(region).getAllByRole('definition').map((item) => item.textContent)).toEqual(['3', '2', '2']);
		await selectEmployee();
		const line = screen.getByRole('list', { name: 'Reporting line' });
		const chain = within(line).getAllByRole('listitem');
		expect(chain).toHaveLength(2);
		expect(chain[0]).toHaveTextContent('Alex Park');
		expect(chain[1]).toHaveTextContent('Toni Lin');
		expect(screen.getByRole('list', { name: 'Direct reports' })).toHaveTextContent('Kai Hart');
		await enterDates('2028-03-03', '2028-03-06');
		await selectEmployee('member');
		expect(screen.getByText('None')).toBeVisible();
		expect(screen.getByLabelText('First day off')).toHaveValue('');
		expect(screen.getByLabelText('Last day off')).toHaveValue('');
		expect(screen.getByRole('status')).toHaveTextContent('Please select both dates');
	});

	it('updates one live status and emits only a valid all-day preview', async () => {
		const onpreview = vi.fn<(entry: LeavePreview) => void>();
		render(HrLeavePreview, { props: { ...props, onpreview } });
		await selectEmployee();
		const status = screen.getByRole('status');
		const button = screen.getByRole('button', { name: 'Preview Calendar entry' });
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(screen.getByLabelText('First day off')).toHaveAttribute('aria-describedby', status.id);
		expect(button).toBeDisabled();
		await enterDates('2028-03-06', '2028-03-03');
		expect(status).toHaveTextContent('on or after');
		await enterDates('2028-03-06', '2028-03-07');
		expect(status).toHaveTextContent('overlap existing time off');
		await enterDates('2028-03-02', '2028-03-06');
		expect(status).toHaveTextContent('short by 1 day');
		await fireEvent.click(button);
		expect(onpreview).not.toHaveBeenCalled();
		await enterDates('2028-03-03', '2028-03-06');
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('use 2 days and leave 0 days available');
		expect(button).toBeEnabled();
		await fireEvent.click(button);
		expect(onpreview).toHaveBeenCalledTimes(1);
		expect(onpreview).toHaveBeenCalledWith({
			employeeId: 'lead', start: '2028-03-03', endExclusive: '2028-03-07', days: 2, remainingDays: 0,
		});
	});

	it.each([
		{ change: 'scope switch', next: { ...snapshot, scopeKey: 'second' } },
		{ change: 'removal', next: { ...snapshot, employees: snapshot.employees.slice(1) } },
		{ change: 'duplicate ID', next: { ...snapshot, employees: [lead, lead] } },
		{ change: 'balance reduction', next: { ...snapshot, employees: [{ ...lead, availableDays: 1 }] } },
		{
			change: 'new booking',
			next: {
				...snapshot,
				employees: [{ ...lead, timeOff: [{ start: '2028-03-06', endExclusive: '2028-03-07' }] }],
			},
		},
	])('blocks a cached preview after a $change before rerender', async ({ next }) => {
		const onpreview = vi.fn();
		let live = snapshot;
		const source = {
			get scopeKey() { return live.scopeKey; },
			get employees() { return live.employees; },
		};
		render(HrLeavePreview, { props: { enabled: true, snapshot: source, onpreview } });
		await selectEmployee();
		await enterDates('2028-03-03', '2028-03-06');
		const button = screen.getByRole('button');
		expect(button).toBeEnabled();

		live = next;
		await fireEvent.click(button);
		expect(onpreview).not.toHaveBeenCalled();
	});

	it('rechecks a live balance update before forwarding a preview', async () => {
		const onpreview = vi.fn();
		const { rerender } = render(HrLeavePreview, { props: { ...props, onpreview } });
		await selectEmployee();
		await enterDates('2028-03-03', '2028-03-06');
		const button = screen.getByRole('button');
		expect(button).toBeEnabled();
		await rerender({ snapshot: { ...snapshot, employees: [{ ...lead, availableDays: 1 }] } });
		expect(screen.getByRole('status')).toHaveTextContent('short by 1 day');
		expect(screen.getByText('The reporting line is incomplete or inconsistent.')).toBeVisible();
		expect(button).toBeDisabled();
		await fireEvent.click(button);
		expect(onpreview).not.toHaveBeenCalled();
	});

	it('switches language and UTC date formatting in place without losing input', async () => {
		render(HrLeavePreview, { props });
		await selectEmployee();
		await enterDates('2028-02-29', '2028-02-29');
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('Feb 29, 2028');
		expect(status).toHaveTextContent('use 1 day and leave 1 day available');
		setLocale('zh');
		await tick();
		const region = screen.getByRole('region', { name: '员工目录' });
		expect(region).toHaveAttribute('lang', 'zh');
		expect(within(region).getByRole('heading', { name: '员工目录' })).toBeVisible();
		expect(screen.getByLabelText('休假开始日期')).toHaveValue('2028-02-29');
		expect(status).toHaveTextContent(/2028年2月29日.*预计使用 1 天，剩余 1 天/);
		setLocale('de');
		await tick();
		expect(screen.getByRole('region', { name: 'Mitarbeiterverzeichnis' })).toHaveAttribute('lang', 'de');
		expect(screen.getByRole('combobox', { name: 'Person' })).toHaveValue('lead');
		expect(screen.getByLabelText('Letzter Abwesenheitstag')).toHaveValue('2028-02-29');
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent(/29\. Feb\.? 2028.*Sie würden 1 Tag nutzen/);
	});
});
