import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale, switchLocale } from '$lib/i18n';
import ProjectTimesheets from './ProjectTimesheets.svelte';
import type { TimesheetEntry, TimesheetProject } from './timesheet';

const project: TimesheetProject = {
	id: 'alpha',
	name: 'Alpha',
	billableCap: 6.25,
	tasks: [
		{ available: true, id: 'outline', projectId: 'alpha', title: 'Draft outline' },
		{ available: true, id: 'review', projectId: 'alpha', title: 'Review plan' },
		{ available: true, id: 'other', projectId: 'beta', title: 'Unrelated task' },
		{ available: false }
	]
};
const fetchSpy = vi.fn<typeof fetch>();

beforeEach(() => {
	vi.stubGlobal('fetch', fetchSpy.mockClear());
});

afterEach(() => {
	cleanup();
	setLocale('en');
	vi.unstubAllGlobals();
	expect(fetchSpy).not.toHaveBeenCalled();
});

async function enterHours(billableHours = '6.25') {
	await fireEvent.change(screen.getByLabelText('NoteSet task'), { target: { value: 'review' } });
	await fireEvent.input(screen.getByLabelText('Work date (UTC)'), { target: { value: '2028-02-29' } });
	await fireEvent.input(screen.getByLabelText('Hours worked'), { target: { value: '7.5' } });
	await fireEvent.input(screen.getByLabelText('Billable hours'), { target: { value: billableHours } });
}

describe('ProjectTimesheets', () => {
	it('renders nothing by default and discards the draft when the gate closes', async () => {
		const { container, rerender } = render(ProjectTimesheets, { props: { project } });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		await rerender({ enabled: true });
		await enterHours();
		await rerender({ enabled: false });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		await rerender({ enabled: true });
		expect(screen.getByLabelText('Hours worked')).toHaveValue('');
		expect(screen.getByRole('combobox')).toHaveValue('');
	});

	it('updates one live status and emits the selected link only for a valid entry', async () => {
		const onPreview = vi.fn<(entry: TimesheetEntry) => void>();
		render(ProjectTimesheets, { props: { enabled: true, project, onPreview } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button', { name: 'Preview entry' });
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveTextContent('Please choose an available NoteSet task.');
		expect(screen.queryByText('Unrelated task')).toBeNull();
		expect(button).toBeDisabled();

		await enterHours('8');
		expect(status).toHaveTextContent('Billable hours cannot exceed hours worked.');
		const billable = screen.getByLabelText('Billable hours');
		expect(billable).toHaveAttribute('aria-invalid', 'true');
		await fireEvent.input(billable, { target: { value: '6.26' } });
		expect(status).toHaveTextContent('Billable hours exceed the project limit.');
		expect(button).toBeDisabled();
		await fireEvent.click(button);
		expect(onPreview).not.toHaveBeenCalled();

		await fireEvent.input(billable, { target: { value: '6.25' } });
		expect(status).toHaveTextContent('Ready to preview');
		expect(button).toBeEnabled();
		await fireEvent.click(button);
		expect(onPreview).toHaveBeenCalledExactlyOnceWith({
			projectId: 'alpha',
			noteSetTaskId: 'review',
			workDate: '2028-02-29',
			hours: 7.5,
			billableHours: 6.25
		});
		expect(status).toHaveTextContent('Entry preview · Review plan · February 29, 2028');
		await fireEvent.input(screen.getByLabelText('Hours worked'), { target: { value: '25' } });
		expect(status).toHaveTextContent('up to 24 hours');
		expect(status).not.toHaveTextContent('Entry preview');
		expect(button).toBeDisabled();
	});

	it('switches the section, card title and UTC summary in place across all locales', async () => {
		render(ProjectTimesheets, { props: { enabled: true, project } });
		const region = screen.getByRole('region', { name: 'Project timesheet' });
		expect(region).toHaveAttribute('lang', 'en');
		await enterHours('6,25');
		await fireEvent.click(screen.getByRole('button'));
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('February 29, 2028 · 7.5 h · 6.25 h billable');

		await switchLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveAccessibleName('项目工时表');
		expect(within(region).getByRole('heading', { name: '项目工时表' })).toBeVisible();
		expect(screen.getByLabelText('实际工时')).toHaveValue('7.5');
		expect(status).toHaveTextContent('2028年2月29日');
		expect(status).toHaveTextContent('6.25 小时可计费');

		await switchLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveAccessibleName('Projektzeiterfassung');
		expect(within(region).getByRole('heading', { name: 'Projektzeiterfassung' })).toBeVisible();
		expect(screen.getByLabelText('NoteSet-Aufgabe')).toHaveValue('review');
		expect(status).toHaveTextContent('29. Februar 2028 · 7,5 h · 6,25 h abrechenbar');
		await fireEvent.input(screen.getByLabelText('Geleistete Stunden'), { target: { value: '0' } });
		expect(status).toHaveTextContent('Bitte geben Sie mehr als 0');
	});

	it('drops revoked metadata and resets fields when the project changes', async () => {
		const { rerender } = render(ProjectTimesheets, { props: { enabled: true, project } });
		await enterHours();
		await fireEvent.click(screen.getByRole('button'));
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('Review plan');
		await rerender({ project: { ...project, tasks: [project.tasks[0], { available: false }] } });
		expect(status).toHaveTextContent('Please choose an available NoteSet task.');
		expect(document.body).not.toHaveTextContent('Review plan');
		expect(screen.getByRole('button')).toBeDisabled();
		await rerender({ project });
		expect(screen.getByRole('combobox')).toHaveValue('');
		expect(screen.getByLabelText('Hours worked')).toHaveValue('7.5');
		expect(screen.getByRole('button')).toBeDisabled();

		await rerender({ project: { ...project, id: 'beta', name: 'Beta' } });
		expect(screen.getByRole('combobox')).toHaveValue('');
		expect(screen.getByLabelText('Work date (UTC)')).toHaveValue('');
		expect(screen.getByLabelText('Hours worked')).toHaveValue('');
		await rerender({ project: { ...project, tasks: [] } });
		expect(status).toHaveTextContent('No NoteSet tasks are available');
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ project: null });
		expect(status).toHaveTextContent('No project is available.');
		expect(document.body).not.toHaveTextContent('Alpha');
	});
});
