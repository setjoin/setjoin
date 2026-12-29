import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale, switchLocale } from '$lib/i18n';
import ProjectTimesheets from './ProjectTimesheets.svelte';
import type { TimesheetEntry, TimesheetProject, TimesheetScope } from './timesheet';

const scope: TimesheetScope = {
	companyId: 'company-a',
	identityId: 'user-a',
	capabilityKey: 'grant-a',
	scopeKey: 'session-a'
};
const project: TimesheetProject = {
	id: 'alpha',
	name: 'Alpha',
	billableCap: 6.25,
	tasks: [
		{ available: true, id: 'outline', projectId: 'alpha', title: 'Draft outline' },
		{ available: true, id: 'review', projectId: 'alpha', title: 'Review plan' },
		{ available: true, id: 'other', projectId: 'beta', title: 'Unrelated task' }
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

function expectEmptyDraft() {
	expect(screen.getByRole('combobox')).toHaveValue('');
	expect(screen.getByLabelText('Work date (UTC)')).toHaveValue('');
	expect(screen.getByLabelText('Hours worked')).toHaveValue('');
	expect(screen.getByLabelText('Billable hours')).toHaveValue('0');
	expect(screen.getByRole('status')).not.toHaveTextContent('Entry preview');
	expect(screen.getByRole('button')).toBeDisabled();
}

describe('ProjectTimesheets', () => {
	it('renders nothing by default and discards the draft when the gate closes', async () => {
		const { container, rerender } = render(ProjectTimesheets, { props: { scope, project } });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		await rerender({ enabled: true });
		await enterHours();
		await rerender({ enabled: false });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		await rerender({ enabled: true });
		expectEmptyDraft();
	});

	it.each(['companyId', 'identityId', 'capabilityKey', 'scopeKey'] as const)(
		'discards a preview on a same-project %s change without remounting',
		async (key) => {
			const onPreview = vi.fn<(entry: TimesheetEntry) => void>();
			const { rerender } = render(ProjectTimesheets, {
				props: { enabled: true, scope, project, onPreview }
			});
			await enterHours();
			await fireEvent.click(screen.getByRole('button'));
			const status = screen.getByRole('status');
			await rerender({ scope: { ...scope }, project: { ...project } });
			expect(status).toHaveTextContent('Entry preview · Review plan');
			await rerender({ scope: { ...scope, [key]: 'changed' } });
			expect(status).toHaveTextContent('Please choose an available NoteSet task.');
			expectEmptyDraft();
			await fireEvent.click(screen.getByRole('button'));
			expect(onPreview).toHaveBeenCalledTimes(1);
			await rerender({ scope });
			expectEmptyDraft();
		}
	);

	it('hides project data and forgets edits while scope is missing or incomplete', async () => {
		const { rerender } = render(ProjectTimesheets, { props: { enabled: true, scope, project } });
		await enterHours();
		await rerender({ scope: null });
		expect(screen.queryByText('Alpha')).toBeNull();
		expect(screen.queryByRole('combobox')).toBeNull();
		await rerender({ scope: { ...scope, capabilityKey: ' ' } });
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ scope });
		expectEmptyDraft();
	});

	it('updates one live status and emits the selected link only for a valid entry', async () => {
		const onPreview = vi.fn<(entry: TimesheetEntry) => void>();
		render(ProjectTimesheets, { props: { enabled: true, scope, project, onPreview } });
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

	it('rejects an overprecise cap without advertising a rounded limit', async () => {
		const onPreview = vi.fn<(entry: TimesheetEntry) => void>();
		const { rerender } = render(ProjectTimesheets, {
			props: { enabled: true, scope, project, onPreview }
		});
		await enterHours();
		expect(screen.getByText('Project limit 6.25 h')).toBeVisible();
		expect(screen.getByRole('button')).toBeEnabled();
		await rerender({ project: { ...project, billableCap: 6.2499 } });
		expect(screen.queryByText(/^Project limit/)).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('The project limit is invalid.');
		expect(screen.getByRole('button')).toBeDisabled();
		await fireEvent.click(screen.getByRole('button'));
		expect(onPreview).not.toHaveBeenCalled();
		await rerender({ project });
		await fireEvent.click(screen.getByRole('button'));
		expect(onPreview).toHaveBeenCalledWith(expect.objectContaining({ billableHours: 6.25 }));
	});

	it('switches the section, card title and UTC summary in place across all locales', async () => {
		render(ProjectTimesheets, { props: { enabled: true, scope, project } });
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

	it('replaces a revoked selection with an opaque notice and forgets the entire draft', async () => {
		const onPreview = vi.fn<(entry: TimesheetEntry) => void>();
		const { container, rerender } = render(ProjectTimesheets, {
			props: { enabled: true, scope, project, onPreview }
		});
		await enterHours();
		await fireEvent.click(screen.getByRole('button'));
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('Review plan');
		await rerender({ project: { ...project, tasks: [project.tasks[0], { available: false }] } });
		expect(status).toHaveTextContent('A NoteSet task is no longer available.');
		expect(container.innerHTML).not.toContain('Review plan');
		expect(container.innerHTML).not.toContain('value="review"');
		expectEmptyDraft();
		await fireEvent.click(screen.getByRole('button'));
		expect(onPreview).toHaveBeenCalledTimes(1);
		await rerender({ project });
		expectEmptyDraft();
		await fireEvent.change(screen.getByRole('combobox'), { target: { value: 'outline' } });
		expect(status).toHaveTextContent('Please enter a valid work date.');
	});

	it('clears a stale selection only when the matching revocation applies to this project', async () => {
		const onPreview = vi.fn<(entry: TimesheetEntry) => void>();
		const { container, rerender } = render(ProjectTimesheets, {
			props: { enabled: true, scope, project, onPreview }
		});
		await enterHours();
		await fireEvent.click(screen.getByRole('button'));
		const revoked = { available: false, id: 'review', title: 'Hidden title' } as const;
		const foreign = { ...revoked, projectId: 'beta' };
		await rerender({ project: { ...project, tasks: [...project.tasks, foreign] } });
		expect(screen.queryByText('A NoteSet task is no longer available.')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('Entry preview · Review plan');

		await rerender({ project: { ...project, tasks: [...project.tasks, revoked] } });
		expect(screen.getByRole('status')).toHaveTextContent('A NoteSet task is no longer available.');
		expect(container.innerHTML).not.toMatch(/Review plan|Hidden title|value="review"/);
		expect(screen.getByRole('option', { name: 'Draft outline' })).toBeInTheDocument();
		expectEmptyDraft();
		await fireEvent.click(screen.getByRole('button'));
		expect(onPreview).toHaveBeenCalledTimes(1);
		await rerender({ project });
		expectEmptyDraft();
	});

	it('shows an opaque tombstone for mixed and fully revoked snapshots', async () => {
		const revoked = { available: false, id: 'hidden-id', title: 'Hidden title' } as const;
		const { container, rerender } = render(ProjectTimesheets, {
			props: { enabled: true, scope, project: { ...project, tasks: [...project.tasks, revoked] } }
		});
		expect(screen.getByText('A NoteSet task is no longer available.')).toBeVisible();
		expect(screen.getAllByRole('option')).toHaveLength(3);
		expect(container.innerHTML).not.toMatch(/hidden-id|Hidden title/);
		await fireEvent.input(screen.getByLabelText('Hours worked'), { target: { value: '4' } });
		await rerender({ project: { ...project, tasks: [revoked] } });
		expect(screen.getByRole('status')).toHaveTextContent('A NoteSet task is no longer available.');
		expect(container.innerHTML).not.toMatch(/hidden-id|Hidden title|Review plan/);
		expect(screen.queryByRole('combobox')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ project });
		expectEmptyDraft();
	});

	it('resets fields on project changes and distinguishes empty snapshots', async () => {
		const { rerender } = render(ProjectTimesheets, { props: { enabled: true, scope, project } });
		await enterHours();
		const status = screen.getByRole('status');
		await rerender({ project: { ...project, id: 'beta', name: 'Beta' } });
		expectEmptyDraft();
		await rerender({ project: { ...project, tasks: [] } });
		expect(status).toHaveTextContent('No NoteSet tasks are available');
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ project: null });
		expect(status).toHaveTextContent('No project is available.');
		expect(document.body).not.toHaveTextContent('Alpha');
	});
});
