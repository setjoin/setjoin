import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { afterEach, describe, expect, it, vi } from 'vitest';
import ProjectKnowledgePreview from './ProjectKnowledgePreview.svelte';
import type { CompanyTx, PageBinding, ProjectKnowledge } from './projectKnowledge';

const scope = { tenantId: '31', companyId: '42' };
const tx: CompanyTx = { ...scope, identityKey: 'member-5', canBind: true };
const project = { ...scope, id: 'pilot', title: 'Pilot rollout', access: 'granted' } as const;
const withheldInspection = {
	...scope, projectId: project.id, id: 'inspection', title: 'Inspection',
	access: 'granted', dueDate: '2028-04-12'
} as const;
const inspection = { ...withheldInspection, pageId: null };
const delivery = { ...inspection, id: 'delivery', title: 'Delivery', dueDate: '2028-04-15' };
const plan = { ...scope, id: 'note-11', title: 'Site plan', access: 'granted' } as const;
const report = { ...plan, id: 'note-12', title: 'Field report' };

afterEach(() => cleanup());

function preview(snapshot: ProjectKnowledge) {
	const onBind = vi.fn<(binding: PageBinding) => void>();
	const { container, rerender } = render(ProjectKnowledgePreview, { enabled: true, tx, snapshot, onBind });
	return { container, rerender, onBind };
}

async function selectLink(milestoneId: string, pageId: string) {
	const button = screen.getByRole('button', { name: 'Link page' });
	await fireEvent.change(screen.getByRole('combobox', { name: 'NoteSet page' }), {
		target: { value: pageId }
	});
	expect(button).toBeDisabled();
	await fireEvent.change(screen.getByRole('combobox', { name: 'Milestone' }), {
		target: { value: milestoneId }
	});
	expect(button).toBeEnabled();
	return button;
}

describe('Project milestone and NoteSet binding (#1981)', () => {
	it('links same-titled pages by ID and keeps both links local until the host refreshes', async () => {
		const snapshot = {
			project, milestones: [inspection, delivery], pages: [plan, { ...report, title: plan.title }]
		};
		const { onBind, rerender } = preview(snapshot);
		expect(screen.getAllByRole('option', { name: plan.title })).toHaveLength(2);
		await fireEvent.click(await selectLink(delivery.id, report.id));
		const rows = screen.getAllByRole('listitem');
		expect(rows[0]).toHaveTextContent('No page linked');
		expect(rows[1]).toHaveTextContent(plan.title);
		expect(screen.queryByRole('option', { name: delivery.title })).toBeNull();

		const last = await selectLink(inspection.id, plan.id);
		last.focus();
		await fireEvent.click(last);
		expect(screen.getByRole('region')).toHaveFocus();
		expect(screen.queryByRole('combobox')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(within(screen.getByRole('list')).getAllByText(plan.title)).toHaveLength(2);
		expect(screen.getByRole('status')).toHaveTextContent('Page linked in this preview only.');
		expect(onBind.mock.calls).toStrictEqual([
			[{ projectId: project.id, milestoneId: delivery.id, pageId: report.id }],
			[{ projectId: project.id, milestoneId: inspection.id, pageId: plan.id }]
		]);
		expect(snapshot.milestones.map(row => row.pageId)).toEqual([null, null]);

		await rerender({ snapshot: {
			project, pages: [report, plan],
			milestones: [{ ...inspection, pageId: plan.id }, { ...delivery, pageId: report.id }]
		} });
		const confirmed = screen.getAllByRole('listitem');
		expect(confirmed[0]).toHaveTextContent(plan.title);
		expect(confirmed[1]).toHaveTextContent(report.title);
		expect(screen.getByRole('status')).toHaveTextContent('All milestones have linked pages.');
		expect(onBind).toHaveBeenCalledTimes(2);
	});

	it('drops staged and pending links when a different project reuses both milestone IDs', async () => {
		const { onBind, rerender, container } = preview({
			project, milestones: [inspection, delivery], pages: [plan, report]
		});
		await fireEvent.click(await selectLink(inspection.id, plan.id));
		await selectLink(delivery.id, report.id);

		const next = { ...project, id: 'expansion', title: 'Site expansion' };
		await rerender({ snapshot: {
			project: next,
			milestones: [
				{ ...inspection, title: 'Previous inspection' },
				{ ...inspection, projectId: next.id }, { ...delivery, projectId: next.id }
			],
			pages: [
				{ ...plan, companyId: '43', title: 'Other company plan' }, plan, report,
				{ ...report, tenantId: '32', title: 'Other tenant report' }
			]
		} });
		const list = screen.getByRole('list', { name: next.title });
		expect(within(list).getAllByText('No page linked')).toHaveLength(2);
		expect(container.innerHTML).not.toMatch(/Previous inspection|Other company plan|Other tenant report/);
		expect(screen.getByRole('combobox', { name: 'Milestone' })).toHaveValue('');
		expect(screen.getByRole('combobox', { name: 'NoteSet page' })).toHaveValue('');
		expect(screen.getByRole('button')).toBeDisabled();
		expect(screen.getByRole('option', { name: plan.title })).toHaveValue(plan.id);

		await fireEvent.click(await selectLink(delivery.id, report.id));
		expect(within(list).getAllByRole('listitem')[1]).toHaveTextContent(report.title);
		expect(onBind.mock.calls).toStrictEqual([
			[{ projectId: project.id, milestoneId: inspection.id, pageId: plan.id }],
			[{ projectId: next.id, milestoneId: delivery.id, pageId: report.id }]
		]);
	});

	it('requires an explicit null to reopen a milestone after its reference is withheld', async () => {
		const snapshot = { project, milestones: [inspection, delivery], pages: [plan] };
		const { onBind, rerender } = preview(snapshot);
		await selectLink(inspection.id, plan.id);

		// The host omits pageId while the reference is protected.
		await rerender({ snapshot: { ...snapshot, milestones: [withheldInspection, delivery] } });
		const rows = screen.getAllByRole('listitem');
		expect(rows[0]).toHaveTextContent(inspection.title);
		expect(rows[0]).toHaveTextContent('Unavailable');
		expect(rows[1]).toHaveTextContent('No page linked');
		expect(screen.queryByRole('option', { name: inspection.title })).toBeNull();
		expect(screen.getByRole('option', { name: delivery.title })).toHaveValue(delivery.id);
		expect(screen.getByRole('option', { name: plan.title })).toHaveValue(plan.id);
		expect(screen.getByRole('button')).toBeDisabled();
		await fireEvent.click(screen.getByRole('button'));
		expect(onBind).not.toHaveBeenCalled();

		await rerender({ snapshot });
		expect(screen.getByRole('combobox', { name: 'NoteSet page' })).toHaveValue('');
		expect(screen.getByRole('button')).toBeDisabled();
		await fireEvent.click(await selectLink(inspection.id, plan.id));
		expect(screen.getAllByRole('listitem')[0]).toHaveTextContent(plan.title);
		expect(onBind.mock.calls).toStrictEqual([[{
			projectId: project.id, milestoneId: inspection.id, pageId: plan.id
		}]]);
	});

	it('removes the last page on conflicting access and requires a fresh choice after recovery', async () => {
		const snapshot = { project, milestones: [delivery], pages: [report] };
		const { container, onBind, rerender } = preview(snapshot);
		await selectLink(delivery.id, report.id);

		const revoked = { ...report, access: 'revoked', title: 'Withdrawn draft' } as const;
		await rerender({ snapshot: { ...snapshot, pages: [revoked, report] } });
		expect(screen.getByRole('status')).toHaveTextContent('No pages are available to link.');
		expect(screen.getByRole('listitem')).toHaveTextContent('No page linked');
		expect(screen.queryByRole('combobox')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		for (const value of [report.id, report.title, revoked.title]) {
			expect(container.innerHTML).not.toContain(value);
		}

		await rerender({ snapshot });
		expect(screen.getByRole('combobox', { name: 'Milestone' })).toHaveValue('');
		expect(screen.getByRole('combobox', { name: 'NoteSet page' })).toHaveValue('');
		expect(screen.getByRole('button')).toBeDisabled();
		expect(onBind).not.toHaveBeenCalled();
		await fireEvent.click(await selectLink(delivery.id, report.id));
		expect(screen.getByRole('listitem')).toHaveTextContent(report.title);
		expect(onBind.mock.calls).toStrictEqual([[{
			projectId: project.id, milestoneId: delivery.id, pageId: report.id
		}]]);
	});
});
