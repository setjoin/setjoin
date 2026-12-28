import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { afterEach, describe, expect, it, vi } from 'vitest';
import ProjectKnowledgePreview from '../project-knowledge/ProjectKnowledgePreview.svelte';
import {
	validateBinding, validateProjectKnowledge,
	type CompanyTx, type PageBinding, type ProjectKnowledge
} from '../project-knowledge/projectKnowledge';

const scope = { tenantId: '31', companyId: '42' };
const tx: CompanyTx = { ...scope, identityKey: 'member-7', canBind: true };
const project = { ...scope, id: 'launch', title: 'Product launch', access: 'granted' } as const;
const brief = { ...scope, id: 'note-17', title: 'Launch brief', access: 'granted' } as const;
const checklist = { ...brief, id: 'note-23', title: 'Release checklist' };
const revoked = { ...brief, access: 'revoked', body: 'Withheld draft' } as const;
const kickoff = {
	...scope, projectId: project.id, id: 'kickoff', title: 'Kickoff', access: 'granted',
	dueDate: '2028-02-28', pageId: brief.id
} as const;
const review = { ...kickoff, id: 'design-29', title: 'Design review', dueDate: '2028-02-29', pageId: null };
const release = { ...review, id: 'release', title: 'Final delivery', dueDate: '2028-03-01' };
const snapshot: ProjectKnowledge = {
	project, milestones: [kickoff, review, release], pages: [brief, checklist]
};

afterEach(() => cleanup());

async function selectLink(milestoneId: string, pageId: string) {
	await fireEvent.change(screen.getByRole('combobox', { name: 'Milestone' }), {
		target: { value: milestoneId }
	});
	await fireEvent.change(screen.getByRole('combobox', { name: 'NoteSet page' }), {
		target: { value: pageId }
	});
	const button = screen.getByRole('button', { name: 'Link page' });
	expect(button).toBeEnabled();
	return button;
}

describe('NoteSet project knowledge links (#1981)', () => {
	it.each([
		{ reason: 'missing', pages: [] },
		{ reason: 'revoked', pages: [revoked] },
		{ reason: 'stale grant first', pages: [brief, revoked] },
		{ reason: 'stale grant last', pages: [revoked, brief] },
		{ reason: 'repeated grants', pages: [brief, brief, brief] }
	])('keeps an unresolved link occupied and a separate milestone bindable ($reason)', ({ pages }) => {
		const view = validateProjectKnowledge(tx, {
			project,
			milestones: [kickoff, { ...review, projectId: 'other' }, review],
			pages: [
				...pages, { ...brief, tenantId: '32' }, { ...brief, companyId: '43' },
				{ ...checklist, companyId: '43', title: 'Foreign checklist' }, checklist
			]
		});
		expect(view?.milestones).toStrictEqual([
			{ kind: 'milestone', id: kickoff.id, title: kickoff.title, dueDate: kickoff.dueDate,
				page: { kind: 'unavailable' } },
			{ kind: 'milestone', id: review.id, title: review.title, dueDate: review.dueDate, page: null }
		]);
		expect(view?.choices).toStrictEqual([{ id: checklist.id, title: checklist.title }]);
		expect(validateBinding(view, kickoff.id, checklist.id)).toBeNull();
		expect(validateBinding(view, review.id, brief.id)).toBeNull();
		expect(validateBinding(view, review.id, checklist.id)).toStrictEqual({
			projectId: project.id, milestoneId: review.id, pageId: checklist.id
		});
	});

	it('withdraws a shared page from every link and pending selection, then accepts a fresh choice', async () => {
		const onBind = vi.fn<(binding: PageBinding) => void>();
		const { container, rerender } = render(ProjectKnowledgePreview, { enabled: true, tx, snapshot, onBind });
		const milestones = () => within(screen.getByRole('list', { name: project.title }));
		await fireEvent.click(await selectLink(review.id, brief.id));
		expect(milestones().getAllByText(brief.title)).toHaveLength(2);
		expect(onBind.mock.calls).toStrictEqual([[{
			projectId: project.id, milestoneId: review.id, pageId: brief.id
		}]]);
		expect(review.pageId).toBeNull();

		// Only a new host snapshot establishes the second link beyond the preview.
		const linked = { ...snapshot, milestones: [kickoff, { ...review, pageId: brief.id }, release] };
		await rerender({ snapshot: linked });
		await selectLink(release.id, brief.id);
		await rerender({ snapshot: { ...linked, pages: [revoked, checklist] } });
		expect(screen.getByRole('status')).toHaveTextContent('Some items are unavailable.');
		const rows = milestones().getAllByRole('listitem');
		expect(rows[0]).toHaveTextContent(kickoff.title);
		expect(rows[1]).toHaveTextContent(review.title);
		expect(rows[0]).toHaveTextContent('Unavailable');
		expect(rows[1]).toHaveTextContent('Unavailable');
		expect(rows[2]).toHaveTextContent('No page linked');
		for (const value of [brief.id, brief.title, revoked.body]) {
			expect(container.innerHTML).not.toContain(value);
		}
		expect(screen.getByRole('combobox', { name: 'Milestone' })).toHaveValue('');
		expect(screen.getByRole('combobox', { name: 'NoteSet page' })).toHaveValue('');
		expect(screen.queryByRole('option', { name: kickoff.title })).toBeNull();
		expect(screen.queryByRole('option', { name: review.title })).toBeNull();
		expect(screen.getByRole('button')).toBeDisabled();
		await fireEvent.click(screen.getByRole('button'));
		expect(onBind).toHaveBeenCalledTimes(1);

		await fireEvent.click(await selectLink(release.id, checklist.id));
		expect(milestones().getAllByRole('listitem')[2]).toHaveTextContent(checklist.title);
		expect(screen.queryByRole('combobox')).toBeNull();
		expect(onBind).toHaveBeenCalledTimes(2);
		expect(onBind).toHaveBeenLastCalledWith({
			projectId: project.id, milestoneId: release.id, pageId: checklist.id
		});

		const restored = { ...brief, title: 'Revised launch brief' };
		await rerender({ snapshot: { ...linked, pages: [restored, checklist] } });
		expect(milestones().getAllByText(restored.title)).toHaveLength(2);
		expect(milestones().getAllByRole('listitem')[2]).toHaveTextContent('No page linked');
		expect(screen.getByRole('button')).toBeDisabled();
		expect(onBind).toHaveBeenCalledTimes(2);
	});

	it('removes a revoked milestone independently, then hides all links on project revocation', async () => {
		const onBind = vi.fn<(binding: PageBinding) => void>();
		const { container, rerender } = render(ProjectKnowledgePreview, { enabled: true, tx, snapshot, onBind });
		await selectLink(review.id, checklist.id);
		const hidden = { ...review, access: 'revoked' } as const;
		await rerender({ snapshot: { ...snapshot, milestones: [kickoff, hidden, release] } });
		const rows = screen.getAllByRole('listitem');
		expect(rows[0]).toHaveTextContent(brief.title);
		expect(rows[1]).toHaveTextContent(/^Unavailable$/);
		for (const value of [review.id, review.title, review.dueDate]) {
			expect(container.innerHTML).not.toContain(value);
		}
		expect(screen.getByRole('button')).toBeDisabled();
		await selectLink(release.id, checklist.id);
		await rerender({ snapshot: { ...snapshot, project: { ...project, access: 'revoked' } } });
		expect(screen.getByRole('status')).toHaveTextContent(/^Unavailable$/);
		expect(screen.queryByRole('list')).toBeNull();
		expect(screen.queryByRole('combobox')).toBeNull();
		expect(container.innerHTML).not.toContain(project.title);
		expect(container.innerHTML).not.toContain(checklist.title);

		await rerender({ snapshot, tx: { ...tx, canBind: false } });
		expect(screen.getByText(brief.title)).toBeVisible();
		expect(screen.queryByText(checklist.title)).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(onBind).not.toHaveBeenCalled();
	});
});
