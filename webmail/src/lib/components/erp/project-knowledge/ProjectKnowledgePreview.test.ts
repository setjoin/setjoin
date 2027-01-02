import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { locale } from '$lib/i18n';
import ProjectKnowledgePreview from './ProjectKnowledgePreview.svelte';
import type { PageBinding, ProjectKnowledge } from './projectKnowledge';

const scope = { tenantId: 'north', companyId: 'studio' };
const tx = { ...scope, identityKey: 'member-a', canBind: true };
const project = { ...scope, id: 'release', title: 'Spring release', access: 'granted' } as const;
const review = {
	...scope, projectId: project.id, id: 'review', title: 'Design review',
	access: 'granted', dueDate: '2028-02-29', pageId: null
} as const;
const handover = { ...review, id: 'handover', title: 'Handover', dueDate: '2028-03-01' };
const page = { ...scope, id: 'notes-37', title: 'Review checklist', access: 'granted' } as const;
const snapshot: ProjectKnowledge = { project, milestones: [review, handover], pages: [page] };
const props = { enabled: true, tx, snapshot };
const fetchSpy = vi.fn();

beforeEach(() => {
	locale.set('en');
	vi.stubGlobal('fetch', fetchSpy.mockClear());
});

afterEach(() => {
	cleanup();
	locale.set('en');
	vi.unstubAllGlobals();
	expect(fetchSpy).not.toHaveBeenCalled();
});

function inScope(next: typeof scope) {
	return {
		tx: { ...tx, ...next },
		snapshot: {
			project: { ...project, ...next },
			milestones: [{ ...review, ...next }, { ...handover, ...next }],
			pages: [{ ...page, ...next }]
		}
	};
}

async function selectLink(milestoneId: string = review.id) {
	await fireEvent.change(screen.getByRole('combobox', { name: 'Milestone' }), {
		target: { value: milestoneId }
	});
	await fireEvent.change(screen.getByRole('combobox', { name: 'NoteSet page' }), {
		target: { value: page.id }
	});
}

async function stageAndSelectNext() {
	await selectLink();
	await fireEvent.click(screen.getByRole('button'));
	expect(screen.getAllByRole('listitem')[0]).toHaveTextContent(page.title);
	await selectLink(handover.id);
	expect(screen.getByRole('button')).toBeEnabled();
}

async function expectClearedDraft() {
	expect(screen.getAllByRole('listitem')[0]).toHaveTextContent('No page linked');
	expect(screen.getByRole('option', { name: handover.title })).toHaveValue(handover.id);
	expect(screen.getByRole('option', { name: page.title })).toHaveValue(page.id);
	expect(screen.getByRole('combobox', { name: 'Milestone' })).toHaveValue('');
	expect(screen.getByRole('combobox', { name: 'NoteSet page' })).toHaveValue('');
	const button = screen.getByRole('button');
	expect(button).toBeDisabled();
	await fireEvent.click(button);
}

describe('Project knowledge preview', () => {
	it('renders nothing by default and discards pending selections when disabled', async () => {
		const { container, rerender } = render(ProjectKnowledgePreview, { tx, snapshot });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		await rerender(props);
		await selectLink();
		expect(screen.getByRole('button')).toBeEnabled();
		await rerender({ enabled: false });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		await rerender(props);
		expect(screen.getByRole('button')).toBeDisabled();
	});

	it('announces a local link and captures its exact IDs before resetting both fields', async () => {
		const onBind = vi.fn<(binding: PageBinding) => void>();
		render(ProjectKnowledgePreview, { ...props, onBind });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button', { name: 'Link page' });
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveTextContent('Please select a milestone');
		expect(button).toBeDisabled();
		await selectLink();
		expect(status).toHaveTextContent('Ready to preview the link.');
		await fireEvent.click(button);
		expect(status).toHaveTextContent('Page linked in this preview only.');
		expect(onBind.mock.calls).toEqual([[{
			projectId: 'release', milestoneId: 'review', pageId: 'notes-37'
		}]]);
		const rows = screen.getAllByRole('listitem');
		expect(rows[0]).toHaveTextContent('Review checklist');
		expect(rows[1]).toHaveTextContent('No page linked');
		expect(screen.queryByRole('option', { name: 'Design review' })).toBeNull();
		for (const field of screen.getAllByRole('combobox')) expect(field).toHaveValue('');
		expect(button).toBeDisabled();
		expect(review.pageId).toBeNull();
	});

	it('updates the same region, date, controls and live text across locale changes', async () => {
		render(ProjectKnowledgePreview, props);
		const region = screen.getByRole('region', { name: 'Project milestones' });
		const status = screen.getByRole('status');
		expect(region).toHaveAttribute('lang', 'en');
		expect(within(region).getByRole('heading', { level: 2 })).toHaveTextContent('Project milestones');
		expect(screen.getByText('Feb 29, 2028')).toHaveAttribute('datetime', '2028-02-29');
		locale.set('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveAccessibleName('项目里程碑');
		expect(status).toHaveTextContent('请您选择');
		expect(screen.getByText('2028年2月29日')).toBeVisible();
		await fireEvent.change(screen.getByRole('combobox', { name: '里程碑' }), {
			target: { value: review.id }
		});
		locale.set('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveAccessibleName('Projektmeilensteine');
		expect(status).toHaveTextContent('Wählen Sie');
		expect(screen.getByText('29.02.2028')).toBeVisible();
		expect(screen.getByRole('combobox', { name: 'Meilenstein' })).toHaveValue(review.id);
		await fireEvent.change(screen.getByRole('combobox', { name: 'NoteSet-Seite' }), {
			target: { value: page.id }
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Seite verknüpfen' }));
		expect(status).toHaveTextContent('Die Seite ist nur in dieser Vorschau verknüpft.');
		locale.set('en');
		await tick();
		expect(status).toHaveTextContent('Page linked in this preview only.');
		expect(screen.getAllByRole('listitem')[0]).toHaveTextContent(page.title);
	});

	it('replaces live page and milestone metadata with opaque tombstones', async () => {
		const bound = { ...review, pageId: page.id };
		const { container, rerender } = render(ProjectKnowledgePreview, {
			...props, snapshot: { ...snapshot, milestones: [bound, handover] }
		});
		const status = screen.getByRole('status');
		expect(screen.getAllByRole('listitem')[0]).toHaveTextContent(page.title);
		const revoked = { ...page, access: 'revoked', body: 'Confidential text' } as const;
		await rerender({ snapshot: {
			project, milestones: [bound, { ...handover, access: 'revoked' }], pages: [revoked]
		} });
		expect(status).toHaveTextContent('Some items are unavailable.');
		expect(screen.getAllByText('Unavailable')).toHaveLength(2);
		expect(screen.getByText(review.title)).toBeVisible();
		expect(container.innerHTML).not.toMatch(/notes-37|Review checklist|Confidential|handover|2028-03-01/i);
		expect(screen.queryByRole('combobox')).toBeNull();
		expect(screen.queryByRole('link')).toBeNull();
		await rerender({ snapshot: { ...snapshot, project: { ...project, access: 'revoked' } } });
		expect(status).toHaveTextContent(/^Unavailable$/);
		expect(container.innerHTML).not.toMatch(/Spring release|Design review|2028|notes-37|Review checklist/);
	});

	it('invalidates a pending selection on access changes even with another page available', async () => {
		const onBind = vi.fn();
		const { container, rerender } = render(ProjectKnowledgePreview, { ...props, onBind });
		await selectLink();
		await rerender({ snapshot: {
			...snapshot, pages: [
				{ ...page, access: 'revoked' },
				{ ...page, id: 'agenda', title: 'Agenda' }
			]
		} });
		expect(container.innerHTML).not.toMatch(/notes-37|Review checklist/);
		const button = screen.getByRole('button');
		expect(button).toBeDisabled();
		await fireEvent.click(button);
		expect(onBind).not.toHaveBeenCalled();
		await rerender({ tx: { ...tx, companyId: 'elsewhere' } });
		expect(screen.getByRole('status')).toHaveTextContent(/^Unavailable$/);
		expect(container.innerHTML).not.toMatch(/Spring release|Agenda|Design review/);
	});

	it('clears both drafts when only the authenticated identity changes', async () => {
		const identity = fromStore(writable(tx.identityKey));
		const onBind = vi.fn();
		render(ProjectKnowledgePreview, {
			...props, onBind,
			tx: { ...tx, get identityKey() { return identity.current; } }
		});
		await stageAndSelectNext();
		expect(onBind).toHaveBeenCalledTimes(1);
		identity.current = 'member-b';
		await tick();
		await expectClearedDraft();
		expect(onBind).toHaveBeenCalledTimes(1);
	});

	it.each([
		{ change: 'company', next: inScope({ ...scope, companyId: 'elsewhere' }) },
		{ change: 'tenant', next: inScope({ ...scope, tenantId: 'south' }) }
	])('drops staged and pending links on a valid $change switch with identical IDs', async ({ next }) => {
		const onBind = vi.fn();
		const { rerender } = render(ProjectKnowledgePreview, { ...props, onBind });
		await stageAndSelectNext();
		expect(onBind).toHaveBeenCalledTimes(1);
		await rerender(next);
		await expectClearedDraft();
		expect(onBind).toHaveBeenCalledTimes(1);
	});

	it.each([false, 'false'])('returns focus and clears the draft when canBind becomes %j', async (canBind) => {
		const onBind = vi.fn();
		const { rerender } = render(ProjectKnowledgePreview, { ...props, onBind });
		await stageAndSelectNext();
		expect(onBind).toHaveBeenCalledTimes(1);
		screen.getByRole('button').focus();
		await rerender({ tx: { ...tx, canBind: canBind as boolean } });
		expect(screen.getByRole('region')).toHaveFocus();
		expect(screen.getByRole('status')).toHaveTextContent('You can view links but cannot add them.');
		expect(screen.queryByRole('combobox')).toBeNull();
		expect(screen.queryByText(page.title)).toBeNull();
		await rerender({ tx });
		await expectClearedDraft();
		expect(onBind).toHaveBeenCalledTimes(1);
	});

	it('distinguishes an empty project from an unavailable one', async () => {
		const { rerender } = render(ProjectKnowledgePreview, { enabled: true });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent(/^Unavailable$/);
		await rerender({ tx, snapshot: { ...snapshot, milestones: [] } });
		expect(status).toHaveTextContent('This project has no milestones.');
		expect(screen.queryByRole('button')).toBeNull();
	});
});
