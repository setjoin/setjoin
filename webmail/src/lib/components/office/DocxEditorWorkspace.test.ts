import { describe, expect, it, vi } from 'vitest';
import { act, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import type { DocxAdmission, DocxDocument, SaveDocxVersion } from '$lib/office/docxEditorStore.svelte';
import DocxEditorWorkspace from './DocxEditorWorkspace.svelte';

const documentSource: DocxDocument = {
	nodeId: 42, versionId: 7, name: 'Brief.docx',
	sections: [
		{ title: 'Overview', blocks: [
			{ kind: 'heading', runs: [{ text: 'Project plan' }] },
			{ kind: 'paragraph', runs: [{ text: 'First step' }] }
		] },
		{ title: 'Notes', blocks: [{ kind: 'quote', runs: [{ text: 'Review' }] }] }
	]
};

function setup(document = documentSource, admission: DocxAdmission = { mode: 'edit' }) {
	const onSave = vi.fn<SaveDocxVersion>().mockResolvedValue({ versionId: 8 });
	const onCancel = vi.fn();
	const view = render(DocxEditorWorkspace, { document, admission, onSave, onCancel });
	return { ...view, onSave, onCancel };
}

const button = (name: string) => screen.getByRole('button', { name });
const field = () => screen.getByRole<HTMLTextAreaElement>('textbox');
const type = (value: string) => fireEvent.input(field(), { target: { value } });
const shortcut = (key: string, shiftKey = false) =>
	fireEvent.keyDown(field(), { key, ctrlKey: true, shiftKey });

describe('DocxEditorWorkspace', () => {
	it('renders named sections, an accessible toolbar, live version state and document counts', () => {
		setup();
		const region = screen.getByRole('region', { name: 'Word document editor' });
		expect(within(region).getByRole('heading', { name: 'Brief.docx' })).toBeVisible();
		expect(screen.getByRole('list', { name: 'Overview' })).toBeVisible();
		expect(screen.getByRole('list', { name: 'Notes' })).toBeVisible();
		expect(button('Project plan')).toHaveAttribute('aria-current', 'true');
		expect(field()).toHaveAccessibleName('Section 1 · Paragraph 1');
		expect(screen.getByRole('combobox', { name: 'Block type' })).toHaveValue('heading');
		const toolbar = screen.getByRole('toolbar', { name: 'Text formatting' });
		expect(within(toolbar).getAllByRole('button', { pressed: false })).toHaveLength(3);
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveTextContent('Version 7 · No unsaved changes');
		expect(screen.getByText('5 words')).toBeVisible();
		expect(screen.getByText('28 characters')).toBeVisible();
		for (const name of ['Save new version', 'Undo', 'Redo']) expect(button(name)).toBeDisabled();
	});

	it('supports arrow navigation, native button activation, Escape and roving format focus', async () => {
		setup();
		button('Project plan').focus();
		await fireEvent.keyDown(button('Project plan'), { key: 'ArrowDown' });
		expect(button('First step')).toHaveFocus();
		await fireEvent.keyDown(button('First step'), { key: 'End' });
		const review = button('Review');
		expect(review).toHaveFocus();
		// jsdom leaves the browser's default button activation to the test.
		expect(await fireEvent.keyDown(review, { key: 'Enter' })).toBe(true);
		await fireEvent.click(review);
		expect(field()).toHaveFocus();
		expect(field()).toHaveValue('Review');
		expect(button('Remove paragraph')).toBeDisabled();
		await fireEvent.keyDown(field(), { key: 'Escape' });
		expect(review).toHaveFocus();
		button('Bold').focus();
		await fireEvent.keyDown(button('Bold'), { key: 'ArrowLeft' });
		const underline = button('Underline');
		expect(underline).toHaveFocus();
		expect(underline).toHaveAttribute('tabindex', '0');
		expect(button('Bold')).toHaveAttribute('tabindex', '-1');
		expect(await fireEvent.keyDown(underline, { key: ' ' })).toBe(true);
		await fireEvent.keyUp(underline, { key: ' ' });
		await fireEvent.click(underline);
		expect(underline).toHaveAttribute('aria-pressed', 'true');
	});

	it('formats only selected text, preserves runs on typing and sends a detached new version', async () => {
		const { onSave } = setup();
		field().setSelectionRange(0, 7);
		await fireEvent.select(field());
		await fireEvent.click(button('Bold'));
		await fireEvent.click(button('Italic'));
		expect(screen.getByText('Project')).toHaveClass('bold', 'italic');
		expect(screen.getByText('plan')).not.toHaveClass('bold');
		await type('Project plans');
		expect(button('Bold')).toHaveAttribute('aria-pressed', 'mixed');
		await fireEvent.change(screen.getByRole('combobox'), { target: { value: 'list' } });
		expect(screen.getByRole('status')).toHaveTextContent('Unsaved changes');
		expect(screen.getByText('29 characters')).toBeVisible();
		await fireEvent.click(button('Save new version'));
		const [request] = onSave.mock.calls[0];
		expect(request).toMatchObject({ nodeId: 42, baseVersionId: 7 });
		expect(request.sections[0].blocks[0]).toEqual({
			kind: 'list', runs: [{ text: 'Project', bold: true, italic: true }, { text: ' plans' }]
		});
		expect(request.sections[1]).not.toBe(documentSource.sections[1]);
		expect(documentSource.sections[0].blocks[0].runs).toEqual([{ text: 'Project plan' }]);
		expect(screen.getByRole('status')).toHaveTextContent('Version 8 · No unsaved changes');
		expect(button('Save new version')).toBeDisabled();
	});

	it('undoes structural changes, redoes via shortcut and drops redo after a new edit', async () => {
		const { onCancel } = setup();
		await fireEvent.click(button('Add paragraph'));
		expect(field()).toHaveValue('');
		await type('New task');
		await fireEvent.click(button('Remove paragraph'));
		expect(field()).toHaveValue('First step');
		expect(button('Save new version')).toBeDisabled();
		expect(await shortcut('z')).toBe(false);
		expect(field()).toHaveValue('New task');
		await shortcut('Z', true);
		expect(field()).toHaveValue('First step');
		await fireEvent.click(button('Undo'));
		await type('Revised task');
		expect(button('Redo')).toBeDisabled();
		await fireEvent.click(button('Close'));
		expect(onCancel).toHaveBeenCalledWith(true);
	});

	it('validates blank drafts, retains failed edits and rejects an unchanged version receipt', async () => {
		const { onSave } = setup({ ...documentSource, sections: [] });
		await type('   ');
		await shortcut('s');
		expect(screen.getByRole('alert')).toHaveTextContent('Enter some document text');
		expect(onSave).not.toHaveBeenCalled();
		await type('Draft');
		expect(screen.queryByRole('alert')).toBeNull();
		onSave.mockRejectedValueOnce(new Error('private details')).mockResolvedValueOnce({ versionId: 7 });
		await shortcut('s');
		expect(screen.getByRole('alert')).toHaveTextContent('Could not confirm');
		expect(screen.queryByText(/private details/)).toBeNull();
		await shortcut('s');
		expect(screen.getByRole('alert')).toHaveTextContent('No new version');
		expect(field()).toHaveValue('Draft');
		expect(button('Save new version')).toBeEnabled();
	});

	it('locks duplicate submissions and tracks the saved snapshot through undo and redo', async () => {
		const { onSave } = setup();
		let finish!: (receipt: { versionId: number }) => void;
		onSave.mockReturnValueOnce(new Promise(resolve => { finish = resolve; }));
		await type('Revision');
		expect(await shortcut('s')).toBe(false);
		expect(screen.getByRole('status')).toHaveTextContent('Saving new version');
		expect(field()).toHaveAttribute('readonly');
		expect(button('Close')).toBeDisabled();
		await shortcut('s');
		expect(onSave).toHaveBeenCalledOnce();
		await act(() => finish({ versionId: 8 }));
		expect(button('Undo')).toBeEnabled();
		await shortcut('z');
		expect(button('Save new version')).toBeEnabled();
		await shortcut('z', true);
		expect(button('Save new version')).toBeDisabled();
		await type('Final');
		onSave.mockResolvedValueOnce({ versionId: 9 });
		await shortcut('s');
		expect(onSave).toHaveBeenLastCalledWith(expect.objectContaining({ baseVersionId: 8 }));
		expect(screen.getByRole('status')).toHaveTextContent('Version 9');
	});

	it('isolates a pending save and history when the parent opens another document', async () => {
		const { rerender, onSave } = setup();
		let finish!: (receipt: { versionId: number }) => void;
		onSave.mockReturnValueOnce(new Promise(resolve => { finish = resolve; }));
		await type('In progress');
		await rerender({ document: { ...documentSource } });
		expect(field()).toHaveValue('In progress');
		await shortcut('s');
		await rerender({ document: { ...documentSource, nodeId: 43, name: 'Summary.docx', versionId: 12 } });
		expect(field()).toHaveValue('Project plan');
		expect(button('Undo')).toBeDisabled();
		await type('Other draft');
		await act(() => finish({ versionId: 8 }));
		expect(screen.getByRole('status')).toHaveTextContent('Version 12 · Unsaved changes');
		expect(field()).toHaveValue('Other draft');
	});

	it('allows reading but blocks every mutation after a downgrade and clears the draft on revocation', async () => {
		const { rerender, onSave } = setup();
		await type('Private draft');
		await rerender({ admission: { mode: 'read-only', reasons: ['Checked out', 'Review required'] } });
		expect(screen.getByRole('alert')).toHaveTextContent(/Read-only.*Checked out.*Review required/);
		expect(field()).toHaveAttribute('readonly');
		expect(screen.getByRole('combobox')).toBeDisabled();
		for (const name of ['Bold', 'Italic', 'Underline', 'Add paragraph', 'Remove paragraph', 'Undo', 'Redo', 'Save new version']) {
			expect(button(name)).toBeDisabled();
		}
		await shortcut('z');
		await shortcut('s');
		expect(onSave).not.toHaveBeenCalled();
		expect(field()).toHaveValue('Private draft');
		await fireEvent.click(button('Review'));
		expect(field()).toHaveValue('Review');
		await rerender({ admission: { mode: 'revoked', reasons: ['Sharing ended'] } });
		expect(screen.getByRole('alert')).toHaveTextContent('Sharing ended');
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(screen.queryByText('Private draft')).toBeNull();
		expect(screen.queryByText('Brief.docx')).toBeNull();
		await rerender({ admission: { mode: 'edit' } });
		expect(field()).toHaveValue('Project plan');
		expect(button('Undo')).toBeDisabled();
	});
});
