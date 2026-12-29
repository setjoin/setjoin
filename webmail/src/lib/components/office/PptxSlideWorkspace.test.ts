import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import type { PptxSlide, SavePptxVersion } from '$lib/office/pptxEditorStore.svelte';
import PptxSlideWorkspace from './PptxSlideWorkspace.svelte';

// Keep the real controls without loading unrelated app stores through the UI barrel.
vi.mock('$lib/components/ui', async () => ({
	Badge: (await import('$lib/components/ui/Badge.svelte')).default,
	Button: (await import('$lib/components/ui/Button.svelte')).default,
	IconButton: (await import('$lib/components/ui/IconButton.svelte')).default
}));

const initialSlides: readonly PptxSlide[] = [
	{ id: 'slide-1', title: 'Roadmap', section: 'Overview', layout: 'Cover', elements: ['Spring release'], notes: 'Welcome' },
	{ id: 'goals', title: 'Goals', section: 'Overview', layout: 'Two columns', elements: ['Speed', 'Quality'] },
	{ id: 'close', title: 'Next steps', section: 'Decisions', layout: 'Closing', elements: ['Vote'] }
];

const button = (name: string) => screen.getByRole('button', { name });
const selected = () => screen.getByRole('tab', { selected: true });
const notes = () => screen.getByRole('textbox', { name: 'Speaker notes' });
const title = () => screen.getByRole('textbox', { name: 'Slide title' });
const panel = () => within(screen.getByRole('tabpanel'));
const typeIn = (field: HTMLElement, value: string) => fireEvent.input(field, { target: { value } });

// jsdom does not synthesize the native click after Enter or Space.
async function activate(control: HTMLElement, key: 'Enter' | ' ') {
	expect(control).toBeInstanceOf(HTMLButtonElement);
	control.focus();
	if (!await fireEvent.keyDown(control, { key })) return;
	if (key === ' ' && !await fireEvent.keyUp(control, { key })) return;
	await fireEvent.click(control);
}

describe('PPTX slide workspace', () => {
	it('groups thumbnails, links the selected tab to its preview and navigates by keyboard', async () => {
		render(PptxSlideWorkspace, { initialSlides, title: 'Planning' });
		expect(screen.getByRole('heading', { name: 'Planning' })).toBeInTheDocument();
		const rail = screen.getByRole('tablist', { name: 'Slides' });
		expect(rail).toHaveAttribute('aria-orientation', 'vertical');
		expect(within(rail).getAllByText('Overview')).toHaveLength(1);
		expect(within(rail).getByText('Decisions')).toBeInTheDocument();
		expect(selected()).toHaveAttribute('aria-controls', screen.getByRole('tabpanel').id);
		expect(screen.getByRole('tabpanel')).toHaveAttribute('aria-labelledby', selected().id);
		expect(screen.getByRole('status')).toHaveAttribute('aria-live', 'polite');
		expect(notes()).toHaveValue('Welcome');
		expect(button('Move slide up')).toBeDisabled();
		await fireEvent.keyDown(selected(), { key: 'ArrowDown' });
		expect(selected()).toHaveFocus();
		expect(selected()).toHaveAccessibleName('Slide 2, Goals, Overview');
		expect(panel().getByRole('heading')).toHaveTextContent('Goals');
		expect(panel().getByText('Speed')).toBeInTheDocument();
		expect(panel().getByText('Two columns')).toBeInTheDocument();
		expect(notes()).toHaveValue('');
		await fireEvent.keyDown(selected(), { key: 'End' });
		expect(button('Move slide down')).toBeDisabled();
		await fireEvent.keyDown(selected(), { key: 'Home' });
		expect(selected()).toHaveAttribute('tabindex', '0');
		await activate(screen.getAllByRole('tab')[2], ' ');
		expect(title()).toHaveValue('Next steps');
		expect(screen.getByRole('status')).toHaveTextContent('No unsaved changes');
	});

	it('adds, copies, reorders and deletes slides while keeping selection and unique ids', async () => {
		const onSave = vi.fn<SavePptxVersion>();
		render(PptxSlideWorkspace, { initialSlides, onSave });
		await activate(button('Add slide'), 'Enter');
		expect(selected()).toHaveFocus();
		expect(selected()).toHaveAccessibleName('Slide 2, New slide, Overview');
		await typeIn(title(), 'Scope');
		await typeIn(notes(), 'Limit to beta');
		await fireEvent.click(button('Duplicate'));
		expect(selected()).toHaveAccessibleName('Slide 3, Scope, Overview');
		expect(notes()).toHaveValue('Limit to beta');
		await typeIn(title(), 'Risks');
		await fireEvent.click(button('Move slide up'));
		expect(selected()).toHaveAccessibleName('Slide 2, Risks, Overview');
		await fireEvent.click(button('Move slide down'));
		expect(selected()).toHaveAccessibleName('Slide 3, Risks, Overview');
		await fireEvent.click(button('Delete slide'));
		expect(selected()).toHaveAccessibleName('Slide 3, Goals, Overview');
		await fireEvent.click(button('Undo'));
		await fireEvent.click(button('Save new version'));
		const [saved] = onSave.mock.calls[0];
		expect(saved.map(s => s.title)).toEqual(['Roadmap', 'Scope', 'Risks', 'Goals', 'Next steps']);
		expect(new Set(saved.map(s => s.id)).size).toBe(5);
		expect(initialSlides).toHaveLength(3);
	});

	it('supports rail shortcuts and keeps the last slide when deleting', async () => {
		render(PptxSlideWorkspace, { initialSlides: [] });
		expect(button('Start slideshow')).toBeDisabled();
		await fireEvent.click(button('Add slide'));
		expect(button('Delete slide')).toBeDisabled();
		await fireEvent.keyDown(selected(), { key: 'Delete' });
		expect(screen.getAllByRole('tab')).toHaveLength(1);
		await fireEvent.keyDown(selected(), { key: 'Insert' });
		await typeIn(title(), 'Second');
		await fireEvent.keyDown(selected(), { key: 'ArrowUp', altKey: true });
		expect(selected()).toHaveAccessibleName('Slide 1, Second');
		await fireEvent.keyDown(selected(), { key: 'd', ctrlKey: true });
		expect(screen.getAllByRole('tab')).toHaveLength(3);
		await fireEvent.keyDown(selected(), { key: 'Delete' });
		expect(selected()).toHaveFocus();
		expect(screen.getAllByRole('tab')).toHaveLength(2);
		await fireEvent.keyDown(selected(), { key: 'z', ctrlKey: true });
		expect(screen.getAllByRole('tab')).toHaveLength(3);
		await fireEvent.keyDown(selected(), { key: 'y', ctrlKey: true });
		expect(screen.getAllByRole('tab')).toHaveLength(2);
		await fireEvent.keyDown(selected(), { key: 'z', ctrlKey: true });
		expect(screen.getAllByRole('tab')).toHaveLength(3);
		await fireEvent.keyDown(selected(), { key: 'Z', ctrlKey: true, shiftKey: true });
		expect(screen.getAllByRole('tab')).toHaveLength(2);
	});

	it('leaves modified keys outside the rail and slideshow shortcuts to the browser', async () => {
		render(PptxSlideWorkspace, { initialSlides });
		const first = selected();
		first.focus();
		for (const key of ['End', 'Insert', 'Delete']) {
			expect(await fireEvent.keyDown(first, { key, altKey: true })).toBe(true);
			expect(await fireEvent.keyDown(first, { key, shiftKey: true })).toBe(true);
		}
		expect(await fireEvent.keyDown(first, { key: 'D', ctrlKey: true, shiftKey: true })).toBe(true);
		expect(await fireEvent.keyDown(first, { key: 'ArrowDown', altKey: true, shiftKey: true })).toBe(true);
		expect(selected()).toBe(first);
		expect(button('Undo')).toBeDisabled();

		await activate(button('Start slideshow'), 'Enter');
		const dialog = screen.getByRole('dialog');
		for (const modifier of ['altKey', 'ctrlKey', 'metaKey', 'shiftKey']) {
			expect(await fireEvent.keyDown(dialog, { key: 'ArrowRight', [modifier]: true })).toBe(true);
		}
		expect(within(dialog).getByRole('heading')).toHaveTextContent('Roadmap');
	});

	it('undoes one notes session, tracks the saved version and discards redo on a new edit', async () => {
		const onSave = vi.fn<SavePptxVersion>();
		render(PptxSlideWorkspace, { initialSlides, onSave });
		expect(button('Save new version')).toBeDisabled();
		await typeIn(notes(), 'New');
		await typeIn(notes(), 'New greeting');
		expect(screen.getByRole('status')).toHaveTextContent('Unsaved changes');
		await fireEvent.click(button('Undo'));
		expect(notes()).toHaveValue('Welcome');
		expect(button('Save new version')).toBeDisabled();
		await fireEvent.click(button('Redo'));
		await fireEvent.click(button('Save new version'));
		expect(onSave.mock.calls[0][0][0].notes).toBe('New greeting');
		expect(initialSlides[0].notes).toBe('Welcome');
		expect(button('Save new version')).toBeDisabled();
		await fireEvent.click(button('Undo'));
		expect(button('Save new version')).toBeEnabled();
		await typeIn(notes(), 'New greeting');
		expect(button('Redo')).toBeDisabled();
		expect(button('Save new version')).toBeDisabled();
	});

	it('blocks duplicate saves and preserves edits after a rejected save', async () => {
		let rejectSave!: () => void;
		const pending = new Promise<void>((_, reject) => { rejectSave = () => reject(new Error('private detail')); });
		const onSave = vi.fn<SavePptxVersion>().mockReturnValueOnce(pending);
		render(PptxSlideWorkspace, { initialSlides, onSave });
		await typeIn(notes(), 'Keep me');
		const save = button('Save new version');
		await fireEvent.click(save);
		expect(save).toBeDisabled();
		expect(notes()).toHaveAttribute('readonly');
		await fireEvent.click(save);
		expect(onSave).toHaveBeenCalledOnce();
		rejectSave();
		const error = await screen.findByRole('alert');
		expect(error).toHaveTextContent('Could not save');
		expect(error).not.toHaveTextContent('private detail');
		expect(save).toHaveAttribute('aria-describedby', error.id);
		expect(notes()).toHaveValue('Keep me');
		await fireEvent.click(save);
		await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('No unsaved changes'));
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it.each(['slide-1', '  '])('rejects duplicate or blank slide id "%s" before rendering tabs', id => {
		render(PptxSlideWorkspace, { initialSlides: [...initialSlides, { ...initialSlides[1], id }] });
		expect(screen.getByRole('alert')).toHaveTextContent('unique, non-empty ID');
		expect(screen.queryByRole('tab')).toBeNull();
	});

	it('locks edits and shortcuts on permission change while allowing bounded zoom and selection', async () => {
		const onSave = vi.fn<SavePptxVersion>();
		const { rerender } = render(PptxSlideWorkspace, { initialSlides, onSave });
		await typeIn(notes(), 'Draft');
		await rerender({ readOnly: true });
		expect(screen.getByText(/Read-only/)).toBeInTheDocument();
		expect(title()).toHaveAttribute('readonly');
		expect(notes()).toHaveAttribute('readonly');
		for (const name of ['Add slide', 'Duplicate', 'Move slide down', 'Delete slide', 'Undo', 'Save new version']) {
			expect(button(name)).toBeDisabled();
		}
		await fireEvent.keyDown(selected(), { key: 'Delete' });
		await fireEvent.keyDown(selected(), { key: 'Insert' });
		await fireEvent.keyDown(selected(), { key: 'ArrowDown' });
		expect(screen.getAllByRole('tab')).toHaveLength(3);
		expect(title()).toHaveValue('Goals');
		for (let i = 0; i < 3; i++) await fireEvent.click(button('Zoom out'));
		expect(button('Zoom out')).toBeDisabled();
		expect(panel().getByText('50%')).toBeInTheDocument();
		for (let i = 0; i < 7; i++) await fireEvent.click(button('Zoom in'));
		expect(button('Zoom in')).toBeDisabled();
		expect(panel().getByRole('article')).toHaveStyle({ width: '200%' });
		await rerender({ readOnly: false });
		await fireEvent.keyDown(selected(), { key: 'Home' });
		expect(notes()).toHaveValue('Draft');
		expect(onSave).not.toHaveBeenCalled();
	});

	it.each(['Escape', 'End slideshow'])('traps focus, hides notes and restores focus on %s', async exit => {
		// Simulate inert blurring the trigger before the dialog's focus trap mounts.
		const onStartSlideshow = vi.fn(() => start.blur());
		render(PptxSlideWorkspace, { initialSlides, readOnly: true, onStartSlideshow });
		const start = button('Start slideshow');
		await activate(start, 'Enter');
		expect(onStartSlideshow).toHaveBeenCalledWith('slide-1');
		const dialog = screen.getByRole('dialog', { name: 'Slideshow' });
		expect(dialog).toHaveAttribute('aria-modal', 'true');
		expect(dialog).toHaveFocus();
		expect(within(dialog).queryByText('Welcome')).toBeNull();
		await fireEvent.keyDown(dialog, { key: ' ' });
		expect(within(dialog).getByRole('heading')).toHaveTextContent('Goals');
		await fireEvent.keyDown(dialog, { key: 'ArrowRight' });
		expect(within(dialog).getByRole('heading')).toHaveTextContent('Next steps');
		await fireEvent.keyDown(dialog, { key: 'Tab', shiftKey: true });
		expect(button('End slideshow')).toHaveFocus();
		if (exit === 'Escape') await fireEvent.keyDown(button('End slideshow'), { key: 'Escape' });
		else await activate(button('End slideshow'), 'Enter');
		expect(dialog).not.toBeInTheDocument();
		expect(start).toHaveFocus();
	});

	it('closes the show when a new version arrives and ignores a late save result', async () => {
		let finish!: () => void;
		const onSave = () => new Promise<void>(resolve => { finish = resolve; });
		const { rerender } = render(PptxSlideWorkspace, { initialSlides, onSave });
		await typeIn(notes(), 'Old draft');
		await fireEvent.click(button('Save new version'));
		await fireEvent.click(button('Start slideshow'));
		await rerender({ initialSlides: [initialSlides[2]] });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(title()).toHaveValue('Next steps');
		await typeIn(notes(), 'Current draft');
		finish();
		await waitFor(() => expect(button('Save new version')).toBeEnabled());
		expect(notes()).toHaveValue('Current draft');
	});

	it('removes slides and the open show immediately on revocation and drops local history', async () => {
		const { rerender } = render(PptxSlideWorkspace, { initialSlides, title: 'Confidential' });
		await typeIn(notes(), 'Local notes');
		await fireEvent.click(button('Start slideshow'));
		await rerender({ revoked: true });
		expect(screen.getByRole('alert')).toHaveTextContent('revoked');
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.queryByText('Confidential')).toBeNull();
		expect(screen.queryByText('Roadmap')).toBeNull();
		expect(screen.queryByRole('textbox')).toBeNull();
		await rerender({ revoked: false });
		expect(notes()).toHaveValue('Welcome');
		expect(button('Undo')).toBeDisabled();
		expect(screen.queryByRole('dialog')).toBeNull();
	});
});
