import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import type { ComponentProps } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import DocEditEntryA11y from './DocEditEntryA11y.svelte';
import { docEditA11yModel, docEditKey, type DocEditEntry } from './docEditA11yModel';

const entry: DocEditEntry = {
	app: 'WordSet', title: 'Outline.docx', baseVersionId: 17, admission: 'SafeEditable'
};

function setup(overrides: Partial<DocEditEntry> = {}) {
	const onAction = vi.fn();
	const props: ComponentProps<typeof DocEditEntryA11y> = {
		featureEnabled: true, entry: { ...entry, ...overrides }, locale: 'en', onAction
	};
	return { ...render(DocEditEntryA11y, { props }), onAction };
}

const button = (name: RegExp) => screen.getByRole('button', { name });
const tabStops = () => screen.getAllByRole('button').filter(item => item.tabIndex === 0);

afterEach(cleanup);

describe('docEditA11yModel', () => {
	it('requires explicit enablement, admission, a name and a positive DriveSet version', () => {
		expect(docEditA11yModel(entry)).toBeNull();
		expect(docEditA11yModel(entry, false)).toBeNull();
		expect(docEditA11yModel(null, true)).toBeNull();
		expect(docEditA11yModel({ ...entry, admission: 'Rejected' }, true)).toBeNull();
		expect(docEditA11yModel({ ...entry, title: '  ' }, true)).toBeNull();
		for (const baseVersionId of [0, -1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1]) {
			expect(docEditA11yModel({ ...entry, baseVersionId }, true)).toBeNull();
		}
	});

	it('withholds controls for unrecognized document or handoff data', () => {
		for (const invalid of [
			{ app: 'unknown' }, { admission: 'unknown' }, { title: null },
			{ handoff: 'unknown' }, { handoff: 'toString' }, { handoff: ['complete'] }, { offlineDraft: 0 }
		]) {
			const input: unknown = { ...entry, ...invalid };
			expect(docEditA11yModel(input as DocEditEntry, true)).toBeNull();
		}
	});

	it('keeps the read-only lock through every handoff state, including retry', () => {
		for (const handoff of ['idle', 'pending', 'complete', 'failed'] as const) {
			const input = Object.freeze({ ...entry, admission: 'ReadOnly' as const, offlineDraft: true, handoff });
			const model = docEditA11yModel(input, true);
			expect(model?.actions.filter(item => !item.disabled).map(item => item.id)).toEqual(['view']);
			expect(model?.status).toContain('Read-only. Editing is locked.');
			expect(model?.status).toContain('Offline draft.');
		}
	});

	it('respects prior key handling and leaves unrelated shortcuts alone', () => {
		const event = new KeyboardEvent('keydown', { key: 'Enter', cancelable: true });
		event.preventDefault();
		expect(docEditKey(event)).toBeNull();
		for (const key of ['Tab', 'Escape', 'a']) {
			expect(docEditKey(new KeyboardEvent('keydown', { key }))).toBeNull();
		}
	});
});

describe('DocEditEntryA11y', () => {
	it('renders nothing by default and withdraws document details when disabled or revoked', async () => {
		const onAction = vi.fn();
		const { container, rerender } = render(DocEditEntryA11y, { entry, onAction });
		expect(container.textContent).toBe('');
		expect(screen.queryByRole('toolbar')).toBeNull();
		await rerender({ featureEnabled: true });
		expect(screen.getByRole('region')).toHaveTextContent(entry.title);
		await rerender({ entry: { ...entry, admission: 'Rejected' } });
		expect(container.textContent).toBe('');
		await rerender({ entry });
		expect(screen.getByRole('toolbar')).toBeVisible();
		await rerender({ featureEnabled: false });
		expect(screen.queryByRole('status')).toBeNull();
		expect(container.textContent).toBe('');
		expect(onAction).not.toHaveBeenCalled();
	});

	it.each([
		['WordSet', 'Outline.docx'], ['GridSet', 'Budget.xlsx'],
		['SlideSet', 'Results.pptx'], ['PdfSet', 'Report.pdf']
	] as const)('names the file, actions and version for %s', (app, title) => {
		setup({ app, title });
		const name = `${app} · ${title}`;
		expect(screen.getByRole('region', { name })).toBeVisible();
		expect(screen.getByRole('heading', { name, level: 2 })).toBeVisible();
		const toolbar = screen.getByRole('toolbar', { name: 'Document actions · ' + name });
		for (const label of ['View', 'Edit', 'Send version to DriveSet']) {
			const control = within(toolbar).getByRole('button', { name: label + ' · ' + name });
			expect(control).toHaveTextContent(label);
			expect(control).toHaveAccessibleDescription('Editable. DriveSet version 17.');
		}
	});

	it('moves a single tab stop with arrows, Home and End without activating an action', async () => {
		const { onAction } = setup();
		const view = button(/^View/);
		const edit = button(/^Edit/);
		const send = button(/^Send/);
		view.focus();
		expect(tabStops()).toEqual([view]);
		for (const [from, key, to] of [
			[view, 'ArrowLeft', send], [send, 'ArrowRight', view],
			[view, 'ArrowDown', edit], [edit, 'ArrowUp', view],
			[view, 'End', send], [send, 'Home', view]
		] as const) {
			expect(await fireEvent.keyDown(from, { key })).toBe(false);
			expect(to).toHaveFocus();
			expect(tabStops()).toEqual([to]);
		}
		expect(await fireEvent.keyDown(view, { key: 'Tab' })).toBe(true);
		expect(onAction).not.toHaveBeenCalled();
	});

	it('leaves IME composition and modified navigation untouched', async () => {
		const { onAction } = setup();
		const view = button(/^View/);
		view.focus();
		for (const key of ['Enter', ' ', 'ArrowRight', 'ArrowDown', 'ArrowLeft', 'ArrowUp', 'End']) {
			expect(await fireEvent.keyDown(view, { key, isComposing: true })).toBe(true);
		}
		for (const modifier of ['altKey', 'ctrlKey', 'metaKey', 'shiftKey']) {
			expect(await fireEvent.keyDown(view, { key: 'ArrowRight', [modifier]: true })).toBe(true);
		}
		expect(view).toHaveFocus();
		expect(onAction).not.toHaveBeenCalled();
	});

	it('keeps toolbar keys out of parent keyboard handlers and lets Tab bubble', async () => {
		setup();
		const parent = vi.fn();
		window.addEventListener('keydown', parent);
		try {
			const view = button(/^View/);
			await fireEvent.keyDown(view, { key: 'Enter' });
			await fireEvent.keyDown(view, { key: 'ArrowRight' });
			expect(parent).not.toHaveBeenCalled();
			await fireEvent.keyDown(button(/^Edit/), { key: 'Tab' });
			expect(parent).toHaveBeenCalledOnce();
		} finally {
			window.removeEventListener('keydown', parent);
		}
	});

	it('consumes Enter and Space once and passes the latest pin to keyboard and click requests', async () => {
		const { onAction, rerender } = setup();
		const edit = button(/^Edit/);
		edit.focus();
		expect(await fireEvent.keyDown(edit, { key: 'Enter' })).toBe(false);
		expect(await fireEvent.keyDown(edit, { key: 'Enter', repeat: true })).toBe(false);
		await rerender({ entry: { ...entry, baseVersionId: 23 } });
		expect(await fireEvent.keyDown(edit, { key: ' ' })).toBe(false);
		await fireEvent.keyUp(edit, { key: ' ' });
		await fireEvent.click(button(/^View/));
		expect(onAction.mock.calls).toEqual([['edit', 17], ['edit', 23], ['view', 23]]);
	});

	it('announces a downgrade without losing focus and blocks both paths until access returns', async () => {
		const { onAction, rerender } = setup();
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		const edit = button(/^Edit/);
		const view = button(/^View/);
		edit.focus();
		await rerender({ entry: { ...entry, admission: 'ReadOnly' } });
		expect(edit).toHaveFocus();
		expect(status).toHaveTextContent('Read-only. Editing is locked.');
		expect(tabStops()).toEqual([view]);
		for (const control of [edit, button(/^Send/)]) {
			expect(control).toHaveAttribute('aria-disabled', 'true');
			expect(control).toHaveAccessibleDescription(/Editing is locked/);
			await fireEvent.keyDown(control, { key: 'Enter' });
			await fireEvent.keyDown(control, { key: ' ' });
			await fireEvent.click(control);
		}
		expect(onAction).not.toHaveBeenCalled();
		await fireEvent.keyDown(edit, { key: 'ArrowRight' });
		expect(view).toHaveFocus();
		await fireEvent.keyDown(view, { key: 'Enter' });
		await rerender({ entry });
		expect(status).not.toHaveTextContent('locked');
		await fireEvent.click(edit);
		expect(onAction.mock.calls).toEqual([['view', 17], ['edit', 17]]);
	});

	it('warns about local changes and skips sending while an editable draft is offline', async () => {
		const { onAction, rerender } = setup();
		const status = screen.getByRole('status');
		await rerender({ entry: { ...entry, offlineDraft: true } });
		expect(status).toHaveTextContent('Offline draft. Changes haven’t synced to DriveSet.');
		const send = button(/^Send/);
		expect(send).toHaveAttribute('aria-disabled', 'true');
		await fireEvent.click(send);
		const edit = button(/^Edit/);
		await fireEvent.keyDown(edit, { key: ' ' });
		await fireEvent.keyDown(edit, { key: 'ArrowRight' });
		expect(button(/^View/)).toHaveFocus();
		await rerender({ entry });
		expect(status).not.toHaveTextContent('Offline draft');
		await fireEvent.click(send);
		expect(onAction.mock.calls).toEqual([['edit', 17], ['handoff', 17]]);
	});

	it('announces only host-reported progress, links failures to retry and prevents resending', async () => {
		const { onAction, rerender } = setup();
		const status = screen.getByRole('status');
		const send = button(/^Send/);
		send.focus();
		await fireEvent.keyDown(send, { key: 'Enter' });
		expect(status).toHaveTextContent('DriveSet version 17.');
		await rerender({ entry: { ...entry, handoff: 'pending' } });
		expect(status).toHaveTextContent('Sending version 17 to DriveSet.');
		await fireEvent.click(send);
		expect(onAction).toHaveBeenCalledOnce();
		await rerender({ entry: { ...entry, handoff: 'failed' } });
		expect(screen.getByRole('alert')).toHaveAttribute('aria-live', 'assertive');
		expect(send).toHaveAccessibleDescription(/Couldn’t send version 17 to DriveSet/);
		expect(send).toHaveFocus();
		await fireEvent.keyDown(send, { key: ' ' });
		await rerender({ entry: { ...entry, handoff: 'complete' } });
		expect(screen.queryByRole('alert')).toBeNull();
		expect(status).toHaveTextContent('Version 17 sent to DriveSet.');
		expect(send).toHaveAttribute('aria-disabled', 'true');
		await fireEvent.click(send);
		expect(onAction.mock.calls).toEqual([['handoff', 17], ['handoff', 17]]);
	});

	it('isolates localized descriptions and keyboard focus between panels', async () => {
		const props = { featureEnabled: true, entry, onAction: vi.fn() };
		render(DocEditEntryA11y, { ...props, locale: 'zh' });
		render(DocEditEntryA11y, { ...props, locale: 'de', entry: { ...entry, admission: 'ReadOnly' } });
		const zh = button(/^查看/);
		const de = button(/^Ansehen/);
		expect(zh.getAttribute('aria-describedby')).not.toEqual(de.getAttribute('aria-describedby'));
		expect(zh).toHaveAccessibleDescription(/可编辑。 DriveSet 版本 17。/);
		expect(de).toHaveAccessibleDescription(/Schreibgeschützt/);
		de.focus();
		await fireEvent.keyDown(de, { key: 'ArrowRight' });
		expect(de).toHaveFocus();
	});
});
