import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import DocxPrintPdfDialog, { type DocxOutputOptions, type DocxPageLayout } from './DocxPrintPdfDialog.svelte';

vi.mock('$lib/i18n', () => ({
	t: (key: string) => key === 'common.close' ? 'Close' : key,
	formatNumber: (value: number) => String(value)
}));

type OutputHandler = (options: DocxOutputOptions, signal: AbortSignal) => void | Promise<void>;

function setup(pageCount: number | ((layout: DocxPageLayout) => number) = 12) {
	const onPrint = vi.fn<OutputHandler>();
	const onExportPdf = vi.fn<OutputHandler>();
	const onClose = vi.fn();
	const view = render(DocxPrintPdfDialog, { pageCount, currentPage: 4, onPrint, onExportPdf, onClose });
	return { ...view, onPrint, onExportPdf, onClose };
}

const button = (name: string) => screen.getByRole('button', { name });
const radio = (name: string) => screen.getByRole('radio', { name });
const checkbox = (name: string) => screen.getByRole('checkbox', { name });
const tab = (name: string) => screen.getByRole('tab', { name });

async function choose(name: string, value: string) {
	await fireEvent.change(screen.getByRole('combobox', { name }), { target: { value } });
}

// jsdom omits native button activation after unhandled key events.
async function activate(control: HTMLElement, key: 'Enter' | ' ') {
	expect(control).toBeInstanceOf(HTMLButtonElement);
	control.focus();
	expect(control).toHaveFocus();
	if (!await fireEvent.keyDown(control, { key })) return;
	if (key === ' ' && !await fireEvent.keyUp(control, { key })) return;
	await fireEvent.click(control);
}

describe('DOCX print and PDF export', () => {
	it('opens a named modal and prints a clean copy of all pages by default', async () => {
		const { onPrint, onExportPdf, onClose } = setup();
		const dialog = screen.getByRole('dialog', { name: 'Print or export to PDF' });
		expect(dialog).toHaveAttribute('aria-modal', 'true');
		expect(dialog).toHaveFocus();
		expect(screen.getByRole('tablist', { name: 'Output' })).toBeInTheDocument();
		expect(tab('Print')).toHaveAttribute('aria-selected', 'true');
		expect(radio('All pages')).toBeChecked();
		expect(checkbox('Comments and tracked changes')).not.toBeChecked();
		const summary = screen.getByRole('status');
		expect(summary).toHaveAttribute('aria-live', 'polite');
		expect(summary).toHaveAttribute('aria-atomic', 'true');
		expect(summary).toHaveTextContent('12 of 12 pages selected');
		expect(summary).toHaveTextContent('Clean copy');
		await fireEvent.click(button('Print'));
		expect(onPrint).toHaveBeenCalledOnce();
		expect(onPrint.mock.calls[0][0]).toEqual({
			paperSize: 'A4', orientation: 'portrait', marginPreset: 'normal', pages: 'all',
			includeHeader: true, includeFooter: true, markup: 'cleanCopy'
		});
		expect(onExportPdf).not.toHaveBeenCalled();
		expect(onClose).toHaveBeenCalledOnce();
	});

	it('exports the chosen layout and a sorted union of overlapping custom ranges', async () => {
		const { onPrint, onExportPdf } = setup();
		await fireEvent.click(tab('Export to PDF'));
		await choose('Paper size', 'Legal');
		await choose('Orientation', 'landscape');
		await choose('Margins', 'wide');
		await fireEvent.click(checkbox('Header'));
		await fireEvent.click(checkbox('Footer'));
		await fireEvent.click(checkbox('Comments and tracked changes'));
		await fireEvent.click(radio('Custom'));
		const field = screen.getByRole('textbox', { name: 'Page range' });
		await fireEvent.input(field, { target: { value: ' 9, 2 - 4, 1-3, 4, 10 ' } });
		expect(field).toHaveAttribute('aria-invalid', 'false');
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('6 of 12 pages selected');
		expect(screen.getByRole('status')).toHaveTextContent('Legal · landscape · With markup');
		await fireEvent.click(button('Export to PDF'));
		expect(onExportPdf).toHaveBeenCalledOnce();
		expect(onExportPdf.mock.calls[0][0]).toEqual({
			paperSize: 'Legal', orientation: 'landscape', marginPreset: 'wide',
			pages: [{ start: 1, end: 4 }, { start: 9, end: 10 }],
			includeHeader: false, includeFooter: false, markup: 'withMarkup'
		});
		expect(onPrint).not.toHaveBeenCalled();
	});

	it('links strict range errors to the field and blocks even direct form submissions', async () => {
		const { onPrint } = setup();
		await fireEvent.click(radio('Custom'));
		const field = screen.getByRole('textbox', { name: 'Page range' });
		const form = field.closest('form')!;
		for (const value of [
			'', ' ', '0', '2-0', '13', '1-13', '7-3', '-3', '3-', '1--2', '1-2-3',
			'1,', ',2', '1,,3', '1 2', '1.5', '+2', '1e1', 'x', '9007199254740992'
		]) {
			await fireEvent.input(field, { target: { value } });
			expect(field).toHaveAttribute('aria-invalid', 'true');
			expect(field).toHaveAccessibleDescription(screen.getByRole('alert').textContent!);
			expect(button('Print')).toBeDisabled();
			await fireEvent.submit(form);
		}
		expect(onPrint).not.toHaveBeenCalled();
		await fireEvent.click(radio('All pages'));
		expect(screen.queryByRole('alert')).toBeNull();
		expect(button('Print')).toBeEnabled();
	});

	it('revalidates against layout changes and a moving current page', async () => {
		const { rerender, onPrint } = setup(layout => layout.paperSize === 'Letter' ? 3 : 12);
		await fireEvent.click(radio('Current page (4)'));
		expect(screen.getByRole('status')).toHaveTextContent('1 of 12 pages selected');
		await choose('Paper size', 'Letter');
		expect(screen.getByRole('alert')).toHaveTextContent('current page is unavailable');
		expect(button('Print')).toBeDisabled();
		await rerender({ currentPage: 2 });
		expect(screen.getByRole('status')).toHaveTextContent('1 of 3 pages selected');
		await choose('Margins', 'narrow');
		await fireEvent.click(button('Print'));
		expect(onPrint.mock.calls[0][0]).toMatchObject({
			paperSize: 'Letter', marginPreset: 'narrow', pages: [{ start: 2, end: 2 }]
		});
	});

	it('fails closed without usable pagination and counts large selections without expanding them', async () => {
		const { rerender } = setup(0);
		for (const pageCount of [0, -1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1]) {
			await rerender({ pageCount });
			expect(screen.getByRole('alert')).toHaveTextContent('Page count unavailable');
			expect(button('Print')).toBeDisabled();
		}
		await rerender({ pageCount: 1000000000 });
		await fireEvent.click(radio('Custom'));
		await fireEvent.input(screen.getByRole('textbox'), { target: { value: '1-1000000000, 5' } });
		expect(screen.getByRole('status')).toHaveTextContent('1000000000 of 1000000000 pages selected');
		await rerender({ pageCount: 10 });
		expect(screen.getByRole('alert')).toHaveTextContent('from 1 to 10');
		expect(button('Print')).toBeDisabled();
	});

	it('supports roving tab focus, arrow wrap, Home and End without losing the selection', async () => {
		setup();
		await fireEvent.click(radio('Current page (4)'));
		const print = tab('Print');
		const pdf = tab('Export to PDF');
		print.focus();
		expect(await fireEvent.keyDown(print, { key: 'ArrowLeft', altKey: true })).toBe(true);
		expect(await fireEvent.keyDown(print, { key: 'ArrowRight', isComposing: true })).toBe(true);
		expect(print).toHaveAttribute('aria-selected', 'true');
		await fireEvent.keyDown(print, { key: 'ArrowRight' });
		expect(pdf).toHaveFocus();
		expect(pdf).toHaveAttribute('aria-selected', 'true');
		expect(print).toHaveAttribute('tabindex', '-1');
		expect(pdf).toHaveAttribute('aria-controls', screen.getByRole('tabpanel', { name: 'Export to PDF' }).id);
		await fireEvent.keyDown(pdf, { key: 'ArrowRight' });
		expect(print).toHaveFocus();
		await fireEvent.keyDown(print, { key: 'ArrowLeft' });
		expect(pdf).toHaveFocus();
		await fireEvent.keyDown(pdf, { key: 'Home' });
		expect(print).toHaveFocus();
		await fireEvent.keyDown(print, { key: 'End' });
		expect(pdf).toHaveFocus();
		expect(radio('Current page (4)')).toBeChecked();
	});

	it('activates the PDF tab with Space and submits with Enter', async () => {
		const { onPrint, onExportPdf } = setup(1);
		await activate(tab('Export to PDF'), ' ');
		expect(screen.getByRole('status')).toHaveTextContent('1 of 1 page selected');
		await activate(button('Export to PDF'), 'Enter');
		expect(onExportPdf).toHaveBeenCalledOnce();
		expect(onPrint).not.toHaveBeenCalled();
	});

	it('wraps Tab both ways and returns focus to the opener after Escape', async () => {
		const opener = document.createElement('button');
		document.body.append(opener);
		try {
			opener.focus();
			const { onClose, rerender, onPrint } = setup();
			await fireEvent.keyDown(screen.getByRole('dialog'), { key: 'Tab' });
			const first = button('Close');
			expect(first).toHaveFocus();
			await fireEvent.keyDown(first, { key: 'Tab', shiftKey: true });
			expect(button('Print')).toHaveFocus();
			await fireEvent.keyDown(button('Print'), { key: 'Tab' });
			expect(first).toHaveFocus();
			await fireEvent.keyDown(first, { key: 'Escape' });
			expect(onClose).toHaveBeenCalledOnce();
			expect(onPrint).not.toHaveBeenCalled();
			await rerender({ open: false });
			expect(screen.queryByRole('dialog')).toBeNull();
			expect(opener).toHaveFocus();
		} finally {
			opener.remove();
		}
	});

	it('traps focus on dismissal controls during PDF export and restores the opener on Escape', async () => {
		const opener = document.body.appendChild(document.createElement('button'));
		try {
			opener.focus();
			const { onExportPdf, onPrint, onClose, unmount } = setup();
			const pending = Promise.withResolvers<void>();
			onExportPdf.mockReturnValueOnce(pending.promise);
			await fireEvent.click(tab('Export to PDF'));
			await activate(button('Export to PDF'), 'Enter');
			const signal = onExportPdf.mock.calls[0][1];
			expect(signal.aborted).toBe(false);
			const dialog = screen.getByRole('dialog');
			const close = button('Close');
			const cancel = button('Cancel');
			expect(dialog).toHaveFocus();
			await fireEvent.keyDown(dialog, { key: 'Tab', shiftKey: true });
			expect(cancel).toHaveFocus();
			await fireEvent.keyDown(cancel, { key: 'Tab' });
			expect(close).toHaveFocus();
			await fireEvent.keyDown(close, { key: 'Tab', shiftKey: true });
			expect(cancel).toHaveFocus();
			expect(onClose).not.toHaveBeenCalled();

			await fireEvent.keyDown(cancel, { key: 'Escape' });
			expect(signal.aborted).toBe(true);
			expect(onClose).toHaveBeenCalledOnce();
			unmount();
			expect(opener).toHaveFocus();
			pending.resolve();
			await pending.promise;
			expect(onClose).toHaveBeenCalledOnce();
			expect(onPrint).not.toHaveBeenCalled();
			expect(opener).toHaveFocus();
		} finally {
			opener.remove();
		}
	});

	it('blocks read-only output and clears sensitive choices when access is revoked', async () => {
		const { rerender, onPrint, onExportPdf, onClose } = setup();
		await rerender({ readOnly: true });
		expect(screen.getByRole('alert')).toHaveTextContent('read-only');
		expect(tab('Export to PDF')).toBeDisabled();
		expect(screen.getByLabelText('Paper size')).toBeDisabled();
		expect(checkbox('Header')).toBeDisabled();
		expect(radio('Custom')).toBeDisabled();
		expect(button('Print')).toBeDisabled();
		await fireEvent.submit(radio('Custom').closest('form')!);
		await rerender({ readOnly: false });
		await fireEvent.click(checkbox('Comments and tracked changes'));
		await rerender({ revoked: true });
		expect(screen.getByRole('alert')).toHaveTextContent('revoked');
		expect(screen.queryByRole('status')).toBeNull();
		expect(screen.queryByRole('checkbox')).toBeNull();
		expect(button('Print')).toBeDisabled();
		await fireEvent.click(button('Cancel'));
		expect(onClose).toHaveBeenCalledOnce();
		expect(onPrint).not.toHaveBeenCalled();
		expect(onExportPdf).not.toHaveBeenCalled();
		await rerender({ revoked: false });
		expect(checkbox('Comments and tracked changes')).not.toBeChecked();
	});

	it('locks all output controls and prevents duplicate requests until a failed export can be retried', async () => {
		const { onExportPdf, onClose } = setup();
		const pending = Promise.withResolvers<void>();
		onExportPdf.mockReturnValueOnce(pending.promise);
		await fireEvent.click(tab('Export to PDF'));
		await fireEvent.click(radio('Custom'));
		const range = screen.getByRole('textbox', { name: 'Page range' });
		await fireEvent.input(range, { target: { value: '2-4' } });
		const submit = button('Export to PDF');
		const controls = [
			tab('Print'), tab('Export to PDF'), submit, range,
			...screen.getAllByRole('combobox'), ...screen.getAllByRole('radio'),
			...screen.getAllByRole('checkbox')
		];
		await fireEvent.click(submit);
		for (const control of controls) expect(control).toBeDisabled();
		expect(submit).toHaveAttribute('aria-busy', 'true');
		expect(button('Close')).toBeEnabled();
		expect(button('Cancel')).toBeEnabled();
		expect(screen.getByRole('status')).toHaveTextContent('Exporting PDF');
		await fireEvent.keyDown(tab('Export to PDF'), { key: 'Home' });
		await fireEvent.click(tab('Print'));
		expect(tab('Export to PDF')).toHaveAttribute('aria-selected', 'true');
		await fireEvent.submit(range.closest('form')!);
		expect(onExportPdf).toHaveBeenCalledOnce();
		pending.reject(new Error('private details'));
		expect(await screen.findByRole('alert')).toHaveTextContent(/^Could not export the PDF\. Try again\.$/);
		expect(onClose).not.toHaveBeenCalled();
		for (const control of controls) expect(control).toBeEnabled();
		expect(submit).toHaveAttribute('aria-busy', 'false');
		expect(range).toHaveValue('2-4');
		await fireEvent.click(submit);
		expect(onExportPdf).toHaveBeenCalledTimes(2);
		expect(onExportPdf.mock.calls[1][0].pages).toEqual([{ start: 2, end: 4 }]);
		expect(onClose).toHaveBeenCalledOnce();
	});

	it('keeps markup selected after an export error until the user switches to a clean copy', async () => {
		const { onExportPdf, onClose } = setup();
		onExportPdf.mockRejectedValueOnce(new Error()).mockRejectedValueOnce(new Error());
		await fireEvent.click(tab('Export to PDF'));
		const markup = checkbox('Comments and tracked changes');
		const submit = button('Export to PDF');
		await fireEvent.click(markup);
		for (let attempt = 1; attempt <= 2; attempt++) {
			await fireEvent.click(submit);
			expect(onExportPdf).toHaveBeenCalledTimes(attempt);
			expect(onExportPdf.mock.calls[attempt - 1][0].markup).toBe('withMarkup');
			expect(await screen.findByRole('alert')).toHaveTextContent('Could not export the PDF');
			expect(markup).toBeChecked();
			expect(screen.getByRole('status')).toHaveTextContent('With markup');
			expect(onClose).not.toHaveBeenCalled();
		}
		await fireEvent.click(markup);
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('Clean copy');
		await fireEvent.click(submit);
		expect(onExportPdf).toHaveBeenCalledTimes(3);
		expect(onExportPdf.mock.calls[2][0].markup).toBe('cleanCopy');
		expect(onClose).toHaveBeenCalledOnce();
	});

	it('aborts pending output on revocation and ignores late completion', async () => {
		const { onPrint, onClose, rerender } = setup();
		let finish!: () => void;
		onPrint.mockReturnValueOnce(new Promise<void>(resolve => { finish = resolve; }));
		await fireEvent.click(button('Print'));
		const signal = onPrint.mock.calls[0][1];
		expect(signal.aborted).toBe(false);
		await rerender({ revoked: true });
		expect(signal.aborted).toBe(true);
		finish();
		await rerender({ revoked: false });
		expect(button('Print')).toBeEnabled();
		expect(onClose).not.toHaveBeenCalled();
	});
});
