import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import { tick, type ComponentProps } from 'svelte';
import XlsxPrintExportDialog, { type XlsxPrintOptions } from './XlsxPrintExportDialog.svelte';

type Props = ComponentProps<typeof XlsxPrintExportDialog>;

function show(props: Partial<Omit<Props, 'onExport' | 'onCancel'>> = {}) {
	const onExport = vi.fn<(options: XlsxPrintOptions) => void | Promise<void>>();
	const onCancel = vi.fn();
	const { rerender } = render(XlsxPrintExportDialog, {
		activeSheet: 'Revenue', formulaErrors: [], ...props, onExport, onCancel
	});
	return {
		onExport, onCancel, rerender,
		form: screen.getByRole('form', { name: 'Print settings' }),
		submit: screen.getByRole('button', { name: 'Export PDF' })
	};
}

const tab = (name: string) => screen.getByRole('tab', { name });
const acknowledge = () => screen.getByRole('checkbox', { name: 'Export despite formula errors' });
const input = (field: HTMLElement, value: string) => fireEvent.input(field, { target: { value } });

// jsdom dispatches key events without the browser's native button activation.
async function activate(button: HTMLElement, key: 'Enter' | ' ') {
	expect(button).toBeInstanceOf(HTMLButtonElement);
	button.focus();
	if (!await fireEvent.keyDown(button, { key })) return;
	if (key === ' ' && !await fireEvent.keyUp(button, { key })) return;
	await fireEvent.click(button);
}

describe('XLSX print area and PDF export', () => {
	it('opens a named modal with active sheet defaults and submits from the footer', async () => {
		const { submit, onExport, onCancel } = show();
		const dialog = screen.getByRole('dialog', { name: 'Print area and PDF export' });
		expect(dialog).toHaveAttribute('aria-modal', 'true');
		expect(dialog).toHaveFocus();
		expect(screen.getByRole('tablist', { name: 'Print scope' })).toBeInTheDocument();
		const panel = screen.getByRole('tabpanel', { name: 'Active sheet' });
		expect(tab('Active sheet')).toHaveAttribute('aria-controls', panel.id);
		expect(panel).toHaveTextContent('Revenue');
		expect(screen.getByRole('status')).toHaveAttribute('aria-live', 'polite');
		expect(screen.getByRole('status')).toHaveTextContent('Ready to export');
		await activate(submit, 'Enter');
		expect(onExport).toHaveBeenCalledExactlyOnceWith({
			scope: 'active-sheet', activeSheet: 'Revenue', printArea: null, repeatHeaderRows: null,
			scaling: 'actual', orientation: 'portrait', gridlines: false, headings: false,
			formulaErrorsAcknowledged: false
		});
		expect(onCancel).not.toHaveBeenCalled();
		expect(screen.queryByRole('dialog')).toBeNull();
	});

	it('cycles focus, navigates scope tabs and restores the opener on Escape', async () => {
		const opener = document.body.appendChild(document.createElement('button'));
		try {
			opener.focus();
			const { onExport, onCancel, submit } = show();
			await fireEvent.keyDown(screen.getByRole('dialog'), { key: 'Tab', shiftKey: true });
			expect(submit).toHaveFocus();
			await fireEvent.keyDown(submit, { key: 'Tab' });
			expect(screen.getByRole('button', { name: 'Close' })).toHaveFocus();
			tab('Active sheet').focus();
			expect(await fireEvent.keyDown(tab('Active sheet'), { key: 'ArrowLeft', altKey: true })).toBe(true);
			expect(await fireEvent.keyDown(tab('Active sheet'), { key: 'ArrowRight', isComposing: true })).toBe(true);
			expect(tab('Active sheet')).toHaveAttribute('aria-selected', 'true');
			await fireEvent.keyDown(tab('Active sheet'), { key: 'ArrowLeft' });
			expect(tab('Custom print area')).toHaveFocus();
			expect(tab('Custom print area')).toHaveAttribute('aria-selected', 'true');
			expect(tab('Active sheet')).toHaveAttribute('tabindex', '-1');
			await fireEvent.keyDown(tab('Custom print area'), { key: 'ArrowRight' });
			expect(tab('Active sheet')).toHaveFocus();
			await fireEvent.keyDown(tab('Active sheet'), { key: 'End' });
			expect(tab('Custom print area')).toHaveFocus();
			await fireEvent.keyDown(tab('Custom print area'), { key: 'Home' });
			expect(tab('Active sheet')).toHaveFocus();
			await activate(tab('Entire workbook'), ' ');
			expect(screen.getByRole('tabpanel', { name: 'Entire workbook' })).toBeInTheDocument();
			await fireEvent.keyDown(tab('Entire workbook'), { key: 'Escape' });
			expect(onCancel).toHaveBeenCalledOnce();
			expect(onExport).not.toHaveBeenCalled();
			expect(screen.queryByRole('dialog')).toBeNull();
			expect(opener).toHaveFocus();
		} finally {
			opener.remove();
		}
	});

	it('exports the workbook with layout changes and excludes the inactive custom range', async () => {
		const { submit, onExport } = show();
		await fireEvent.click(tab('Custom print area'));
		await input(screen.getByRole('textbox', { name: /Print area/ }), 'D5');
		expect(submit).toBeEnabled();
		await fireEvent.click(tab('Entire workbook'));
		await fireEvent.change(screen.getByLabelText('Scaling'), { target: { value: 'fit-sheet' } });
		await fireEvent.change(screen.getByLabelText('Orientation'), { target: { value: 'landscape' } });
		await fireEvent.click(screen.getByLabelText('Gridlines'));
		await fireEvent.click(screen.getByLabelText('Row and column headings'));
		await input(screen.getByLabelText('Repeat header rows'), '$1:$3');
		await fireEvent.click(submit);
		expect(onExport).toHaveBeenCalledWith(expect.objectContaining({
			scope: 'workbook', printArea: null, scaling: 'fit-sheet', orientation: 'landscape',
			gridlines: true, headings: true, repeatHeaderRows: '1:3'
		}));
	});

	it.each(['blur', 'submit'])('defers the empty custom area error until %s', async trigger => {
		const { form, submit, onExport } = show();
		await fireEvent.click(tab('Custom print area'));
		const area = screen.getByLabelText('Print area on Revenue');
		expect(area).not.toHaveAttribute('aria-invalid', 'true');
		expect(submit).toBeDisabled();
		if (trigger === 'blur') await fireEvent.blur(area);
		else await fireEvent.submit(form);
		expect(area).toHaveAttribute('aria-invalid', 'true');
		expect(area).toHaveAccessibleDescription(/ordered range/);
		expect(onExport).not.toHaveBeenCalled();
	});

	it('checks both axes and Excel limits and submits a normalized A1 range', async () => {
		const { submit, form, onExport } = show();
		await fireEvent.click(tab('Custom print area'));
		const area = screen.getByLabelText('Print area on Revenue');
		expect(submit).toBeDisabled();
		for (const value of ['A0', '1A', 'A01', 'XFE1', 'A1048577', 'A1:', 'A1:B2:C3', 'D1:A2',
			'B8:C7', 'Sheet2!A2', 'A1,C5', '=A1', 'A1:B2 extra']) {
			await input(area, value);
			expect(area, value).toHaveAttribute('aria-invalid', 'true');
			expect(area).toHaveAccessibleDescription(/ordered range/);
			expect(submit).toBeDisabled();
		}
		await fireEvent.submit(form);
		expect(onExport).not.toHaveBeenCalled();
		await input(area, ' $a$1:xfd1048576 ');
		expect(area).not.toHaveAttribute('aria-invalid', 'true');
		await fireEvent.change(screen.getByLabelText('Scaling'), { target: { value: 'fit-columns' } });
		await fireEvent.click(submit);
		expect(onExport).toHaveBeenCalledWith(expect.objectContaining({
			scope: 'custom', printArea: 'A1:XFD1048576', scaling: 'fit-columns'
		}));
	});

	it('requires a valid live selection and ordered repeat rows', async () => {
		const { rerender, submit, onExport } = show();
		await fireEvent.click(tab('Selection'));
		expect(screen.getByRole('alert')).toHaveTextContent('Select a single cell');
		expect(submit).toBeDisabled();
		await rerender({ selection: 'A1:B2,D2' });
		expect(submit).toBeDisabled();
		await rerender({ selection: 'b2:E8' });
		expect(screen.getByRole('tabpanel')).toHaveTextContent('B2:E8');
		expect(submit).toBeEnabled();
		const rows = screen.getByLabelText('Repeat header rows');
		for (const invalid of ['0', '2:1', '1:1048577', '-2', '1.5', '1:', 'A1:A2', '1,3']) {
			await input(rows, invalid);
			expect(rows, invalid).toHaveAttribute('aria-invalid', 'true');
			expect(rows).toHaveAccessibleDescription(/ordered range/);
			expect(submit).toBeDisabled();
		}
		await input(rows, '2');
		await fireEvent.click(submit);
		expect(onExport).toHaveBeenCalledWith(expect.objectContaining({
			scope: 'selection', printArea: 'B2:E8', repeatHeaderRows: '2:2'
		}));
	});

	it('enforces the inclusive repeat-row budget independently of the starting row', async () => {
		const { form, submit, onExport } = show();
		const rows = screen.getByLabelText('Repeat header rows');
		for (const invalid of ['1:257', '$1048320:$1048576']) {
			await input(rows, invalid);
			expect(rows).toHaveAccessibleDescription(/up to 256 rows/);
			expect(submit).toBeDisabled();
			await fireEvent.submit(form);
			expect(onExport).not.toHaveBeenCalled();
		}
		await input(rows, '$1048321:$1048576');
		await fireEvent.click(submit);
		expect(onExport).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ repeatHeaderRows: '1048321:1048576' }));
	});

	it('blocks silent submission and requires fresh approval after scope or error changes', async () => {
		const { rerender, submit, form, onExport } = show({ formulaErrors: null });
		expect(screen.getByRole('status')).toHaveTextContent('Waiting for the formula check');
		expect(submit).toBeDisabled();
		await rerender({ formulaErrors: ['#REF!'] });
		expect(screen.getByRole('alert')).toHaveTextContent('#REF!');
		await fireEvent.submit(form);
		expect(onExport).not.toHaveBeenCalled();
		await fireEvent.click(acknowledge());
		expect(submit).toBeEnabled();
		await fireEvent.click(acknowledge());
		expect(submit).toBeDisabled();
		await fireEvent.click(acknowledge());
		await rerender({ formulaErrors: ['#DIV/0!'] });
		expect(screen.getByRole('alert')).toHaveTextContent('#DIV/0!');
		expect(acknowledge()).not.toBeChecked();
		expect(submit).toBeDisabled();
		await fireEvent.click(acknowledge());
		await fireEvent.click(tab('Custom print area'));
		await input(screen.getByLabelText('Print area on Revenue'), 'A1');
		expect(acknowledge()).not.toBeChecked();
		await fireEvent.click(acknowledge());
		await input(screen.getByLabelText('Print area on Revenue'), 'B2');
		expect(submit).toBeDisabled();
		await fireEvent.click(acknowledge());
		await fireEvent.click(submit);
		expect(onExport).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({
			printArea: 'B2', formulaErrorsAcknowledged: true
		}));
	});

	it('keeps whole-sheet approval across selection changes but requires review of a new check', async () => {
		const { rerender, submit } = show({ formulaErrors: ['#REF!'] });
		await fireEvent.click(acknowledge());
		await rerender({ selection: 'B2' });
		expect(acknowledge()).toBeChecked();
		expect(submit).toBeEnabled();
		await rerender({ formulaErrors: ['#REF!'] });
		expect(acknowledge()).not.toBeChecked();
		expect(submit).toBeDisabled();
	});

	it('blocks export when the formula check has a missing result', async () => {
		const formulaErrors = ['#REF!'];
		Reflect.deleteProperty(formulaErrors, 0);
		const { form, submit, onExport } = show({ formulaErrors });
		expect(screen.getByRole('status')).toHaveTextContent('Waiting for the formula check');
		expect(submit).toBeDisabled();
		await fireEvent.submit(form);
		expect(onExport).not.toHaveBeenCalled();
	});

	it('displays only recognized codes and clears approval when access changes', async () => {
		const { rerender, submit, form, onExport, onCancel } = show({
			formulaErrors: ['#REF!', '#DIV/0!', ' #spill! ', '#VALUE!', '#NAME?', '#N/A', '#NUM!', '#REF!', 'sensitive cell content']
		});
		expect(screen.getByRole('alert')).toHaveTextContent('(#REF!, #DIV/0!, #SPILL!, #VALUE!, #NAME?, #N/A, #NUM!)');
		expect(form).not.toHaveTextContent('sensitive cell content');
		await fireEvent.click(acknowledge());
		await rerender({ readOnly: true });
		expect(screen.getByText(/read-only/)).toBeInTheDocument();
		expect(tab('Selection')).toBeDisabled();
		expect(screen.getByLabelText('Scaling')).toBeDisabled();
		expect(screen.getByLabelText('Gridlines')).toBeDisabled();
		expect(acknowledge()).toBeDisabled();
		expect(submit).toBeDisabled();
		await fireEvent.submit(form);
		await rerender({ readOnly: false });
		expect(acknowledge()).not.toBeChecked();
		await fireEvent.click(acknowledge());
		await rerender({ revoked: true });
		expect(screen.getByRole('alert')).toHaveTextContent('revoked');
		expect(form).not.toHaveTextContent(/Revenue|#REF!|#DIV\/0!/);
		expect(submit).toBeDisabled();
		await fireEvent.submit(form);
		expect(onExport).not.toHaveBeenCalled();
		await fireEvent.keyDown(form, { key: 'Escape' });
		expect(onCancel).toHaveBeenCalledOnce();
	});

	it.each(['success', 'failure'])('ignores a late export %s after the active sheet changes', async outcome => {
		const { submit, form, onExport, rerender } = show();
		const pending = Promise.withResolvers<void>();
		onExport.mockReturnValueOnce(pending.promise);
		await fireEvent.click(submit);
		await rerender({ activeSheet: 'Costs' });
		expect(submit).toBeDisabled();
		if (outcome === 'success') pending.resolve();
		else pending.reject(new Error('Previous sheet'));
		await pending.promise.catch(() => {});
		await tick();
		expect(screen.getByRole('dialog')).toBeVisible();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(form).toHaveAttribute('aria-busy', 'false');
		expect(submit).toBeEnabled();
		await fireEvent.click(submit);
		expect(onExport).toHaveBeenLastCalledWith(expect.objectContaining({ activeSheet: 'Costs' }));
	});

	it('clears a failed export when another sheet becomes active', async () => {
		const { submit, onExport, rerender } = show();
		onExport.mockRejectedValueOnce(new Error('Previous sheet'));
		await fireEvent.click(submit);
		expect(await screen.findByRole('alert')).toHaveTextContent('Try again');
		await rerender({ activeSheet: 'Costs' });
		expect(screen.queryByRole('alert')).toBeNull();
		expect(submit).toBeEnabled();
	});

	it('keeps the revocation alert open when a pending export succeeds', async () => {
		const { submit, form, onExport, rerender } = show();
		const pending = Promise.withResolvers<void>();
		onExport.mockReturnValueOnce(pending.promise);
		await fireEvent.click(submit);
		expect(form).toHaveAttribute('aria-busy', 'true');
		await rerender({ revoked: true });
		expect(form).toHaveAttribute('aria-busy', 'false');
		pending.resolve();
		await tick();
		expect(screen.getByRole('alert')).toHaveTextContent('revoked');
		expect(submit).toBeDisabled();
	});

	it('ignores a revoked export failure while a new export is pending', async () => {
		const { submit, form, onExport, rerender } = show();
		const first = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		onExport.mockReturnValueOnce(first.promise).mockReturnValueOnce(next.promise);
		await fireEvent.click(submit);
		await rerender({ revoked: true });
		await rerender({ revoked: false });
		await fireEvent.click(submit);
		expect(onExport).toHaveBeenCalledTimes(2);
		first.reject(new Error('Superseded export'));
		await tick();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(form).toHaveAttribute('aria-busy', 'true');
		expect(submit).toBeDisabled();
		next.resolve();
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
	});

	it('prevents duplicate exports and allows retry without exposing failure details', async () => {
		const { submit, form, onExport } = show();
		let rejectExport!: (reason: Error) => void;
		onExport.mockImplementationOnce(() => new Promise<void>((_, reject) => { rejectExport = reject; }));
		await fireEvent.click(submit);
		expect(form).toHaveAttribute('aria-busy', 'true');
		expect(submit).toBeDisabled();
		await fireEvent.submit(form);
		expect(onExport).toHaveBeenCalledOnce();
		rejectExport(new Error('Private details'));
		await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('Try again'));
		expect(form).not.toHaveTextContent('Private details');
		expect(submit).toBeEnabled();
		await fireEvent.click(submit);
		expect(onExport).toHaveBeenCalledTimes(2);
		expect(screen.queryByRole('dialog')).toBeNull();
	});
});
