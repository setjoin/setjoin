import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import type { ComponentProps } from 'svelte';
import { reconcileLtsc2024FunctionCatalog } from '$lib/office/ltsc2024FunctionCatalog';
import XlsxFormulaBar from './XlsxFormulaBar.svelte';

function setup(options: Partial<ComponentProps<typeof XlsxFormulaBar>> = {}) {
	const props = {
		activeCell: 'D4', formula: '=B4+C4',
		onJump: vi.fn(), onCommit: vi.fn(), onCancel: vi.fn(),
		...options
	};
	const { rerender } = render(XlsxFormulaBar, props);
	const name = screen.getByRole('textbox', { name: 'Name Box' });
	const editor = screen.getByRole<HTMLTextAreaElement>('textbox', { name: 'Formula' });
	const fx = screen.getByRole('button', { name: 'Insert function' });
	const commit = screen.getByRole('button', { name: 'Commit formula' });
	const cancel = screen.getByRole('button', { name: 'Cancel edit' });
	return { ...props, name, editor, fx, commit, cancel, rerender };
}

const input = (field: HTMLElement, value: string) => fireEvent.input(field, { target: { value } });
const key = (field: HTMLElement, key: string) => fireEvent.keyDown(field, { key });

// jsdom does not synthesize native button clicks for Space.
async function space(button: HTMLElement) {
	expect(button).toBeInstanceOf(HTMLButtonElement);
	button.focus();
	if (await key(button, ' ') && await fireEvent.keyUp(button, { key: ' ' })) {
		await fireEvent.click(button);
	}
}

describe('XLSX formula bar', () => {
	it('renders the active cell and follows the parent after a normalized jump', async () => {
		const { name, editor, fx, commit, cancel, onJump, rerender } = setup();
		expect(screen.getByRole('group', { name: 'Formula bar' })).toContainElement(editor);
		expect(name).toHaveValue('D4');
		expect(editor).toHaveValue('=B4+C4');
		expect(commit).toBeDisabled();
		expect(cancel).toBeDisabled();
		expect(fx).toHaveAttribute('aria-haspopup', 'dialog');
		expect(fx).toHaveAttribute('aria-expanded', 'false');
		await input(name, ' $xfd$1048576 ');
		await key(name, 'Enter');
		expect(onJump).toHaveBeenCalledWith('XFD1048576');
		await rerender({ activeCell: 'XFD1048576', formula: '42' });
		expect(name).toHaveValue('XFD1048576');
		expect(editor).toHaveValue('42');
	});

	it('rejects malformed and out-of-sheet references and restores the active cell on Escape', async () => {
		const { name, onJump } = setup();
		for (const value of ['', 'A0', 'A01', '1A', 'XFE1', 'AAAA1', 'A1048577', 'A1:B2', 'A1 extra']) {
			await input(name, value);
			await key(name, 'Enter');
			expect(name).toHaveAttribute('aria-invalid', 'true');
			expect(name).toHaveAccessibleDescription(/A1 to XFD1048576/);
		}
		expect(onJump).not.toHaveBeenCalled();
		await key(name, 'Escape');
		expect(name).toHaveValue('D4');
		expect(screen.queryByRole('alert')).toBeNull();
		await input(name, 'a1');
		await key(name, 'Enter');
		expect(onJump).toHaveBeenCalledWith('A1');
	});

	it('commits text exactly, ignores composition and supports clearing a cell', async () => {
		const { editor, commit, onCommit, rerender } = setup();
		const value = '=IF(A1="(",\'Team (A)\'!C2,0)';
		await input(editor, value);
		await fireEvent.keyDown(editor, { key: 'Enter', isComposing: true });
		expect(onCommit).not.toHaveBeenCalled();
		await key(editor, 'Enter');
		expect(onCommit).toHaveBeenCalledExactlyOnceWith(value, 'D4');
		await rerender({ formula: value });
		expect(commit).toBeDisabled();
		await input(editor, '');
		await fireEvent.click(commit);
		expect(onCommit).toHaveBeenLastCalledWith('', 'D4');
	});

	it('protects an uncommitted draft and cancels by keyboard or button', async () => {
		const { editor, name, onJump, onCancel, onCommit, cancel } = setup();
		await input(editor, 'new value');
		expect(name).toHaveAttribute('readonly');
		await key(name, 'Enter');
		expect(onJump).not.toHaveBeenCalled();
		await key(editor, 'Escape');
		expect(editor).toHaveValue('=B4+C4');
		await input(editor, '=100');
		await fireEvent.click(cancel);
		expect(editor).toHaveFocus();
		expect(editor).toHaveValue('=B4+C4');
		expect(onCancel).toHaveBeenCalledTimes(2);
		expect(onCommit).not.toHaveBeenCalled();
	});

	it('keeps an uncommitted edit when only the workbook diagnostic changes', async () => {
		const { editor, commit, onCommit, rerender } = setup({ formulaError: '#REF!' });
		await input(editor, '=100');
		await rerender({ formulaError: null });
		expect(editor).toHaveValue('=100');
		await fireEvent.click(commit);
		expect(onCommit).toHaveBeenCalledExactlyOnceWith('=100', 'D4');
	});

	it('links local validation and workbook errors to the formula field', async () => {
		const { editor, onCommit, rerender } = setup();
		for (const value of ['= ', '=SUM(A1', '=)("x")', '="open', '=' + '1'.repeat(8192)]) {
			await input(editor, value);
			await key(editor, 'Enter');
			expect(editor).toHaveAttribute('aria-invalid', 'true');
			expect(editor).toHaveAccessibleDescription(screen.getByRole('alert').textContent ?? '');
		}
		expect(onCommit).not.toHaveBeenCalled();
		await input(editor, '=1/0');
		expect(screen.queryByRole('alert')).toBeNull();
		await key(editor, 'Enter');
		await rerender({ formula: '=1/0', formulaError: '#DIV/0!' });
		expect(editor).toHaveAccessibleDescription('#DIV/0!');
		await rerender({ formulaError: null });
		expect(editor).toHaveAttribute('aria-invalid', 'false');
	});

	it('allows navigation in read-only mode and blocks edits even on synthetic clicks', async () => {
		const { editor, name, onJump, onCommit, onCancel, fx, commit, cancel } = setup({ readOnly: true });
		expect(editor).toHaveAttribute('readonly');
		expect(screen.getByRole('status')).toHaveTextContent('Read-only');
		for (const button of [fx, commit, cancel]) {
			expect(button).toBeDisabled();
			await fireEvent.click(button);
		}
		await key(editor, 'Enter');
		await key(editor, 'Escape');
		expect(onCommit).not.toHaveBeenCalled();
		expect(onCancel).not.toHaveBeenCalled();
		expect(screen.queryByRole('dialog')).toBeNull();
		await input(name, 'b2');
		await key(name, 'Enter');
		expect(onJump).toHaveBeenCalledWith('B2');
	});

	it('discards drafts on cell changes and hides cell data when access is revoked', async () => {
		const { editor, fx, name, rerender, onJump, onCommit } = setup();
		await input(editor, '=SECRET');
		await fireEvent.click(fx);
		await rerender({ activeCell: 'A2' });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(editor).toHaveValue('=B4+C4');
		await input(editor, '=99');
		await fireEvent.click(fx);
		await rerender({ revoked: true, formulaError: 'private error' });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('Access revoked');
		expect(fx).toBeDisabled();
		for (const field of [editor, name]) {
			expect(field).toBeDisabled();
			expect(field).toHaveValue('');
			await key(field, 'Enter');
		}
		expect(onJump).not.toHaveBeenCalled();
		expect(onCommit).not.toHaveBeenCalled();
		await rerender({ revoked: false, formulaError: null });
		expect(editor).toHaveValue('=B4+C4');
	});
});

// Synthetic catalog records only. A matched observation may report an unavailable operation.
function reviewedFunctions() {
	const binding = {
		edition: 'LTSC 2024', platform: 'Windows', referenceBuild: '16.0.12345.1000',
		candidateBuild: 'candidate-42', language: 'ja-JP', region: 'JP', role: 'editor',
		configurationId: 'profile-1', environmentId: 'isolated-lab', authorizationId: 'approval-1',
		reviewerId: 'reviewer-1', alphabeticalSha256: 'a'.repeat(64), byCategorySha256: 'b'.repeat(64),
		baselineSha256: 'c'.repeat(64)
	} as const;
	const sample = { sampleId: 'book-1', sampleSha256: 'd'.repeat(64), stepsSha256: 'e'.repeat(64) };
	const sum = { name: 'SUM', category: 'Math', kind: 'built-in', versionSource: 'fixture', sample } as const;
	const aliases = ['OLD.SUM', 'HIDDEN.SUM', 'LEGACY.SUM'].map(name => ({
		...sum, name, kind: 'legacy-alias' as const, aliasOf: 'SUM'
	}));
	const entries = [sum, ...aliases];
	function observation(steps: string, available: boolean) {
		const result = { available, value: available ? '3' : 'unrecognized' };
		return { steps, reference: result, actual: result, conclusion: 'match' } as const;
	}
	return reconcileLtsc2024FunctionCatalog({
		alphabetical: { sha256: binding.alphabeticalSha256, entries },
		byCategory: { sha256: binding.byCategorySha256, entries },
		approval: { binding, entries },
		workPackages: Object.fromEntries(entries.map(({ name }) => [name, 'math'])),
		reviews: entries.map(({ name }) => ({
			name, binding, evidenceId: 'review-' + name, basis: 'isolated-original' as const,
			syntheticInput: true, redacted: true,
			reference: { ...sample, copyId: 'original-copy', build: binding.referenceBuild },
			candidate: { ...sample, copyId: 'candidate-copy', build: binding.candidateBuild },
			observations: {
				input: observation('Enter the formula', name !== 'OLD.SUM'),
				wizard: name === 'HIDDEN.SUM' ? {
					...observation('Insert from wizard', true),
					actual: { available: false, value: 'hidden' },
					conclusion: 'intentional' as const, difference: 'No wizard entry', approvedDecisionId: 'decision-1'
				} : observation('Insert from wizard', true),
				reopen: observation('Reopen original', name !== 'LEGACY.SUM')
			}
		}))
	}).rows;
}

describe('LTSC 2024 function picker', () => {
	it.each(['input', 'wizard'])('requires boolean availability for %s', async operation => {
		const catalog = reviewedFunctions().filter(row => row.name === 'SUM').map(row => ({
			...row,
			checks: row.checks.map(check => check.operation === operation && check.actual
				? { ...check, actual: { ...check.actual, available: 'false' as unknown as boolean } }
				: check)
		}));
		expect(catalog).toHaveLength(1);
		const { fx, editor } = setup({ formula: '=1+', catalog });
		await fireEvent.click(fx);
		const picker = within(screen.getByRole('dialog'));
		expect(picker.getByRole('status')).toHaveTextContent('No matching functions');
		await key(picker.getByRole('searchbox'), 'Enter');
		expect(editor).toHaveValue('=1+');
	});

	it('requires input and wizard availability for each version-locked spelling', async () => {
		const catalog = reviewedFunctions();
		expect(catalog).toHaveLength(4);
		for (const row of catalog) expect(row.status).toBe('version-locked');
		const { fx, editor, commit, onCommit } = setup({ formula: '=1+', catalog });
		editor.setSelectionRange(3, 3);
		await fireEvent.click(fx);
		const dialog = screen.getByRole('dialog');
		const picker = within(dialog);
		const search = picker.getByRole('searchbox');
		expect(picker.getByRole('status')).toHaveTextContent('2 functions');
		expect(picker.getByRole('button', { name: 'SUM Math' })).toBeInTheDocument();
		expect(picker.getByRole('button', { name: 'LEGACY.SUM Math' })).toBeInTheDocument();
		for (const name of ['OLD.SUM', 'HIDDEN.SUM']) {
			await input(search, name);
			expect(picker.getByRole('status')).toHaveTextContent('No matching functions');
			expect(picker.queryByRole('button', { name: name + ' Math' })).toBeNull();
			await key(search, 'Enter');
			expect(dialog).toBeInTheDocument();
			expect(editor).toHaveValue('=1+');
			expect(commit).toBeDisabled();
		}
		await input(search, 'legacy.sum');
		await key(search, 'Enter');
		expect(editor).toHaveValue('=1+LEGACY.SUM()');
		expect(onCommit).not.toHaveBeenCalled();
	});

	it('combines category and name filters, announces empty results and inserts at the caret', async () => {
		const { fx, editor, onCommit } = setup({ formula: '=1+' });
		editor.setSelectionRange(3, 3);
		await space(fx);
		const dialog = screen.getByRole('dialog', { name: 'Insert function' });
		expect(dialog).toHaveAttribute('aria-modal', 'true');
		expect(fx).toHaveAttribute('aria-expanded', 'true');
		const picker = within(dialog);
		const search = picker.getByRole('searchbox', { name: 'Search functions' });
		expect(search).toHaveFocus();
		const category = picker.getByRole('combobox', { name: 'Category' });
		const status = picker.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		await input(search, '  suMiFs ');
		await fireEvent.change(category, { target: { value: 'Text' } });
		expect(status).toHaveTextContent('No matching functions');
		await key(search, 'Enter');
		expect(dialog).toBeInTheDocument();
		await fireEvent.change(category, { target: { value: 'Math' } });
		expect(status).toHaveTextContent(/1 function$/);
		await fireEvent.click(picker.getByRole('button', { name: 'SUMIFS Math' }));
		expect(editor).toHaveValue('=1+SUMIFS()');
		expect(editor.selectionStart).toBe(10);
		expect(editor).toHaveFocus();
		expect(onCommit).not.toHaveBeenCalled();
	});

	it('navigates results by arrow keys and wraps selected arguments with Space', async () => {
		const { editor, fx } = setup({ formula: '=A1:A9' });
		editor.setSelectionRange(1, 6);
		await fireEvent.click(fx);
		const search = screen.getByRole('searchbox');
		await input(search, 'sumif');
		await key(search, 'ArrowDown');
		const first = screen.getByRole('button', { name: 'SUMIF Math' });
		const last = screen.getByRole('button', { name: 'SUMIFS Math' });
		expect(first).toHaveFocus();
		await key(first, 'ArrowUp');
		expect(last).toHaveFocus();
		await key(last, 'ArrowDown');
		expect(first).toHaveFocus();
		await space(first);
		expect(editor).toHaveValue('=SUMIF(A1:A9)');
		expect(editor).toHaveFocus();
	});

	it('wraps a complete expression and discards that draft if editing becomes read-only', async () => {
		const { editor, fx, rerender, onCommit } = setup();
		editor.setSelectionRange(editor.value.length, editor.value.length);
		await fireEvent.click(fx);
		const search = screen.getByRole('searchbox');
		await input(search, 'sum');
		await key(search, 'Enter');
		expect(editor).toHaveValue('=SUM(B4+C4)');
		await rerender({ readOnly: true });
		expect(editor).toHaveValue('=B4+C4');
		await rerender({ readOnly: false });
		await key(editor, 'Enter');
		expect(onCommit).not.toHaveBeenCalled();
	});

	it('traps Tab and returns focus on Escape without canceling the draft', async () => {
		const { editor, fx, onCancel } = setup();
		await input(editor, '=1+');
		await fireEvent.click(fx);
		const dialog = within(screen.getByRole('dialog'));
		const cancel = dialog.getByRole('button', { name: 'Cancel' });
		cancel.focus();
		await key(cancel, 'Tab');
		const close = dialog.getByRole('button', { name: 'Close' });
		expect(close).toHaveFocus();
		await key(close, 'Escape');
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(fx).toHaveFocus();
		expect(editor).toHaveValue('=1+');
		expect(onCancel).not.toHaveBeenCalled();
	});

	it('respects supplied restrictions and preserves dotted spellings and legacy aliases', async () => {
		const { rows } = reconcileLtsc2024FunctionCatalog({
			alphabetical: { sha256: 'a'.repeat(64), entries: [{ name: 'PENDING' }] }
		});
		const { fx, editor } = setup({ formula: '', catalog: [
			...rows,
			{ name: 'stdev.s', category: 'Statistical', kind: 'built-in' },
			{ name: 'STDEV', category: 'Statistical', kind: 'legacy-alias' },
			{ name: 'ſum', category: 'Other', kind: 'built-in' },
			{ name: 'ıf', category: 'Other', kind: 'legacy-alias' },
			{ name: 'ß', category: 'Other', kind: 'built-in' },
			{ name: 'PREVIEW', category: 'Other', kind: 'preview' },
			{ name: 'CLOUD', category: 'Other', kind: 'm365-only' },
			{ name: 'BAD()+1', category: 'Other', kind: 'built-in' }
		] });
		await fireEvent.click(fx);
		expect(screen.getByRole('status')).toHaveTextContent('2 functions');
		expect(screen.getByRole('button', { name: 'STDEV Statistical' })).toBeInTheDocument();
		const search = screen.getByRole('searchbox');
		await input(search, 'stdev.s');
		await key(search, 'Enter');
		expect(editor).toHaveValue('=STDEV.S()');
		expect(editor.selectionStart).toBe(9);
	});
});
