import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick, type ComponentProps } from 'svelte';
import { locale } from '$lib/i18n';
import Panel, { type XlsxDataValidationRule as Rule } from './XlsxDataValidationPanel.svelte';
import panelSource from './XlsxDataValidationPanel.svelte?raw';

afterEach(() => {
	cleanup();
	locale.set('en');
});

const original: Rule = Object.freeze({
	key: 'rule-2', range: 'B2:B12', kind: 'Whole', operator: 'Between',
	formula1: '1', formula2: '10', allowBlank: false, errorStyle: 'Stop'
});

function setup(overrides: Partial<ComponentProps<typeof Panel>> = {}) {
	const onChange = vi.fn<(next: Rule[]) => void | Promise<void>>();
	const view = render(Panel, { rules: [original], onChange, ...overrides });
	return { ...view, onChange };
}

const button = (name: string) => screen.getByRole('button', { name });
const field = (name: string) => screen.getByLabelText(name);
const input = (name: string, value: string) => fireEvent.input(field(name), { target: { value } });
const choose = (name: string, value: string) => fireEvent.change(field(name), { target: { value } });
const edit = () => fireEvent.click(button('Edit rule B2:B12'));
const save = () => fireEvent.click(button('Save'));

async function invalid(name: string, message: RegExp) {
	await save();
	expect(field(name)).toHaveFocus();
	expect(field(name)).toHaveAttribute('aria-invalid', 'true');
	expect(field(name)).toHaveAccessibleDescription(message);
}

describe('worksheet snapshots', () => {
	it('distinguishes an unavailable worksheet from an empty one and hides stale diagnostics', async () => {
		const { rerender } = setup({
			rules: null, diagnostics: [{ address: 'B2', errorStyle: 'Stop', message: 'Old violation' }]
		});
		expect(screen.getByRole('region', { name: 'Data validation' })).toBeVisible();
		expect(screen.getByRole('alert')).toHaveTextContent('unavailable');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByText('Old violation')).toBeNull();
		await rerender({ rules: [], diagnostics: null });
		expect(screen.getByText('No validation rules yet.')).toBeVisible();
		expect(screen.getByText('Cell diagnostics are unavailable.')).toBeVisible();
		expect(button('Add rule')).toBeEnabled();
		await rerender({ diagnostics: [] });
		expect(screen.getByText('No violations reported.')).toBeVisible();
	});

	it('rejects duplicate keys before keyed rendering even when ranges differ', () => {
		setup({ rules: [original, { ...original, range: 'C3' }] });
		expect(screen.getByRole('alert')).toHaveTextContent('Duplicate rule keys');
		expect(screen.queryByRole('list')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it.each([
		{ key: ' ' }, { key: 'a'.repeat(129) }, { range: 'XFE1' }, { kind: 'Unknown' },
		{ operator: 'Unknown' }, { operator: undefined }, { formula2: undefined },
		{ operator: 'Equal', formula2: '1' }, { errorStyle: 'Ignore' },
		{ allowBlank: 'false' }, { formula1: null }, { kind: 'Custom', formula1: '=A1>0' }
	])('blocks malformed input %o', patch => {
		setup({ rules: [{ ...original, ...patch } as Rule] });
		expect(screen.getByRole('alert')).toHaveTextContent('Check the source rules');
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('bounds the number of rules before rendering', () => {
		setup({ rules: Array.from({ length: 2049 }, (_, key) => ({ ...original, key: String(key) })) });
		expect(screen.getByRole('alert')).toHaveTextContent('2,048');
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('shows rule settings and engine diagnostics as text with explicit enforcement', async () => {
		const { rerender } = setup({
			readOnly: true,
			diagnostics: [
				{ address: 'B2', errorStyle: 'Stop', message: '<b>Invalid</b>' },
				{ address: 'C3', errorStyle: 'Warning', message: 'Check quantity' },
				{ address: 'D5', errorStyle: 'Information', message: 'Check price' }
			]
		});
		expect(screen.getByRole('list', { name: 'Data validation' })).toHaveTextContent(
			/B2:B12 · Whole number Between 1 – 10 Stop · Blanks rejected/
		);
		expect(screen.getByRole('status')).toHaveTextContent('Read only');
		expect(screen.queryByRole('button')).toBeNull();
		const rows = within(screen.getByRole('list', { name: 'Cell diagnostics' })).getAllByRole('listitem');
		expect(rows[0]).toHaveTextContent('B2 · Stop');
		expect(rows[0]).toHaveTextContent('<b>Invalid</b>');
		expect(rows[0].querySelector('b')).toBeNull();
		expect(rows[0]).toHaveTextContent('Invalid entries are blocked.');
		expect(rows[1]).toHaveTextContent('C3 · Warning');
		expect(rows[2]).toHaveTextContent('D5 · Information');
		for (const row of rows.slice(1)) expect(row).toHaveTextContent('reported but allowed');
		await rerender({ diagnostics: [{ address: 'A0', errorStyle: 'Warning', message: 'Bad cell' }] });
		expect(screen.getByText('Cell diagnostics are unavailable.')).toBeVisible();
		expect(screen.queryByText('Bad cell')).toBeNull();
		await rerender({ revoked: true });
		expect(screen.queryByText('B2:B12')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('isolates each bound and strips bidi controls from displayed workbook text only', async () => {
		const rule: Rule = {
			key: 'custom', range: 'C2', kind: 'Custom', formula1: '=C2="\u202Eنعم\u202C"',
			errorStyle: 'Stop', allowBlank: false, errorMessage: '\u2067خطأ\u2069'
		};
		const { container, onChange } = setup({
			rules: [original, rule],
			diagnostics: [{ address: 'C2', errorStyle: 'Stop', message: '\u061CCheck\u200F C2' }]
		});
		const isolated = container.querySelectorAll('bdi[dir="auto"]');
		expect(Array.from(isolated, node => node.textContent)).toEqual(['1', '10', '=C2="نعم"', 'خطأ', 'Check C2']);
		expect(container.textContent).not.toMatch(/\p{Bidi_Control}/u);
		await fireEvent.click(button('Edit rule C2'));
		await save();
		expect(onChange).toHaveBeenCalledExactlyOnceWith([original, rule]);
	});

	it('has no edit actions without a callback', () => {
		setup({ onChange: undefined });
		expect(screen.getByRole('status')).toHaveTextContent('Read only');
		expect(screen.queryByRole('button')).toBeNull();
	});
});

describe('validation rule editor', () => {
	it('announces dialog triggers and includes the close button in the mobile touch targets', async () => {
		setup();
		for (const name of ['Add rule', 'Edit rule B2:B12', 'Delete rule B2:B12']) {
			expect(button(name)).toHaveAttribute('aria-haspopup', 'dialog');
		}
		await edit();
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(panelSource.split('<style>')[1].split('</style>')[0]);
		const touch = Array.from(sheet.cssRules).find((rule): rule is CSSMediaRule =>
			rule instanceof CSSMediaRule && rule.conditionText === '(pointer: coarse), (max-width: 767px)');
		const target = Array.from(touch!.cssRules).find((rule): rule is CSSStyleRule =>
			rule instanceof CSSStyleRule && rule.selectorText.startsWith('.dv-panel :global('));
		const selector = target!.selectorText.replace(/:global\((.*)\)$/, '$1');
		for (const control of [button('Close'), button('Save'), field('Applies to'), field('Rule type')]) {
			expect(control.matches(selector)).toBe(true);
		}
		expect(target?.style.minWidth).toBe('var(--touch-target-min)');
		expect(target?.style.minHeight).toBe('var(--touch-target-min)');
	});

	it('adds a unique key, respects Excel grid limits and waits for the parent snapshot', async () => {
		const { onChange, rerender } = setup();
		await fireEvent.click(button('Add rule'));
		expect(screen.getByRole('dialog', { name: 'Add rule' })).toBeVisible();
		expect(within(field('Rule type')).getAllByRole('option')).toHaveLength(7);
		expect(within(field('Operator')).getAllByRole('option')).toHaveLength(8);
		expect(within(field('Error style')).getAllByRole('option')).toHaveLength(3);
		for (const range of ['', 'A0', 'ß1', '$ı$2', 'XFE1', 'A1048577', 'A2:A1', 'C1:A1', 'A1:B1:C1', 'Sheet2!A1']) {
			await input('Applies to', range);
			await invalid('Applies to', /cell or range/);
		}
		expect(onChange).not.toHaveBeenCalled();
		await input('Applies to', '$a$1:$xfd$1048576');
		await input('Minimum', '-2');
		await input('Maximum', '0');
		await fireEvent.click(field('Allow blank cells'));
		await choose('Error style', 'Warning');
		expect(field('Error style')).toHaveAccessibleDescription(/reported but allowed/);
		await input('Error message', 'Check this number');
		await save();
		expect(onChange).toHaveBeenCalledExactlyOnceWith([original, {
			key: 'rule-3', range: '$A$1:$XFD$1048576', kind: 'Whole', operator: 'Between',
			formula1: '-2', formula2: '0', allowBlank: true, errorStyle: 'Warning', errorMessage: 'Check this number'
		}]);
		const next = onChange.mock.calls[0][0];
		expect(next[0]).not.toBe(original);
		expect(screen.queryByText('Check this number')).toBeNull();
		await rerender({ rules: next });
		expect(screen.getByText('Check this number')).toBeVisible();
		expect(screen.getByText('Warning · Blanks allowed')).toBeVisible();
	});

	it('preserves both endpoints when inverting an interval and permits equal endpoints', async () => {
		const { onChange } = setup();
		await edit();
		await choose('Operator', 'NotBetween');
		expect(field('Maximum')).toHaveValue('10');
		await input('Minimum', '10');
		await save();
		expect(onChange).toHaveBeenCalledExactlyOnceWith([{ ...original, operator: 'NotBetween', formula1: '10' }]);
	});

	it.each(['Equal', 'NotEqual', 'LessThan', 'GreaterThan', 'GreaterThanOrEqual', 'LessThanOrEqual'])(
		'emits only one bound for %s', async operator => {
			const { onChange } = setup();
			await edit();
			await choose('Operator', operator);
			expect(screen.queryByLabelText('Maximum')).toBeNull();
			await input('Value', '0');
			await save();
			expect(onChange).toHaveBeenCalledTimes(1);
			const [rule] = onChange.mock.calls[0][0];
			expect(rule).toMatchObject({ key: original.key, formula1: '0', operator });
			expect(rule).not.toHaveProperty('formula2');
			expect(original.formula2).toBe('10');
		}
	);

	it.each([
		['Whole', '1.2', '9007199254740992', '-3', '3', /whole number/],
		['Decimal', 'NaN', '1e999', '-1.5', '2e-2', /finite number/],
		['Date', '1900-02-29', '2025-04-31', '2024-02-29', '2025-02-28', /valid date/],
		['Time', '24:00', '09:00:60', '09:00', '09:00:01', /24-hour/],
		['TextLength', '-1', '32768', '0', '32767', /0 to 32767/]
	] as const)('validates both %s bounds and their order', async (kind, badFirst, badLast, first, last, hint) => {
		const { onChange } = setup();
		await edit();
		await choose('Rule type', kind);
		await choose('Operator', 'NotBetween');
		await input('Minimum', badFirst);
		await invalid('Minimum', hint);
		await input('Minimum', last);
		await invalid('Maximum', hint);
		await input('Maximum', badLast);
		await invalid('Maximum', hint);
		await input('Maximum', first);
		await invalid('Maximum', /at least the minimum/);
		expect(onChange).not.toHaveBeenCalled();
		await input('Minimum', first);
		await input('Maximum', last);
		await choose('Error style', 'Information');
		await save();
		expect(onChange).toHaveBeenCalledExactlyOnceWith([
			{ ...original, kind, operator: 'NotBetween', formula1: first, formula2: last, errorStyle: 'Information' }
		]);
	});

	it.each(['Open,Closed', '=$B$2:$B$10'])('checks list source %s and drops comparison fields', async source => {
		const { onChange } = setup();
		await edit();
		await choose('Rule type', 'List');
		expect(screen.queryByLabelText('Operator')).toBeNull();
		expect(field('List source')).toHaveValue('');
		for (const item of [' ', 'red, ,green', 'x'.repeat(256), '=A1:B3', '=A0:A1']) {
			await input('List source', item);
			await invalid('List source', /nonempty items/);
		}
		expect(onChange).not.toHaveBeenCalled();
		await input('List source', source);
		await save();
		expect(onChange).toHaveBeenCalledExactlyOnceWith([{
			key: original.key, range: original.range, kind: 'List', formula1: source, errorStyle: 'Stop', allowBlank: false
		}]);
	});

	it('distinguishes a quote in a local sheet name from literal bracketed text', async () => {
		const { onChange } = setup();
		await edit();
		await choose('Rule type', 'Custom');
		const formula1 = `='A"'!A1="[Other]"`;
		await input('Formula', formula1);
		await save();
		expect(onChange).toHaveBeenCalledExactlyOnceWith([expect.objectContaining({ kind: 'Custom', formula1 })]);
	});

	it('checks custom formula shape without evaluating quoted text or accepting external references', async () => {
		const { onChange } = setup();
		await edit();
		await choose('Rule type', 'Custom');
		for (const value of [
			'A2', '=', '==A2', '=A2>', '=AND(A2', '="x', '=[Other]Sheet!A1',
			`='A"'!A1+'[Other.xlsx]Data'!B2+'B"'!C3`, `='A"'!A1+SUM('B"'!C3`,
			"='[Other]Sheet'!A1", '=#REF!', '=' + 'x'.repeat(8193)
		]) {
			await input('Formula', value);
			await invalid('Formula', /Enter a condition/);
		}
		const formula = '=AND(B2>0,C2=")")';
		await input('Formula', formula);
		await input('Error message', 'x'.repeat(226));
		await invalid('Error message', /225/);
		expect(onChange).not.toHaveBeenCalled();
		await input('Error message', 'Try again');
		await save();
		expect(onChange).toHaveBeenCalledExactlyOnceWith([{
			key: original.key, range: original.range, kind: 'Custom', formula1: formula,
			errorStyle: 'Stop', allowBlank: false, errorMessage: 'Try again'
		}]);
	});
});

describe('editor lifecycle', () => {
	it('focuses Add rule when the host publishes the deletion before resolving', async () => {
		const { onChange, rerender } = setup();
		const pending = Promise.withResolvers<void>();
		onChange.mockImplementationOnce(async next => {
			await rerender({ rules: next });
			await pending.promise;
		});
		const trigger = button('Delete rule B2:B12');
		trigger.focus();
		await fireEvent.click(trigger);
		await fireEvent.click(button('Delete rule'));
		expect(onChange).toHaveBeenCalledExactlyOnceWith([]);
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(trigger).not.toBeInTheDocument();
		expect(button('Add rule')).toBeDisabled();
		pending.resolve();
		await vi.waitFor(() => expect(button('Add rule')).toHaveFocus());
	});

	it('releases the previous worksheet lock without letting its completion unlock a new save', async () => {
		const { onChange, rerender } = setup();
		const first = Promise.withResolvers<void>();
		const second = Promise.withResolvers<void>();
		onChange.mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise);
		await fireEvent.click(button('Delete rule B2:B12'));
		await fireEvent.click(button('Delete rule'));
		expect(onChange).toHaveBeenCalledExactlyOnceWith([]);

		await rerender({ rules: [{ ...original, range: 'D1' }] });
		expect(button('Edit rule D1')).toBeEnabled();
		await fireEvent.click(button('Edit rule D1'));
		await input('Minimum', '4');
		await save();
		expect(onChange).toHaveBeenCalledTimes(2);
		first.resolve();
		await first.promise;
		await tick();
		expect(button('Saving…')).toBeDisabled();
		expect(field('Minimum')).toHaveValue('4');
		second.resolve();
		await second.promise;
		await tick();
		expect(screen.queryByRole('dialog')).toBeNull();
	});

	it('discards cancelled edits and confirms deletion without mutating the source', async () => {
		const other = { ...original, key: 'other', range: 'D1' };
		const { onChange } = setup({ rules: [original, other] });
		await edit();
		await input('Minimum', '6');
		await fireEvent.click(button('Cancel'));
		await edit();
		expect(field('Minimum')).toHaveValue('1');
		await fireEvent.click(button('Cancel'));
		await fireEvent.click(button('Delete rule B2:B12'));
		expect(screen.getByRole('dialog')).toHaveTextContent('B2:B12');
		expect(onChange).not.toHaveBeenCalled();
		await fireEvent.click(button('Delete rule'));
		expect(onChange).toHaveBeenCalledExactlyOnceWith([other]);
		expect(button('Add rule')).toHaveFocus();
	});

	it('prevents duplicate submission and keeps the draft after a rejected change', async () => {
		const { onChange } = setup();
		let reject!: (error: Error) => void;
		onChange.mockImplementationOnce(() => new Promise<void>((_, fail) => { reject = fail; }));
		await edit();
		await input('Maximum', '22');
		await save();
		expect(button('Saving…')).toBeDisabled();
		expect(button('Cancel')).toBeDisabled();
		expect(field('Maximum')).toBeDisabled();
		const form = field('Maximum').closest('form');
		if (!form) throw new Error('Missing rule form');
		await fireEvent.submit(form);
		expect(onChange).toHaveBeenCalledTimes(1);
		reject(new Error('private workbook detail'));
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not save');
		expect(screen.queryByText(/private workbook detail/)).toBeNull();
		expect(field('Maximum')).toHaveValue('22');
		await save();
		expect(onChange).toHaveBeenCalledTimes(2);
		expect(screen.queryByRole('dialog')).toBeNull();
	});

	it.each([{ rules: null }, { rules: [{ ...original }] }, { readOnly: true }, { revoked: true }])(
		'discards the draft after a snapshot or access change %o', async change => {
			const { rerender, onChange } = setup();
			await edit();
			await input('Minimum', '5');
			await rerender(change);
			expect(screen.queryByRole('dialog')).toBeNull();
			await rerender({ rules: [original], readOnly: false, revoked: false });
			await edit();
			expect(field('Minimum')).toHaveValue('1');
			expect(onChange).not.toHaveBeenCalled();
		}
	);

	it('ignores late failures after losing access and reopening', async () => {
		const { onChange, rerender } = setup();
		let reject!: () => void;
		onChange.mockImplementationOnce(() => new Promise<void>((_, fail) => { reject = fail; }));
		await edit();
		await save();
		await rerender({ rules: null });
		expect(screen.queryByRole('dialog')).toBeNull();
		await rerender({ rules: [original] });
		await edit();
		await input('Minimum', '4');
		reject();
		await tick();
		expect(field('Minimum')).toHaveValue('4');
		expect(button('Save')).toBeEnabled();
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it('localizes controls and validation errors without resetting a draft or changing callback values', async () => {
		const { onChange, rerender } = setup();
		await edit();
		await input('Minimum', '1.2');
		locale.set('zh');
		await tick();
		expect(screen.getByRole('region', { name: '数据验证' })).toHaveAttribute('lang', 'zh');
		expect(field('最小值')).toHaveValue('1.2');
		await fireEvent.click(button('保存'));
		expect(field('最小值')).toHaveAccessibleDescription('请输入整数。');
		await rerender({ locale: 'de' });
		expect(screen.getByRole('region', { name: 'Datenüberprüfung' })).toHaveAttribute('lang', 'de');
		expect(field('Minimum')).toHaveAccessibleDescription('Geben Sie eine ganze Zahl ein.');
		expect(field('Fehlertyp')).toHaveAccessibleDescription(/blockiert/);
		await input('Minimum', '2');
		await fireEvent.click(button('Speichern'));
		expect(onChange).toHaveBeenCalledExactlyOnceWith([{ ...original, formula1: '2' }]);
	});
});
