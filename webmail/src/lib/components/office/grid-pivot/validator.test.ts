import { describe, expect, it } from 'vitest';
import { aggregations, validateGridPivot, type GridPivotConfig, type PivotWorkbook } from './validator';

const workbook: PivotWorkbook = {
	sheets: ["Q1 O'Brien", 'Summary', 'Rates'],
	sources: [{ range: "'Q1 O''Brien'!A1:D9", fields: ['Dept', 'When', 'Amount', 'Region'] }]
};
const config: GridPivotConfig = {
	source: "'Q1 O''Brien'!A1:D9", output: 'Summary!A1:D4',
	row: 'Dept', column: 'When', grouping: 'month', filter: 'Region',
	value: 'Amount', aggregation: 'SUM',
	chartValues: 'Summary!B2:B4', chartCategories: 'Summary!A2:A4'
};

function validate(changes: Partial<GridPivotConfig> = {}, snapshot: Partial<PivotWorkbook> = {}) {
	return validateGridPivot({ ...workbook, ...snapshot }, { ...config, ...changes });
}

describe('pivot source and layout', () => {
	it('resolves quoted and absolute ranges without changing the draft or its headers', () => {
		const draft = Object.freeze({ ...config, source: " 'Q1 O''BRIEN'!$a$1:D$9 ", chartValues: ' summary!$B2:b4 ' });
		const result = validateGridPivot(workbook, draft);
		expect(result).toEqual({
			ok: true, points: 3, fields: workbook.sources[0].fields,
			config: { ...config, chartValues: 'summary!$B2:b4' }
		});
		expect(draft.chartValues).toBe(' summary!$B2:b4 ');
	});

	it.each(aggregations)('accepts %s without optional groupings, filters or labels', aggregation => {
		expect(validate({ aggregation, column: '', grouping: 'none', filter: '', chartCategories: '' }))
			.toMatchObject({ ok: true, points: 3 });
	});

	it.each([
		['source', "'Q1 O''Brien'!A1:C9", 'unknownSource'],
		['source', '#REF!', 'broken'],
		['output', 'Deleted!B1:D10', 'broken'],
		['row', 'dept', 'missingField'],
		['value', '', 'missingField'],
		['column', 'Dept', 'duplicateField'],
		['filter', 'When', 'duplicateField'],
		['value', 'Region', 'duplicateField']
	] as const)('rejects %s = %s', (field, input, code) => {
		expect(validate({ [field]: input })).toMatchObject({ ok: false, field, code });
	});

	it('rejects non-text optional fields instead of treating them as empty or throwing', () => {
		for (const field of ['column', 'filter', 'chartCategories'] as const) {
			const draft = { ...config, grouping: 'none' as const };
			Reflect.set(draft, field, null);
			expect(validate(draft)).toMatchObject({
				ok: false, field, code: field === 'chartCategories' ? 'broken' : 'missingField'
			});
		}
	});

	it('requires a column for month grouping and a supported aggregation', () => {
		expect(validate({ column: '' })).toMatchObject({ ok: false, field: 'grouping', code: 'invalidGrouping' });
		expect(validate({ aggregation: 'MEDIAN' as GridPivotConfig['aggregation'] }))
			.toMatchObject({ ok: false, code: 'invalidAggregation' });
	});

	it('rejects ambiguous sheets, ambiguous sources and changed or unusable headers', () => {
		expect(validate({}, { sheets: [...workbook.sheets, 'SUMMARY'] })).toMatchObject({ ok: false, field: 'output' });
		expect(validate({}, { sources: [...workbook.sources, ...workbook.sources] }))
			.toMatchObject({ ok: false, code: 'unknownSource' });
		for (const fields of [['Dept'], ['Dept', 'When', ' dept ', 'Region'], ['Dept', 'When', ' ', 'Region']]) {
			expect(validate({}, { sources: [{ range: config.source, fields }] })).toMatchObject({ ok: false, code: 'headers' });
		}
		const fields = ['Dept', 'When', 'Sales', 'Region'];
		expect(validate({}, { sources: [{ range: config.source, fields }] }))
			.toMatchObject({ ok: false, field: 'value', code: 'missingField' });
	});

	it('rejects a missing or non-text header even when the column is unused', () => {
		const fields = [...workbook.sources[0].fields];
		Reflect.deleteProperty(fields, 3);
		const sources = [{ range: config.source, fields }];
		expect(validate({ filter: '' }, { sources })).toMatchObject({ ok: false, code: 'headers' });
		Reflect.set(fields, 3, null);
		expect(validate({ filter: '' }, { sources })).toMatchObject({ ok: false, code: 'headers' });
	});

	it('charges only body rows and checks source limits before looking up headers', () => {
		const source = 'Rates!A1:E100001';
		const fields = [...workbook.sources[0].fields, 'Currency'];
		expect(validate({ source }, { sources: [{ range: source, fields }] })).toMatchObject({ ok: true });
		for (const range of ['Rates!A1:E1', 'Rates!A1:B100002', 'Rates!A1:F100001', 'Rates!A1:DY2']) {
			expect(validate({ source: range })).toMatchObject({ ok: false, code: 'budget' });
		}
	});
});

describe('circular and broken precedents', () => {
	const input = "'Q1 O''Brien'!C2";
	const viaRates = { output: input, inputs: ['Rates!B1:C5'] };

	it('rejects even a single shared corner and accepts adjacent rectangles', () => {
		const bind = (start: string) => validate({
			output: "'Q1 O''Brien'!" + start + ':G12',
			chartValues: "'Q1 O''Brien'!F10:F12", chartCategories: ''
		});
		expect(bind('$D$9')).toMatchObject({ ok: false, field: 'output', code: 'circular' });
		expect(bind('E9')).toMatchObject({ ok: true });
	});

	it.each(['summary!$D$4:E5', "'Q1 O''Brien'!B2:D2", 'Rates!A2:B2'])(
		'detects a transitive dependency on %s', reference => {
			expect(validate({}, { dependencies: [viaRates, { output: 'Rates!B2', inputs: [reference] }] }))
				.toMatchObject({ ok: false, code: 'circular' });
		}
	);

	it('rejects a missing dependency or missing inputs without throwing', () => {
		const dependencies = [viaRates];
		Reflect.deleteProperty(dependencies, 0);
		expect(validate({}, { dependencies })).toMatchObject({ ok: false, field: 'source', code: 'precedent' });
		const link = { ...viaRates };
		Reflect.deleteProperty(link, 'inputs');
		expect(validate({}, { dependencies: [link] })).toMatchObject({ ok: false, field: 'source', code: 'precedent' });
	});

	it('rejects broken reachable links without treating shared precedents or unrelated cycles as circular', () => {
		const shared = { output: 'Rates!B2', inputs: ['Rates!F3'] };
		const dependencies = [
			viaRates, shared, { ...shared, output: 'Rates!C2' },
			{ output: 'Rates!F3', inputs: ['Rates!G3'] },
			{ output: 'Rates!X1', inputs: ['Rates!X1'] }
		];
		expect(validate({}, { dependencies })).toMatchObject({ ok: true });
		expect(validate({}, { dependencies: [...dependencies, { output: 'Rates!G3', inputs: ['Gone!A1'] }] }))
			.toMatchObject({ ok: false, code: 'precedent' });
	});
});

describe('chart binding', () => {
	it('checks dependencies reachable only from chart values or category labels', () => {
		const dependencies = [
			{ output: 'Summary!B3', inputs: ['Rates!G2'] },
			{ output: 'Rates!G2', inputs: ['Summary!B2:B4'] }
		];
		expect(validate({}, { dependencies })).toMatchObject({ ok: false, field: 'chartValues', code: 'circular' });
		expect(validate({}, { dependencies: [{ output: 'Summary!A4', inputs: ['#REF!'] }] }))
			.toMatchObject({ ok: false, field: 'chartCategories', code: 'precedent' });
	});

	it.each([
		'', 'B2:B4', '#REF!B2:B4', 'Missing!B2', "'[Book]Summary'!A1", 'Summary!A0',
		'Summary!A01', 'Summary!XFE1', 'Summary!A1048577', 'Summary!B4:B2', 'Summary!B2:A2',
		'Summary!B2:', 'Summary!B2:B3:B4', 'Summary!A1,Summary!A2', '=Summary!A1', 'Summary!A1\n'
	])('rejects broken range %j', chartValues => {
		expect(validate({ chartValues })).toMatchObject({ ok: false, field: 'chartValues', code: 'broken' });
	});

	it('requires both vectors to be contained in the output with matching lengths', () => {
		expect(validate({ chartValues: 'Summary!B2:B5' })).toMatchObject({ ok: false, code: 'outside' });
		expect(validate({ chartValues: 'Summary!B2:C4' })).toMatchObject({ ok: false, code: 'vector' });
		expect(validate({ chartCategories: 'Rates!A2:A4' })).toMatchObject({ ok: false, code: 'outside' });
		expect(validate({ chartCategories: '#REF!' })).toMatchObject({ ok: false, code: 'broken' });
		expect(validate({ chartCategories: 'Summary!A1:B2' })).toMatchObject({ ok: false, code: 'vector' });
		expect(validate({ chartCategories: 'Summary!A2:A3' })).toMatchObject({ ok: false, code: 'length' });
		expect(validate({ chartValues: 'Summary!B2:D2' })).toMatchObject({ ok: true, points: 3 });
	});

	it('accepts the last XLSX cell and the exact chart point limit', () => {
		const limits = { output: 'Summary!A1:XFD1048576', chartCategories: '' };
		expect(validate({ ...limits, chartValues: 'Summary!XFD1048576' })).toMatchObject({ ok: true, points: 1 });
		expect(validate({ ...limits, chartValues: 'Summary!B1:B32768' })).toMatchObject({ ok: true, points: 32768 });
		expect(validate({ ...limits, chartValues: 'Summary!B1:B32769' })).toMatchObject({ ok: false, code: 'vector' });
	});
});
