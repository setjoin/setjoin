import type { Locale } from '$lib/i18n';
import type { BindingIssue, GridPivotConfig } from './validator';

const en = {
	title: 'Pivot table and chart',
	layout: 'Pivot fields',
	chart: 'Chart series',
	hint: 'Please select one row or column within the pivot output for each range.',
	labels: {
		source: 'Source range', output: 'Pivot output range',
		row: 'Rows', column: 'Columns', grouping: 'Group columns by', filter: 'Filter',
		value: 'Values', aggregation: 'Summarize by',
		chartValues: 'Chart values', chartCategories: 'Category labels (optional)'
	} satisfies Record<keyof GridPivotConfig, string>,
	choose: 'Select a field', none: 'None', month: 'Month',
	SUM: 'Sum', COUNT: 'Count', AVERAGE: 'Average', MIN: 'Minimum', MAX: 'Maximum',
	ready: 'Ready to apply', apply: 'Apply settings', applying: 'Applying settings…',
	applied: 'Settings applied.', failed: 'Could not apply the settings. Please try again.',
	issues: {
		broken: 'Broken reference. Please enter a valid range on an existing sheet, such as Sales!A1:C8.',
		unknownSource: 'Please select a current source range that includes its headers.',
		headers: 'Please provide a unique, non-empty header for each source column.',
		budget: 'Please select 1–100,000 data rows and at most 128 fields and 500,000 data cells.',
		circular: 'Circular reference. Please check the formulas and keep the output separate from its source.',
		precedent: 'A referenced range is missing. Please repair the formula references.',
		missingField: 'Please select a field from the current source.',
		duplicateField: 'This field is already in use. Please select a different field.',
		invalidGrouping: 'Please select a column field before grouping by month.',
		invalidAggregation: 'Please select a summary function.',
		outside: 'Please keep the entire chart range within the pivot output.',
		vector: 'Please use one row or column with at most 32,768 points.',
		length: 'Please provide one category label for each chart value.'
	} satisfies Record<BindingIssue, string>
};

export const copy = {
	en,
	zh: {
		title: '数据透视表和图表',
		layout: '数据透视表字段',
		chart: '图表系列',
		hint: '请您在数据透视表输出区域内为每个区域选择单行或单列。',
		labels: {
			source: '源数据区域', output: '数据透视表输出区域',
			row: '行', column: '列', grouping: '列分组方式', filter: '筛选器',
			value: '值', aggregation: '汇总方式',
			chartValues: '图表数值', chartCategories: '分类标签（可选）'
		},
		choose: '选择字段', none: '无', month: '月',
		SUM: '求和', COUNT: '计数', AVERAGE: '平均值', MIN: '最小值', MAX: '最大值',
		ready: '可以应用设置', apply: '应用设置', applying: '正在应用设置…',
		applied: '已应用设置。', failed: '无法应用设置。请您重试。',
		issues: {
			broken: '引用无效。请您输入现有工作表中的有效区域，例如 Sales!A1:C8。',
			unknownSource: '请您从当前可用的数据源中选择包含表头的区域。',
			headers: '请您为每个源数据列提供唯一的非空表头。',
			budget: '请您选择 1 至 100,000 行数据，最多包含 128 个字段和 500,000 个数据单元格。',
			circular: '存在循环引用。请您检查公式，并确保输出区域与源数据区域不重叠。',
			precedent: '引用的区域不存在。请您修复公式中的引用。',
			missingField: '请您从当前数据源中选择字段。',
			duplicateField: '此字段已使用。请您选择其他字段。',
			invalidGrouping: '请您先选择列字段，再按月分组。',
			invalidAggregation: '请您选择汇总方式。',
			outside: '请您确保图表数据区域完全位于数据透视表输出区域内。',
			vector: '请您选择单行或单列，数据点不得超过 32,768 个。',
			length: '请您为每个图表数值提供一个分类标签。'
		}
	},
	de: {
		title: 'PivotTable und Diagramm',
		layout: 'PivotTable-Felder',
		chart: 'Datenreihe',
		hint: 'Wählen Sie für jeden Bereich eine Zeile oder Spalte innerhalb der PivotTable-Ausgabe aus.',
		labels: {
			source: 'Quellbereich', output: 'Ausgabebereich der PivotTable',
			row: 'Zeilen', column: 'Spalten', grouping: 'Spalten gruppieren nach', filter: 'Filter',
			value: 'Werte', aggregation: 'Zusammenfassen nach',
			chartValues: 'Diagrammwerte', chartCategories: 'Kategoriebeschriftungen (optional)'
		},
		choose: 'Feld auswählen', none: 'Keine', month: 'Monat',
		SUM: 'Summe', COUNT: 'Anzahl', AVERAGE: 'Mittelwert', MIN: 'Minimum', MAX: 'Maximum',
		ready: 'Bereit zum Anwenden', apply: 'Einstellungen anwenden', applying: 'Einstellungen werden angewendet…',
		applied: 'Einstellungen angewendet.', failed: 'Die Einstellungen konnten nicht angewendet werden. Versuchen Sie es erneut.',
		issues: {
			broken: 'Ungültiger Bezug. Geben Sie einen gültigen Bereich auf einem vorhandenen Blatt ein, etwa Sales!A1:C8.',
			unknownSource: 'Wählen Sie einen aktuellen Quellbereich mit Überschriften aus.',
			headers: 'Geben Sie jeder Quellspalte eine eindeutige, nicht leere Überschrift.',
			budget: 'Wählen Sie 1 bis 100.000 Datenzeilen und höchstens 128 Felder und 500.000 Datenzellen aus.',
			circular: 'Zirkelbezug. Prüfen Sie die Formeln und trennen Sie den Ausgabebereich von der Quelle.',
			precedent: 'Ein referenzierter Bereich fehlt. Korrigieren Sie die Formelbezüge.',
			missingField: 'Wählen Sie ein Feld der aktuellen Quelle aus.',
			duplicateField: 'Dieses Feld wird bereits verwendet. Wählen Sie ein anderes Feld aus.',
			invalidGrouping: 'Wählen Sie vor der Gruppierung nach Monat ein Spaltenfeld aus.',
			invalidAggregation: 'Wählen Sie eine Zusammenfassungsfunktion aus.',
			outside: 'Wählen Sie einen Diagrammbereich vollständig innerhalb der PivotTable-Ausgabe aus.',
			vector: 'Wählen Sie eine Zeile oder Spalte mit höchstens 32.768 Punkten aus.',
			length: 'Geben Sie für jeden Diagrammwert eine Kategoriebeschriftung an.'
		}
	}
} satisfies Record<Locale, typeof en>;
