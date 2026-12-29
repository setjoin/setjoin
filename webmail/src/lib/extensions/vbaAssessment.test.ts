import { describe, expect, it } from 'vitest';
import { assessVbaModules, type VbaModule } from './vbaAssessment';

// Synthetic source strings only. No Office reference results are implied.
const wrapper = [
	'Attribute VB_Name = "MathTools"',
	'Option Explicit',
	'Public Function Magnitude(ByVal x As Double) As Double',
	'  magnitude = VBA.Abs(X)',
	'End Function'
].join('\r\n');

function inspect(source: string, kind: VbaModule['kind'] = 'vba') {
	return assessVbaModules([{ name: 'Sample', kind, source }]).modules[0];
}

describe('named VBA inventory', () => {
	it('preserves the input order, source and independent verdicts without claiming exit readiness', () => {
		const input: VbaModule[] = [
			{ name: 'MathTools', kind: 'vba', source: wrapper },
			{ name: 'ThisWorkbook', kind: 'vba', source: 'Private Sub Workbook_Open()\nRange("A1").Value = 1\nEnd Sub' },
			{ name: '名称', kind: 'vba', source: 'Sub Lookup()\nApplication.Run target\nEnd Sub' },
			{ name: '旧宏表', kind: 'xlm4', source: 'A1 =HALT()' }
		];
		const report = assessVbaModules(input);
		expect(report.modules.map(({ name, kind, source }) => ({ name, kind, source }))).toEqual(input);
		expect(report.modules.map(item => item.verdict)).toEqual([
			'NativeReplacement', 'RewriteRequired', 'ManualReview', 'Blocked'
		]);
		expect(report.counts).toEqual({ NativeReplacement: 1, RewriteRequired: 1, ManualReview: 1, Blocked: 1 });
		expect(report.modules[0].nativeFunction).toBe('ABS');
		expect(report.modules[0].findings.map(item => item.category)).toContain('udf');
		expect(report.modules[1].findings).toContainEqual({
			category: 'event', line: 1, endLine: 1, text: 'Private Sub Workbook_Open()'
		});
		expect(report.modules[1].findings.map(item => item.category)).toEqual(
			expect.arrayContaining(['syntax', 'event', 'objectModel'])
		);
		expect(report.modules[2].findings.map(item => item.category)).toContain('dynamic');
		expect(report.comparison).toBe('pending');
		expect(report.retainOriginalEnvironment).toBe(true);
		expect(report.summary.en).toContain('No macros ran. Isolated comparison pending');
		expect(report.summary.zh).toContain('未运行宏，隔离对照待验');
		expect(report.summary.de).toContain('Keine Makros ausgeführt. Isolierter Vergleich ausstehend');
	});

	it('keeps a frozen snapshot and never echoes source or module names in summaries', () => {
		const item: VbaModule = { name: '<sample>', kind: 'vba', source: wrapper };
		const input = [{ ...item }];
		const report = assessVbaModules(input);
		input[0].source = '';
		input[0].name = 'changed';
		expect(report.modules[0]).toMatchObject(item);
		for (const value of [report, report.summary, report.counts, report.modules, report.modules[0],
			report.modules[0].findings, ...report.modules[0].findings]) {
			expect(Object.isFrozen(value)).toBe(true);
		}
		for (const summary of Object.values(report.summary)) {
			expect(summary).not.toContain(item.name);
			expect(summary).not.toContain('Magnitude');
		}
	});

	it('rejects empty, ambiguous or invalid module identities and malformed source types', () => {
		const item: VbaModule = { name: 'Tools', kind: 'vba', source: wrapper };
		expect(() => assessVbaModules([])).toThrow(TypeError);
		expect(() => assessVbaModules([item, { ...item, name: ' tools ' }])).toThrow(TypeError);
		for (const name of [' ', 'Sheet\n1', 'Bad\u0000Name', 'C1\u0085']) {
			expect(() => assessVbaModules([{ ...item, name }])).toThrow(TypeError);
		}
		// @ts-expect-error Invalid kind from an untyped caller.
		expect(() => assessVbaModules([{ ...item, kind: 'unknown' }])).toThrow(TypeError);
		// @ts-expect-error Source must be original text.
		expect(() => assessVbaModules([{ ...item, source: 123 }])).toThrow(TypeError);
	});
});

describe('static migration boundaries', () => {
	it('nominates only a complete direct wrapper with the same argument and result', () => {
		expect(inspect(wrapper.replace('Abs', 'Sqr')).nativeFunction).toBe('SQRT');
		for (const change of ['VBA.Abs(X) + 1', 'X * X', 'VBA.Abs(2)']) {
			expect(inspect(wrapper.replace('VBA.Abs(X)', change))).toMatchObject({
				verdict: 'RewriteRequired', nativeFunction: null
			});
		}
		expect(inspect(wrapper + '\nSub More()\nMsgBox "Extra"\nEnd Sub').verdict).toBe('RewriteRequired');
	});

	it('ignores comments, quoted keywords, doubled quotes and identifier substrings', () => {
		const source = [
			'Sub ShellNotes()', '  Rem Declare Function', "  ' Open file For Output As #1",
			'  MsgBox "Don\'t ""CreateObject"" or Shell: Rem Kill" : Rem GetObject',
			"  Debug.Print \"ExecuteExcel4Macro\" ' Application.Run", 'End Sub'
		].join('\r');
		expect(inspect(source).verdict).toBe('RewriteRequired');
		expect(inspect(source).findings.every(item => item.category === 'syntax')).toBe(true);
	});

	it('preserves mixed line endings, spacing and full continued statements as evidence', () => {
		const evidence = '\tSet client = cReAtEoBjEcT( _\r\n  "MSXML2.ServerXMLHTTP.6.0")  \' note ';
		const source = 'Sub Check()\r\n\n' + evidence + '\rEnd Sub\n';
		const result = inspect(source);
		expect(result.source).toBe(source);
		expect(result.verdict).toBe('Blocked');
		for (const category of ['com', 'network']) {
			expect(result.findings).toContainEqual({ category, line: 3, endLine: 4, text: evidence });
		}
	});

	for (const [line, category] of [
		['Private Declare PtrSafe Function Sample Lib "fixture" () As Long', 'api'],
		['Set app = GetObject(, "Word.Application")', 'com'],
		['Dim app As New Excel.Application', 'com'],
		['Shell "fixture"', 'process'],
		['ActiveDocument.FollowHyperlink target', 'network'],
		['Set client = CreateObject("WinHttp.WinHttpRequest.5.1")', 'network'],
		['Open path For Input As #1', 'filesystem'],
		['Set files = CreateObject("Scripting.FileSystemObject")', 'filesystem'],
		['Application.ExecuteExcel4Macro "GET.CELL(1)"', 'xlm4'],
		['=EXEC("fixture")', 'xlm4']
	]) {
		it(`blocks ${category} even alongside an unresolved call and native candidate`, () => {
			expect(inspect(line).verdict).toBe('Blocked');
			const result = inspect(wrapper + '\nApplication.Run target\n' + line);
			expect(result.verdict).toBe('Blocked');
			expect(result.nativeFunction).toBeNull();
			expect(result.findings).toContainEqual({ category, line: 7, endLine: 7, text: line });
		});
	}

	it('blocks standalone XLM4 file operations even in a VBA export', () => {
		for (const text of ['=FOPEN("fixture")', '=FWRITE(1,"fixture")', '=FREAD(1,2)', '=FCLOSE(1)']) {
			const result = inspect(text);
			expect(result).toMatchObject({ verdict: 'Blocked', nativeFunction: null });
			for (const category of ['xlm4', 'filesystem']) {
				expect(result.findings).toContainEqual({ category, line: 1, endLine: 1, text });
			}
		}
	});

	it('blocks legacy sheets by kind, including empty sheets, and records overlapping dependencies', () => {
		expect(inspect('', 'xlm4').verdict).toBe('Blocked');
		const sheet = inspect('A1 =REGISTER("fixture")\nA2 =EXEC("fixture")\nA3 =FOPEN("fixture")', 'xlm4');
		expect(sheet.findings.filter(item => item.category === 'xlm4')).toHaveLength(3);
		expect(sheet.findings.map(item => item.category)).toEqual(
			expect.arrayContaining(['api', 'process', 'filesystem'])
		);
	});

	it('holds incomplete, dynamic, unresolved and malformed inputs for manual review', () => {
		for (const source of [
			'', "' comment only", wrapper.replace('End Function', ''), wrapper.replace('Abs', 'ExternalUdf'),
			wrapper.replace('VBA.Abs(X)', 'UnknownValue'), wrapper.replace('Abs(X)', 'Abs(X'),
			wrapper + '\u0000', 'Sub A()\nCallByName target, method, 1\nEnd Sub',
			'Sub A()\nMsgBox "unterminated\nEnd Sub', 'Sub A()\nMysteryCommand\nEnd Sub'
		]) {
			expect(inspect(source)).toMatchObject({ source, verdict: 'ManualReview', nativeFunction: null });
		}
	});
});
