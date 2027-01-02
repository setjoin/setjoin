import { SvelteMap, SvelteSet } from 'svelte/reactivity';

/** Static inventory of named, already exported text. No Office host or execution path. */
export interface VbaModule {
	readonly name: string;
	readonly kind: 'vba' | 'xlm4';
	readonly source: string;
}

export type MigrationVerdict = 'NativeReplacement' | 'RewriteRequired' | 'ManualReview' | 'Blocked';

const blockers = [
	'api', 'com', 'process', 'network', 'filesystem', 'xlm4'
] as const;
export type VbaDependency = (typeof blockers)[number] |
	'syntax' | 'objectModel' | 'udf' | 'event' | 'dynamic' | 'unknown';

export interface VbaFinding {
	readonly category: VbaDependency;
	/** Inclusive, one-based physical lines in the unmodified source. */
	readonly line: number;
	readonly endLine: number;
	readonly text: string;
}

export interface VbaModuleAssessment extends VbaModule {
	readonly findings: readonly VbaFinding[];
	readonly verdict: MigrationVerdict;
	readonly nativeFunction: string | null;
}

type Counts = Record<MigrationVerdict, number>;
export interface VbaAssessment {
	readonly modules: readonly VbaModuleAssessment[];
	readonly counts: Readonly<Counts>;
	readonly summary: Readonly<Record<'en' | 'zh' | 'de', string>>;
	readonly comparison: 'pending';
	readonly retainOriginalEnvironment: true;
}

type Evidence = Omit<VbaFinding, 'category'>;
type Statement = Evidence & { readonly code: string };

// Keep offsets into the original, including mixed CRLF, LF and CR. Strip comments
// only outside strings. Doubled quotes belong to the surrounding literal.
function* statements(source: string, xlm: boolean): Generator<Statement> {
	let line = 1;
	let start = 0;
	let parts: string[] = [];
	let endLine = 0;
	for (const match of source.matchAll(/([^\r\n]*)(?:\r\n?|\n|$)/g)) {
		const raw = match[1];
		const end = match.index + raw.length;
		endLine++;
		const clean = xlm ? raw : raw.replace(/"(?:""|[^"])*(?:"|$)|'.*|(?:^|:)\s*Rem\b.*/gis,
			token => token.startsWith('"') ? token : '');
		if (!xlm && /\s_\s*$/.test(clean) && end < source.length) {
			parts.push(clean.trimEnd().slice(0, -1));
			continue;
		}
		parts.push(clean);
		const code = parts.join('').trim();
		if (code) yield { code, line, endLine, text: source.slice(start, end) };
		parts = [];
		start = match.index + match[0].length;
		line = endLine + 1;
	}
}

const rules: readonly [VbaDependency, RegExp][] = [
	['api', /\b(?:Declare|AddressOf|PtrSafe)\b/i],
	['com', /\b(?:CreateObject|GetObject|COMAddIns|ActiveXObject|OleObjects|ADODB|MSXML2|WinHttp|Scripting|WScript)\b|\b(?:As|New)\s+(?:Excel|Word|Outlook|PowerPoint)\.Application\b/i],
	['process', /\b(?:Shell|ShellExecute\w*|CreateProcess\w*|DDE\w*|SendKeys|AppActivate)\b/i],
	['network', /\b(?:XMLHTTP\w*|ServerXMLHTTP\w*|WinHttp\w*|InternetOpen\w*|URLDownloadToFile\w*|FollowHyperlink|WebService|QueryTables|Winsock)\b/i],
	['filesystem', /\b(?:FileSystemObject|OpenTextFile|CreateTextFile|Kill|FileCopy|MkDir|RmDir|ChDir|ChDrive|Dir|FileLen|FileDateTime|GetAttr|SetAttr|FreeFile|SaveAs\w*|SaveCopyAs)\b/i],
	['filesystem', /\bFor\s+(?:Input|Output|Append|Binary|Random)\b|\b(?:Close|Print|Write|Get|Put|Input)\s*#|\b(?:Workbooks|Documents)\s*\.\s*Open\b/i],
	['xlm4', /\b(?:ExecuteExcel4Macro|Excel4MacroSheets|Excel4IntlMacroSheets|xlExcel4MacroSheet|xlExcel4IntlMacroSheet)\b/i],
	['dynamic', /\b(?:Run|CallByName|Evaluate|OnTime|OnKey|ExecuteGlobal)\b/i],
	['objectModel', /\b(?:Application|WorksheetFunction|Workbooks?|ActiveWorkbook|ThisWorkbook|Worksheets?|Sheets?|ActiveSheet|Range|Cells|Selection|Documents?|ThisDocument|ActiveDocument|Bookmarks|Paragraphs)\b/i]
];

function inspectCode(statement: Statement, categories: Set<VbaDependency>): string {
	// Recognize literal automation class arguments without treating arbitrary
	// displayed text as a call or including literal contents in syntax matches.
	const strings = /(\b(?:CreateObject|GetObject)\s*(?:\(\s*)?(?:,\s*)?)?("(?:""|[^"])*("|$))/gi;
	const code = statement.code.replace(strings, (_, call: string | undefined, literal: string, close: string) => {
		if (!close) categories.add('unknown');
		if (call) {
			if (/^"(?:MSXML2?\.(?:Server)?XMLHTTP|Microsoft\.XMLHTTP|WinHttp\.|Winsock\.)/i.test(literal)) {
				categories.add('network');
			}
			if (/^"Scripting\.FileSystemObject"/i.test(literal)) categories.add('filesystem');
			if (/^"(?:WScript\.Shell|Shell\.Application)"/i.test(literal)) categories.add('process');
		}
		return (call ?? '') + '""';
	});
	for (const [category, pattern] of rules) {
		if (pattern.test(code)) categories.add(category);
	}
	return code;
}

const nativeFunctions = new SvelteMap<string, string>([
	['abs', 'ABS'], ['sqr', 'SQRT'], ['sgn', 'SIGN'], ['int', 'INT']
]);

// Only nominate a single direct numeric wrapper. Even this needs independent
// comparison for coercion, errors, argument handling and trigger order.
function nativeCandidate(lines: readonly string[]): string | null {
	if (lines.length !== 3 || !/^End\s+Function$/i.test(lines[2])) return null;
	const signature = /^(?:public\s+)?function\s+([a-z]\w*)\s*\(\s*(?:byval\s+)?([a-z]\w*)\s+as\s+double\s*\)\s+as\s+double$/.exec(lines[0]);
	const body = /^(\w+)\s*=\s*(?:VBA\.)?(\w+)\s*\(\s*(\w+)\s*\)$/i.exec(lines[1]);
	if (!signature || !body || signature[1] !== body[1] || signature[2] !== body[3] ||
		signature[1] === signature[2] || signature[1] === body[2] || signature[2] === body[2]) return null;
	return nativeFunctions.get(body[2]) ?? null;
}

const declaration = /^(?:(?:public|private|friend|static)\s+)?(sub|function)\s+([\p{L}_][\p{L}\p{N}_]*)\s*\(([^()]*)\)(?:\s+as\s+\w+)?$/u;
const eventName = /^(?:(?:workbook|worksheet|document|application|userform|class)_.+|auto_?(?:open|close|new|exec|exit))$/i;

// A bare identifier on the right can itself be a parameterless function.
// Stay within a small vocabulary of local values and Office members.
const bodyNames = new SvelteSet([
	'true', 'false', 'msgbox', 'debug', 'print', 'vba', 'set', 'application', 'thisworkbook',
	'activeworkbook', 'activesheet', 'activedocument', 'thisdocument', 'selection', 'range',
	'cells', 'worksheets', 'sheets', 'workbooks', 'documents', 'value', 'value2', 'text',
	'content', 'select', 'activate', 'clearcontents', 'typetext', 'screenupdating', 'enableevents'
]);

function knownBody(code: string, locals: Set<string>): boolean {
	const variable = /^dim\s+(\w+)(?:\s+as\s+\w+)?$/.exec(code);
	if (variable) {
		locals.add(variable[1]);
		return true;
	}
	if (!/^[\p{L}_]/u.test(code) || /[=+*/-]$/.test(code)) return false;
	for (const [name] of code.matchAll(/[\p{L}_][\p{L}\p{N}_]*/gu)) {
		if (!locals.has(name) && !nativeFunctions.has(name) && !bodyNames.has(name)) return false;
	}
	let depth = 0;
	for (const char of code) {
		if (char === '(') depth++;
		if (char === ')' && --depth < 0) return false;
	}
	return depth === 0;
}

function assessModule({ name, kind, source }: VbaModule): VbaModuleAssessment {
	const findings: VbaFinding[] = [];
	const seen = new SvelteSet<VbaDependency>();
	const lines: string[] = [];
	const locals = new SvelteSet<string>();
	const xlm = kind === 'xlm4';
	let procedure: string | undefined;
	function record(category: VbaDependency, { line, endLine, text }: Evidence) {
		seen.add(category);
		findings.push(Object.freeze({ category, line, endLine, text }));
	}

	for (const statement of statements(source, xlm)) {
		const categories = new SvelteSet<VbaDependency>();
		const code = inspectCode(statement, categories).toLowerCase();
		if (xlm || /^=\s*(?:exec|call|register(?:\.id)?|get\.cell|f(?:open|write|read|close)|halt)\s*\(/.test(code)) {
			categories.add('xlm4');
			if (/\bexec\s*\(/.test(code)) categories.add('process');
			if (/\b(?:call|register(?:\.id)?)\s*\(/.test(code)) categories.add('api');
			if (/\bf(?:open|write|read|close)\s*\(/.test(code)) categories.add('filesystem');
		} else if (procedure || !/^(?:option\s+explicit|attribute\s+vb_name\s*=\s*"")$/.test(code)) {
			lines.push(code);
			const header = declaration.exec(code);
			const footer = /^end\s+(sub|function)$/.exec(code);
			if (header) {
				if (procedure) categories.add('unknown');
				procedure = header[1];
				locals.clear();
				locals.add(header[2]);
				for (const param of header[3].split(',')) {
					if (!param.trim()) continue;
					const arg = /^(?:by(?:val|ref)\s+)?(\w+)(?:\s+as\s+\w+)?$/.exec(param.trim());
					if (arg) locals.add(arg[1]);
					else categories.add('unknown');
				}
				categories.add('syntax');
				if (procedure === 'function') categories.add('udf');
				else if (eventName.test(header[2])) categories.add('event');
			} else if (footer) {
				if (procedure !== footer[1]) categories.add('unknown');
				procedure = undefined;
				categories.add('syntax');
			} else if (procedure && knownBody(code, locals)) {
				categories.add('syntax');
			} else {
				categories.add('unknown');
			}
			if (/:|\s_$/.test(code)) categories.add('unknown');
		}
		for (const category of categories) record(category, statement);
	}

	if (!findings.length || procedure || /\p{Cc}/u.test(source.replace(/[\t\r\n]/g, ''))) {
		const whole = { line: 1, endLine: source.split(/\r\n?|\n/).length, text: source };
		record(xlm && !findings.length ? 'xlm4' : 'unknown', whole);
	}
	const blocked = blockers.some(category => seen.has(category));
	const review = seen.has('unknown') || seen.has('dynamic');
	const nativeFunction = blocked || review || seen.has('objectModel') ? null : nativeCandidate(lines);
	const verdict: MigrationVerdict = blocked ? 'Blocked' : review ? 'ManualReview' :
		nativeFunction ? 'NativeReplacement' : 'RewriteRequired';
	return Object.freeze({ name, kind, source, findings: Object.freeze(findings), verdict, nativeFunction });
}

export function assessVbaModules(input: readonly VbaModule[]): VbaAssessment {
	if (!Array.isArray(input) || !input.length) throw new TypeError('Expected named macro modules');
	const names = new SvelteSet<string>();
	const counts: Counts = { NativeReplacement: 0, RewriteRequired: 0, ManualReview: 0, Blocked: 0 };
	const modules = Array.from(input, (module: VbaModule) => {
		const { name, kind, source } = module;
		if (typeof name !== 'string' || !name.trim() || /\p{Cc}/u.test(name) ||
			typeof source !== 'string' || (kind !== 'vba' && kind !== 'xlm4')) {
			throw new TypeError('Invalid macro module');
		}
		const key = name.trim().toLowerCase();
		if (names.has(key)) throw new TypeError('Duplicate macro module name');
		names.add(key);
		const result = assessModule({ name, kind, source });
		counts[result.verdict]++;
		return result;
	});
	const { NativeReplacement: n, RewriteRequired: r, ManualReview: m, Blocked: b } = counts;
	const summary = Object.freeze({
		en: `Static inventory only. Native candidates ${n}, rewrite ${r}, manual review ${m}, blocked ${b}. No macros ran. Isolated comparison pending. Keep the original environment.`,
		zh: `仅静态盘点。原生替代候选 ${n}，需重写 ${r}，人工复核 ${m}，已阻止 ${b}。未运行宏，隔离对照待验。请保留原环境。`,
		de: `Nur statische Bestandsaufnahme. Native Alternativen (Kandidaten) ${n}, Neuentwicklung ${r}, manuelle Prüfung ${m}, blockiert ${b}. Keine Makros ausgeführt. Isolierter Vergleich ausstehend. Ursprüngliche Umgebung beibehalten.`
	});
	return Object.freeze({
		modules: Object.freeze(modules), counts: Object.freeze(counts), summary,
		comparison: 'pending', retainOriginalEnvironment: true
	} as const);
}
