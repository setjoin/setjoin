<svelte:options runes={true} />

<script module lang="ts">
	import { parseCellReference } from '$lib/office/xlsxGridStore.svelte';

	const risks = {
		WebService: ['Web service', 'Web 服务', 'Webdienst'],
		Rtd: ['RTD', 'RTD', 'RTD'],
		Dde: ['DDE', 'DDE', 'DDE'],
		ExternalReference: ['External reference', '外部引用', 'Externer Verweis'],
		NetworkPath: ['Network path', '网络路径', 'Netzwerkpfad'],
		CsvInjection: ['CSV formula injection', 'CSV 公式注入', 'CSV-Formelinjektion'],
		NativeCall: ['Native code call', '本机代码调用', 'Nativer Codeaufruf'],
		RegisterId: ['Function registration', '函数注册', 'Funktionsregistrierung'],
		UnsafeHyperlink: ['Unsafe hyperlink', '不安全的超链接', 'Unsicherer Hyperlink'],
		UnsupportedFormula: ['Unsupported formula', '不支持的公式', 'Nicht unterstützte Formel'],
		InvalidText: ['Invalid text', '无效文本', 'Ungültiger Text'],
		LimitExceeded: ['Scan limit exceeded', '超出扫描限制', 'Prüflimit überschritten'],
		UnsupportedWorkbook: ['Unsupported workbook', '不支持的工作簿', 'Nicht unterstützte Arbeitsmappe'],
		Package: ['Workbook package risk', '工作簿文件风险', 'Risiko im Dateipaket']
	} as const;

	/** Presentation of formula_security_guard::Source. Indices are zero-based, addresses use A1. */
	export type XlsxSecuritySource =
		| { kind: 'Workbook' }
		| { kind: 'Cell'; sheetIndex: number; address: string }
		| { kind: 'DefinedName'; index: number }
		| { kind: 'Validation' | 'ConditionalFormat'; sheet: number; rule: number }
		| { kind: 'TableColumn'; table: number; column: number }
		| { kind: 'PivotCalculatedField'; pivot: number; field: number }
		| { kind: 'PivotCalculatedItem'; pivot: number; item: number };

	export interface XlsxSecurityFinding {
		readonly risk: keyof typeof risks;
		readonly source: XlsxSecuritySource;
		/** Optional function identifier for external references. Never supply formula text. */
		readonly functionName?: string;
	}

	export interface XlsxSecurityScanReport {
		readonly findings: readonly XlsxSecurityFinding[];
	}

	const copy = {
		title: ['Formula security scan', '公式安全扫描', 'Sicherheitsprüfung für Formeln'],
		unavailable: [
			'Scan unavailable. Please keep formulas disabled until the workbook has been checked.',
			'扫描结果不可用。请您在工作簿检查完成前不要启用公式。',
			'Prüfung nicht verfügbar. Lassen Sie Formeln deaktiviert, bis die Arbeitsmappe geprüft wurde.'
		],
		empty: ['The scan reported no risks.', '扫描未报告风险。', 'Die Prüfung hat keine Risiken gemeldet.'],
		blocked: [
			'Risks detected. Please keep formulas disabled and review the findings.',
			'检测到风险。请您先查看扫描结果，暂勿启用公式。',
			'Risiken erkannt. Lassen Sie Formeln deaktiviert und prüfen Sie die Befunde.'
		],
		findings: ['Findings', '风险项', 'Befunde'],
		indices: ['Indices start at 0.', '索引从 0 开始。', 'Indizes beginnen bei 0.'],
		sheet: ['Sheet', '工作表', 'Blatt'],
		cell: ['Cell', '单元格', 'Zelle'],
		table: ['Table', '表格', 'Tabelle'],
		column: ['Column', '列', 'Spalte'],
		pivot: ['Pivot table', '数据透视表', 'Pivot-Tabelle'],
		PivotCalculatedField: ['Calculated field', '计算字段', 'Berechnetes Feld'],
		PivotCalculatedItem: ['Calculated item', '计算项', 'Berechnetes Element'],
		Workbook: ['Workbook', '工作簿', 'Arbeitsmappe'],
		DefinedName: ['Defined name', '定义的名称', 'Definierter Name'],
		Validation: ['Validation rule', '验证规则', 'Gültigkeitsregel'],
		ConditionalFormat: ['Conditional formatting rule', '条件格式规则', 'Regel zur bedingten Formatierung'],
		hidden: ['Content hidden', '内容已隐藏', 'Inhalt ausgeblendet'],
		target: ['Target hidden', '目标已隐藏', 'Ziel ausgeblendet'],
		injection: [
			'Spreadsheet software may interpret this text as a formula.',
			'电子表格软件可能将此文本识别为公式。',
			'Tabellenprogramme können diesen Text als Formel auswerten.'
		],
		about: ['How to read the results', '如何解读结果', 'Hinweise zu den Ergebnissen'],
		scope: [
			'The scan reports the first location for each risk. It does not run formulas or open links. A scan cannot guarantee that a workbook is safe.',
			'扫描仅报告每类风险首次出现的位置，不会运行公式或打开链接。扫描无法保证工作簿安全。',
			'Die Prüfung zeigt die erste Fundstelle jedes Risikos. Sie führt keine Formeln aus und öffnet keine Links. Sie kann die Sicherheit der Arbeitsmappe nicht garantieren.'
		]
	} as const;

	const cubeFunctions = [
		'CUBEMEMBER', 'CUBEMEMBERPROPERTY', 'CUBEKPIMEMBER', 'CUBERANKEDMEMBER',
		'CUBESET', 'CUBESETCOUNT', 'CUBEVALUE'
	];

	function index(value: number) {
		return Number.isSafeInteger(value) && value >= 0;
	}

	function stripControls(text: string) {
		return text.replace(/[\p{Cc}\p{Cf}\p{Bidi_Control}]/gu, '');
	}
</script>

<script lang="ts">
	import { Badge } from '$lib/components/ui';
	import { locale as appLocale, type Locale } from '$lib/i18n';

	let { report, locale, revoked = false }: {
		report: XlsxSecurityScanReport | null;
		locale?: Locale;
		revoked?: boolean;
	} = $props();

	const uid = $props.id();
	const requested = $derived(locale ?? $appLocale);
	const language = $derived(requested === 'zh' || requested === 'de' ? requested : 'en');
	const column = $derived(({ en: 0, zh: 1, de: 2 } as const)[language]);
	const label = (key: keyof typeof copy) => copy[key][column];

	function location(source: XlsxSecuritySource): string | null {
		switch (source?.kind) {
			case 'Workbook': return label('Workbook');
			case 'Cell': {
				if (!index(source.sheetIndex) || typeof source.address !== 'string' || source.address.length > 32) return null;
				const address = stripControls(source.address);
				if (!parseCellReference(address)) return null;
				return label('sheet') + ' ' + source.sheetIndex + ' · ' + label('cell') + ' ' + address;
			}
			case 'DefinedName':
				return index(source.index) ? label('DefinedName') + ' ' + source.index : null;
			case 'Validation':
			case 'ConditionalFormat':
				if (!index(source.sheet) || !index(source.rule)) return null;
				return label('sheet') + ' ' + source.sheet + ' · ' + label(source.kind) + ' ' + source.rule;
			case 'TableColumn':
				if (!index(source.table) || !index(source.column)) return null;
				return label('table') + ' ' + source.table + ' · ' + label('column') + ' ' + source.column;
			case 'PivotCalculatedField':
			case 'PivotCalculatedItem': {
				const part = source.kind === 'PivotCalculatedField' ? source.field : source.item;
				if (!index(source.pivot) || !index(part)) return null;
				return label('pivot') + ' ' + source.pivot + ' · ' + label(source.kind) + ' ' + part;
			}
			default: return null;
		}
	}

	// ScanReport has no expressions. Only render fixed summaries and known function names.
	function summary({ risk, functionName }: XlsxSecurityFinding) {
		switch (risk) {
			case 'WebService': return 'WEBSERVICE(…)';
			case 'Rtd': return 'RTD(…)';
			case 'Dde': return 'DDE(…)';
			case 'RegisterId': return 'REGISTER.ID(…)';
			case 'UnsafeHyperlink': return 'HYPERLINK(…)';
			case 'CsvInjection': return label('injection');
			case 'ExternalReference': {
				if (typeof functionName === 'string' && functionName.length <= 32) {
					const name = stripControls(functionName).toUpperCase();
					const cube = cubeFunctions.find(value => value === name);
					if (cube) return cube + '(…)';
				}
				return label('target');
			}
			case 'NetworkPath': return label('target');
			default: return label('hidden');
		}
	}

	const rows = $derived.by(() => {
		if (revoked || !report || typeof report !== 'object' || Array.isArray(report) ||
			!Object.hasOwn(report, 'findings') || !Array.isArray(report.findings)) return null;
		// The guard records one source per risk, including distinct package subtypes.
		const findings: readonly XlsxSecurityFinding[] = report.findings;
		if (findings.length > 64) return null;
		const result = [];
		for (const finding of findings) {
			if (typeof finding?.risk !== 'string' || finding.risk.length > 32 || !Object.hasOwn(risks, finding.risk)) return null;
			const place = location(finding.source);
			if (!place) return null;
			const { kind } = finding.source;
			const pivot = kind === 'PivotCalculatedField' || kind === 'PivotCalculatedItem';
			result.push({ risk: risks[finding.risk][column], place, pivot, summary: summary(finding) });
		}
		return result;
	});
</script>

<section lang={language} aria-labelledby="{uid}-title">
	<h2 id="{uid}-title">{label('title')}</h2>
	{#if !rows}
		<p role="alert">{label('unavailable')}</p>
	{:else if rows.length === 0}
		<p role="status">{label('empty')}</p>
	{:else}
		<p role="alert">{label('blocked')} {label('findings')} · {rows.length}</p>
		<p class="hint">{label('indices')}</p>
		<ul aria-label={label('findings')}>
			{#each rows as row (row)}
				<li>
					<div class="source">
						<Badge variant="danger" dot label={row.risk} />
						{#if row.pivot}
							<Badge variant="warning" label={row.place} />
						{:else}
							<strong><bdi dir="auto">{row.place}</bdi></strong>
						{/if}
					</div>
					<bdi dir="auto">{row.summary}</bdi>
				</li>
			{/each}
		</ul>
	{/if}
	<details>
		<summary>{label('about')}</summary>
		<p>{label('scope')}</p>
	</details>
</section>

<style>
	section {
		background: var(--surface-card);
		color: var(--text-primary);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		padding: var(--space-3);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	h2, p, ul { margin: 0; }
	h2 { font-size: var(--text-lg); }
	p { margin-block-start: var(--space-2); }
	[role='alert'] { color: var(--danger-fg); }
	.hint, details p, li > bdi { color: var(--text-secondary); }
	ul { padding: 0; list-style: none; }
	li, details {
		border-block-start: 1px solid var(--border-default);
		margin-block-start: var(--space-2);
		padding-block-start: var(--space-2);
	}
	.source {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2);
		margin-block-end: var(--space-1);
	}
	strong { font-weight: var(--weight-semibold); }
	.source > :global(span), summary {
		height: auto;
		white-space: normal;
		font-size: var(--text-sm);
		padding-block: var(--space-1);
	}
	summary {
		min-height: var(--control-height);
		padding-inline: var(--space-2);
		border-radius: var(--radius-sm);
		cursor: pointer;
	}
	summary:hover { background: var(--surface-hover); }
	summary:active { background: var(--surface-pressed); }

	@media (pointer: coarse), (max-width: 767px) {
		summary {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		summary:focus-visible { outline: none; box-shadow: var(--focus-ring); }
	}

	@media (forced-colors: active) {
		section, li, details {
			border-color: ButtonBorder;
			color: CanvasText;
			box-shadow: none;
		}
		[role='alert'], .hint, details p, li > bdi { color: CanvasText; }
		summary:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: 2px;
			box-shadow: none;
		}
	}
</style>
