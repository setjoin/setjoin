import type { Locale } from '$lib/i18n';
import type { FamilyNames, Status } from './matrix';

type Copy = {
	title: string;
	scope: string;
	invalid: string;
	noReports: string;
	verified: string;
	reported: string;
	search: string;
	filter: string;
	all: string;
	clear: string;
	showing: string;
	empty: string;
	family: string;
	coverage: string;
	passed: string;
	failed: string;
	missing: string;
	external: string;
	cube: string;
	status: Record<Status, string>;
	names: FamilyNames;
};

export const copy: Record<Locale, Copy> = {
	en: {
		title: 'Excel formula compatibility',
		scope: 'Case counts cover reported families only. Checks compare calculations with Excel LTSC 2024 on Windows.',
		invalid: 'The report contains invalid or conflicting data. Check family IDs, statuses and case counts.',
		noReports: 'No comparison results have been supplied.',
		verified: 'Verified families',
		reported: 'Families reporting counts',
		search: 'Family name or ID',
		filter: 'Status',
		all: 'All statuses',
		clear: 'Clear filters',
		showing: 'Families shown',
		empty: 'No families match your filters.',
		family: 'ID and formula family',
		coverage: 'Checked / planned',
		passed: 'Passed',
		failed: 'Failed',
		missing: 'No data',
		external: 'Only ENCODEURL and a subset of FILTERXML run locally. Six external functions are blocked.',
		cube: 'No cube provider is available. Refusal checks do not verify calculations.',
		status: {
			verified: 'Verified', partial: 'Partial', unsupported: 'Unsupported', unverified: 'Unverified'
		},
		names: {
			X01: 'Conditional sums and rounding',
			X02: 'Numeric bounds and transforms',
			X03: 'Trigonometric and hyperbolic functions',
			X04: 'Matrices, combinatorics and series',
			X05: 'Random numbers and sequences',
			X06: 'Lookup and reference',
			X07: 'Filtering, sorting and unique values',
			X08: 'Array slicing, stacking and reshaping',
			X09: 'Conditionals and logic',
			X10: 'LET, LAMBDA and array callbacks',
			X11: 'Text and double-byte characters',
			X12: 'Text and number formatting',
			X13: 'Dates and times',
			X14: 'Descriptive statistics and conditional counts',
			X15: 'Variance and related statistics',
			X16: 'Regression and forecasting',
			X17: 'Continuous distributions',
			X18: 'Statistical tests and confidence intervals',
			X19: 'Discrete distributions and probability',
			X20: 'Cash flows, loans and rates',
			X21: 'Bonds and securities',
			X22: 'Depreciation and currency conversion',
			X23: 'Number bases, bits and units',
			X24: 'Complex numbers and special functions',
			X25: 'Information and sheet attributes',
			X26: 'Database functions',
			X27: 'Legacy statistics and rounding',
			X28: 'Web and external add-ins',
			X29: 'OLAP and cube functions'
		}
	},
	zh: {
		title: 'Excel 公式兼容性',
		scope: '仅统计已提交用例数量的函数组。验证时将计算结果与 Windows 版 Excel LTSC 2024 的结果进行比较。',
		invalid: '报告中的数据无效或相互矛盾。请您检查函数组编号、状态和用例数量。',
		noReports: '尚未提供比对结果。',
		verified: '已验证的函数组',
		reported: '已提交用例数量的函数组',
		search: '函数组名称或编号',
		filter: '状态',
		all: '全部状态',
		clear: '清除筛选条件',
		showing: '显示的函数组',
		empty: '没有符合您筛选条件的函数组。',
		family: '编号和函数组',
		coverage: '已检查 / 计划用例',
		passed: '通过',
		failed: '失败',
		missing: '暂无数据',
		external: '本地仅支持 ENCODEURL 和部分 FILTERXML 功能。六个外部函数已被禁用。',
		cube: '没有可用的多维数据集提供程序。拒绝执行的测试无法验证计算结果。',
		status: {
			verified: '已验证', partial: '部分验证', unsupported: '不支持', unverified: '未验证'
		},
		names: {
			X01: '条件求和与舍入',
			X02: '数值边界与变换',
			X03: '三角函数与双曲函数',
			X04: '矩阵、组合与级数',
			X05: '随机数与序列',
			X06: '查找与引用',
			X07: '筛选、排序与唯一值',
			X08: '数组切片、堆叠与重排',
			X09: '条件与逻辑',
			X10: 'LET、LAMBDA 与数组回调',
			X11: '文本与双字节字符',
			X12: '文本与数字格式',
			X13: '日期与时间',
			X14: '描述统计与条件计数',
			X15: '方差与相关统计量',
			X16: '回归与预测',
			X17: '连续分布',
			X18: '统计检验与置信区间',
			X19: '离散分布与概率',
			X20: '现金流、贷款与利率',
			X21: '债券与证券',
			X22: '折旧与货币换算',
			X23: '进制、位运算与单位',
			X24: '复数与特殊函数',
			X25: '信息与工作表属性',
			X26: '数据库函数',
			X27: '旧版统计与舍入',
			X28: '网络与外部加载项',
			X29: 'OLAP 与多维数据集函数'
		}
	},
	de: {
		title: 'Kompatibilität mit Excel-Formeln',
		scope: 'Die Fallzahlen umfassen nur gemeldete Gruppen. Die Berechnungen werden mit Excel LTSC 2024 unter Windows verglichen.',
		invalid: 'Der Bericht enthält ungültige oder widersprüchliche Daten. Prüfen Sie die Gruppen-IDs, den Status und die Fallzahlen.',
		noReports: 'Es liegen keine Vergleichsergebnisse vor.',
		verified: 'Verifizierte Gruppen',
		reported: 'Gruppen mit Fallzahlen',
		search: 'Gruppenname oder ID',
		filter: 'Status',
		all: 'Alle Statuswerte',
		clear: 'Filter zurücksetzen',
		showing: 'Angezeigte Gruppen',
		empty: 'Keine Gruppe entspricht Ihren Filtern.',
		family: 'ID und Funktionsgruppe',
		coverage: 'Geprüft / geplant',
		passed: 'Bestanden',
		failed: 'Fehlgeschlagen',
		missing: 'Keine Daten',
		external: 'Lokal funktionieren nur ENCODEURL und Teile von FILTERXML. Sechs externe Funktionen sind gesperrt.',
		cube: 'Es ist kein Cube-Anbieter verfügbar. Tests zur Ablehnung prüfen keine Berechnungen.',
		status: {
			verified: 'Verifiziert', partial: 'Teilweise verifiziert',
			unsupported: 'Nicht unterstützt', unverified: 'Ungeprüft'
		},
		names: {
			X01: 'Bedingte Summen und Rundung',
			X02: 'Zahlengrenzen und Transformationen',
			X03: 'Trigonometrische und hyperbolische Funktionen',
			X04: 'Matrizen, Kombinatorik und Reihen',
			X05: 'Zufallszahlen und Folgen',
			X06: 'Nachschlagen und Verweisen',
			X07: 'Filtern, Sortieren und eindeutige Werte',
			X08: 'Arrays aufteilen, stapeln und umformen',
			X09: 'Bedingungen und Logik',
			X10: 'LET, LAMBDA und Array-Rückruffunktionen',
			X11: 'Text und Doppelbytezeichen',
			X12: 'Text- und Zahlenformate',
			X13: 'Datum und Uhrzeit',
			X14: 'Deskriptive Statistik und bedingtes Zählen',
			X15: 'Varianz und verwandte Kennzahlen',
			X16: 'Regression und Prognosen',
			X17: 'Stetige Verteilungen',
			X18: 'Statistische Tests und Konfidenzintervalle',
			X19: 'Diskrete Verteilungen und Wahrscheinlichkeit',
			X20: 'Zahlungsströme, Darlehen und Zinsen',
			X21: 'Anleihen und Wertpapiere',
			X22: 'Abschreibung und Währungsumrechnung',
			X23: 'Zahlensysteme, Bits und Einheiten',
			X24: 'Komplexe Zahlen und spezielle Funktionen',
			X25: 'Informationen und Blatteigenschaften',
			X26: 'Datenbankfunktionen',
			X27: 'Ältere Statistik- und Rundungsfunktionen',
			X28: 'Web und externe Add-Ins',
			X29: 'OLAP- und Cube-Funktionen'
		}
	}
};
