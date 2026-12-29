import type { Locale } from '$lib/i18n';
import { offlineSource, type Check, type Outcome, type Source } from './scorecard';

interface Copy {
	title: string;
	guidance: string;
	invalid: string;
	filter: string;
	all: string;
	overall: string;
	shown: string;
	empty: string;
	run: string;
	outcome: Record<Outcome, string>;
	source: Record<Source, string>;
	check: Record<Check, string>;
}

export const copy: Record<Locale, Copy> = {
	en: {
		title: 'Wave 1 acceptance scorecard',
		guidance: 'Please review the offline comparisons and the Setjoin checks. Missing results remain pending. This preview cannot enable ERP.',
		invalid: 'The scorecard is unavailable. Please check for duplicate checks, incorrect sources or incomplete run records.',
		filter: 'Show results',
		all: 'All results',
		overall: 'Overall result',
		shown: 'Shown',
		empty: 'No checks match this filter.',
		run: 'Run',
		outcome: { pending: 'Pending', pass: 'Passed', fail: 'Failed' },
		source: { [offlineSource]: 'Reference version 20.0 · Offline comparisons', setjoin: 'Setjoin checks' },
		check: {
			ledger: 'Balance journal entries and close the fiscal period',
			sales: 'Convert a CRM opportunity to a sales order and invoice the customer',
			purchasing: 'Match the purchase order, goods receipt and vendor invoice',
			inventory: 'Reconcile stock after receipts, transfers and shipments',
			production: 'Consume components and record finished goods',
			workforce: 'Approve employee expenses and record timesheets',
			us: 'Calculate US sales tax and report 1099 payments',
			eu: 'Report EU VAT and prepare a Peppol invoice',
			banking: 'Reconcile bank transactions with ledger entries',
			china: 'Apply the default Chinese accounting rules, VAT and red-letter reversals',
			consolidation: 'Restrict consolidated reports to audited, read-only group access',
			isolation: 'Enforce tenant and company isolation with CompanyTx and forced RLS in one PostgreSQL 17 database',
			revocation: 'Revoke access to linked files and approvals across the suite',
			licensing: 'Verify license compliance and exclude code and data copied from the reference system',
			rollout: 'Keep ERP routes, APIs and reducers off by default'
		}
	},
	zh: {
		title: '第一阶段验收评分表',
		guidance: '请您核对离线比对结果及 Setjoin 检查结果。缺少结果的项目仍为待验证。此预览无法启用 ERP。',
		invalid: '无法显示评分表。请您检查项目是否重复、来源是否正确以及验证记录是否完整。',
		filter: '显示结果',
		all: '全部结果',
		overall: '总体验收结果',
		shown: '当前显示',
		empty: '没有符合筛选条件的项目。',
		run: '验证批次',
		outcome: { pending: '待验证', pass: '已通过', fail: '未通过' },
		source: { [offlineSource]: '参考版本 20.0 · 离线比对', setjoin: 'Setjoin 检查' },
		check: {
			ledger: '核对会计分录的借贷平衡并结账',
			sales: '将 CRM 商机转为销售订单并向客户开票',
			purchasing: '核对采购订单、收货单和供应商发票',
			inventory: '核对收货、调拨和发货后的库存',
			production: '记录生产领料和成品入库',
			workforce: '审批员工报销并登记工时',
			us: '计算美国销售税并申报 1099 款项',
			eu: '申报欧盟增值税并准备 Peppol 发票',
			banking: '核对银行流水和总账分录',
			china: '默认采用中国企业会计准则，核算增值税并处理红字冲销',
			consolidation: '仅允许获授权的集团角色以只读方式访问合并报表，并记录审计日志',
			isolation: '在单一 PostgreSQL 17 数据库中通过 CompanyTx 和强制行级安全策略隔离租户及公司',
			revocation: '同步撤销对关联文件和审批记录的访问权限',
			licensing: '排除从参考系统复制的代码和数据，并核实许可合规性',
			rollout: '默认关闭 ERP 路由、API 和数据库处理函数'
		}
	},
	de: {
		title: 'Abnahmeübersicht für Welle 1',
		guidance: 'Bitte prüfen Sie die Offline-Vergleiche und die Setjoin-Prüfungen. Fehlende Ergebnisse bleiben ausstehend. Diese Vorschau kann ERP nicht aktivieren.',
		invalid: 'Die Übersicht ist nicht verfügbar. Bitte prüfen Sie die Einträge auf Duplikate, falsche Quellen oder unvollständige Prüfprotokolle.',
		filter: 'Ergebnisse anzeigen',
		all: 'Alle Ergebnisse',
		overall: 'Gesamtergebnis',
		shown: 'Angezeigt',
		empty: 'Keine Prüfung entspricht diesem Filter.',
		run: 'Prüflauf',
		outcome: { pending: 'Ausstehend', pass: 'Bestanden', fail: 'Fehlgeschlagen' },
		source: { [offlineSource]: 'Referenzversion 20.0 · Offline-Vergleiche', setjoin: 'Setjoin-Prüfungen' },
		check: {
			ledger: 'Soll und Haben abgleichen und die Buchungsperiode abschließen',
			sales: 'Eine CRM-Verkaufschance in einen Auftrag umwandeln und die Rechnung stellen',
			purchasing: 'Bestellung, Wareneingang und Lieferantenrechnung abgleichen',
			inventory: 'Lagerbestand nach Wareneingang, Umlagerung und Versand abgleichen',
			production: 'Materialverbrauch und Fertigwaren buchen',
			workforce: 'Spesen genehmigen und Arbeitszeiten erfassen',
			us: 'US-Verkaufssteuer berechnen und Zahlungen mit Formular 1099 melden',
			eu: 'EU-Umsatzsteuer melden und eine Peppol-Rechnung erstellen',
			banking: 'Bankumsätze mit dem Hauptbuch abgleichen',
			china: 'Chinesische Rechnungslegung als Standard anwenden, Umsatzsteuer und Rotstornos buchen',
			consolidation: 'Konzernberichte auf protokollierten Lesezugriff für berechtigte Konzernrollen beschränken',
			isolation: 'Mandanten und Unternehmen mit CompanyTx und erzwungener RLS in einer einzigen PostgreSQL-17-Datenbank trennen',
			revocation: 'Zugriff auf verknüpfte Dateien und Genehmigungen anwendungsübergreifend entziehen',
			licensing: 'Lizenzen prüfen und Kopien von Code und Daten aus dem Referenzsystem ausschließen',
			rollout: 'ERP-Routen, APIs und Datenbankfunktionen standardmäßig deaktivieren'
		}
	}
};
