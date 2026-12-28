import type { Locale } from '$lib/i18n';
import type { ErpModule } from './shellGate';

interface ShellCopy {
	title: string;
	off: string;
	unavailable: string;
	denied: string;
	asOf: string;
	navigation: string;
	choose: string;
	modules: Record<ErpModule, readonly [name: string, summary: string]>;
}

export const copy: Record<Locale, ShellCopy> = {
	en: {
		title: 'ERP preview',
		off: 'ERP is turned off.',
		unavailable: 'We could not verify your company access. Please check your session.',
		denied: 'No ERP modules are available for your role in this company.',
		asOf: 'Access as of',
		navigation: 'ERP modules',
		choose: 'Please select a module to preview its functions.',
		modules: {
			accounting: ['Accounting', 'Journal entries, account balances and fiscal periods.'],
			crm: ['CRM', 'Customer contacts, opportunities and follow-ups.'],
			sales: ['Sales', 'Quotations and sales orders.'],
			purchasing: ['Purchasing', 'Purchase orders, goods receipts and supplier invoices.'],
			inventory: ['Inventory', 'Stock levels, transfers and warehouse locations.'],
			manufacturing: ['Manufacturing', 'Bills of materials and production orders.'],
			hr: ['Human resources', 'Employee records and leave requests.'],
			expenses: ['Expenses', 'Receipts and expense claims.'],
			reports: ['Financial reports', 'Financial statements and statutory tax reports.'],
			consolidation: ['Consolidation', 'Read-only group financial statements.']
		}
	},
	zh: {
		title: 'ERP 预览',
		off: 'ERP 已关闭。',
		unavailable: '无法验证您的公司访问权限。请检查您的登录状态。',
		denied: '您在该公司的角色没有可用的 ERP 模块。',
		asOf: '权限快照时间',
		navigation: 'ERP 模块',
		choose: '请选择您要预览的模块。',
		modules: {
			accounting: ['会计核算', '会计分录、科目余额和会计期间。'],
			crm: ['客户关系管理', '客户联系人、商机和跟进记录。'],
			sales: ['销售', '报价单和销售订单。'],
			purchasing: ['采购', '采购订单、收货单和供应商发票。'],
			inventory: ['库存', '库存数量、调拨和仓位。'],
			manufacturing: ['生产', '物料清单和生产订单。'],
			hr: ['人力资源', '员工档案和休假申请。'],
			expenses: ['费用报销', '报销凭证和报销申请。'],
			reports: ['财务报告', '财务报表和法定税务报告。'],
			consolidation: ['合并报表', '集团合并财务报表（只读）。']
		}
	},
	de: {
		title: 'ERP-Vorschau',
		off: 'ERP ist deaktiviert.',
		unavailable: 'Ihr Firmenzugriff konnte nicht bestätigt werden. Bitte prüfen Sie Ihre Sitzung.',
		denied: 'Für Ihre Rolle in diesem Unternehmen sind keine ERP-Module verfügbar.',
		asOf: 'Stand der Berechtigungen',
		navigation: 'ERP-Module',
		choose: 'Bitte wählen Sie ein Modul aus, um seine Funktionen anzusehen.',
		modules: {
			accounting: ['Buchhaltung', 'Buchungssätze, Kontensalden und Geschäftsjahre.'],
			crm: ['CRM', 'Kundenkontakte, Verkaufschancen und Wiedervorlagen.'],
			sales: ['Vertrieb', 'Angebote und Kundenaufträge.'],
			purchasing: ['Einkauf', 'Bestellungen, Wareneingänge und Lieferantenrechnungen.'],
			inventory: ['Lager', 'Bestände, Umlagerungen und Lagerorte.'],
			manufacturing: ['Fertigung', 'Stücklisten und Fertigungsaufträge.'],
			hr: ['Personalwesen', 'Personalakten und Urlaubsanträge.'],
			expenses: ['Spesen', 'Belege und Erstattungsanträge.'],
			reports: ['Finanzberichte', 'Jahresabschlüsse und gesetzliche Steuerberichte.'],
			consolidation: ['Konsolidierung', 'Konzernabschlüsse mit reinem Lesezugriff.']
		}
	}
};
