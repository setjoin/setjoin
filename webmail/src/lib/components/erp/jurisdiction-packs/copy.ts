import type { Locale } from '$lib/i18n';
import type { JurisdictionPack } from './jurisdictionPacks';

type Code = JurisdictionPack['code'];
type Feature = JurisdictionPack['features'][number];

interface Copy {
	title: string;
	prompt: string;
	regions: Record<Code, string>;
	tiers: Record<JurisdictionPack['tier'], string>;
	vatRates: string;
	details: Record<Feature, [label: string, description: string]>;
	sources: string;
	references: Record<Code, string>;
	provenance: string;
}

export const packCopy: Record<Locale, Copy> = {
	en: {
		title: 'Jurisdiction packs',
		prompt: 'Select a jurisdiction to preview its pack. Your company settings will stay unchanged.',
		regions: { CN: 'China', US: 'United States', EU: 'European Union' },
		tiers: { enhanced: 'Enhanced pack', standard: 'Standard baseline' },
		vatRates: 'VAT rates',
		details: {
			cas: ['Chart of accounts', 'Chinese Accounting Standards for Business Enterprises (CAS)'],
			redStorno: ['Reversals', 'Red-storno vouchers'],
			eInvoiceSlot: ['E-invoicing', 'Reserved slot for digital invoices and red-letter confirmations'],
			extensions: [
				'Other reserved extensions',
				'Corporate income tax reconciliation, social insurance and individual income tax deductions',
			],
			salesTax: ['Sales tax', 'State and local sales tax rules'],
			form1099: ['Reporting', 'IRS Form 1099 information returns'],
			euVat: ['VAT', 'Rates and reverse charge by member state'],
			peppol: ['E-invoicing', 'Peppol BIS Billing 3.0'],
		},
		sources: 'Public references',
		references: {
			CN: 'Ministry of Finance CAS application guidance and PRC VAT Law, Article 10, effective',
			US: 'IRS instructions for Forms 1099-MISC and 1099-NEC. US Supreme Court ruling in South Dakota v. Wayfair, Inc.,',
			EU: 'OpenPeppol BIS Billing 3.0 and Council Directive 2006/112/EC of',
		},
		provenance: 'Clean-room implementation based on public standards and tax law. No code or assets from other ERP systems are included.',
	},
	zh: {
		title: '财税本地化包',
		prompt: '请选择您要预览的国家或地区。此操作不会更改贵公司的设置。',
		regions: { CN: '中国', US: '美国', EU: '欧盟' },
		tiers: { enhanced: '增强版', standard: '标准基础版' },
		vatRates: '增值税税率',
		details: {
			cas: ['会计科目表', '企业会计准则（CAS）'],
			redStorno: ['冲销方式', '红字冲销凭证'],
			eInvoiceSlot: ['电子发票', '已预留数电票及红字确认信息接口'],
			extensions: ['其他预留接口', '企业所得税汇算清缴、社会保险及个人所得税扣缴'],
			salesTax: ['销售税', '州及地方销售税规则'],
			form1099: ['信息申报', '美国国税局（IRS）1099 系列表格'],
			euVat: ['增值税', '各成员国税率及反向征税规则'],
			peppol: ['电子发票', 'Peppol BIS Billing 3.0'],
		},
		sources: '公开依据',
		references: {
			CN: '财政部《企业会计准则应用指南》及《中华人民共和国增值税法》第十条，增值税法施行日期为',
			US: '美国国税局 1099-MISC 和 1099-NEC 表格说明及美国最高法院对南达科他州诉 Wayfair 公司案的判决，判决日期为',
			EU: 'OpenPeppol BIS Billing 3.0 及欧盟理事会第 2006/112/EC 号指令，指令通过日期为',
		},
		provenance: '本地化包依据公开会计准则和税法独立开发，未使用其他 ERP 系统的代码或资源。',
	},
	de: {
		title: 'Länder- und Regionalpakete',
		prompt: 'Wählen Sie eine Region für die Vorschau. Ihre Unternehmenseinstellungen bleiben unverändert.',
		regions: { CN: 'China', US: 'Vereinigte Staaten', EU: 'Europäische Union' },
		tiers: { enhanced: 'Erweitertes Paket', standard: 'Standardpaket' },
		vatRates: 'Umsatzsteuersätze',
		details: {
			cas: ['Kontenplan', 'Chinesische Rechnungslegungsstandards für Unternehmen (CAS)'],
			redStorno: ['Stornierung', 'Rotstorno-Belege'],
			eInvoiceSlot: ['E-Rechnungen', 'Reservierte Schnittstelle für digitale Rechnungen und Stornobestätigungen'],
			extensions: [
				'Weitere geplante Erweiterungen',
				'Körperschaftsteuerabgleich sowie Abzüge für Sozialversicherung und Einkommensteuer',
			],
			salesTax: ['Verkaufssteuer', 'Regelungen der Bundesstaaten und Gemeinden'],
			form1099: ['Meldewesen', 'IRS-Informationsmeldungen der Reihe 1099'],
			euVat: ['Umsatzsteuer', 'Steuersätze und Umkehr der Steuerschuldnerschaft je Mitgliedstaat'],
			peppol: ['E-Rechnungen', 'Peppol BIS Billing 3.0'],
		},
		sources: 'Öffentliche Quellen',
		references: {
			CN: 'CAS-Anwendungsleitlinien des Finanzministeriums und Artikel 10 des chinesischen Umsatzsteuergesetzes, in Kraft seit dem',
			US: 'IRS-Anleitungen zu den Formularen 1099-MISC und 1099-NEC sowie das Urteil des US Supreme Court in South Dakota v. Wayfair, Inc. vom',
			EU: 'OpenPeppol BIS Billing 3.0 und Richtlinie 2006/112/EG des Rates vom',
		},
		provenance: 'Die Pakete wurden unabhängig nach öffentlichen Standards und Steuergesetzen entwickelt. Sie enthalten weder Code noch Ressourcen aus anderen ERP-Systemen.',
	},
};
