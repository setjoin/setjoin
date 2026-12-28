import type { Locale } from '$lib/i18n';
import type { Jurisdiction, JurisdictionPack } from './packs';

type Topic = JurisdictionPack['tax' | 'workflow'];

interface Copy {
	title: string;
	notice: string;
	selector: string;
	regions: Record<Jurisdiction, string>;
	revision: string;
	unavailable: string;
	topics: Record<Topic, { title: string; detail: string; reference: string }>;
}

export const copy: Record<Locale, Copy> = {
	en: {
		title: 'Jurisdiction packs',
		notice: 'Please select a baseline pack to preview. This view does not change company settings, file tax returns or send invoices.',
		selector: 'Jurisdiction',
		regions: { US: 'United States', EU: 'European Union' },
		revision: 'Sample revision',
		unavailable: 'Pack missing or invalid. Please check the pack or select another jurisdiction.',
		topics: {
			salesTax: {
				title: 'Sales tax',
				detail: 'Identify the state and local taxing jurisdictions for the sale. Check whether the item is taxable and whether an exemption applies.',
				reference: 'Streamlined Sales and Use Tax Agreement, § 310 (sourcing)'
			},
			'1099': {
				title: 'Form 1099',
				detail: 'Group payments by payee and tax year. Review nonemployee compensation for Form 1099-NEC and other reportable payments for Form 1099-MISC.',
				reference: 'IRS instructions for Forms 1099-MISC and 1099-NEC'
			},
			vat: {
				title: 'Value added tax (VAT)',
				detail: 'Check the place of supply and the VAT status of both parties. Review the taxable amount, rate and VAT due or the reason for exemption or reverse charge.',
				reference: 'Council Directive 2006/112/EC, Article 226'
			},
			peppol: {
				title: 'Peppol e-invoicing',
				detail: 'Check the seller and buyer electronic addresses, invoice number, line amounts, VAT breakdown and total payable before transmission.',
				reference: 'OpenPeppol, Peppol BIS Billing 3.0 (EN 16931)'
			}
		}
	},
	zh: {
		title: '税务辖区规则包',
		notice: '请您选择要预览的基础规则包。预览不会更改公司设置、提交纳税申报或发送发票。',
		selector: '税务辖区',
		regions: { US: '美国', EU: '欧盟' },
		revision: '示例修订日期',
		unavailable: '规则包缺失或无效。请您检查规则包或选择其他税务辖区。',
		topics: {
			salesTax: {
				title: '销售税',
				detail: '请您确定该笔销售所属的州和地方税务辖区，并核实商品是否应税、是否适用免税规定。',
				reference: '《简化销售税和使用税协定》第 310 条（销售地认定）'
			},
			'1099': {
				title: '1099 系列表格',
				detail: '请您按收款人和纳税年度汇总付款，核对非雇员报酬是否应填报 1099-NEC 表，其他应申报款项是否应填报 1099-MISC 表。',
				reference: '美国国税局 1099-MISC 和 1099-NEC 表填报说明'
			},
			vat: {
				title: '增值税（VAT）',
				detail: '请您确认供应地及交易双方的增值税纳税身份，核对应税金额、税率和应纳税额，或核实免税或反向征税的依据。',
				reference: '欧盟理事会第 2006/112/EC 号指令第 226 条'
			},
			peppol: {
				title: 'Peppol 电子发票',
				detail: '发送前，请您核对买卖双方的电子地址、发票号码、各行金额、增值税明细和应付总额。',
				reference: 'OpenPeppol，Peppol BIS Billing 3.0（EN 16931）'
			}
		}
	},
	de: {
		title: 'Steuerpakete',
		notice: 'Wählen Sie ein Basispaket zur Vorschau aus. Die Vorschau ändert keine Unternehmenseinstellungen und versendet weder Steuererklärungen noch Rechnungen.',
		selector: 'Steuergebiet',
		regions: { US: 'Vereinigte Staaten', EU: 'Europäische Union' },
		revision: 'Beispielstand',
		unavailable: 'Das Paket fehlt oder ist ungültig. Prüfen Sie das Paket oder wählen Sie ein anderes Steuergebiet.',
		topics: {
			salesTax: {
				title: 'US-Verkaufssteuer (Sales Tax)',
				detail: 'Ermitteln Sie den zuständigen Bundesstaat und die örtlichen Steuergebiete. Prüfen Sie die Steuerpflicht des Artikels und mögliche Befreiungen.',
				reference: 'Streamlined Sales and Use Tax Agreement, § 310 (Ortsbestimmung)'
			},
			'1099': {
				title: 'Formular 1099',
				detail: 'Gruppieren Sie Zahlungen nach Empfänger und Steuerjahr. Prüfen Sie Vergütungen für Selbstständige für das Formular 1099-NEC und sonstige meldepflichtige Zahlungen für das Formular 1099-MISC.',
				reference: 'IRS-Ausfüllhinweise zu den Formularen 1099-MISC und 1099-NEC'
			},
			vat: {
				title: 'Mehrwertsteuer (MwSt.)',
				detail: 'Prüfen Sie den Leistungsort und den Steuerstatus beider Parteien. Prüfen Sie die Bemessungsgrundlage, den Steuersatz und den Steuerbetrag oder den Grund für eine Befreiung oder die Umkehr der Steuerschuld.',
				reference: 'Richtlinie 2006/112/EG des Rates, Artikel 226'
			},
			peppol: {
				title: 'Elektronische Rechnungen über Peppol',
				detail: 'Prüfen Sie vor dem Versand die elektronischen Adressen beider Parteien, die Rechnungsnummer, die Positionsbeträge, die Steueraufschlüsselung und den Zahlbetrag.',
				reference: 'OpenPeppol, Peppol BIS Billing 3.0 (EN 16931)'
			}
		}
	}
};
