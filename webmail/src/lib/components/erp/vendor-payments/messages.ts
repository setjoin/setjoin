import type { Locale } from '$lib/i18n';
import type { ReleaseIssue } from './vendorPaymentRun';

const en = {
	title: 'Vendor payment run',
	unavailable: 'This item is unavailable.',
	preview: 'Preview only. This check cannot release payments.',
	date: 'Payment date',
	preparer: 'Prepared by',
	releaser: 'Proposed releaser',
	missing: 'Missing',
	payments: 'Vendor payments',
	vendor: 'Vendor',
	invoice: 'Invoice ID',
	amount: 'Amount',
	declared: 'Declared total',
	calculated: 'Payment total',
	check: 'Check release',
	pending: 'Please review the payments and check the release conditions.',
	passed: 'Check passed. The totals match and the preparer and releaser are different.',
	blocked: 'Release blocked.',
	issues: {
		invalidRun: 'Please verify the run ID, payment date and currency.',
		empty: 'This run contains no payments.',
		invalidPayment: 'Each payment needs a vendor, an invoice ID and a positive amount in whole minor units.',
		currencyMismatch: 'All payments must use the currency of the run.',
		duplicateInvoice: 'An invoice appears more than once. Please remove duplicate payments.',
		invalidTotal: 'The declared total must be a positive amount in whole minor units.',
		totalMismatch: 'The payments do not add up to the declared total.',
		missingActors: 'Please specify both the preparer and the releaser.',
		sameActor: 'The preparer cannot release this run. Please select a different releaser.'
	} satisfies Record<ReleaseIssue, string>
};

export const messages = {
	en,
	zh: {
		title: '供应商批量付款',
		unavailable: '此项目不可用。',
		preview: '仅供预览。此检查不会放行付款。',
		date: '付款日期',
		preparer: '制单人',
		releaser: '拟放行人',
		missing: '未指定',
		payments: '供应商付款明细',
		vendor: '供应商',
		invoice: '发票编号',
		amount: '金额',
		declared: '申报总额',
		calculated: '付款合计',
		check: '检查放行条件',
		pending: '请您核对付款明细并检查放行条件。',
		passed: '检查通过。付款合计与申报总额一致，且制单人与放行人为不同人员。',
		blocked: '无法放行。',
		issues: {
			invalidRun: '请您核对批次编号、付款日期和币种。',
			empty: '本批次没有付款明细。',
			invalidPayment: '每笔付款必须包含供应商、发票编号和以最小货币单位表示的正整数金额。',
			currencyMismatch: '所有付款的币种必须与批次币种一致。',
			duplicateInvoice: '同一张发票出现多次。请您移除重复付款。',
			invalidTotal: '申报总额必须是以最小货币单位表示的正整数。',
			totalMismatch: '付款合计与申报总额不一致。',
			missingActors: '请您指定制单人和放行人。',
			sameActor: '制单人不能放行本批次付款。请您另选放行人。'
		}
	},
	de: {
		title: 'Zahlungslauf für Lieferanten',
		unavailable: 'Dieser Eintrag ist nicht verfügbar.',
		preview: 'Nur Vorschau. Diese Prüfung gibt keine Zahlungen frei.',
		date: 'Zahlungsdatum',
		preparer: 'Erstellt von',
		releaser: 'Vorgesehen für die Freigabe',
		missing: 'Fehlt',
		payments: 'Lieferantenzahlungen',
		vendor: 'Lieferant',
		invoice: 'Rechnungs-ID',
		amount: 'Betrag',
		declared: 'Angegebener Gesamtbetrag',
		calculated: 'Summe der Zahlungen',
		check: 'Freigabe prüfen',
		pending: 'Bitte prüfen Sie die Zahlungen und die Voraussetzungen für die Freigabe.',
		passed: 'Prüfung bestanden. Die Summen stimmen überein und das Vier-Augen-Prinzip ist erfüllt.',
		blocked: 'Freigabe gesperrt.',
		issues: {
			invalidRun: 'Bitte prüfen Sie die Lauf-ID, das Zahlungsdatum und die Währung.',
			empty: 'Dieser Zahlungslauf enthält keine Zahlungen.',
			invalidPayment: 'Jede Zahlung erfordert einen Lieferanten, eine Rechnungs-ID und einen positiven ganzzahligen Betrag in der kleinsten Währungseinheit.',
			currencyMismatch: 'Alle Zahlungen müssen in der Währung des Zahlungslaufs erfolgen.',
			duplicateInvoice: 'Eine Rechnung ist mehrfach enthalten. Bitte entfernen Sie doppelte Zahlungen.',
			invalidTotal: 'Der Gesamtbetrag muss in der kleinsten Währungseinheit als positive ganze Zahl angegeben werden.',
			totalMismatch: 'Die Summe der Zahlungen weicht vom angegebenen Gesamtbetrag ab.',
			missingActors: 'Bitte geben Sie die Personen für die Erstellung und die Freigabe an.',
			sameActor: 'Wer den Zahlungslauf erstellt hat, darf ihn nicht freigeben. Bitte wählen Sie eine andere Person.'
		}
	}
} satisfies Record<Locale, typeof en>;
