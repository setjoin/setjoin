import type { Locale } from '$lib/i18n';

const en = {
	title: 'Intercompany elimination preview',
	unavailable: 'This preview is unavailable. Please check your read-only Group Consolidation access.',
	readOnly: 'You can review these balances in read-only mode. No entries will be posted.',
	asOf: 'Reporting date',
	empty: 'There are no intercompany balances for this date.',
	matched: 'All balances match.',
	review: 'Please review the unmatched balances. They are excluded from the total.',
	unmatched: 'Unmatched',
	total: 'Proposed elimination',
	table: 'Intercompany balances by reference',
	reference: 'Reference',
	creditor: 'Creditor',
	debtor: 'Debtor',
	receivable: 'Receivable',
	payable: 'Payable',
	elimination: 'Elimination'
};

export const copy = {
	en,
	zh: {
		title: '集团内部往来抵销预览',
		unavailable: '暂时无法预览。请确认您是否具有集团合并只读权限。',
		readOnly: '您只能查看这些余额，系统不会过账。',
		asOf: '报告日期',
		empty: '该日期无集团内部往来余额。',
		matched: '所有往来余额均相符。',
		review: '请您核对不符的余额。这些余额未计入抵销总额。',
		unmatched: '不符',
		total: '拟抵销总额',
		table: '按业务编号列示的集团内部往来余额',
		reference: '业务编号',
		creditor: '债权方',
		debtor: '债务方',
		receivable: '应收金额',
		payable: '应付金额',
		elimination: '抵销金额'
	},
	de: {
		title: 'Vorschau der Schuldenkonsolidierung',
		unavailable: 'Die Vorschau ist nicht verfügbar. Bitte prüfen Sie Ihre Leseberechtigung für die Konzernkonsolidierung.',
		readOnly: 'Sie können diese Salden nur einsehen. Es werden keine Buchungen vorgenommen.',
		asOf: 'Stichtag',
		empty: 'Für diesen Stichtag liegen keine konzerninternen Salden vor.',
		matched: 'Alle Salden stimmen überein.',
		review: 'Bitte prüfen Sie die abweichenden Salden. Sie sind von der Summe ausgeschlossen.',
		unmatched: 'Abweichend',
		total: 'Vorgeschlagener Eliminierungsbetrag',
		table: 'Konzerninterne Salden nach Referenz',
		reference: 'Referenz',
		creditor: 'Gläubiger',
		debtor: 'Schuldner',
		receivable: 'Forderung',
		payable: 'Verbindlichkeit',
		elimination: 'Eliminierung'
	}
} satisfies Record<Locale, typeof en>;
