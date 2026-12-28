import type { Locale } from '$lib/i18n';
import type { CreditNote, validateRefund } from './reconciliation';

type Copy = {
	title: string;
	preview: string;
	unavailable: string;
	invoice: string;
	note: string;
	invoiceBalance: string;
	creditBalance: string;
	refund: string;
	add: string;
	reset: string;
	receipt: string;
	receipts: Record<CreditNote['receiptStatus'], string>;
	previewTotal: string;
	limit: string;
	status: Record<NonNullable<ReturnType<typeof validateRefund>>['status'], string>;
};

export const copy: Record<Locale, Copy> = {
	en: {
		title: 'Credit note reconciliation',
		preview: 'This preview does not send payments or issue receipts.',
		unavailable: 'The credit note or original invoice is unavailable.',
		invoice: 'Original invoice',
		note: 'Credit note',
		invoiceBalance: 'Remaining invoice balance',
		creditBalance: 'Unused credit',
		refund: 'Refund amount',
		add: 'Add to preview',
		reset: 'Reset preview',
		receipt: 'PdfSet receipt',
		receipts: {
			none: 'Not issued', pending: 'Pending', ready: 'Ready', failed: 'Failed', revoked: 'Unavailable'
		},
		previewTotal: 'Total refund in preview',
		limit: 'Maximum refund',
		status: {
			empty: 'Please enter a refund amount.',
			invalid: 'Please enter a positive amount with up to two decimal places and no grouping separators.',
			overLimit: 'The amount exceeds the available balance. Please reduce it.',
			valid: 'You can add this refund to the preview.',
			exhausted: 'No refundable balance remains.'
		}
	},
	zh: {
		title: '贷项通知单核销',
		preview: '此预览不会发起付款或开具收据。',
		unavailable: '贷项通知单或原发票不可用。',
		invoice: '原发票',
		note: '贷项通知单',
		invoiceBalance: '发票剩余金额',
		creditBalance: '未使用的贷项金额',
		refund: '退款金额',
		add: '添加到预览',
		reset: '重置预览',
		receipt: 'PdfSet 收据',
		receipts: {
			none: '未开具', pending: '处理中', ready: '已就绪', failed: '生成失败', revoked: '不可用'
		},
		previewTotal: '预览退款总额',
		limit: '最高可退金额',
		status: {
			empty: '请您输入退款金额。',
			invalid: '请您输入大于零的金额，最多保留两位小数，不要使用千位分隔符。',
			overLimit: '退款金额超过可用余额，请您调低金额。',
			valid: '您可以将此笔退款添加到预览。',
			exhausted: '已无可退余额。'
		}
	},
	de: {
		title: 'Gutschrift abgleichen',
		preview: 'In dieser Vorschau werden keine Zahlungen ausgelöst oder Belege ausgestellt.',
		unavailable: 'Die Gutschrift oder die ursprüngliche Rechnung ist nicht verfügbar.',
		invoice: 'Ursprüngliche Rechnung',
		note: 'Gutschrift',
		invoiceBalance: 'Verbleibender Rechnungsbetrag',
		creditBalance: 'Verbleibendes Guthaben',
		refund: 'Erstattungsbetrag',
		add: 'Zur Vorschau hinzufügen',
		reset: 'Vorschau zurücksetzen',
		receipt: 'PdfSet-Beleg',
		receipts: {
			none: 'Nicht ausgestellt', pending: 'Ausstehend', ready: 'Bereit', failed: 'Fehlgeschlagen', revoked: 'Nicht verfügbar'
		},
		previewTotal: 'Erstattung in der Vorschau',
		limit: 'Maximale Erstattung',
		status: {
			empty: 'Bitte geben Sie einen Erstattungsbetrag ein.',
			invalid: 'Bitte geben Sie einen positiven Betrag mit höchstens zwei Nachkommastellen ohne Tausendertrennzeichen ein.',
			overLimit: 'Der Betrag übersteigt den verfügbaren Saldo. Bitte verringern Sie den Betrag.',
			valid: 'Sie können diese Erstattung zur Vorschau hinzufügen.',
			exhausted: 'Es steht kein Betrag mehr zur Erstattung zur Verfügung.'
		}
	}
};
