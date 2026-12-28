import type { Locale } from '$lib/i18n';

const en = {
	title: 'Digital e-invoice preview',
	unavailable: 'This preview is unavailable.',
	notice: 'You can review the invoice details here. No invoice will be issued or sent.',
	kind: 'Document type',
	blue: 'Blue-letter e-invoice',
	red: 'Red-letter information',
	vat: 'VAT rate',
	choose: 'Please select',
	original: 'Original blue-letter invoice',
	empty: 'There are no original invoices to select.',
	reason: 'Reason for correction',
	reasons: {
		return: 'Goods returned', error: 'Invoicing error',
		termination: 'Service terminated', discount: 'Sales discount'
	},
	redStatus: {
		eligible: 'Eligible for correction', pending: 'Awaiting confirmation',
		confirmed: 'Red-letter information confirmed', issued: 'Red-letter invoice issued'
	},
	bank: 'Bank–enterprise direct connection',
	connection: {
		connected: 'Connected', pending: 'Connection pending',
		disconnected: 'Disconnected', error: 'Connection failed'
	},
	checked: 'Last checked',
	unknown: 'Check time unavailable',
	issues: {
		kind: 'Please select a document type.',
		vat: 'Please select a VAT rate.',
		original: 'Please select the original invoice.',
		blocked: 'Please select an invoice eligible for correction.',
		reason: 'Please select a reason for the correction.'
	},
	preview: 'Preview details',
	reset: 'Clear',
	busy: 'Preparing the preview…',
	failed: 'The preview failed. Please try again.',
	ready: 'Preview ready'
};

export const copy = {
	en,
	zh: {
		title: '数电票预览',
		unavailable: '此预览暂不可用。',
		notice: '您可以在此核对发票信息。系统不会开具或发送发票。',
		kind: '单据类型',
		blue: '蓝字数电票',
		red: '红字发票信息确认单',
		vat: '增值税税率',
		choose: '请选择',
		original: '原蓝字发票',
		empty: '暂无可选的原蓝字发票。',
		reason: '红冲原因',
		reasons: {
			return: '销货退回', error: '开票有误', termination: '服务中止', discount: '销售折让'
		},
		redStatus: {
			eligible: '可申请红冲', pending: '待确认', confirmed: '红字信息已确认', issued: '红字发票已开具'
		},
		bank: '银企直联',
		connection: {
			connected: '已连接', pending: '待连接', disconnected: '已断开', error: '连接失败'
		},
		checked: '上次检查时间',
		unknown: '暂无检查时间',
		issues: {
			kind: '请您选择单据类型。',
			vat: '请您选择增值税税率。',
			original: '请您选择原蓝字发票。',
			blocked: '请您选择可申请红冲的发票。',
			reason: '请您选择红冲原因。'
		},
		preview: '预览详情',
		reset: '清空',
		busy: '正在生成预览…',
		failed: '预览失败，请您重试。',
		ready: '预览已生成'
	},
	de: {
		title: 'Vorschau der digitalen E-Rechnung',
		unavailable: 'Diese Vorschau ist nicht verfügbar.',
		notice: 'Hier können Sie die Angaben prüfen. Es wird keine Rechnung ausgestellt oder versandt.',
		kind: 'Belegart',
		blue: 'Blaue E-Rechnung',
		red: 'Angaben zur Rotkorrektur',
		vat: 'Umsatzsteuersatz',
		choose: 'Bitte wählen',
		original: 'Ursprüngliche blaue Rechnung',
		empty: 'Es stehen keine Originalrechnungen zur Auswahl.',
		reason: 'Korrekturgrund',
		reasons: {
			return: 'Warenrückgabe', error: 'Fehler in der Rechnung',
			termination: 'Leistung eingestellt', discount: 'Preisnachlass'
		},
		redStatus: {
			eligible: 'Korrektur möglich', pending: 'Bestätigung ausstehend',
			confirmed: 'Korrekturangaben bestätigt', issued: 'Rote Rechnung ausgestellt'
		},
		bank: 'Direktverbindung zur Bank',
		connection: {
			connected: 'Verbunden', pending: 'Verbindung ausstehend',
			disconnected: 'Getrennt', error: 'Verbindung fehlgeschlagen'
		},
		checked: 'Zuletzt geprüft',
		unknown: 'Prüfzeitpunkt unbekannt',
		issues: {
			kind: 'Bitte wählen Sie eine Belegart.',
			vat: 'Bitte wählen Sie einen Umsatzsteuersatz.',
			original: 'Bitte wählen Sie die Originalrechnung.',
			blocked: 'Bitte wählen Sie eine Rechnung, die Sie korrigieren können.',
			reason: 'Bitte wählen Sie einen Korrekturgrund.'
		},
		preview: 'Vorschau anzeigen',
		reset: 'Zurücksetzen',
		busy: 'Die Vorschau wird erstellt…',
		failed: 'Die Vorschau ist fehlgeschlagen. Bitte versuchen Sie es erneut.',
		ready: 'Vorschau bereit'
	}
} satisfies Record<Locale, typeof en>;
