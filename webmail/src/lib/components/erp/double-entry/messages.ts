import type { Locale } from '$lib/i18n';

const en = {
	revoked: 'Access is no longer available.',
	title: 'Journal voucher', draft: 'Draft', posted: 'Posted · Read only',
	units: 'Minor units', line: 'Line', account: 'Account', debit: 'Debit', credit: 'Credit',
	total: 'Total', actions: 'Actions', add: 'Add line', remove: 'Remove line',
	preview: 'Preview voucher', edit: 'Edit draft', review: 'Draft preview',
	instructions: 'Please enter a whole number of minor units on one side of each line.',
	local: 'This preview does not post the voucher.',
	locked: 'Posted entries cannot be edited. A reversal leaves the original voucher unchanged.',
	missing: 'Please enter an account.',
	amount: 'Please use digits only, without signs or separators.',
	both: 'Please enter either a debit or a credit.',
	empty: 'Please enter a positive amount.',
	lineName: (n: number) => `Line ${n}`,
	balanced: 'Balanced', shortDebit: 'Debit shortfall', shortCredit: 'Credit shortfall',
	method: 'Reversal preview', none: 'Original only',
	'red-storno': 'Red storno (China)', 'credit-note': 'Credit note (international)',
	red: 'Negative amounts remain on the original side.',
	swap: 'Debits and credits switch sides.',
	unavailable: 'The posted voucher is invalid. Reversal preview is unavailable.'
};

export const messages = {
	en,
	zh: {
		revoked: '访问权限已撤销。',
		title: '记账凭证', draft: '草稿', posted: '已过账 · 只读',
		units: '最小货币单位', line: '行', account: '会计科目', debit: '借方', credit: '贷方',
		total: '合计', actions: '操作', add: '添加分录', remove: '删除分录',
		preview: '预览凭证', edit: '编辑草稿', review: '草稿预览',
		instructions: '请您以最小货币单位输入整数，每行仅填写借方或贷方。',
		local: '预览不会将凭证过账。',
		locked: '已过账的分录无法编辑。冲销不会更改原凭证。',
		missing: '请您填写会计科目。',
		amount: '请您仅输入数字，不要输入正负号或分隔符。',
		both: '请您仅填写借方或贷方。',
		empty: '请您输入大于零的金额。',
		lineName: (n: number) => `第 ${n} 行`,
		balanced: '借贷平衡', shortDebit: '借方差额', shortCredit: '贷方差额',
		method: '冲销预览', none: '仅显示原凭证',
		'red-storno': '红字冲销（中国）', 'credit-note': '贷项通知单（国际）',
		red: '金额取负数，借贷方向不变。',
		swap: '借贷方向互换，金额不变。',
		unavailable: '已过账的凭证无效，无法预览冲销。'
	},
	de: {
		revoked: 'Der Zugriff ist nicht mehr möglich.',
		title: 'Buchungsbeleg', draft: 'Entwurf', posted: 'Gebucht · Schreibgeschützt',
		units: 'Kleinste Währungseinheiten', line: 'Zeile', account: 'Konto', debit: 'Soll', credit: 'Haben',
		total: 'Summe', actions: 'Aktionen', add: 'Zeile hinzufügen', remove: 'Zeile entfernen',
		preview: 'Beleg prüfen', edit: 'Entwurf bearbeiten', review: 'Entwurfsvorschau',
		instructions: 'Geben Sie je Zeile auf einer Seite eine ganze Zahl in der kleinsten Währungseinheit ein.',
		local: 'In der Vorschau wird der Beleg nicht gebucht.',
		locked: 'Gebuchte Einträge sind schreibgeschützt. Der ursprüngliche Beleg bleibt bei einer Stornierung unverändert.',
		missing: 'Geben Sie ein Konto ein.',
		amount: 'Verwenden Sie nur Ziffern ohne Vorzeichen oder Trennzeichen.',
		both: 'Geben Sie einen Betrag entweder im Soll oder im Haben ein.',
		empty: 'Geben Sie einen positiven Betrag ein.',
		lineName: (n: number) => `Zeile ${n}`,
		balanced: 'Ausgeglichen', shortDebit: 'Fehlbetrag im Soll', shortCredit: 'Fehlbetrag im Haben',
		method: 'Stornovorschau', none: 'Nur Original',
		'red-storno': 'Rotstorno (China)', 'credit-note': 'Gutschrift (international)',
		red: 'Negative Beträge bleiben auf der ursprünglichen Buchungsseite.',
		swap: 'Soll und Haben werden vertauscht.',
		unavailable: 'Der gebuchte Beleg ist ungültig. Eine Stornovorschau ist nicht verfügbar.'
	}
} satisfies Record<Locale, typeof en>;
