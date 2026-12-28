import type { Locale } from '$lib/i18n';

const en = {
	best: 'Highest confidence',
	title: 'Bank reconciliation',
	revoked: 'Access revoked.',
	notice: 'Local preview only. Please review the matches before leaving this panel. No entries will be posted.',
	format: 'Statement format', input: 'Bank statement', parse: 'Find matches', reset: 'Clear',
	hints: {
		CSV: 'Paste a header and rows. Use id,date,amount,currency,reference,description. The last two columns are optional.',
		OFX: 'Paste one OFX bank statement with transaction IDs and an account currency.',
		CAMT: 'Paste one CAMT.053 statement with booked entries and unique bank references.'
	},
	ready: 'Please paste a statement to begin.',
	row: 'Transaction', total: 'Transactions', selected: 'Selected', unmatched: 'No match',
	review: 'Review required', ambiguous: 'Competing matches', suggested: 'Suggested match',
	rules: 'Signed amount and currency must match within three days. Confidence starts at 60%. The same date adds 10 points and the same reference adds 30. Only unique matches at 90% or above are preselected.',
	entry: 'Ledger entry for', skip: 'Leave open', preview: 'Preview selection',
	pending: 'Preparing preview…', done: 'Selection reviewed locally. No entries were posted.',
	failed: 'The preview failed. Please try again.', conflict: 'Please select each ledger entry only once.',
	errors: {
		scope: 'Please check the active company and bank account.',
		ledger: 'The ledger contains invalid or duplicate entries. Please check the source.',
		empty: 'No transactions found. Please paste a statement with transactions.',
		limit: 'Please use a smaller statement or narrow the list of ledger entries.',
		structure: 'Please check the format, required fields and transaction IDs.',
		date: 'Please check the booking date. CSV dates must use YYYY-MM-DD.',
		amount: 'Please enter a nonzero amount with the correct sign and currency precision.',
		currency: 'Please check the three-letter currency code.',
		duplicate: 'Duplicate transaction ID. Please check the statement.'
	}
};

export const messages = {
	en,
	zh: {
		best: '最高置信度',
		title: '银行对账',
		revoked: '访问权限已撤销。',
		notice: '仅供本地预览。请您在离开此面板前核对匹配结果。系统不会过账。',
		format: '对账单格式', input: '银行对账单', parse: '查找匹配项', reset: '清空',
		hints: {
			CSV: '请您粘贴表头和数据行。列名为 id,date,amount,currency,reference,description。最后两列可省略。',
			OFX: '请您粘贴一份包含交易编号和账户币种的 OFX 银行对账单。',
			CAMT: '请您粘贴一份包含已入账交易和唯一银行参考号的 CAMT.053 对账单。'
		},
		ready: '请您先粘贴对账单。',
		row: '交易序号', total: '交易笔数', selected: '已选择', unmatched: '未匹配',
		review: '需要复核', ambiguous: '匹配冲突', suggested: '建议匹配',
		rules: '金额、收支方向及币种须一致，日期相差不得超过三天。基础置信度为 60%，日期相同加 10 个百分点，参考号相同加 30 个百分点。仅预选置信度达到 90% 且无冲突的唯一匹配项。',
		entry: '匹配的账簿分录', skip: '暂不匹配', preview: '预览所选匹配项',
		pending: '正在准备预览…', done: '已在本地核对所选匹配项，未过账。',
		failed: '无法预览。请您重试。', conflict: '每条账簿分录只能匹配一次，请您检查所选项。',
		errors: {
			scope: '请您核对当前公司和银行账户。',
			ledger: '账簿中存在无效或重复的分录。请您核对数据来源。',
			empty: '未找到交易。请您粘贴包含交易记录的对账单。',
			limit: '请您缩小对账单或账簿分录的范围。',
			structure: '请您检查格式、必填字段和交易编号。',
			date: '请您核对入账日期。CSV 日期须使用 YYYY-MM-DD 格式。',
			amount: '请您核对金额的正负号和币种精度。金额不能为零。',
			currency: '请您核对三位字母币种代码。',
			duplicate: '交易编号重复。请您核对对账单。'
		}
	},
	de: {
		best: 'Höchste Konfidenz',
		title: 'Bankabstimmung',
		revoked: 'Zugriff entzogen.',
		notice: 'Nur lokale Vorschau. Bitte prüfen Sie die Zuordnungen vor dem Verlassen dieser Ansicht. Es werden keine Buchungen vorgenommen.',
		format: 'Auszugsformat', input: 'Kontoauszug', parse: 'Zuordnungen suchen', reset: 'Leeren',
		hints: {
			CSV: 'Fügen Sie die Kopfzeile und die Daten ein. Verwenden Sie id,date,amount,currency,reference,description. Die letzten beiden Spalten sind optional.',
			OFX: 'Fügen Sie einen OFX-Kontoauszug mit Transaktionskennungen und Kontowährung ein.',
			CAMT: 'Fügen Sie einen CAMT.053-Kontoauszug mit gebuchten Umsätzen und eindeutigen Bankreferenzen ein.'
		},
		ready: 'Bitte fügen Sie zunächst einen Kontoauszug ein.',
		row: 'Umsatz', total: 'Umsätze', selected: 'Ausgewählt', unmatched: 'Keine Übereinstimmung',
		review: 'Prüfung erforderlich', ambiguous: 'Mehrdeutige Zuordnung', suggested: 'Vorschlag',
		rules: 'Betrag, Vorzeichen und Währung müssen übereinstimmen. Der Datumsabstand darf höchstens drei Tage betragen. Die Konfidenz beginnt bei 60 %. Gleiches Datum erhöht sie um 10, gleiche Referenz um 30 Prozentpunkte. Nur eindeutige Treffer ab 90 % sind vorausgewählt.',
		entry: 'Buchung für', skip: 'Offen lassen', preview: 'Auswahl prüfen',
		pending: 'Vorschau wird vorbereitet…', done: 'Auswahl lokal geprüft. Es wurden keine Buchungen vorgenommen.',
		failed: 'Die Vorschau ist fehlgeschlagen. Bitte versuchen Sie es erneut.',
		conflict: 'Bitte wählen Sie jede Buchung nur einmal aus.',
		errors: {
			scope: 'Bitte prüfen Sie das aktive Unternehmen und das Bankkonto.',
			ledger: 'Das Hauptbuch enthält ungültige oder doppelte Buchungen. Bitte prüfen Sie die Quelle.',
			empty: 'Keine Umsätze gefunden. Bitte fügen Sie einen Auszug mit Umsätzen ein.',
			limit: 'Bitte verkleinern Sie den Auszug oder grenzen Sie die Buchungsliste ein.',
			structure: 'Bitte prüfen Sie das Format, die Pflichtfelder und die Transaktionskennungen.',
			date: 'Bitte prüfen Sie das Buchungsdatum. Verwenden Sie in CSV-Dateien das Format YYYY-MM-DD.',
			amount: 'Bitte prüfen Sie Vorzeichen und Nachkommastellen. Der Betrag darf nicht null sein.',
			currency: 'Bitte prüfen Sie den dreistelligen Währungscode.',
			duplicate: 'Doppelte Transaktionskennung. Bitte prüfen Sie den Kontoauszug.'
		}
	}
} satisfies Record<Locale, typeof en>;
