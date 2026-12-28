import type { Locale } from '$lib/i18n';

const en = {
	title: 'Proxy addresses',
	intro: 'Choose one primary SMTP address. You can review changes here without saving them.',
	type: 'Address type', value: 'Address', add: 'Add address', remove: 'Remove', removeRow: 'Remove address',
	SMTP: 'Primary (SMTP)', smtp: 'Alias (smtp)', X500: 'Exchange (X500)', SIP: 'SIP',
	preview: 'Address preview', total: 'Addresses', replies: 'Replies go to',
	history: 'Previous Exchange names stay as X500 addresses so replies to older messages still reach this mailbox.',
	retained: 'Retained for replies',
	historyError: 'A retained Exchange name is invalid, duplicated or already in use. Please ask your directory administrator to review it.',
	missingPrimary: 'Please select one primary SMTP address.',
	multiplePrimaries: 'Only one address can be primary. Please change the other to an alias.',
	invalidMailbox: 'Please enter a valid address such as name@example.org without a prefix.',
	invalidDN: 'Please enter an Exchange name such as /o=Example/cn=Alex without the X500 prefix.',
	duplicate: 'This address is already in the list. Please remove the duplicate.',
	collision: 'This address is already in use. Please choose another address.',
	limit: 'A mailbox can have up to 128 proxy addresses.',
	unavailable: 'Address data is unavailable. Please refresh the mailbox details.'
};

export const copy = {
	en,
	zh: {
		title: '代理地址',
		intro: '请选择一个主 SMTP 地址。您可以在此预览更改，系统不会保存这些更改。',
		type: '地址类型', value: '地址', add: '添加地址', remove: '移除', removeRow: '移除地址',
		SMTP: '主地址 (SMTP)', smtp: '别名 (smtp)', X500: 'Exchange 名称 (X500)', SIP: 'SIP',
		preview: '地址预览', total: '地址总数', replies: '答复将发送至',
		history: '系统会将以前的 Exchange 名称保留为 X500 地址，以便此邮箱继续收到对旧邮件的答复。',
		retained: '保留以接收答复',
		historyError: '保留的 Exchange 名称无效、重复或已被占用。请您联系目录管理员核查。',
		missingPrimary: '请您选择一个主 SMTP 地址。',
		multiplePrimaries: '只能设置一个主地址。请您将其他主地址改为别名。',
		invalidMailbox: '请您输入有效地址，例如 name@example.org，无需添加前缀。',
		invalidDN: '请您输入 Exchange 名称，例如 /o=Example/cn=Alex，无需添加 X500 前缀。',
		duplicate: '此地址已在列表中。请您移除重复项。',
		collision: '此地址已被占用。请您选择其他地址。',
		limit: '每个邮箱最多可有 128 个代理地址。',
		unavailable: '暂时无法获取地址数据。请您刷新邮箱信息。'
	},
	de: {
		title: 'Proxyadressen',
		intro: 'Wählen Sie eine primäre SMTP-Adresse. Sie können Änderungen hier prüfen, ohne sie zu speichern.',
		type: 'Adresstyp', value: 'Adresse', add: 'Adresse hinzufügen', remove: 'Entfernen', removeRow: 'Entfernen von Adresse',
		SMTP: 'Primär (SMTP)', smtp: 'Alias (smtp)', X500: 'Exchange (X500)', SIP: 'SIP',
		preview: 'Adressvorschau', total: 'Adressen', replies: 'Antworten gehen an',
		history: 'Frühere Exchange-Namen bleiben als X500-Adressen erhalten, damit Antworten auf ältere Nachrichten dieses Postfach weiterhin erreichen.',
		retained: 'Für Antworten beibehalten',
		historyError: 'Ein früherer Exchange-Name ist ungültig, doppelt vorhanden oder bereits vergeben. Bitten Sie die Verzeichnisverwaltung um eine Prüfung.',
		missingPrimary: 'Wählen Sie eine primäre SMTP-Adresse aus.',
		multiplePrimaries: 'Nur eine Adresse kann primär sein. Legen Sie die übrigen Adressen als Aliase fest.',
		invalidMailbox: 'Geben Sie eine gültige Adresse wie name@example.org ohne Präfix ein.',
		invalidDN: 'Geben Sie einen Exchange-Namen wie /o=Example/cn=Alex ohne X500-Präfix ein.',
		duplicate: 'Diese Adresse steht bereits in der Liste. Entfernen Sie den doppelten Eintrag.',
		collision: 'Diese Adresse ist bereits vergeben. Wählen Sie eine andere Adresse.',
		limit: 'Ein Postfach kann bis zu 128 Proxyadressen haben.',
		unavailable: 'Die Adressdaten sind nicht verfügbar. Aktualisieren Sie die Postfachdetails.'
	}
} satisfies Record<Locale, typeof en>;
