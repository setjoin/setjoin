import type { Locale } from '$lib/i18n';

const en = {
	loopPrevention: 'To prevent reply loops, the server limits automatic replies to one per sender per day.',
	required: 'Enter a reply.',
	duplicate: 'Write a separate reply for external senders.',
	dateOrder: 'Choose an end date after the start date.',
	review: 'External replies are currently enabled without a separate message. Save to turn them off or choose an audience and write a separate reply.'
};

export const oofCopy = {
	en,
	zh: {
		loopPrevention: '为防止循环回复，服务器每天最多向每位发件人发送一次自动回复。',
		required: '请输入回复内容。',
		duplicate: '请为外部发件人单独撰写回复。',
		dateOrder: '请选择晚于开始日期的结束日期。',
		review: '您已开启外部自动回复，但尚未单独撰写回复。请保存以关闭外部回复，或选择收件人范围并单独撰写回复。'
	},
	de: {
		loopPrevention: 'Um Antwortschleifen zu verhindern, sendet der Server höchstens eine automatische Antwort pro Absender und Tag.',
		required: 'Geben Sie eine Antwort ein.',
		duplicate: 'Schreiben Sie eine eigene Antwort für externe Absender.',
		dateOrder: 'Wählen Sie ein Enddatum nach dem Startdatum.',
		review: 'Externe Antworten sind ohne eigene Nachricht aktiviert. Speichern Sie, um sie zu deaktivieren, oder wählen Sie die Empfänger aus und schreiben Sie eine eigene Antwort.'
	}
} satisfies Record<Locale, typeof en>;
