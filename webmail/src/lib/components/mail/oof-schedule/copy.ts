import type { Locale } from '$lib/i18n';
import type { Preview, Sender } from './preview';

const en = {
	title: 'Out-of-office preview',
	intro: 'Check what a sender would receive. This preview sends no mail.',
	start: 'Test at start',
	end: 'Test at end',
	range: 'The start time is included. The end time is excluded.',
	sender: 'Sender',
	senders: {
		Internal: 'Inside your organization',
		KnownExternal: 'External contact',
		UnknownExternal: 'Other external sender'
	} satisfies Record<Sender, string>,
	received: 'Message received (UTC)',
	prior: 'This sender already received a reply during this period',
	results: {
		unavailable: 'The schedule is unavailable.',
		notScheduled: 'Choose a scheduled period to preview replies.',
		invalidStart: 'Enter a valid start date and time in UTC.',
		invalidEnd: 'Enter a valid end date and time in UTC.',
		outOfOrder: 'Choose an end time after the start time.',
		invalidTime: 'Enter a UTC time such as 2028-02-29T09:00:00Z.',
		beforeStart: 'No reply. The message arrived before the start time.',
		ended: 'No reply. The scheduled period has ended.',
		outsideAudience: 'No reply. Your external audience excludes this sender.',
		internalRequired: 'Write a reply for people in your organization.',
		externalRequired: 'Write a reply for external senders.',
		sameReply: 'Write a different message for external senders to keep internal details private.',
		tooLong: 'Shorten each reply to 64 KiB or less in UTF-8.',
		alreadyReplied: 'No second reply. Each sender gets at most one reply per scheduled period.',
		internal: 'Internal reply',
		external: 'External reply'
	} satisfies Record<Preview['kind'], string>
};

export const copy = {
	en,
	zh: {
		title: '外出自动回复预览',
		intro: '您可以查看发件人会收到的回复。预览不会发送邮件。',
		start: '测试开始时刻',
		end: '测试结束时刻',
		range: '自动回复从开始时刻生效，到结束时刻即停止。',
		sender: '发件人',
		senders: {
			Internal: '您所在组织的成员',
			KnownExternal: '外部联系人',
			UnknownExternal: '其他外部发件人'
		},
		received: '收件时间（UTC）',
		prior: '此发件人在本时段内已收到自动回复',
		results: {
			unavailable: '暂时无法获取自动回复计划。',
			notScheduled: '请选择自动回复时段以预览回复。',
			invalidStart: '请输入有效的 UTC 开始日期和时间。',
			invalidEnd: '请输入有效的 UTC 结束日期和时间。',
			outOfOrder: '结束时间必须晚于开始时间。',
			invalidTime: '请输入 UTC 时间，例如 2028-02-29T09:00:00Z。',
			beforeStart: '不发送回复。预定时段尚未开始。',
			ended: '不发送回复。预定时段已结束。',
			outsideAudience: '不发送回复。此发件人不在您选择的外部回复范围内。',
			internalRequired: '请为组织内的人员撰写回复。',
			externalRequired: '请为外部发件人撰写回复。',
			sameReply: '请为外部发件人撰写不同的回复，以免泄露内部信息。',
			tooLong: '请缩短回复内容。按 UTF-8 编码，每条回复最多为 64 KiB。',
			alreadyReplied: '不重复回复。每个预定时段内，每位发件人只会收到一次自动回复。',
			internal: '内部回复',
			external: '外部回复'
		}
	},
	de: {
		title: 'Vorschau der Abwesenheitsantwort',
		intro: 'Prüfen Sie, welche Antwort der Absender erhalten würde. Die Vorschau versendet keine E-Mails.',
		start: 'Zum Beginn testen',
		end: 'Zum Ende testen',
		range: 'Der Startzeitpunkt zählt zum Zeitraum, der Endzeitpunkt ist ausgeschlossen.',
		sender: 'Absender',
		senders: {
			Internal: 'In Ihrer Organisation',
			KnownExternal: 'Externer Kontakt',
			UnknownExternal: 'Anderer externer Absender'
		},
		received: 'Nachrichteneingang (UTC)',
		prior: 'Dieser Absender hat in diesem Zeitraum bereits eine Antwort erhalten',
		results: {
			unavailable: 'Der Zeitplan ist nicht verfügbar.',
			notScheduled: 'Wählen Sie für die Vorschau einen Zeitraum aus.',
			invalidStart: 'Geben Sie ein gültiges Startdatum mit Uhrzeit in UTC ein.',
			invalidEnd: 'Geben Sie ein gültiges Enddatum mit Uhrzeit in UTC ein.',
			outOfOrder: 'Wählen Sie eine Endzeit nach der Startzeit.',
			invalidTime: 'Geben Sie eine UTC-Zeit ein, zum Beispiel 2028-02-29T09:00:00Z.',
			beforeStart: 'Keine Antwort. Der geplante Zeitraum hat noch nicht begonnen.',
			ended: 'Keine Antwort. Der geplante Zeitraum ist abgelaufen.',
			outsideAudience: 'Keine Antwort. Dieser Absender gehört nicht zum ausgewählten Empfängerkreis.',
			internalRequired: 'Schreiben Sie eine Antwort für Personen in Ihrer Organisation.',
			externalRequired: 'Schreiben Sie eine Antwort für externe Absender.',
			sameReply: 'Schreiben Sie für externe Absender eine andere Nachricht, um interne Informationen zu schützen.',
			tooLong: 'Kürzen Sie jede Antwort auf höchstens 64 KiB in UTF-8.',
			alreadyReplied: 'Keine weitere Antwort. Jeder Absender erhält pro Zeitraum nur eine Antwort.',
			internal: 'Interne Antwort',
			external: 'Externe Antwort'
		}
	}
} satisfies Record<Locale, typeof en>;
