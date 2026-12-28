import type { Locale } from '$lib/i18n';

const en = {
	title: 'Search mail',
	scope: 'Search in',
	primary: 'Primary mailbox',
	'online-archive': 'Online archive',
	query: 'Subject or message text',
	empty: 'No matching messages. Try different search terms.',
	results: 'Search results',
	noSubject: '(No subject)',
	retention: 'Retention tag',
	previous: 'Previous page',
	next: 'Next page'
};

export const copy = {
	en,
	zh: {
		title: '搜索邮件',
		scope: '搜索范围',
		primary: '主邮箱',
		'online-archive': '联机存档',
		query: '主题或正文',
		empty: '没有匹配的邮件。您可以尝试其他搜索词。',
		results: '搜索结果',
		noSubject: '（无主题）',
		retention: '保留标记',
		previous: '上一页',
		next: '下一页'
	},
	de: {
		title: 'E-Mails durchsuchen',
		scope: 'Suchen in',
		primary: 'Primäres Postfach',
		'online-archive': 'Onlinearchiv',
		query: 'Betreff oder Nachrichtentext',
		empty: 'Keine passenden Nachrichten. Versuchen Sie es mit anderen Suchbegriffen.',
		results: 'Suchergebnisse',
		noSubject: '(Kein Betreff)',
		retention: 'Aufbewahrungstag',
		previous: 'Vorherige Seite',
		next: 'Nächste Seite'
	}
} satisfies Record<Locale, typeof en>;
