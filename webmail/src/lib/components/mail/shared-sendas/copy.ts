import type { Locale } from '$lib/i18n';

const en = {
	title: 'Shared mailbox permissions',
	unavailable: 'Your shared mailbox permissions are unavailable.',
	legacy: 'Ask your administrator to review any permissions that were previously bundled together.',
	fullAccess: 'Full access',
	fullAccessHint: 'Full access lets you manage messages and folders. Each sending permission requires a separate grant.',
	sendAs: 'Send as',
	sendAsHint: 'Recipients see only the shared mailbox as the sender.',
	sendOnBehalf: 'Send on behalf',
	sendOnBehalfHint: 'Recipients see that you sent the message on behalf of the shared mailbox.',
	granted: 'Granted',
	denied: 'Not granted',
	sentCopy: 'Sent copy in the shared mailbox',
	on: 'On',
	off: 'Off',
	unknown: 'Unknown',
	policy: 'Copy settings apply to the mailbox. The server decides where to save each message.'
};

export const copy = {
	en,
	zh: {
		title: '共享邮箱权限',
		unavailable: '暂时无法获取您的共享邮箱权限。',
		legacy: '请您与管理员核对以前一并授予的权限。',
		fullAccess: '完全访问',
		fullAccessHint: '完全访问权限允许您管理邮件和文件夹。每项发送权限都需要单独授予。',
		sendAs: '以共享邮箱身份发送',
		sendAsHint: '收件人看到的发件人只有共享邮箱。',
		sendOnBehalf: '代表共享邮箱发送',
		sendOnBehalfHint: '收件人可以看到是您代表共享邮箱发送了邮件。',
		granted: '已授予',
		denied: '未授予',
		sentCopy: '在共享邮箱中保存已发送邮件的副本',
		on: '开启',
		off: '关闭',
		unknown: '未知',
		policy: '副本设置适用于共享邮箱。每封邮件的实际保存位置由服务器决定。'
	},
	de: {
		title: 'Berechtigungen für das freigegebene Postfach',
		unavailable: 'Ihre Berechtigungen für das freigegebene Postfach sind derzeit nicht verfügbar.',
		legacy: 'Prüfen Sie früher gebündelte Berechtigungen gemeinsam mit Ihrer Administration.',
		fullAccess: 'Vollzugriff',
		fullAccessHint: 'Mit Vollzugriff können Sie Nachrichten und Ordner verwalten. Jedes Senderecht wird separat erteilt.',
		sendAs: 'Senden als',
		sendAsHint: 'Empfänger sehen nur das freigegebene Postfach als Absender.',
		sendOnBehalf: 'Senden im Auftrag von',
		sendOnBehalfHint: 'Empfänger sehen, dass Sie die Nachricht im Auftrag des freigegebenen Postfachs gesendet haben.',
		granted: 'Erteilt',
		denied: 'Nicht erteilt',
		sentCopy: 'Kopie der gesendeten Nachricht im freigegebenen Postfach',
		on: 'Ein',
		off: 'Aus',
		unknown: 'Unbekannt',
		policy: 'Die Kopiereinstellungen gelten für das Postfach. Der Server entscheidet, wo jede Nachricht gespeichert wird.'
	}
} satisfies Record<Locale, typeof en>;
