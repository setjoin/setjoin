import type { Locale } from '$lib/i18n';

const en = {
	title: 'Mailbox delegation preview',
	intro: 'You can try different settings here. This preview does not change mailbox permissions or save messages.',
	permissions: 'Delegate permissions',
	labels: {
		fullAccess: 'Full access',
		sendAs: 'Send As',
		sendOnBehalf: 'Send on Behalf'
	},
	hints: {
		fullAccess: 'The delegate can read and organize mail and edit drafts. Sending requires a separate permission.',
		sendAs: 'Recipients see only the delegator as the sender.',
		sendOnBehalf: 'Recipients see the delegate sending on behalf of the delegator.'
	},
	copies: 'Sent copies',
	destinations: {
		shared_only: 'Delegator only',
		delegate_only: 'Delegate only',
		both: 'Both mailboxes'
	},
	rule: 'Each switch controls the delegator’s copy for one sending mode. It cannot add a copy to the delegate’s mailbox.',
	flags: {
		sendAs: 'Allow a delegator copy for Send As',
		sendOnBehalf: 'Allow a delegator copy for Send on Behalf'
	},
	result: 'Effective access',
	manage: 'Can manage the mailbox.',
	noManage: 'Cannot manage the mailbox.',
	denied: 'No sending permission.',
	allowed: 'Can send.',
	blocked: 'Sending blocked.',
	policy: {
		shared_only: 'Copy policy allows only the delegator’s mailbox.',
		delegate_only: 'Copy policy allows only the delegate’s mailbox.',
		both: 'Copy policy allows both mailboxes.',
		blocked: 'No mailbox can receive the required Sent copy.'
	}
};

export const copy = {
	en,
	zh: {
		title: '邮箱委托预览',
		intro: '您可以在此试用不同的设置。预览不会更改邮箱权限，也不会保存邮件。',
		permissions: '受托人权限',
		labels: {
			fullAccess: '完全访问',
			sendAs: '以委托人身份发送',
			sendOnBehalf: '代表委托人发送'
		},
		hints: {
			fullAccess: '受托人可以阅读和整理邮件、编辑草稿。发送邮件需要单独授权。',
			sendAs: '收件人看到的发件人只有委托人。',
			sendOnBehalf: '收件人可以看到受托人代表委托人发送了邮件。'
		},
		copies: '已发送邮件副本',
		destinations: {
			shared_only: '仅委托人邮箱',
			delegate_only: '仅受托人邮箱',
			both: '两个邮箱'
		},
		rule: '每个开关仅控制相应发送方式下委托人邮箱的副本，不会为受托人邮箱增加副本。',
		flags: {
			sendAs: '以委托人身份发送时，允许委托人邮箱保存副本',
			sendOnBehalf: '代表委托人发送时，允许委托人邮箱保存副本'
		},
		result: '权限预览结果',
		manage: '可以管理邮箱。',
		noManage: '无法管理邮箱。',
		denied: '未授予发送权限。',
		allowed: '可以发送。',
		blocked: '无法发送。',
		policy: {
			shared_only: '策略仅允许委托人邮箱保存副本。',
			delegate_only: '策略仅允许受托人邮箱保存副本。',
			both: '策略允许两个邮箱各保存一份副本。',
			blocked: '没有邮箱可以保存必需的已发送邮件副本。'
		}
	},
	de: {
		title: 'Vorschau der Postfachdelegierung',
		intro: 'Testen Sie verschiedene Einstellungen. Die Vorschau ändert keine Berechtigungen und speichert keine Nachrichten.',
		permissions: 'Berechtigungen der Stellvertretung',
		labels: {
			fullAccess: 'Vollzugriff',
			sendAs: 'Senden als',
			sendOnBehalf: 'Senden im Auftrag von'
		},
		hints: {
			fullAccess: 'Die Stellvertretung kann E-Mails lesen und ordnen sowie Entwürfe bearbeiten. Zum Senden benötigt sie eine eigene Berechtigung.',
			sendAs: 'Empfänger sehen nur das vertretene Postfach als Absender.',
			sendOnBehalf: 'Empfänger sehen, wer die Nachricht im Auftrag des vertretenen Postfachs gesendet hat.'
		},
		copies: 'Kopien gesendeter Nachrichten',
		destinations: {
			shared_only: 'Nur im vertretenen Postfach',
			delegate_only: 'Nur im Postfach der Stellvertretung',
			both: 'In beiden Postfächern'
		},
		rule: 'Jeder Schalter steuert die Kopie im vertretenen Postfach für eine Versandart. Dadurch entsteht keine zusätzliche Kopie im Postfach der Stellvertretung.',
		flags: {
			sendAs: 'Kopie im vertretenen Postfach für „Senden als“ zulassen',
			sendOnBehalf: 'Kopie im vertretenen Postfach für „Senden im Auftrag von“ zulassen'
		},
		result: 'Wirksame Berechtigungen',
		manage: 'Postfachverwaltung möglich.',
		noManage: 'Keine Postfachverwaltung möglich.',
		denied: 'Keine Sendeberechtigung.',
		allowed: 'Versand möglich.',
		blocked: 'Versand gesperrt.',
		policy: {
			shared_only: 'Die Richtlinie erlaubt Kopien nur im vertretenen Postfach.',
			delegate_only: 'Die Richtlinie erlaubt Kopien nur im Postfach der Stellvertretung.',
			both: 'Die Richtlinie erlaubt Kopien in beiden Postfächern.',
			blocked: 'Kein Postfach darf die erforderliche Kopie speichern.'
		}
	}
} satisfies Record<Locale, typeof en>;
