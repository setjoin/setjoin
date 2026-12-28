import type { Locale } from '$lib/i18n';

interface Copy {
	impersonation: string;
	delegation: string;
	mailbox: string;
	unknownMailbox: string;
	restrictions: string;
	signOut: string;
	returnToMailbox: string;
	exiting: string;
	failed: string;
}

export const copy = {
	en: {
		impersonation: 'Admin impersonation',
		delegation: 'Delegated access',
		mailbox: 'You’re viewing',
		unknownMailbox: 'Mailbox unavailable',
		restrictions: 'You can’t delete or export mail while impersonating another user.',
		signOut: 'Sign out to exit',
		returnToMailbox: 'Return to my mailbox',
		exiting: 'Exiting…',
		failed: 'Couldn’t exit. Please try again.',
	},
	zh: {
		impersonation: '管理员模拟登录',
		delegation: '委托访问',
		mailbox: '您正在查看',
		unknownMailbox: '无法识别邮箱',
		restrictions: '模拟登录期间，您无法删除或导出邮件。',
		signOut: '退出模拟登录并注销',
		returnToMailbox: '返回我的邮箱',
		exiting: '正在退出…',
		failed: '无法退出，请您重试。',
	},
	de: {
		impersonation: 'Admin-Identitätswechsel',
		delegation: 'Delegierter Zugriff',
		mailbox: 'Sie sehen das Postfach',
		unknownMailbox: 'Postfach nicht verfügbar',
		restrictions: 'Während des Identitätswechsels können Sie keine E-Mails löschen oder exportieren.',
		signOut: 'Zum Beenden abmelden',
		returnToMailbox: 'Zurück zu meinem Postfach',
		exiting: 'Wird beendet…',
		failed: 'Beenden fehlgeschlagen. Bitte versuchen Sie es erneut.',
	},
} satisfies Record<Locale, Copy>;
