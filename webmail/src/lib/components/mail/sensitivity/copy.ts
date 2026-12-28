import type { Locale } from '$lib/i18n';
import type { BannerLabel, MailAction, safeFonts } from './policy';

export const fontNames = {
	'Arial, sans-serif': 'Arial',
	'Georgia, serif': 'Georgia',
	"'Courier New', monospace": 'Courier New',
} satisfies Record<typeof safeFonts[number], string>;

interface Copy {
	sensitivity: string;
	labels: Record<BannerLabel, string>;
	advisory: string;
	restricted: string;
	unknown: string;
	permissions: string;
	actions: Record<MailAction, string>;
	allowed: string;
	blocked: string;
	template: string;
	choose: string;
	font: string;
	preview: string;
	apply: string;
	rejected: string;
}

export const copy = {
	en: {
		sensitivity: 'Sensitivity',
		labels: {
			normal: 'Normal', personal: 'Personal', private: 'Private',
			confidential: 'Confidential', restricted: 'Restricted', unknown: 'Unknown label',
		},
		advisory: 'This label is advisory. Other restrictions may apply.',
		restricted: 'Webmail blocks these actions for this message.',
		unknown: 'Webmail cannot verify the label or restrictions. All four actions are blocked.',
		permissions: 'Actions in webmail',
		actions: { copy: 'Copy', forward: 'Forward', print: 'Print', 'external-send': 'Send externally' },
		allowed: 'Allowed',
		blocked: 'Blocked',
		template: 'Organization template',
		choose: 'Choose a template',
		font: 'Template font',
		preview: 'Plain text preview',
		apply: 'Apply template',
		rejected: 'Some templates failed safety checks and are unavailable. Contact your administrator.',
	},
	zh: {
		sensitivity: '敏感度',
		labels: {
			normal: '普通', personal: '个人', private: '私人',
			confidential: '机密', restricted: '受限', unknown: '未知标签',
		},
		advisory: '此标签仅供参考，其他限制仍可能适用。',
		restricted: '您无法在网页邮箱中对这封邮件执行以下操作。',
		unknown: '网页邮箱无法验证标签或限制。您无法执行以下四项操作。',
		permissions: '网页邮箱中的操作',
		actions: { copy: '复制', forward: '转发', print: '打印', 'external-send': '发送给组织外的收件人' },
		allowed: '允许',
		blocked: '已禁止',
		template: '组织模板',
		choose: '请选择模板',
		font: '模板字体',
		preview: '纯文本预览',
		apply: '应用模板',
		rejected: '部分模板未通过安全检查，无法使用。请您联系管理员。',
	},
	de: {
		sensitivity: 'Vertraulichkeit',
		labels: {
			normal: 'Normal', personal: 'Persönlich', private: 'Privat',
			confidential: 'Vertraulich', restricted: 'Eingeschränkt', unknown: 'Unbekannte Bezeichnung',
		},
		advisory: 'Diese Kennzeichnung dient als Hinweis. Andere Einschränkungen können gelten.',
		restricted: 'Webmail sperrt diese Aktionen für diese Nachricht.',
		unknown: 'Webmail kann die Kennzeichnung oder die Regeln nicht prüfen. Alle vier Aktionen sind gesperrt.',
		permissions: 'Aktionen in Webmail',
		actions: { copy: 'Kopieren', forward: 'Weiterleiten', print: 'Drucken', 'external-send': 'Extern senden' },
		allowed: 'Erlaubt',
		blocked: 'Gesperrt',
		template: 'Organisationsvorlage',
		choose: 'Wählen Sie eine Vorlage',
		font: 'Schriftart der Vorlage',
		preview: 'Vorschau als Klartext',
		apply: 'Vorlage anwenden',
		rejected: 'Einige Vorlagen haben die Sicherheitsprüfung nicht bestanden. Wenden Sie sich an Ihre Administration.',
	},
} satisfies Record<Locale, Copy>;
