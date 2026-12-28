import type { Locale } from '$lib/i18n';

// Route-local until the shared catalogs admit the post-GA review surface.
const en = {
	triage: 'Suggested rules',
	cleanup: 'Noise cleanup',
	health: 'Rule health',
	'create-rule': 'Review rule',
	'auto-archive-rule': 'Auto-archive',
	bundle: 'Bundle',
	unsubscribe: 'Unsubscribe',
	dismiss: 'Dismiss',
	triageReason: (n: number) => `You filed ${n} messages this way in 14 days. The preview found no protected matches.`,
	cleanupReason: (n: number) => `${n} messages in 30 days, none opened or replied to.`,
	'high-regret': (rescues: number, matches: number) => `High regret · ${rescues} rescues in ${matches} matches. Consider narrowing this rule.`,
	dead: (days: number) => `Dead · No matches in ${days} days. Check whether you still need this rule.`,
	shadowed: 'Shadowed · Earlier rules stop processing all matching messages.',
	draft: 'Review the draft and save it to apply the rule to future mail.',
	requireClear: 'Saving requires a new preview with at least one match and no protected messages.',
	hide: 'Hide this suggestion for this visit? Your rules and messages will stay unchanged.',
	group: 'Continue to group messages from this sender or list?',
	stop: 'Continue to unsubscribe? The sender may stop delivering these messages.',
	unavailable: 'Couldn’t open the requested action. Refresh your rules and try again.'
};

export const reviewCopy: Record<Locale, typeof en> = {
	en,
	zh: {
		triage: '建议的规则',
		cleanup: '清理低关注邮件',
		health: '规则健康状况',
		'create-rule': '查看规则',
		'auto-archive-rule': '自动归档',
		bundle: '归组',
		unsubscribe: '退订',
		dismiss: '忽略',
		triageReason: n => `您在 14 天内以相同方式整理了 ${n} 封邮件。预览中没有匹配的受保护邮件。`,
		cleanupReason: n => `30 天内收到 ${n} 封邮件，均未打开或回复。`,
		'high-regret': (rescues, matches) => `频繁撤销 · 匹配 ${matches} 次，找回 ${rescues} 封邮件。建议缩小范围。`,
		dead: days => `未命中 · ${days} 天内没有匹配的邮件。请检查是否仍需此规则。`,
		shadowed: '被遮挡 · 排在前面的规则已停止处理所有匹配的邮件。',
		draft: '查看并保存草稿后，规则将应用于新邮件。',
		requireClear: '保存前需重新预览，且至少匹配一封邮件，不能匹配受保护的邮件。',
		hide: '本次访问期间隐藏此建议？规则和邮件将保持不变。',
		group: '继续将此发件人或邮件列表的邮件归组？',
		stop: '继续退订？发件人可能会停止发送这些邮件。',
		unavailable: '无法打开所选操作。请刷新规则后重试。'
	},
	de: {
		triage: 'Regelvorschläge',
		cleanup: 'Selten gelesene Nachrichten',
		health: 'Regelstatus',
		'create-rule': 'Regel prüfen',
		'auto-archive-rule': 'Automatisch archivieren',
		bundle: 'Bündeln',
		unsubscribe: 'Abbestellen',
		dismiss: 'Ausblenden',
		triageReason: n => `In 14 Tagen haben Sie ${n} Nachrichten so abgelegt. Die Vorschau zeigt keine geschützten Treffer.`,
		cleanupReason: n => `${n} Nachrichten in 30 Tagen, keine geöffnet oder beantwortet.`,
		'high-regret': (rescues, matches) => `Häufig rückgängig gemacht · ${rescues} von ${matches} Treffern wiederhergestellt. Prüfen Sie die Bedingungen.`,
		dead: days => `Inaktiv · Keine Treffer in ${days} Tagen. Benötigen Sie diese Regel noch?`,
		shadowed: 'Verdeckt · Frühere Regeln stoppen die Verarbeitung aller Treffer.',
		draft: 'Prüfen und speichern Sie den Entwurf, um die Regel auf neue Nachrichten anzuwenden.',
		requireClear: 'Zum Speichern muss eine neue Vorschau mindestens einen Treffer und keine geschützten Nachrichten zeigen.',
		hide: 'Diesen Vorschlag für diesen Besuch ausblenden? Regeln und Nachrichten bleiben unverändert.',
		group: 'Nachrichten dieses Absenders oder dieser Liste bündeln?',
		stop: 'Mit der Abmeldung fortfahren? Der Absender sendet diese Nachrichten dann möglicherweise nicht mehr.',
		unavailable: 'Aktion konnte nicht geöffnet werden. Laden Sie die Regeln neu und versuchen Sie es erneut.'
	}
};
