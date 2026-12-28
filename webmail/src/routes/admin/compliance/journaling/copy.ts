import type { Locale } from '$lib/i18n';

const en = {
	title: 'Mail journaling',
	denied: 'You need mail administration and compliance write access to review this policy.',
	checking: 'Checking access…',
	intro: 'Try a rule with sample data. Changes stay on this page and do not affect mail delivery.',
	rule: 'Journal rule',
	scope: 'Mail in scope',
	scopes: { internal: 'Internal only', external: 'External only', global: 'All mail' },
	scopeHint: {
		internal: 'Both sender and recipient are in your organization.',
		external: 'The sender or recipient is outside your organization.',
		global: 'Includes internal and external deliveries.'
	},
	group: 'Recipient group ID (optional)',
	groupHint: 'Limit the rule to mail to or from group members. Leave blank for everyone.',
	groupError: 'Enter a positive 64-bit group ID or leave this field blank.',
	target: 'Journal envelope mailbox',
	alternate: 'Alternate failure mailbox',
	mailboxError: 'Enter one bare ASCII address with a full domain.',
	duplicate: 'Choose a different mailbox for failures.',
	verification: 'This preview checks syntax only. The server must verify both mailboxes and exclude senders, recipients, blind copies and expanded group members.',
	queue: 'Dead-letter queue',
	depth: 'Simulated report count',
	warning: 'Warning at',
	critical: 'Critical at',
	countError: 'Enter a whole number of zero or more.',
	limitError: 'Use positive whole numbers with the warning below the critical threshold.',
	level: { below: 'Below warning', warning: 'Warning', critical: 'Critical', unknown: 'Check queue inputs' },
	retention: 'Thresholds control alerts only. Quarantine terminal failures immediately and transient failures after 10 attempts or 7 days. Never discard a report.',
	mode: 'On journal failure',
	modes: { failClosed: 'Fail closed', defer: 'Defer journal delivery' },
	delivery: {
		failClosed: 'Reject the original message if journaling fails.',
		defer: 'Retry the journal copy later. Release the original only after the report, immutable record and operator alert are committed together.',
		blocked: 'Delivery blocked. Correct the highlighted fields.'
	},
	safety: 'Both modes block delivery if a route is unverified or storage is uncertain.',
	baseline: 'Comparison rule',
	everyone: 'Everyone',
	thresholds: 'Warning / critical',
	review: 'Review changes',
	reasons: {
		scope: 'The rule covers new mail traffic.',
		group: 'The rule may include new participants.',
		target: 'Journal copies go to a different mailbox.',
		alternate: 'Failure reports go to a different mailbox.',
		mode: 'The original may arrive before its journal copy.',
		thresholds: 'At least one queue alert will trigger later.'
	},
	consent: 'I confirm these changes to the journaling policy.',
	apply: 'Use as comparison rule',
	reset: 'Revert changes',
	updated: 'Comparison rule updated for this preview only.'
};

const zh: typeof en = {
	title: '邮件日志归档',
	denied: '您需要邮件管理权限和合规写入权限才能查看此策略。',
	checking: '正在检查权限…',
	intro: '您可以使用示例数据试验规则。更改仅在本页有效，不会影响邮件投递。',
	rule: '日志归档规则',
	scope: '邮件范围',
	scopes: { internal: '仅内部邮件', external: '仅外部邮件', global: '所有邮件' },
	scopeHint: {
		internal: '发件人和收件人均在您的组织内。',
		external: '发件人或收件人在您的组织外。',
		global: '包括内部和外部邮件。'
	},
	group: '收件人组 ID（可选）',
	groupHint: '仅归档组成员收发的邮件。留空则适用于所有人。',
	groupError: '请您输入有效的 64 位正整数组 ID，或将此字段留空。',
	target: '日志信封目标邮箱',
	alternate: '投递失败备用邮箱',
	mailboxError: '请您只输入一个包含完整域名的 ASCII 邮箱地址，不含显示名称。',
	duplicate: '请您选择另一个邮箱接收失败报告。',
	verification: '预览仅检查地址格式。服务器还须验证两个邮箱，并排除发件人、收件人、密送收件人和展开后的组成员。',
	queue: '死信队列',
	depth: '模拟报告数量',
	warning: '警告阈值',
	critical: '严重告警阈值',
	countError: '请您输入非负整数。',
	limitError: '请您输入正整数，警告阈值须低于严重告警阈值。',
	level: { below: '低于警告阈值', warning: '警告', critical: '严重告警', unknown: '请您检查队列参数' },
	retention: '阈值仅用于告警。永久失败时立即隔离报告，暂时失败时最多尝试 10 次或重试 7 天，先达到任一上限即隔离。绝不丢弃报告。',
	mode: '归档失败时',
	modes: { failClosed: '失败时阻止投递', defer: '延迟投递归档副本' },
	delivery: {
		failClosed: '日志归档失败时拒绝投递原邮件。',
		defer: '稍后重试归档副本。仅在报告、不可变记录和管理员告警一并持久保存后，才允许投递原邮件。',
		blocked: '已阻止投递。请您更正标出的字段。'
	},
	safety: '路由未经验证或无法确认存储成功时，两种模式都会阻止投递。',
	baseline: '对照规则',
	everyone: '所有人',
	thresholds: '警告 / 严重告警',
	review: '检查更改',
	reasons: {
		scope: '规则将涵盖其他类型的邮件。',
		group: '规则可能涵盖新的参与者。',
		target: '归档副本将发送至其他邮箱。',
		alternate: '失败报告将发送至其他邮箱。',
		mode: '原邮件可能先于归档副本送达。',
		thresholds: '至少一项队列告警将延后触发。'
	},
	consent: '我确认以上日志归档策略更改。',
	apply: '设为对照规则',
	reset: '撤销更改',
	updated: '已更新对照规则，仅对本次预览有效。'
};

const de: typeof en = {
	title: 'E-Mail-Journal',
	denied: 'Sie benötigen Zugriff auf die E-Mail-Verwaltung und Schreibrechte für Compliance.',
	checking: 'Zugriff wird geprüft…',
	intro: 'Testen Sie eine Regel mit Beispieldaten. Änderungen gelten nur auf dieser Seite und haben keinen Einfluss auf die Zustellung.',
	rule: 'Journalregel',
	scope: 'Geltungsbereich',
	scopes: { internal: 'Nur intern', external: 'Nur extern', global: 'Alle Nachrichten' },
	scopeHint: {
		internal: 'Absender und Empfänger gehören zu Ihrer Organisation.',
		external: 'Absender oder Empfänger gehört nicht zu Ihrer Organisation.',
		global: 'Umfasst interne und externe Zustellungen.'
	},
	group: 'Empfängergruppen-ID (optional)',
	groupHint: 'Beschränken Sie die Regel auf Nachrichten von oder an Gruppenmitglieder. Lassen Sie das Feld für alle leer.',
	groupError: 'Geben Sie eine positive 64-Bit-Gruppen-ID ein oder lassen Sie das Feld leer.',
	target: 'Zielpostfach für Journalberichte',
	alternate: 'Ersatzpostfach für Fehlerberichte',
	mailboxError: 'Geben Sie eine einzelne ASCII-Adresse mit vollständiger Domain ohne Anzeigenamen ein.',
	duplicate: 'Wählen Sie für Fehlerberichte ein anderes Postfach.',
	verification: 'Die Vorschau prüft nur das Format. Der Server muss beide Postfächer prüfen und Absender, Empfänger, Blindkopieempfänger und Mitglieder aufgelöster Gruppen ausschließen.',
	queue: 'Warteschlange für unzustellbare Berichte',
	depth: 'Simulierte Anzahl der Berichte',
	warning: 'Warnung ab',
	critical: 'Kritisch ab',
	countError: 'Geben Sie eine ganze Zahl ab null ein.',
	limitError: 'Geben Sie positive ganze Zahlen ein. Die Warnschwelle muss unter der kritischen Schwelle liegen.',
	level: { below: 'Unter der Warnschwelle', warning: 'Warnung', critical: 'Kritisch', unknown: 'Eingaben prüfen' },
	retention: 'Schwellen gelten nur für Alarme. Bei endgültigen Fehlern kommt der Bericht sofort in Quarantäne, bei vorübergehenden nach 10 Versuchen oder 7 Tagen. Kein Bericht wird verworfen.',
	mode: 'Bei Journalfehlern',
	modes: { failClosed: 'Zustellung sperren', defer: 'Journalzustellung aufschieben' },
	delivery: {
		failClosed: 'Bei einem Journalfehler wird die ursprüngliche Nachricht abgewiesen.',
		defer: 'Die Zustellung der Journalkopie wird später erneut versucht. Das Original darf erst zugestellt werden, wenn Bericht, unveränderlicher Eintrag und Alarm für die Administration gemeinsam dauerhaft gespeichert sind.',
		blocked: 'Zustellung gesperrt. Korrigieren Sie die markierten Felder.'
	},
	safety: 'Beide Modi sperren die Zustellung, wenn der Zustellweg ungeprüft oder die Speicherung ungewiss ist.',
	baseline: 'Vergleichsregel',
	everyone: 'Alle',
	thresholds: 'Warnung / kritisch',
	review: 'Änderungen prüfen',
	reasons: {
		scope: 'Die Regel erfasst zusätzlichen Nachrichtenverkehr.',
		group: 'Die Regel kann weitere Personen erfassen.',
		target: 'Journalkopien gehen an ein anderes Postfach.',
		alternate: 'Fehlerberichte gehen an ein anderes Postfach.',
		mode: 'Das Original kann vor der Journalkopie ankommen.',
		thresholds: 'Mindestens ein Alarm wird später ausgelöst.'
	},
	consent: 'Ich bestätige diese Änderungen an der Journalrichtlinie.',
	apply: 'Als Vergleichsregel nutzen',
	reset: 'Änderungen verwerfen',
	updated: 'Die Vergleichsregel wurde nur für diese Vorschau aktualisiert.'
};

export const copy = { en, zh, de } satisfies Record<Locale, typeof en>;
