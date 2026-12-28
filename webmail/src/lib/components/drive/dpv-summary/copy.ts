import type { Locale } from '$lib/i18n';

const en = {
	title: 'Version protection',
	blocked: 'You cannot delete or overwrite this version.',
	clear: 'None of these protections is active.',
	unconfirmed: 'Protection is unconfirmed. Deletion and overwriting remain blocked. Refresh version history.',
	tagged: 'Delete-Protected Version tag',
	held: 'Legal Hold',
	locked: 'WORM retention',
	active: 'Active',
	inactive: 'Inactive',
	reported: 'Reported active',
	unknown: 'Unconfirmed',
	rule: 'Any one of these protections blocks deletion and overwriting. Removing the tag never lifts a legal hold or ends WORM retention.',
};

export const copy = {
	en,
	zh: {
		title: '版本保护',
		blocked: '您无法删除或覆盖此版本。',
		clear: '以下保护措施均未生效。',
		unconfirmed: '保护状态尚未确认，您仍无法删除或覆盖此版本。请刷新版本历史。',
		tagged: '“受删除保护的版本”标记',
		held: '法律保留',
		locked: 'WORM 保留',
		active: '已生效',
		inactive: '未生效',
		reported: '上次显示已生效',
		unknown: '未确认',
		rule: '只要其中一项保护生效，您就无法删除或覆盖此版本。移除标记不会解除法律保留，也不会终止 WORM 保留。',
	},
	de: {
		title: 'Versionsschutz',
		blocked: 'Sie können diese Version weder löschen noch überschreiben.',
		clear: 'Keine dieser Schutzmaßnahmen ist aktiv.',
		unconfirmed: 'Der Schutzstatus ist unbestätigt. Löschen und Überschreiben bleiben gesperrt. Aktualisieren Sie den Versionsverlauf.',
		tagged: 'Markierung „Löschgeschützte Version“',
		held: 'Rechtliche Sperre',
		locked: 'WORM-Aufbewahrung',
		active: 'Aktiv',
		inactive: 'Inaktiv',
		reported: 'Als aktiv gemeldet',
		unknown: 'Unbestätigt',
		rule: 'Jede einzelne Schutzmaßnahme verhindert das Löschen und Überschreiben. Wenn Sie die Markierung entfernen, bleiben rechtliche Sperren und die WORM-Aufbewahrung in Kraft.',
	},
} satisfies Record<Locale, typeof en>;
