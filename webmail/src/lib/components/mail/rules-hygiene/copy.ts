import type { Locale } from '$lib/i18n';
import type { FindingKind } from './hygiene';

interface Copy {
	title: string;
	unavailable: string;
	empty: string;
	clear: string;
	incomplete: string;
	summary: (count: number) => string;
	rule: (id: number) => string;
	blocked: string;
	warning: string;
	findings: Record<FindingKind, { title: string; detail: (related: string) => string }>;
}

export const copy = {
	en: {
		title: 'Inbox rule review',
		unavailable: 'Rule checks are unavailable for this mailbox.',
		empty: 'No inbox rules are enabled.',
		clear: 'No outstanding warnings or blocks in this preview.',
		incomplete: 'Some rule data is missing. The preview may miss conflicts, loops or skipped rules.',
		summary: count => count === 1 ? '1 issue to review' : `${count} issues to review`,
		rule: id => `Rule ${id}`,
		blocked: 'Blocked in preview',
		warning: 'Warning',
		findings: {
			'silent-external-forward': {
				title: 'Silent external forwarding',
				detail: () => 'This rule would forward mail outside your organization without notifying you. Remove the external forward.'
			},
			looping: {
				title: 'Forwarding loop',
				detail: related => `Forwarded mail reaches ${related} and returns to this rule. Disable one forward to break the loop.`
			},
			conflicting: {
				title: 'Conflicting destinations',
				detail: related => `This rule changes where ${related} would file the same mail. Review the rule order.`
			},
			shadowed: {
				title: 'Rule never runs',
				detail: related => `Processing stops at ${related} for every matching message. Move this rule earlier if it should run.`
			}
		}
	},
	zh: {
		title: '收件箱规则检查',
		unavailable: '暂时无法检查此邮箱的规则。',
		empty: '没有已启用的收件箱规则。',
		clear: '本次预览中没有待处理的警告或拦截项。',
		incomplete: '部分规则数据缺失，预览可能无法发现所有冲突、转发循环或被跳过的规则。',
		summary: count => `有 ${count} 个问题需要您检查`,
		rule: id => `规则 ${id}`,
		blocked: '预览中已拦截',
		warning: '警告',
		findings: {
			'silent-external-forward': {
				title: '静默对外转发',
				detail: () => '此规则会在不通知您的情况下将邮件转发到组织外部。请您移除对外转发操作。'
			},
			looping: {
				title: '转发循环',
				detail: related => `转发的邮件经过${related}后又回到此规则。请您停用其中一项转发操作以中断循环。`
			},
			conflicting: {
				title: '邮件存放位置冲突',
				detail: related => `对于同一封邮件，此规则会更改${related}指定的存放位置。请您检查规则顺序。`
			},
			shadowed: {
				title: '规则无法执行',
				detail: related => `所有匹配的邮件都会在${related}处停止处理。如需执行此规则，请您将其移至前面。`
			}
		}
	},
	de: {
		title: 'Posteingangsregeln prüfen',
		unavailable: 'Die Regeln für dieses Postfach können derzeit nicht geprüft werden.',
		empty: 'Keine Posteingangsregeln sind aktiviert.',
		clear: 'In dieser Vorschau liegen keine offenen Warnungen oder Sperren vor.',
		incomplete: 'Zu einigen Regeln fehlen Daten. Die Vorschau kann Konflikte, Schleifen oder übersprungene Regeln übersehen.',
		summary: count => count === 1 ? 'Bitte prüfen Sie 1 Problem.' : `Bitte prüfen Sie ${count} Probleme.`,
		rule: id => `Regel ${id}`,
		blocked: 'In Vorschau blockiert',
		warning: 'Warnung',
		findings: {
			'silent-external-forward': {
				title: 'Externe Weiterleitung ohne Benachrichtigung',
				detail: () => 'Diese Regel würde E-Mails nach außen weiterleiten, ohne Sie zu benachrichtigen. Entfernen Sie die externe Weiterleitung.'
			},
			looping: {
				title: 'Weiterleitungsschleife',
				detail: related => `Weitergeleitete E-Mails gelangen über ${related} zurück zu dieser Regel. Deaktivieren Sie eine Weiterleitung, um die Schleife zu unterbrechen.`
			},
			conflicting: {
				title: 'Widersprüchliche Ablageorte',
				detail: related => `Diese Regel legt dieselben E-Mails an einem anderen Ort ab als ${related}. Prüfen Sie die Reihenfolge der Regeln.`
			},
			shadowed: {
				title: 'Regel wird nie ausgeführt',
				detail: related => `Bei allen Treffern endet die Verarbeitung bereits bei ${related}. Verschieben Sie diese Regel bei Bedarf nach oben.`
			}
		}
	}
} satisfies Record<Locale, Copy>;
