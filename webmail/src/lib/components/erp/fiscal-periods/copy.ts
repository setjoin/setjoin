import type { Locale } from '$lib/i18n';
import type { Issue, PeriodState } from './validator';

type Copy = Record<Issue['code'], string> & {
	title: string;
	preview: string;
	state: Record<PeriodState, string>;
	action: Record<PeriodState, string>;
	reason: string;
	history: string;
	rates: string;
	valuation: string;
	validRates: string;
};

export const copy: Record<Locale, Copy> = {
	en: {
		title: 'Fiscal period',
		preview: 'Preview only. Changes and audit entries stay in this view.',
		state: { open: 'Open', closing: 'Closing', closed: 'Closed' },
		action: { open: 'Start closing', closing: 'Close period', closed: 'Reopen period' },
		reason: 'Reason for reopening',
		history: 'Audit history',
		rates: 'Exchange rates',
		valuation: 'Valuation time',
		validRates: 'Exchange rate checks passed.',
		disabled: 'Fiscal periods are disabled.',
		invalidPeriod: 'Please check the period identifier, state and UTC dates.',
		invalidTransition: 'This change is unavailable in the current period state.',
		missingActor: 'An identified user is required for the audit history.',
		invalidAuditTime: 'The audit timestamp is invalid.',
		reopenDenied: 'You do not have permission to reopen this period.',
		reasonRequired: 'Please enter a reason for the audit history.',
		invalidSnapshot: 'Please provide exchange rates, a UTC valuation time and a valid age limit.',
		invalidCurrency: 'Please use three uppercase letters for each currency and quote only foreign currencies.',
		duplicateRate: 'Please provide only one rate per currency.',
		missingRate: 'A required exchange rate is missing.',
		invalidRate: 'Please provide a positive decimal exchange rate.',
		invalidQuoteTime: 'Please provide a valid UTC quote time.',
		futureRate: 'The quote is later than the valuation time.',
		staleRate: 'The exchange rate exceeds the age limit.'
	},
	zh: {
		title: '会计期间',
		preview: '仅供预览。更改和审计记录只保留在当前视图中。',
		state: { open: '已开放', closing: '结账中', closed: '已结账' },
		action: { open: '开始结账', closing: '完成结账', closed: '重新开放期间' },
		reason: '重新开放的原因',
		history: '审计记录',
		rates: '汇率',
		valuation: '估值时间',
		validRates: '汇率验证已通过。',
		disabled: '会计期间功能未启用。',
		invalidPeriod: '请您检查期间标识、状态和 UTC 日期。',
		invalidTransition: '当前期间状态不允许此项更改。',
		missingActor: '审计记录需要明确的操作人身份。',
		invalidAuditTime: '审计时间戳无效。',
		reopenDenied: '您没有重新开放此期间的权限。',
		reasonRequired: '请您填写重新开放的原因，以便记入审计记录。',
		invalidSnapshot: '请您提供汇率、UTC 估值时间和有效的时限。',
		invalidCurrency: '请您使用三个大写字母表示币种，并且仅提供外币汇率。',
		duplicateRate: '每种外币请您仅提供一个汇率。',
		missingRate: '缺少所需的汇率。',
		invalidRate: '请您以十进制格式输入大于零的汇率。',
		invalidQuoteTime: '请您提供有效的 UTC 报价时间。',
		futureRate: '报价时间晚于估值时间。',
		staleRate: '汇率已超过有效时限。'
	},
	de: {
		title: 'Buchungsperiode',
		preview: 'Nur Vorschau. Änderungen und Prüfprotokoll bleiben auf diese Ansicht beschränkt.',
		state: { open: 'Offen', closing: 'Im Abschluss', closed: 'Abgeschlossen' },
		action: { open: 'Abschluss starten', closing: 'Periode abschließen', closed: 'Periode wieder öffnen' },
		reason: 'Grund für die Wiedereröffnung',
		history: 'Prüfprotokoll',
		rates: 'Wechselkurse',
		valuation: 'Bewertungszeitpunkt',
		validRates: 'Die Wechselkurse wurden erfolgreich geprüft.',
		disabled: 'Buchungsperioden sind deaktiviert.',
		invalidPeriod: 'Bitte prüfen Sie die Kennung, den Status und die UTC-Daten der Periode.',
		invalidTransition: 'Der aktuelle Status lässt diese Änderung nicht zu.',
		missingActor: 'Für das Prüfprotokoll ist eine Benutzerkennung erforderlich.',
		invalidAuditTime: 'Der Zeitstempel für das Prüfprotokoll ist ungültig.',
		reopenDenied: 'Sie dürfen diese Periode nicht wieder öffnen.',
		reasonRequired: 'Bitte geben Sie einen Grund für das Prüfprotokoll ein.',
		invalidSnapshot: 'Bitte geben Sie Wechselkurse, den UTC-Bewertungszeitpunkt und ein gültiges Höchstalter an.',
		invalidCurrency: 'Bitte verwenden Sie drei Großbuchstaben pro Währung und geben Sie nur Fremdwährungskurse an.',
		duplicateRate: 'Bitte geben Sie nur einen Kurs pro Währung an.',
		missingRate: 'Ein erforderlicher Wechselkurs fehlt.',
		invalidRate: 'Bitte geben Sie den Wechselkurs als positive Dezimalzahl an.',
		invalidQuoteTime: 'Bitte geben Sie einen gültigen UTC-Kurszeitpunkt an.',
		futureRate: 'Der Kurszeitpunkt liegt nach dem Bewertungszeitpunkt.',
		staleRate: 'Der Wechselkurs überschreitet das zulässige Höchstalter.'
	}
};
