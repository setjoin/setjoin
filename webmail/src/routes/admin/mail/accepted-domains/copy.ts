import type { Locale } from '$lib/i18n';
import type { Delivery, Mode, Problem, Scenario } from './routing';

const en = {
	title: 'Accepted domains',
	intro: 'Compare mail delivery during a phased migration. This read-only preview uses only your entries. It sends no mail and saves no changes.',
	domains: 'Domains to compare',
	start: 'Enter your domains and choose both modes to compare delivery.',
	hint: 'Enter one exact domain per line, such as example.org. Both phases apply to the entire list.',
	before: 'Starting mode',
	after: 'Next mode',
	beforeHost: 'Starting relay host',
	afterHost: 'Next relay host',
	choose: 'Choose a mode',
	mode: {
		Authoritative: 'Authoritative',
		InternalRelay: 'Internal relay',
		ExternalRelay: 'External relay'
	} satisfies Record<Mode, string>,
	explanation: {
		Authoritative: 'Deliver to local mailboxes only. Reject other recipients.',
		InternalRelay: 'Deliver locally. Relay mail to the other system only when the recipient has no local mailbox.',
		ExternalRelay: 'Relay all recipients to the other system without a local lookup.'
	} satisfies Record<Mode, string>,
	line: (number: number) => `Line ${number}`,
	errors: {
		invalidDomain: 'Enter a full ASCII domain without wildcards or blank lines.',
		duplicateDomain: 'Remove the repeated domain. Names are case-insensitive.',
		missingMode: 'Choose both modes to compare delivery.',
		invalidHost: 'Enter a full relay hostname, such as mx.example.org.',
		selfRelay: 'Choose a host outside the list of accepted domains to avoid a routing loop.',
		unexpectedHost: 'Remove the relay host for authoritative delivery.'
	} satisfies Record<Problem, string>,
	approval: 'I confirm the routing change for all listed domains in this preview.',
	pending: 'Confirm the change to see the comparison.',
	preview: 'Delivery preview',
	ready: 'The comparison is ready.',
	unchanged: 'Both phases use the same routing.',
	recipient: 'Recipient',
	scenario: {
		local: 'Local mailbox',
		nonLocal: 'No local mailbox',
		lookupFailed: 'Local lookup unavailable',
		outside: 'Domain outside the list'
	} satisfies Record<Scenario, string>,
	delivery: {
		deliver: 'Deliver locally',
		relay: 'Relay to',
		reject: 'Reject',
		block: 'Block delivery'
	} satisfies Record<Delivery, string>
};

export const copy = {
	en,
	zh: {
		title: '接受域',
		intro: '您可以比较分阶段迁移前后的邮件投递方式。此只读预览仅使用您输入的信息，不会发送邮件或保存更改。',
		domains: '要比较的域名',
		start: '请输入域名并选择两个阶段的模式，以比较投递方式。',
		hint: '请每行输入一个完整域名，例如 example.org。两个阶段的设置均适用于列表中的所有域名。',
		before: '起始模式',
		after: '下一阶段的模式',
		beforeHost: '起始阶段的中继主机',
		afterHost: '下一阶段的中继主机',
		choose: '请选择模式',
		mode: {
			Authoritative: '权威域',
			InternalRelay: '内部中继域',
			ExternalRelay: '外部中继域'
		},
		explanation: {
			Authoritative: '仅投递到本地邮箱，拒绝其他收件人。',
			InternalRelay: '优先投递到本地邮箱。收件人没有本地邮箱时，将邮件中继到另一套系统。',
			ExternalRelay: '不查询本地邮箱，直接将所有邮件中继到另一套系统。'
		},
		line: (number: number) => `第 ${number} 行`,
		errors: {
			invalidDomain: '请输入完整的 ASCII 域名，不允许使用通配符或留空行。',
			duplicateDomain: '请删除重复的域名。域名不区分大小写。',
			missingMode: '请选择两个阶段的模式以比较投递方式。',
			invalidHost: '请输入完整的中继主机名，例如 mx.example.org。',
			selfRelay: '请选择接受域列表以外的主机，以免产生路由循环。',
			unexpectedHost: '请移除权威域的中继主机。'
		},
		approval: '我确认在此次预览中更改列表内所有域的路由方式。',
		pending: '请确认更改以查看比较结果。',
		preview: '投递预览',
		ready: '您可以查看比较结果了。',
		unchanged: '两个阶段的路由方式相同。',
		recipient: '收件人',
		scenario: {
			local: '有本地邮箱',
			nonLocal: '无本地邮箱',
			lookupFailed: '本地查询不可用',
			outside: '域名不在列表中'
		},
		delivery: {
			deliver: '投递到本地邮箱',
			relay: '中继到',
			reject: '拒绝',
			block: '阻止投递'
		}
	},
	de: {
		title: 'Akzeptierte Domänen',
		intro: 'Vergleichen Sie die Zustellung bei einer schrittweisen Migration. Die schreibgeschützte Vorschau verwendet nur Ihre Eingaben. Sie versendet keine E-Mails und speichert keine Änderungen.',
		domains: 'Domänen für den Vergleich',
		start: 'Geben Sie Ihre Domänen ein und wählen Sie beide Modi für den Vergleich aus.',
		hint: 'Geben Sie pro Zeile eine vollständige Domäne ein, etwa example.org. Beide Phasen gelten für die gesamte Liste.',
		before: 'Ausgangsmodus',
		after: 'Nächster Modus',
		beforeHost: 'Bisheriger Relayhost',
		afterHost: 'Nächster Relayhost',
		choose: 'Modus auswählen',
		mode: {
			Authoritative: 'Autoritativ',
			InternalRelay: 'Internes Relay',
			ExternalRelay: 'Externes Relay'
		},
		explanation: {
			Authoritative: 'Nur an lokale Postfächer zustellen. Andere Empfänger ablehnen.',
			InternalRelay: 'Lokal zustellen und Nachrichten für Empfänger ohne lokales Postfach an das andere System weiterleiten.',
			ExternalRelay: 'Alle Nachrichten ohne lokale Suche an das andere System weiterleiten.'
		},
		line: (number: number) => `Zeile ${number}`,
		errors: {
			invalidDomain: 'Geben Sie eine vollständige ASCII-Domäne ohne Platzhalter oder Leerzeilen ein.',
			duplicateDomain: 'Entfernen Sie die doppelte Domäne. Groß- und Kleinschreibung spielt keine Rolle.',
			missingMode: 'Wählen Sie beide Modi für den Vergleich aus.',
			invalidHost: 'Geben Sie den vollständigen Namen des Relayhosts ein, etwa mx.example.org.',
			selfRelay: 'Wählen Sie einen Host außerhalb der Domänenliste, um eine Routingschleife zu vermeiden.',
			unexpectedHost: 'Entfernen Sie den Relayhost für die autoritative Zustellung.'
		},
		approval: 'Ich bestätige die Routingänderung für alle aufgeführten Domänen in dieser Vorschau.',
		pending: 'Bestätigen Sie die Änderung, um den Vergleich zu sehen.',
		preview: 'Zustellungsvorschau',
		ready: 'Der Vergleich ist bereit.',
		unchanged: 'Das Routing ist in beiden Phasen gleich.',
		recipient: 'Empfänger',
		scenario: {
			local: 'Lokales Postfach',
			nonLocal: 'Kein lokales Postfach',
			lookupFailed: 'Lokale Suche nicht verfügbar',
			outside: 'Domäne außerhalb der Liste'
		},
		delivery: {
			deliver: 'Lokal zustellen',
			relay: 'Weiterleiten an',
			reject: 'Ablehnen',
			block: 'Zustellung blockieren'
		}
	}
} satisfies Record<Locale, typeof en>;
