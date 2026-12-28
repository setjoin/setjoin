import type { Locale } from '$lib/i18n';
import type { RoutingResult } from './routing';

const en = {
	title: 'Accepted domain routing',
	intro: 'Select an example or enter a domain to preview delivery. This simulation sends no mail and changes no settings.',
	matrix: 'Coexistence routing matrix',
	kind: 'Domain type',
	unlisted: 'Unlisted domain',
	hit: 'Local recipient',
	miss: 'No local recipient',
	domain: 'Recipient domain',
	lookup: 'Directory result',
	unavailable: 'Lookup failed',
	previous: 'Previous relay domain',
	none: 'None',
	received: 'Received headers',
	relays: 'Relay hops',
	limit: 'Hop limit',
	trace: 'The highest count applies. Each relay needs one more hop.',
	hop: 'Hop {next} of {limit}',
	decisions: {
		local: 'Deliver locally',
		internal: 'Relay via the internal smart host',
		external: 'Relay via the outbound MX connector',
		unknownRecipient: 'Reject unknown recipient',
		notAccepted: 'Reject unknown domain',
		defer: 'Defer delivery until the directory is available.',
		noConnector: 'Reject relay. No connector is bound to this domain.',
		invalidTrace: 'Reject relay. Please check the hop counts and limit.',
		hopLimit: 'Reject relay. The next hop would exceed the limit.',
		loop: 'Reject relay. The route repeats a domain and connector.'
	} satisfies Record<RoutingResult['decision'], string>
};

export const messages = {
	en,
	zh: {
		title: '接受域路由',
		intro: '请您选择示例或输入域名以预览投递结果。此模拟不会发送邮件或更改设置。',
		matrix: '共存路由矩阵',
		kind: '域类型',
		unlisted: '未列出的域',
		hit: '有本地收件人',
		miss: '无本地收件人',
		domain: '收件人域名',
		lookup: '目录查询结果',
		unavailable: '查询失败',
		previous: '上一次中继的域名',
		none: '无',
		received: 'Received 标头数',
		relays: '中继跳数',
		limit: '跳数上限',
		trace: '按最高计数计算。每次中继还需一跳。',
		hop: '第 {next} 跳，上限为 {limit} 跳',
		decisions: {
			local: '本地投递',
			internal: '通过内部智能主机中继',
			external: '通过出站 MX 连接器中继',
			unknownRecipient: '拒收发往未知收件人的邮件',
			notAccepted: '拒收发往非接受域的邮件',
			defer: '暂缓投递，等待目录恢复可用。',
			noConnector: '拒绝中继。此域未绑定连接器。',
			invalidTrace: '拒绝中继。请您检查跳数和上限。',
			hopLimit: '拒绝中继。下一跳将超过上限。',
			loop: '拒绝中继。相同的域和连接器再次出现，形成路由环路。'
		}
	},
	de: {
		title: 'Routing für akzeptierte Domänen',
		intro: 'Wählen Sie ein Beispiel oder geben Sie eine Domäne ein, um die Zustellung zu prüfen. Die Simulation sendet keine E-Mails und ändert keine Einstellungen.',
		matrix: 'Routingmatrix für die Koexistenz',
		kind: 'Domänentyp',
		unlisted: 'Nicht aufgeführte Domäne',
		hit: 'Lokaler Empfänger',
		miss: 'Kein lokaler Empfänger',
		domain: 'Empfängerdomäne',
		lookup: 'Verzeichnisergebnis',
		unavailable: 'Abfrage fehlgeschlagen',
		previous: 'Vorherige Relaydomäne',
		none: 'Keine',
		received: 'Received-Kopfzeilen',
		relays: 'Relay-Hops',
		limit: 'Hop-Limit',
		trace: 'Der höchste Wert zählt. Jede Weiterleitung benötigt einen zusätzlichen Hop.',
		hop: 'Hop {next} von {limit}',
		decisions: {
			local: 'Lokal zustellen',
			internal: 'Über den internen Smarthost weiterleiten',
			external: 'Über den ausgehenden MX-Connector weiterleiten',
			unknownRecipient: 'Unbekannten Empfänger ablehnen',
			notAccepted: 'Nicht akzeptierte Domäne ablehnen',
			defer: 'Zustellung verschieben, bis das Verzeichnis verfügbar ist.',
			noConnector: 'Weiterleitung abgelehnt. Dieser Domäne ist kein Connector zugeordnet.',
			invalidTrace: 'Weiterleitung abgelehnt. Prüfen Sie die Hop-Zähler und das Limit.',
			hopLimit: 'Weiterleitung abgelehnt. Der nächste Hop würde das Limit überschreiten.',
			loop: 'Weiterleitung abgelehnt. Dieselbe Domäne und derselbe Connector bilden eine Routingschleife.'
		}
	}
} satisfies Record<Locale, typeof en>;
