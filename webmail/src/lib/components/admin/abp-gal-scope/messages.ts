import type { Locale } from '$lib/i18n';
import type { PreviewReason } from './validateAbpGalScope';

const en = {
	title: 'Global address list (GAL) preview',
	intro: 'Select an address book policy (ABP) to check who can see a sample recipient. This preview uses local examples and changes no settings.',
	viewer: 'Viewer’s policy',
	none: 'No assignment',
	request: 'Requested GAL',
	foreign: 'GAL A in another tenant',
	recipient: 'Sample recipient',
	both: 'In the GAL and OAB',
	galOnly: 'In the GAL only',
	oabOnly: 'In the OAB only',
	hidden: 'Hidden from address lists',
	disabled: 'Disabled account',
	otherPublication: 'Use an offline address book (OAB) published under another policy',
	results: 'Visibility by protocol',
	shown: 'Visible',
	denied: 'Denied',
	reason: {
		visible: 'The recipient is visible through all four protocols.',
		unassigned: 'Access denied. Please select a policy for the viewer.',
		invalid: 'Access denied. The policy or its lists are unavailable.',
		tenantMismatch: 'Access denied. The request crosses a tenant boundary.',
		policyMismatch: 'Access denied. The request uses another address book policy.',
		galMismatch: 'Access denied. The requested lists do not match the assigned policy.',
		stale: 'Access denied. The request uses an outdated directory version.',
		unavailable: 'Access denied. The recipient is hidden or disabled.',
		outsideGal: 'Access denied. Even for OAB export, the recipient must belong to the assigned GAL.',
		publicationMismatch: 'OAB access denied. The publication does not match the current policy.',
		outsideOab: 'OAB access denied. The recipient is outside the offline address book.'
	} satisfies Record<PreviewReason, string>
};

export const messages = {
	en,
	zh: {
		title: '全局地址列表 (GAL) 预览',
		intro: '请您选择通讯簿策略 (ABP)，查看谁可以看到示例收件人。此预览仅使用本地示例，不会更改设置。',
		viewer: '查看者的策略',
		none: '未分配策略',
		request: '请求的 GAL',
		foreign: '其他租户的 GAL A',
		recipient: '示例收件人',
		both: '同时在 GAL 和 OAB 中',
		galOnly: '仅在 GAL 中',
		oabOnly: '仅在 OAB 中',
		hidden: '已从地址列表中隐藏',
		disabled: '帐户已禁用',
		otherPublication: '使用按其他策略发布的脱机通讯簿 (OAB)',
		results: '各协议的可见性',
		shown: '可见',
		denied: '拒绝访问',
		reason: {
			visible: '通过这四种协议均可查看此收件人。',
			unassigned: '拒绝访问。请您为查看者选择策略。',
			invalid: '拒绝访问。策略或其地址列表不可用。',
			tenantMismatch: '拒绝访问。此请求涉及跨租户访问。',
			policyMismatch: '拒绝访问。请求使用了其他通讯簿策略。',
			galMismatch: '拒绝访问。请求的地址列表与分配的策略不匹配。',
			stale: '拒绝访问。请求使用了过期的目录版本。',
			unavailable: '拒绝访问。收件人已隐藏或已禁用。',
			outsideGal: '拒绝访问。即使是导出到 OAB，收件人也必须在分配的 GAL 中。',
			publicationMismatch: '拒绝访问 OAB。发布的通讯簿与当前策略不匹配。',
			outsideOab: '拒绝访问 OAB。此收件人不在脱机通讯簿中。'
		}
	},
	de: {
		title: 'Vorschau der globalen Adressliste (GAL)',
		intro: 'Wählen Sie eine Adressbuchrichtlinie (ABP), um zu prüfen, wer einen Beispielempfänger sehen kann. Die Vorschau verwendet lokale Beispiele und ändert keine Einstellungen.',
		viewer: 'Richtlinie des Betrachters',
		none: 'Keine Zuweisung',
		request: 'Angeforderte GAL',
		foreign: 'GAL A eines anderen Mandanten',
		recipient: 'Beispielempfänger',
		both: 'In GAL und OAB',
		galOnly: 'Nur in der GAL',
		oabOnly: 'Nur im OAB',
		hidden: 'In Adresslisten ausgeblendet',
		disabled: 'Deaktiviertes Konto',
		otherPublication: 'Offlineadressbuch (OAB) einer anderen Richtlinie verwenden',
		results: 'Sichtbarkeit nach Protokoll',
		shown: 'Sichtbar',
		denied: 'Verweigert',
		reason: {
			visible: 'Der Empfänger ist über alle vier Protokolle sichtbar.',
			unassigned: 'Zugriff verweigert. Wählen Sie eine Richtlinie für den Betrachter.',
			invalid: 'Zugriff verweigert. Die Richtlinie oder ihre Listen sind nicht verfügbar.',
			tenantMismatch: 'Zugriff verweigert. Die Anfrage betrifft einen anderen Mandanten.',
			policyMismatch: 'Zugriff verweigert. Die Anfrage verwendet eine andere Adressbuchrichtlinie.',
			galMismatch: 'Zugriff verweigert. Die angeforderten Listen passen nicht zur zugewiesenen Richtlinie.',
			stale: 'Zugriff verweigert. Die Anfrage verwendet eine veraltete Verzeichnisversion.',
			unavailable: 'Zugriff verweigert. Der Empfänger ist ausgeblendet oder deaktiviert.',
			outsideGal: 'Zugriff verweigert. Auch für den OAB-Export muss der Empfänger zur zugewiesenen GAL gehören.',
			publicationMismatch: 'OAB-Zugriff verweigert. Das veröffentlichte Adressbuch passt nicht zur aktuellen Richtlinie.',
			outsideOab: 'OAB-Zugriff verweigert. Der Empfänger ist nicht im Offlineadressbuch enthalten.'
		}
	}
} satisfies Record<Locale, typeof en>;
