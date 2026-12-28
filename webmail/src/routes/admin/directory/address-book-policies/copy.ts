import type { Locale } from '$lib/i18n';
import type { BlockReason, ListKind, Scenario } from './preview';

interface Copy {
	title: string;
	intro: string;
	mailbox: string;
	north: string;
	south: string;
	scenario: string;
	scenarios: Record<Scenario, string>;
	passed: string;
	blocked: string;
	reasons: Record<BlockReason, string>;
	recover: string;
	assignment: string;
	listNames: Record<ListKind, string>;
	names: Record<string, string>;
	empty: string;
}

const people = { alex: 'Alex Morgan', mei: 'Mei Lin', lea: 'Lea Klein', sam: 'Sam Park' };

export const copy: Record<Locale, Copy> = {
	en: {
		title: 'Address book policies',
		intro: 'Choose a mailbox to see what its address book policy (ABP) allows. This read-only preview checks both offices using fictional data.',
		mailbox: 'Sample mailbox',
		north: 'North office',
		south: 'South office',
		scenario: 'Isolation check',
		scenarios: {
			isolated: 'Separate policies',
			unassigned: 'Missing assignment',
			duplicate: 'Duplicate policy ID',
			foreign: 'Different tenant',
			gal: 'GAL leak',
			roomList: 'Room list leak',
			oab: 'OAB leak'
		},
		passed: 'Both policies keep their entries separate.',
		blocked: 'Preview blocked',
		reasons: {
			assignment: 'A mailbox or room has no valid policy assignment.',
			duplicate: 'An ID appears more than once in the directory or in one list.',
			tenant: 'The directory contains data from another tenant.',
			invalid: 'A directory entry is missing or invalid.',
			leak: 'A list or entry belongs to another policy.',
			outsideGal: 'A mailbox or list entry is missing from its global address list.',
			nonRoom: 'The room list contains a mailbox that is not a room.'
		},
		recover: 'Select “Separate policies” to view the example again.',
		assignment: 'Assigned policy',
		listNames: { gal: 'Global address list (GAL)', roomList: 'Room list', oab: 'Offline address book (OAB)' },
		names: { ...people, cedar: 'Cedar room', birch: 'Birch room' },
		empty: 'No entries'
	},
	zh: {
		title: '地址簿策略',
		intro: '您可以选择一个邮箱，查看其地址簿策略 (ABP) 允许显示的条目。此只读预览使用虚构数据检查两个办公室的策略。',
		mailbox: '示例邮箱',
		north: '北区办公室',
		south: '南区办公室',
		scenario: '隔离检查',
		scenarios: {
			isolated: '策略相互隔离',
			unassigned: '未分配策略',
			duplicate: '策略 ID 重复',
			foreign: '租户不符',
			gal: '全局地址列表跨策略泄露',
			roomList: '会议室列表跨策略泄露',
			oab: '脱机地址簿跨策略泄露'
		},
		passed: '两项策略的条目已相互隔离。',
		blocked: '已阻止预览',
		reasons: {
			assignment: '邮箱或会议室未分配有效策略。',
			duplicate: '目录或同一列表中存在重复的 ID。',
			tenant: '目录中包含其他租户的数据。',
			invalid: '目录条目缺失或无效。',
			leak: '列表或条目属于另一项策略。',
			outsideGal: '全局地址列表中缺少所需的邮箱或列表条目。',
			nonRoom: '会议室列表中包含非会议室邮箱。'
		},
		recover: '请选择“策略相互隔离”以重新查看示例。',
		assignment: '已分配的策略',
		listNames: { gal: '全局地址列表 (GAL)', roomList: '会议室列表', oab: '脱机地址簿 (OAB)' },
		names: { ...people, cedar: '雪松会议室', birch: '白桦会议室' },
		empty: '没有条目'
	},
	de: {
		title: 'Adressbuchrichtlinien',
		intro: 'Wählen Sie ein Postfach aus, um die Einträge seiner Adressbuchrichtlinie (ABP) zu sehen. Die schreibgeschützte Vorschau prüft beide Büros anhand fiktiver Daten.',
		mailbox: 'Beispielpostfach',
		north: 'Büro Nord',
		south: 'Büro Süd',
		scenario: 'Prüfung der Trennung',
		scenarios: {
			isolated: 'Getrennte Richtlinien',
			unassigned: 'Fehlende Zuweisung',
			duplicate: 'Doppelte Richtlinien-ID',
			foreign: 'Anderer Mandant',
			gal: 'Fremder Eintrag in der GAL',
			roomList: 'Fremder Eintrag in der Raumliste',
			oab: 'Fremder Eintrag im OAB'
		},
		passed: 'Die Einträge beider Büros sind voneinander getrennt.',
		blocked: 'Vorschau gesperrt',
		reasons: {
			assignment: 'Einem Postfach oder Raum fehlt eine gültige Richtlinie.',
			duplicate: 'Eine ID kommt im Verzeichnis oder in einer Liste mehrfach vor.',
			tenant: 'Das Verzeichnis enthält Daten eines anderen Mandanten.',
			invalid: 'Ein Verzeichniseintrag fehlt oder ist ungültig.',
			leak: 'Eine Liste oder ein Eintrag gehört zu einer anderen Richtlinie.',
			outsideGal: 'Ein Postfach oder Listeneintrag fehlt in der zugehörigen globalen Adressliste.',
			nonRoom: 'Die Raumliste enthält ein Postfach, das kein Raumpostfach ist.'
		},
		recover: 'Wählen Sie „Getrennte Richtlinien“, um das Beispiel erneut anzuzeigen.',
		assignment: 'Zugewiesene Richtlinie',
		listNames: { gal: 'Globale Adressliste (GAL)', roomList: 'Raumliste', oab: 'Offlineadressbuch (OAB)' },
		names: { ...people, cedar: 'Raum Zeder', birch: 'Raum Birke' },
		empty: 'Keine Einträge'
	}
};
