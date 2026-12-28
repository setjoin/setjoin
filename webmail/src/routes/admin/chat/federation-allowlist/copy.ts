import type { Locale } from '$lib/i18n';
import type { PinState, RoomState, TrustState } from './preview';

interface Copy {
	title: string;
	intro: string;
	reset: string;
	enable: string;
	allowlist: string;
	anchorHint: string;
	roles: { hub: string; member: string };
	allow: (domain: string) => string;
	anchor: (domain: string) => string;
	none: string;
	pin: Record<PinState, string>;
	trust: Record<TrustState, string>;
	room: (domain: string) => string;
	scenario: string;
	state: Record<RoomState, string>;
	banner: Record<RoomState, string>;
	send: string;
	receive: string;
	allowed: string;
	blocked: string;
}

export const copy: Record<Locale, Copy> = {
	en: {
		title: 'Federation allowlist preview',
		intro: 'Test two example organizations. Federation is off by default. Your changes stay on this page and send no messages.',
		reset: 'Reset preview',
		enable: 'Simulate federation',
		allowlist: 'Mutual approval',
		anchorHint: 'Each organization must allow the other and pin its trust anchor. The sample SHA-256 fingerprints are abbreviated here.',
		roles: { hub: 'Room hub', member: 'Member' },
		allow: domain => `Allow ${domain}`,
		anchor: domain => `Pinned anchor for ${domain}`,
		none: 'No anchor pinned',
		pin: {
			missing: 'Pin required',
			invalid: 'Invalid fingerprint',
			mismatch: 'Wrong anchor',
			match: 'Anchor matches'
		},
		trust: {
			off: 'Federation is off.',
			pending: 'Both organizations must opt in.',
			untrusted: 'Check the pinned anchors on both sides.',
			ready: 'Both organizations approved. Both anchors match.'
		},
		room: domain => `Room membership for ${domain}`,
		scenario: 'Preview a room state',
		state: { active: 'Active', parked: 'Parked', revoked: 'Revoked' },
		banner: {
			active: 'The organization is on the roster. Sending and receiving require mutual approval and matching anchors.',
			parked: 'A delivery backlog has paused new messages to this member. It stays on the roster and can still send when trust checks pass.',
			revoked: 'Room access was withdrawn. The organization left the roster and its room mirror is read-only. Restoring trust alone cannot readmit it.'
		},
		send: 'Send to hub',
		receive: 'Receive from hub',
		allowed: 'Allowed',
		blocked: 'Blocked'
	},
	zh: {
		title: '联邦通信允许列表预览',
		intro: '您可以使用两个示例组织进行模拟。联邦通信默认关闭。您的更改仅在此页面生效，不会发送消息。',
		reset: '重置预览',
		enable: '模拟开启联邦通信',
		allowlist: '双方授权',
		anchorHint: '双方都须将对方加入允许列表，并固定对方的信任锚。此处仅显示示例 SHA-256 指纹的首尾部分。',
		roles: { hub: '中心组织', member: '成员组织' },
		allow: domain => `允许与 ${domain} 通信`,
		anchor: domain => `为 ${domain} 固定的信任锚`,
		none: '未固定信任锚',
		pin: {
			missing: '请固定信任锚',
			invalid: '指纹无效',
			mismatch: '信任锚不匹配',
			match: '信任锚匹配'
		},
		trust: {
			off: '联邦通信已关闭。',
			pending: '双方组织都须明确同意。',
			untrusted: '请您检查双方固定的信任锚。',
			ready: '双方均已授权，且信任锚均匹配。'
		},
		room: domain => `${domain} 的房间成员资格`,
		scenario: '预览房间状态',
		state: { active: '正常', parked: '已暂停投递', revoked: '已撤销' },
		banner: {
			active: '该组织在成员名单中。双方授权且信任锚匹配后才可收发消息。',
			parked: '因消息积压，中心组织已暂停向该成员投递新消息。该组织仍保留成员资格，通过信任检查后仍可发送消息。',
			revoked: '房间访问权限已撤销。该组织已移出成员名单，本地房间镜像为只读。恢复信任关系不会自动恢复成员资格。'
		},
		send: '向中心组织发送',
		receive: '接收中心组织的消息',
		allowed: '允许',
		blocked: '已阻止'
	},
	de: {
		title: 'Vorschau der Föderationsfreigaben',
		intro: 'Testen Sie zwei Beispielorganisationen. Die Föderation ist standardmäßig aus. Ihre Änderungen gelten nur auf dieser Seite. Es werden keine Nachrichten gesendet.',
		reset: 'Vorschau zurücksetzen',
		enable: 'Föderation simulieren',
		allowlist: 'Gegenseitige Freigabe',
		anchorHint: 'Beide Organisationen müssen die Gegenseite zulassen und deren Vertrauensanker festlegen. Die SHA-256-Fingerabdrücke der Beispiele sind hier gekürzt.',
		roles: { hub: 'Hub', member: 'Mitglied' },
		allow: domain => `${domain} zulassen`,
		anchor: domain => `Vertrauensanker für ${domain}`,
		none: 'Kein Anker festgelegt',
		pin: {
			missing: 'Anker erforderlich',
			invalid: 'Ungültiger Fingerabdruck',
			mismatch: 'Falscher Anker',
			match: 'Anker stimmt überein'
		},
		trust: {
			off: 'Die Föderation ist aus.',
			pending: 'Beide Organisationen müssen zustimmen.',
			untrusted: 'Prüfen Sie die Vertrauensanker auf beiden Seiten.',
			ready: 'Beide Freigaben liegen vor. Beide Anker stimmen überein.'
		},
		room: domain => `Raummitgliedschaft von ${domain}`,
		scenario: 'Raumstatus simulieren',
		state: { active: 'Aktiv', parked: 'Zustellung pausiert', revoked: 'Widerrufen' },
		banner: {
			active: 'Die Organisation ist Mitglied. Senden und Empfangen erfordern gegenseitige Freigaben und passende Anker.',
			parked: 'Ein Rückstau pausiert die Zustellung neuer Nachrichten an dieses Mitglied. Es bleibt im Raum und kann bei erfolgreicher Vertrauensprüfung weiter senden.',
			revoked: 'Der Raumzugriff wurde widerrufen. Die Organisation ist kein Mitglied mehr. Ihre lokale Raumkopie ist schreibgeschützt. Erneutes Vertrauen allein stellt die Mitgliedschaft nicht wieder her.'
		},
		send: 'An den Hub senden',
		receive: 'Vom Hub empfangen',
		allowed: 'Erlaubt',
		blocked: 'Blockiert'
	}
};
