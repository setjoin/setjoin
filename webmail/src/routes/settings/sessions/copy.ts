import type { Locale } from '$lib/i18n';

const en = {
	title: 'Sessions and devices',
	preview: 'Preview',
	notice: 'Try signing out sample sessions. Your devices and account stay connected.',
	checking: 'Checking access…',
	denied: 'This preview is unavailable for your account.',
	settings: 'Back to settings',
	current: 'Current session',
	thisDevice: 'This device',
	others: 'Other sessions',
	laptop: 'Windows laptop',
	phone: 'iPhone',
	desktop: 'Linux desktop',
	now: 'Active now',
	lastActive: (when: string) => `Last active ${when}`,
	generation: (n: number) => `Generation ${n}`,
	evicted: 'Evicted',
	active: (n: number) => n === 1 ? '1 active session' : `${n} active sessions`,
	none: 'No active sessions. Reset the preview to try again.',
	eviction: (n: number) => n === 0 ? 'No session generations evicted.'
		: n === 1 ? '1 session generation evicted. Its sample connection closed.'
			: `${n} session generations evicted. Their sample connections closed.`,
	reset: 'Reset preview',
	signOut: 'Sign out',
	signOutLabel: (client: string, device: string) => `Sign out of ${client} on ${device}`,
	device: 'Sign out device',
	deviceLabel: (device: string) => `Sign out device · ${device}`,
	everywhere: 'Sign out everywhere',
	reviewSession: 'Sign out this session?',
	sessionEffect: (client: string, device: string) =>
		`Only the sample ${client} session on ${device} will end. All other sessions will stay connected.`,
	reviewDevice: 'Sign out this device?',
	deviceEffect: (device: string, n: number) =>
		`This will end all ${n} sample sessions on ${device}. It won’t erase any data.`,
	reviewAll: 'Sign out everywhere?',
	allEffect: (n: number) => n === 1
		? 'This will end your current session, the last one in the preview. Your real account stays signed in.'
		: `This will end all ${n} sample sessions, including your current session. Your real account stays signed in.`,
	word: 'ALL',
	cancel: 'Cancel'
};

export const copy = {
	en,
	zh: {
		title: '会话与设备',
		preview: '预览',
		notice: '您可以尝试退出示例会话。您的设备和账户将保持登录状态。',
		checking: '正在检查访问权限…',
		denied: '您的账户无法使用此预览。',
		settings: '返回设置',
		current: '当前会话',
		thisDevice: '本机',
		others: '其他会话',
		laptop: 'Windows 笔记本电脑',
		phone: 'iPhone',
		desktop: 'Linux 台式电脑',
		now: '当前活跃',
		lastActive: (when: string) => `上次活跃于${when}`,
		generation: (n: number) => `第 ${n} 代会话`,
		evicted: '已失效',
		active: (n: number) => `${n} 个活跃会话`,
		none: '没有活跃会话。您可以重置预览后重试。',
		eviction: (n: number) => n === 0 ? '暂无失效的会话代次。' : `${n} 个会话的当前代次已失效，相应的示例连接已断开。`,
		reset: '重置预览',
		signOut: '退出登录',
		signOutLabel: (client: string, device: string) => `退出登录 ${device} 上的 ${client} 会话`,
		device: '退出设备',
		deviceLabel: (device: string) => `退出设备 · ${device}`,
		everywhere: '退出所有会话',
		reviewSession: '退出此会话？',
		sessionEffect: (client: string, device: string) =>
			`您将仅退出 ${device} 上的 ${client} 示例会话，其他会话将保持连接。`,
		reviewDevice: '退出此设备？',
		deviceEffect: (device: string, n: number) => `您将退出 ${device} 上的全部 ${n} 个示例会话，设备数据不会被清除。`,
		reviewAll: '退出所有会话？',
		allEffect: (n: number) => `您将退出全部 ${n} 个示例会话，包括当前会话。您的实际账户将保持登录状态。`,
		word: '全部',
		cancel: '取消'
	},
	de: {
		title: 'Sitzungen und Geräte',
		preview: 'Vorschau',
		notice: 'Probieren Sie die Abmeldung mit Beispielsitzungen aus. Ihre Geräte und Ihr Konto bleiben angemeldet.',
		checking: 'Zugriff wird geprüft…',
		denied: 'Diese Vorschau ist für Ihr Konto nicht verfügbar.',
		settings: 'Zurück zu den Einstellungen',
		current: 'Aktuelle Sitzung',
		thisDevice: 'Dieses Gerät',
		others: 'Andere Sitzungen',
		laptop: 'Windows-Laptop',
		phone: 'iPhone',
		desktop: 'Linux-PC',
		now: 'Jetzt aktiv',
		lastActive: (when: string) => `Zuletzt aktiv ${when}`,
		generation: (n: number) => `Generation ${n}`,
		evicted: 'Ungültig',
		active: (n: number) => n === 1 ? '1 aktive Sitzung' : `${n} aktive Sitzungen`,
		none: 'Keine aktiven Sitzungen. Setzen Sie die Vorschau zurück, um es erneut zu versuchen.',
		eviction: (n: number) => n === 0 ? 'Keine Sitzungsgeneration wurde ungültig gemacht.'
			: n === 1 ? 'Eine Sitzungsgeneration ist jetzt ungültig. Die Beispielverbindung wurde getrennt.'
				: `${n} Sitzungsgenerationen sind jetzt ungültig. Die Beispielverbindungen wurden getrennt.`,
		reset: 'Vorschau zurücksetzen',
		signOut: 'Abmelden',
		signOutLabel: (client: string, device: string) => `Abmelden von ${client} auf dem Gerät „${device}“`,
		device: 'Gerät abmelden',
		deviceLabel: (device: string) => `Gerät abmelden · ${device}`,
		everywhere: 'Überall abmelden',
		reviewSession: 'Diese Sitzung beenden?',
		sessionEffect: (client: string, device: string) =>
			`Sie beenden nur die Beispielsitzung von ${client} auf dem Gerät „${device}“. Alle anderen Sitzungen bleiben aktiv.`,
		reviewDevice: 'Dieses Gerät abmelden?',
		deviceEffect: (device: string, n: number) =>
			`Sie beenden alle ${n} Beispielsitzungen auf dem Gerät „${device}“. Es werden keine Daten gelöscht.`,
		reviewAll: 'Überall abmelden?',
		allEffect: (n: number) => n === 1
			? 'Sie beenden Ihre aktuelle Sitzung, die letzte in der Vorschau. Sie bleiben in Ihrem echten Konto angemeldet.'
			: `Sie beenden alle ${n} Beispielsitzungen, einschließlich Ihrer aktuellen Sitzung. Sie bleiben in Ihrem echten Konto angemeldet.`,
		word: 'ALLE',
		cancel: 'Abbrechen'
	}
} satisfies Record<Locale, typeof en>;
