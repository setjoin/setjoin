import type { Locale } from '$lib/i18n';
import type { Client, Counts, Journey, Status } from './scorecard';

interface Copy {
	title: string;
	matrix: string;
	journey: string;
	guidance: string;
	required: string;
	summary: (counts: Counts) => string;
	clients: Record<Client, string>;
	journeys: Record<Journey, string>;
	status: Record<Status, string>;
	duplicate: string;
	reused: string;
	unverified: string;
	revocation: string;
	counts: string;
	discrepancy: string;
}

export const copy: Record<Locale, Copy> = {
	en: {
		title: 'Exchange GA scorecard',
		matrix: 'Exchange client journeys',
		journey: 'Journey',
		guidance: 'Please verify all 21 Outlook tests with live clean-room evidence from the reference lab. Release approval is separate.',
		required: 'Outlook (required)',
		summary: ({ verified, pending, failed }) =>
			`${verified} verified · ${pending} pending lab evidence · ${failed} failed`,
		clients: {
			Outlook2024Ltsc: 'Outlook 2024 LTSC (Windows)',
			AndroidOutlook: 'Outlook for Android',
			IosOutlook: 'Outlook for iOS',
			IosMailProbe: 'iOS Mail (informational)'
		},
		journeys: {
			AutodiscoverSignIn: 'Autodiscover and sign-in',
			AttachmentsAndSearch: 'Send and retrieve attachments, then search',
			SharedMailboxSendAndRevoke: 'Shared mailbox send and denial after revocation',
			CalendarScheduleAndCancel: 'Schedule, cancel and update attendees',
			OfflineRestartAndSync: 'Offline restart and sync after reconnecting',
			AdDisableCrossProtocolRevocation: 'AD disable and revocation across six protocols',
			MigrationCutoverZeroLossZeroDup: 'Cutover recovery with zero loss or duplicates'
		},
		status: { verified: 'Verified pass', pending: 'Pending', failed: 'Failed' },
		duplicate: 'Duplicate records',
		reused: 'Evidence reused',
		unverified: 'Live clean-room evidence required',
		revocation: 'Incomplete protocol checks',
		counts: 'Reconciliation counts required',
		discrepancy: 'Mail lost or duplicated'
	},
	zh: {
		title: 'Exchange 正式发布评估表',
		matrix: 'Exchange 客户端测试场景',
		journey: '测试场景',
		guidance: '请您根据参考实验室的洁净室实测证据核实全部 21 项 Outlook 测试结果。正式发布需另行审批。',
		required: 'Outlook（必测）',
		summary: ({ verified, pending, failed }) =>
			`${verified} 项已验证通过 · ${pending} 项待补充实验室证据 · ${failed} 项未通过`,
		clients: {
			Outlook2024Ltsc: 'Outlook 2024 LTSC（Windows）',
			AndroidOutlook: 'Android 版 Outlook',
			IosOutlook: 'iOS 版 Outlook',
			IosMailProbe: 'iOS 邮件（仅供参考）'
		},
		journeys: {
			AutodiscoverSignIn: '自动发现服务并登录',
			AttachmentsAndSearch: '发送和接收附件并搜索邮件',
			SharedMailboxSendAndRevoke: '使用共享邮箱发件并验证撤权后拒绝发件',
			CalendarScheduleAndCancel: '安排和取消会议并通知与会者',
			OfflineRestartAndSync: '离线重启并在重新连接后同步',
			AdDisableCrossProtocolRevocation: '禁用 AD 帐户并验证六种协议均已撤权',
			MigrationCutoverZeroLossZeroDup: '切换后恢复邮件，无丢失或重复'
		},
		status: { verified: '已验证通过', pending: '待验证', failed: '未通过' },
		duplicate: '记录重复',
		reused: '证据重复使用',
		unverified: '需提供洁净室实测证据',
		revocation: '协议检查不完整',
		counts: '需提供核对数量',
		discrepancy: '邮件丢失或重复'
	},
	de: {
		title: 'Exchange-Prüfbericht zur allgemeinen Verfügbarkeit',
		matrix: 'Testszenarien der Exchange-Clients',
		journey: 'Testszenario',
		guidance: 'Bitte prüfen Sie alle 21 Outlook-Ergebnisse anhand der Live-Tests im Referenzlabor nach dem Clean-Room-Verfahren. Die Freigabe erfolgt gesondert.',
		required: 'Outlook (verbindlich)',
		summary: ({ verified, pending, failed }) =>
			`${verified} bestätigt · ${pending} ${pending === 1 ? 'Labornachweis' : 'Labornachweise'} ausstehend · ${failed} fehlgeschlagen`,
		clients: {
			Outlook2024Ltsc: 'Outlook 2024 LTSC (Windows)',
			AndroidOutlook: 'Outlook für Android',
			IosOutlook: 'Outlook für iOS',
			IosMailProbe: 'iOS Mail (informativ)'
		},
		journeys: {
			AutodiscoverSignIn: 'Autodiscover und Anmeldung',
			AttachmentsAndSearch: 'Anhänge senden und abrufen, Nachrichten suchen',
			SharedMailboxSendAndRevoke: 'Versand über ein freigegebenes Postfach und Sperre nach Rechteentzug',
			CalendarScheduleAndCancel: 'Besprechung planen, absagen und Teilnehmende informieren',
			OfflineRestartAndSync: 'Offline neu starten und nach Wiederverbindung synchronisieren',
			AdDisableCrossProtocolRevocation: 'AD-Konto deaktivieren und Zugriff über sechs Protokolle sperren',
			MigrationCutoverZeroLossZeroDup: 'Nach der Umstellung alle Nachrichten ohne Duplikate wiederherstellen'
		},
		status: { verified: 'Bestätigt', pending: 'Ausstehend', failed: 'Fehlgeschlagen' },
		duplicate: 'Doppelte Einträge',
		reused: 'Nachweis mehrfach verwendet',
		unverified: 'Live-Nachweis nach dem Clean-Room-Verfahren erforderlich',
		revocation: 'Protokollprüfungen unvollständig',
		counts: 'Abgleichszahlen erforderlich',
		discrepancy: 'Nachrichten fehlen oder sind doppelt vorhanden'
	}
};
