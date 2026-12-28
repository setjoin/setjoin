import type { Locale } from '$lib/i18n';
import type { Dependency, WorkloadError } from './workloads';

const services = {
	LiveKit: 'LiveKit',
	Egress: 'Egress',
	Valkey: 'Valkey',
	FunASR: 'FunASR',
	Collabora: 'Collabora'
};

const en = {
	title: 'Workload preview',
	intro: 'All workloads start off. Changes stay on this page and leave your server settings unchanged.',
	reset: 'Reset preview',
	resetDone: 'Preview reset. All workloads are off.',
	availability: 'Available services',
	assumptions: 'Select the services to assume available. Removing a service or turning off a workload immediately turns off everything that depends on it.',
	switches: 'Workload switches',
	on: 'On',
	off: 'Off',
	required: 'Requires',
	independent: 'No prerequisites',
	missing: 'Missing',
	alsoOff: 'Also turns off',
	review: 'Review',
	cancel: 'Cancel',
	disable: 'Disable now',
	question: (name: string) => `Enable ${name} in this preview?`,
	enable: 'Confirm and enable',
	enabled: (name: string) => `${name} is on in the preview.`,
	disabled: (names: string) => `Turned off in the preview — ${names}.`,
	errors: {
		unknown: 'Unrecognized workload or dependency.',
		cycle: 'A circular dependency prevents enablement.',
		missingDefinition: 'A required workload definition is missing.',
		missing: 'Satisfy all prerequisites first.',
		confirmation: 'Confirm this workload before enabling it.'
	} satisfies Record<WorkloadError, string>,
	names: {
		...services,
		'feature.drive': 'Drive',
		'feature.meet': 'Meet',
		'feature.meet_breakouts': 'Breakout rooms',
		'feature.meet_captions': 'Live captions',
		'feature.meet_document_presentation': 'Document presentation',
		'feature.meet_local_recording': 'Local recording',
		'feature.meet_recording': 'Server recording',
		'feature.meet_semantic_recording': 'Semantic recording',
		'feature.office_editing': 'Online Office editing',
		'feature.office_local_open': 'Open in desktop Office',
		'feature.office_managed_delivery': 'Managed Office installation',
		'feature.notes': 'Notes'
	} satisfies Record<Dependency, string>
};

const zh: typeof en = {
	title: '工作负载预览',
	intro: '所有工作负载默认关闭。您的更改仅在本页生效，不会修改服务器设置。',
	reset: '重置预览',
	resetDone: '预览已重置，所有工作负载均已关闭。',
	availability: '可用服务',
	assumptions: '请选择您希望在预览中设为可用的服务。取消选择服务或关闭工作负载时，所有依赖它的工作负载都会立即关闭。',
	switches: '工作负载开关',
	on: '已开启',
	off: '已关闭',
	required: '依赖项',
	independent: '无依赖项',
	missing: '缺少',
	alsoOff: '同时关闭',
	review: '查看详情',
	cancel: '取消',
	disable: '立即关闭',
	question: (name) => `您要在预览中开启“${name}”吗？`,
	enable: '确认开启',
	enabled: (name) => `已在预览中开启“${name}”。`,
	disabled: (names) => `已在预览中关闭${names}。`,
	errors: {
		unknown: '无法识别工作负载或依赖项。',
		cycle: '存在循环依赖，无法开启。',
		missingDefinition: '缺少必要的工作负载定义。',
		missing: '请先满足所有依赖条件。',
		confirmation: '请先确认您要开启此工作负载。'
	},
	names: {
		...services,
		'feature.drive': '云盘',
		'feature.meet': '会议',
		'feature.meet_breakouts': '分组讨论室',
		'feature.meet_captions': '实时字幕',
		'feature.meet_document_presentation': '文档演示',
		'feature.meet_local_recording': '本地录制',
		'feature.meet_recording': '服务器录制',
		'feature.meet_semantic_recording': '语义录制',
		'feature.office_editing': 'Office 在线编辑',
		'feature.office_local_open': '使用桌面版 Office 打开',
		'feature.office_managed_delivery': 'Office 托管安装',
		'feature.notes': '笔记'
	}
};

const de: typeof en = {
	title: 'Workload-Vorschau',
	intro: 'Alle Workloads sind anfangs ausgeschaltet. Ihre Änderungen gelten nur auf dieser Seite. Die Servereinstellungen bleiben unverändert.',
	reset: 'Vorschau zurücksetzen',
	resetDone: 'Die Vorschau wurde zurückgesetzt. Alle Workloads sind ausgeschaltet.',
	availability: 'Verfügbare Dienste',
	assumptions: 'Wählen Sie die Dienste aus, die in der Vorschau verfügbar sein sollen. Wenn Sie einen Dienst abwählen oder einen Workload ausschalten, werden alle davon abhängigen Workloads sofort ausgeschaltet.',
	switches: 'Workload-Schalter',
	on: 'Ein',
	off: 'Aus',
	required: 'Erforderlich',
	independent: 'Keine Voraussetzungen',
	missing: 'Fehlt',
	alsoOff: 'Wird ebenfalls ausgeschaltet',
	review: 'Prüfen',
	cancel: 'Abbrechen',
	disable: 'Sofort ausschalten',
	question: (name) => `Möchten Sie „${name}“ in der Vorschau einschalten?`,
	enable: 'Einschalten bestätigen',
	enabled: (name) => `„${name}“ ist in der Vorschau eingeschaltet.`,
	disabled: (names) => `In der Vorschau ausgeschaltet – ${names}.`,
	errors: {
		unknown: 'Unbekannter Workload oder unbekannte Abhängigkeit.',
		cycle: 'Eine zirkuläre Abhängigkeit verhindert das Einschalten.',
		missingDefinition: 'Die Definition eines erforderlichen Workloads fehlt.',
		missing: 'Erfüllen Sie zuerst alle Voraussetzungen.',
		confirmation: 'Bestätigen Sie das Einschalten dieses Workloads.'
	},
	names: {
		...services,
		'feature.drive': 'Drive',
		'feature.meet': 'Meet',
		'feature.meet_breakouts': 'Gruppenräume',
		'feature.meet_captions': 'Live-Untertitel',
		'feature.meet_document_presentation': 'Dokumentpräsentation',
		'feature.meet_local_recording': 'Lokale Aufzeichnung',
		'feature.meet_recording': 'Serverseitige Aufzeichnung',
		'feature.meet_semantic_recording': 'Semantische Aufzeichnung',
		'feature.office_editing': 'Office-Dokumente online bearbeiten',
		'feature.office_local_open': 'In der Office-Desktop-App öffnen',
		'feature.office_managed_delivery': 'Verwaltete Office-Installation',
		'feature.notes': 'Notizen'
	}
};

export const copy = { en, zh, de } satisfies Record<Locale, typeof en>;
