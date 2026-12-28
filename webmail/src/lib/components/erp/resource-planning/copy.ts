import type { Locale } from '$lib/i18n';

const en = {
	title: 'Resource planning',
	preview: 'Preview only. Your allocations will not be saved.',
	empty: 'No resources are available.',
	revoked: 'Resource access revoked.',
	resource: 'Resource',
	capacity: 'Capacity',
	units: 'Units',
	start: 'Start (UTC)',
	end: 'End (UTC)',
	hint: 'Please enter the start and end times to check capacity.',
	invalidSchedule: 'The schedule is incomplete. Please refresh it before allocating resources.',
	unknownResource: 'Please select an available resource.',
	invalidRange: 'Please enter an end time after the start time.',
	invalidUnits: 'Please enter a positive whole number of units.',
	available: (free: number, remaining: number) =>
		`${free === 1 ? '1 unit is' : `${free} units are`} available throughout this period. ${remaining} would remain.`,
	conflict: (time: string, free: number) =>
		`Capacity exceeded at ${time} UTC. ${free === 1 ? '1 unit is' : `${free} units are`} available. Please adjust the quantity or time.`,
	add: 'Add to preview',
	added: 'Allocation added to the preview.',
	clear: 'Clear preview',
	list: 'Proposed allocations'
};

export const copy = {
	en,
	zh: {
		title: '资源规划',
		preview: '仅供预览。系统不会保存您的分配方案。',
		empty: '暂无可用资源。',
		revoked: '资源访问权限已撤销。',
		resource: '资源',
		capacity: '容量',
		units: '分配数量',
		start: '开始时间（UTC）',
		end: '结束时间（UTC）',
		hint: '请输入开始和结束时间，以检查可用容量。',
		invalidSchedule: '排期信息不完整。请您刷新排期后再分配资源。',
		unknownResource: '请选择可用资源。',
		invalidRange: '结束时间必须晚于开始时间。',
		invalidUnits: '请输入正整数作为分配数量。',
		available: (free, remaining) => `整个时段内可用数量为 ${free}，分配后剩余 ${remaining}。`,
		conflict: (time, free) =>
			`${time} UTC 的容量不足，可用数量为 ${free}。请您调整数量或时段。`,
		add: '添加到预览',
		added: '已将分配方案添加到预览。',
		clear: '清空预览',
		list: '拟分配的资源'
	},
	de: {
		title: 'Ressourcenplanung',
		preview: 'Nur Vorschau. Ihre Zuteilungen werden nicht gespeichert.',
		empty: 'Es sind keine Ressourcen verfügbar.',
		revoked: 'Der Zugriff auf die Ressource wurde entzogen.',
		resource: 'Ressource',
		capacity: 'Kapazität',
		units: 'Einheiten',
		start: 'Beginn (UTC)',
		end: 'Ende (UTC)',
		hint: 'Geben Sie Beginn und Ende ein, um die Kapazität zu prüfen.',
		invalidSchedule: 'Der Plan ist unvollständig. Bitte aktualisieren Sie ihn vor der Zuteilung.',
		unknownResource: 'Bitte wählen Sie eine verfügbare Ressource aus.',
		invalidRange: 'Bitte geben Sie ein Ende nach dem Beginn ein.',
		invalidUnits: 'Bitte geben Sie eine positive ganze Zahl ein.',
		available: (free, remaining) =>
			`${free === 1 ? '1 Einheit ist' : `${free} Einheiten sind`} durchgehend verfügbar. Danach ${remaining === 1 ? 'verbleibt' : 'verbleiben'} ${remaining}.`,
		conflict: (time, free) =>
			`Kapazität überschritten am ${time} UTC. ${free === 1 ? '1 Einheit ist' : `${free} Einheiten sind`} verfügbar. Bitte ändern Sie die Menge oder den Zeitraum.`,
		add: 'Zur Vorschau hinzufügen',
		added: 'Die Zuteilung wurde zur Vorschau hinzugefügt.',
		clear: 'Vorschau leeren',
		list: 'Vorgeschlagene Zuteilungen'
	}
} satisfies Record<Locale, typeof en>;
