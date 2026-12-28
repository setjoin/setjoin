import type { Locale } from '$lib/i18n';
import type { Blocker, Decisions } from './gate';

type Copy = {
	title: string;
	preview: string;
	hint: string;
	unavailable: string;
	order: string;
	revision: string;
	start: string;
	due: string;
	approval: string;
	quality: string;
	maintenance: string;
	options: Record<Decisions[keyof Decisions], string>;
	blocked: string;
	reasons: Record<Blocker, string>;
	ready: string;
	reviewed: string;
	action: string;
	reset: string;
};

export const copy: Record<Locale, Copy> = {
	en: {
		title: 'Production release',
		preview: 'Preview',
		hint: 'Please select the outcomes to simulate a release. No records will change.',
		unavailable: 'This work order is unavailable.',
		order: 'Work order',
		revision: 'BOM revision',
		start: 'Planned start (UTC)',
		due: 'Maintenance due (UTC)',
		approval: 'Engineering change approval',
		quality: 'Quality check',
		maintenance: 'Equipment status',
		options: {
			pending: 'Pending approval', approved: 'Approved', rejected: 'Rejected',
			unchecked: 'Not checked', passed: 'Passed', failed: 'Failed',
			unknown: 'Unconfirmed', operational: 'Operational', servicing: 'Under maintenance'
		},
		blocked: 'Release blocked',
		reasons: {
			pending: 'The engineering change order awaits approval.',
			rejected: 'The engineering change order was rejected.',
			unchecked: 'The quality check is incomplete.',
			failed: 'The quality check failed.',
			unknown: 'Equipment availability is unconfirmed.',
			servicing: 'The equipment is under maintenance.',
			due: 'Maintenance is due at or before the planned start.'
		},
		ready: 'All checks passed. You can preview the release.',
		reviewed: 'Preview complete. The work order remains unchanged.',
		action: 'Preview release',
		reset: 'Reset'
	},
	zh: {
		title: '生产放行',
		preview: '预览',
		hint: '请您选择各项结果以模拟放行。预览不会更改任何记录。',
		unavailable: '此工单不可用。',
		order: '工单',
		revision: '物料清单版本',
		start: '计划开工时间（UTC）',
		due: '维护到期时间（UTC）',
		approval: '工程变更单审批',
		quality: '质量检查',
		maintenance: '设备状态',
		options: {
			pending: '待审批', approved: '已批准', rejected: '已驳回',
			unchecked: '未检查', passed: '合格', failed: '不合格',
			unknown: '待确认', operational: '运行正常', servicing: '维护中'
		},
		blocked: '暂不可放行',
		reasons: {
			pending: '工程变更单待审批。',
			rejected: '工程变更单已驳回。',
			unchecked: '质量检查尚未完成。',
			failed: '质量检查不合格。',
			unknown: '尚未确认设备是否可用。',
			servicing: '设备正在维护中。',
			due: '设备维护将在计划开工时或之前到期。'
		},
		ready: '所有检查均已通过。您可以预览放行结果。',
		reviewed: '预览已完成。工单未更改。',
		action: '预览放行结果',
		reset: '重置'
	},
	de: {
		title: 'Produktionsfreigabe',
		preview: 'Vorschau',
		hint: 'Wählen Sie die Ergebnisse aus, um die Freigabe zu simulieren. Alle Daten bleiben unverändert.',
		unavailable: 'Dieser Fertigungsauftrag ist nicht verfügbar.',
		order: 'Fertigungsauftrag',
		revision: 'Stücklistenversion',
		start: 'Geplanter Beginn (UTC)',
		due: 'Wartung fällig (UTC)',
		approval: 'Genehmigung des Änderungsauftrags',
		quality: 'Qualitätsprüfung',
		maintenance: 'Anlagenstatus',
		options: {
			pending: 'Ausstehend', approved: 'Genehmigt', rejected: 'Abgelehnt',
			unchecked: 'Ungeprüft', passed: 'Bestanden', failed: 'Nicht bestanden',
			unknown: 'Unbestätigt', operational: 'Betriebsbereit', servicing: 'In Wartung'
		},
		blocked: 'Freigabe gesperrt',
		reasons: {
			pending: 'Die Genehmigung des Änderungsauftrags steht aus.',
			rejected: 'Der Änderungsauftrag wurde abgelehnt.',
			unchecked: 'Die Qualitätsprüfung ist noch offen.',
			failed: 'Die Qualitätsprüfung wurde nicht bestanden.',
			unknown: 'Die Verfügbarkeit der Anlage ist unbestätigt.',
			servicing: 'Die Anlage wird gewartet.',
			due: 'Die Wartung ist spätestens zum geplanten Beginn fällig.'
		},
		ready: 'Alle Prüfungen bestanden. Sie können die Freigabe in der Vorschau ansehen.',
		reviewed: 'Vorschau abgeschlossen. Der Fertigungsauftrag bleibt unverändert.',
		action: 'Freigabe ansehen',
		reset: 'Zurücksetzen'
	}
};
