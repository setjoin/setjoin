import type { Locale } from '$lib/i18n';
import type { RecapAction, RecapGrants } from './recapGrants';

type RecapCopy = {
	title: string;
	unavailable: string;
	hold: string;
	expired: string;
	label: Record<keyof RecapGrants, string>;
	action: Record<RecapAction, string>;
	allowed: string;
	denied: string;
	empty: string;
	review: string;
	recording: string;
	version: string;
};

export const copy = {
	en: {
		title: 'Meeting recap',
		unavailable: 'Your access to this recap could not be verified.',
		hold: 'A legal hold blocks access to this recap.',
		expired: 'The retention period for this recap has ended.',
		label: {
			playback: 'Recording playback',
			transcript: 'Transcript',
			summary: 'Summary',
			export: 'Transcript export',
		},
		action: { playback: 'Play recording', export: 'Export transcript' },
		allowed: 'Allowed',
		denied: 'No access',
		empty: 'No excerpt available.',
		review: 'Please check the generated summary against the source.',
		recording: 'Recording',
		version: 'Version',
	},
	zh: {
		title: '会议回顾',
		unavailable: '无法验证您查看本次会议回顾的权限。',
		hold: '本次会议回顾处于法律保全状态，您暂时无法访问。',
		expired: '本次会议回顾的保留期已结束。',
		label: {
			playback: '录制回放',
			transcript: '转写文本',
			summary: '会议摘要',
			export: '转写文本导出',
		},
		action: { playback: '播放录制', export: '导出转写文本' },
		allowed: '已授权',
		denied: '您无权访问',
		empty: '暂无可用摘录。',
		review: '请您对照原始资料核实自动生成的摘要。',
		recording: '录制',
		version: '版本',
	},
	de: {
		title: 'Besprechungsrückblick',
		unavailable: 'Ihre Zugriffsrechte für diesen Rückblick konnten nicht überprüft werden.',
		hold: 'Eine rechtliche Aufbewahrungssperre verhindert den Zugriff auf diesen Rückblick.',
		expired: 'Die Aufbewahrungsfrist für diesen Rückblick ist abgelaufen.',
		label: {
			playback: 'Wiedergabe der Aufzeichnung',
			transcript: 'Transkript',
			summary: 'Zusammenfassung',
			export: 'Transkriptexport',
		},
		action: { playback: 'Aufzeichnung abspielen', export: 'Transkript exportieren' },
		allowed: 'Erlaubt',
		denied: 'Sie haben keinen Zugriff',
		empty: 'Kein Auszug verfügbar.',
		review: 'Bitte prüfen Sie die automatisch erstellte Zusammenfassung anhand der Quelle.',
		recording: 'Aufzeichnung',
		version: 'Version',
	},
} satisfies Record<Locale, RecapCopy>;
