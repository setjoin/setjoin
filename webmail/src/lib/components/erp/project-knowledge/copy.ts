import type { Locale } from '$lib/i18n';

const en = {
	title: 'Project milestones',
	preview: 'Preview',
	due: 'Due',
	page: 'NoteSet page',
	milestone: 'Milestone',
	unlinked: 'No page linked',
	unavailable: 'Unavailable',
	empty: 'This project has no milestones.',
	selectMilestone: 'Select a milestone',
	selectPage: 'Select a page',
	link: 'Link page',
	hint: 'Please select a milestone and a NoteSet page. Changes stay in this preview.',
	ready: 'Ready to preview the link.',
	linked: 'Page linked in this preview only.',
	restricted: 'Some items are unavailable.',
	readOnly: 'You can view links but cannot add them.',
	noChoices: 'No pages are available to link.',
	complete: 'All milestones have linked pages.'
};

export const copy = {
	en,
	zh: {
		title: '项目里程碑',
		preview: '预览',
		due: '截止日期',
		page: 'NoteSet 页面',
		milestone: '里程碑',
		unlinked: '尚未关联页面',
		unavailable: '不可用',
		empty: '此项目暂无里程碑。',
		selectMilestone: '选择里程碑',
		selectPage: '选择页面',
		link: '关联页面',
		hint: '请您选择一个里程碑和一个 NoteSet 页面。更改仅在此预览中生效。',
		ready: '您现在可以预览此关联。',
		linked: '页面已关联，仅在此预览中生效。',
		restricted: '部分内容不可用。',
		readOnly: '您可以查看关联，但无权添加关联。',
		noChoices: '暂无可关联的页面。',
		complete: '所有里程碑均已关联页面。'
	},
	de: {
		title: 'Projektmeilensteine',
		preview: 'Vorschau',
		due: 'Fällig am',
		page: 'NoteSet-Seite',
		milestone: 'Meilenstein',
		unlinked: 'Keine Seite verknüpft',
		unavailable: 'Nicht verfügbar',
		empty: 'Dieses Projekt hat keine Meilensteine.',
		selectMilestone: 'Meilenstein auswählen',
		selectPage: 'Seite auswählen',
		link: 'Seite verknüpfen',
		hint: 'Wählen Sie einen Meilenstein und eine NoteSet-Seite aus. Änderungen gelten nur für diese Vorschau.',
		ready: 'Die Verknüpfung ist bereit für die Vorschau.',
		linked: 'Die Seite ist nur in dieser Vorschau verknüpft.',
		restricted: 'Einige Einträge sind nicht verfügbar.',
		readOnly: 'Sie können Verknüpfungen anzeigen, aber keine hinzufügen.',
		noChoices: 'Es stehen keine Seiten zum Verknüpfen zur Verfügung.',
		complete: 'Alle Meilensteine sind mit Seiten verknüpft.'
	}
} satisfies Record<Locale, typeof en>;
