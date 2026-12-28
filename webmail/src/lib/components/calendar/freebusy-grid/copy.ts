import type { Locale } from '$lib/i18n';

const en = {
	title: 'Group availability (UTC)',
	privacy: 'You can see when everyone is free. Event details are hidden.',
	free: 'Free',
	busy: 'Busy',
	nextDay: 'next day',
	unavailable: 'We couldn’t verify availability for the whole group.'
};

export const copy = {
	en,
	zh: {
		title: '群组忙闲时间（UTC）',
		privacy: '您可以查看所有人都有空的时段。日程详情已隐藏。',
		free: '空闲',
		busy: '忙碌',
		nextDay: '次日',
		unavailable: '暂时无法确认所有人的忙闲时间。'
	},
	de: {
		title: 'Gruppenverfügbarkeit (UTC)',
		privacy: 'Sie sehen, wann alle Zeit haben. Termindetails bleiben verborgen.',
		free: 'Frei',
		busy: 'Belegt',
		nextDay: 'Folgetag',
		unavailable: 'Die Verfügbarkeit der gesamten Gruppe konnte nicht bestätigt werden.'
	}
} satisfies Record<Locale, typeof en>;
