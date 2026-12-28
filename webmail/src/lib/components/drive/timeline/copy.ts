import type { Locale } from '$lib/i18n';

const en = {
	title: 'Photos and scans',
	filters: 'Timeline filters',
	kind: 'File type',
	all: 'All types',
	photo: 'Photo',
	screenshot: 'Screenshot',
	scan: 'Scan',
	day: 'Date (UTC)',
	utc: 'UTC',
	clear: 'Clear filters',
	results: 'Files',
	uploaded: 'Uploaded',
	loading: 'Loading photos and scans',
	empty: 'No photos or scans to show.',
	noMatches: 'No matches. Try another date or file type.',
	unavailable: 'The timeline is unavailable. Check the file dates and versions.'
};

export const copy = {
	en,
	zh: {
		title: '照片和扫描件',
		filters: '时间线筛选条件',
		kind: '文件类型',
		all: '全部类型',
		photo: '照片',
		screenshot: '屏幕截图',
		scan: '扫描件',
		day: '日期（UTC）',
		utc: 'UTC',
		clear: '清除筛选条件',
		results: '文件数',
		uploaded: '已上传',
		loading: '正在加载照片和扫描件',
		empty: '暂无可显示的照片或扫描件。',
		noMatches: '没有匹配的文件。请您尝试其他日期或文件类型。',
		unavailable: '时间线暂不可用。请您检查文件日期和版本。'
	},
	de: {
		title: 'Fotos und Scans',
		filters: 'Zeitachse filtern',
		kind: 'Dateityp',
		all: 'Alle Typen',
		photo: 'Foto',
		screenshot: 'Bildschirmfoto',
		scan: 'Scan',
		day: 'Datum (UTC)',
		utc: 'UTC',
		clear: 'Filter zurücksetzen',
		results: 'Dateien',
		uploaded: 'Hochgeladen',
		loading: 'Fotos und Scans werden geladen',
		empty: 'Keine Fotos oder Scans vorhanden.',
		noMatches: 'Keine Treffer. Wählen Sie ein anderes Datum oder einen anderen Dateityp.',
		unavailable: 'Die Zeitachse ist nicht verfügbar. Prüfen Sie die Dateidaten und Versionen.'
	}
} satisfies Record<Locale, typeof en>;
