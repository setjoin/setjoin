import type { Locale } from '$lib/i18n';
import type { SearchKind } from './scopedFacets';

interface SearchCopy {
	heading: string;
	filter: string;
	all: string;
	kinds: Record<SearchKind, string>;
	shown: (count: string) => string;
	empty: string;
}

export const copy: Record<Locale, SearchCopy> = {
	en: {
		heading: 'Search results',
		filter: 'Filter by type',
		all: 'All',
		kinds: { file: 'Files', folder: 'Folders', recording: 'Recordings', transcript: 'Transcripts' },
		shown: (count) => count === '1' ? 'Showing 1 result' : `Showing ${count} results`,
		empty: 'No results to show. Try a different search term.',
	},
	zh: {
		heading: '搜索结果',
		filter: '按类型筛选',
		all: '全部',
		kinds: { file: '文件', folder: '文件夹', recording: '录制内容', transcript: '文字记录' },
		shown: (count) => `已显示 ${count} 条结果`,
		empty: '没有可显示的结果。请您尝试其他关键词。',
	},
	de: {
		heading: 'Suchergebnisse',
		filter: 'Nach Typ filtern',
		all: 'Alle',
		kinds: { file: 'Dateien', folder: 'Ordner', recording: 'Aufzeichnungen', transcript: 'Transkripte' },
		shown: (count) => count === '1' ? '1 Ergebnis angezeigt' : `${count} Ergebnisse angezeigt`,
		empty: 'Keine Ergebnisse. Versuchen Sie es mit einem anderen Suchbegriff.',
	},
};
