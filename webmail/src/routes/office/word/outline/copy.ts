import type { Locale } from '$lib/i18n';
import type { Example, Issue, SampleText } from './outline';

const en = {
	title: 'Outline and branch comparison',
	checking: 'Checking Drive access…',
	denied: 'You need a member account with Drive access to view this preview.',
	intro: 'Read-only sample. You can compare the branches without changing a document.',
	example: 'Review example',
	examples: {
		overlap: 'Overlapping edits', separate: 'Separate edits', gap: 'Skipped heading level',
		invalidLevel: 'Invalid heading level', missingNote: 'Missing footnote', missingSource: 'Missing source',
		misnumbered: 'Incorrect numbering', staleBase: 'Outdated base'
	},
	blocked: 'Preview unavailable',
	issues: {
		stale: 'The base revision has changed. Compare both branches against the current revision.',
		mismatch: 'The versions do not share a document and paragraph order. Check the selected versions.',
		outline: 'Use heading levels 1–9 and check the page numbers and table of contents links.',
		note: 'Each footnote or endnote needs one reference and one matching definition. Check the note links.',
		citation: 'Check each citation against its source and bibliography entry.',
		numbering: 'Check note and citation numbers in reading order. Repeated citations keep their first number.',
		limit: 'The sample exceeds the preview limits. Choose a smaller sample.'
	},
	toc: 'Table of contents', level: 'Level', page: 'Page', gap: 'Skipped level',
	references: 'Base references', footnote: 'Footnote', endnote: 'Endnote', noteId: 'Note ID',
	citations: 'Citations in reading order', source: 'Source',
	merge: 'Merge preview', base: 'Base', left: 'Branch A', right: 'Branch B',
	outcomes: { base: 'Unchanged', left: 'From branch A', right: 'From branch B', conflict: 'Conflict' },
	conflicts: 'Unresolved conflicts', clear: 'No conflicting edits',
	skipped: 'A heading skips a level. Its original level is shown.',
	sample: {
		title: 'Coastal survey', site: 'Survey the north beach.', expandedSite: 'Survey both beaches.',
		timing: 'Field schedule', morning: 'Start at 08:00.', noon: 'Start at 12:00.', evening: 'Start at 18:00.',
		method: 'Water sampling', hourly: 'Take a sample every hour.', halfHourly: 'Take a sample every 30 minutes.'
	}
} satisfies {
	examples: Record<Example, string>;
	issues: Record<Issue, string>;
	sample: SampleText;
	[key: string]: unknown;
};

const zh: typeof en = {
	title: '大纲与分支比较',
	checking: '正在检查云盘访问权限…',
	denied: '您需要使用有云盘访问权限的成员账号才能查看预览。',
	intro: '这是只读示例。您可以比较两个分支，文档内容不会改变。',
	example: '审阅示例',
	examples: {
		overlap: '双方修改同一段落', separate: '双方修改不同段落', gap: '标题跳级',
		invalidLevel: '标题级别无效', missingNote: '缺少脚注', missingSource: '缺少来源',
		misnumbered: '编号错误', staleBase: '基准版本已过期'
	},
	blocked: '无法预览',
	issues: {
		stale: '基准版本已更改。请您以当前版本为基准重新比较两个分支。',
		mismatch: '各版本的文档或段落顺序不一致。请检查所选版本。',
		outline: '请使用 1 至 9 级标题，并检查页码和目录链接。',
		note: '每条脚注或尾注都需要一个引用和一条对应的注释。请检查注释链接。',
		citation: '请核对每条引文的来源和参考文献条目。',
		numbering: '请按阅读顺序检查注释和引文编号。重复引用应保留首次引用的编号。',
		limit: '此示例超出预览限制。请选择较小的示例。'
	},
	toc: '目录', level: '级别', page: '页码', gap: '标题跳级',
	references: '基准版本引用', footnote: '脚注', endnote: '尾注', noteId: '注释 ID',
	citations: '引文（按阅读顺序）', source: '来源',
	merge: '合并预览', base: '基准版本', left: '分支 A', right: '分支 B',
	outcomes: { base: '未更改', left: '来自分支 A', right: '来自分支 B', conflict: '冲突' },
	conflicts: '未解决的冲突数', clear: '没有冲突的更改',
	skipped: '有标题跳级。此处保留了原始级别。',
	sample: {
		title: '海岸调查', site: '调查北侧海滩。', expandedSite: '调查两处海滩。',
		timing: '实地调查安排', morning: '08:00 开始。', noon: '12:00 开始。', evening: '18:00 开始。',
		method: '水样采集', hourly: '每小时采样一次。', halfHourly: '每 30 分钟采样一次。'
	}
};

const de: typeof en = {
	title: 'Gliederung und Versionsvergleich',
	checking: 'Zugriff auf Drive wird geprüft…',
	denied: 'Sie benötigen ein Mitgliedskonto mit Zugriff auf Drive, um die Vorschau zu sehen.',
	intro: 'Schreibgeschütztes Beispiel. Sie können beide Zweige vergleichen, ohne das Dokument zu ändern.',
	example: 'Beispiel für die Prüfung',
	examples: {
		overlap: 'Änderungen im selben Absatz', separate: 'Änderungen in verschiedenen Absätzen',
		gap: 'Übersprungene Ebene', invalidLevel: 'Ungültige Überschriftenebene',
		missingNote: 'Fehlende Fußnote', missingSource: 'Fehlende Quelle',
		misnumbered: 'Falsche Nummerierung', staleBase: 'Veraltete Basisversion'
	},
	blocked: 'Vorschau nicht verfügbar',
	issues: {
		stale: 'Die Basisversion hat sich geändert. Vergleichen Sie beide Zweige mit der aktuellen Version.',
		mismatch: 'Dokument oder Absatzreihenfolge stimmen nicht überein. Prüfen Sie die ausgewählten Versionen.',
		outline: 'Verwenden Sie die Ebenen 1 bis 9 und prüfen Sie die Seitenzahlen und Links im Inhaltsverzeichnis.',
		note: 'Jede Fuß- oder Endnote braucht genau einen Verweis und einen passenden Eintrag. Prüfen Sie die Verweise.',
		citation: 'Prüfen Sie für jedes Zitat die Quelle und den Eintrag im Literaturverzeichnis.',
		numbering: 'Prüfen Sie die Nummern in Lesereihenfolge. Wiederholte Zitate behalten ihre erste Nummer.',
		limit: 'Das Beispiel überschreitet die Grenzen der Vorschau. Wählen Sie ein kleineres Beispiel.'
	},
	toc: 'Inhaltsverzeichnis', level: 'Ebene', page: 'Seite', gap: 'Ebene übersprungen',
	references: 'Verweise der Basisversion', footnote: 'Fußnote', endnote: 'Endnote', noteId: 'Anmerkungs-ID',
	citations: 'Zitate in Lesereihenfolge', source: 'Quelle',
	merge: 'Vorschau der Zusammenführung', base: 'Basis', left: 'Zweig A', right: 'Zweig B',
	outcomes: { base: 'Unverändert', left: 'Aus Zweig A', right: 'Aus Zweig B', conflict: 'Konflikt' },
	conflicts: 'Ungelöste Konflikte', clear: 'Keine Konflikte',
	skipped: 'Eine Überschrift überspringt eine Ebene. Die ursprüngliche Ebene bleibt sichtbar.',
	sample: {
		title: 'Küstenstudie', site: 'Den Nordstrand untersuchen.', expandedSite: 'Beide Strände untersuchen.',
		timing: 'Zeitplan', morning: 'Beginn um 08:00 Uhr.', noon: 'Beginn um 12:00 Uhr.', evening: 'Beginn um 18:00 Uhr.',
		method: 'Wasserproben', hourly: 'Stündlich eine Probe nehmen.', halfHourly: 'Alle 30 Minuten eine Probe nehmen.'
	}
};

export const copy = { en, zh, de } satisfies Record<Locale, typeof en>;
