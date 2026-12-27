import type { Tree } from './types';

export type Section = Tree['sections'][number];
type Row = { id: string; title: string; parent: string; depth: number };

// notes_tree returns position-ordered rows across all sibling groups.
// The generated summary type omits the reducer's parentPageId field.
export function outline(section: Section, exclude?: string): Row[] {
	const groups = new Map<string, Row[]>();
	for (const page of section.pages) {
		if (page.id === exclude) continue;
		const parent = 'parentPageId' in page && typeof page.parentPageId === 'string'
			? page.parentPageId : '';
		const siblings = groups.get(parent) ?? [];
		siblings.push({ id: page.id, title: page.title, parent, depth: 0 });
		groups.set(parent, siblings);
	}
	const rows: Row[] = [];
	function visit(parent: string, depth: number) {
		for (const row of groups.get(parent) ?? []) {
			row.depth = depth;
			rows.push(row);
			visit(row.id, depth + 1);
		}
	}
	visit('', 0);
	return rows;
}

export function parentOptions(rows: Row[], root: string) {
	return [
		{ value: '', label: root },
		...rows.filter(row => row.depth < 7).map(row => ({
			value: row.id, label: '— '.repeat(row.depth) + row.title
		}))
	];
}
