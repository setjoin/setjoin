import type { Tree } from './types';

export type Section = Tree['sections'][number];
type Row = { id: string; title: string; parent: string; depth: number; height: number };

// notes_tree returns position-ordered rows across all sibling groups.
// The generated summary type omits the reducer's parentPageId field.
export function outline(section: Section, exclude?: string): Row[] {
	const groups = new Map<string, Row[]>();
	for (const page of section.pages) {
		if (page.id === exclude) continue;
		const parent = 'parentPageId' in page && typeof page.parentPageId === 'string'
			? page.parentPageId : '';
		const siblings = groups.get(parent) ?? [];
		siblings.push({ id: page.id, title: page.title, parent, depth: 0, height: 1 });
		groups.set(parent, siblings);
	}
	const rows: Row[] = [];
	function visit(parent: string, depth: number): number {
		let height = 0;
		for (const row of groups.get(parent) ?? []) {
			row.depth = depth;
			rows.push(row);
			row.height = 1 + visit(row.id, depth + 1);
			height = Math.max(height, row.height);
		}
		return height;
	}
	visit('', 0);
	return rows;
}

export function parentOptions(rows: Row[], root: string, subtreeHeight = 1) {
	return [
		{ value: '', label: root },
		...rows.filter(row => row.depth + 1 + subtreeHeight <= 8).map(row => ({
			value: row.id, label: '— '.repeat(row.depth) + row.title
		}))
	];
}
