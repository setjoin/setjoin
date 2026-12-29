import { SvelteDate, SvelteMap, SvelteSet } from 'svelte/reactivity';

// #1981, ARCH-049. The host supplies a single CompanyTx read model from the
// authenticated session. This preview has no authority to grant access or persist links.
type Scope = Readonly<{ tenantId: string; companyId: string }>;
export type CompanyTx = Scope & Readonly<{
	/** Opaque host key that changes with the authenticated identity or session. */
	identityKey: string;
	canBind: boolean;
}>;

type Reference = Scope & Readonly<{ id: string }>;
type Granted = Readonly<{ access: 'granted'; title: string }>;
type Revoked = Readonly<{ access: 'revoked' }>;
type Item = Reference & (Granted | Revoked);
type MilestoneDetails = Granted & Readonly<{
	dueDate: string;
	/** null means unbound. A withheld or unresolved reference stays opaque. */
	pageId?: string | null;
}>;
type Milestone = Reference & Readonly<{ projectId: string }> & (MilestoneDetails | Revoked);

export type ProjectKnowledge = Readonly<{
	project: Item;
	milestones: readonly Milestone[];
	pages: readonly Item[];
}>;

const unavailable = Object.freeze({ kind: 'unavailable' } as const);
type Tombstone = typeof unavailable;
type PageChoice = Readonly<{ id: string; title: string }>;
type MilestoneRow = Readonly<{
	kind: 'milestone';
	id: string;
	title: string;
	dueDate: string;
	page: Tombstone | PageChoice | null;
}>;

export type KnowledgeView = Readonly<{
	projectId: string;
	title: string;
	milestones: readonly (MilestoneRow | Tombstone)[];
	choices: readonly PageChoice[];
}>;

export type PageBinding = Readonly<{ projectId: string; milestoneId: string; pageId: string }>;

function validId(value: unknown): value is string {
	return typeof value === 'string' && value.length > 0 && !/\s/.test(value);
}

function inScope(tx: CompanyTx, row: Scope): boolean {
	return row?.tenantId === tx.tenantId && row.companyId === tx.companyId;
}

function readable(record: Item): record is Reference & Granted {
	return record.access === 'granted' && validId(record.id)
		&& typeof record.title === 'string' && record.title.trim().length > 0;
}

function validDay(day: string): boolean {
	if (typeof day !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(day)) return false;
	const date = new SvelteDate(day);
	// HTML time dates require a positive year, even though ISO parsing accepts year zero.
	return date.getUTCFullYear() > 0 && date.toISOString().slice(0, 10) === day;
}

/** Join only current, unambiguous references. Never pass source records through to the UI. */
export function validateProjectKnowledge(
	tx: CompanyTx | null,
	snapshot: ProjectKnowledge | null
): KnowledgeView | null {
	if (!tx || !snapshot || !validId(tx.identityKey) || !validId(tx.tenantId) || !validId(tx.companyId)) {
		return null;
	}
	const { project, milestones, pages } = snapshot;
	if (!Array.isArray(snapshot.milestones) || !Array.isArray(snapshot.pages)) return null;
	if (!inScope(tx, project) || !readable(project)) return null;

	const byId = new SvelteMap<string, PageChoice | null>();
	for (const page of pages) {
		if (!inScope(tx, page) || !validId(page.id)) continue;
		byId.set(page.id, !byId.has(page.id) && readable(page)
			? { id: page.id, title: page.title }
			: null);
	}

	const rows: (MilestoneRow | Tombstone)[] = [];
	const seen = new SvelteSet<string>();
	for (const row of milestones) {
		if (!inScope(tx, row) || row.projectId !== project.id) continue;
		if (seen.has(row.id)) return null;
		seen.add(row.id);
		if (row.access !== 'granted' || !readable(row) || !validDay(row.dueDate)) {
			rows.push(unavailable);
			continue;
		}
		const page = row.pageId === null ? null : byId.get(row.pageId ?? '') ?? unavailable;
		rows.push({
			kind: 'milestone',
			id: row.id,
			title: row.title,
			dueDate: row.dueDate,
			page
		});
	}

	return {
		projectId: project.id,
		title: project.title,
		milestones: rows,
		choices: tx.canBind === true ? [...byId.values()].filter(page => page !== null) : []
	};
}

/** Only unbound milestones can receive a preview link. No identity fields leave the preview. */
export function validateBinding(
	view: KnowledgeView | null,
	milestoneId: string,
	pageId: string
): PageBinding | null {
	if (!view?.choices.some(page => page.id === pageId)) return null;
	if (!view.milestones.some(row =>
		row.kind === 'milestone' && row.id === milestoneId && row.page === null
	)) return null;
	return { projectId: view.projectId, milestoneId, pageId };
}
