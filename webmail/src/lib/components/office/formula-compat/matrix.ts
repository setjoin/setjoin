import { SvelteMap } from 'svelte/reactivity';

// Function packs in server/crates/spreadsheet/DOX.md. Issue numbers are not consecutive.
export const familyIds = [
	'X01', 'X02', 'X03', 'X04', 'X05', 'X06', 'X07', 'X08', 'X09', 'X10',
	'X11', 'X12', 'X13', 'X14', 'X15', 'X16', 'X17', 'X18', 'X19', 'X20',
	'X21', 'X22', 'X23', 'X24', 'X25', 'X26', 'X27', 'X28', 'X29'
] as const;

export const statuses = ['verified', 'partial', 'unsupported', 'unverified'] as const;
export type FamilyId = (typeof familyIds)[number];
export type Status = (typeof statuses)[number];
export type FamilyNames = Record<FamilyId, string>;

type Counts = { total: number; passed: number; failed: number };

// Each supplied row covers the family's planned native comparison cases.
// Synthetic checks and expected refusals do not count as matching calculations.
export type FamilyReport = Counts & { id: FamilyId; status: Status };
export type FamilyRow = {
	id: FamilyId;
	status: Status;
	counts: (Counts & { checked: number }) | null;
};

function isCount(value: unknown): value is number {
	return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function isReport(value: unknown): value is FamilyReport {
	if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
	const keys = Object.keys(value);
	if (keys.length !== 5 || !['id', 'status', 'total', 'passed', 'failed'].every(k => keys.includes(k))) {
		return false;
	}
	for (const key of keys) {
		const field = Object.getOwnPropertyDescriptor(value, key);
		if (!field || !('value' in field)) return false;
	}
	const { id, status, total, passed, failed } = value as Record<string, unknown>;
	if (!familyIds.some(key => key === id) || !isCount(total) || !isCount(passed) ||
		!isCount(failed) || passed + failed > total) return false;

	// X28 blocks external execution. X29 has no provider for computed cube results.
	if (id === 'X29' && status !== 'unsupported') return false;
	switch (status) {
		case 'verified': return id !== 'X28' && total > 0 && passed === total;
		case 'partial': return passed > 0 && passed < total;
		case 'unsupported': return passed === 0;
		case 'unverified': return passed + failed === 0;
		default: return false;
	}
}

/** An absent family has unknown counts. A malformed report invalidates the entire snapshot. */
export function parseMatrix(input: unknown) {
	if (!Array.isArray(input) || input.length > familyIds.length) return null;
	const reports = new SvelteMap<FamilyId, FamilyReport>();
	for (let index = 0; index < input.length; index++) {
		const slot = Object.getOwnPropertyDescriptor(input, index);
		if (!slot || !('value' in slot)) return null;
		const item: unknown = input[index];
		if (!isReport(item) || reports.has(item.id)) return null;
		reports.set(item.id, item);
	}

	const byStatus: Record<Status, number> = { verified: 0, partial: 0, unsupported: 0, unverified: 0 };
	const totals = { total: 0, checked: 0, passed: 0, failed: 0 };
	const rows = familyIds.map((id): FamilyRow => {
		const report = reports.get(id);
		const status = report?.status ?? (id === 'X29' ? 'unsupported' : 'unverified');
		byStatus[status]++;
		if (!report) return { id, status, counts: null };

		const { total, passed, failed } = report;
		const checked = passed + failed;
		totals.total += total;
		totals.checked += checked;
		totals.passed += passed;
		totals.failed += failed;
		return { id, status, counts: { total, passed, failed, checked } };
	});
	if (!Number.isSafeInteger(totals.total)) return null;
	return { rows, byStatus, reported: reports.size, totals: reports.size ? totals : null };
}

export type MatrixView = {
	query: string;
	status: Status | 'all';
	sort: 'id' | 'status' | 'coverage' | 'passed' | 'failed';
	direction: 'asc' | 'desc';
};

export function visibleRows(rows: readonly FamilyRow[], names: FamilyNames, view: MatrixView) {
	const { status, sort, direction } = view;
	const query = view.query.trim().toLowerCase();
	const matching = rows.filter(row =>
		(status === 'all' || row.status === status) &&
		(!query || row.id.toLowerCase().includes(query) || names[row.id].toLowerCase().includes(query))
	);

	return matching.sort((a, b) => {
		const byId = a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
		let order: number;
		if (sort === 'id') order = byId;
		else if (sort === 'status') order = statuses.indexOf(a.status) - statuses.indexOf(b.status);
		else {
			// Unknown measurements always sort last. Zero planned cases have no coverage ratio.
			const left = a.counts;
			const right = b.counts;
			const hasLeft = left !== null && (sort !== 'coverage' || left.total > 0);
			const hasRight = right !== null && (sort !== 'coverage' || right.total > 0);
			if (!hasLeft || !hasRight) return Number(hasRight) - Number(hasLeft) || byId;
			order = sort === 'coverage'
				? Number(BigInt(left.checked) * BigInt(right.total) - BigInt(right.checked) * BigInt(left.total))
				: left[sort] - right[sort];
		}
		return (direction === 'asc' ? order : -order) || byId;
	});
}
