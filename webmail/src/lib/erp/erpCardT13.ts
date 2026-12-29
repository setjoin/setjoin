import { SvelteDate, SvelteSet } from 'svelte/reactivity';

// T13 Stage-0 pure synthetic ERP boundary. A match confers no execution authority.
const posture = Object.freeze({
	enabled: false, g0Status: 'no-go', liveVerification: 'pending'
} as const);

type Scope = Readonly<{
	sampleKey: string;
	entryId: string;
	viewId: string;
	orderId: string;
	companyId: string;
	role: 'buyer';
	language: 'en' | 'zh' | 'de';
	revision: number;
}>;

const fields = ['product', 'quantity', 'sectionLabel', 'orderDate', 'plannedDate'] as const;
type Field = typeof fields[number];
type Control = Readonly<{
	field: Field;
	type: 'relation' | 'number' | 'text' | 'date';
	relation: string | null;
	defaultValue: string | number | null;
	writable: boolean;
}>;

export type T13Line = Readonly<{
	// The temporary key survives assignment of the saved line ID.
	key: string;
	savedId: string | null;
	kind: 'ordinary' | 'section' | 'unsaved';
	productId: string | null;
	quantity: number | null;
	sectionLabel: string | null;
	plannedDate: string | null;
}>;

const actions = ['ordinary', 'section', 'unsaved', 'date-change', 'save', 'reopen', 'edit', 'undo'] as const;
type Action = typeof actions[number];
type Warning = Readonly<{ lineKey: string; code: string; message: string }>;
export type T13Step = Readonly<{
	action: Action;
	revision: number;
	receiptId: string;
	orderDate: string;
	lines: readonly T13Line[];
	warnings: readonly Warning[];
}>;

export type T13Trace = Readonly<{
	scope: Scope;
	controls: readonly Control[];
	steps: readonly T13Step[];
}>;

export type T13Scenario = Readonly<{
	asOf: string;
	t12: Readonly<{
		receiptId: string;
		ownerId: string;
		scope: Scope;
		sampleKeys: readonly string[];
		serverObservationCount: 79;
		archiveReceiptId: string;
		decision: 'retest' | 'pause' | 'rescope';
		destination: string | null;
	}>;
	grant: Readonly<{
		receiptId: string;
		ownerId: string;
		scope: Scope;
		permission: 'retest-original';
		validFrom: string;
		expiresOn: string;
		revoked: boolean;
	}> | null;
	original: T13Trace;
	candidate: T13Trace;
}>;

function id(value: unknown): value is string {
	return typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/.test(value);
}

function uniqueIds(values: readonly string[]): boolean {
	const seen = new SvelteSet<string>();
	for (const value of values) {
		if (!id(value) || seen.has(value)) return false;
		seen.add(value);
	}
	return true;
}

function date(value: unknown): boolean {
	if (typeof value !== 'string' || !/^[1-9]\d{3}-\d{2}-\d{2}$/.test(value)) return false;
	const day = new SvelteDate(value + 'T00:00:00Z');
	return Number.isFinite(day.getTime()) && day.toISOString().slice(0, 10) === value;
}

function validScope(scope: Scope): boolean {
	return !!scope && [scope.sampleKey, scope.entryId, scope.viewId, scope.orderId, scope.companyId].every(id)
		&& scope.role === 'buyer' && ['en', 'zh', 'de'].includes(scope.language)
		&& Number.isSafeInteger(scope.revision) && scope.revision > 0
		&& Number.isSafeInteger(scope.revision + actions.length);
}

function sameScope(a: Scope, b: Scope): boolean {
	return !!b && a.sampleKey === b.sampleKey && a.entryId === b.entryId && a.viewId === b.viewId
		&& a.orderId === b.orderId && a.companyId === b.companyId && a.role === b.role
		&& a.language === b.language && a.revision === b.revision;
}

function validControl(control: Control): boolean {
	const { field, type, defaultValue, relation, writable } = control;
	if (typeof writable !== 'boolean') return false;
	if ((field === 'orderDate' || field === 'quantity') && !writable) return false;
	if (field === 'product') {
		return type === 'relation' && id(relation) && (defaultValue === null || id(defaultValue));
	}
	if (relation !== null) return false;
	if (field === 'quantity') return type === 'number' && (defaultValue === null || Number.isFinite(defaultValue));
	if (field === 'sectionLabel') return type === 'text' && (defaultValue === null || typeof defaultValue === 'string');
	return type === 'date' && (defaultValue === null || date(defaultValue));
}

function sameLine(a: T13Line, b: T13Line): boolean {
	return !!b && a.key === b.key && a.kind === b.kind && a.savedId === b.savedId
		&& a.productId === b.productId && a.quantity === b.quantity
		&& a.sectionLabel === b.sectionLabel && a.plannedDate === b.plannedDate;
}

function item(line: T13Line, day: string): boolean {
	return id(line.productId) && line.sectionLabel === null && line.plannedDate === day
		&& typeof line.quantity === 'number' && Number.isFinite(line.quantity) && line.quantity > 0;
}

function validWarnings(step: T13Step): boolean {
	const seen = new SvelteSet<string>();
	for (const warning of step.warnings) {
		if (!warning || !id(warning.code) || !step.lines.some(line => line.key === warning.lineKey)
			|| typeof warning.message !== 'string' || !warning.message.trim()) return false;
		const key = warning.lineKey + ':' + warning.code;
		if (seen.has(key)) return false;
		seen.add(key);
	}
	return true;
}

// Validate the reference independently. Identical broken traces cannot establish parity.
function validOriginal({ controls, steps }: T13Trace): boolean {
	if (!fields.every(field => controls.some(c => c.field === field && validControl(c)))) return false;
	const [ordinary, section, draft, change, save, reopen, edit, undo] = steps;
	const [first, heading, temporary] = draft.lines;
	if (!first || !heading || !temporary || !uniqueIds([first.key, heading.key, temporary.key])
		|| first.kind !== 'ordinary' || !item(first, draft.orderDate)
		|| heading.kind !== 'section' || typeof heading.sectionLabel !== 'string' || !heading.sectionLabel.trim()
		|| heading.quantity !== null || heading.productId !== null || heading.plannedDate !== null
		|| temporary.kind !== 'unsaved' || temporary.savedId !== null || !item(temporary, draft.orderDate)
		|| !draft.warnings.some(w => w?.lineKey === temporary.key)) return false;

	const savedId = save.lines[2]?.savedId;
	const quantity = edit.lines[2]?.quantity;
	if (!id(first.savedId) || !id(heading.savedId) || !id(savedId)
		|| !uniqueIds([first.savedId, heading.savedId, savedId])
		|| typeof quantity !== 'number' || !Number.isFinite(quantity) || quantity <= 0
		|| quantity === temporary.quantity || !date(draft.orderDate) || !date(change.orderDate)
		|| change.orderDate === draft.orderDate) return false;

	const updated = { ...first, plannedDate: change.orderDate };
	const linked = { ...temporary, plannedDate: change.orderDate };
	const persisted = { ...linked, kind: 'ordinary', savedId } as const;
	function matches(step: T13Step, day: string, ...lines: T13Line[]): boolean {
		return step.orderDate === day && step.lines.length === lines.length
			&& lines.every((line, index) => sameLine(line, step.lines[index])) && validWarnings(step);
	}
	return matches(ordinary, draft.orderDate, first)
		&& matches(section, draft.orderDate, first, heading)
		&& matches(draft, draft.orderDate, first, heading, temporary)
		&& matches(change, change.orderDate, updated, heading, linked)
		&& matches(save, change.orderDate, updated, heading, persisted)
		&& matches(reopen, change.orderDate, updated, heading, persisted)
		&& matches(edit, change.orderDate, updated, heading, { ...persisted, quantity })
		&& matches(undo, change.orderDate, updated, heading, persisted);
}

type Issue = 'type' | 'relation' | 'defaultValue' | 'writable' | 'date' | 'line' | 'warning';
type Difference = Readonly<{ at: Field | Action; issue: Issue }>;

function compare(original: T13Trace, candidate: T13Trace): readonly Difference[] {
	const differences: Difference[] = [];
	for (const control of original.controls) {
		const other = candidate.controls.find(c => c.field === control.field);
		for (const issue of ['type', 'relation', 'defaultValue', 'writable'] as const) {
			if (control[issue] !== other?.[issue]) differences.push(Object.freeze({ at: control.field, issue }));
		}
	}
	for (const [index, step] of original.steps.entries()) {
		const other = candidate.steps[index];
		const at = step.action;
		if (step.orderDate !== other.orderDate) differences.push(Object.freeze({ at, issue: 'date' }));
		if (step.lines.length !== other.lines.length || step.lines.some((line, i) => !sameLine(line, other.lines[i]))) {
			differences.push(Object.freeze({ at, issue: 'line' }));
		}
		if (step.warnings.length !== other.warnings.length || step.warnings.some((warning, i) => {
			const actual = other.warnings[i];
			return warning.lineKey !== actual?.lineKey || warning.code !== actual.code || warning.message !== actual.message;
		})) differences.push(Object.freeze({ at, issue: 'warning' }));
	}
	return Object.freeze(differences);
}

// Exercise the same comparator with one isolated defect per copy.
function negativeControls(original: T13Trace) {
	const { controls, steps } = original;
	const detected = (copy: T13Trace, at: Difference['at'], issue: Issue) => {
		const diff = compare(original, copy);
		return diff.length === 1 && diff[0].at === at && diff[0].issue === issue;
	};
	return Object.freeze({
		wrongRelation: detected({
			...original, controls: controls.map(c => c.field === 'product'
				? { ...c, relation: c.relation === 'vendor' ? 'partner' : 'vendor' } : c)
		}, 'product', 'relation'),
		lostWarning: detected({
			...original, steps: steps.map(s => s.action === 'unsaved' ? { ...s, warnings: s.warnings.slice(1) } : s)
		}, 'unsaved', 'warning'),
		lostLine: detected({
			...original, steps: steps.map(s => s.action === 'reopen' ? { ...s, lines: s.lines.slice(0, -1) } : s)
		}, 'reopen', 'line')
	});
}

function complete(trace: T13Trace): boolean {
	return Array.isArray(trace.controls) && trace.controls.length === fields.length
		&& fields.every(field => trace.controls.some(c => c?.field === field))
		&& Array.isArray(trace.steps) && trace.steps.length === actions.length
		&& actions.every((action, i) => {
			const step = trace.steps[i];
			return step?.action === action && step.revision === trace.scope.revision + i + 1
				&& Array.isArray(step.lines) && Array.isArray(step.warnings);
		});
}

function blocked(reason: 't12' | 'pause' | 'rescope' | 'grant' | 'scope' | 'trace' | 'receipt' | 'reference',
	destination: string | null = null) {
	return Object.freeze({ ...posture, status: 'blocked', reason, destination } as const);
}

export function evaluateErpCardT13(input: T13Scenario) {
	if (!input?.t12) return blocked('t12');
	const { asOf, t12, grant, original, candidate } = input;
	const { scope, sampleKeys, decision, destination } = t12;
	if (!validScope(scope) || !id(t12.ownerId) || !id(t12.receiptId) || !id(t12.archiveReceiptId)
		|| t12.serverObservationCount !== 79 || !Array.isArray(sampleKeys) || sampleKeys.length !== 24
		|| !uniqueIds(sampleKeys) || !sampleKeys.includes(scope.sampleKey)) return blocked('t12');
	if (decision === 'pause' || decision === 'rescope') {
		return id(destination) ? blocked(decision, destination) : blocked('t12');
	}
	if (decision !== 'retest' || destination !== null) return blocked('t12');
	if (!grant || !id(grant.receiptId) || grant.permission !== 'retest-original'
		|| grant.ownerId !== t12.ownerId || grant.revoked !== false || !sameScope(scope, grant.scope)
		|| !date(asOf) || !date(grant.validFrom) || !date(grant.expiresOn)
		|| asOf < grant.validFrom || asOf >= grant.expiresOn) return blocked('grant');
	if (!sameScope(scope, original?.scope) || !sameScope(scope, candidate?.scope)) return blocked('scope');
	if (!complete(original) || !complete(candidate)) return blocked('trace');
	if (!uniqueIds([t12.receiptId, t12.archiveReceiptId, grant.receiptId,
		...original.steps.map(s => s.receiptId), ...candidate.steps.map(s => s.receiptId)])) return blocked('receipt');
	if (!validOriginal(original)) return blocked('reference');

	const checks = negativeControls(original);
	const differences = compare(original, candidate);
	const status = !Object.values(checks).every(Boolean) ? 'invalid-comparator'
		: differences.length ? 'different' : 'synthetic-match';
	return Object.freeze({ ...posture, status, checks, differences } as const);
}
