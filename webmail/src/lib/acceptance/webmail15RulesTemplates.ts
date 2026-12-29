import { SvelteSet } from 'svelte/reactivity';
import { canIncrement, hasMissingEntry } from './evidenceBounds';

// #905 Stage 0. All IDs, capabilities, snapshots and receipts are synthetic.
export const webmail15 = Object.freeze({ enabled: false, mode: 'preview-only' } as const);

// Clone first so freezing a result never changes a caller's fixture.
function snapshot<const T extends object>(input: T): Readonly<T> {
	function freezeTree(value: unknown): void {
		if (!value || typeof value !== 'object' || Object.isFrozen(value)) return;
		Object.freeze(value);
		for (const child of Object.values(value)) freezeTree(child);
	}
	const copy = structuredClone(input);
	freezeTree(copy);
	return copy;
}

export const stepIcons = snapshot([
	{ icon: 'Zap', name: 'Lightning' }, { icon: 'FileText', name: 'Document' },
	{ icon: 'Archive', name: 'Archive box' }, { icon: 'Flag', name: 'Flag' },
	{ icon: 'Forward', name: 'Forward arrow' }, { icon: 'Folder', name: 'Folder' },
	{ icon: 'CheckSquare', name: 'Checked box' }
]);

type StepAction = Readonly<{
	type: 'move_to' | 'categorize' | 'forward_to' | 'flag' | 'mark_read';
	params?: Readonly<Record<string, string>>;
}>;
export type QuickStep = Readonly<{
	kind: 'step'; id: string; name: string; position: number;
	icon: (typeof stepIcons)[number]['icon']; actions: readonly StepAction[];
}>;
export type Template = Readonly<{
	kind: 'template'; id: string; name: string; subject: string; bodyHtml: string;
}>;
export type Signature = Readonly<{
	kind: 'signature'; id: number; alias_email: string; signature_text: string;
	signature_html: string; default_for: 'new' | 'reply' | 'both' | 'none';
}>;
type Json = string | number | boolean | null | readonly Json[] | { readonly [key: string]: Json };
export type Rule = Readonly<{
	kind: 'rule'; id: number; name: string; priority: number; enabled: boolean;
	runOn: 'server' | 'client' | 'both'; stopProcessing: boolean;
	conditions: Json; actions: readonly Readonly<{ type: string; [key: string]: Json }>[];
	// Independent evidence from a fixture. A nested program may be recreatable but not flat.
	flatEditorLossless: boolean; restoreVerified: boolean;
}>;
type Item = QuickStep | Template | Signature | Rule;

function nameOf(item: Item) {
	return item.kind === 'signature' ? item.alias_email : item.name;
}

function compare(a: Item, b: Item): number {
	if (a.kind === 'rule' && b.kind === 'rule') return a.priority - b.priority || a.id - b.id;
	if (a.kind === 'signature' && b.kind === 'signature') return a.id - b.id;
	const position = a.kind === 'step' && b.kind === 'step' ? a.position - b.position : 0;
	const left = nameOf(a);
	const right = nameOf(b);
	return position || (left < right ? -1 : left > right ? 1 : a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
}

export function stepSummary(step: QuickStep) {
	const actions = step.actions.map(({ type, params }, index) => {
		const position = index + 1;
		const target = type === 'move_to' ? 'folder' : type === 'categorize' ? 'category'
			: type === 'forward_to' ? 'address' : null;
		const value = target ? params?.[target] || (target === 'folder' && params?.role) || '' : '';
		const label = type.replaceAll('_', ' ');
		return {
			position, label, target, value,
			removeLabel: `Remove action ${position} (${label}) from ${step.name}`,
			valid: !target || (value.trim() !== '' && (target !== 'address' || /^[^\s@,;]+@[^\s@,;]+$/.test(value)))
		} as const;
	});
	return snapshot({ icon: stepIcons.find(choice => choice.icon === step.icon), actions: [...actions] });
}

const organizing: readonly string[] = ['move_to', 'flag', 'mark_read', 'categorize', 'archive', 'mute_thread', 'delete', 'discard'];
const delivery: readonly string[] = ['forward_to', 'redirect', 'bcc', 'add_header', 'append_footer'];

export function ruleControls(rule: Rule, writable: boolean) {
	const complete = rule.actions.length > 0 && [...rule.actions].every(Boolean);
	const sends = rule.actions.some(action => delivery.includes(action?.type));
	const supported = rule.conditions !== null && complete && rule.actions.every(action => organizing.includes(action.type));
	const reason = writable !== true ? 'permission' : sends ? 'delivery-action'
		: !supported || rule.flatEditorLossless !== true ? 'cannot-round-trip' : null;
	return snapshot({
		toggleLabel: `Enable rule ${rule.name} #${rule.id}`, checked: rule.enabled,
		canToggle: writable === true && (rule.enabled || (complete && !sends)), reason,
		canRestore: writable === true && rule.restoreVerified === true && supported && rule.name.trim() !== '',
		conditions: rule.conditions, actions: rule.actions
	});
}

// Independent sweep previews. Never interpret conditions, execute actions or predict matches.
export function previewReplay(rules: readonly Rule[]) {
	if (hasMissingEntry(rules) || rules.some(rule => hasMissingEntry(rule.actions))) return Object.freeze([]);
	const previews = [...rules].sort(compare).map(rule => {
		const actions = rule.actions.filter(action => organizing.includes(action.type));
		const skipped = !rule.enabled ? 'disabled' : rule.runOn === 'client' ? 'client-only'
			: rule.actions.some(action => action.type === 'forward_to') ? 'forwarding'
			: !actions.length ? 'no-organizing-actions' : null;
		const visible: Rule['actions'] = skipped ? [] : actions;
		return {
			id: rule.id, skipped, conditions: rule.conditions, actions: visible,
			limit: 1000, days: 90, apply: false
		} as const;
	});
	return snapshot(previews);
}

function signatureHtml(stored: Signature | undefined, text: string) {
	if (stored && text === stored.signature_text && stored.signature_html) return stored.signature_html;
	const escaped = text.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
		.replaceAll('"', '&quot;').replaceAll("'", '&#39;').replace(/\r\n|\r|\n/g, '<br>');
	return `<p>${escaped}</p>`;
}

export function signatureDraft(stored: Signature, text: string, useNew: boolean, useReply: boolean): Signature {
	const default_for = useNew ? (useReply ? 'both' : 'new') : (useReply ? 'reply' : 'none');
	return snapshot({ ...stored, default_for, signature_text: text, signature_html: signatureHtml(stored, text) });
}

// Inert source strings only. No HTML rendering or implicit fallback to a previous default.
export function signaturePreview(signature: Signature) {
	const { default_for, signature_html } = signature;
	return snapshot({
		preview: signature_html,
		newMail: default_for === 'both' || default_for === 'new' ? signature_html : null,
		reply: default_for === 'both' || default_for === 'reply' ? signature_html : null
	});
}

export type Editor = Readonly<{
	kind: Item['kind']; writable: boolean; rows: readonly Item[];
	phase: 'loading' | 'failed' | 'empty' | 'ready';
	// Only unsaved edits occupy draft. Navigation never treats an open row as a saved edit.
	draft: Item | null; undo: Rule | null;
}>;

export function readList(editor: Editor, result: 'loading' | 'failed' | readonly Item[]) {
	const valid = typeof result !== 'string' && [...result].every(row => row?.kind === editor.kind)
		&& new SvelteSet(result.map(row => row.id)).size === result.length;
	const rows = valid ? [...result].sort(compare) : editor.rows;
	const phase: Editor['phase'] = valid ? (rows.length ? 'ready' : 'empty') : result === 'loading' ? 'loading' : 'failed';
	return snapshot({ editor: { ...editor, rows, phase }, retry: phase === 'failed', showCreate: phase === 'empty' });
}

export function navigate(editor: Editor, to: 'new' | 'back' | Item, decision?: 'discard' | 'cancel') {
	const blocked = decision === 'cancel' || (!!editor.draft && decision !== 'discard');
	return snapshot({
		editor: { ...editor, draft: blocked ? editor.draft : null },
		destination: blocked ? null : to, askDiscard: blocked && decision !== 'cancel'
	});
}

export function deletionReview(item: Item) {
	const undoable = item.kind === 'rule' && ruleControls(item, true).canRestore;
	const impact = item.kind === 'signature' ? `Defaults affected: ${item.default_for}`
		: item.kind === 'rule' ? 'Stops future processing by this rule' : 'Removes this saved item';
	return snapshot({
		label: `Delete ${item.kind} ${nameOf(item)} #${item.id}`, impact,
		recovery: undoable ? 'undo' : 'confirm-first'
	});
}

type Operation = 'save' | 'delete' | 'undo';
type Receipt = Readonly<{ operation: Operation; kind: Item['kind']; id: Item['id']; ok: boolean }>;

// One synchronous fixture transaction. New drafts already have a synthetic row ID.
export function simulateChange(
	editor: Editor,
	request: Readonly<{ operation: Operation; id: Item['id']; decision?: 'confirm' | 'cancel' }>,
	receipt?: Receipt
) {
	const { operation, id, decision } = request;
	const incomplete = hasMissingEntry(editor.rows) || editor.rows.some(row => row.kind !== editor.kind);
	const [existing, duplicate] = incomplete ? [] : editor.rows.filter(row => row.id === id);
	const target = operation === 'delete' ? existing : operation === 'undo' ? editor.undo : editor.draft;
	const finish = (result: 'blocked' | 'confirm' | 'cancelled' | 'failed' | 'success', next = editor) =>
		snapshot({
			editor: next, operation, result, retry: result === 'failed',
			kind: editor.kind, name: target ? nameOf(target) : '', id
		});
	if (incomplete || duplicate || (typeof id === 'number' && !Number.isSafeInteger(id))
		|| !target || target.kind !== editor.kind || target.id !== id || editor.writable !== true
		|| editor.phase === 'failed' || editor.phase === 'loading') return finish('blocked');
	if (decision === 'cancel') return finish('cancelled');
	if (operation === 'save') {
		if (!nameOf(target).trim()) return finish('blocked');
		if (existing?.kind === 'rule' && ruleControls(existing, true).reason) return finish('blocked');
		if (target.kind === 'rule' && ruleControls(target, true).reason) return finish('blocked');
		if (target.kind === 'step' && (!target.actions.length || ![...target.actions].every(Boolean)
			|| stepSummary(target).actions.some(a => !a.valid))) {
			return finish('blocked');
		}
		// EmailTemplate/set upserts by name. Never silently replace another row.
		if (target.kind === 'template' && editor.rows.some(row => row.id !== id && nameOf(row).trim() === target.name.trim())) {
			return finish('blocked');
		}
		if (target.kind === 'signature') {
			const stored = existing?.kind === 'signature' ? existing : undefined;
			if (target.signature_html !== signatureHtml(stored, target.signature_text)) return finish('blocked');
		}
	} else if (operation === 'delete') {
		if (editor.draft?.id === id) return finish('blocked');
		if (deletionReview(target).recovery === 'confirm-first' && decision !== 'confirm') return finish('confirm');
	} else if (existing || target.kind !== 'rule' || !ruleControls(target, true).canRestore) {
		return finish('blocked');
	}
	if (receipt?.ok !== true || receipt.operation !== operation || receipt.kind !== target.kind || receipt.id !== id) {
		return finish('failed');
	}
	const rows = editor.rows.filter(row => row.id !== id);
	if (operation !== 'delete') rows.push(target);
	const undo = operation === 'delete' && target.kind === 'rule' && ruleControls(target, true).canRestore
		? target : null;
	return finish('success', {
		...editor, rows: rows.sort(compare), undo, phase: rows.length ? 'ready' : 'empty',
		draft: operation === 'save' ? null : editor.draft
	});
}

type Locale = 'de' | 'en' | 'zh';
type Field = 'subject' | 'body_text' | 'body_html';
type Token = 'DisplayName' | 'Email' | 'Username' | 'OrgName' | 'WebmailURL';
type Locales = Readonly<Record<Locale, Readonly<Record<Field, string>>>>;
type WelcomeOperation = 'load' | 'test' | 'save';
export type WelcomeEditor = Readonly<{
	writable: boolean; active: Locale; locales: Locales; dirty: boolean;
	revision: number; sequence: number;
	pending: Readonly<{ operation: WelcomeOperation; revision: number; locale: Locale }> | null;
}>;

export function insertVariable(
	editor: WelcomeEditor,
	selection: Readonly<{ locale: Locale; field: Field | null; start: number; end: number }>,
	token: Token
) {
	const { locale, field, start, end } = selection;
	const blocked = (reason: string) => snapshot({ editor, reason, focus: null });
	if (editor.writable !== true) return blocked('permission');
	if (locale !== editor.active) return blocked('inactive-locale');
	if (!field) return blocked('unsupported-field');
	if (!canIncrement(editor.revision)) return blocked('revision-limit');
	const content = editor.locales[locale];
	const source = content[field];
	const splitsPair = (offset: number) => (source.codePointAt(offset - 1) ?? 0) > 0xffff;
	if (!Number.isInteger(start) || !Number.isInteger(end) || start < 0 || end < start || end > source.length
		|| splitsPair(start) || splitsPair(end)) {
		return blocked('invalid-selection');
	}
	const chip = `{{${token}}}`;
	const value = source.slice(0, start) + chip + source.slice(end);
	const locales = { ...editor.locales, [locale]: { ...content, [field]: value } };
	return snapshot({
		editor: { ...editor, locales, dirty: true, revision: editor.revision + 1 },
		reason: null, focus: { locale, field, caret: start + chip.length }
	});
}

export function welcomePreview(editor: WelcomeEditor, samples: Readonly<Record<Token, string>>) {
	const current = editor.locales[editor.active];
	// Single substitution pass. Unknown chips and HTML remain literal source text.
	const substitute = (source: string) => source.replace(
		/\{\{(DisplayName|Email|Username|OrgName|WebmailURL)\}\}/g,
		(_chip, name: Token) => samples[name]
	);
	return snapshot({
		locale: editor.active, subject: substitute(current.subject),
		body_text: substitute(current.body_text), body_html: substitute(current.body_html)
	});
}

export function beginWelcome(editor: WelcomeEditor, operation: WelcomeOperation): WelcomeEditor {
	if (editor.writable !== true || editor.pending || (operation === 'save' && !editor.dirty)) return snapshot(editor);
	if (!canIncrement(editor.sequence) || (operation === 'load' && !canIncrement(editor.revision))) return snapshot(editor);
	return snapshot({
		...editor, sequence: editor.sequence + 1,
		pending: { operation, revision: editor.revision, locale: editor.active }
	});
}

type WelcomeReceipt = Readonly<{ sequence: number; operation: 'load'; locales: Locales | null }>
	| Readonly<{ sequence: number; operation: 'test' | 'save'; ok: boolean }>;

export function finishWelcome(editor: WelcomeEditor, receipt: WelcomeReceipt) {
	const { pending } = editor;
	const finish = (next: WelcomeEditor, status: 'ignored' | 'failed' | 'preserved' | 'success') =>
		snapshot({
			editor: next, status, operation: receipt.operation, locale: pending?.locale,
			retry: status === 'failed', mailSent: false
		});
	if (!pending || receipt.sequence !== editor.sequence || receipt.operation !== pending.operation) {
		return finish(editor, 'ignored');
	}
	const next = { ...editor, pending: null };
	if (editor.writable !== true) return finish(next, 'ignored');
	const changed = pending.revision !== editor.revision;
	if (receipt.operation === 'load') {
		if (!receipt.locales) return finish(next, 'failed');
		if (editor.dirty || changed) return finish(next, 'preserved');
		return finish({ ...next, locales: receipt.locales, revision: editor.revision + 1 }, 'success');
	}
	if (receipt.ok !== true) return finish(next, 'failed');
	if (receipt.operation === 'test') return finish(next, 'success');
	return changed ? finish(next, 'preserved') : finish({ ...next, dirty: false }, 'success');
}

// Synthetic observations after scrolling each control into keyboard focus.
type Control = Readonly<{
	label: string; left: number; top: number; width: number; height: number; textWidth: number; reachable: boolean;
}>;
export function welcomeLayout(observation: Readonly<{
	width: 320 | 390 | 768; dirty: boolean; bodyBottom: number; caretBottom: number;
	test: Control; save: Control; discard: Control;
}>) {
	const { width, dirty, bodyBottom, caretBottom, test, save, discard } = observation;
	const controls = [test, save, discard];
	const clipped = controls.filter(c => ![c.left, c.top, c.width, c.height, c.textWidth].every(Number.isFinite)
		|| c.width <= 0 || c.height <= 0 || c.textWidth < 0 || c.left < 0 || c.left + c.width > width
		|| c.width < c.textWidth || !c.label.trim()).map(c => c.label);
	const unreachable = (dirty ? controls : [test]).filter(c => !c.reachable).map(c => c.label);
	const bottom = Math.max(bodyBottom, caretBottom);
	const overlaps = ![bodyBottom, caretBottom].every(Number.isFinite) || controls.some((a, index) => a.top < bottom
		|| controls.slice(index + 1).some(b => a.left < b.left + b.width && b.left < a.left + a.width
			&& a.top < b.top + b.height && b.top < a.top + a.height));
	return snapshot({ clipped: [...clipped], unreachable: [...unreachable], overlaps });
}
