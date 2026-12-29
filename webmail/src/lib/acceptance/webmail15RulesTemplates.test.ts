import { describe, expect, it } from 'vitest';
import {
	beginWelcome, deletionReview, finishWelcome, insertVariable, navigate, previewReplay,
	readList, ruleControls, signatureDraft, signaturePreview, simulateChange, stepIcons,
	stepSummary, webmail15, welcomeLayout, welcomePreview,
	type Editor, type QuickStep, type Rule, type Signature, type Template, type WelcomeEditor
} from './webmail15RulesTemplates';

const step: QuickStep = {
	kind: 'step', id: 's1', name: 'Triage', position: 2, icon: 'Folder',
	actions: [
		{ type: 'move_to', params: { folder: 'Finance' } },
		{ type: 'categorize', params: { category: 'Invoices' } },
		{ type: 'forward_to', params: { address: 'team@example.test' } }
	]
};
const template: Template = {
	kind: 'template', id: 't1', name: 'Thanks', subject: 'Received', bodyHtml: '<p>Thank you</p>'
};
const signature: Signature = {
	kind: 'signature', id: 5, alias_email: 'me@example.test', default_for: 'both',
	signature_text: 'Old', signature_html: '<b>Old</b>'
};
const rule: Rule = {
	kind: 'rule', id: 10, name: 'Receipts', priority: 1, enabled: true, runOn: 'server',
	stopProcessing: true, conditions: [{ field: 'subject', op: 'contains', value: 'Invoice' }],
	actions: [{ type: 'flag' }], flatEditorLossless: true, restoreVerified: true
};
const textFalse = 'false' as unknown as boolean;
type Row = Editor['rows'][number];
function editor(row: Row, draft: Row | null = null): Editor {
	return { kind: row.kind, writable: true, rows: [row], phase: 'ready', draft, undo: null };
}

describe('T34 and T35 • settings lists and draft ownership', () => {
	for (const row of [step, template, signature]) {
		it(`${row.kind} keeps failed reads distinct from a confirmed empty list`, () => {
			const loading = readList({ ...editor(row), rows: [] }, 'loading');
			expect(loading).toMatchObject({ editor: { phase: 'loading' }, showCreate: false, retry: false });
			const failed = readList(loading.editor, 'failed');
			expect(failed).toMatchObject({ editor: { phase: 'failed' }, retry: true, showCreate: false });
			expect(readList(failed.editor, [])).toMatchObject({ showCreate: true, retry: false });
			const refresh = readList(editor(row, row), 'failed');
			expect(refresh).toMatchObject({ retry: true, showCreate: false, editor: { rows: [row], draft: row } });
			expect(readList(refresh.editor, [row]).editor).toMatchObject({ phase: 'ready', draft: row });
			expect(readList(refresh.editor, [row, row]).retry).toBe(true);
			const incomplete = [row];
			incomplete.length = 2;
			expect(readList(refresh.editor, incomplete)).toMatchObject({ retry: true, editor: { rows: [row] } });
		});

		it(`${row.kind} requires explicit discard on new, switch and back`, () => {
			const other = row.kind === 'signature' ? { ...row, id: 9 } : { ...row, id: 'other' };
			const current = editor(row, row);
			for (const to of ['new', other, 'back'] as const) {
				expect(navigate(current, to)).toMatchObject({ askDiscard: true, destination: null, editor: current });
				expect(navigate(current, to, 'cancel')).toEqual({ askDiscard: false, destination: null, editor: current });
				expect(navigate(current, to, 'discard')).toMatchObject({ destination: to, editor: { draft: null } });
			}
		});

		it(`${row.kind} names the deletion, requires confirmation and checks the exact receipt`, () => {
			const current = editor(row);
			const name = row.kind === 'signature' ? row.alias_email : row.name;
			const review = deletionReview(row);
			expect(review.label).toContain(name);
			expect(review.label).toContain(`#${row.id}`);
			expect(review.recovery).toBe('confirm-first');
			const request = { operation: 'delete', id: row.id } as const;
			const receipt = { ...request, kind: row.kind, ok: true };
			expect(simulateChange(current, request, receipt)).toMatchObject({ result: 'confirm', editor: current });
			expect(simulateChange(current, { ...request, decision: 'cancel' }, receipt).editor).toEqual(current);
			const confirmed = { ...request, decision: 'confirm' } as const;
			for (const rejected of [{ ...receipt, ok: false }, { ...receipt, ok: textFalse }, { ...receipt, id: 'wrong' }]) {
				expect(simulateChange(current, confirmed, rejected)).toMatchObject({
					name, operation: 'delete', result: 'failed', retry: true, editor: current
				});
			}
			expect(simulateChange(editor(row, row), confirmed, receipt).result).toBe('blocked');
			expect(simulateChange(current, confirmed, receipt)).toMatchObject({
				name, operation: 'delete', result: 'success', editor: { rows: [], undo: null }
			});
		});
	}

	for (const row of [step, template]) {
		it(`${row.kind} keeps edits on failure and reports only a matching save`, () => {
			const draft = { ...row, name: 'Revised' };
			const current = editor(row, draft);
			const request = { operation: 'save', id: row.id } as const;
			const receipt = { ...request, kind: row.kind, ok: true };
			expect(simulateChange(current, request, { ...receipt, ok: false })).toMatchObject({
				name: 'Revised', operation: 'save', result: 'failed', retry: true, editor: current
			});
			expect(simulateChange(current, request, { ...receipt, operation: 'delete' }).editor).toEqual(current);
			expect(simulateChange({ ...current, writable: false }, request, receipt).result).toBe('blocked');
			expect(simulateChange({ ...current, writable: textFalse }, request, receipt).result).toBe('blocked');
			expect(simulateChange(readList(current, 'failed').editor, request, receipt).result).toBe('blocked');
			expect(simulateChange(current, request, receipt)).toMatchObject({
				name: 'Revised', operation: 'save', result: 'success', editor: { rows: [draft], draft: null }
			});
		});
	}

	it('does not replace a quick step with a template sharing its ID', () => {
		const current = { ...editor(template, template), rows: [{ ...step, id: template.id }] };
		const request = { operation: 'save', id: template.id } as const;
		expect(simulateChange(current, request, { ...request, kind: 'template', ok: true }))
			.toMatchObject({ result: 'blocked', editor: current });
	});

	it('blocks deletion when the editor cannot verify the full list', () => {
		const rows = [template];
		rows.length = 2;
		const request = { operation: 'delete', id: template.id, decision: 'confirm' } as const;
		for (const items of [rows, rows.slice().reverse(), [template, { ...template, name: 'Other' }]]) {
			const current = { ...editor(template), rows: items };
			expect(simulateChange(current, request, { ...request, kind: 'template', ok: true }))
				.toMatchObject({ result: 'blocked', editor: current });
		}
	});

	it('blocks a rule deletion when distinct numeric IDs round to the same value', () => {
		const id = Number('9007199254740992');
		const current = editor({ ...rule, id });
		const request = { operation: 'delete', id, decision: 'confirm' } as const;
		const receipt = { operation: 'delete', kind: 'rule', id: Number('9007199254740993'), ok: true } as const;
		expect(simulateChange(current, request, receipt)).toMatchObject({ result: 'blocked', editor: current });
	});

	it('sorts copies by position or name, breaks ties by ID and blocks a name collision', () => {
		const rows = [step, { ...step, id: 's0' }, { ...step, id: 's2', position: 1 }];
		expect(readList(editor(step), rows).editor.rows.map(r => r.id)).toEqual(['s2', 's0', 's1']);
		expect(rows.map(r => r.id)).toEqual(['s1', 's0', 's2']);
		const other = { ...template, name: 'Alpha', id: 't2' };
		const current = readList(editor(template, { ...template, name: 'Alpha' }), [template, other]).editor;
		expect(current.rows).toEqual([other, template]);
		expect(simulateChange(current, { operation: 'save', id: 't1' }).result).toBe('blocked');
	});

	it('trims both template names for collisions but allows editing the same row', () => {
		const stored = { ...template, name: ' Thanks ' };
		const draft = { ...template, name: 'Thanks\t' };
		const request = { operation: 'save', id: draft.id } as const;
		const receipt = { ...request, kind: draft.kind, ok: true };
		const current = editor({ ...stored, id: 't2' }, draft);
		expect(simulateChange(current, request, receipt)).toMatchObject({ result: 'blocked', editor: current });
		expect(simulateChange(editor(stored, draft), request, receipt).result).toBe('success');
	});

	it('shows named icons and ordered targets, with position and purpose on remove', () => {
		const summary = stepSummary(step);
		expect(stepIcons.every(choice => choice.icon && choice.name)).toBe(true);
		expect(summary.icon).toEqual({ icon: 'Folder', name: 'Folder' });
		expect(summary.actions.map(a => [a.position, a.target, a.value])).toEqual([
			[1, 'folder', 'Finance'], [2, 'category', 'Invoices'], [3, 'address', 'team@example.test']
		]);
		expect(summary.actions[1].removeLabel).toBe('Remove action 2 (categorize) from Triage');
		const invalid: QuickStep = { ...step, actions: [{ type: 'forward_to', params: { address: 'bad' } }] };
		expect(simulateChange(editor(step, invalid), { operation: 'save', id: step.id }).result).toBe('blocked');
		const actions = [...step.actions];
		actions.length += 1;
		expect(simulateChange(editor(step, { ...step, actions }), { operation: 'save', id: step.id }).result).toBe('blocked');
		expect(Object.isFrozen(summary.actions[0])).toBe(true);
		expect(Object.isFrozen(step.actions[0])).toBe(false);
	});
});

describe('T35 • rule and signature fidelity', () => {
	const advanced: Rule = {
		...rule, id: 2, name: 'Nested', flatEditorLossless: false,
		conditions: { operator: 'OR', conditions: [rule.conditions] }
	};
	const forwarding: Rule = {
		...rule, id: 3, name: 'Forward', actions: [{ type: 'flag' }, { type: 'forward_to' }]
	};

	it('preserves read-only programs and independently verifies undo capability', () => {
		const controls = ruleControls(advanced, true);
		expect(controls).toMatchObject({
			checked: true, reason: 'cannot-round-trip', conditions: advanced.conditions,
			actions: advanced.actions, canRestore: true
		});
		expect(controls.toggleLabel).toContain(advanced.name);
		expect(ruleControls(rule, false)).toMatchObject({ canToggle: false, reason: 'permission' });
		expect(ruleControls(rule, textFalse)).toMatchObject({ canToggle: false, canRestore: false, reason: 'permission' });
		expect(ruleControls({ ...rule, flatEditorLossless: textFalse }, true).reason).toBe('cannot-round-trip');
		expect(ruleControls(rule, true).toggleLabel).toContain(rule.name);
		expect(simulateChange(editor(advanced, { ...rule, id: 2 }), { operation: 'save', id: 2 }).result).toBe('blocked');
		const remove = { operation: 'delete', id: advanced.id } as const;
		const deleted = simulateChange(editor(advanced), remove, { ...remove, kind: 'rule', ok: true });
		expect(deleted).toMatchObject({ name: 'Nested', editor: { rows: [], undo: advanced } });
		const undo = { operation: 'undo', id: advanced.id } as const;
		expect(simulateChange(deleted.editor, undo, { ...undo, kind: 'rule', ok: true }).editor).toEqual(editor(advanced));
	});

	it('does not offer undo for delivery rules or unverified restore paths', () => {
		const actions = [...rule.actions];
		actions.length += 1;
		expect(deletionReview({ ...rule, actions }).recovery).toBe('confirm-first');
		expect(ruleControls({ ...rule, actions, enabled: false }, true))
			.toMatchObject({ canToggle: false, canRestore: false, reason: 'cannot-round-trip' });
		expect(ruleControls({ ...forwarding, enabled: false }, true)).toMatchObject({
			canToggle: false, checked: false, reason: 'delivery-action'
		});
		for (const item of [forwarding, { ...rule, restoreVerified: false }, { ...rule, restoreVerified: textFalse }]) {
			const review = deletionReview(item);
			expect(review.label).toContain(item.name);
			expect(review.impact).toContain('Stops future processing');
			expect(review.recovery).toBe('confirm-first');
			const remove = { operation: 'delete', id: item.id } as const;
			expect(simulateChange(editor(item), remove).result).toBe('confirm');
			expect(simulateChange(editor(item), { ...remove, decision: 'cancel' }).editor).toEqual(editor(item));
		}
	});

	it('withholds replay previews for incomplete rule or action lists', () => {
		const rules = [rule];
		rules.length = 2;
		expect(previewReplay(rules)).toEqual([]);
		const actions = [...rule.actions];
		actions.length = 2;
		expect(previewReplay([{ ...rule, actions }])).toEqual([]);
	});

	it('previews in priority and numeric ID order without executing or forwarding', () => {
		const mixed: Rule = {
			...rule, id: 8, priority: 0, runOn: 'both',
			actions: [{ type: 'flag' }, { type: 'bcc' }, { type: 'archive' }]
		};
		const rules: readonly Rule[] = [
			rule, forwarding, mixed, advanced, { ...rule, id: 11, enabled: false },
			{ ...rule, id: 12, runOn: 'client' }, { ...rule, id: 13, actions: [{ type: 'redirect' }] }
		];
		const preview = previewReplay(rules);
		expect(webmail15).toEqual({ enabled: false, mode: 'preview-only' });
		expect(previewReplay([...rules].reverse())).toEqual(preview);
		expect(preview.map(p => p.id)).toEqual([8, 2, 3, 10, 11, 12, 13]);
		expect(preview[0].actions).toEqual([{ type: 'flag' }, { type: 'archive' }]);
		expect(preview.filter(p => p.skipped).map(p => p.skipped)).toEqual([
			'forwarding', 'disabled', 'client-only', 'no-organizing-actions'
		]);
		expect(preview.every(p => !p.apply && p.days === 90 && p.limit === 1000 && (!p.skipped || !p.actions.length))).toBe(true);
		expect(Object.isFrozen(preview[1].conditions)).toBe(true);
		expect(Object.isFrozen(advanced.conditions)).toBe(false);
		expect(mixed.actions).toHaveLength(3);
	});

	it('refuses a save that would silently reinsert the old rich signature', () => {
		const current = editor(signature, { ...signature, signature_text: 'Updated' });
		const request = { operation: 'save', id: signature.id } as const;
		expect(simulateChange(current, request, { ...request, kind: 'signature', ok: true }))
			.toMatchObject({ result: 'blocked', editor: current });
	});

	for (const [useNew, useReply, role] of [
		[false, true, 'reply'], [true, false, 'new'], [true, true, 'both'], [false, false, 'none']
	] as const) {
		it(`reopens ${role} defaults and inserts the same escaped edit shown in preview`, () => {
			const draft = signatureDraft(signature, 'A & <B>\n"Thanks"', useNew, useReply);
			const request = { operation: 'save', id: signature.id } as const;
			const saved = simulateChange(editor(signature, draft), request, { ...request, kind: 'signature', ok: true });
			const reopened = readList(editor(signature), saved.editor.rows).editor.rows[0];
			if (reopened?.kind !== 'signature') throw new Error('Missing saved signature');
			expect(reopened.default_for).toBe(role);
			expect(deletionReview(reopened).impact).toBe(`Defaults affected: ${role}`);
			const html = '<p>A &amp; &lt;B&gt;<br>&quot;Thanks&quot;</p>';
			expect(signaturePreview(reopened)).toEqual({
				preview: html, newMail: useNew ? html : null, reply: useReply ? html : null
			});
			expect(signaturePreview(draft)).toEqual(signaturePreview(reopened));
			expect(signatureDraft(signature, 'Old', useNew, useReply).signature_html).toBe('<b>Old</b>');
		});
	}
});

describe('T65 • inert welcome mail', () => {
	const welcome: WelcomeEditor = {
		writable: true, active: 'de', dirty: false, revision: 0, sequence: 0, pending: null,
		locales: {
			de: { subject: 'Hallo Gast', body_text: 'Hallo Gast', body_html: '<p>Hallo Gast</p>' },
			en: { subject: 'Hi {{Username}}', body_text: '{{OrgName}}', body_html: '{{Unknown}}' },
			zh: { subject: '欢迎', body_text: '你好', body_html: '' }
		}
	};
	const samples = {
		DisplayName: 'Mia', Email: 'mia@example.test', Username: 'mia', OrgName: 'Example',
		WebmailURL: 'https://example.test'
	};
	const selection = { locale: 'de', field: 'body_html', start: 9, end: 13 } as const;

	it('blocks operations that would reuse a welcome revision or sequence', () => {
		const last = { ...welcome, revision: Number.MAX_SAFE_INTEGER };
		expect(insertVariable(last, selection, 'Email').editor).toEqual(last);
		expect(beginWelcome(last, 'load')).toEqual(last);
		expect(beginWelcome({ ...welcome, sequence: Number.MAX_SAFE_INTEGER }, 'test').pending).toBeNull();
	});

	for (const field of ['subject', 'body_text', 'body_html'] as const) {
		it(`returns focus to the current ${field} and preserves other fields and locales`, () => {
			const start = field === 'body_html' ? 9 : 6;
			for (const end of [start, start + 4]) {
				const result = insertVariable(welcome, { field, locale: 'de', start, end }, 'DisplayName');
				expect(result.focus).toEqual({ field, locale: 'de', caret: start + '{{DisplayName}}'.length });
				const source = welcome.locales.de[field];
				const value = source.slice(0, start) + '{{DisplayName}}' + source.slice(end);
				expect(result.editor.locales).toEqual({
					...welcome.locales, de: { ...welcome.locales.de, [field]: value }
				});
				expect(result.editor.dirty).toBe(true);
				expect(Object.isFrozen(result.editor.locales.de)).toBe(true);
			}
		});
	}

	it('rejects a caret or selection boundary inside a surrogate pair without changing the draft', () => {
		const de = { ...welcome.locales.de, subject: 'A😀B' };
		const editor = { ...welcome, locales: { ...welcome.locales, de } };
		const insert = (start: number, end: number) =>
			insertVariable(editor, { locale: 'de', field: 'subject', start, end }, 'Email');
		for (const [start, end] of [[2, 2], [1, 2], [2, 3]]) {
			expect(insert(start, end)).toEqual({ editor, focus: null, reason: 'invalid-selection' });
		}
		expect(insert(1, 3).editor.locales.de.subject).toBe('A{{Email}}B');
	});

	it('never redirects unsupported, stale or restricted selections to plain text', () => {
		expect(insertVariable(welcome, { ...selection, field: null }, 'Email')).toEqual({
			editor: welcome, focus: null, reason: 'unsupported-field'
		});
		expect(insertVariable(welcome, { ...selection, locale: 'zh' }, 'Email').reason).toBe('inactive-locale');
		expect(insertVariable(welcome, { ...selection, start: -1 }, 'Email').reason).toBe('invalid-selection');
		for (const writable of [false, textFalse]) {
			const restricted = { ...welcome, writable };
			expect(insertVariable(restricted, selection, 'Email').reason).toBe('permission');
			expect(beginWelcome(restricted, 'test')).toEqual(restricted);
		}
		expect(beginWelcome(welcome, 'save')).toEqual(welcome);
	});

	it('previews only the active language as source without expanding sample values twice', () => {
		const edited = insertVariable(welcome, selection, 'DisplayName').editor;
		expect(welcomePreview(edited, samples)).toEqual({
			locale: 'de', subject: 'Hallo Gast', body_text: 'Hallo Gast', body_html: '<p>Hallo Mia</p>'
		});
		expect(welcomePreview({ ...edited, active: 'en' }, { ...samples, Username: '{{Email}}' })).toEqual({
			locale: 'en', subject: 'Hi {{Email}}', body_text: 'Example', body_html: '{{Unknown}}'
		});
		expect(edited.locales.de.body_html).toBe('<p>Hallo {{DisplayName}}</p>');
	});

	it('retries in the same locale and ignores late loads when edits or requests have advanced', () => {
		const failed = finishWelcome(beginWelcome(welcome, 'load'), { sequence: 1, operation: 'load', locales: null });
		expect(failed).toMatchObject({ retry: true, operation: 'load', status: 'failed', editor: { active: 'de' } });
		const retry = beginWelcome(failed.editor, 'load');
		const locales = { ...welcome.locales, de: { ...welcome.locales.de, subject: 'Willkommen' } };
		expect(finishWelcome(retry, { sequence: 1, operation: 'load', locales }).editor).toEqual(retry);
		const receipt = { sequence: 2, operation: 'load', locales } as const;
		expect(finishWelcome(retry, receipt).editor).toMatchObject({ active: 'de', locales });
		const edited = insertVariable(retry, selection, 'Email').editor;
		expect(finishWelcome(edited, receipt)).toMatchObject({
			status: 'preserved', editor: { dirty: true, locales: edited.locales }
		});
	});

	for (const operation of ['test', 'save'] as const) {
		it(`keeps failed ${operation} edits retryable and clears dirty only on a matching save`, () => {
			const edited = insertVariable(welcome, selection, 'Email').editor;
			const first = beginWelcome(edited, operation);
			const failed = finishWelcome(first, { sequence: 1, operation, ok: false });
			expect(finishWelcome(first, { sequence: 1, operation, ok: textFalse })).toEqual(failed);
			expect(finishWelcome({ ...first, writable: textFalse }, { sequence: 1, operation, ok: true }))
				.toMatchObject({ status: 'ignored', editor: { dirty: true } });
			expect(failed).toMatchObject({
				operation, status: 'failed', retry: true, mailSent: false, editor: { dirty: true, locales: edited.locales }
			});
			const retry = beginWelcome(failed.editor, operation);
			const success = finishWelcome(retry, { sequence: 2, operation, ok: true });
			expect(success).toMatchObject({
				operation, status: 'success', retry: false, mailSent: false,
				editor: { dirty: operation === 'test', locales: edited.locales }
			});
			const newer = insertVariable(retry, { ...selection, end: 9 }, 'Username').editor;
			expect(finishWelcome(newer, { sequence: 2, operation, ok: true }).editor).toMatchObject({
				dirty: true, locales: newer.locales
			});
		});
	}

	it('reports non-finite measurements and non-positive control dimensions as clipped', () => {
		const test = { label: 'Test', left: 0, top: 10, width: 100, height: 40, textWidth: 0, reachable: true };
		const observation = {
			width: 320, dirty: true, bodyBottom: 0, caretBottom: 0, test,
			save: { ...test, label: 'Save', top: 60 },
			discard: { ...test, label: 'Discard', top: 110 }
		} as const;
		for (const field of ['left', 'top', 'width', 'height', 'textWidth'] as const) {
			const values = [NaN, Infinity, -Infinity];
			if (field === 'textWidth') values.push(-1);
			if (field === 'width' || field === 'height') values.push(0, -1);
			for (const value of values) {
				expect(welcomeLayout({ ...observation, test: { ...test, [field]: value } }).clipped).toEqual(['Test']);
			}
		}
		for (const value of [NaN, Infinity, -Infinity]) {
			expect(welcomeLayout({ ...observation, bodyBottom: value }).overlaps).toBe(true);
			expect(welcomeLayout({ ...observation, caretBottom: value }).overlaps).toBe(true);
		}
	});

	for (const width of [320, 390, 768] as const) {
		for (const dirty of [false, true]) {
			it(`checks German focus and clipping fixtures at ${width}px, dirty=${dirty}`, () => {
				const control = (label: string, textWidth: number, top: number, reachable: boolean) =>
					({ label, left: 12, top, width: width - 24, height: 44, textWidth, reachable });
				const observation = {
					width, dirty, bodyBottom: 300, caretBottom: 296,
					test: control('Testnachricht an mich senden', 240, 312, true),
					save: control('Speichern', 90, 364, dirty),
					discard: control('Änderungen verwerfen', 180, 416, dirty)
				};
				expect(welcomeLayout(observation)).toEqual({ clipped: [], unreachable: [], overlaps: false });
				expect(welcomeLayout({ ...observation, save: { ...observation.save, top: 320 } }).overlaps).toBe(true);
				const blocked = welcomeLayout({
					...observation, caretBottom: 330, test: { ...observation.test, width: 150 },
					save: { ...observation.save, reachable: false, width: 50 },
					discard: { ...observation.discard, left: 40 }
				});
				expect(blocked.overlaps).toBe(true);
				expect(blocked.clipped).toEqual(['Testnachricht an mich senden', 'Speichern', 'Änderungen verwerfen']);
				expect(blocked.unreachable).toEqual(dirty ? ['Speichern'] : []);
			});
		}
	}
});
