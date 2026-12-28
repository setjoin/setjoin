import { describe, expect, it } from 'vitest';
import { advisoryLabels } from '$lib/mail/sensitivity';
import { actions, safeTemplate, sensitivityMatrix, templateOptions } from './policy';

const permitted = { copy: true, forward: true, print: true, 'external-send': true };
const denied = { copy: false, forward: false, print: false, 'external-send': false };

describe('sensitivity action matrix', () => {
	it.each(advisoryLabels)('preserves the advisory meaning of %s', (label) => {
		expect(sensitivityMatrix(label)).toStrictEqual({ label, allowed: permitted });
	});

	it.each(actions)('applies an independent %s restriction without granting other rights', (action) => {
		const blocked = [action, action];
		expect(sensitivityMatrix('confidential', blocked).allowed).toStrictEqual({ ...permitted, [action]: false });
		expect(sensitivityMatrix('restricted', blocked)).toStrictEqual({ label: 'restricted', allowed: denied });
		expect(sensitivityMatrix('new-label', blocked)).toStrictEqual({ label: 'unknown', allowed: denied });
	});

	it('combines restrictions and does not reuse the previous result', () => {
		const result = sensitivityMatrix('private', ['external-send', 'forward']);
		expect(result.allowed).toStrictEqual({ copy: true, forward: false, print: true, 'external-send': false });
		expect(sensitivityMatrix('private').allowed).toStrictEqual(permitted);
		expect(sensitivityMatrix('restricted').allowed).toStrictEqual(denied);
	});

	it('fails closed for absent, malformed, inherited and unrecognized labels', () => {
		for (const value of [undefined, null, false, 0, '', ' normal', 'Normal', 'unknown',
			'constructor', '__proto__', 'toString', { label: 'normal' }, ['normal']]) {
			expect(sensitivityMatrix(value)).toStrictEqual({ label: 'unknown', allowed: denied });
		}
	});

	it('rejects malformed restrictions as a whole, including sparse lists', () => {
		for (const blocked of [null, {}, 'copy', ['print', 'future'], [1], Array(1)]) {
			expect(sensitivityMatrix('normal', blocked)).toStrictEqual({ label: 'unknown', allowed: denied });
		}
	});
});

const template = {
	id: 'followUp', name: 'Follow-up', signature: 'Regards,\nTeam',
	fontFamily: 'Arial, sans-serif', html: '<h2>Next steps</h2><p>A &amp; B<br>Follow up</p>',
};

describe('organization template admission', () => {
	it.each(['Arial, sans-serif', 'Georgia, serif', "'Courier New', monospace"])(
		'accepts the catalog format and %s', (fontFamily) => {
			const source = { ...template, fontFamily };
			expect(safeTemplate(source)).toStrictEqual({
				source, preview: 'Next steps\nA & B\nFollow up\n\nRegards,\nTeam',
			});
		},
	);

	it.each([
		'', '<p>  </p>', '<script>run()</script>', '<p>x</p><ScRiPt src="x"></ScRiPt>',
		'<p OnClick="run()">x</p>', '<h2\nonfocus=run()>x</h2>', '<p>x<br onmouseover=run()></p>',
		'<p style="display:none">x</p>', '<style>p{display:none}</style>', '<p><img src=x onerror=run()></p>',
		'<a href="javascript:run()">x</a>', '<iframe srcdoc="x"></iframe>', '<svg onload=run() />',
		'<p>ok</p><!-- comment -->', '<p>unclosed', '<h2>mismatch</p>', '<p><p>nested</p></p>',
	])('rejects the entire template for unsupported markup, case %#', (html) => {
		expect(safeTemplate({ ...template, html })).toBeNull();
	});

	it.each([
		{ id: '' }, { name: ' ' }, { name: '<img src=x>' }, { signature: '<script>run()</script>' },
		{ onclick: 'run()' }, { style: 'display:none' },
		{ fontFamily: 'Arial' }, { fontFamily: 'Georgia, serif; background: url(x)' },
	])('rejects invalid metadata and style overrides, case %#', (change) => {
		expect(safeTemplate({ ...template, ...change })).toBeNull();
	});

	it('excludes all entries with ambiguous IDs even when one duplicate fails validation', () => {
		const other = { ...template, id: 'other' };
		expect(templateOptions([template, other, { ...template, html: '<script></script>' }]))
			.toStrictEqual([safeTemplate(other)]);
	});
});
