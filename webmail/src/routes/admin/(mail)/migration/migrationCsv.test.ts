import { describe, expect, it } from 'vitest';
import {
	MAX_CSV_CHARS,
	MAX_CSV_ROWS,
	parseCsvRecords,
	previewMatchesContext,
	requiresPassword,
	targetsRevision,
	validateCsv,
	type CsvPreview,
	type CsvValidationContext,
} from './migrationCsv';

function context(overrides: Partial<CsvValidationContext> = {}): CsvValidationContext {
	return {
		sourceType: 'ews',
		authMode: 'per_user',
		existingTargets: [],
		fileName: 'targets.csv',
		...overrides,
	};
}

function previewOf(result: ReturnType<typeof validateCsv>): CsvPreview {
	if (!result.ok) throw new Error(`expected preview, got ${result.error.code}`);
	return result.preview;
}

describe('T55-P1 CSV parser', () => {
	it('parses quoted commas, escaped quotes, CRLF, BOM and quoted newlines with physical line numbers', () => {
		const raw =
			'\uFEFFsource_email,target_email,note\r\n' +
			'"a,b@x.test",t1@x.test,"say ""hi"""\r\n' +
			'\r\n' +
			'a2@x.test,t2@x.test,plain\n' +
			'"multi\nline@x.test",t3@x.test,x';
		const parsed = parseCsvRecords(raw);
		expect(parsed.ok).toBe(true);
		if (!parsed.ok) return;
		expect(parsed.records).toEqual([
			{ line: 1, fields: ['source_email', 'target_email', 'note'] },
			{ line: 2, fields: ['a,b@x.test', 't1@x.test', 'say "hi"'] },
			{ line: 3, fields: [''] },
			{ line: 4, fields: ['a2@x.test', 't2@x.test', 'plain'] },
			{ line: 5, fields: ['multi\nline@x.test', 't3@x.test', 'x'] },
		]);
	});

	it('does not invent a record after a trailing newline and treats a lone CR as a newline', () => {
		const parsed = parseCsvRecords('a,b\nc,d\r\n');
		expect(parsed.ok).toBe(true);
		if (!parsed.ok) return;
		expect(parsed.records).toEqual([
			{ line: 1, fields: ['a', 'b'] },
			{ line: 2, fields: ['c', 'd'] },
		]);
		const loneCr = parseCsvRecords('a,b\rc,d');
		expect(loneCr.ok).toBe(true);
		if (!loneCr.ok) return;
		expect(loneCr.records.map((record) => record.line)).toEqual([1, 2]);
	});

	it('reports an unclosed quoted field as a file error instead of guessing', () => {
		const parsed = parseCsvRecords('source_email,target_email\n"a@x.test,b@x.test\n');
		expect(parsed.ok).toBe(false);
		if (parsed.ok) return;
		expect(parsed.error).toEqual({ code: 'unclosed_quote', line: 2 });
	});

	it('reports garbage after a closing quote as a malformed quote', () => {
		const parsed = parseCsvRecords('source_email,target_email\n"a@x.test"x,b@x.test\n');
		expect(parsed.ok).toBe(false);
		if (parsed.ok) return;
		expect(parsed.error).toEqual({ code: 'malformed_quote', line: 2 });

		const bareQuote = parseCsvRecords('source_email,target_email\na@x.test,bo"b@x.test\n');
		expect(bareQuote.ok).toBe(false);
		if (bareQuote.ok) return;
		expect(bareQuote.error).toEqual({ code: 'malformed_quote', line: 2 });
	});

	it('accepts spaces after a closing quote before the delimiter and empty fields', () => {
		const parsed = parseCsvRecords('a,b\n"x" ,"y,z"\n,');
		expect(parsed.ok).toBe(true);
		if (!parsed.ok) return;
		expect(parsed.records).toEqual([
			{ line: 1, fields: ['a', 'b'] },
			{ line: 2, fields: ['x', 'y,z'] },
			{ line: 3, fields: ['', ''] },
		]);
	});
});

describe('T55-P2 CSV row classification', () => {
	const csv = [
		'source_email,target_email,password',
		'a@x.test,b@x.test,pw1',
		'A@X.test, B@x.test ,pw2',
		'c@x.test,d@x.test,pw',
		'c@x.test,d@x.test,pw2',
		'Existing@X.test, EXIST@x.test,pw',
		'bad-email,e@x.test,pw',
		'e@x.test,bad-email,pw',
		'f@x.test,,pw',
		'g@x.test,g@x.test,',
		'h@x.test',
		'i@x.test,i@x.test,pw,extra',
		'',
		'  ',
	].join('\n');

	it('classifies every non-blank data record exactly once and reconciles the counts', () => {
		const preview = previewOf(
			validateCsv(csv, context({ existingTargets: [{ sourceEmail: 'existing@x.test', targetEmail: 'exist@x.test', password: 'ignored' }] })),
		);
		expect(preview.counts).toEqual({ total: 11, valid: 2, duplicate: 2, skipped: 1, needsCorrection: 6 });
		const { total, valid, duplicate, skipped, needsCorrection } = preview.counts;
		expect(valid + duplicate + skipped + needsCorrection).toBe(total);
		expect(preview.rows).toHaveLength(total);
		expect(preview.rows.map((row) => [row.line, row.status, row.reason])).toEqual([
			[2, 'valid', null],
			[3, 'duplicate', 'duplicate'],
			[4, 'valid', null],
			[5, 'duplicate', 'duplicate'],
			[6, 'skipped', 'skipped'],
			[7, 'needsCorrection', 'invalid_source'],
			[8, 'needsCorrection', 'invalid_target'],
			[9, 'needsCorrection', 'missing_target'],
			[10, 'needsCorrection', 'missing_password'],
			[11, 'needsCorrection', 'columns'],
			[12, 'needsCorrection', 'columns'],
		]);
		// Blank records are excluded from the total and do not shift physical lines.
		expect(preview.rows.map((row) => row.line)).toEqual([2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
	});

	it('keeps only valid rows as entries and never exposes a plaintext password on a row', () => {
		const preview = previewOf(
			validateCsv(csv, context({ existingTargets: [{ sourceEmail: 'existing@x.test', targetEmail: 'exist@x.test' }] })),
		);
		expect(preview.validEntries).toEqual([
			{ sourceEmail: 'a@x.test', targetEmail: 'b@x.test', password: 'pw1' },
			{ sourceEmail: 'c@x.test', targetEmail: 'd@x.test', password: 'pw' },
		]);
		for (const row of preview.rows) {
			expect(Object.keys(row)).not.toContain('password');
			expect(JSON.stringify(row)).not.toContain('pw1');
			expect(JSON.stringify(row)).not.toContain('pw2');
		}
		expect(preview.rows[0].hasPassword).toBe(true);
		expect(preview.rows[9].hasPassword).toBe(false);
	});

	it('counts delimiter-only rows as correction rows while ignoring physical blank lines', () => {
		const input = ['source_email,target_email', 'a@x.test,b@x.test', ',', '', '   ', ',,', ' , '].join('\n');
		const preview = previewOf(validateCsv(input, context({ sourceType: 'imap', authMode: 'impersonation' })));
		expect(preview.counts).toEqual({ total: 4, valid: 1, duplicate: 0, skipped: 0, needsCorrection: 3 });
		expect(preview.rows.map((row) => [row.line, row.status, row.reason])).toEqual([
			[2, 'valid', null],
			[3, 'needsCorrection', 'missing_source'],
			[6, 'needsCorrection', 'columns'],
			[7, 'needsCorrection', 'missing_source'],
		]);
		expect(preview.validEntries).toEqual([{ sourceEmail: 'a@x.test', targetEmail: 'b@x.test' }]);
	});

	it('counts quoted empty and whitespace fields as malformed rows, including at EOF', () => {
		const preview = previewOf(validateCsv('source_email,target_email,password\n""\n   \n"  "', context()));
		expect(preview.rows.map(row => [row.line, row.reason])).toEqual([[2, 'columns'], [4, 'columns']]);
		expect(preview.counts.needsCorrection).toBe(2);
	});

	it('does not expose a shifted password as an address when the column count is wrong', () => {
		const preview = previewOf(validateCsv('source_email,target_email,password\na@x.test,shifted-value', context()));
		expect(preview.rows[0]).toMatchObject({ status: 'needsCorrection', reason: 'columns' });
		expect(JSON.stringify(preview.rows)).not.toContain('shifted-value');
		expect(preview.validEntries).toEqual([]);
	});

	it('preserves quoted CRLF and CR while counting physical lines only once', () => {
		const input = 'source_email,target_email,password\r\na@x.test,b@x.test,"a\r\nb\rc"\r\nc@x.test,d@x.test,';
		const preview = previewOf(validateCsv(input, context()));
		expect(preview.validEntries[0].password).toBe('a\r\nb\rc');
		expect(preview.rows.map(row => [row.line, row.reason])).toEqual([[2, null], [5, 'missing_password']]);
	});

	it('preserves the exact password field including surrounding spaces', () => {
		const preview = previewOf(
			validateCsv('source_email,target_email,password\na@x.test,b@x.test," pw "\n', context({ sourceType: 'ews', authMode: 'per_user' })),
		);
		expect(preview.rows[0]).toMatchObject({ status: 'valid', hasPassword: true });
		expect(preview.validEntries[0].password).toBe(' pw ');
	});

	it('checks needsCorrection before skipped and skipped before duplicate', () => {
		const rows = [
			'source_email,target_email,password',
			'existing@x.test,exist@x.test,',
			'existing@x.test,exist@x.test,pw',
			'new@x.test,new@x.test,pw',
			'new@x.test,new@x.test,',
		].join('\n');
		const preview = previewOf(
			validateCsv(rows, context({ existingTargets: [{ sourceEmail: 'existing@x.test', targetEmail: 'exist@x.test' }] })),
		);
		expect(preview.rows.map((row) => [row.status, row.reason])).toEqual([
			['needsCorrection', 'missing_password'],
			['skipped', 'skipped'],
			['valid', null],
			['needsCorrection', 'missing_password'],
		]);
	});

	it('lets an earlier needsCorrection row claim its pair so a later complete row is a duplicate', () => {
		const rows = [
			'source_email,target_email,password',
			'a@x.test,b@x.test,',
			'a@x.test,b@x.test,pw',
		].join('\n');
		const preview = previewOf(validateCsv(rows, context()));
		expect(preview.rows.map((row) => [row.line, row.status, row.reason])).toEqual([
			[2, 'needsCorrection', 'missing_password'],
			[3, 'duplicate', 'duplicate'],
		]);
	});

	it('ignores unknown extra columns but reports them on the preview', () => {
		const preview = previewOf(
			validateCsv('source_email,target_email,note\na@x.test,b@x.test,hello\n', context({ sourceType: 'imap', authMode: 'impersonation' })),
		);
		expect(preview.extraColumns).toEqual(['note']);
		expect(preview.rows[0]).toMatchObject({ status: 'valid', sourceEmail: 'a@x.test', targetEmail: 'b@x.test' });
		expect(preview.validEntries).toEqual([{ sourceEmail: 'a@x.test', targetEmail: 'b@x.test' }]);
	});
});

describe('T55-P3 CSV header matrix', () => {
	it('requires the password column only for per-user credential sources', () => {
		expect(requiresPassword('ews', 'per_user')).toBe(true);
		expect(requiresPassword('imap', 'per_user')).toBe(true);
		expect(requiresPassword('m365', 'per_user')).toBe(false);
		expect(requiresPassword('ews', 'impersonation')).toBe(false);
		expect(requiresPassword('imap', 'impersonation')).toBe(false);
		expect(requiresPassword('m365', 'impersonation')).toBe(false);
	});

	const withoutPassword = 'source_email,target_email\na@x.test,b@x.test\n';
	const withPassword = 'source_email,target_email,password\na@x.test,b@x.test,pw\n';

	it('rejects EWS per-user files that are missing the password column', () => {
		const result = validateCsv(withoutPassword, context({ sourceType: 'ews', authMode: 'per_user' }));
		expect(result).toEqual({ ok: false, error: { code: 'missing_columns', columns: ['password'] } });
	});

	it('accepts IMAP per-user and EWS per-user files with the password column', () => {
		for (const sourceType of ['imap', 'ews'] as const) {
			const preview = previewOf(validateCsv(withPassword, context({ sourceType, authMode: 'per_user' })));
			expect(preview.counts.valid).toBe(1);
			expect(preview.validEntries[0].password).toBe('pw');
		}
	});

	it('does not require a password for M365 and ignores a password column there', () => {
		const noPassword = previewOf(validateCsv(withoutPassword, context({ sourceType: 'm365', authMode: 'per_user' })));
		expect(noPassword.counts.valid).toBe(1);
		expect(noPassword.validEntries).toEqual([{ sourceEmail: 'a@x.test', targetEmail: 'b@x.test' }]);
		const withExtra = previewOf(validateCsv(withPassword, context({ sourceType: 'm365', authMode: 'per_user' })));
		expect(withExtra.extraColumns).toEqual(['password']);
		expect(withExtra.validEntries).toEqual([{ sourceEmail: 'a@x.test', targetEmail: 'b@x.test' }]);
	});

	it('accepts impersonation files without a password column', () => {
		for (const sourceType of ['imap', 'ews', 'm365'] as const) {
			const preview = previewOf(validateCsv(withoutPassword, context({ sourceType, authMode: 'impersonation' })));
			expect(preview.counts.valid).toBe(1);
		}
	});

	it('treats a missing required, repeated or empty header as a file-level error', () => {
		expect(validateCsv('source_email,other\na@x.test,b@x.test\n', context({ sourceType: 'imap', authMode: 'impersonation' }))).toEqual({
			ok: false,
			error: { code: 'missing_columns', columns: ['target_email'] },
		});
		expect(validateCsv('source_email,target_email,target_email\na@x.test,b@x.test,c@x.test\n', context({ sourceType: 'imap', authMode: 'impersonation' }))).toEqual({
			ok: false,
			error: { code: 'duplicate_columns', columns: ['target_email'] },
		});
		expect(validateCsv('  \n\n', context({ sourceType: 'imap', authMode: 'impersonation' }))).toEqual({ ok: false, error: { code: 'empty' } });
	});

	it('rejects duplicate headers whose names collide with Object prototype properties', () => {
		for (const name of ['constructor', '__proto__']) {
			const result = validateCsv(
				`source_email,target_email,${name},${name}\na@x.test,b@x.test,x,y\n`,
				context({ sourceType: 'imap', authMode: 'impersonation' }),
			);
			expect(result).toEqual({ ok: false, error: { code: 'duplicate_columns', columns: [name] } });
		}
	});

	it('tolerates header whitespace/case and reports a header-only file as an empty preview', () => {
		const headerCase = previewOf(validateCsv(' Source_Email , TARGET_EMAIL \nA@X.test,B@x.test\n', context({ sourceType: 'imap', authMode: 'impersonation' })));
		expect(headerCase.counts).toEqual({ total: 1, valid: 1, duplicate: 0, skipped: 0, needsCorrection: 0 });
		const headerOnly = previewOf(validateCsv('source_email,target_email\n', context({ sourceType: 'imap', authMode: 'impersonation' })));
		expect(headerOnly.counts).toEqual({ total: 0, valid: 0, duplicate: 0, skipped: 0, needsCorrection: 0 });
		expect(headerOnly.rows).toEqual([]);
	});

	it('rejects files beyond the size and row limits as file errors', () => {
		const tooBig = validateCsv('x'.repeat(MAX_CSV_CHARS + 1), context());
		expect(tooBig).toEqual({ ok: false, error: { code: 'too_large', limit: MAX_CSV_CHARS } });
		const rows = ['source_email,target_email'];
		for (let i = 0; i <= MAX_CSV_ROWS; i += 1) rows.push(`u${i}@x.test,t${i}@x.test`);
		const tooMany = validateCsv(rows.join('\n'), context({ sourceType: 'imap', authMode: 'impersonation' }));
		expect(tooMany).toEqual({ ok: false, error: { code: 'too_many_rows', limit: MAX_CSV_ROWS } });
	});
});

describe('T55 CSV preview identity', () => {
	const preview = previewOf(validateCsv('source_email,target_email\na@x.test,b@x.test\n', context({ sourceType: 'imap', authMode: 'impersonation' })));

	it('binds the preview to source, auth mode and current target list', () => {
		expect(previewMatchesContext(preview, { sourceType: 'imap', authMode: 'impersonation', existingTargets: [] })).toBe(true);
		expect(previewMatchesContext(preview, { sourceType: 'ews', authMode: 'impersonation', existingTargets: [] })).toBe(false);
		expect(previewMatchesContext(preview, { sourceType: 'imap', authMode: 'per_user', existingTargets: [] })).toBe(false);
		expect(
			previewMatchesContext(preview, {
				sourceType: 'imap',
				authMode: 'impersonation',
				existingTargets: [{ sourceEmail: 'new@x.test', targetEmail: 'new@x.test' }],
			}),
		).toBe(false);
	});

	it('makes target revisions insensitive to case/whitespace but sensitive to membership', () => {
		expect(targetsRevision([{ sourceEmail: ' A@X.test ', targetEmail: 'B@x.test' }])).toBe(targetsRevision([{ sourceEmail: 'a@x.test', targetEmail: 'b@x.test' }]));
		expect(targetsRevision([{ sourceEmail: 'a@x.test', targetEmail: 'b@x.test' }])).not.toBe(
			targetsRevision([
				{ sourceEmail: 'a@x.test', targetEmail: 'b@x.test' },
				{ sourceEmail: 'c@x.test', targetEmail: 'd@x.test' },
			]),
		);
		expect(targetsRevision([{ sourceEmail: 'a@x.test', targetEmail: 'b@x.test' }])).not.toBe(
			targetsRevision([{ sourceEmail: 'a@x.test', targetEmail: 'b@x.test', password: 'pw' }]),
		);
	});
});
