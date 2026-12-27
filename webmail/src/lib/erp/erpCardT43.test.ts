import { describe, expect, it } from 'vitest';
import {
	createErpCardT43, erpCardT43,
	type T43Context, type T43Journal, type T43Post, type T43Receipt, type T43Reverse
} from './erpCardT43';

const scope = { companyId: 'company-1', journalId: 'general' } as const;
const journal = {
	...scope, currency: 'USD', precision: 2, accountIds: ['cash', 'sales', 'tax']
} as const satisfies T43Journal;
const context = {
	actorId: 'actor-1', asOf: '2024-06-15',
	grant: {
		...scope, actorId: 'actor-1', partnerId: 'partner-1', role: 'accountant',
		revoked: false, expiresOn: '2024-07-01', canReverse: true, softLockExceptionId: null
	},
	period: {
		...scope, start: '2024-06-01', end: '2024-06-30',
		hardThrough: '2024-06-05', softThrough: '2024-06-10'
	}
} as const satisfies T43Context;
const post = {
	...scope, action: 'post', number: 'GEN-01', currency: 'USD', businessDate: '2024-06-11',
	expectedRevision: 0, partnerId: 'partner-1', sourceId: 'document-1',
	lines: [
		{ lineId: 'a', accountId: 'cash', debit: '0.30', credit: '0' },
		{ lineId: 'b', accountId: 'sales', debit: '0', credit: '0.1' },
		{ lineId: 'c', accountId: 'tax', debit: '0', credit: '0.20' }
	]
} as const satisfies T43Post;
const reverse = {
	...scope, action: 'reverse', number: 'GEN-02', currency: 'USD', businessDate: '2024-06-15',
	expectedRevision: 1, originalNumber: post.number, reasonCode: 'correction'
} as const satisfies T43Reverse;

function receipt(command: T43Post | T43Reverse): T43Receipt {
	return {
		receiptId: 'commit-' + command.number, auditId: 'audit-' + command.number,
		actorId: context.actorId, outcome: 'committed', revision: command.expectedRevision + 1, command
	};
}

function posting(command: T43Post = post, current: T43Context = context) {
	return createErpCardT43(journal).apply(command, current, receipt(command));
}

describe('T43.AC1 synthetic posting', () => {
	it('retains the original keys and balances exactly at journal precision while OFF', () => {
		const book = posting();
		expect(erpCardT43).toEqual({ enabled: false, g0Status: 'no-go', liveVerification: 'pending' });
		expect(book).toMatchObject({
			...erpCardT43, status: 'posted', revision: 1, reversal: null,
			original: {
				...scope, currency: 'USD', precision: 2, number: 'GEN-01', businessDate: '2024-06-11',
				sourceId: 'document-1', partnerId: 'partner-1', totalMinor: 30,
				lines: [
					{ accountId: 'cash', debitMinor: 30, creditMinor: 0 },
					{ accountId: 'sales', debitMinor: 0, creditMinor: 10 },
					{ accountId: 'tax', debitMinor: 0, creditMinor: 20 }
				],
				audit: { action: 'post', receiptId: 'commit-GEN-01', auditId: 'audit-GEN-01' }
			}
		});
	});

	it('uses the supplied currency scale, including zero decimal places', () => {
		const book = createErpCardT43({ ...journal, currency: 'JPY', precision: 0 });
		const fractional = { ...post, currency: 'JPY' };
		expect(() => book.apply(fractional, context, receipt(fractional))).toThrow('Excess precision');
		const whole = { ...fractional, lines: [
			{ ...post.lines[0], debit: '30' }, { ...post.lines[1], credit: '30' }
		] };
		expect(book.apply(whole, context, receipt(whole)).original?.totalMinor).toBe(30);
	});

	it('detaches journal, lines and audit evidence without freezing inputs', () => {
		const accountIds = [...journal.accountIds];
		const empty = createErpCardT43({ ...journal, accountIds });
		accountIds.length = 0;
		const lines = post.lines.map((line) => ({ ...line }));
		const request = { ...post, lines };
		const evidence = { ...receipt(request) };
		const current = { ...context, grant: { ...context.grant } };
		const book = empty.apply(request, current, evidence);
		lines.pop();
		evidence.auditId = 'changed';
		expect(Object.isFrozen(request)).toBe(false);
		expect(Object.isFrozen(current.grant)).toBe(false);
		expect(Object.isFrozen(lines[0])).toBe(false);
		expect(book.original).toEqual(posting().original);
		expect(empty.original).toBeNull();
		for (const value of [erpCardT43, book, book.original, book.original?.audit,
			book.original?.lines, book.original?.lines[0]]) {
			expect(Object.isFrozen(value)).toBe(true);
		}
	});
});

describe('T43.AC2 validation and locks', () => {
	it('rejects wrong references, malformed identifiers, dates and unknown actions', () => {
		for (const patch of [
			{ companyId: 'other' }, { journalId: 'other' }, { currency: 'EUR' }, { number: ' ' },
			{ partnerId: '' }, { sourceId: 'bad\nkey' }, { businessDate: '2024-02-30' },
			{ businessDate: '2024-07-01' }, { expectedRevision: NaN }, { action: 'void' }
		]) {
			expect(() => posting({ ...post, ...patch } as T43Post)).toThrow();
		}
		for (const precision of [-1, 1.5, NaN, Infinity, 7]) {
			expect(() => createErpCardT43({ ...journal, precision })).toThrow('Invalid journal');
		}
		expect(() => createErpCardT43({ ...journal, accountIds: ['cash', 'cash'] })).toThrow();
	});

	it('rejects imbalance, contradictory sides, duplicates, invalid amounts and unsafe totals', () => {
		const [a, b, c] = post.lines;
		for (const debit of ['0.31', '0.301', '-0.30', '3e-1', '0', '90071992547409.92', NaN, Infinity]) {
			expect(() => posting({ ...post, lines: [{ ...a, debit: debit as string }, b, c] })).toThrow();
		}
		for (const lines of [
			[], [{ ...a, accountId: 'unknown' }, b, c], [a, b, { ...c, lineId: b.lineId }],
			[{ ...a, debit: '0.20' }, b, { ...b, lineId: 'd', credit: '0.10' }],
			[{ ...a, debit: '0.40', credit: '0.10' }, b, c],
			[a, b, c, { ...a, lineId: 'd', debit: '0' }]
		]) {
			expect(() => posting({ ...post, lines })).toThrow();
		}
		const huge = '90071992547409.91';
		expect(() => posting({ ...post, lines: [
			{ ...a, debit: huge }, { ...b, credit: huge }, c, { ...a, lineId: 'd', debit: '0.20' }
		] })).toThrow('Unsafe total');
	});

	it('requires a current scoped accountant grant for both actions and separate reversal rights', () => {
		const book = posting();
		for (const patch of [
			{ role: 'viewer' }, { role: 'unknown' }, { revoked: true }, { expiresOn: context.asOf },
			{ actorId: 'other' }, { partnerId: 'other' }, { companyId: 'other' }, { journalId: 'other' },
			{ canReverse: 'yes' }, { softLockExceptionId: '' }
		]) {
			const current = { ...context, grant: { ...context.grant, ...patch } } as T43Context;
			expect(() => posting(post, current)).toThrow('Unauthorized');
			expect(() => book.apply(reverse, current, receipt(reverse))).toThrow('Unauthorized');
		}
		const limited = { ...context, grant: { ...context.grant, canReverse: false } };
		const posted = posting(post, limited);
		expect(() => posted.apply(reverse, limited, receipt(reverse))).toThrow('Unauthorized');
	});

	it('keeps the exact date, records a soft exception and never overrides an inclusive hard lock', () => {
		const soft = { ...post, businessDate: context.period.softThrough };
		const exception = { ...context, grant: { ...context.grant, softLockExceptionId: 'permit-1' } };
		expect(() => posting(soft)).toThrow('Soft lock');
		expect(posting(soft, exception).original).toMatchObject({
			businessDate: '2024-06-10', audit: { softLockExceptionId: 'permit-1' }
		});
		expect(() => posting({ ...post, businessDate: context.period.hardThrough }, exception))
			.toThrow('Hard lock');
		const book = posting();
		const period = { ...context.period, hardThrough: reverse.businessDate };
		expect(() => book.apply(reverse, { ...exception, period }, receipt(reverse))).toThrow('Hard lock');
		expect(() => posting(post, { ...context, period: { ...period, companyId: 'other' } }))
			.toThrow('Invalid period');
	});
});

describe('T43.AC3 atomic reversal', () => {
	it('derives the inverse from the original and keeps both immutable audit trails', () => {
		const book = posting();
		const result = book.apply(reverse, context, receipt(reverse));
		expect(result).toMatchObject({
			...erpCardT43, status: 'reversed', revision: 2,
			original: book.original,
			reversal: {
				originalNumber: post.number, reasonCode: 'correction', number: reverse.number,
				businessDate: reverse.businessDate, sourceId: post.sourceId, partnerId: post.partnerId,
				totalMinor: 30, audit: { action: 'reverse', actorId: 'actor-1', revision: 2 }
			}
		});
		expect(result.reversal?.lines).toEqual(book.original?.lines.map((line) => ({
			...line, debitMinor: line.creditMinor, creditMinor: line.debitMinor
		})));
		for (const value of [result.reversal, result.reversal?.lines, result.reversal?.lines[0],
			result.reversal?.audit]) expect(Object.isFrozen(value)).toBe(true);
		expect(book.reversal).toBeNull();
		expect(() => result.apply(reverse, context, receipt(reverse))).toThrow('Stale revision');
		const again = { ...reverse, expectedRevision: 2, number: 'GEN-03' };
		expect(() => result.apply(again, context, receipt(again))).toThrow('Invalid reversal');
	});

	it('rejects duplicate posts, missing originals, wrong links, reused numbers and backdating', () => {
		const book = posting();
		const empty = createErpCardT43(journal);
		const premature = { ...reverse, expectedRevision: 0 };
		expect(() => empty.apply(premature, context, receipt(premature))).toThrow('Invalid reversal');
		expect(() => book.apply(post, context, receipt(post))).toThrow('Stale revision');
		const duplicate = { ...post, expectedRevision: 1 };
		expect(() => book.apply(duplicate, context, receipt(duplicate))).toThrow('Invalid posting');
		for (const patch of [
			{ originalNumber: 'other' }, { number: post.number }, { businessDate: '2024-06-10' },
			{ reasonCode: '' }
		]) {
			const bad = { ...reverse, ...patch };
			expect(() => book.apply(bad, context, receipt(bad))).toThrow('Invalid reversal');
		}
	});

	it('returns no partial posting or reversal on missing, mismatched or late failed evidence', () => {
		const empty = createErpCardT43(journal);
		const changed = { ...post, lines: [...post.lines].reverse() };
		expect(() => empty.apply(post, context, null)).toThrow('Missing receipt');
		expect(() => empty.apply(post, context, receipt(changed))).toThrow('Invalid receipt');
		expect(empty).toMatchObject({ revision: 0, original: null, reversal: null });
		const book = empty.apply(post, context, receipt(post));
		expect(() => book.apply(reverse, context, null)).toThrow('Missing receipt');
		for (const patch of [
			{ outcome: 'failed' }, { outcome: 'pending' }, { outcome: 'unknown' }, { revision: NaN },
			{ revision: 1 }, { actorId: 'other' }, { auditId: '' }, { receiptId: '' },
			{ receiptId: receipt(post).receiptId }, { auditId: receipt(post).auditId },
			{ command: { ...reverse, reasonCode: 'other' } }
		]) {
			const evidence = { ...receipt(reverse), ...patch } as T43Receipt;
			expect(() => book.apply(reverse, context, evidence)).toThrow('Invalid receipt');
			expect(book).toMatchObject({ revision: 1, original: posting().original, reversal: null });
		}
		expect(book.apply(reverse, context, receipt(reverse)).status).toBe('reversed');
	});
});
