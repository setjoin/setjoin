import { describe, expect, it } from 'vitest';
import {
	compareErpCardT22, erpCardT22, type T22Comparison, type T22Observation, type T22Side
} from './erpCardT22';

const companyId = 'company-1';
const sellerId = 'seller-1';
const readerId = 'reader-1';

function snapshot(businessKey: string, state: 'draft' | 'sent' | 'sale') {
	const service = { kind: 'service', invoicePolicy: 'order' } as const;
	return {
		businessKey, state, revision: state === 'sale' ? 2 : 1,
		invoiceStatus: state === 'sale' ? 'to invoice' : 'no',
		untaxedCents: 9998, taxCents: 1000, totalCents: 10998,
		lines: [
			{ ...service, lineId: 'L1', serviceId: 'SVC-A', quantity: 2, unitCents: 2499, taxCents: 500 },
			{ ...service, lineId: 'L2', serviceId: 'SVC-B', quantity: 1, unitCents: 5000, taxCents: 500 }
		]
	} satisfies T22Observation['before'];
}

function side(prefix: string) {
	const grant = {
		companyId, role: 'salesperson' as const, revoked: false,
		validFrom: '2024-06-01', expiresOn: '2024-07-01'
	};
	function observe(
		scenario: T22Observation['scenario'], key: string, start: T22Observation['before']['state'],
		outcome: NonNullable<T22Observation['receipt']>['outcome']
	) {
		const commandId = prefix + '-' + scenario;
		const before = snapshot(key, start);
		const after = snapshot(key, outcome === 'confirmed' ? 'sale' : start);
		return {
			scenario, before, after,
			command: {
				commandId, companyId, businessKey: key, expectedRevision: before.revision,
				actorId: scenario === 'no-write' ? readerId : sellerId
			},
			receipt: {
				receiptId: 'receipt-' + commandId, commandId, companyId,
				businessKey: key, revision: after.revision, outcome
			}
		};
	}
	return {
		installation: {
			receiptId: prefix + '-install', entry: 'home(sale)', installedModules: ['base', 'sale'],
			companyIds: [companyId], currency: 'USD', locale: 'en_US', demo: false
		},
		grants: [
			{ ...grant, actorId: sellerId, access: 'write' },
			{ ...grant, actorId: readerId, access: 'read' }
		],
		observations: [
			observe('draft', 'Q-DRAFT', 'draft', 'confirmed'),
			observe('sent', 'Q-SENT', 'sent', 'confirmed'),
			observe('reconfirm', 'Q-DRAFT', 'sale', 'already-confirmed'),
			observe('no-write', 'Q-READ', 'draft', 'forbidden')
		]
	} satisfies T22Side;
}

function fixture() {
	return {
		attempt: 'initial', asOf: '2024-06-15', companyId, sellerId, readerId,
		setjoin: side('left'), odoo: side('right')
	} satisfies T22Comparison;
}

// Exercise malformed runtime data that the TypeScript contract excludes.
function reject(input: unknown, problem: string) {
	expect(compareErpCardT22(input as T22Comparison)).toEqual({ status: 'correct-once', problem });
}

describe('T22 Stage-0 synthetic service quote comparison', () => {
	it('keeps execution on hold after all four outcomes match on both sides', () => {
		const input = fixture();
		input.odoo.observations.reverse();
		input.setjoin.observations[1].after.lines.reverse();
		const result = compareErpCardT22(input);
		expect(result.status).toBe('synthetic-match');
		if (result.status !== 'synthetic-match') throw new Error(result.problem);
		for (const rows of [result.setjoin, result.odoo]) {
			expect(rows.map(({ scenario, outcome }) => [scenario, outcome])).toEqual([
				['draft', 'confirmed'], ['sent', 'confirmed'],
				['reconfirm', 'already-confirmed'], ['no-write', 'forbidden']
			]);
			expect(rows[0].quote).toEqual(snapshot('Q-DRAFT', 'sale'));
			expect(rows[1].quote).toEqual(snapshot('Q-SENT', 'sale'));
			expect(rows[2].quote).toEqual(rows[0].quote);
			expect(rows[2].commandId).not.toBe(rows[0].commandId);
			expect(rows[3].quote).toEqual(snapshot('Q-READ', 'draft'));
		}
		expect(erpCardT22).toEqual({
			enabled: false, g0Status: 'no-go', liveVerification: 'pending', execution: 'hold'
		});
		expect(Object.isFrozen(erpCardT22)).toBe(true);
	});

	it('returns frozen, detached readbacks and leaves caller data mutable and unchanged', () => {
		const input = fixture();
		const result = compareErpCardT22(input);
		if (result.status !== 'synthetic-match') throw new Error(result.problem);
		expect(input).toEqual(fixture());
		expect(Object.isFrozen(result)).toBe(true);
		for (const rows of [result.setjoin, result.odoo]) {
			expect(Object.isFrozen(rows)).toBe(true);
			for (const row of rows) {
				expect(Object.isFrozen(row)).toBe(true);
				expect(Object.isFrozen(row.quote)).toBe(true);
				expect(Object.isFrozen(row.quote.lines)).toBe(true);
				for (const line of row.quote.lines) expect(Object.isFrozen(line)).toBe(true);
			}
		}
		const original = input.setjoin.observations[0];
		original.after.lines[0].quantity = 99;
		original.receipt.receiptId = 'changed';
		input.setjoin.observations.pop();
		expect(result.setjoin[0].quote.lines[0].quantity).toBe(2);
		expect(result.setjoin[0].receiptId).toBe('receipt-left-draft');
	});

	it('requires distinct valid identities and a real calendar day', () => {
		for (const patch of [
			{ companyId: '' }, { sellerId: ' seller' }, { readerId: 'id\n' },
			{ sellerId: readerId }, { asOf: '2024-02-30' }, { asOf: '2024-6-15' }
		]) reject({ ...fixture(), ...patch }, 'scope');
	});

	it('requires two separate home(sale) manifests with one company and no demo data', () => {
		const input = fixture();
		for (const patch of [
			{ entry: 'other' }, { installedModules: ['base'] }, { installedModules: ['sale', 'sale'] },
			{ installedModules: ['sale', ''] }, { companyIds: [companyId, 'other'] },
			{ companyIds: ['other'] }, { currency: 'EUR' }, { locale: 'en_GB' }, { demo: true }
		]) {
			const installation = { ...input.odoo.installation, ...patch };
			reject({ ...input, odoo: { ...input.odoo, installation } }, 'installation');
		}
		reject({ ...input, odoo: null }, 'installation');
		reject({ ...input, odoo: input.setjoin }, 'receipt');
		input.setjoin.installation.receiptId = '';
		reject(input, 'receipt');
	});

	it('rejects missing, contradictory, expired, revoked and out-of-scope grants', () => {
		const input = fixture();
		const [seller, reader] = input.setjoin.grants;
		for (const grants of [
			[seller], [seller, seller], [seller, reader, { ...seller, revoked: true }],
			[seller, { ...reader, access: 'write' }],
			...[{ companyId: 'other' }, { actorId: 'other' }, { role: 'owner' }, { access: 'read' },
				{ access: 'unknown' }, { revoked: true }, { expiresOn: input.asOf },
				{ expiresOn: '2024-06-14' }, { validFrom: '2024-06-16' }, { validFrom: '2024-04-31' }
			].map((patch) => [{ ...seller, ...patch }, reader])
		]) reject({ ...input, setjoin: { ...input.setjoin, grants } }, 'grant');
	});

	it('requires each scenario exactly once', () => {
		const input = fixture();
		const rows = input.odoo.observations;
		for (const observations of [
			rows.slice(1), [...rows, rows[0]], [rows[1], ...rows.slice(1)],
			[{ ...rows[0], scenario: 'unknown' }, ...rows.slice(1)]
		]) reject({ ...input, odoo: { ...input.odoo, observations } }, 'scenarios');
	});

	it('requires a fresh, scoped command against the actual revision', () => {
		const input = fixture();
		const [draft, sent, repeat, denied] = input.setjoin.observations;
		for (const patch of [
			{ commandId: 'bad id' }, { actorId: readerId }, { companyId: 'other' },
			{ businessKey: 'Q-SENT' }, { expectedRevision: 1 }, { expectedRevision: NaN }
		]) {
			const command = { ...repeat.command, ...patch };
			const observations = [draft, sent, { ...repeat, command }, denied];
			reject({ ...input, setjoin: { ...input.setjoin, observations } }, 'command');
		}
		repeat.command.commandId = draft.command.commandId;
		repeat.receipt.commandId = draft.command.commandId;
		reject(input, 'command');
	});

	it('binds unique receipts to the command, company, quote, outcome and final revision', () => {
		const input = fixture();
		const [draft, sent, repeat, denied] = input.odoo.observations;
		for (const receipt of [
			null, { ...draft.receipt, receiptId: '' }, { ...draft.receipt, commandId: sent.command.commandId },
			{ ...draft.receipt, companyId: 'other' }, { ...draft.receipt, businessKey: 'Q-SENT' },
			{ ...draft.receipt, revision: 1 }, { ...draft.receipt, outcome: 'unknown' },
			{ ...draft.receipt, receiptId: input.setjoin.observations[0].receipt.receiptId }
		]) {
			const observations = [{ ...draft, receipt }, sent, repeat, denied];
			reject({ ...input, odoo: { ...input.odoo, observations } }, 'receipt');
		}
		for (const row of [repeat, denied]) {
			const outcome = row.receipt.outcome;
			row.receipt.outcome = 'confirmed';
			reject(input, 'receipt');
			row.receipt.outcome = outcome;
			row.after.revision++;
			reject(input, 'quote');
			row.after.revision--;
		}
	});

	it('checks pre-state, invoice status and exact amounts even when both sides agree', () => {
		for (const patch of [
			{ state: 'draft' }, { state: 'unknown' }, { invoiceStatus: 'invoiced' },
			{ businessKey: 'Q-SENT' }, { revision: Infinity }, { untaxedCents: 9999 },
			{ taxCents: 999 }, { totalCents: 10999 }, { totalCents: NaN }
		]) {
			const input = fixture();
			for (const endpoint of [input.setjoin, input.odoo]) {
				Object.assign(endpoint.observations[0].after, patch);
			}
			reject(input, 'quote');
		}
		const input = fixture();
		input.odoo.observations[1].before.state = 'draft';
		reject(input, 'quote');
	});

	it('rejects missing, duplicate, substituted and non-service lines despite matching totals', () => {
		const input = fixture();
		const [first, second] = input.setjoin.observations[0].after.lines;
		for (const lines of [
			[first], [first, first], [first, second, first],
			...[{ kind: 'stock' }, { invoicePolicy: 'delivery' }, { serviceId: 'SVC-C' },
				{ lineId: 'L2' }, { quantity: NaN }, { unitCents: Infinity }, { taxCents: 499 }
			].map((patch) => [{ ...first, ...patch }, second])
		]) {
			const candidate = fixture();
			Object.assign(candidate.setjoin.observations[0].after, { lines });
			reject(candidate, 'quote');
		}
	});

	it('pauses after a failed correction or unknown attempt', () => {
		const input = fixture();
		input.odoo.observations.pop();
		reject(input, 'scenarios');
		const result = compareErpCardT22({ ...input, attempt: 'correction' });
		expect(result).toEqual({ status: 'pause', problem: 'scenarios' });
		expect(Object.isFrozen(result)).toBe(true);
		expect(compareErpCardT22({ ...fixture(), attempt: 'retry' } as unknown as T22Comparison))
			.toEqual({ status: 'pause', problem: 'scope' });
	});
});
