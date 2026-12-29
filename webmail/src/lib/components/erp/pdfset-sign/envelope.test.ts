import { describe, expect, it } from 'vitest';
import { validateEnvelope, type SignEnvelope } from './envelope';
import { company, envelope, first, proof, second, third } from './fixtures';
import { signerState } from './signers.fixture.svelte.js';

const { pdf } = envelope;
const unsigned = { ...pdf, signed: false, admission: 'SafeEditable', outerEnvelope: null } as const;
const pending = { ...first, signedAt: null };
const done = { ...second, signedAt: '2026-12-28T00:15:42.100Z' };

describe('PdfSet signing order', () => {
	it('accepts an unsigned start, a signed prefix and a completed envelope without mutating inputs', () => {
		const initial = { ...envelope, pdf: unsigned, signers: [pending, second] };
		expect(validateEnvelope(company, initial)).toMatchObject({
			state: 'pending', signedCount: 0, preserved: false
		});
		const before = JSON.stringify(envelope);
		const result = validateEnvelope(company, envelope);
		expect(result).toEqual({
			state: 'pending', signedCount: 1, preserved: true, documentName: envelope.documentName,
			steps: envelope.signers.map(({ order, name, signedAt }) => ({ order, name, signedAt }))
		});
		expect(JSON.stringify(envelope)).toBe(before);
		expect(validateEnvelope(company, { ...envelope, signers: [first, done] }))
			.toMatchObject({ state: 'complete', signedCount: 2, preserved: true });
	});

	it('preserves a zero-width non-joiner within a nonblank signer name', () => {
		const name = 'علی\u200cرضا';
		expect(validateEnvelope(company, { ...envelope, signers: [first, { ...second, name }] }))
			.toMatchObject({ state: 'pending', steps: [{ name: first.name }, { name }] });
	});

	const broken: Record<string, SignEnvelope['signers']> = {
		empty: [],
		'zero based': [{ ...first, order: 0 }],
		'out of order': [second, first],
		gap: [first, third],
		'duplicate position': [first, { ...second, order: 1 }],
		'duplicate signer': [first, { ...second, signerId: first.signerId }],
		'blank signer': [{ ...first, signerId: ' ' }],
		'invisible signer ID': [{ ...first, signerId: '\u200b' }],
		'invisible next signer name': [first, { ...second, name: '\u200b \u200d' }],
		'next signer named only with Braille blanks': [first, { ...second, name: '\u2800\u2800' }],
		'signer ID made of interlinear annotation controls': [{ ...first, signerId: '\ufff9\ufffa\ufffb' }],
		'skipped signer': [pending, done],
		'non-UTC time': [{ ...first, signedAt: '2026-12-28T00:15:42' }],
		'year zero in an HTML time value': [{ ...first, signedAt: '0000-01-01T00:00:00Z' }],
		'impossible date': [{ ...first, signedAt: '2026-02-30T00:00:00Z' }],
		'decreasing time': [first, { ...done, signedAt: '2026-12-27T23:59:59Z' }]
	};
	it.each(Object.entries(broken))('refuses %s', (_, signers) => {
		expect(validateEnvelope(company, { ...envelope, signers })).toEqual({ state: 'invalidOrder' });
	});

	it('rejects a duplicate signer even when the iterator yields only the signed prefix', () => {
		const signers = [first, { ...second, signerId: first.signerId }];
		Object.defineProperty(signers, Symbol.iterator, { value: () => [first].values() });
		expect(validateEnvelope(company, { ...envelope, signers })).toStrictEqual({ state: 'invalidOrder' });
	});

	it('rejects a reported length that hides a pending signer behind a signed prefix', () => {
		const signers = new Proxy([first, second], {
			get(target, key) {
				return key === 'length' ? 1 : Reflect.get(target, key);
			}
		});
		expect(validateEnvelope(company, { ...envelope, signers })).toStrictEqual({ state: 'invalidOrder' });
	});

	it.each(['pop', 'splice', 'length'] as const)('accepts a Svelte signer array shrunk by %s', method => {
		const signers = signerState();
		if (method === 'pop') signers.pop();
		else if (method === 'splice') signers.splice(2);
		else signers.length = 2;

		expect(validateEnvelope(company, { ...envelope, signers })).toMatchObject({
			state: 'pending', signedCount: 1, preserved: true,
			steps: [{ name: first.name }, { name: second.name }]
		});
	});

	it('rejects a pending position beyond the length even when its descriptor agrees', () => {
		const signers = new Proxy([first, second], {
			get(target, key) {
				return key === 'length' ? 1 : Reflect.get(target, key);
			},
			getOwnPropertyDescriptor(target, key) {
				const field = Reflect.getOwnPropertyDescriptor(target, key);
				return key === 'length' ? { ...field, value: 1 } : field;
			}
		});
		expect(validateEnvelope(company, { ...envelope, signers })).toStrictEqual({ state: 'invalidOrder' });
		const truncated = new Proxy(signers, { ownKeys: () => ['0', 'length'] });
		expect(validateEnvelope(company, { ...envelope, signers: truncated })).toStrictEqual({ state: 'invalidOrder' });
		const masked = new Proxy(truncated, {
			getOwnPropertyDescriptor(target, key) {
				return key === '1' ? undefined : Reflect.getOwnPropertyDescriptor(target, key);
			}
		});
		expect(validateEnvelope(company, { ...envelope, signers: masked })).toStrictEqual({ state: 'invalidOrder' });
		const hidden = new Proxy(masked, {
			has: (target, key) => key !== '1' && Reflect.has(target, key)
		});
		expect(hidden[1]).toBe(second);
		expect(validateEnvelope(company, { ...envelope, signers: hidden })).toStrictEqual({ state: 'invalidOrder' });
	});

	it('rejects a signed replacement for a stored pending signer or timestamp', () => {
		const signers = new Proxy([first, second], {
			get(target, key) {
				return key === '1' ? done : Reflect.get(target, key);
			}
		});
		const substituted = new Proxy(second, {
			get(target, key) {
				return key === 'signedAt' ? done.signedAt : Reflect.get(target, key);
			}
		});
		for (const chain of [signers, [first, substituted]]) {
			expect(validateEnvelope(company, { ...envelope, signers: chain })).toStrictEqual({ state: 'invalidOrder' });
		}
	});

	it('rejects an inherited signature in a missing position', () => {
		const signers = [first];
		signers.length = 2;
		Object.setPrototypeOf(signers, [first, done]);
		expect(validateEnvelope(company, { ...envelope, signers })).toStrictEqual({ state: 'invalidOrder' });
	});

	it('rejects a missing position even when a proxy reports the inherited signature as its own', () => {
		const inherited = [first, done];
		const sparse = [first];
		sparse.length = 2;
		Object.setPrototypeOf(sparse, inherited);
		const signers = new Proxy(sparse, {
			getOwnPropertyDescriptor(target, key) {
				return Reflect.getOwnPropertyDescriptor(target, key) ?? Reflect.getOwnPropertyDescriptor(inherited, key);
			}
		});
		expect(validateEnvelope(company, { ...envelope, signers })).toStrictEqual({ state: 'invalidOrder' });
	});

	it('rejects computed signer positions without reading them', () => {
		const signers = [first, second];
		Object.defineProperty(signers, 1, {
			get(): never { throw new Error('Signer position accessed'); }
		});
		expect(validateEnvelope(company, { ...envelope, signers })).toStrictEqual({ state: 'invalidOrder' });
	});
});

describe('read-only signed version', () => {
	it('uses the validated signed flag for the preservation notice without reading it again', () => {
		let reads = 0;
		const version = new Proxy(pdf, {
			get(target, key) {
				if (key === 'signed' && ++reads > 1) return false;
				return Reflect.get(target, key);
			}
		});
		expect(validateEnvelope(company, { ...envelope, pdf: version }))
			.toMatchObject({ state: 'pending', signedCount: 1, preserved: true });
		expect(reads).toBe(1);
	});

	const invalid: Record<string, Partial<SignEnvelope['pdf']>> = {
		'unsigned after signing': unsigned,
		'editable after signing': { admission: 'SafeEditable' },
		'missing outer envelope': { outerEnvelope: null },
		'unencrypted copy': { outerEnvelope: { ...proof, encrypted: false } },
		'proof for another version': { outerEnvelope: { ...proof, pdfVersionId: 'old' } },
		'changed bytes of the same length': { outerEnvelope: { ...proof, restoredSha256: 'b'.repeat(64) } },
		'truncated copy': { outerEnvelope: { ...proof, restoredByteLength: 8191 } },
		'matching invalid hashes': { sha256: 'x', outerEnvelope: { ...proof, restoredSha256: 'x' } },
		'empty PDF': { byteLength: 0, outerEnvelope: { ...proof, restoredByteLength: 0 } }
	};
	it.each(Object.entries(invalid))('withholds the preview for %s', (_, change) => {
		expect(validateEnvelope(company, { ...envelope, pdf: { ...pdf, ...change } }))
			.toEqual({ state: 'unverified' });
	});
});

describe('CompanyTx and linked access', () => {
	const denied = { state: 'unavailable' };
	it('rejects inherited authorization or a linked PDF reported as an own data field', () => {
		function inheritedField<T extends object>(record: T, key: keyof T & string) {
			const target = { ...record };
			Reflect.deleteProperty(target, key);
			Object.setPrototypeOf(target, record);
			return new Proxy(target, {
				getOwnPropertyDescriptor(object, property) {
					return Reflect.getOwnPropertyDescriptor(object, property) ?? Reflect.getOwnPropertyDescriptor(record, property);
				}
			});
		}

		expect(validateEnvelope(inheritedField(company, 'authorized'), envelope)).toStrictEqual(denied);
		expect(validateEnvelope(company, inheritedField(envelope, 'pdf'))).toStrictEqual(denied);
		expect(validateEnvelope(company, { ...envelope, pdf: inheritedField(pdf, 'authorized') })).toStrictEqual(denied);
	});

	it.each(['tenantId', 'companyId', 'envelopeId', 'pdfVersionId', 'accessRevision'] as const)(
		'requires a current and nonempty %s', key => {
			expect(validateEnvelope({ ...company, [key]: 'other' }, envelope)).toEqual(denied);
			expect(validateEnvelope(company, { ...envelope, [key]: 'other' })).toEqual(denied);
			expect(validateEnvelope(company, { ...envelope, pdf: { ...pdf, [key]: 'other' } })).toEqual(denied);
			const blank = { ...envelope, [key]: '', pdf: { ...pdf, [key]: '' } };
			expect(validateEnvelope({ ...company, [key]: '' }, blank)).toEqual(denied);
		}
	);

	it('withholds an invisible document name or a control-only revision even when all revisions match', () => {
		expect(validateEnvelope(company, { ...envelope, documentName: '\u200b' })).toStrictEqual(denied);
		expect(validateEnvelope(company, { ...envelope, documentName: '\u2800' })).toStrictEqual(denied);
		const accessRevision = '\u0085';
		expect(validateEnvelope({ ...company, accessRevision }, {
			...envelope, accessRevision, pdf: { ...pdf, accessRevision }
		})).toStrictEqual(denied);
	});

	it('returns the same opaque result for absent, denied and revoked records', () => {
		expect(validateEnvelope(null, envelope)).toEqual(denied);
		expect(validateEnvelope(company, undefined)).toEqual(denied);
		expect(validateEnvelope({ ...company, authorized: false }, envelope)).toEqual(denied);
		expect(validateEnvelope(company, { ...envelope, pdf: { ...pdf, authorized: false } })).toEqual(denied);
		expect(validateEnvelope(company, { ...envelope, pdf: { ...pdf, admission: 'Rejected' } })).toEqual(denied);
		expect(validateEnvelope(company, { ...envelope, revoked: true, signers: [] })).toEqual(denied);
	});

	it('does not consult protected data after revocation or accept computed grants', () => {
		const revoked = {
			...envelope, revoked: true,
			get signers(): never { throw new Error('Signer data accessed'); }
		};
		expect(validateEnvelope(company, revoked)).toEqual(denied);
		const computed = { ...company, get authorized(): never { throw new Error('Grant accessed'); } };
		expect(validateEnvelope(computed, envelope)).toEqual(denied);
	});

	it('withholds the preview when a read contradicts the stored grant or company', () => {
		const unauthorized = new Proxy({ ...company, authorized: false }, {
			get(target, key) {
				return key === 'authorized' ? true : Reflect.get(target, key);
			}
		});
		const foreign = new Proxy({ ...pdf, companyId: 'other' }, {
			get(target, key) {
				return key === 'companyId' ? company.companyId : Reflect.get(target, key);
			}
		});
		expect(validateEnvelope(unauthorized, envelope)).toStrictEqual(denied);
		expect(validateEnvelope(company, { ...envelope, pdf: foreign })).toStrictEqual(denied);
	});
});
