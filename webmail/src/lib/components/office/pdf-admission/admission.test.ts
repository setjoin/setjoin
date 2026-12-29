import { describe, expect, it } from 'vitest';
import { pdfAdmissionState, type PdfAdmissionVersion } from './admission';

const copySha256 = 'a'.repeat(64);
const audit = { passed: true, fauxRedactionCount: 0, recoverableTextCount: 0, copySha256 };
const burn = { method: 'true_burn', audit } as const;
const version: PdfAdmissionVersion = {
	authorized: true, admission: 'SafeEditable', signed: false, copySha256, redaction: burn
};
const outerEnvelope = { encrypted: true, signatureBytesPreserved: true };

describe('PdfSet P01 admission', () => {
	it('withholds all evidence on rejection, missing authority or contradictory signing facts', () => {
		for (const input of [
			undefined, null,
			{ ...version, admission: 'Rejected', signed: true, outerEnvelope },
			{ ...version, authorized: false, signed: true, outerEnvelope },
			{ ...version, outerEnvelope }
		] as const) {
			expect(pdfAdmissionState(input)).toEqual({
				admission: 'Rejected', redaction: 'none', envelope: null, copyGatePassed: false
			});
		}
	});

	it('rejects unknown or ill-typed admission facts without coercion', () => {
		for (const [key, value] of [
			['admission', 'Editable'], ['admission', undefined], ['signed', 'false'],
			['signed', undefined], ['authorized', 1]
		] as const) {
			const input = { ...version };
			Reflect.set(input, key, value);
			expect(pdfAdmissionState(input).admission).toBe('Rejected');
		}
	});

	it('uses the supplied denial even when a proxy reports access on property reads', () => {
		const denied = new Proxy({ ...version, authorized: false }, {
			get: (target, key) => key === 'authorized' ? true : Reflect.get(target, key)
		});
		expect(pdfAdmissionState(denied)).toEqual(pdfAdmissionState(null));
		const revoked = Proxy.revocable(version, {});
		revoked.revoke();
		expect(pdfAdmissionState(revoked.proxy)).toEqual(pdfAdmissionState(null));
	});

	it('keeps a passing audit separate from read-only and signed restrictions', () => {
		expect(pdfAdmissionState(version)).toEqual({
			admission: 'SafeEditable', redaction: 'verified_zero_text', envelope: null, copyGatePassed: true
		});
		for (const input of [{ ...version, admission: 'ReadOnly' }, { ...version, signed: true }] as const) {
			expect(pdfAdmissionState(input)).toMatchObject({
				admission: 'ReadOnly', redaction: 'verified_zero_text', copyGatePassed: false
			});
		}
	});

	it('requires a signed version and both envelope proofs', () => {
		const signed = { ...version, signed: true };
		for (const proof of [
			undefined, { ...outerEnvelope, encrypted: false },
			{ ...outerEnvelope, signatureBytesPreserved: false }
		]) {
			expect(pdfAdmissionState({ ...signed, outerEnvelope: proof }).envelope).toBe('unverified');
		}
		expect(pdfAdmissionState({ ...signed, outerEnvelope })).toMatchObject({
			admission: 'ReadOnly', envelope: 'preserved', copyGatePassed: false
		});
	});
});

describe('redacted copy gate', () => {
	it('rejects overlays, failed audits and either nonzero count', () => {
		for (const redaction of [
			{ method: 'overlay', audit },
			{ ...burn, visualOnly: true },
			{ ...burn, audit: { ...audit, passed: false } },
			{ ...burn, audit: { ...audit, fauxRedactionCount: 1 } },
			{ ...burn, audit: { ...audit, recoverableTextCount: 1 } }
		] as const) {
			expect(pdfAdmissionState({ ...version, redaction })).toMatchObject({
				redaction: 'rejected_faux_overlay', copyGatePassed: false
			});
		}
	});

	it('does not let a proxy hide recoverable text from the copy gate', () => {
		const receipt = new Proxy({ ...audit, recoverableTextCount: 1 }, {
			get: (target, key) => key === 'recoverableTextCount' ? 0 : Reflect.get(target, key)
		});
		expect(pdfAdmissionState({ ...version, redaction: { ...burn, audit: receipt } })).toMatchObject({
			redaction: 'rejected_faux_overlay', copyGatePassed: false
		});
	});

	it('requires a complete audit of this exact copy with canonical digests', () => {
		for (const input of [
			{ ...version, redaction: undefined },
			{ ...version, redaction: { method: 'true_burn' } },
			{ ...version, copySha256: undefined },
			{ ...version, copySha256: 'b'.repeat(64) },
			...['', 'a'.repeat(63), 'A'.repeat(64), 'g'.repeat(64)].map(digest => ({
				...version, copySha256: digest, redaction: { ...burn, audit: { ...audit, copySha256: digest } }
			}))
		] as const) {
			const checks = pdfAdmissionState(input);
			expect(checks.redaction).not.toBe('verified_zero_text');
			expect(checks.copyGatePassed).toBe(false);
		}
	});

	it('does not accept inherited counts, computed proof or truthy substitutes', () => {
		const inherited = { ...audit };
		Reflect.deleteProperty(inherited, 'fauxRedactionCount');
		Object.setPrototypeOf(inherited, { fauxRedactionCount: 0 });
		const computed = Object.defineProperty({ ...audit }, 'passed', {
			get() { throw new Error('Audit getter must not run'); }
		});
		const malformed = { ...audit };
		Reflect.set(malformed, 'passed', 'true');
		for (const receipt of [inherited, computed, malformed]) {
			expect(pdfAdmissionState({ ...version, redaction: { ...burn, audit: receipt } }).copyGatePassed).toBe(false);
		}
	});
});
