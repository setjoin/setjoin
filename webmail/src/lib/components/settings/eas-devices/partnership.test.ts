import { describe, expect, it } from 'vitest';
import {
	canSubmit, confirmationWord, posture, reconcile, transition, type EasDevice, type State
} from './partnership';

const phone: EasDevice = {
	deviceId: 'Phone-7', enrollmentId: 'enrollment-1', partnership: 'active',
	policyKey: 'current', previouslyActive: true, revoked: false, canWipe: true
};

function first(model: State) {
	const device = model.rows?.[0];
	if (!device) throw new Error('Expected one device');
	return device;
}

function review(model = reconcile([phone])) {
	return transition(model, { type: 'review', device: first(model) });
}

function send() {
	const draft = transition(review(), { type: 'input', value: 'WIPE Phone-7' });
	return transition(draft, { type: 'submit' });
}

describe('ActiveSync partnership evidence', () => {
	it('never takes a wipe target from an inherited slot or lets an iterator hide a duplicate', () => {
		const inherited: EasDevice[] = [];
		inherited.length = 1;
		Object.setPrototypeOf(inherited, [phone]);
		const ambiguous = [phone, { ...phone, revoked: true }];
		Object.defineProperty(ambiguous, Symbol.iterator, { value: () => [phone].values() });

		expect(reconcile(inherited).rows).toBeNull();
		expect(reconcile(ambiguous).rows).toBeNull();
	});

	it('rejects a conflicting enrollment appended while reading the wipe grant', () => {
		const devices: EasDevice[] = [{
			...phone,
			get canWipe() {
				devices.push({ ...phone, revoked: true });
				return true;
			}
		}];

		expect(reconcile(devices).rows).toBeNull();
	});

	it('retires a confirmed draft without invoking a grant getter that revokes the device', () => {
		const draft = transition(review(), { type: 'input', value: 'WIPE Phone-7' });
		const device = {
			...phone,
			get canWipe() {
				this.revoked = true;
				return true;
			}
		};

		const next = reconcile([device], draft, true);
		expect(device.revoked).toBe(false);
		expect(next.rows).toBeNull();
		expect(next.flow.phase).toBe('idle');
		expect(canSubmit(next)).toBe(false);
	});

	it('rejects a slot getter that can replace an earlier wipe target without changing the length', () => {
		const devices = [phone];
		Object.defineProperty(devices, 1, {
			get() {
				devices[0] = { ...phone, canWipe: false };
				return { ...phone, enrollmentId: 'enrollment-2', deviceId: 'Tablet' };
			}
		});

		expect(reconcile(devices).rows).toBeNull();
		expect(devices[0]).toBe(phone);
	});

	it('rejects an inherited wipe grant exposed while reading the device', () => {
		const device = {
			...phone,
			canWipe: false,
			get revoked() {
				Reflect.deleteProperty(this, 'canWipe');
				return false;
			}
		};
		Object.setPrototypeOf(device, { canWipe: true });

		expect(reconcile([device]).rows).toBeNull();
	});

	it('requires an unambiguous snapshot and explicit grants', () => {
		const inherited = { ...phone };
		Reflect.deleteProperty(inherited, 'revoked');
		Object.setPrototypeOf(inherited, phone);
		for (const invalid of [
			null, {}, inherited, { ...phone, enrollmentId: ' ' }, { ...phone, deviceId: 'X\u202e7' },
			{ ...phone, policyKey: 2 }, { ...phone, partnership: 'other' }, { ...phone, canWipe: 1 },
			{ ...phone, revoked: undefined }, { ...phone, get previouslyActive() { throw new Error(); } }
		]) {
			expect(reconcile([invalid as EasDevice]).rows).toBeNull();
		}
		expect(reconcile([phone, { ...phone, enrollmentId: 'another' }]).rows).toBeNull();
		expect(reconcile([phone, { ...phone, deviceId: 'Tablet' }]).rows).toBeNull();
		const denied = reconcile([{ ...phone, canWipe: false }]);
		expect(review(denied)).toBe(denied);
	});

	it('requires an active partnership and a current PolicyKey to report compliance', () => {
		for (const policyKey of ['unknown', 'missing', 'temporary', 'stale', 'current'] as const) {
			const model = reconcile([{ ...phone, policyKey }]);
			expect(posture(model, first(model)).policy).toBe(policyKey === 'current' ? 'compliant' : policyKey);
		}
		for (const partnership of ['quarantined', 'blocked', 'unprovisioned', 'provisionPending'] as const) {
			const model = reconcile([{ ...phone, partnership, previouslyActive: false }]);
			expect(posture(model, first(model)).policy).toBe('inactive');
			expect(review(model).flow.phase).toBe(
				partnership === 'quarantined' || partnership === 'blocked' ? 'confirming' : 'idle'
			);
			expect(review(reconcile([{ ...phone, partnership }])).flow.phase).toBe('confirming');
		}
	});

	it('keeps revocation across an invalid list and a stale active refresh', () => {
		const revoked = { ...phone, revoked: true };
		const invalid = { ...phone, enrollmentId: 'enrollment-2', deviceId: 'Invalid ID' };
		const unreadable = Proxy.revocable(phone, {});
		unreadable.revoke();
		const sparse: EasDevice[] = [];
		sparse[1] = revoked;
		for (const devices of [
			[revoked, invalid], [invalid, revoked], [unreadable.proxy, revoked], [phone, revoked], sparse
		]) {
			const withdrawn = reconcile(devices, review(), true);
			expect(withdrawn.rows).toBeNull();
			expect(withdrawn.flow.phase).toBe('idle');
			const stale = reconcile([phone], withdrawn);
			expect(posture(stale, first(stale))).toMatchObject({ partnership: 'revoked', eligible: false });
			expect(review(stale)).toBe(stale);
			const replacement = reconcile([{ ...phone, enrollmentId: 'replacement' }], stale);
			expect(review(replacement).flow.phase).toBe('confirming');
		}
	});

	it('keeps enrollment denials when a missing policy verdict invalidates the same row', () => {
		for (const [device, expected] of [
			[{ ...phone, revoked: true }, 'revoked'],
			[{ ...phone, partnership: 'wipePending' }, 'uncertain'],
			[{ ...phone, partnership: 'wipeAcknowledged' }, 'uncertain'],
			[{ ...phone, partnership: 'wiped' }, 'uncertain']
		] as const) {
			Reflect.deleteProperty(device, 'policyKey');
			const withdrawn = reconcile([device], review(), true);
			expect(withdrawn.rows).toBeNull();
			expect(withdrawn.flow.phase).toBe('idle');
			const stale = reconcile([phone], withdrawn);
			expect(posture(stale, first(stale))).toMatchObject({ partnership: expected, eligible: false });
			expect(review(stale)).toBe(stale);
		}
	});

	it('blocks a repeat wipe without claiming completion from conflicting rows', () => {
		const wiped = { ...phone, partnership: 'wiped' as const };
		const ambiguous = reconcile([phone, wiped]);
		expect(ambiguous.rows).toBeNull();
		const stale = reconcile([phone], ambiguous);
		expect(posture(stale, first(stale))).toMatchObject({ partnership: 'uncertain', eligible: false });
		expect(review(stale)).toBe(stale);
		const verified = reconcile([wiped], stale);
		expect(posture(verified, first(verified)).partnership).toBe('wiped');
	});

	it('never rolls back a wipe or revocation on renewal, disappearance or stale reads', () => {
		let model = reconcile([phone]);
		for (const partnership of ['wipePending', 'wipeAcknowledged', 'wiped'] as const) {
			model = reconcile([{ ...phone, partnership }], model);
			model = reconcile([phone], reconcile(null, model));
			expect(posture(model, first(model))).toMatchObject({ partnership, policy: 'inactive', eligible: false });
			expect(review(model)).toBe(model);
		}
		model = reconcile([{ ...phone, revoked: true }], model);
		model = reconcile([{ ...phone, partnership: 'wipePending' }], model);
		expect(posture(model, first(model)).partnership).toBe('revoked');
		const replacement = reconcile([{ ...phone, enrollmentId: 'enrollment-2' }], model);
		expect(review(replacement).flow.phase).toBe('confirming');
	});
});

describe('Remote wipe confirmation', () => {
	it('compares the exact target phrase on submission and erases a cancelled draft', () => {
		const draft = review();
		expect(confirmationWord(phone)).toBe('WIPE Phone-7');
		for (const value of ['', 'WIPE', 'WIPE phone-7', 'WIPE Phone-8', 'WIPE Phone-7 ', ' WIPE Phone-7']) {
			const wrong = transition(draft, { type: 'input', value });
			expect(canSubmit(wrong)).toBe(false);
			expect(transition(wrong, { type: 'submit' })).toBe(wrong);
		}
		const valid = transition(draft, { type: 'input', value: 'WIPE Phone-7' });
		expect(canSubmit(valid)).toBe(true);
		const cancelled = transition(valid, { type: 'cancel' });
		expect(cancelled.flow).not.toHaveProperty('typed');
		expect(canSubmit(review(cancelled))).toBe(false);
		expect(canSubmit(reconcile([phone], valid))).toBe(false);
		expect(canSubmit(reconcile([{ ...phone, revoked: true }], valid))).toBe(false);
	});

	it('binds the request to one snapshot and accepts only its own result once', () => {
		const model = reconcile([phone]);
		expect(transition(model, { type: 'review', device: phone })).toBe(model);
		const pending = send();
		expect(pending.flow.phase).toBe('sending');
		expect(transition(pending, { type: 'submit' })).toBe(pending);
		expect(transition(pending, { type: 'cancel' })).toBe(pending);
		expect(transition(pending, { type: 'result', request: send().flow, result: 'rejected' })).toBe(pending);
		const rejected = transition(pending, { type: 'result', request: pending.flow, result: 'rejected' });
		expect(review(rejected).flow).toMatchObject({ phase: 'confirming', typed: '' });
		for (const result of ['accepted', 'uncertain', 'revoked'] as const) {
			const done = transition(pending, { type: 'result', request: pending.flow, result });
			expect(posture(done, first(done))).toMatchObject({ partnership: result, eligible: false });
			expect(transition(done, { type: 'result', request: pending.flow, result: 'rejected' })).toBe(done);
		}
	});

	it('keeps an interrupted request closed until authoritative wipe evidence arrives', () => {
		const pending = send();
		const interrupted = reconcile([phone], pending);
		expect(posture(interrupted, first(interrupted))).toMatchObject({ partnership: 'uncertain', eligible: false });
		expect(transition(interrupted, { type: 'result', request: pending.flow, result: 'accepted' })).toBe(interrupted);
		const verified = reconcile([{ ...phone, partnership: 'wipeAcknowledged' }], interrupted);
		expect(posture(verified, first(verified)).partnership).toBe('wipeAcknowledged');
	});
});
