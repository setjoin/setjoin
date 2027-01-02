import { describe, expect, it } from 'vitest';
import { validateErpShell, type ErpModule, type ErpRole, type ErpShellSnapshot } from './shellGate';

const scope = { tenantId: 'tenant-a', companyId: 'north', subjectId: 'member' };
const sales = { ...scope, role: 'sales', active: true };
const snapshot = {
	enabled: true,
	asOf: '2026-04-01T00:05:00Z',
	session: { ...scope, guest: false, companyName: 'North' },
	bindings: [sales]
} satisfies ErpShellSnapshot;

describe('ERP shell visibility', () => {
	it('requires an explicit effective capability, even with an active role', () => {
		expect(validateErpShell(null)).toEqual({ state: 'off' });
		expect(validateErpShell({ __proto__: snapshot })).toEqual({ state: 'off' });
		for (const enabled of [undefined, false, 1, 'true', {}]) {
			expect(validateErpShell({ ...snapshot, enabled })).toEqual({ state: 'off' });
		}
	});

	it('fails closed without a complete, non-guest session and binding list', () => {
		for (const patch of [
			{ guest: true }, { guest: undefined }, { tenantId: '' }, { subjectId: null },
			{ companyId: ' north' }, { companyName: '   ' }
		]) {
			const session = { ...snapshot.session, ...patch };
			expect(validateErpShell({ ...snapshot, session })).toEqual({ state: 'unavailable' });
		}
		expect(validateErpShell({ ...snapshot, session: null })).toEqual({ state: 'unavailable' });
		expect(validateErpShell({ ...snapshot, bindings: sales })).toEqual({ state: 'unavailable' });
	});

	it('rejects local, malformed and normalized calendar dates', () => {
		for (const asOf of ['2026-04-01T00:05:00', '2026-02-29T00:05:00Z', 'invalid', null]) {
			expect(validateErpShell({ ...snapshot, asOf })).toEqual({ state: 'unavailable' });
		}
	});

	it('rejects an invalid asOf made valid only during its read', () => {
		const input = {
			...snapshot,
			asOf: 'invalid',
			get session() {
				this.asOf = snapshot.asOf;
				return snapshot.session;
			},
			bindings: [{
				...sales,
				get active(): boolean {
					input.asOf = 'invalid';
					return true;
				}
			}]
		};
		expect(validateErpShell(input)).toStrictEqual({ state: 'unavailable' });
	});

	it('never borrows access from another tenant, company or subject', () => {
		const bindings = [
			{ __proto__: sales },
			{ ...sales, tenantId: 'tenant-b' },
			{ ...sales, companyId: 'south' },
			{ ...sales, subjectId: 'other' },
			{ ...sales, active: false },
			{ ...sales, active: 'true' },
			{ ...sales, role: 'admin' },
			{ ...sales, role: '__proto__' },
			null
		];
		expect(validateErpShell({ ...snapshot, bindings })).toEqual({ state: 'denied' });
		expect(validateErpShell({ ...snapshot, bindings: [] })).toEqual({ state: 'denied' });
	});

	it('uses the validated company for every binding even if the session getter changes', () => {
		let reads = 0;
		const session = {
			...snapshot.session,
			get companyId() { return reads++ < 2 ? 'north' : 'south'; }
		};
		const bindings = [sales, { ...sales, companyId: 'south', role: 'cfo' }];
		expect(validateErpShell({ ...snapshot, session, bindings })).toStrictEqual({
			state: 'ready', companyName: 'North', asOf: snapshot.asOf, modules: ['crm', 'sales']
		});
	});

	it('rejects a temporary company switch restored by the next getter in the same record', () => {
		function switching(record: typeof snapshot.session | typeof sales, temporary: string) {
			return {
				...record,
				get tenantId() {
					this.companyId = temporary;
					return scope.tenantId;
				},
				get subjectId() {
					this.companyId = record.companyId;
					return scope.subjectId;
				}
			};
		}
		const south = { ...sales, companyId: 'south', role: 'cfo' };
		const session = switching(snapshot.session, 'south');
		expect(validateErpShell({ ...snapshot, session, bindings: [south] })).toStrictEqual({ state: 'unavailable' });
		const bindings = [switching(south, 'north')];
		expect(validateErpShell({ ...snapshot, bindings })).toStrictEqual({ state: 'unavailable' });
	});

	it('never falls back to an inherited company ID removed by an earlier getter', () => {
		const session = {
			__proto__: { companyId: 'north' }, ...snapshot.session, companyId: 'south',
			get guest() {
				Reflect.deleteProperty(this, 'companyId');
				return false;
			}
		};
		expect(validateErpShell({ ...snapshot, session })).toStrictEqual({ state: 'unavailable' });

		const binding = {
			__proto__: { companyId: 'north' }, ...sales, companyId: 'south',
			get tenantId() {
				Reflect.deleteProperty(this, 'companyId');
				return scope.tenantId;
			}
		};
		expect(validateErpShell({ ...snapshot, bindings: [binding] })).toStrictEqual({ state: 'denied' });
	});

	it('withholds an earlier grant when a matching binding cannot be read', () => {
		const unreadable = {
			...sales,
			get active(): boolean { throw new Error('Binding unavailable'); }
		};
		expect(validateErpShell({ ...snapshot, bindings: [sales, unreadable] }))
			.toStrictEqual({ state: 'unavailable' });
	});

	it('withholds a grant if a later getter restores the company ID of a skipped revocation', () => {
		const revoked = {
			...sales, active: false,
			get tenantId() {
				Reflect.deleteProperty(this, 'companyId');
				return scope.tenantId;
			}
		};
		const grant = {
			...sales,
			get active() {
				revoked.companyId = scope.companyId;
				return true;
			}
		};
		expect(validateErpShell({ ...snapshot, bindings: [revoked, grant] })).toStrictEqual({ state: 'unavailable' });
	});

	it('ignores an inherited grant at a missing binding index', () => {
		const bindings = new Array<unknown>(1);
		Object.setPrototypeOf(bindings, [sales]);
		expect(validateErpShell({ ...snapshot, bindings })).toStrictEqual({ state: 'denied' });
	});

	it('denies a role with conflicting activity in either order', () => {
		const revoked = { ...sales, active: false };
		for (const bindings of [[sales, revoked], [revoked, sales]]) {
			expect(validateErpShell({ ...snapshot, bindings })).toStrictEqual({ state: 'denied' });
		}
	});

	it('rejects a proxy that reports a revoked binding as active', () => {
		const revoked = new Proxy({ ...sales, active: false }, {
			get(target, key, receiver) {
				return key === 'active' ? true : Reflect.get(target, key, receiver);
			}
		});
		expect(validateErpShell({ ...snapshot, bindings: [sales, revoked] }))
			.toStrictEqual({ state: 'unavailable' });
	});

	it('rejects a proxy that substitutes a member session for a guest', () => {
		const guest = { ...snapshot, session: { ...snapshot.session, guest: true } };
		const input = new Proxy(guest, {
			get(target, key, receiver) {
				return key === 'session' ? snapshot.session : Reflect.get(target, key, receiver);
			}
		});
		expect(validateErpShell(input)).toStrictEqual({ state: 'unavailable' });
	});

	it('rejects a proxy that hides a revocation by substituting the list or a single row', () => {
		const bindings = [sales, { ...sales, active: false }];
		const input = new Proxy({ ...snapshot, bindings }, {
			get(target, key, receiver) {
				return key === 'bindings' ? snapshot.bindings : Reflect.get(target, key, receiver);
			}
		});
		const rows = new Proxy(bindings, {
			get(target, key, receiver) {
				return key === '1' ? sales : Reflect.get(target, key, receiver);
			}
		});
		expect(validateErpShell(input)).toStrictEqual({ state: 'unavailable' });
		expect(validateErpShell({ ...snapshot, bindings: rows })).toStrictEqual({ state: 'unavailable' });
	});

	it('rejects a proxy that underreports the binding length to hide a revocation', () => {
		for (const index of [1, 2]) {
			const rows = [sales];
			rows[index] = { ...sales, active: false };
			const bindings = new Proxy(rows, {
				get(target, key, receiver) {
					return key === 'length' ? 1 : Reflect.get(target, key, receiver);
				}
			});
			expect(validateErpShell({ ...snapshot, bindings })).toStrictEqual({ state: 'unavailable' });
		}
	});

	it('withholds a grant if reading it deletes a later revocation', () => {
		const bindings = [
			{
				...sales,
				get active(): boolean {
					Reflect.deleteProperty(bindings, 1);
					return true;
				}
			},
			{ ...sales, active: false }
		];
		expect(validateErpShell({ ...snapshot, bindings })).toStrictEqual({ state: 'unavailable' });
	});

	it('rejects a grant that overwrites a later revocation without changing the keys', () => {
		const bindings = [
			{
				...sales,
				get active(): boolean {
					bindings[1] = sales;
					return true;
				}
			},
			{ ...sales, active: false }
		];
		expect(validateErpShell({ ...snapshot, bindings })).toStrictEqual({ state: 'unavailable' });
	});

	it('rejects a getter that changes a revocation before binding capture', () => {
		for (const field of ['enabled', 'session', 'guest', 'bindings']) {
			const revoked = { ...sales, active: false };
			const session = { ...snapshot.session };
			const input = { ...snapshot, session, bindings: [sales, revoked] };
			const owner = field === 'guest' ? session : input;
			const original: unknown = Reflect.get(owner, field);
			Object.defineProperty(owner, field, {
				get() {
					revoked.active = true;
					return original;
				}
			});
			expect(validateErpShell(input)).toStrictEqual({ state: 'unavailable' });
			expect(revoked.active).toBe(false);
		}
	});

	it('rejects a session getter that turns a revocation into a grant', () => {
		const revoked = { ...sales, active: false };
		const session = {
			...snapshot.session,
			get companyName() {
				revoked.active = true;
				return snapshot.session.companyName;
			}
		};
		expect(validateErpShell({ ...snapshot, session, bindings: [sales, revoked] }))
			.toStrictEqual({ state: 'unavailable' });
	});

	it('rejects in-place edits that turn a later revocation into a grant', () => {
		for (const restore of [false, true]) {
			const revoked = { ...sales, active: false };
			const grant = {
				...sales,
				get active() {
					revoked.active = true;
					return true;
				}
			};
			const bindings = [grant, revoked];
			if (restore) bindings.push({
				...sales,
				get active() {
					revoked.active = false;
					return true;
				}
			});
			expect(validateErpShell({ ...snapshot, bindings })).toStrictEqual({ state: 'unavailable' });
		}
	});

	it('withholds a preview if a binding changes the company of an earlier grant or session', () => {
		for (const target of ['grant', 'session']) {
			const session = { ...snapshot.session };
			const grant = { ...sales };
			const binding = {
				...sales, role: 'buyer',
				get active() {
					(target === 'grant' ? grant : session).companyId = 'south';
					return false;
				}
			};
			expect(validateErpShell({ ...snapshot, session, bindings: [grant, binding] }))
				.toStrictEqual({ state: 'unavailable' });
		}
	});

	it('rejects a grant that replaces the snapshot binding list during validation', () => {
		const input = { ...snapshot, bindings: [{
			...sales,
			get active(): boolean {
				input.bindings = [];
				return true;
			}
		}] };
		expect(validateErpShell(input)).toStrictEqual({ state: 'unavailable' });
	});

	it('withholds stale access when a snapshot getter replaces itself during its first read', () => {
		for (const [field, replacement] of [
			['enabled', false],
			['session', { ...snapshot.session, guest: true }],
			['bindings', []]
		] as const) {
			const input = { ...snapshot };
			Object.defineProperty(input, field, {
				get() {
					Object.defineProperty(input, field, { value: replacement });
					return snapshot[field];
				}
			});
			expect(validateErpShell(input)).toStrictEqual({ state: 'unavailable' });
		}
	});

	it('rejects a reversal that would read the same grant twice and skip its revocation', () => {
		const bindings = [
			{
				...sales,
				get active(): boolean {
					bindings.reverse();
					return true;
				}
			},
			{ ...sales, active: false }
		];
		expect(validateErpShell({ ...snapshot, bindings })).toStrictEqual({ state: 'unavailable' });
	});

	it('rejects an index getter that overwrites a revocation during capture', () => {
		const bindings = [sales, { ...sales, active: false }];
		Object.defineProperty(bindings, 0, {
			get() {
				bindings[1] = sales;
				return sales;
			}
		});
		expect(validateErpShell({ ...snapshot, bindings })).toStrictEqual({ state: 'unavailable' });
	});

	it('rejects a grant appended while reading an inactive binding', () => {
		const bindings = [{
			...sales,
			get active(): boolean {
				bindings.push({ ...sales, role: 'cfo' });
				return false;
			}
		}];
		expect(validateErpShell({ ...snapshot, bindings })).toStrictEqual({ state: 'unavailable' });
	});

	it('withholds a grant if a revocation fills an initially empty slot', () => {
		const bindings = new Array<unknown>(2);
		bindings[0] = {
			...sales,
			get active() {
				bindings[1] = { ...sales, active: false };
				return true;
			}
		};
		expect(validateErpShell({ ...snapshot, bindings })).toStrictEqual({ state: 'unavailable' });
	});

	it('checks revocation against the same role it records even if the role getter changes', () => {
		let reads = 0;
		const grant = {
			...sales,
			get role() { return reads++ < 2 ? 'sales' : 'unknown'; }
		};
		const bindings = [{ ...sales, active: false }, grant];
		expect(validateErpShell({ ...snapshot, bindings })).toStrictEqual({ state: 'denied' });
	});

	it('requires explicit activity on every matching binding for the same role', () => {
		const incomplete = { ...scope, role: 'sales' };
		const buyer = { ...sales, role: 'buyer' };
		for (const binding of [incomplete, { __proto__: { active: true }, ...incomplete }]) {
			for (const bindings of [[sales, binding, buyer], [binding, sales, buyer]]) {
				expect(validateErpShell({ ...snapshot, bindings })).toStrictEqual({
					state: 'ready', companyName: 'North', asOf: snapshot.asOf, modules: ['purchasing']
				});
			}
		}
	});

	it('ignores revocations for the same role outside the exact session scope', () => {
		const revoked = { ...sales, active: false };
		const bindings = [
			{ ...revoked, tenantId: 'tenant-b' },
			{ ...revoked, companyId: 'south' },
			{ ...revoked, subjectId: 'other' },
			sales
		];
		expect(validateErpShell({ ...snapshot, bindings })).toStrictEqual({
			state: 'ready', companyName: 'North', asOf: snapshot.asOf, modules: ['crm', 'sales']
		});
	});

	it('combines roles once in navigation order without returning identity fields', () => {
		const bindings = Object.freeze([
			sales, { ...sales, role: 'accountant' }, sales, { ...sales, role: 'cfo' },
			{ ...sales, role: 'group-consolidation', companyId: 'south' }
		]);
		const input = Object.freeze({ ...snapshot, bindings });
		expect(validateErpShell(input)).toEqual({
			state: 'ready', companyName: 'North', asOf: snapshot.asOf,
			modules: ['accounting', 'crm', 'sales', 'reports']
		});
	});

	const roles: Record<ErpRole, readonly ErpModule[]> = {
		accountant: ['accounting', 'reports'],
		cfo: ['accounting', 'reports'],
		sales: ['crm', 'sales'],
		buyer: ['purchasing'],
		warehouse: ['inventory'],
		production: ['manufacturing'],
		hr: ['hr', 'expenses'],
		employee: ['expenses'],
		'group-consolidation': ['consolidation']
	};

	for (const [role, modules] of Object.entries(roles)) {
		it(`limits ${role} to its preview modules`, () => {
			const bindings = [{ ...sales, role }];
			expect(validateErpShell({ ...snapshot, bindings })).toMatchObject({ state: 'ready', modules });
		});
	}
});
