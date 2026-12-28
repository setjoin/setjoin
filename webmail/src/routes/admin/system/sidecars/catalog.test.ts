import { describe, expect, it } from 'vitest';
import {
	confirmChange, defaults, matchesReceipt, prepareChange, readCatalog, validDigest,
	validDomain, validReason, verifiedChange,
} from './catalog';
import { copy } from './copy';

const core = ['pdfcraft', 'wordcraft', 'gridcraft', 'deckcraft'];
const thirdParty = [
	'photocraft', 'filmcraft', 'lightcraft', 'vectorcraft', 'effectcraft', 'cadcraft',
	'figcraft', 'designcraft', 'soundcraft', 'texturecraft', 'anicraft', 'materialcraft',
	'loopcraft', 'stencilcraft', 'fontcraft',
];
const ids = [...core, ...thirdParty, 'boxcraft'];
const forbiddenDepClasses = [
	'egui', 'eframe', 'winit', 'artcraft-account', 'suite-account', 'cloud', 'http-server',
];
const digest = 'sha256:' + '0123456789abcdef'.repeat(4);
const other = 'sha256:' + 'b'.repeat(64);
const receipt = { state: 'enabled', digest, revision: 1 };
const active = { ...receipt, qualification_status: 'qualified' };

function rows(patch: Record<string, unknown> = {}, target = 'pdfcraft') {
	return ids.map(app => ({
		app_id: app,
		repo: 'storytold/' + app,
		license: 'MIT OR Apache-2.0',
		tier: core.includes(app) ? 'core_office_engine'
			: thirdParty.includes(app) ? 'third_party_sidecar' : 'operator_desktop_only',
		server_eligible: app !== 'boxcraft',
		forbidden_dep_classes: [...forbiddenDepClasses],
		qualification_status: 'unqualified',
		state: 'disabled',
		digest: null,
		revision: 0,
		...(app === target ? patch : {}),
	}));
}

function required<T>(value: T | null): T {
	if (value === null) throw new Error('Expected a valid fixture');
	return value;
}

describe('sidecar catalog admission', () => {
	it('projects the exact 20 apps with no active settings or implied approval', () => {
		expect(defaults.map(app => app.id)).toEqual(ids);
		expect(defaults.filter(app => app.tier === 'CoreOfficeEngine').map(app => app.id)).toEqual(core);
		expect(defaults.filter(app => app.tier === 'ThirdPartySidecar').map(app => app.id)).toEqual(thirdParty);
		for (const app of defaults) {
			expect(app).toMatchObject({ state: 'disabled', digest: null, qualified: false, revision: 0 });
		}
		expect(readCatalog('7', rows())).toStrictEqual({ domain: '7', apps: defaults, forbiddenDepClasses });
		expect(prepareChange(null, 'pdfcraft', digest, '')).toBeNull();
	});

	it('requires the exact ordered forbidden dependency classes on every app', () => {
		const missing = rows();
		Reflect.deleteProperty(missing[0], 'forbidden_dep_classes');
		expect(readCatalog('7', missing)).toBeNull();

		const rest = forbiddenDepClasses.slice(1);
		for (const classes of [
			null, forbiddenDepClasses.join(','), [], rest, [...forbiddenDepClasses, 'extra'],
			[...forbiddenDepClasses].reverse(), ['eframe', ...rest], ['unexpected', ...rest],
			['', ...rest], ['egui ', ...rest], [42, ...rest], [['egui'], ...rest],
		]) {
			expect(readCatalog('7', rows({ forbidden_dep_classes: classes }, 'boxcraft'))).toBeNull();
		}
	});

	it.each([
		'MIT', 'Apache-2.0', 'MIT AND Apache-2.0', 'Apache-2.0 OR MIT', 'AGPL-3.0-only',
		'MIT OR Apache-2.0 ', 'mit or apache-2.0', 'MIT OR Apache-2.0 OR GPL-3.0-only', '',
	])('rejects noncanonical license %j', license => {
		expect(readCatalog('7', rows({ license }))).toBeNull();
	});

	it('rejects incomplete, duplicated, substituted and inconsistent snapshots', () => {
		const entries = rows();
		for (const data of [null, {}, entries.slice(1), [...entries, entries[0]],
			[entries[1], ...entries.slice(1)]]) {
			expect(readCatalog('7', data)).toBeNull();
		}
		for (const patch of [
			{ app_id: 'tokencraft' }, { repo: 'other/pdfcraft' }, { tier: 'third_party_sidecar' },
			{ server_eligible: false }, { server_eligible: 'true' }, { qualification_status: 'qualified' },
			{ state: 'pending' }, { digest }, { revision: -1 }, { revision: 1.5 }, { revision: '0' },
			{ revision: Number.MAX_SAFE_INTEGER + 1 }, { ...active, revision: 0 },
			{ ...active, digest: null }, { ...active, digest: 'latest' }, { ...active, qualification_status: null },
		]) {
			expect(readCatalog('7', rows(patch))).toBeNull();
		}
	});

	it('excludes BoxCraft even if the host claims eligibility or an active release', () => {
		const catalog = required(readCatalog('7', rows()));
		expect(prepareChange(catalog, 'boxcraft', digest, '')).toBeNull();
		expect(prepareChange(catalog, 'boxcraft', null, '')).toBeNull();
		for (const patch of [active, { server_eligible: true }, { tier: 'third_party_sidecar' }]) {
			expect(readCatalog('7', rows(patch, 'boxcraft'))).toBeNull();
		}
	});

	it('accepts only canonical positive domain IDs in the signed 64-bit range', () => {
		expect(validDomain('9223372036854775807')).toBe(true);
		for (const id of ['', '0', '01', '-1', '1.2', '1 ', '1/2', '1\n', '9223372036854775808']) {
			expect(validDomain(id)).toBe(false);
			expect(readCatalog(id, rows())).toBeNull();
		}
	});

	it('keeps audit reasons optional and header-safe', () => {
		expect(validReason('')).toBe(true);
		expect(validReason('Release review')).toBe(true);
		for (const reason of [' ', 'a\nb', 'a\rb', '\t', '审核']) expect(validReason(reason)).toBe(false);
	});
});

describe('two-step opt-in and host verification', () => {
	it('rejects absent, bare, padded, mislabeled, mixed-case or malformed runtime pins', () => {
		const catalog = required(readCatalog('7', rows()));
		expect(validDigest(digest)).toBe(true);
		for (const bad of [
			'', digest.slice(7), digest.slice(0, -1), digest + '0', digest + '\n', ' ' + digest,
			digest.replace('sha256', 'SHA256'), digest.replace('ab', 'Ab'),
			digest.replace('ab', 'gz'), digest.replace('sha256', 'sha512'),
		]) {
			expect(validDigest(bad)).toBe(false);
			expect(prepareChange(catalog, 'pdfcraft', bad, '')).toBeNull();
		}
		expect(validDigest([digest])).toBe(false);
		expect(prepareChange(catalog, 'pdfcraft', null, '')).toBeNull();
	});

	it('requires a review, affirmative consent and a matching domain and revision', () => {
		const catalog = required(readCatalog('7', rows()));
		const review = required(prepareChange(catalog, 'pdfcraft', digest, 'Review'));
		expect(review).toStrictEqual({ id: 'pdfcraft', domain: '7', revision: 0, digest, reason: 'Review' });
		expect(Object.isFrozen(review)).toBe(true);
		expect(confirmChange(catalog, null, true)).toBeNull();
		expect(confirmChange(catalog, review, false)).toBeNull();
		expect(confirmChange(null, review, true)).toBeNull();
		expect(confirmChange(readCatalog('8', rows()), review, true)).toBeNull();
		expect(confirmChange(readCatalog('7', rows({ revision: 1 })), review, true)).toBeNull();
		expect(confirmChange(catalog, { ...review, id: 'boxcraft' }, true)).toBeNull();
		expect(confirmChange(catalog, { ...review, digest: 'latest' }, true)).toBeNull();
		expect(confirmChange(catalog, review, true)).toStrictEqual({
			state: 'enabled', expected_revision: 0, digest,
		});
		expect(catalog.apps).toStrictEqual(defaults);
	});

	it('checks the exact pin in both the write receipt and the freshly qualified app', () => {
		const review = required(prepareChange(readCatalog('7', rows()), 'pdfcraft', digest, ''));
		expect(matchesReceipt(review, receipt)).toBe(true);
		for (const bad of [null, {}, { ...receipt, state: 'shadow' }, { ...receipt, revision: 0 },
			{ ...receipt, digest: other }, { ...receipt, digest: null }]) {
			expect(matchesReceipt(review, bad)).toBe(false);
		}
		expect(verifiedChange(review, required(readCatalog('7', rows(active))))).toBe(true);
		for (const snapshot of [
			readCatalog('8', rows(active)), readCatalog('7', rows(active, 'gridcraft')),
			readCatalog('7', rows({ ...active, digest: other })),
			readCatalog('7', rows({ ...active, revision: 2 })),
			readCatalog('7', rows({ ...active, qualification_status: 'unqualified' })),
		]) expect(verifiedChange(review, required(snapshot))).toBe(false);
	});

	it.each(['enabled', 'canary', 'shadow'])('allows withdrawal from %s without a new digest', state => {
		const catalog = required(readCatalog('7', rows({ ...receipt, state })));
		expect(prepareChange(catalog, 'pdfcraft', other, '')).toBeNull();
		const review = required(prepareChange(catalog, 'pdfcraft', null, ''));
		expect(confirmChange(catalog, review, true)).toStrictEqual({ state: 'disabled', expected_revision: 1 });
		expect(matchesReceipt(review, { state: 'disabled', revision: 2, digest })).toBe(false);
		expect(verifiedChange(review, required(readCatalog('7', rows({ revision: 2 }))))).toBe(true);
	});
});

it('keeps all three local catalogs complete and uses formal address', () => {
	for (const messages of Object.values(copy)) {
		expect(Object.keys(messages).sort()).toEqual(Object.keys(copy.en).sort());
		for (const message of Object.values(messages)) expect(message.trim()).not.toBe('');
	}
	expect(copy.zh.check).toContain('您');
	expect(copy.de.check).toContain('Sie');
	expect(copy.zh.dependencyCheck).toContain('您');
	expect(copy.de.dependencyCheck).toContain('Sie');
});
