import { describe, expect, it } from 'vitest';
import {
	activateOffice, closePreset, dismissSecret, eventChoices, findFeatures, openLog, posture,
	previewPreset, receiveLog, reconcilePreset, registry, reviewActivation, reviewOffice,
	reviewWebhook, saveOffice, settleWebhook, submitWebhook, subscriptions,
	type Decision, type Feature, type OfficeDraft, type Qualification
} from './webmail23FeatureIntegrations';

function required<T>(value: T | null | undefined): T {
	if (value === null || value === undefined) throw new Error('Missing synthetic fixture result');
	return value;
}

const admin: Decision = {
	actor: 'operator-7', reason: 'change-913', confirmed: true, permissions: ['system.config']
};
const cancel = { ...admin, confirmed: false };
const viewer: Decision = { ...admin, permissions: ['office.view'] };
const manager: Decision = { ...admin, permissions: ['office.manage'] };

describe('W23 T62 registry and preset review', () => {
	const imap: Feature = {
		key: 'feature.imap', name: 'Imap', category: 'protocol', storedEnabled: true,
		defaultEnabled: false, gatewayEffective: false, gatewaySource: 'environment',
		impact: 'Existing IMAP clients lose access'
	};
	const smtp: Feature = { ...imap, name: 'Smtp submission', key: 'feature.smtp_submission',
		storedEnabled: false, gatewaySource: 'database', impact: 'Allow submission' };
	const office: Feature = { ...imap, name: 'Web editing', category: 'workload',
		key: 'feature.office_editing', storedEnabled: null, impact: 'Allow editing' };
	const rows = [imap, smtp, office];
	const view = registry(rows, admin.permissions);
	const targets = [
		{ key: imap.key, enabled: false }, { key: smtp.key, enabled: true },
		{ key: office.key, enabled: false }
	];
	const plan = required(previewPreset(view, targets, 'preset-button'));

	it('blocks unrecognized categories and nonboolean switches before preset review', () => {
		const malformed = 'false' as unknown as boolean;
		expect(registry('ready' as unknown as Feature[], admin.permissions))
			.toMatchObject({ status: 'failed', canEdit: false, canEnforce: false });
		for (const change of [
			{ category: 'other' as Feature['category'] }, { name: null as unknown as string }, { storedEnabled: malformed },
			{ defaultEnabled: malformed }, { gatewayEffective: malformed }
		]) {
			expect(registry([{ ...imap, ...change }], admin.permissions))
				.toMatchObject({ status: 'failed', rows: [], canEdit: false, canEnforce: false });
		}
		expect(previewPreset(view, [{ key: imap.key, enabled: false }, { key: smtp.key, enabled: malformed }], 'button'))
			.toBeNull();
	});

	it('rejects scalar permissions at both preset review and confirmation', () => {
		const permissions = 'system.config.extra' as unknown as Decision['permissions'];
		expect(registry(rows, permissions)).toMatchObject({ canEdit: false, canEnforce: false });
		expect(closePreset(plan, view, { ...admin, permissions })).toMatchObject({ writes: [], audit: null });
	});

	it('defaults OFF and gates mode and preset until a permitted retry succeeds', () => {
		expect(posture).toEqual({ enabledByDefault: false, liveVerification: 'pending' });
		const failed = registry('failed', admin.permissions);
		expect(registry(new Array<Feature>(1), admin.permissions))
			.toMatchObject({ status: 'failed', canEdit: false, canEnforce: false, rows: [] });
		expect(previewPreset(view, [...new Array<typeof targets[number]>(1)], 'button')).toBeNull();
		expect(failed.canRetry).toBe(true);
		for (const blocked of [failed, registry('loading', admin.permissions), registry(rows),
			registry(rows, manager.permissions), registry([imap, imap], admin.permissions)]) {
			expect(blocked).toMatchObject({ canEdit: false, canEnforce: false });
			expect(previewPreset(blocked, targets, 'button')).toBeNull();
		}
		expect(view).toMatchObject({ canEdit: true, canEnforce: true });
		const unknown = registry([{ ...imap, category: 'unknown' }], admin.permissions);
		expect(unknown.canEnforce).toBe(false);
		expect(previewPreset(unknown, [{ key: imap.key, enabled: false }], 'button')).toBeNull();
	});

	it('discards the entire registry when a key is blank or duplicated', () => {
		for (const key of [' ', imap.key, 1 as unknown as string]) {
			const failed = registry([imap, { ...smtp, key }], admin.permissions);
			expect(failed).toEqual({
				status: 'failed', rows: [], canRetry: true, canEdit: false, canEnforce: false
			});
			expect(Object.isFrozen(failed.rows)).toBe(true);
			expect(findFeatures(failed)).toEqual([]);
		}
	});

	it('finds stable names and keys across categories without conflating unknown with different', () => {
		const policies: Feature[] = Array.from({ length: 80 }, (_, index) => ({
			...smtp, name: 'Policy ' + index, key: 'policy.' + index, category: 'security_policy'
		}));
		const list = registry([...policies, ...rows]);
		expect(findFeatures(list, '', true)).toEqual([expect.objectContaining({
			name: 'IMAP', storedEnabled: true, gatewayEffective: false, gatewaySource: 'environment'
		})]);
		expect(findFeatures(list, 'smtp SUB')).toMatchObject([{ name: 'SMTP submission', relation: 'match' }]);
		expect(findFeatures(list, 'office_editing')).toMatchObject([{ relation: 'unknown' }]);
		expect(findFeatures(list, 'policy.79')).toHaveLength(1);
	});

	it('freezes direction and impact, returns focus and never writes on cancellation or lost access', () => {
		expect(plan.counts).toEqual({ enable: 1, disable: 1, unchanged: 1 });
		expect(plan.items).toMatchObject([
			{ row: { name: 'IMAP', impact: imap.impact }, direction: 'disable' },
			{ direction: 'enable' }, { direction: 'unchanged', row: { storedEnabled: null } }
		]);
		expect(Object.isFrozen(plan.items)).toBe(true);
		expect(Object.isFrozen(required(plan.items[0]).row)).toBe(true);
		for (const decision of [cancel, viewer, { ...admin, reason: ' ' }, { ...admin, actor: '' }]) {
			expect(closePreset(plan, view, decision)).toEqual({
				restoreFocus: 'preset-button', writes: [], audit: null
			});
		}
		expect(closePreset(plan, registry('failed'), admin).writes).toEqual([]);
		expect(findFeatures(view, 'imap')).toMatchObject([{ storedEnabled: true }]);
	});

	it('submits only reviewed changes and reconciles exact accepted keys against saved intent', () => {
		const input = targets.slice();
		const preview = required(previewPreset(view, input, 'preset'));
		input.shift();
		input.reverse();
		const submitted = closePreset(preview, view, admin);
		expect(submitted.writes).toEqual(targets.slice(0, 2));
		expect(submitted.audit).toEqual({ actor: admin.actor, reason: admin.reason });
		const reload = registry([{ ...imap, storedEnabled: false }, { ...smtp, storedEnabled: true }, office]);
		const keys = [smtp.key, imap.key];
		expect(reconcilePreset(submitted, reload, keys).confirmed).toBe(true);
		expect(reconcilePreset(submitted, reload, [...keys, office.key]).confirmed).toBe(false);
		expect(reconcilePreset(submitted, reload, [imap.key]).remaining).toEqual([targets[1]]);
		expect(reconcilePreset(submitted, view, keys).remaining).toEqual(submitted.writes);
		expect(previewPreset(view, [...targets, { key: 'missing', enabled: true }], 'button')).toBeNull();
	});

	it('keeps both Office release switches OFF until individually requested by system.config', () => {
		const local = { ...office, key: 'feature.office_local_open', name: 'Local open' };
		const controls = registry([office, local], admin.permissions);
		const preview = required(previewPreset(controls, [
			{ key: office.key, enabled: true }, { key: local.key, enabled: false }
		], 'office-release'));
		expect(closePreset(preview, controls, manager).writes).toEqual([]);
		expect(closePreset(preview, controls, admin).writes).toEqual([{ key: office.key, enabled: true }]);
		expect(controls.rows.map(row => row.gatewayEffective)).toEqual([false, false]);
	});
});

describe('W23 T63 Office setup and activation', () => {
	const draft: OfficeDraft = {
		providerId: 'collabora', expectedGeneration: 0, buildId: '24.04',
		proofDiscoveryUrl: 'https://wrong.test/discovery', wopiPublicBaseUrl: 'https://drive.test/wopi',
		editorUrl: 'https://office.test/editor', privateAllowHosts: ['office.test'],
		privateAllowCidrs: ['192.0.2.0/24'], reason: admin.reason
	};
	const first = required(reviewOffice(draft));
	const corrected = { ...first.fields, proofDiscoveryUrl: 'https://office.test/discovery' };
	const review = required(reviewOffice(corrected));
	const configured = { providerId: draft.providerId, generation: 1, configSha256: 'digest-1',
		routeState: 'connected_inactive', qualified: false } as const;
	const saved = required(saveOffice(review, manager, configured));
	const now = Date.parse('2024-06-15T00:00:00Z');
	const check: Qualification = {
		providerId: draft.providerId, providerGeneration: 1, configSha256: configured.configSha256,
		qualificationId: 'q1', status: 'passed', expiresAt: '2024-06-16T00:00:00Z'
	};
	const target = required(reviewActivation(saved, 'q1', check, now).target);
	const receipt = { providerId: draft.providerId, generation: 2, qualificationId: 'q1',
		routeState: 'active_for_scope', scope: { type: 'all' } };
	const active = { ...receipt, configSha256: configured.configSha256 };

	it('requires a non-empty hostname label before .test', () => {
		expect(reviewOffice({ ...draft, editorUrl: 'https://.test/editor' })).toBeNull();
		expect(reviewOffice({ ...draft, editorUrl: 'https://a.test/editor' })).not.toBeNull();
	});

	it('withholds Office review when either allowlist has a missing entry', () => {
		for (const key of ['privateAllowHosts', 'privateAllowCidrs'] as const) {
			const entries = [...draft[key]];
			entries.length += 1;
			expect(reviewOffice({ ...draft, [key]: entries })).toBeNull();
		}
	});

	it('allows corrections before first write and after save, invalidating prior checks on edit', () => {
		expect(first.back).toBe('endpoints');
		expect(review).toMatchObject({ fields: corrected, firstWrite: 'confirm-save' });
		expect(Object.isFrozen(review.fields.privateAllowHosts)).toBe(true);
		expect(saveOffice(review, { ...manager, confirmed: false }, configured)).toBeNull();
		expect(saveOffice(review, admin, configured)).toBeNull();
		expect(saveOffice(review, manager, null)).toBeNull();
		expect(saveOffice(review, { ...manager, reason: 'changed' }, configured)).toBeNull();
		expect(saved).toMatchObject({ enabled: false, edit: { expectedGeneration: 1 } });
		const edit = required(reviewOffice({ ...saved.edit, buildId: '24.05' }));
		expect(saveOffice(edit, manager, configured)).toBeNull();
		const updated = required(saveOffice(edit, manager, { ...configured, generation: 2 }));
		expect(reviewActivation(updated, 'q1', check, now).target).toBeNull();
	});

	it('withholds Office save and activation when receipt identifiers are missing', () => {
		const missing = null as unknown as string;
		expect(saveOffice(review, manager, { ...configured, configSha256: missing })).toBeNull();
		expect(reviewActivation(saved, null, { ...check, qualificationId: missing }, now))
			.toEqual({ status: 'stale', target: null });
	});

	it('rejects generation overflow on save and activation', () => {
		const max = Number.MAX_SAFE_INTEGER;
		const last = required(reviewOffice({ ...draft, expectedGeneration: max - 1 }));
		const final = required(saveOffice(last, manager, { ...configured, generation: max }));
		expect(saveOffice(required(reviewOffice(final.edit)), manager, { ...configured, generation: max + 1 })).toBeNull();
		const next = required(reviewActivation(final, 'q1', { ...check, providerGeneration: max }, now).target);
		expect(required(activateOffice(next, manager, now, { ...receipt, generation: max + 1 },
			{ ...active, generation: max + 1 })).enabled).toBe(false);
	});

	it('requires the current passed qualification and checks expiry again at confirmation', () => {
		expect(reviewActivation(saved, null, null, now)).toEqual({ status: 'pending', target: null });
		for (const status of ['pending', 'failed', 'expired'] as const) {
			expect(reviewActivation(saved, 'q1', { ...check, status }, now)).toEqual({ status, target: null });
		}
		expect(reviewActivation(saved, 'q2', check, now).status).toBe('stale');
		expect(reviewActivation(saved, 'q1', { ...check, configSha256: 'other' }, now).target).toBeNull();
		for (const expiresAt of ['invalid', '2025-02-29T12:00:00Z', '2025-03-01', '2025-03-01T12:00:00']) {
			expect(reviewActivation(saved, 'q1', { ...check, expiresAt }, now).target).toBeNull();
			expect(activateOffice({ ...target, expiresAt }, manager, now, receipt, active)).toBeNull();
		}
		const expiresAt = '2024-06-15T01:00:00.000001+01:00';
		expect(reviewActivation(saved, 'q1', { ...check, expiresAt }, now).status).toBe('passed');
		expect(reviewActivation(saved, 'q1', check, now + 0.5).target).toBeNull();
		expect(activateOffice(target, manager, now + 0.5, receipt, active)).toBeNull();
		expect(activateOffice(target, manager, Date.parse(check.expiresAt), receipt, active)).toBeNull();
	});

	it('separates permission, explicit activation, all-session receipt and verified routing', () => {
		expect(target).toMatchObject({ providerId: 'collabora', scope: 'all', buildId: '24.04' });
		for (const decision of [viewer, admin, { ...manager, confirmed: false }]) {
			expect(activateOffice(target, decision, now, receipt, active)).toBeNull();
		}
		for (const response of [null, { ...receipt, scope: { type: 'self' } },
			{ ...receipt, scope: undefined as unknown as typeof receipt.scope },
			{ ...receipt, qualificationId: 'q2' }, { ...receipt, generation: 1 }]) {
			expect(required(activateOffice(target, manager, now, response, active)).enabled).toBe(false);
		}
		expect(required(activateOffice(target, manager, now, receipt, null)).enabled).toBe(false);
		expect(required(activateOffice(target, manager, now, receipt, active))).toMatchObject({
			enabled: true, audit: { actor: manager.actor, reason: manager.reason }, target
		});
	});
});

describe('W23 T66 synthetic webhook operations', () => {
	const events = ['user.created', 'mail.sent'];
	const a = { id: 7, url: 'https://hooks.test/a', eventTypes: events, isActive: true };
	const b = { ...a, id: 8, url: 'https://hooks.test/b', isActive: false };
	const list = subscriptions([a, b]);
	const create = { kind: 'create', url: 'https://hooks.test/c', eventTypes: events } as const;
	const newRow = { ...a, id: 9, url: create.url };
	const receipt = { kind: 'create', id: 9, scope: 'organization', url: create.url,
		secret: 'synthetic-only-value', reloaded: newRow } as const;
	const delivery = { eventType: 'mail.sent', status: 'delivered', createdAt: '2024-06-15T00:00:00Z' };

	it('blocks webhook creation when a string impersonates a subscription list', () => {
		for (const result of ['ready', 'empty', 'unexpected']) {
			const state = subscriptions(result as unknown as typeof a[]);
			expect(state).toMatchObject({ status: 'failed', rows: [] });
			expect(reviewWebhook(state, create).review).toBeNull();
		}
		expect(reviewWebhook(subscriptions([]), create).review).toMatchObject(create);
	});

	it('distinguishes retry and successful empty reads and exposes every event selection', () => {
		for (const status of ['failed', 'loading'] as const) {
			const state = subscriptions(status);
			expect(state.status).toBe(status);
			expect(reviewWebhook(state, create).review).toBeNull();
		}
		expect(subscriptions([]).status).toBe('empty');
		expect(subscriptions(new Array<typeof a>(1)).status).toBe('failed');
		expect(subscriptions([...new Array<typeof a>(1)]).status).toBe('failed');
		const incomplete = new Array<string>(1);
		expect(subscriptions([{ ...a, eventTypes: incomplete }]).status).toBe('failed');
		expect(reviewWebhook(list, { ...create, eventTypes: incomplete }).review).toBeNull();
		expect(eventChoices(incomplete, incomplete)).toEqual({ choices: [], eventTypes: [], count: 0 });
		expect(eventChoices(events, incomplete, 'mail.sent').count).toBe(0);
		expect(eventChoices(incomplete, events).choices).toEqual([]);
		const one = eventChoices(events, [], 'mail.sent');
		const both = eventChoices(events, one.eventTypes, 'user.created');
		expect(both.count).toBe(2);
		expect(eventChoices(events, both.eventTypes, 'mail.sent')).toEqual({
			choices: [{ name: 'user.created', pressed: true }, { name: 'mail.sent', pressed: false }],
			eventTypes: ['user.created'], count: 1
		});
		expect(reviewWebhook(list, { ...create, eventTypes: [] }).review).toBeNull();
	});

	it('locks the reviewed draft in flight, retains it on failure and ignores an old response', () => {
		const review = reviewWebhook(list, create);
		expect(review.review).toMatchObject({ ...create, effectiveWhen: 'verify-on-reload' });
		expect(submitWebhook(review, viewer).pending).toBeNull();
		const busy = submitWebhook(review, admin);
		const request = required(busy.pending);
		expect(submitWebhook(busy, admin)).toBe(busy);
		expect(reviewWebhook(busy, { kind: 'delete', id: a.id })).toBe(busy);
		for (const invalid of [null, { ...receipt, id: 0 }, { ...receipt, url: a.url },
			{ ...receipt, secret: '' }, { ...receipt, secret: null as unknown as string }]) {
			expect(settleWebhook(busy, request, invalid)).toMatchObject({
				result: 'failed', review: create, pending: null, oneTimeSecret: null
			});
		}
		const retry = submitWebhook(settleWebhook(busy, request, null), admin);
		expect(settleWebhook(retry, request, receipt)).toBe(retry);
		const created = settleWebhook(retry, required(retry.pending), receipt);
		expect(created).toMatchObject({
			result: 'active', created: { id: 9, scope: 'organization', url: create.url },
			lastConfirmed: { audit: { actor: admin.actor, reason: admin.reason } }, oneTimeSecret: '••••'
		});
		expect(created.rows).toHaveLength(3);
		expect(JSON.stringify(created)).not.toContain(receipt.secret);
		expect(Object.isFrozen(required(created.rows[2]).eventTypes)).toBe(true);
	});

	it('does not infer activation from creation or include credentials in the review', () => {
		const busy = submitWebhook(reviewWebhook(list, create), admin);
		const request = required(busy.pending);
		const eventTypes = undefined as unknown as string[];
		expect(settleWebhook(busy, request, { ...receipt, reloaded: { ...newRow, eventTypes } }).result)
			.toBe('unconfirmed');
		for (const reloaded of [null, b, { ...newRow, eventTypes: ['mail.sent'] }]) {
			expect(settleWebhook(busy, request, { ...receipt, reloaded }).result).toBe('unconfirmed');
		}
		for (const value of [undefined, 'false']) {
			const reloaded = { ...newRow, isActive: value as unknown as boolean };
			expect(subscriptions([reloaded])).toMatchObject({ status: 'failed', rows: [] });
			const result = settleWebhook(busy, request, { ...receipt, reloaded });
			expect(result.result).toBe('unconfirmed');
			expect(result.rows).toBe(list.rows);
		}
		expect(settleWebhook(busy, request, {
			...receipt, reloaded: { ...newRow, isActive: false }
		}).result).toBe('inactive');
		for (const url of ['https://user:private@hooks.test/', 'https://hooks.test/?key=private',
			'https://.test/', 'https://hooks..test/', [a.url] as unknown as string]) {
			expect(reviewWebhook(list, { ...create, url }).review).toBeNull();
			expect(subscriptions([{ ...a, url }]).rows).toEqual([]);
		}
	});

	it('binds title and deliveries to the current request, including repeat selections and access loss', () => {
		const first = openLog(list, a.id, true);
		const second = openLog(first, b.id, true);
		expect(second.log).toEqual({ id: b.id, url: b.url, status: 'loading', rows: [] });
		const loaded = receiveLog(second, required(second.log), [delivery]);
		expect(receiveLog(second, required(second.log), new Array<typeof delivery>(1)).log?.status).toBe('failed');
		expect(receiveLog(second, required(second.log), [{ ...delivery, createdAt: '2024-06-15' }]).log?.status).toBe('failed');
		expect(receiveLog(loaded, required(first.log), 'failed')).toBe(loaded);
		expect(loaded.log).toMatchObject({ url: b.url, rows: [delivery], status: 'ready' });
		const back = openLog(loaded, a.id, true);
		expect(receiveLog(back, required(first.log), [delivery])).toBe(back);
		const failed = receiveLog(back, required(back.log), 'failed');
		expect(failed.log?.status).toBe('failed');
		const retry = openLog(failed, a.id, true);
		expect(receiveLog(retry, required(retry.log), []).log?.status).toBe('never-delivered');
		const revoked = openLog(retry, a.id, false);
		expect(receiveLog(revoked, required(retry.log), [delivery]).log).toBeNull();
		expect(openLog(retry, a.id, 'false' as unknown as boolean).log).toBeNull();
	});

	it('clears the prior review and blocks submission for an unknown action', () => {
		const reviewed = reviewWebhook(list, create);
		const invalid = reviewWebhook(reviewed, { kind: 'unexpected' as 'rotate', id: a.id });
		expect(invalid).toMatchObject({ result: 'failed', review: null });
		expect(submitWebhook(invalid, admin).pending).toBeNull();
	});

	it('previews consequences and keeps the subscription on cancellation or failure', () => {
		for (const kind of ['rotate', 'delete'] as const) {
			const review = reviewWebhook(list, { kind, id: a.id });
			expect(review.review).toMatchObject({
				url: a.url, eventTypes: events, effectiveWhen: 'after-success',
				effect: kind === 'delete' ? 'stop-deliveries' : 'replace-receiver-key-before-next-delivery'
			});
			expect(submitWebhook(review, cancel)).toEqual(list);
			expect(submitWebhook(review, manager).pending).toBeNull();
			const busy = submitWebhook(review, admin);
			const failed = settleWebhook(busy, required(busy.pending), null);
			expect(failed).toMatchObject({ rows: list.rows, result: 'failed', oneTimeSecret: null });
			expect(failed.review).toBe(review.review);
		}
	});

	it('masks rotation once and cannot restore the marker by replaying the receipt', () => {
		const busy = submitWebhook(reviewWebhook(list, { kind: 'rotate', id: a.id }), admin);
		const request = required(busy.pending);
		const rotation = { kind: 'rotate', secret: 'synthetic-rotation-value' } as const;
		expect(settleWebhook(busy, request, { ...rotation, secret: ' ' }).result).toBe('failed');
		const done = settleWebhook(busy, request, rotation);
		expect(done).toMatchObject({ result: 'rotated', oneTimeSecret: '••••' });
		expect(JSON.stringify(done)).not.toContain(rotation.secret);
		const dismissed = dismissSecret(done);
		expect(settleWebhook(dismissed, request, rotation).oneTimeSecret).toBeNull();
	});

	it('clears deleted logs and discards outstanding delivery responses', () => {
		const selected = openLog(list, a.id, true);
		const busy = submitWebhook(reviewWebhook(selected, { kind: 'delete', id: a.id }), admin);
		const deleted = settleWebhook(busy, required(busy.pending), { kind: 'delete' });
		expect(deleted).toMatchObject({ rows: [b], result: 'deleted', log: null });
		expect(receiveLog(deleted, required(selected.log), [delivery])).toBe(deleted);
	});
});
