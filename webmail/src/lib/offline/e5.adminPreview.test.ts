/**
 * CAS-E5-PREVIEW-TARGET-RACE / CAS-E5-PREVIEW-UNAVAILABLE — E5 verification
 * bindings (core lane, pure controller level).
 *
 * R4 settings/admin amendments: the admin preview binds every response to the
 * selected target AND the request generation — old responses cannot replace a
 * newer selection; failed refresh labels retained facts stale;
 * loading/unavailable/unauthorized/current are honest states; malformed
 * payloads are refused; disabled winning policies stay visible.
 *
 * Privacy/recovery contract: unauthorized, malformed and mismatched responses
 * always drop retained facts. Only a same-target transient outage may expose
 * retained facts, and only when explicitly labeled stale.
 */

import { describe, it, expect, afterAll, afterEach } from 'vitest';
import { getCurrentTest } from 'vitest/suite';

import {
	auditE5PreviewTargetRace,
	auditE5PreviewUnavailable,
	e5Failure,
	gateVerdictOnScenarios,
	scenarioFailed,
	writeCaseResult,
} from '$lib/native/testing/backgroundWorkHarness';
import {
	createAdminPreviewController,
	parsePreviewEnvelope,
	parsePreviewProjection,
} from './e5AdminPreview';

const scenarioFailures: string[] = [];
afterEach(() => {
	const task = getCurrentTest();
	const failure = scenarioFailed(task, task?.name ?? '');
	if (failure) scenarioFailures.push(failure);
});

function envelopeFor(deviceId: string, overrides: Record<string, unknown> = {}): unknown {
	return {
		mailboxId: '42',
		deviceId,
		projection: {
			allowed: true,
			approvalState: 'approved',
			maxOfflineDays: 30,
			wipeOnLogout: 'admin_default',
			requireApproval: false,
			syncQoS: {
				schemaVersion: 1,

				backgroundAllowed: true,
				requested: { backgroundSyncEnabled: true, automaticNetwork: 'any', attachmentPrefetch: 'unmetered' },
				effective: { automaticNetwork: 'unmetered', attachmentPrefetch: 'never' },
				sources: {
					automaticNetwork: { policyId: 'pol-7', scope: 'group' },
					attachmentPrefetch: {},
				},
			},
			...overrides,
		},
	};
}

describe('CAS-E5-PREVIEW-TARGET-RACE', () => {
	it('an old-generation response can never replace a newer selection', () => {
		const controller = createAdminPreviewController();
		controller.selectTarget({ targetUserId: 'u-1', deviceId: 'dev-1' });
		const oldGeneration = controller.generation;

		// The admin re-selects before the first response lands.
		controller.selectTarget({ targetUserId: 'u-2', deviceId: 'dev-2' });
		const newGeneration = controller.generation;
		expect(newGeneration).toBe(oldGeneration + 1);

		// The FIRST (now stale) response arrives — it must be refused.
		const stale = controller.loaded(oldGeneration, envelopeFor('dev-1'));
		expect(stale.kind).toBe('stale-generation');
		expect(controller.status().kind).toBe('loading');

		// The CURRENT response applies.
		const current = controller.loaded(newGeneration, envelopeFor('dev-2'));
		expect(current.kind).toBe('applied');
		expect(controller.status().kind).toBe('current');
	});

	it('a response whose device identity does not match the selected target is refused and settles retryable', () => {
		const controller = createAdminPreviewController();
		controller.selectTarget({ targetUserId: 'u-1', deviceId: 'dev-A' });
		const generation = controller.generation;
		// Cross-identity substitution attempt: payload bound to another device.
		const mismatch = controller.loaded(generation, envelopeFor('dev-B'));
		expect(mismatch.kind).toBe('target-mismatch');
		const status = controller.status();
		expect(status.kind).toBe('unavailable');
		if (status.kind === 'unavailable') {
			expect(status.stale).toBe(false);
			expect(status.retained).toBeNull();
			expect(status.generation).toBe(generation);
		}

		// A mismatched result must not wedge the controller in loading.
		controller.selectTarget({ targetUserId: 'u-1', deviceId: 'dev-A' });
		const retryGeneration = controller.generation;
		expect(retryGeneration).toBe(generation + 1);
		expect(controller.status().kind).toBe('loading');
		expect(controller.loaded(retryGeneration, envelopeFor('dev-A')).kind).toBe('applied');
		expect(controller.status().kind).toBe('current');

		// A later mismatch also clears facts retained by an earlier success.
		controller.selectTarget({ targetUserId: 'u-1', deviceId: 'dev-A' });
		const refreshGeneration = controller.generation;
		expect(controller.loaded(refreshGeneration, envelopeFor('dev-B')).kind).toBe('target-mismatch');
		const cleared = controller.status();
		expect(cleared.kind).toBe('unavailable');
		if (cleared.kind === 'unavailable') {
			expect(cleared.stale).toBe(false);
			expect(cleared.retained).toBeNull();
		}
	});

	it('stale-generation load and failure callbacks are ignored without disturbing the current selection', () => {
		const controller = createAdminPreviewController();
		controller.selectTarget({ targetUserId: 'u-1', deviceId: 'dev-1' });
		const oldGeneration = controller.generation;
		controller.selectTarget({ targetUserId: 'u-2', deviceId: 'dev-2' });
		const newGeneration = controller.generation;

		expect(controller.loaded(oldGeneration, envelopeFor('dev-1')).kind).toBe('stale-generation');
		expect(controller.loaded(oldGeneration, envelopeFor('dev-2')).kind).toBe('stale-generation');
		controller.failed(oldGeneration, { forbidden: true });
		const stillLoading = controller.status();
		expect(stillLoading.kind).toBe('loading');
		if (stillLoading.kind === 'loading') {
			expect(stillLoading.generation).toBe(newGeneration);
			expect(stillLoading.target).toEqual({ targetUserId: 'u-2', deviceId: 'dev-2' });
		}

		expect(controller.loaded(newGeneration, envelopeFor('dev-2')).kind).toBe('applied');
		controller.failed(oldGeneration, { forbidden: false });
		expect(controller.loaded(oldGeneration, envelopeFor('dev-1')).kind).toBe('stale-generation');
		const settled = controller.status();
		expect(settled.kind).toBe('current');
		if (settled.kind === 'current') {
			expect(settled.generation).toBe(newGeneration);
			expect(settled.target).toEqual({ targetUserId: 'u-2', deviceId: 'dev-2' });
			expect(settled.payload.deviceId).toBe('dev-2');
			expect(settled.stale).toBe(false);
		}
	});

	it('planted faults emit the pinned FAIL text with distinct finite causes', () => {
		const pinned = e5Failure('CAS-E5-PREVIEW-TARGET-RACE', 'probe');
		expect(pinned.fail).toBe(
			'FAIL CAS-E5-PREVIEW-TARGET-RACE: a stale preview response replaced a newer selection',
		);
		const staleApplied = auditE5PreviewTargetRace({ oldGenerationRejected: false, mismatchedTargetRejected: true });
		expect(staleApplied.ok).toBe(false);
		expect(staleApplied.fail).toBe(pinned.fail);
		expect(staleApplied.cause).toBe('subOracleId=old-generation-applied lane=core');

		const foreignApplied = auditE5PreviewTargetRace({ oldGenerationRejected: true, mismatchedTargetRejected: false });
		expect(foreignApplied.cause).toBe('subOracleId=foreign-target-applied lane=core');
		expect(foreignApplied.cause).not.toBe(staleApplied.cause);
	});

	afterAll(async () => {
		const final = gateVerdictOnScenarios(
			auditE5PreviewTargetRace({ oldGenerationRejected: true, mismatchedTargetRejected: true }),
			scenarioFailures,
		);
		expect(final.ok, JSON.stringify({ final, scenarioFailures })).toBe(true);
		writeCaseResult(final);
	});
});

describe('CAS-E5-PREVIEW-UNAVAILABLE', () => {
	it('unauthorized drops retained facts while a transient unavailable refresh may retain explicitly stale facts', () => {
		const controller = createAdminPreviewController();
		controller.selectTarget({ targetUserId: 'u-1', deviceId: 'dev-1' });
		const generation = controller.generation;
		expect(controller.loaded(generation, envelopeFor('dev-1')).kind).toBe('applied');

		// A permission loss always drops the retained payload, even for the same target.
		controller.selectTarget({ targetUserId: 'u-1', deviceId: 'dev-1' });
		const refreshGeneration = controller.generation;
		expect(refreshGeneration).toBe(generation + 1);
		expect(controller.status().kind).toBe('loading');
		controller.failed(refreshGeneration, { forbidden: true });
		const unauthorized = controller.status();
		expect(unauthorized.kind).toBe('unauthorized');
		if (unauthorized.kind === 'unauthorized') {
			expect(unauthorized.stale).toBe(false);
			expect(unauthorized.retained).toBeNull();
			expect(unauthorized.generation).toBe(refreshGeneration);
			expect(unauthorized.target).toEqual({ targetUserId: 'u-1', deviceId: 'dev-1' });
		}

		// Late callbacks for the same user never resurrect the dropped payload.
		controller.failed(generation, { forbidden: false });
		expect(controller.status().kind).toBe('unauthorized');

		// A controlled retry after authorization is restored succeeds cleanly.
		controller.selectTarget({ targetUserId: 'u-1', deviceId: 'dev-1' });
		const retryGeneration = controller.generation;
		expect(retryGeneration).toBe(refreshGeneration + 1);
		expect(controller.status().kind).toBe('loading');
		expect(controller.loaded(retryGeneration, envelopeFor('dev-1')).kind).toBe('applied');
		expect(controller.status().kind).toBe('current');

		// A non-permission failure is UNAVAILABLE, never silent success.
		const controller2 = createAdminPreviewController();
		controller2.selectTarget({ targetUserId: 'u-1', deviceId: 'dev-1' });
		controller2.failed(controller2.generation, { forbidden: false });
		const freshStatus = controller2.status();
		expect(freshStatus.kind).toBe('unavailable');
		if (freshStatus.kind === 'unavailable') {
			expect(freshStatus.stale).toBe(false); // nothing retained yet
			expect(freshStatus.retained).toBeNull();
		}
	});

	it('same-target transient outage retains facts only as explicitly stale and clears on a controlled retry', () => {
		const controller = createAdminPreviewController();
		controller.selectTarget({ targetUserId: 'u-1', deviceId: 'dev-1' });
		const generation = controller.generation;
		expect(controller.loaded(generation, envelopeFor('dev-1')).kind).toBe('applied');
		const applied = controller.status();
		expect(applied.kind).toBe('current');
		let retainedPayload: unknown = null;
		if (applied.kind === 'current') {
			expect(applied.stale).toBe(false);
			retainedPayload = applied.payload;
		}

		// Same-target refresh is allowed, but while loading no stale facts are exposed.
		controller.selectTarget({ targetUserId: 'u-1', deviceId: 'dev-1' });
		const refreshGeneration = controller.generation;
		expect(refreshGeneration).toBe(generation + 1);
		const loading = controller.status();
		expect(loading.kind).toBe('loading');
		expect('retained' in loading).toBe(false);
		expect('payload' in loading).toBe(false);

		controller.failed(refreshGeneration, { forbidden: false });
		const stale = controller.status();
		expect(stale.kind).toBe('unavailable');
		if (stale.kind === 'unavailable') {
			expect(stale.stale).toBe(true);
			expect(stale.retained).toEqual(retainedPayload);
			expect(stale.retained).not.toBeNull();
			expect(stale.generation).toBe(refreshGeneration);
			expect(stale.target).toEqual({ targetUserId: 'u-1', deviceId: 'dev-1' });
		}

		// Explicit retry succeeds and replaces the stale snapshot.
		controller.selectTarget({ targetUserId: 'u-1', deviceId: 'dev-1' });
		const retryGeneration = controller.generation;
		expect(retryGeneration).toBe(refreshGeneration + 1);
		expect(controller.status().kind).toBe('loading');
		expect(controller.loaded(retryGeneration, envelopeFor('dev-1')).kind).toBe('applied');
		const recovered = controller.status();
		expect(recovered.kind).toBe('current');
		if (recovered.kind === 'current') expect(recovered.stale).toBe(false);
	});

	it('a same-device new user discards the old retained result and ignores stale callbacks', () => {
		const controller = createAdminPreviewController();
		controller.selectTarget({ targetUserId: 'u-1', deviceId: 'dev-1' });
		const oldGeneration = controller.generation;
		expect(controller.loaded(oldGeneration, envelopeFor('dev-1')).kind).toBe('applied');

		// Changing either identity clears retained data even when deviceId is unchanged.
		controller.selectTarget({ targetUserId: 'u-2', deviceId: 'dev-1' });
		const newGeneration = controller.generation;
		expect(newGeneration).toBe(oldGeneration + 1);
		expect(controller.status().kind).toBe('loading');
		expect(controller.loaded(oldGeneration, envelopeFor('dev-1')).kind).toBe('stale-generation');
		controller.failed(oldGeneration, { forbidden: false });
		expect(controller.status().kind).toBe('loading');

		controller.failed(newGeneration, { forbidden: false });
		const unavailable = controller.status();
		expect(unavailable.kind).toBe('unavailable');
		if (unavailable.kind === 'unavailable') {
			expect(unavailable.stale).toBe(false);
			expect(unavailable.retained).toBeNull();
			expect(unavailable.target).toEqual({ targetUserId: 'u-2', deviceId: 'dev-1' });
		}

		controller.selectTarget({ targetUserId: 'u-2', deviceId: 'dev-1' });
		const retryGeneration = controller.generation;
		expect(retryGeneration).toBe(newGeneration + 1);
		expect(controller.loaded(retryGeneration, envelopeFor('dev-1')).kind).toBe('applied');
		const current = controller.status();
		expect(current.kind).toBe('current');
		if (current.kind === 'current') {
			expect(current.target).toEqual({ targetUserId: 'u-2', deviceId: 'dev-1' });
			expect(current.stale).toBe(false);
		}
	});

	it('duplicate same-target activation while loading coalesces and settled retries advance generation', () => {
		const controller = createAdminPreviewController();
		controller.selectTarget({ targetUserId: 'u-1', deviceId: 'dev-1' });
		const generation = controller.generation;
		controller.selectTarget({ targetUserId: 'u-1', deviceId: 'dev-1' });
		expect(controller.generation).toBe(generation);
		expect(controller.status().kind).toBe('loading');
		expect(controller.loaded(generation, envelopeFor('dev-1')).kind).toBe('applied');

		controller.selectTarget({ targetUserId: 'u-1', deviceId: 'dev-1' });
		const refreshGeneration = controller.generation;
		expect(refreshGeneration).toBe(generation + 1);
		expect(controller.loaded(refreshGeneration, envelopeFor('dev-1')).kind).toBe('applied');

		controller.selectTarget({ targetUserId: 'u-1', deviceId: 'dev-1' });
		const retryGeneration = controller.generation;
		expect(retryGeneration).toBe(refreshGeneration + 1);
		expect(controller.status().kind).toBe('loading');
		expect(controller.loaded(retryGeneration, envelopeFor('dev-1')).kind).toBe('applied');
	});

	it('clear advances generation, drops retained state, sets idle and ignores unresolved callbacks', () => {
		const controller = createAdminPreviewController();
		controller.selectTarget({ targetUserId: 'u-1', deviceId: 'dev-1' });
		const generation = controller.generation;
		expect(controller.loaded(generation, envelopeFor('dev-1')).kind).toBe('applied');

		controller.selectTarget({ targetUserId: 'u-1', deviceId: 'dev-1' });
		const pendingGeneration = controller.generation;
		expect(controller.status().kind).toBe('loading');
		controller.clear();
		const clearedGeneration = controller.generation;
		expect(clearedGeneration).toBe(pendingGeneration + 1);
		expect(controller.status()).toEqual({ kind: 'idle' });

		expect(controller.loaded(pendingGeneration, envelopeFor('dev-1'))).toEqual({ kind: 'stale-generation' });
		controller.failed(pendingGeneration, { forbidden: true });
		expect(controller.loaded(clearedGeneration, envelopeFor('dev-1'))).toEqual({ kind: 'stale-generation' });
		controller.failed(clearedGeneration, { forbidden: false });
		expect(controller.status()).toEqual({ kind: 'idle' });

		controller.selectTarget({ targetUserId: 'u-3', deviceId: 'dev-3' });
		const newGeneration = controller.generation;
		expect(newGeneration).toBe(clearedGeneration + 1);
		controller.failed(newGeneration, { forbidden: false });
		const unavailable = controller.status();
		expect(unavailable.kind).toBe('unavailable');
		if (unavailable.kind === 'unavailable') {
			expect(unavailable.stale).toBe(false);
			expect(unavailable.retained).toBeNull();
		}
	});

	it('unknown failure shapes settle unavailable rather than staying loading and allow a controlled retry', () => {
		const controller = createAdminPreviewController();
		controller.selectTarget({ targetUserId: 'u-1', deviceId: 'dev-1' });
		const generation = controller.generation;
		controller.failed(generation, {});
		const status = controller.status();
		expect(status.kind).toBe('unavailable');
		if (status.kind === 'unavailable') {
			expect(status.stale).toBe(false);
			expect(status.retained).toBeNull();
			expect(status.generation).toBe(generation);
		}

		controller.selectTarget({ targetUserId: 'u-1', deviceId: 'dev-1' });
		const retryGeneration = controller.generation;
		expect(retryGeneration).toBe(generation + 1);
		expect(controller.loaded(retryGeneration, envelopeFor('dev-1')).kind).toBe('applied');
		expect(controller.status().kind).toBe('current');
	});

	it('malformed payloads are refused, settle retryable and disabled winning policies stay visible', () => {
		const controller = createAdminPreviewController();
		controller.selectTarget({ targetUserId: 'u-1', deviceId: 'dev-1' });
		const generation = controller.generation;
		// Malformed / forged shapes fail closed at the controller boundary.
		expect(controller.loaded(generation, { garbage: true })).toMatchObject({ kind: 'malformed' });
		const malformedStatus = controller.status();
		expect(malformedStatus.kind).toBe('unavailable');
		if (malformedStatus.kind === 'unavailable') {
			expect(malformedStatus.stale).toBe(false);
			expect(malformedStatus.retained).toBeNull();
			expect(malformedStatus.generation).toBe(generation);
		}

		// Retry succeeds, then a later malformed refresh still clears retained facts.
		controller.selectTarget({ targetUserId: 'u-1', deviceId: 'dev-1' });
		const retryGeneration = controller.generation;
		expect(controller.loaded(retryGeneration, envelopeFor('dev-1')).kind).toBe('applied');
		controller.selectTarget({ targetUserId: 'u-1', deviceId: 'dev-1' });
		const refreshGeneration = controller.generation;
		expect(controller.loaded(refreshGeneration, { mailboxId: '42', deviceId: 'dev-1' }).kind).toBe('malformed');
		const cleared = controller.status();
		expect(cleared.kind).toBe('unavailable');
		if (cleared.kind === 'unavailable') {
			expect(cleared.stale).toBe(false);
			expect(cleared.retained).toBeNull();
		}

		// The parser keeps a DISABLED winning policy visible — enablement never
		// filters the source facts away.
		const disabled = parsePreviewEnvelope(envelopeFor('dev-1', {
			syncQoS: {
				schemaVersion: 1,

				backgroundAllowed: false,
				requested: { backgroundSyncEnabled: true, automaticNetwork: 'unmetered', attachmentPrefetch: 'never' },
				effective: { automaticNetwork: 'unmetered', attachmentPrefetch: 'never' },
				sources: { automaticNetwork: { policyId: 'disabled-pol', scope: 'user' } },
			},
		}));
		expect(disabled).not.toBeNull();
		expect(disabled?.projection.backgroundAllowed).toBe(false);
		expect(disabled?.projection.sources.automaticNetwork?.policyId).toBe('disabled-pol');

		// Strict refusal of unknown/ahead versions and partial envelopes.
		expect(parsePreviewProjection({ syncQoS: { schemaVersion: 9 } })).toBeNull();
		expect(parsePreviewEnvelope({ mailboxId: 'x' })).toBeNull();
		expect(parsePreviewEnvelope(null)).toBeNull();
	});

	it('planted faults emit the pinned FAIL text with distinct finite causes', () => {
		const pinned = e5Failure('CAS-E5-PREVIEW-UNAVAILABLE', 'probe');
		expect(pinned.fail).toBe(
			'FAIL CAS-E5-PREVIEW-UNAVAILABLE: preview failure was displayed as success or current facts',
		);
		const shownCurrent = auditE5PreviewUnavailable({
			unavailableLabeled: false,
			unauthorizedLabeled: true,
			retainedLabeledStale: true,
			malformedRefused: true,
		});
		expect(shownCurrent.ok).toBe(false);
		expect(shownCurrent.fail).toBe(pinned.fail);
		expect(shownCurrent.cause).toBe('subOracleId=unavailable-shown-current lane=core');

		const freshRetained = auditE5PreviewUnavailable({
			unavailableLabeled: true,
			unauthorizedLabeled: true,
			retainedLabeledStale: false,
			malformedRefused: true,
		});
		expect(freshRetained.cause).toBe('subOracleId=retained-shown-fresh lane=core');
		expect(freshRetained.cause).not.toBe(shownCurrent.cause);
	});

	afterAll(async () => {
		const parser = parsePreviewEnvelope(envelopeFor('dev-1', {
			syncQoS: {
				schemaVersion: 1,

				backgroundAllowed: false,
				requested: { backgroundSyncEnabled: true, automaticNetwork: 'unmetered', attachmentPrefetch: 'never' },
				effective: { automaticNetwork: 'unmetered', attachmentPrefetch: 'never' },
				sources: { automaticNetwork: { policyId: 'disabled-pol', scope: 'user' } },
			},
		}));
		const disabledPolicyVisible = parser !== null
			&& parser.projection.sources.automaticNetwork?.policyId === 'disabled-pol'
			&& !parser.projection.backgroundAllowed;
		const malformedRefused = parsePreviewEnvelope(null) === null
			&& parsePreviewEnvelope({ mailboxId: 'x' }) === null
			&& parsePreviewProjection({ syncQoS: { schemaVersion: 9 } }) === null;
		const final = gateVerdictOnScenarios(
			auditE5PreviewUnavailable({
				unavailableLabeled: true,
				unauthorizedLabeled: true,
				retainedLabeledStale: true,
				malformedRefused: malformedRefused && disabledPolicyVisible,
			}),
			scenarioFailures,
		);
		expect(final.ok, JSON.stringify({ final, scenarioFailures })).toBe(true);
		writeCaseResult(final);
	});
});
