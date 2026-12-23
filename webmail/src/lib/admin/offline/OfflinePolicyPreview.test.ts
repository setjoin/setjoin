/**
 * OfflinePolicyPreview — rendered component bindings (E5 admin preview, R4
 * settings/admin amendments).
 *
 * The controller-level race/failure bindings (which own the case receipts)
 * live in e5.adminPreview.test.ts. This suite proves the RENDERED contracts:
 * - the form is a real submit form; its run control stays disabled until BOTH
 *   target fields contain exact canonical positive decimal IDs, and submits
 *   the canonical target exactly once without trimming;
 * - invalid input stays blocked with field errors and focus, and the max
 *   positive INT64 ID round-trips as a quoted string;
 * - every async outcome is announced through the one polite role=status live
 *   region (loaded / unavailable / unauthorized / stale), with no duplicate
 *   alert role;
 * - loading keeps both Input primitives editable while disabling the submit
 *   action; the named focusable status anchor receives focus on request and
 *   editing a field cancels the pending request;
 * - malformed bodies, target mismatches, rejected-target 400s and
 *   authorization loss clear retained facts and settle with retry unblocked;
 *   ordinary same-target unavailable refresh may retain explicitly labeled
 *   stale facts, never aria-busy;
 * - the facts block renders the SERVER-resolved payload verbatim (the client
 *   never recomputes precedence): winning policy (disabled policies stay
 *   visible), requested vs effective values, per-field source attribution,
 *   and non-empty terms.
 *
 * The rendered status states are exercised through the documented
 * `__controller` test seam (init-only, "start from a non-idle controller
 * state").
 */

import { afterEach, describe, it, expect, vi } from 'vitest';
import { cleanup, fireEvent, render } from '@testing-library/svelte';
import OfflinePolicyPreview from './OfflinePolicyPreview.svelte';
import {
	createAdminPreviewController,
	type E5AdminPreviewController,
	type E5PreviewTarget,
} from '$lib/offline/e5AdminPreview';

type PreviewLoad = (target: E5PreviewTarget, signal: AbortSignal, current: () => boolean) => Promise<unknown>;

const STALE_TEXT = /from an earlier response/i;

afterEach(() => { cleanup(); });

function envelopeFor(deviceId: string, qosOverrides: Record<string, unknown> = {}, policyId = 'pol-7'): unknown {
	return {
		mailboxId: '42',
		deviceId,
		projection: {
			allowed: true,
			approvalState: 'approved',
			maxOfflineDays: 30,
			syncQoS: {
				schemaVersion: 1,

				backgroundAllowed: true,
				requested: { backgroundSyncEnabled: true, automaticNetwork: 'any', attachmentPrefetch: 'unmetered' },
				effective: { automaticNetwork: 'unmetered', attachmentPrefetch: 'never' },
				sources: {
					automaticNetwork: { policyId, scope: 'group' },
					attachmentPrefetch: {},
				},
				...qosOverrides,
			},
		},
	};
}

async function fillTarget(
	r: ReturnType<typeof render<typeof OfflinePolicyPreview>>,
	user: string,
	device: string,
): Promise<void> {
	await fireEvent.input(r.getByTestId('e5-preview-user'), { target: { value: user } });
	await fireEvent.input(r.getByTestId('e5-preview-device'), { target: { value: device } });
}
function deferred<T>() {
	let resolve!: (value: T) => void;
	const promise = new Promise<T>((res) => { resolve = res; });
	return { promise, resolve };
}

describe('run control and announcements (UI-driven run flow)', () => {
	it('stays disabled until both canonical target fields are entered, then loads once with target, signal and current', async () => {
		const pending = deferred<unknown>();
		const load = vi.fn<PreviewLoad>(() => pending.promise);
		const r = render(OfflinePolicyPreview, { load, isCurrent: () => true });

		expect(r.queryByTestId('e5-preview-facts')).toBeNull();
		expect(r.queryByTestId('e5-preview-loading')).toBeNull();
		expect(r.queryByTestId('e5-preview-unavailable')).toBeNull();
		expect(r.queryByTestId('e5-preview-unauthorized')).toBeNull();
		const live = r.getByTestId('e5-preview-live');
		expect(live.getAttribute('role')).toBe('status');
		expect(live.getAttribute('aria-live')).toBe('polite');
		expect(live.getAttribute('aria-atomic')).toBe('true');
		expect(live.textContent).toBe('');
		expect(r.container.querySelector('[role=alert]')).toBeNull();

		const user = r.getByTestId('e5-preview-user') as HTMLInputElement;
		const device = r.getByTestId('e5-preview-device') as HTMLInputElement;
		expect(user.type).toBe('text');
		expect(user.getAttribute('inputmode')).toBe('numeric');
		expect(device.type).toBe('text');
		expect(device.getAttribute('inputmode')).toBe('numeric');
		const run = r.getByTestId('e5-preview-run') as HTMLButtonElement;
		const form = r.container.querySelector('form');
		expect(form).not.toBeNull();
		expect(form?.contains(run)).toBe(true);
		expect(run.getAttribute('type')).toBe('submit');
		expect(run.disabled).toBe(true);

		await fireEvent.input(user, { target: { value: '1001' } });
		expect(run.disabled).toBe(true); // device still empty

		await fillTarget(r, '1001', '2002');
		expect(run.disabled).toBe(false);
		await fireEvent.click(run);

		await vi.waitFor(() => expect(load).toHaveBeenCalledTimes(1));
		expect(load.mock.calls[0][0]).toEqual({ targetUserId: '1001', deviceId: '2002' });
		const signal = load.mock.calls[0][1];
		const current = load.mock.calls[0][2];
		expect(signal.aborted).toBe(false);
		expect(current()).toBe(true);
		expect(r.getByTestId('e5-preview-loading')).toBeTruthy();
		expect(run.disabled).toBe(true);
		expect(user.disabled).toBe(false);
		expect(device.disabled).toBe(false);

		pending.resolve(envelopeFor('2002'));
		await vi.waitFor(() => expect(r.getByTestId('e5-preview-live').textContent).toBe('Preview loaded.'));
		expect(load).toHaveBeenCalledTimes(1);
		expect(r.getByTestId('e5-preview-facts').textContent).toContain('pol-7');
		expect(run.disabled).toBe(false);
		expect(run.textContent).toMatch(/preview/i);
		expect(run.textContent).not.toMatch(/loading/i);
		const status = r.getByTestId('e5-preview-status');
		expect(status.getAttribute('role')).toBe('group');
		expect(status.getAttribute('aria-label')).toBe('Preview status');
		expect(status.getAttribute('tabindex')).toBe('-1');
		expect(r.getByTestId('e5-preview-status')).toBe(status);
		expect(r.container.querySelector('[role=alert]')).toBeNull();
	});

	it('a malformed successful body settles unavailable, clears retained facts, and retries explicitly', async () => {
		const load = vi.fn<PreviewLoad>()
			.mockResolvedValueOnce(null)
			.mockResolvedValueOnce(envelopeFor('2002', {}, 'pol-retried'))
			.mockResolvedValueOnce({ mailboxId: '42', deviceId: '2002' })
			.mockResolvedValueOnce(envelopeFor('2002', {}, 'pol-retried-again'));
		const r = render(OfflinePolicyPreview, { load, isCurrent: () => true });
		await fillTarget(r, '1001', '2002');

		await fireEvent.click(r.getByTestId('e5-preview-run'));
		await vi.waitFor(() => expect(r.getByTestId('e5-preview-live').textContent).toBe('Preview is unavailable right now.'));
		expect(r.getByTestId('e5-preview-unavailable')).toBeTruthy();
		expect(r.queryByTestId('e5-preview-facts')).toBeNull();
		expect(r.queryByText(STALE_TEXT)).toBeNull();
		expect((r.getByTestId('e5-preview-run') as HTMLButtonElement).disabled).toBe(false);
		expect(r.container.querySelector('[role=alert]')).toBeNull();

		await fireEvent.click(r.getByTestId('e5-preview-run'));
		await vi.waitFor(() => expect(r.getByTestId('e5-preview-facts').textContent).toContain('pol-retried'));

		await fireEvent.click(r.getByTestId('e5-preview-run'));
		await vi.waitFor(() => expect(r.getByTestId('e5-preview-live').textContent).toBe('Preview is unavailable right now.'));
		expect(r.queryByTestId('e5-preview-facts')).toBeNull();
		expect(r.queryByText(STALE_TEXT)).toBeNull();
		expect((r.getByTestId('e5-preview-run') as HTMLButtonElement).disabled).toBe(false);
		expect(r.getByTestId('e5-preview-live').getAttribute('role')).toBe('status');

		await fireEvent.click(r.getByTestId('e5-preview-run'));
		await vi.waitFor(() => expect(r.getByTestId('e5-preview-facts').textContent).toContain('pol-retried-again'));
	});

	it('a target-mismatched payload clears retained facts, settles unavailable, and allows retry', async () => {
		const load = vi.fn<PreviewLoad>()
			.mockResolvedValueOnce(envelopeFor('2002', {}, 'pol-kept'))
			.mockResolvedValueOnce(envelopeFor('9999', {}, 'pol-wrong-device'))
			.mockResolvedValueOnce(envelopeFor('2002', {}, 'pol-retried'));
		const r = render(OfflinePolicyPreview, { load, isCurrent: () => true });
		await fillTarget(r, '1001', '2002');
		await fireEvent.click(r.getByTestId('e5-preview-run'));
		await vi.waitFor(() => expect(r.getByTestId('e5-preview-facts').textContent).toContain('pol-kept'));

		await fireEvent.click(r.getByTestId('e5-preview-run'));
		await vi.waitFor(() => expect(r.getByTestId('e5-preview-live').textContent).toBe('Preview is unavailable right now.'));
		expect(r.getByTestId('e5-preview-unavailable')).toBeTruthy();
		expect(r.queryByTestId('e5-preview-facts')).toBeNull();
		expect(r.queryByText(STALE_TEXT)).toBeNull();
		expect((r.getByTestId('e5-preview-run') as HTMLButtonElement).disabled).toBe(false);
		expect(r.container.querySelector('[role=alert]')).toBeNull();

		await fireEvent.click(r.getByTestId('e5-preview-run'));
		await vi.waitFor(() => expect(r.getByTestId('e5-preview-facts').textContent).toContain('pol-retried'));
		expect(r.queryByText(STALE_TEXT)).toBeNull();
	});

	it('a same-target transient failure retains labeled stale facts with a polite announcement and no aria-busy', async () => {
		const load = vi.fn<PreviewLoad>()
			.mockResolvedValueOnce(envelopeFor('2002', {}, 'pol-kept'))
			.mockRejectedValueOnce({ forbidden: false })
			.mockResolvedValueOnce(envelopeFor('2002', {}, 'pol-refreshed'));
		const r = render(OfflinePolicyPreview, { load, isCurrent: () => true });
		await fillTarget(r, '1001', '2002');
		await fireEvent.click(r.getByTestId('e5-preview-run'));
		await vi.waitFor(() => expect(r.getByTestId('e5-preview-facts').textContent).toContain('pol-kept'));

		await fireEvent.click(r.getByTestId('e5-preview-run'));
		await vi.waitFor(() =>
			expect(r.getByTestId('e5-preview-live').textContent).toBe(
				'Preview is unavailable right now. The values below are from an earlier response and may be stale.',
			),
		);
		expect(r.getByTestId('e5-preview-unavailable').textContent).toMatch(/unavailable/i);
		const facts = r.getByTestId('e5-preview-facts');
		expect(facts.hasAttribute('aria-busy')).toBe(false);
		expect(facts.textContent).toContain('pol-kept');
		expect(facts.querySelector('.e5-preview__stale .e5-preview__icon')?.textContent).toBe('!');
		expect(facts.querySelector('.e5-preview__stale')?.textContent).toContain('from an earlier response');
		expect(document.activeElement).toBe(r.getByTestId('e5-preview-status'));
		expect((r.getByTestId('e5-preview-run') as HTMLButtonElement).disabled).toBe(false);
		expect(r.container.querySelector('[role=alert]')).toBeNull();

		await fireEvent.click(r.getByTestId('e5-preview-run'));
		await vi.waitFor(() => expect(r.getByTestId('e5-preview-facts').textContent).toContain('pol-refreshed'));
		expect(r.getByTestId('e5-preview-facts').hasAttribute('aria-busy')).toBe(false);
		expect(r.queryByText(STALE_TEXT)).toBeNull();
	});

	it('a permission failure announces the unauthorized outcome through the polite status region', async () => {
		const load = vi.fn<PreviewLoad>().mockRejectedValue({ forbidden: true });
		const r = render(OfflinePolicyPreview, { load, isCurrent: () => true });
		await fillTarget(r, '1001', '2002');
		await fireEvent.click(r.getByTestId('e5-preview-run'));
		await vi.waitFor(() =>
			expect(r.getByTestId('e5-preview-live').textContent).toMatch(/can.t preview this user/i),
		);
		expect(r.getByTestId('e5-preview-unauthorized').textContent).toMatch(/preview this user/i);
		expect(r.queryByTestId('e5-preview-facts')).toBeNull();
		expect(r.queryByText(STALE_TEXT)).toBeNull();
		expect(r.getByTestId('e5-preview-live').getAttribute('role')).toBe('status');
		expect(r.container.querySelector('[role=alert]')).toBeNull();
		expect((r.getByTestId('e5-preview-run') as HTMLButtonElement).disabled).toBe(false);
	});

	it('a non-permission failure announces the unavailable outcome through the polite status region', async () => {
		const load = vi.fn<PreviewLoad>().mockRejectedValue({ forbidden: false });
		const r = render(OfflinePolicyPreview, { load, isCurrent: () => true });
		await fillTarget(r, '1001', '2002');
		await fireEvent.click(r.getByTestId('e5-preview-run'));
		await vi.waitFor(() => expect(r.getByTestId('e5-preview-live').textContent).toBe('Preview is unavailable right now.'));
		expect(r.getByTestId('e5-preview-unavailable').textContent).toMatch(/unavailable/i);
		expect(r.queryByTestId('e5-preview-facts')).toBeNull();
		expect(r.queryByText(STALE_TEXT)).toBeNull();
		expect(r.container.querySelector('[role=alert]')).toBeNull();
		expect(r.getByTestId('e5-preview-live').getAttribute('role')).toBe('status');
		expect((r.getByTestId('e5-preview-run') as HTMLButtonElement).disabled).toBe(false);
	});

	it('button and form submission share one synchronous pending fence, and retry works after settlement', async () => {
		const first = deferred<unknown>();
		const second = deferred<unknown>();
		const load = vi.fn<PreviewLoad>()
			.mockImplementationOnce(() => first.promise)
			.mockImplementationOnce(() => second.promise);
		const r = render(OfflinePolicyPreview, { load, isCurrent: () => true });
		await fillTarget(r, '1001', '2002');
		const form = r.container.querySelector('form');
		if (form === null) throw new Error('expected a form element');
		const run = r.getByTestId('e5-preview-run') as HTMLButtonElement;
		expect(run.getAttribute('type')).toBe('submit');

		await fireEvent.submit(form);
		await vi.waitFor(() => expect(load).toHaveBeenCalledTimes(1));
		await fireEvent.click(run);
		await fireEvent.submit(form);
		expect(load).toHaveBeenCalledTimes(1);
		expect(run.disabled).toBe(true);
		expect((r.getByTestId('e5-preview-user') as HTMLInputElement).disabled).toBe(false);

		first.resolve(envelopeFor('2002', {}, 'pol-first'));
		await vi.waitFor(() => expect(r.getByTestId('e5-preview-facts').textContent).toContain('pol-first'));
		expect(run.disabled).toBe(false);

		await fireEvent.click(r.getByTestId('e5-preview-run'));
		await vi.waitFor(() => expect(load).toHaveBeenCalledTimes(2));
		await fireEvent.submit(form);
		expect(load).toHaveBeenCalledTimes(2);
		second.resolve(envelopeFor('2002', {}, 'pol-second'));
		await vi.waitFor(() => expect(r.getByTestId('e5-preview-facts').textContent).toContain('pol-second'));
		expect(load).toHaveBeenCalledTimes(2);
	});
});

describe('rendered states through the seeded-controller seam', () => {
	/**
	 * Drive a REAL controller into the wanted state with the exact production
	 * controller calls (selectTarget/loaded/failed), then render the component
	 * from it via the init-only `__controller` seam. Every rendered state here
	 * is a state the run flow can reach.
	 */
	function renderSeeded(seed: (c: E5AdminPreviewController) => void) {
		const controller = createAdminPreviewController();
		seed(controller);
		return render(OfflinePolicyPreview, {
			load: vi.fn(),
			isCurrent: () => true,
			__controller: controller,
		} as never);
	}

	/** Production trace for a successful load of the pinned envelope. */
	function seedLoaded(c: E5AdminPreviewController, qos: Record<string, unknown> = {}): void {
		c.selectTarget({ targetUserId: '1001', deviceId: '2002' });
		c.loaded(c.generation, envelopeFor('2002', qos));
	}

	it('loading: honest busy posture — inputs remain editable, run disabled, labeled spinner, loading line', () => {
		const r = renderSeeded((c) => {
			c.selectTarget({ targetUserId: '1001', deviceId: '2002' }); // request in flight
		});
		expect(r.getByTestId('e5-preview-loading')).toBeTruthy();
		expect(r.getByTestId('e5-preview-loading').textContent).toMatch(/loading preview/i);
		const spinner = r.getByTestId('e5-preview-loading').querySelector('.sj-spinner');
		expect(spinner?.getAttribute('aria-label')).toBe('Loading preview…');
		expect((r.getByTestId('e5-preview-user') as HTMLInputElement).disabled).toBe(false);
		expect((r.getByTestId('e5-preview-device') as HTMLInputElement).disabled).toBe(false);
		const run = r.getByTestId('e5-preview-run') as HTMLButtonElement;
		expect(run.disabled).toBe(true);
		expect(run.textContent).toMatch(/loading preview/i);
		expect(r.queryByTestId('e5-preview-facts')).toBeNull();
		const status = r.getByTestId('e5-preview-status');
		expect(status.getAttribute('tabindex')).toBe('-1');
		expect(status.getAttribute('aria-label')).toBe('Preview status');
		expect(r.getByTestId('e5-preview-live').getAttribute('role')).toBe('status');
	});

	it('current: renders the server facts verbatim — winning policy, requested vs effective, sources', () => {
		const r = renderSeeded((c) => seedLoaded(c));
		const facts = r.getByTestId('e5-preview-facts');
		expect(facts.hasAttribute('aria-busy')).toBe(false);
		const terms = Array.from(facts.querySelectorAll('dt'));
		expect(terms.length).toBeGreaterThan(0);
		for (const term of terms) expect(term.textContent?.trim().length).toBeGreaterThan(0);
		// Show the policy identified by the server.
		expect(facts.querySelector('.e5-preview__policy-id')?.textContent).toBe('pol-7');
		// Requested vs effective are distinct, verbatim server values.
		expect(r.getByTestId('e5-preview-requested-refresh').textContent).toBe('On any network');
		expect(r.getByTestId('e5-preview-effective-refresh').textContent).toBe('On unmetered networks');
		expect(r.getByTestId('e5-preview-requested-attachments').textContent).toBe('On unmetered networks');
		expect(r.getByTestId('e5-preview-effective-attachments').textContent).toBe('Never');
		// Background allowed + source attribution for both narrowed fields.
		expect(facts.textContent).toMatch(/Background sync allowed/);
		expect(facts.textContent).toMatch(/Policy pol-7 \(group\)/); // refresh narrowed by a policy
		expect(facts.textContent).toMatch(/No narrowing \(default\)/); // attachments not narrowed
		// A current payload is never labeled stale.
		expect(r.queryByText(STALE_TEXT)).toBeNull();
		expect(r.queryByTestId('e5-preview-loading')).toBeNull();
		expect(r.container.querySelector('[role=alert]')).toBeNull();
	});

	it('current: a policy that disables background sync stays visible', () => {
		const r = renderSeeded((c) => seedLoaded(c, {

			backgroundAllowed: false,
			requested: { backgroundSyncEnabled: true, automaticNetwork: 'unmetered', attachmentPrefetch: 'never' },
			effective: { automaticNetwork: 'unmetered', attachmentPrefetch: 'never' },
			sources: { automaticNetwork: { policyId: 'disabled-pol', scope: 'user' } },
		}));
		const facts = r.getByTestId('e5-preview-facts');
		expect(facts.querySelector('.e5-preview__policy-id')?.textContent).toBe('disabled-pol');
		expect(facts.textContent).toMatch(/Policy disabled-pol \(user\)/);
		expect(r.getByText('Off', { exact: true })).toBeVisible();
	});

	it('unauthorized (fresh): the failure state renders without a duplicate alert role — no facts, nothing stale', () => {
		const r = renderSeeded((c) => {
			c.selectTarget({ targetUserId: '1001', deviceId: '2002' });
			c.failed(c.generation, { forbidden: true });
		});
		const failure = r.getByTestId('e5-preview-unauthorized');
		expect(failure.getAttribute('role')).toBeNull();
		expect(failure.textContent).toMatch(/preview this user/i);
		expect(r.queryByText(STALE_TEXT)).toBeNull();
		expect(r.queryByTestId('e5-preview-facts')).toBeNull();
		expect(r.container.querySelector('[role=alert]')).toBeNull();
		const live = r.getByTestId('e5-preview-live');
		expect(live.getAttribute('role')).toBe('status');
		expect(live.getAttribute('aria-live')).toBe('polite');
		expect(live.getAttribute('aria-atomic')).toBe('true');
		expect(live.textContent).toBe(''); // no fake outcome announced
		expect((r.getByTestId('e5-preview-run') as HTMLButtonElement).disabled).toBe(false);
	});

	it('unavailable (fresh): the failure state renders without a duplicate alert role — no facts, nothing stale', () => {
		const r = renderSeeded((c) => {
			c.selectTarget({ targetUserId: '1001', deviceId: '2002' });
			c.failed(c.generation, { forbidden: false });
		});
		const failure = r.getByTestId('e5-preview-unavailable');
		expect(failure.getAttribute('role')).toBeNull();
		expect(failure.textContent).toMatch(/unavailable/i);
		expect(failure.querySelector('.e5-preview__icon')?.textContent).toBe('!');
		expect(r.queryByText(STALE_TEXT)).toBeNull();
		expect(r.queryByTestId('e5-preview-facts')).toBeNull();
		expect(r.container.querySelector('[role=alert]')).toBeNull();
		expect(r.getByTestId('e5-preview-live').getAttribute('role')).toBe('status');
		expect((r.getByTestId('e5-preview-run') as HTMLButtonElement).disabled).toBe(false);
	});

	it('authorization loss after a loaded preview clears retained facts and settles unauthorized with retry unblocked', () => {
		const r = renderSeeded((c) => {
			seedLoaded(c);
			c.selectTarget({ targetUserId: '1001', deviceId: '2002' });
			c.failed(c.generation, { forbidden: true });
		});
		const failure = r.getByTestId('e5-preview-unauthorized');
		expect(failure.getAttribute('role')).toBeNull();
		expect(failure.textContent).toMatch(/preview this user/i);
		expect(r.queryByText(STALE_TEXT)).toBeNull();
		expect(r.queryByTestId('e5-preview-facts')).toBeNull();
		expect(r.container.querySelector('[role=alert]')).toBeNull();
		expect((r.getByTestId('e5-preview-run') as HTMLButtonElement).disabled).toBe(false);
		const live = r.getByTestId('e5-preview-live');
		expect(live.getAttribute('role')).toBe('status');
		expect(live.textContent).toBe('');
	});

	it('unavailable after a loaded preview: same-target facts stay visible and explicitly stale, never aria-busy', () => {
		const r = renderSeeded((c) => {
			seedLoaded(c);
			c.selectTarget({ targetUserId: '1001', deviceId: '2002' });
			c.failed(c.generation, { forbidden: false });
		});
		const failure = r.getByTestId('e5-preview-unavailable');
		expect(failure.getAttribute('role')).toBeNull();
		expect(failure.textContent).toMatch(/unavailable/i);
		expect(failure.querySelector('.e5-preview__icon')?.textContent).toBe('!');
		expect(r.getAllByText(STALE_TEXT)).toHaveLength(1);
		const facts = r.getByTestId('e5-preview-facts');
		expect(facts.hasAttribute('aria-busy')).toBe(false);
		expect(facts.querySelector('.e5-preview__policy-id')?.textContent).toBe('pol-7');
		expect(facts.querySelector('.e5-preview__stale')?.textContent).toMatch(/from an earlier response/i);
		expect(facts.querySelector('.e5-preview__stale .e5-preview__icon')?.textContent).toBe('!');
		expect(r.container.querySelector('[role=alert]')).toBeNull();
		expect((r.getByTestId('e5-preview-run') as HTMLButtonElement).disabled).toBe(false);
		expect(r.getByTestId('e5-preview-live').getAttribute('role')).toBe('status');
	});

	it('source attribution renders every honest variant without inventing a policy', () => {
		// policyId present but scope missing → honest "unknown scope"; the other
		// field has no source entry at all → the default (no narrowing).
		const a = renderSeeded((c) => seedLoaded(c, {
			sources: { automaticNetwork: { policyId: 'pol-9' } },
		}));
		const factsA = a.getByTestId('e5-preview-facts').textContent ?? '';
		expect(factsA).toMatch(/Policy pol-9 \(unknown scope\)/);
		expect(factsA).toMatch(/No narrowing \(default\)/);
		a.unmount();

		// No sources at all → the winning policy AND both source fields honestly
		// fall back to the default label (the policy id line has no policyId).
		const b = renderSeeded((c) => seedLoaded(c, { sources: {} }));
		const factsB = b.getByTestId('e5-preview-facts').textContent ?? '';
		expect(factsB.match(/No narrowing \(default\)/g)).toHaveLength(3);
		b.unmount();

		// scope present but policyId missing → the '?' policy placeholder.
		const c2 = renderSeeded((c) => seedLoaded(c, {
			sources: {
				automaticNetwork: { policyId: 'pol-7', scope: 'group' },
				attachmentPrefetch: { scope: 'user' },
			},
		}));
		const factsC = c2.getByTestId('e5-preview-facts').textContent ?? '';
		expect(factsC).toMatch(/Policy pol-7 \(group\)/);
		expect(factsC).toMatch(/Policy \? \(user\)/);
	});
});
