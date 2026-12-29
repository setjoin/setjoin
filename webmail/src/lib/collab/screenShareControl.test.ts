import { describe, expect, it } from 'vitest';
import {
	initialScreenShare,
	stepScreenShare,
	type ScreenShareEvent,
	type ScreenShareResult,
	type ScreenShareState,
} from './screenShareControl';

function refused(state: ScreenShareState, event: ScreenShareEvent, outcome: ScreenShareResult['outcome']) {
	const result = stepScreenShare(state, event);
	expect(result.outcome).toBe(outcome);
	expect(result.state).toBe(state);
	expect(Object.isFrozen(result)).toBe(true);
}

for (const kind of ['call', 'channel-meeting'] as const) {
	describe(`G11 ${kind}`, () => {
		const scope = { kind, meetingId: 17 };
		const idle = initialScreenShare(scope);
		const grant = {
			...scope, type: 'authorize', generation: 1, revision: idle.revision,
			presenterId: 10, windowId: 'marked-a', eligibleControllers: [20, 30],
		} as const;
		const ready = stepScreenShare(idle, grant).state;
		const presenter = { ...scope, generation: 1, actorId: 10 };
		const start = {
			...presenter, type: 'start', revision: ready.revision, surface: 'window', windowId: 'marked-a',
		} as const;
		const sharing = stepScreenShare(ready, start).state;
		const request = {
			...scope, generation: 1, actorId: 20, type: 'request-control', revision: sharing.revision,
		} as const;
		const pending = stepScreenShare(sharing, request).state;
		const approve = {
			...presenter, type: 'grant-control', targetId: 20, revision: pending.revision,
		} as const;
		const controlled = stepScreenShare(pending, approve).state;

		it('requires an explicit start by the named presenter for the exact window', () => {
			expect(stepScreenShare(idle, grant)).toMatchObject({
				outcome: 'authorized', visibleWindowId: null, state: { phase: 'ready', controllerId: null },
			});
			refused(idle, start, 'stale');
			refused(ready, { ...start, actorId: 20 }, 'not-presenter');
			refused(ready, { ...start, windowId: 'marked-b' }, 'window-mismatch');
			for (const surface of ['monitor', 'browser'] as const) {
				refused(ready, { ...start, surface }, 'window-mismatch');
			}
			expect(stepScreenShare(ready, start)).toMatchObject({
				outcome: 'started', visibleWindowId: 'marked-a', state: { phase: 'sharing', controllerId: null },
			});
		});

		it('rejects malformed bindings and copies only frozen grant fields', () => {
			refused(idle, { ...grant, presenterId: 0 }, 'invalid-grant');
			refused(idle, { ...grant, eligibleControllers: [10] }, 'invalid-grant');
			refused(idle, { ...grant, eligibleControllers: [Number.NaN] }, 'invalid-grant');
			refused(idle, { ...grant, windowId: 'marked-a\nother' }, 'invalid-grant');
			const input = { ...grant, eligibleControllers: [20], otherWindows: ['private'] };
			const result = stepScreenShare(idle, input);
			input.eligibleControllers.push(30);
			expect(result.state.grant).toEqual({
				presenterId: 10, windowId: 'marked-a', eligibleControllers: [20],
			});
			for (const value of [idle, result, result.state, result.state.grant, result.state.grant?.eligibleControllers]) {
				expect(Object.isFrozen(value)).toBe(true);
			}
		});

		it('isolates meeting IDs and ordinary calls from channel meetings', () => {
			const otherKind = kind === 'call' ? 'channel-meeting' : 'call';
			refused(idle, { ...grant, kind: otherKind }, 'wrong-meeting');
			refused(sharing, { ...request, meetingId: 18 }, 'wrong-meeting');
			refused(pending, { ...approve, kind: otherKind }, 'wrong-meeting');
			refused(controlled, { ...scope, meetingId: 18, type: 'revoke', generation: 1 }, 'wrong-meeting');
		});

		it('requires a matching request and presenter approval, with one controller at a time', () => {
			refused(sharing, { ...approve, revision: sharing.revision }, 'no-matching-request');
			refused(sharing, { ...request, actorId: 40 }, 'ineligible');
			expect(stepScreenShare(sharing, request)).toMatchObject({
				outcome: 'control-requested', state: { requestedBy: 20, controllerId: null },
			});
			refused(pending, { ...approve, actorId: 20 }, 'not-presenter');
			refused(pending, { ...approve, targetId: 30 }, 'no-matching-request');
			refused(pending, { ...request, actorId: 30, revision: pending.revision }, 'control-busy');
			expect(stepScreenShare(pending, approve)).toMatchObject({
				outcome: 'control-granted', state: { requestedBy: null, controllerId: 20 },
			});
			refused(controlled, { ...request, actorId: 30, revision: controlled.revision }, 'control-busy');
			refused(controlled, { ...approve, targetId: 30, revision: controlled.revision }, 'control-busy');
			for (const type of ['reclaim', 'pause', 'stop'] as const) {
				refused(controlled, { ...presenter, type, actorId: 20 }, 'not-presenter');
			}
		});

		it('reclaims immediately and rejects delayed approval even for a repeated request', () => {
			for (const state of [pending, controlled]) {
				const result = stepScreenShare(state, { ...presenter, type: 'reclaim' });
				expect(result).toMatchObject({
					outcome: 'reclaimed', visibleWindowId: 'marked-a',
					state: { requestedBy: null, controllerId: null },
				});
				const again = stepScreenShare(result.state, { ...request, revision: result.state.revision }).state;
				expect(again.requestedBy).toBe(20);
				refused(again, approve, 'stale');
			}
		});

		it('hands control to another participant only after reclaim and fresh consent', () => {
			const reclaimed = stepScreenShare(controlled, { ...presenter, type: 'reclaim' }).state;
			const second = stepScreenShare(reclaimed, {
				...request, actorId: 30, revision: reclaimed.revision,
			}).state;
			expect(second).toMatchObject({ requestedBy: 30, controllerId: null });
			refused(second, { ...approve, revision: second.revision }, 'no-matching-request');
			const handoff = stepScreenShare(second, { ...approve, targetId: 30, revision: second.revision });
			expect(handoff).toMatchObject({
				outcome: 'control-granted', visibleWindowId: 'marked-a',
				state: { requestedBy: null, controllerId: 30 },
			});
			expect(controlled.controllerId).toBe(20);
		});

		it('pauses without exposing a window and resumes without restoring control', () => {
			const pause = stepScreenShare(controlled, { ...presenter, type: 'pause' });
			expect(pause).toMatchObject({
				outcome: 'paused', visibleWindowId: null, state: { phase: 'paused', controllerId: null },
			});
			const resume = { ...start, type: 'resume', revision: pause.state.revision } as const;
			refused(pause.state, { ...request, revision: pause.state.revision }, 'wrong-phase');
			refused(pause.state, { ...resume, windowId: 'marked-b' }, 'window-mismatch');
			expect(stepScreenShare(pause.state, resume)).toMatchObject({
				outcome: 'resumed', visibleWindowId: 'marked-a', state: { controllerId: null, requestedBy: null },
			});
		});

		it('requires stop, a fresh grant and a new window selection to switch presenters', () => {
			const next = {
				...grant, generation: 2, presenterId: 30, windowId: 'marked-b', eligibleControllers: [10],
			};
			refused(controlled, { ...next, revision: controlled.revision }, 'wrong-phase');
			const stop = stepScreenShare(controlled, { ...presenter, type: 'stop' });
			expect(stop).toMatchObject({
				outcome: 'stopped', visibleWindowId: null, state: { phase: 'idle', grant: null, controllerId: null },
			});
			refused(stop.state, { ...grant, revision: stop.state.revision }, 'stale');
			const fresh = stepScreenShare(stop.state, { ...next, revision: stop.state.revision }).state;
			refused(fresh, { ...presenter, type: 'stop' }, 'stale');
			refused(fresh, { ...scope, type: 'revoke', generation: 1 }, 'stale');
			const selection = { ...start, revision: fresh.revision, actorId: 30, generation: 2 };
			refused(fresh, selection, 'window-mismatch');
			expect(stepScreenShare(fresh, { ...selection, windowId: 'marked-b' })).toMatchObject({
				outcome: 'started', visibleWindowId: 'marked-b', state: { controllerId: null },
			});
		});

		it('drops the window, pending consent and control on revocation or source loss', () => {
			const paused = stepScreenShare(controlled, { ...presenter, type: 'pause' }).state;
			for (const state of [ready, pending, controlled, paused]) {
				for (const type of ['revoke', 'window-lost'] as const) {
					const result = stepScreenShare(state, { ...scope, type, generation: 1 });
					expect(result).toMatchObject({
						outcome: type === 'revoke' ? 'revoked' : 'window-lost', visibleWindowId: null,
						state: { phase: 'idle', grant: null, controllerId: null, requestedBy: null },
					});
					refused(result.state, approve, 'stale');
					refused(result.state, { ...start, type: 'resume', revision: result.state.revision }, 'stale');
				}
			}
			const revoked = stepScreenShare(idle, { ...scope, type: 'revoke', generation: 1 }).state;
			refused(revoked, { ...grant, revision: revoked.revision }, 'stale');
		});

		it('fences early window loss and ignores repeated teardown for a retired grant', () => {
			const loss = { ...scope, type: 'window-lost', generation: 1 } as const;
			const lost = stepScreenShare(idle, loss);
			expect(lost).toMatchObject({
				outcome: 'window-lost', visibleWindowId: null, state: { phase: 'idle', generation: 1 },
			});
			refused(lost.state, grant, 'stale');
			refused(lost.state, { ...grant, revision: lost.state.revision }, 'stale');
			refused(lost.state, loss, 'stale');
			refused(lost.state, { ...loss, type: 'revoke' }, 'stale');
			const next = stepScreenShare(lost.state, { ...grant, generation: 2, revision: lost.state.revision });
			expect(next.outcome).toBe('authorized');
			refused(next.state, loss, 'stale');
		});

		it('reconnects idle and rejects old grants, approvals and delayed authorization', () => {
			const offline = stepScreenShare(controlled, { ...scope, type: 'disconnect' });
			expect(offline).toMatchObject({
				outcome: 'disconnected', visibleWindowId: null,
				state: { phase: 'disconnected', grant: null, controllerId: null, requestedBy: null },
			});
			refused(offline.state, grant, 'wrong-phase');
			const online = stepScreenShare(offline.state, { ...scope, type: 'reconnect' });
			expect(online).toMatchObject({
				outcome: 'reconnected', visibleWindowId: null, state: { phase: 'idle', grant: null },
			});
			refused(online.state, approve, 'stale');
			refused(online.state, { ...grant, revision: online.state.revision }, 'stale');
			refused(online.state, { ...grant, generation: 2 }, 'stale');
			expect(stepScreenShare(online.state, { ...grant, generation: 2, revision: online.state.revision }))
				.toMatchObject({ outcome: 'authorized', visibleWindowId: null, state: { controllerId: null } });
		});
	});
}
