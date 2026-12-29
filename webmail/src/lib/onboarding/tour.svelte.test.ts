import { describe, it, expect, beforeEach, vi } from 'vitest';
import {
	seenKey, hasSeenTour, markTourSeen,
	tourRequest, requestTour, consumeRequest,
	shouldAutoRequestTour,
	tourUi,
	createTourRun,
} from './tour.svelte';
import type { TourStep } from './steps';
import { requestTour as requestFromShell, tourRequest as shellRequest } from './request.svelte';

describe('tour store — seen flag', () => {
	beforeEach(() => {
		localStorage.clear();
		consumeRequest();
	});

	it('keys per email', () => {
		expect(seenKey('a@x.test')).toBe('sj-welcome-tour:a@x.test');
	});

	it('round-trips, scoped per email', () => {
		expect(hasSeenTour('a@x.test')).toBe(false);
		markTourSeen('a@x.test');
		expect(hasSeenTour('a@x.test')).toBe(true);
		expect(hasSeenTour('b@x.test')).toBe(false);
	});

	it('treats a blank email as a missing identity', () => {
		markTourSeen('   ');
		expect(localStorage.getItem(seenKey('   '))).toBeNull();
		expect(hasSeenTour('   ')).toBe(true);
	});
});

describe('tour store — request signal', () => {
	beforeEach(() => consumeRequest());

	it('consumes the original shell request when the tour becomes available', () => {
		requestFromShell();
		expect(tourRequest).toBe(shellRequest);
		expect(tourRequest.pending).toBe(true);
		consumeRequest();
		expect(shellRequest.pending).toBe(false);
	});

	it('requestTour sets pending + force; consumeRequest clears', () => {
		requestTour(true);
		expect(tourRequest.pending).toBe(true);
		expect(tourRequest.force).toBe(true);
		consumeRequest();
		expect(tourRequest.pending).toBe(false);
	});

	it('keeps the replay trigger when duplicate automatic landings arrive, then releases it', () => {
		const trigger = document.createElement('button');
		document.body.append(trigger);
		try {
			trigger.focus();
			requestTour(true);
			requestFromShell(false);
			requestFromShell(false);
			expect(tourRequest.trigger).toBe(trigger);
			expect(tourRequest.force).toBe(true);
			consumeRequest();
			expect(tourRequest.trigger).toBeNull();
			requestFromShell(false);
			expect(tourRequest).toMatchObject({ pending: true, force: false, trigger: null });
		} finally {
			consumeRequest();
			trigger.remove();
		}
	});
});

describe('tour store — shouldAutoRequestTour', () => {
	const base = { authInitializing: false, authenticated: true, pathname: '/inbox', email: 'a@x.test', alreadyRequested: false };

	it('true on the happy path', () => {
		expect(shouldAutoRequestTour(base)).toBe(true);
	});
	it('false while auth initializing', () => {
		expect(shouldAutoRequestTour({ ...base, authInitializing: true })).toBe(false);
	});
	it('false when unauthenticated', () => {
		expect(shouldAutoRequestTour({ ...base, authenticated: false })).toBe(false);
	});
	it('false off the inbox route', () => {
		expect(shouldAutoRequestTour({ ...base, pathname: '/calendar' })).toBe(false);
	});
	it('requires an inbox path segment', () => {
		expect(shouldAutoRequestTour({ ...base, pathname: '/inbox-old' })).toBe(false);
		expect(shouldAutoRequestTour({ ...base, pathname: '/inbox/' })).toBe(true);
		expect(shouldAutoRequestTour({ ...base, pathname: '/inbox/thread' })).toBe(true);
	});
	it('false without an email', () => {
		expect(shouldAutoRequestTour({ ...base, email: undefined })).toBe(false);
		expect(shouldAutoRequestTour({ ...base, email: '   ' })).toBe(false);
	});
	it('false once already requested', () => {
		expect(shouldAutoRequestTour({ ...base, alreadyRequested: true })).toBe(false);
	});
});

describe('tour store — tourUi', () => {
	it('active is false by default', () => {
		expect(tourUi.active).toBe(false);
	});
});

const steps: TourStep[] = [
	{ id: 'apps', target: '[data-tour="apps"]', placement: 'right', titleKey: 'a', bodyKey: 'b' },
	{ id: 'compose', target: '[data-tour="compose"]', placement: 'right', titleKey: 'c', bodyKey: 'd' },
	{ id: 'search', target: '[data-tour="search"]', placement: 'bottom', titleKey: 'e', bodyKey: 'f' },
];

describe('createTourRun', () => {
	it('owns an exact per-run step set and forward/back transitions', () => {
		const persisted: string[] = [];
		const run = createTourRun((email) => persisted.push(email));
		run.beginResolving('auto', null);
		run.start({ userEmail: 'a@x.test', pathname: '/inbox', steps });
		expect(run.state.phase).toBe('active');
		expect(run.current?.id).toBe('apps');
		run.next();
		expect(run.current?.id).toBe('compose');
		run.back();
		expect(run.current?.id).toBe('apps');
		expect(persisted).toEqual([]);
	});

	it('suspends and resumes either the same or next logical step', () => {
		const run = createTourRun();
		run.beginResolving('auto', null);
		run.start({ userEmail: 'a@x.test', pathname: '/inbox', steps });
		run.suspend(false);
		expect(run.state.phase).toBe('suspended');
		run.resume();
		expect(run.current?.id).toBe('apps');
		run.suspend(true);
		run.resume();
		expect(run.current?.id).toBe('compose');
	});

	it('persists only terminal outcomes, never a zero-anchor resolution', () => {
		const persisted: string[] = [];
		const run = createTourRun((email) => persisted.push(email));
		run.beginResolving('auto', null);
		run.start({ userEmail: 'a@x.test', pathname: '/inbox', steps: [] });
		expect(run.state.phase).toBe('idle');
		expect(persisted).toEqual([]);

		run.beginResolving('auto', null);
		run.start({ userEmail: 'a@x.test', pathname: '/inbox', steps });
		run.skip();
		expect(run.state.phase).toBe('skipped');
		expect(persisted).toEqual(['a@x.test']);
	});

	it('commits the first terminal outcome only, including when advancing past the last suspended step', () => {
		const persisted: string[] = [];
		const run = createTourRun((email) => persisted.push(email));
		run.beginResolving('auto', null);
		run.start({ userEmail: 'a@x.test', pathname: '/inbox', steps });
		run.next();
		run.next();
		run.suspend(true);
		run.resume();
		run.skip();
		run.failSafe();
		expect(run.state.phase).toBe('completed');
		expect(persisted).toEqual(['a@x.test']);
		expect(tourUi.active).toBe(false);
	});

	it('drops the previous identity and ignores late events after cancellation', () => {
		const persisted: string[] = [];
		const run = createTourRun((email) => persisted.push(email));
		const input = { userEmail: 'a@x.test', pathname: '/inbox', steps };
		run.beginResolving('auto', null);
		run.start(input);
		run.skip();
		run.beginResolving('replay', null);
		run.failSafe();
		expect(run.state).toMatchObject({ phase: 'resolving', userEmail: '', startPath: '' });
		run.cancelResolution();
		run.start(input);
		run.complete();
		expect(run.state.phase).toBe('idle');
		expect(tourUi.active).toBe(false);
		expect(persisted).toEqual(['a@x.test']);
	});

	it('rejects a blank identity and ignores duplicate resolution callbacks once active', () => {
		const run = createTourRun();
		run.beginResolving('auto', null);
		run.start({ userEmail: '   ', pathname: '/inbox', steps });
		expect(run.state.phase).toBe('idle');
		expect(tourUi.active).toBe(false);

		run.beginResolving('auto', null);
		run.start({ userEmail: 'a@x.test', pathname: '/inbox', steps });
		run.next();
		run.start({ userEmail: 'b@x.test', pathname: '/inbox', steps });
		run.cancelResolution();
		expect(run.state).toMatchObject({ phase: 'active', userEmail: 'a@x.test', index: 1 });
		run.reset();
	});

	it('restores focus only for an explicit replay', () => {
		const trigger = document.createElement('button');
		document.body.appendChild(trigger);
		const focus = vi.spyOn(trigger, 'focus');
		const run = createTourRun();
		run.beginResolving('replay', trigger);
		run.start({ userEmail: 'a@x.test', pathname: '/inbox', steps });
		run.complete();
		expect(focus).toHaveBeenCalledOnce();

		focus.mockClear();
		run.beginResolving('auto', trigger);
		run.start({ userEmail: 'a@x.test', pathname: '/inbox', steps });
		run.complete();
		expect(focus).not.toHaveBeenCalled();
	});
});
