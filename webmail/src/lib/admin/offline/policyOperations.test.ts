import { describe, expect, it } from 'vitest';
import {
	createPolicyInstance,
	type PolicyInstance,
	type PolicyOperation,
	type PolicyResult,
} from './policyOperations';

function harness(initialAllowed = true) {
	let allowed = initialAllowed;
	const busy: boolean[] = [];
	const completed: PolicyResult[] = [];
	const instance = createPolicyInstance(
		() => allowed,
		(value) => {
			busy.push(value);
		},
		(outcome) => {
			completed.push(outcome);
		},
	);
	return {
		instance,
		busy,
		completed,
		setAllowed(value: boolean) {
			allowed = value;
		},
	};
}

function mustBegin(instance: PolicyInstance): PolicyOperation {
	const operation = instance.begin();
	if (!operation) throw new Error('Expected begin() to return an operation');
	return operation;
}

const resultCases: PolicyResult[] = [
	{ kind: 'saved', id: 21, name: 'North' },
	{ kind: 'deleted', id: 22, name: 'South' },
	{ kind: 'rejected' },
	{ kind: 'missing' },
	{ kind: 'unknown' },
	{ kind: 'denied' },
];

describe('createPolicyInstance', () => {
	it('tracks allowed() and makes retirement permanent with a synchronous abort', () => {
		const h = harness();
		expect(h.instance.isCurrent()).toBe(true);
		expect(h.instance.signal.aborted).toBe(false);

		h.setAllowed(false);
		expect(h.instance.isCurrent()).toBe(false);
		expect(h.instance.begin()).toBeUndefined();
		h.setAllowed(true);
		expect(h.instance.isCurrent()).toBe(true);

		let abortEvents = 0;
		let abortedInsideListener = false;
		h.instance.signal.addEventListener('abort', () => {
			abortEvents += 1;
			abortedInsideListener = h.instance.signal.aborted;
		});
		h.instance.retire();
		expect(abortedInsideListener).toBe(true);
		h.instance.retire();
		expect(abortEvents).toBe(1);
		expect(h.instance.signal.aborted).toBe(true);
		expect(h.instance.isCurrent()).toBe(false);
		expect(h.instance.begin()).toBeUndefined();
		expect(h.busy).toEqual([]);
		expect(h.completed).toEqual([]);
	});

	it('retires an active operation by aborting its own signal without publishing', () => {
		const h = harness();
		const operation = mustBegin(h.instance);
		expect(h.busy).toEqual([true]);
		let abortEvents = 0;
		h.instance.signal.addEventListener('abort', () => {
			abortEvents += 1;
		});

		h.instance.retire();

		expect(h.instance.signal.aborted).toBe(true);
		expect(abortEvents).toBe(1);
		expect(h.busy).toEqual([true, false]);
		expect(operation.current()).toBe(false);
		expect(h.instance.isCurrent()).toBe(false);

		h.setAllowed(false);
		h.setAllowed(true);
		operation.finish({ kind: 'saved', id: 7, name: 'Primary' });
		h.instance.retire();
		expect(h.busy).toEqual([true, false]);
		expect(abortEvents).toBe(1);
		expect(h.completed).toEqual([]);
		expect(h.instance.begin()).toBeUndefined();
	});

	it('keeps two instances independent through retirement', () => {
		let allowed = false;
		const firstBusy: boolean[] = [];
		const firstCompleted: PolicyResult[] = [];
		const secondBusy: boolean[] = [];
		const secondCompleted: PolicyResult[] = [];
		const first = createPolicyInstance(
			() => allowed,
			(value) => {
				firstBusy.push(value);
			},
			(outcome) => {
				firstCompleted.push(outcome);
			},
		);
		const second = createPolicyInstance(
			() => allowed,
			(value) => {
				secondBusy.push(value);
			},
			(outcome) => {
				secondCompleted.push(outcome);
			},
		);
		expect(first.begin()).toBeUndefined();
		expect(second.begin()).toBeUndefined();

		allowed = true;
		const firstOperation = mustBegin(first);
		const secondOperation = mustBegin(second);
		expect(firstBusy).toEqual([true]);
		expect(secondBusy).toEqual([true]);

		first.retire();
		expect(first.signal.aborted).toBe(true);
		expect(second.signal.aborted).toBe(false);
		expect(firstBusy).toEqual([true, false]);
		expect(secondBusy).toEqual([true]);
		expect(firstOperation.current()).toBe(false);
		expect(secondOperation.current()).toBe(true);

		secondOperation.finish({ kind: 'deleted', id: 9, name: 'Nine' });
		expect(firstCompleted).toEqual([]);
		expect(secondCompleted).toEqual([{ kind: 'deleted', id: 9, name: 'Nine' }]);
	});

	it('ignores stale handles before and after same-session replacement', () => {
		let allowed = true;
		const oldBusy: boolean[] = [];
		const oldCompleted: PolicyResult[] = [];
		const oldInstance = createPolicyInstance(
			() => allowed,
			(value) => {
				oldBusy.push(value);
			},
			(outcome) => {
				oldCompleted.push(outcome);
			},
		);
		const oldOperation = mustBegin(oldInstance);

		allowed = false;
		expect(oldOperation.current()).toBe(false);
		oldOperation.finish({ kind: 'missing' });
		expect(oldBusy).toEqual([true]);
		expect(oldCompleted).toEqual([]);

		allowed = true;
		expect(oldOperation.current()).toBe(true);
		expect(oldInstance.begin()).toBeUndefined();

		oldInstance.retire();
		const newBusy: boolean[] = [];
		const newCompleted: PolicyResult[] = [];
		const newInstance = createPolicyInstance(
			() => allowed,
			(value) => {
				newBusy.push(value);
			},
			(outcome) => {
				newCompleted.push(outcome);
			},
		);
		const newOperation = mustBegin(newInstance);

		allowed = false;
		allowed = true;
		oldOperation.finish({ kind: 'saved', id: 4, name: 'Old' });
		expect(oldInstance.isCurrent()).toBe(false);
		expect(oldInstance.begin()).toBeUndefined();
		expect(oldOperation.current()).toBe(false);
		expect(oldBusy).toEqual([true, false]);
		expect(oldCompleted).toEqual([]);
		expect(newBusy).toEqual([true]);
		expect(newCompleted).toEqual([]);
		expect(newOperation.current()).toBe(true);

		newOperation.finish({ kind: 'denied' });
		expect(newCompleted).toEqual([{ kind: 'denied' }]);
		expect(newBusy).toEqual([true, false]);
	});

	it('blocks duplicate and reentrant begins while an operation is active', () => {
		const events: string[] = [];
		let reentrant: PolicyOperation | undefined;
		const instance: PolicyInstance = createPolicyInstance(
			() => true,
			(value) => {
				events.push(`busy:${value}`);
				if (value) reentrant = instance.begin();
			},
			(outcome) => {
				events.push(`complete:${outcome.kind}`);
			},
		);

		const operation = mustBegin(instance);
		expect(reentrant).toBeUndefined();
		expect(instance.begin()).toBeUndefined();
		expect(events).toEqual(['busy:true']);
		expect(operation.current()).toBe(true);

		operation.finish({ kind: 'saved', id: 2, name: 'Two' });
		expect(events).toEqual(['busy:true', 'busy:false', 'complete:saved']);
		expect(operation.current()).toBe(false);
	});

	it('releases busy before completion and handles reentrant and duplicate writes', () => {
		let first: PolicyOperation | undefined;
		let successor: PolicyOperation | undefined;
		const events: string[] = [];
		const instance: PolicyInstance = createPolicyInstance(
			() => true,
			(value) => {
				events.push(`busy:${value}`);
			},
			(outcome) => {
				events.push(`complete:${outcome.kind}`);
				if (!first) throw new Error('Expected first operation before completion');
				first.finish({ kind: 'missing' });
				if (!successor) successor = instance.begin();
			},
		);

		first = mustBegin(instance);
		first.finish({ kind: 'rejected' });
		expect(events).toEqual(['busy:true', 'busy:false', 'complete:rejected', 'busy:true']);
		expect(first.current()).toBe(false);

		const next = successor;
		if (!next) throw new Error('Expected a reentrant successor operation');
		expect(next.current()).toBe(true);

		first.finish({ kind: 'saved', id: 100, name: 'Stale' });
		expect(events).toEqual(['busy:true', 'busy:false', 'complete:rejected', 'busy:true']);
		expect(next.current()).toBe(true);

		next.finish({ kind: 'saved', id: 12, name: 'Twelve' });
		expect(events).toEqual([
			'busy:true',
			'busy:false',
			'complete:rejected',
			'busy:true',
			'busy:false',
			'complete:saved',
		]);
	});

	it('assigns a fresh identity to each successive operation in one instance', () => {
		const h = harness();
		const first = mustBegin(h.instance);
		first.finish({ kind: 'saved', id: 1, name: 'One' });

		const second = mustBegin(h.instance);
		expect(second).not.toBe(first);
		expect(first.current()).toBe(false);
		expect(second.current()).toBe(true);

		first.finish({ kind: 'deleted', id: 2, name: 'Two' });
		expect(h.completed).toEqual([{ kind: 'saved', id: 1, name: 'One' }]);
		expect(h.busy).toEqual([true, false, true]);

		second.finish({ kind: 'rejected' });
		expect(h.completed).toEqual([
			{ kind: 'saved', id: 1, name: 'One' },
			{ kind: 'rejected' },
		]);
		expect(h.busy).toEqual([true, false, true, false]);
	});

	it.each(resultCases)('publishes each result class once and releases busy first', (result: PolicyResult) => {
		const events: string[] = [];
		const instance = createPolicyInstance(
			() => true,
			(value) => {
				events.push(`busy:${value}`);
			},
			(outcome) => {
				events.push(`complete:${outcome.kind}`);
			},
		);
		const operation = mustBegin(instance);

		operation.finish(result);
		expect(events).toEqual(['busy:true', 'busy:false', `complete:${result.kind}`]);
		expect(operation.current()).toBe(false);
		expect(instance.isCurrent()).toBe(true);

		operation.finish({ kind: 'unknown' });
		expect(events).toEqual(['busy:true', 'busy:false', `complete:${result.kind}`]);
	});
});
