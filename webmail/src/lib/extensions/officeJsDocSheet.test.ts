import { describe, expect, it, vi } from 'vitest';
import { createOfficeJsHost, type OfficeJsManifest } from './officeJsHost';
import {
	createOfficeJsDocSheet, type OfficeJsDocumentApproval, type OfficeJsDocumentEvent,
	type OfficeJsReceipt, type OfficeJsSave, type OfficeJsSelection, type OfficeJsSnapshot,
	type OfficeJsWrite
} from './officeJsDocSheet';

// Synthetic host profiles and receipts only. No original package is loaded here.
const identity = { tenantId: 'north', accountId: 'alice' };
const word = { host: 'Word', documentId: 'doc', rangeId: 'intro' } as const;
const excel = {
	host: 'Excel', documentId: 'book', worksheetId: 'sheet-1',
	rowIndex: 3, columnIndex: 2, rowCount: 2, columnCount: 2
} as const;
const slide = { host: 'PowerPoint', documentId: 'deck', slideId: 'slide-1', shapeId: 'title' } as const;
const samples = [
	{ target: word, before: 'Opening', after: '第一段\nSecond line' },
	{ target: excel, before: [[1, true], ['item', 0]], after: [[2, false], ['item', -1.5]] },
	{ target: slide, before: 'Draft', after: 'Review' }
] as const;

function approved(target: OfficeJsSelection, permission: OfficeJsDocumentApproval['permission'] = 'ReadWriteDocument') {
	const { host } = target;
	const manifest: OfficeJsManifest = {
		kind: 'office-js', id: 'example.' + host, source: 'https://example.org/pane',
		version: '1.2', minHostVersion: '16', host, requirements: { [host + 'Api']: '1.1' },
		commands: ['edit'], taskPanes: ['pane'], permissions: [permission], lifecycleHooks: []
	};
	const controller = createOfficeJsHost(manifest, {
		host, version: '16.1', matrix: { [host]: { '16.1': manifest } }
	}, identity);
	const approval = { identity, review: controller.review!, permission, target };
	return { controller, approval, manifest };
}

function saved({ requestId, baseRevision, target }: OfficeJsWrite) {
	return { requestId, baseRevision, target, status: 'saved', revision: baseRevision + 1 } as const;
}

const accept: OfficeJsSave = write => Promise.resolve(saved(write));
const initial: OfficeJsSnapshot = { target: word, revision: 4, value: 'Opening' };
const change: OfficeJsWrite = { target: word, requestId: 'op-1', baseRevision: 4, value: 'Edited' };

function running(save: OfficeJsSave = accept, permission: OfficeJsDocumentApproval['permission'] = 'ReadWriteDocument') {
	const { controller, approval, manifest } = approved(word, permission);
	const adapter = createOfficeJsDocSheet(controller, approval, save);
	const pane = adapter.open('taskPanes', 'pane', initial);
	pane.select(word);
	return { controller, adapter, pane, manifest };
}

describe('Office.js document selections', () => {
	for (const { target, before, after } of samples) {
		it(`selects, reads, saves and reopens a synthetic ${target.host} object in order`, async () => {
			const { controller, approval } = approved(target);
			let stored: OfficeJsSnapshot = { target, revision: 4, value: before };
			const save = vi.fn<OfficeJsSave>(async request => {
				stored = { target, revision: 5, value: request.value };
				return saved(request);
			});
			const adapter = createOfficeJsDocSheet(controller, approval, save);
			const pane = adapter.open('taskPanes', 'pane', stored);
			const events: OfficeJsDocumentEvent[] = [];
			const stop = pane.subscribe(event => events.push(event));
			const request = { ...change, target, value: after };
			expect(() => pane.read()).toThrow('not-selected');
			await expect(pane.write(request)).rejects.toMatchObject({ code: 'not-selected' });
			pane.select(target);
			expect(pane.read()).toEqual(stored);
			expect(Object.isFrozen(pane.read())).toBe(true);
			const pending = pane.write(request);
			expect(pane.read().value).toEqual(before);
			expect(events).toEqual([{ type: 'selected', target, revision: 4 }]);
			await expect(pending).resolves.toMatchObject({ type: 'changed', revision: 5, listenerFailures: 0 });
			expect(events).toEqual([
				{ type: 'selected', target, revision: 4 }, { type: 'changed', target, revision: 5 }
			]);
			expect(Object.isFrozen(events[1])).toBe(true);
			expect(pane.read()).toEqual({ target, revision: 5, value: after });
			stop();
			pane.select(target);
			expect(events).toHaveLength(2);
			pane.close();
			const reopened = adapter.open('commands', 'edit', stored);
			reopened.select(target);
			expect(reopened.read()).toEqual(stored);
			expect(save).toHaveBeenCalledTimes(1);
			expect(save.mock.calls[0][0]).toEqual(request);
			controller.uninstall();
		});
	}

	it('requires the exact live review, identity, host, permission and declared entry', () => {
		const { controller, approval } = approved(word);
		for (const patch of [
			{ review: { ...approval.review } }, { target: slide }, { permission: 'ReadDocument' as const }
		]) {
			expect(() => createOfficeJsDocSheet(controller, { ...approval, ...patch }, accept)).toThrow('permission-denied');
		}
		const adapter = createOfficeJsDocSheet(controller, approval, accept);
		expect(() => adapter.open('commands', 'pane', initial)).toThrow('permission-denied');
		expect(() => adapter.open('taskPanes', 'pane', { ...initial, target: slide })).toThrow('permission-denied');
		const other = approved(word);
		expect(() => createOfficeJsDocSheet(other.controller, {
			...other.approval, identity: { ...identity, accountId: 'bob' }
		}, accept)).toThrow('permission-denied');
	});

	it('keeps read, event and write rights separate', async () => {
		const save = vi.fn(accept);
		const reader = running(save, 'ReadDocument').pane;
		expect(reader.read()).toEqual(initial);
		await expect(reader.write(change)).rejects.toMatchObject({ code: 'permission-denied' });
		expect(save).not.toHaveBeenCalled();
		const writer = running(save, 'WriteDocument').pane;
		expect(() => writer.read()).toThrow('permission-denied');
		expect(() => writer.subscribe(vi.fn())).toThrow('permission-denied');
		await expect(writer.write(change)).resolves.toEqual({
			type: 'changed', target: word, revision: 5, listenerFailures: 0
		});
	});

	it('never widens the target, retains a failed selection or substitutes another object', async () => {
		const save = vi.fn(accept);
		for (const { target, before, after } of samples) {
			const { controller, approval } = approved(target);
			const adapter = createOfficeJsDocSheet(controller, approval, save);
			const pane = adapter.open('taskPanes', 'pane', { target, revision: 4, value: before });
			const wrong = target.host === 'Word' ? { ...target, rangeId: 'other' }
				: target.host === 'Excel' ? { ...target, columnCount: 3 } : { ...target, slideId: 'other' };
			for (const foreign of [wrong, { ...target, documentId: 'other' }, { ...target, fallback: true }]) {
				pane.select(target);
				await expect(pane.write({ ...change, target: foreign, value: after })).rejects.toMatchObject({
					code: 'permission-denied'
				});
				expect(() => pane.select(foreign)).toThrow('permission-denied');
				expect(() => pane.read()).toThrow('not-selected');
			}
		}
		expect(save).not.toHaveBeenCalled();
	});

	it('copies all Excel cells and rejects malformed rectangles, holes, formulas and extra operations', async () => {
		const target = { ...excel };
		const { controller, approval } = approved(target);
		const save = vi.fn(accept);
		const adapter = createOfficeJsDocSheet(controller, approval, save);
		target.columnIndex++;
		const values = [[1, 2], [3, 4]];
		const pane = adapter.open('commands', 'edit', { ...initial, target: excel, value: values });
		values[0][0] = 7;
		pane.select(excel);
		expect(pane.read().value).toEqual([[1, 2], [3, 4]]);
		const request = { ...change, target: excel, value: values };
		for (const patch of [
			{ value: 'text' }, { value: [[1, 2]] }, { value: [[1], [2, 3]] },
			{ value: [new Array<number>(2), [1, 2]] }, { value: [[NaN, 2], [3, 4]] },
			{ value: [['=A1', 2], [3, 4]] }, { value: [['@A1', 2], [3, 4]] },
			{ value: [[' \t=A1', 2], [3, 4]] }, { value: [['\t@A1', 2], [3, 4]] },
			{ value: [[' +A1', 2], [3, 4]] }, { value: [['\t-A1', 2], [3, 4]] },
			{ format: 'hidden' }, { fallback: 'Word' }
		]) {
			await expect(pane.write({ ...request, ...patch })).rejects.toMatchObject({ code: 'unsupported' });
		}
		expect(save).not.toHaveBeenCalled();
		const pending = pane.write(request);
		values[0][0] = 9;
		await pending;
		expect(pane.read().value).toEqual([[7, 2], [3, 4]]);
		expect(Object.isFrozen(pane.read().value[0])).toBe(true);
		expect(Object.isFrozen(save.mock.calls[0][0].target)).toBe(true);
	});

	it('refuses invalid coordinates, control characters and unsupported payloads before dispatch', async () => {
		for (const target of [
			{ ...excel, rowIndex: -1 }, { ...excel, columnIndex: 16383 }, { ...excel, rowCount: 0 },
			{ ...word, rangeId: 'id\n' }, { ...slide, shapeId: '' }
		]) {
			const { controller, approval } = approved(target);
			expect(() => createOfficeJsDocSheet(controller, approval, accept)).toThrow('unsupported');
		}
		const save = vi.fn(accept);
		const { pane } = running(save);
		for (const patch of [
			{ value: 'a\u0000b' }, { requestId: 'x\r' }, { baseRevision: 1.5 }, { value: [[1]] }
		]) {
			await expect(pane.write({ ...change, ...patch })).rejects.toMatchObject({ code: 'unsupported' });
		}
		expect(save).not.toHaveBeenCalled();
	});
});

describe('Office.js conditional write receipts and teardown', () => {
	it('binds approval and opening to the declared target and snapshot data', () => {
		const { controller, approval } = approved(word);
		const target = new Proxy(word, {
			get: (item, key) => key === 'rangeId' ? 'other' : Reflect.get(item, key)
		});
		const adapter = createOfficeJsDocSheet(controller, { ...approval, target }, accept);
		const foreign = { ...initial, target: { ...word, rangeId: 'other' } };
		expect(() => adapter.open('commands', 'edit', foreign)).toThrow('permission-denied');
		const get = vi.fn(() => { throw new Error('unexpected property read'); });
		const pane = adapter.open('commands', 'edit', new Proxy(initial, { get }));
		pane.select(word);
		expect(pane.read()).toEqual(initial);
		expect(get).not.toHaveBeenCalled();
	});

	it('never publishes a receipt whose own request ID differs from its property reads', async () => {
		const ok = saved(change);
		const receipt = new Proxy({ ...ok, requestId: 'other' }, {
			get: (_, key) => Reflect.get(ok, key)
		});
		const { pane, adapter } = running(async () => receipt);
		const listener = vi.fn();
		pane.subscribe(listener);
		await expect(pane.write(change)).rejects.toMatchObject({ code: 'uncertain' });
		expect(listener).not.toHaveBeenCalled();
		expect(() => pane.read()).toThrow('revoked');
		const reopened = adapter.open('commands', 'edit', initial);
		reopened.select(word);
		expect(reopened.read()).toEqual(initial);
	});

	it('does not advance the shared revision if the entry closes during receipt inspection', async () => {
		const receipt = new Proxy(saved(change), {
			ownKeys(item) {
				pane.close();
				return Reflect.ownKeys(item);
			}
		});
		const { pane, adapter } = running(async () => receipt);
		const sibling = adapter.open('commands', 'edit', initial);
		sibling.select(word);
		await expect(pane.write(change)).rejects.toMatchObject({ code: 'revoked' });
		expect(sibling.read()).toEqual(initial);
	});

	it('validates and dispatches the same own data values without consulting proxy reads', async () => {
		const save = vi.fn(accept);
		const { pane } = running(save);
		const foreign = new Proxy({ ...word, rangeId: 'other' }, {
			get: (_, key) => Reflect.get(word, key)
		});
		await expect(pane.write({ ...change, target: foreign })).rejects.toMatchObject({ code: 'permission-denied' });
		const get = vi.fn(() => { throw new Error('unexpected property read'); });
		const request = new Proxy(change, { get });
		await expect(pane.write(request)).resolves.toMatchObject({ revision: 5 });
		expect(get).not.toHaveBeenCalled();
		expect(save).toHaveBeenCalledOnce();
		expect(save.mock.calls[0][0]).toEqual(change);
	});

	it('rejects a receipt matching a newer snapshot already opened by a sibling', async () => {
		const { pane, adapter } = running();
		const listener = vi.fn();
		pane.subscribe(listener);
		const pending = pane.write(change);
		const sibling = adapter.open('commands', 'edit', { ...initial, revision: 5, value: 'Concurrent edit' });
		await expect(pending).rejects.toMatchObject({ code: 'conflict' });
		expect(listener).not.toHaveBeenCalled();
		sibling.select(word);
		expect(sibling.read().value).toBe('Concurrent edit');
	});

	it('serializes sibling writes, fences stale snapshots and consumes each dispatched ID once', async () => {
		const save = vi.fn(accept);
		const { pane, adapter } = running(save);
		const sibling = adapter.open('commands', 'edit', initial);
		sibling.select(word);
		const next = { ...change, requestId: 'op-2' };
		await expect(pane.write({ ...change, baseRevision: 3 })).rejects.toMatchObject({ code: 'conflict' });
		expect(save).not.toHaveBeenCalled();
		const pending = pane.write(change);
		await expect(sibling.write(next)).rejects.toMatchObject({ code: 'busy' });
		await pending;
		await expect(sibling.write(next)).rejects.toMatchObject({ code: 'conflict' });
		expect(() => sibling.read()).toThrow('conflict');
		expect(() => adapter.open('commands', 'edit', initial)).toThrow('conflict');
		await expect(pane.write({ ...change, baseRevision: 5 })).rejects.toMatchObject({ code: 'duplicate' });
		expect(save).toHaveBeenCalledTimes(1);
		await expect(pane.write({ ...next, baseRevision: 5 })).resolves.toMatchObject({ revision: 6 });
		expect(save).toHaveBeenCalledTimes(2);
	});

	for (const status of ['conflict', 'failed', 'unsupported'] as const) {
		it(`reports ${status}, emits no change and refuses replay after reopening`, async () => {
			const save = vi.fn<OfficeJsSave>(async ({ target, baseRevision, requestId }) =>
				({ target, baseRevision, requestId, status }));
			const { pane, adapter } = running(save);
			const listener = vi.fn();
			pane.subscribe(listener);
			await expect(pane.write(change)).rejects.toMatchObject({ code: status });
			expect(listener).not.toHaveBeenCalled();
			expect(() => pane.read()).toThrow('revoked');
			const reopened = adapter.open('commands', 'edit', initial);
			reopened.select(word);
			await expect(reopened.write(change)).rejects.toMatchObject({ code: 'duplicate' });
			expect(save).toHaveBeenCalledTimes(1);
		});
	}

	it('treats lost, partial, stale and unrelated receipts as uncertain without a retry', async () => {
		const ok = saved(change);
		for (const receipt of [
			null, { ...ok, target: slide }, { ...ok, requestId: 'other' }, { ...ok, baseRevision: 3 },
			{ ...ok, revision: 4 }, { ...ok, status: 'partial' }, { ...ok, fallback: true },
			{ ...ok, status: 'failed' }, { target: word, requestId: 'op-1', baseRevision: 4, status: 'saved' }
		]) {
			const save = vi.fn<OfficeJsSave>(() => receipt
				? Promise.resolve(receipt as OfficeJsReceipt) : Promise.reject(new Error('transport')));
			const { pane } = running(save);
			const listener = vi.fn();
			pane.subscribe(listener);
			await expect(pane.write(change)).rejects.toMatchObject({ code: 'uncertain' });
			await expect(pane.write(change)).rejects.toMatchObject({ code: 'revoked' });
			expect(save).toHaveBeenCalledTimes(1);
			expect(listener).not.toHaveBeenCalled();
		}
	});

	it('keeps the committed revision when an observer fails', async () => {
		const { pane } = running();
		const observer = vi.fn();
		pane.subscribe(() => { throw new Error('observer'); });
		pane.subscribe(observer);
		await expect(pane.write(change)).resolves.toMatchObject({ revision: 5, listenerFailures: 1 });
		expect(observer).toHaveBeenCalledOnce();
		expect(pane.read().revision).toBe(5);
	});

	for (const cause of ['close', 'revoke'] as const) {
		it(`preserves the committed result and stops delivery on ${cause} inside a changed listener`, async () => {
			const save = vi.fn(accept);
			const { pane, controller } = running(save);
			const first = vi.fn((event: OfficeJsDocumentEvent) => {
				if (event.type !== 'changed') return;
				if (cause === 'close') pane.close();
				else controller.revokePermission('ReadWriteDocument');
			});
			const late = vi.fn();
			pane.subscribe(first);
			pane.subscribe(late);
			await expect(pane.write(change)).resolves.toEqual({
				type: 'changed', target: word, revision: 5, listenerFailures: 0
			});
			expect(first).toHaveBeenCalledOnce();
			expect(late).not.toHaveBeenCalled();
			expect(save).toHaveBeenCalledOnce();
			expect(() => pane.read()).toThrow('revoked');
		});
	}

	it('stops delivery inside an event and retires all sibling entries on revocation', () => {
		const { pane, controller, adapter } = running();
		const sibling = adapter.open('commands', 'edit', initial);
		sibling.select(word);
		const late = vi.fn();
		pane.subscribe(() => controller.revokePermission('ReadWriteDocument'));
		pane.subscribe(late);
		expect(() => pane.select(word)).toThrow('revoked');
		expect(late).not.toHaveBeenCalled();
		expect(() => sibling.read()).toThrow('revoked');
		expect(() => adapter.open('commands', 'edit', initial)).toThrow('revoked');
	});

	it('releases a closed entry immediately without clearing the next pending write', async () => {
		const save = vi.fn<OfficeJsSave>(() => new Promise<OfficeJsReceipt>(() => {}));
		const { pane, adapter } = running(save);
		const sibling = adapter.open('commands', 'edit', initial);
		sibling.select(word);
		const first = pane.write(change);
		pane.close();
		const second = sibling.write({ ...change, requestId: 'op-2' });
		expect(save).toHaveBeenCalledTimes(2);
		await expect(first).rejects.toMatchObject({ code: 'revoked' });
		await expect(sibling.write({ ...change, requestId: 'op-3' })).rejects.toMatchObject({ code: 'busy' });
		sibling.close();
		await expect(second).rejects.toMatchObject({ code: 'revoked' });
	});

	for (const cause of ['close', 'revoke', 'replace', 'sign-out', 'uninstall'] as const) {
		it(`aborts synchronously on ${cause} and ignores a late success even if the port never cancels`, async () => {
			let finish!: (receipt: OfficeJsReceipt) => void;
			const save = vi.fn<OfficeJsSave>(() => new Promise<OfficeJsReceipt>(resolve => { finish = resolve; }));
			const { pane, adapter, controller, manifest } = running(save);
			const sibling = adapter.open('commands', 'edit', initial);
			sibling.select(word);
			const listener = vi.fn();
			pane.subscribe(listener);
			const pending = pane.write(change);
			const signal = save.mock.calls[0][1];
			const reenter = vi.fn(() => sibling.read());
			signal.addEventListener('abort', () => {
				if (cause === 'close') reenter();
				else expect(reenter).toThrow('revoked');
			});
			switch (cause) {
				case 'close': pane.close(); break;
				case 'revoke': controller.revokePermission('ReadWriteDocument'); break;
				case 'replace': controller.replaceManifest({ ...manifest, version: '2.0' }); break;
				case 'sign-out': controller.changeIdentity(null); break;
				case 'uninstall': controller.uninstall(); break;
			}
			expect(signal.aborted).toBe(true);
			expect(reenter).toHaveBeenCalledOnce();
			expect(() => pane.read()).toThrow('revoked');
			expect(() => pane.subscribe(listener)).toThrow('revoked');
			await expect(pending).rejects.toMatchObject({ code: 'revoked' });
			finish(saved(change));
			await expect(pane.write(change)).rejects.toMatchObject({ code: 'revoked' });
			expect(listener).not.toHaveBeenCalled();
			expect(save).toHaveBeenCalledTimes(1);
		});
	}
});
