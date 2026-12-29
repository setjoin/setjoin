import { describe, expect, it } from 'vitest';
import { reconcileNote, type NoteChange, type NoteEvent, type NoteSource } from './dualEndpointSync';

const source: NoteSource = { mailboxId: 'box-a', itemId: 'note-42', surface: 'private' };
const imported = {
	source, origin: 'classic', kind: 'create', vector: { classic: 1, setjoin: 0 }, body: 'Original'
} as const;
const local = {
	source, origin: 'setjoin', kind: 'edit', vector: { classic: 1, setjoin: 1 }, body: 'Local'
} as const;
const remote = {
	source, origin: 'classic', kind: 'edit', vector: { classic: 2, setjoin: 0 }, body: 'Remote'
} as const;
const deleted = {
	source, origin: 'classic', kind: 'delete', vector: { classic: 2, setjoin: 0 }
} as const;

function review(...journal: NoteEvent[]) {
	const result = reconcileNote(source, [source], journal);
	if (result.state === 'revoked') throw new Error('Unexpected loss of fixture access');
	return result;
}

describe('synthetic Classic and Setjoin notes', () => {
	it('attributes create, edit and causal delete to the original item and writer', () => {
		const removal: NoteChange = { ...deleted, vector: { classic: 2, setjoin: 1 } };
		expect(review(imported)).toMatchObject({
			state: 'present', versions: [imported], protocol: 'import-only', lastImported: imported.vector
		});
		expect(review(imported, local)).toMatchObject({
			state: 'present', versions: [local], lastImported: imported.vector
		});
		const result = review(imported, local, removal, imported, local, removal);
		expect(result).toMatchObject({
			state: 'deleted', lastImported: removal.vector,
			outcomes: ['accepted', 'accepted', 'accepted', 'duplicate', 'duplicate', 'duplicate']
		});
		expect(result.versions).toStrictEqual([removal]);
	});

	it('supports the reverse direction without inferring an import from a local creation', () => {
		const created = { ...imported, origin: 'setjoin', vector: { classic: 0, setjoin: 1 } } as const;
		const edited = { ...remote, vector: { classic: 1, setjoin: 1 } };
		const removed = { ...deleted, origin: 'setjoin', vector: { classic: 1, setjoin: 2 } } as const;
		expect(review(created, { kind: 'unreachable' }).lastImported).toBeNull();
		expect(review(created, edited).versions).toEqual([edited]);
		expect(review(created, edited, removed)).toMatchObject({
			state: 'deleted', versions: [removed], lastImported: edited.vector
		});
	});

	it('keeps concurrent edits in stable order and allows each branch to advance separately', () => {
		const next = { ...remote, vector: { classic: 3, setjoin: 0 }, body: 'Remote again' };
		const overwrite = { ...local, vector: { classic: 2, setjoin: 2 }, body: 'Implicit merge' };
		for (const pair of [[local, remote], [remote, local]]) {
			expect(review(imported, ...pair)).toMatchObject({
				state: 'conflict', versions: [remote, local]
			});
			const result = review(imported, ...pair, next, overwrite);
			expect(result.outcomes.at(-1)).toBe('resolution-required');
			expect(result.versions).toEqual([next, local]);
		}
	});

	it('retains concurrent edits and tombstones in either order, including offline retries', () => {
		const localDelete = { ...deleted, origin: 'setjoin', vector: local.vector } as const;
		for (const [classic, setjoin] of [[deleted, local], [remote, localDelete]] as const) {
			for (const pair of [[classic, setjoin], [setjoin, classic]]) {
				const result = review(imported, ...pair, ...pair);
				expect(result).toMatchObject({
					state: 'conflict', versions: [classic, setjoin],
					outcomes: ['accepted', 'accepted', 'accepted', 'duplicate', 'duplicate']
				});
			}
		}
	});

	it('blocks resurrection by either endpoint after observing a tombstone', () => {
		const result = review(imported, deleted,
			{ ...remote, vector: { classic: 3, setjoin: 0 } },
			{ ...local, vector: { classic: 2, setjoin: 1 } },
			{ ...imported, vector: { classic: 3, setjoin: 0 } });
		expect(result.versions).toStrictEqual([deleted]);
		expect(result.outcomes.slice(2)).toEqual(['tombstoned', 'tombstoned', 'invalid-operation']);
	});

	it('does not roll back a local edit or acknowledge changed input as a replay', () => {
		const result = review(imported, local, imported,
			{ ...imported, body: 'Changed at same revision' },
			{ ...local, vector: { classic: 0, setjoin: 1 } },
			{ ...deleted, vector: imported.vector });
		expect(result.versions).toEqual([local]);
		expect(result.outcomes.slice(2)).toEqual([
			'duplicate', 'revision-collision', 'revision-collision', 'revision-collision'
		]);
	});

	it('fences gaps, future dependencies and regressing observations without consuming revisions', () => {
		const following = { ...local, vector: { classic: 1, setjoin: 2 }, body: 'Second edit' };
		const result = review(local, remote, imported, local,
			{ ...following, vector: { classic: 0, setjoin: 2 } }, following);
		expect(result.outcomes).toEqual([
			'missing-revision', 'missing-revision', 'accepted', 'accepted', 'invalid-vector', 'accepted'
		]);
		expect(result.versions).toEqual([following]);
	});

	it('rejects malformed counters and edits without a creation', () => {
		for (const value of [-1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1]) {
			expect(review(
				{ ...imported, vector: { classic: value, setjoin: 0 } },
				{ ...imported, vector: { classic: 1, setjoin: value } }
			).outcomes).toEqual(['invalid-vector', 'invalid-vector']);
		}
		expect(review(
			{ ...imported, vector: { classic: 0, setjoin: 0 } },
			{ ...remote, vector: imported.vector },
			{ ...deleted, vector: imported.vector }
		)).toMatchObject({ state: 'empty', outcomes: ['invalid-vector', 'invalid-operation', 'invalid-operation'] });
	});

	it('rejects malformed imports before consuming a revision or acknowledging a replay', () => {
		const journal: NoteEvent[] = JSON.parse(JSON.stringify([
			{ ...imported, body: null }, imported, { ...remote, origin: 'other' },
			{ ...remote, kind: 'replace' }, { ...remote, body: { text: 'Invalid' } },
			{ ...remote, vector: null }, { ...remote, source: null }, null,
			{ ...deleted, body: 'Unexpected' }
		]));
		expect(review(...journal)).toStrictEqual({
			state: 'present', versions: [imported], protocol: 'import-only', lastImported: imported.vector,
			outcomes: [
				'invalid-operation', 'accepted', 'invalid-operation', 'invalid-operation',
				'invalid-operation', 'invalid-vector', 'wrong-source', 'invalid-operation', 'invalid-operation'
			]
		});
		const result = review(...journal, deleted, journal[journal.length - 1], deleted);
		expect(result.outcomes.slice(-3)).toEqual(['accepted', 'invalid-operation', 'duplicate']);
		expect(result.versions).toStrictEqual([deleted]);
		expect(result.lastImported).toStrictEqual(deleted.vector);
	});

	it('rejects malformed grants and unknown surfaces even when the grant repeats the surface', () => {
		for (const grants of [null, [null], {}]) {
			expect(reconcileNote(source, grants as unknown as NoteSource[], [imported]))
				.toStrictEqual({ state: 'revoked' });
		}
		const unknown: NoteSource = JSON.parse(JSON.stringify({ ...source, surface: 'other' }));
		expect(reconcileNote(unknown, [unknown], [{ ...imported, source: unknown }]))
			.toStrictEqual({ state: 'revoked' });
	});

	it('reports only the last imported range through outage, reconnect and explicit redelivery', () => {
		const offline: NoteEvent[] = [imported, { kind: 'unreachable' }, local, deleted];
		expect(review(...offline)).toMatchObject({
			protocol: 'unreachable', lastImported: imported.vector, versions: [local],
			outcomes: ['accepted', 'unreachable', 'accepted', 'deferred']
		});
		const back: NoteEvent[] = [...offline, { kind: 'reconnected' }];
		expect(review(...back)).toMatchObject({ protocol: 'unverified', lastImported: imported.vector });
		const replay = review(...back, local, deleted, deleted, imported);
		expect(replay.outcomes.slice(-4)).toEqual(['duplicate', 'accepted', 'duplicate', 'duplicate']);
		expect(replay).toMatchObject({
			state: 'conflict', versions: [deleted, local], protocol: 'import-only', lastImported: deleted.vector
		});
	});

	it('isolates grants and changes by mailbox, item and surface', () => {
		const others: NoteSource[] = [
			{ ...source, mailboxId: 'box-b' }, { ...source, itemId: 'note-43' },
			{ ...source, surface: 'shared' }, { ...source, surface: 'mail-reference' }
		];
		for (const other of others) {
			const copy = { ...imported, source: other, body: 'Restricted' };
			expect(reconcileNote(other, [source], [copy])).toStrictEqual({ state: 'revoked' });
			expect(reconcileNote(source, [source, other], [
				copy, imported, { ...local, source: other }, { ...deleted, source: other }
			])).toMatchObject({
				versions: [imported], outcomes: ['wrong-source', 'accepted', 'wrong-source', 'wrong-source']
			});
		}
	});

	it('halts on revocation and withholds prior versions, receipts and scope even after reconnect', () => {
		expect(reconcileNote(source, [source], [
			imported, local, { kind: 'revoked' }, { kind: 'reconnected' }, remote
		])).toStrictEqual({ state: 'revoked' });
	});

	it('freezes detached snapshots without freezing caller-owned objects', () => {
		const input = { ...imported, source: { ...source }, vector: { classic: 1, setjoin: 0 } };
		const result = reconcileNote(input.source, [input.source], [input]);
		if (result.state === 'revoked') throw new Error('Expected the synthetic import');
		input.source.itemId = 'changed';
		input.vector.classic = 9;
		expect(result.versions).toEqual([imported]);
		for (const part of [result, result.versions, result.versions[0], result.versions[0].source,
			result.lastImported, result.versions[0].vector, result.outcomes]) {
			expect(Object.isFrozen(part)).toBe(true);
		}
	});
});
