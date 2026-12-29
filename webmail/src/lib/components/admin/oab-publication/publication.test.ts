import { describe, expect, it } from 'vitest';
import { validatePublication, type PublicationSnapshot } from './publication';

const scope = { tenantId: '9223372036854775807', abpId: '14', bookId: 'directory' };
const publication = { ...scope, generation: 9, diffGenerations: [7, 8, 9] };
const cached = { ...scope, generation: 6 };
const snapshot = {
	nspi: { ...scope, status: 'active' },
	publication,
	cached
} satisfies PublicationSnapshot;

describe('validatePublication', () => {
	it('distinguishes a first full update, a covered suffix and a current cache', () => {
		expect(validatePublication({ ...snapshot, cached: null })).toMatchObject({
			mode: 'full', cachedGeneration: null, generation: 9
		});
		for (const generation of [6, 7, 8]) {
			expect(validatePublication({ ...snapshot, cached: { ...cached, generation } })).toEqual({
				mode: 'incremental', tenantId: scope.tenantId, abpId: scope.abpId,
				generation: 9, cachedGeneration: generation, incrementalFrom: 6
			});
		}
		expect(validatePublication({
			...snapshot, cached: { ...cached, generation: 9 },
			publication: { ...publication, diffGenerations: [] }
		}).mode).toBe('current');
	});

	it('warns when the cache predates the published diff chain', () => {
		expect(validatePublication({ ...snapshot, cached: { ...cached, generation: 5 } }))
			.toMatchObject({ mode: 'fallback', incrementalFrom: 6, cachedGeneration: 5 });
	});

	it('falls back to the verified full publication for absent or broken chains', () => {
		for (const diffGenerations of [[], [7, 9], [7, 8], [8, 8, 9], [9, 8, 7], [7.5, 8, 9]]) {
			expect(validatePublication({ ...snapshot, publication: { ...publication, diffGenerations } }))
				.toMatchObject({ mode: 'fallback', incrementalFrom: null });
		}
	});

	it('accepts at most 64 contiguous diffs, including at the maximum sequence', () => {
		const generation = 0xffff_ffff;
		for (const count of [64, 65]) {
			const diffGenerations = Array.from({ length: count }, (_, i) => generation - count + i + 1);
			expect(validatePublication({
				...snapshot, publication: { ...scope, generation, diffGenerations },
				cached: { ...scope, generation: generation - count }
			}).mode).toBe(count === 64 ? 'incremental' : 'fallback');
		}
	});

	it('never suggests a full update on rollback or a scope change', () => {
		expect(validatePublication({ ...snapshot, cached: { ...cached, generation: 10 } }))
			.toEqual({ mode: 'rollback' });
		for (const change of [{ tenantId: '2' }, { abpId: '3' }, { bookId: 'Directory' }]) {
			expect(validatePublication({ ...snapshot, publication: { ...publication, ...change } }))
				.toEqual({ mode: 'scopeMismatch' });
			expect(validatePublication({ ...snapshot, cached: { ...cached, ...change } }))
				.toEqual({ mode: 'scopeMismatch' });
		}
	});

	it('rejects malformed scope and sequence values even when the scopes match', () => {
		const ids = ['', '0', '01', ' 2', '-1', '1.2', '9223372036854775808'];
		const invalidScopes = ids.flatMap(id => [{ tenantId: id }, { abpId: id }]);
		for (const change of [...invalidScopes, { bookId: ' ' }]) {
			expect(validatePublication({
				nspi: { ...snapshot.nspi, ...change },
				publication: { ...publication, ...change }, cached: { ...cached, ...change }
			})).toEqual({ mode: 'invalid' });
		}
		for (const generation of [0, -1, 1.5, NaN, Infinity, 0x1_0000_0000]) {
			expect(validatePublication({ ...snapshot, publication: { ...publication, generation } }))
				.toEqual({ mode: 'invalid' });
			expect(validatePublication({ ...snapshot, cached: { ...cached, generation } }))
				.toEqual({ mode: 'invalid' });
		}
	});

	it('withdraws stale details before inspecting the publication on access loss', () => {
		expect(validatePublication(null)).toEqual({ mode: 'unavailable' });
		expect(validatePublication({ ...snapshot, publication: null })).toEqual({ mode: 'unpublished' });
		for (const status of ['revoked', 'disabled'] as const) {
			for (const purge of ['pending', 'complete', 'failed'] as const) {
				expect(validatePublication({
					nspi: { status, purge },
					get publication(): never { throw new Error('Publication withdrawn'); },
					get cached(): never { throw new Error('Cache withdrawn'); }
				})).toEqual({ mode: status, purge });
			}
		}
	});

	it('leaves the cache untouched without a publication for the active book', () => {
		const withoutCache = (book: PublicationSnapshot['publication']) => validatePublication({
			nspi: snapshot.nspi, publication: book,
			get cached(): never { throw new Error('Cache withdrawn'); }
		});
		expect(withoutCache(null)).toEqual({ mode: 'unpublished' });
		expect(withoutCache({ ...publication, bookId: 'other' })).toEqual({ mode: 'scopeMismatch' });
	});
});
