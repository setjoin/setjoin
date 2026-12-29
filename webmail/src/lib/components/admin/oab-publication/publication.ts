/** Host-supplied EX13-10 snapshot. The host owns grant checks, verification and cache removal. */
export interface BookScope {
	// Decimal strings preserve the full positive i64 range.
	tenantId: string;
	abpId: string;
	bookId: string;
}

type AccessLoss = {
	status: 'revoked' | 'disabled';
	purge: 'pending' | 'complete' | 'failed';
};

interface Revision extends BookScope {
	/** OAB sequence number, independent of the authentication generation. */
	generation: number;
}

export interface PublicationSnapshot {
	nspi: ({ status: 'active' } & BookScope) | AccessLoss;
	/** The verified full publication and unexpired diff targets, oldest first. */
	publication: (Revision & { diffGenerations: readonly number[] }) | null;
	cached: Revision | null;
}

type PublicationState =
	| { mode: 'unavailable' | 'unpublished' | 'invalid' | 'scopeMismatch' | 'rollback' }
	| { mode: AccessLoss['status']; purge: AccessLoss['purge'] }
	| {
			mode: 'full' | 'incremental' | 'current' | 'fallback';
			tenantId: string;
			abpId: string;
			generation: number;
			cachedGeneration: number | null;
			incrementalFrom: number | null;
	  };

function validId(id: string): boolean {
	return typeof id === 'string' && /^[1-9][0-9]{0,18}$/.test(id)
		&& (id.length < 19 || id <= '9223372036854775807');
}

function sameBook(expected: BookScope, actual: BookScope): boolean {
	return expected.tenantId === actual.tenantId && expected.abpId === actual.abpId
		&& expected.bookId === actual.bookId;
}

function validGeneration(value: number): boolean {
	return Number.isInteger(value) && value > 0 && value <= 0xffff_ffff;
}

// A usable diff chain is a contiguous suffix ending at the full generation.
// A broken chain cannot invalidate an independently verified full publication.
function incrementalBase(generation: number, targets: readonly number[]): number | null {
	if (!Array.isArray(targets) || targets.length === 0 || targets.length > 64) return null;
	const base = generation - targets.length;
	if (base < 1) return null;
	for (let i = 0; i < targets.length; i++) {
		if (targets[i] !== base + i + 1) return null;
	}
	return base;
}

/** Project only safe display fields. No returned state authorizes a download. */
export function validatePublication(snapshot: PublicationSnapshot | null): PublicationState {
	const nspi = snapshot?.nspi;
	if (!snapshot || !nspi) return { mode: 'unavailable' };
	if (nspi.status === 'revoked' || nspi.status === 'disabled') {
		const purge = nspi.purge === 'complete' || nspi.purge === 'failed' ? nspi.purge : 'pending';
		return { mode: nspi.status, purge };
	}
	if (nspi.status !== 'active' || !validId(nspi.tenantId) || !validId(nspi.abpId)
		|| typeof nspi.bookId !== 'string' || !nspi.bookId.trim()) {
		return { mode: 'invalid' };
	}
	const { publication } = snapshot;
	if (publication === null) return { mode: 'unpublished' };
	if (!publication) return { mode: 'invalid' };
	if (!sameBook(nspi, publication)) return { mode: 'scopeMismatch' };
	const { cached } = snapshot;
	if (cached && !sameBook(nspi, cached)) return { mode: 'scopeMismatch' };
	const { generation, diffGenerations } = publication;
	if (!validGeneration(generation) || (cached !== null && !validGeneration(cached?.generation))) {
		return { mode: 'invalid' };
	}
	if (cached && cached.generation > generation) return { mode: 'rollback' };

	const incrementalFrom = incrementalBase(generation, diffGenerations);
	const details = {
		tenantId: nspi.tenantId,
		abpId: nspi.abpId,
		generation,
		cachedGeneration: cached?.generation ?? null,
		incrementalFrom
	};
	if (!cached) return { mode: 'full', ...details };
	if (cached.generation === generation) return { mode: 'current', ...details };
	if (incrementalFrom === null || cached.generation < incrementalFrom) {
		return { mode: 'fallback', ...details };
	}
	return { mode: 'incremental', ...details };
}
