import {
	forwardingGuard,
	type AutoForwardLoopReport,
	type ForwardingCheck
} from '$lib/mail/autoForwardLoop';

type Block = 'unavailable' | 'off' | 'internalOnly' | 'externalBlocked' | 'loop' | 'overLimit';

/** Keep every applicable veto visible. Only the shared guard decides eligibility. */
export function forwardingPolicy(report: AutoForwardLoopReport | null, check?: ForwardingCheck) {
	const guard = forwardingGuard(report, check);
	const blocks: Block[] = [];
	if (guard.view?.tier === 'off') {
		blocks.push('off');
	} else if (guard.hops === null) {
		blocks.push(guard.view?.tier === 'internal' ? 'internalOnly' : 'unavailable');
	} else if (guard.external && !guard.externalApproved) {
		blocks.push('externalBlocked');
	}
	if (guard.loop === 'detected') blocks.push('loop');
	if (guard.overLimit) blocks.push('overLimit');

	return {
		blocks,
		canReview: guard.canReview,
		external: guard.external,
		hops: guard.hops,
		limit: guard.view?.maxHops ?? null
	};
}
