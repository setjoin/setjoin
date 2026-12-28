import { versionProtection } from '$lib/drive/versionProtection';
import { summarizeProtection } from '../dpv-summary/summary';

export interface DpvFlags {
	readonly versionId?: number;
	/** Only an explicit false confirms freshness. */
	readonly stale?: boolean;
	readonly effectiveDeleteProtected?: boolean;
	readonly canSetDeleteProtection?: boolean;
	readonly dpv: boolean;
	readonly legalHold: boolean;
	readonly worm: boolean;
}

export function dpvModel(snapshot: DpvFlags, hasToggleHandler = false) {
	const protection = versionProtection({
		id: snapshot.versionId ?? 0,
		deleteProtected: snapshot.dpv,
		legalHoldActive: snapshot.legalHold,
		wormActive: snapshot.worm,
		effectiveDeleteProtected: snapshot.effectiveDeleteProtected,
		canSetDeleteProtection: snapshot.canSetDeleteProtection,
	}, undefined, snapshot.stale !== false);

	return {
		protected: protection.tagged || protection.held || protection.locked,
		deleteBlocked: protection.blocked,
		canToggle: protection.canToggle && hasToggleHandler,
		...summarizeProtection(protection),
	};
}
