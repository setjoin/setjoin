import { summarizeProtection } from '../dpv-summary/summary';

export interface DpvFlags {
	readonly dpv: boolean;
	readonly legalHold: boolean;
	readonly worm: boolean;
}

export function dpvModel({ dpv, legalHold, worm }: DpvFlags, canToggle = false) {
	const active = dpv || legalHold || worm;
	const confirmed = [dpv, legalHold, worm].every(flag => typeof flag === 'boolean');
	const protection = {
		tagged: dpv,
		held: legalHold,
		locked: worm,
		confirmed,
		blocked: !confirmed || active,
		canToggle: confirmed && canToggle,
	};

	return {
		protected: active,
		deleteBlocked: protection.blocked,
		canToggle: protection.canToggle,
		...summarizeProtection(protection),
	};
}
