import type { DriveVersion } from './api';

type Flags = Pick<DriveVersion,
	'deleteProtected' | 'legalHoldActive' | 'wormActive' | 'effectiveDeleteProtected'
>;
export type ProtectionVersion = Flags & Pick<DriveVersion, 'id' | 'canSetDeleteProtection'>;

// A write receipt replaces all four flags. Only the version list grants tag authority.
export function versionProtection(version: ProtectionVersion, flags: Flags = version, stale = false) {
	const { deleteProtected, legalHoldActive, wormActive, effectiveDeleteProtected } = flags;
	const tagged = deleteProtected === true;
	const held = legalHoldActive === true;
	const locked = wormActive === true;
	const active = tagged || held || locked;
	const confirmed = !stale && Number.isSafeInteger(version.id) && version.id > 0
		&& typeof version.canSetDeleteProtection === 'boolean'
		&& typeof deleteProtected === 'boolean'
		&& typeof legalHoldActive === 'boolean'
		&& typeof wormActive === 'boolean'
		&& effectiveDeleteProtected === active;

	return {
		tagged, held, locked, confirmed,
		blocked: !confirmed || active,
		canToggle: confirmed && version.canSetDeleteProtection === true,
	};
}
