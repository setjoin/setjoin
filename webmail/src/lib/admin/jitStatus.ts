// Pure JIT-activation status helpers — shared by the My-roles surface, the
// activate dialog, and the policy editor. Kept framework-free so it unit-tests
// without rendering.
type RoleWindow = {
	eligible: boolean;
	activatedUntil?: string | null;
	expiresAt?: string | null;
};

export type JitStatus = 'standing' | 'dormant' | 'active' | 'expiring' | 'unavailable';

/** Duration presets (minutes) offered by the activate dialog, ascending. */
export const DURATION_PRESETS = [15, 30, 60, 120, 240, 480] as const;

/** Threshold (ms) below which an active window reads "expiring" (amber). */
export const EXPIRING_MS = 5 * 60_000;

/** Require a zoned instant. Date.parse alone silently normalizes e.g. February 30. */
export function roleInstant(value: unknown): number | null {
	if (typeof value !== 'string') return null;
	const parts = /^(\d{4}-\d{2}-\d{2})T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/.exec(value);
	if (!parts) return null;
	const ms = Date.parse(value);
	if (!Number.isFinite(ms) || new Date(parts[1]).toISOString().slice(0, 10) !== parts[1]) return null;
	return ms;
}

/** Remaining ms until the active window ends; ≤0 when the role isn't active. */
export function remainingMs(role: Pick<RoleWindow, 'activatedUntil'>, now: number): number {
	const until = roleInstant(role.activatedUntil);
	return until === null ? 0 : until - now;
}

/**
 * Status for the dot+icon+label:
 *  - standing : not eligible (always-on grant)
 *  - dormant  : eligible, no live window
 *  - active   : eligible, >5 min left
 *  - expiring : eligible, ≤5 min left
 *  - unavailable : expired assignment or inconsistent time information
 */
export function roleStatus(role: RoleWindow, now: number): JitStatus {
	const grantEnd = roleInstant(role.expiresAt);
	const windowEnd = roleInstant(role.activatedUntil);
	if (role.expiresAt != null && (grantEnd === null || grantEnd <= now)) return 'unavailable';
	if (role.activatedUntil != null && windowEnd === null) return 'unavailable';
	if (grantEnd !== null && windowEnd !== null && windowEnd > grantEnd) return 'unavailable';
	if (!role.eligible) return 'standing';
	const rem = windowEnd === null ? 0 : windowEnd - now;
	if (rem <= 0) return 'dormant';
	return rem <= EXPIRING_MS ? 'expiring' : 'active';
}

/** Whole minutes remaining, rounded up (shows "1 min left" until the final second). */
export function remainingMinutes(role: Pick<RoleWindow, 'activatedUntil'>, now: number): number {
	return Math.max(0, Math.ceil(remainingMs(role, now) / 60_000));
}

/** Split a clean duration into a localizable {n, unit}; exact-hour multiples read as hours. */
export function splitWindow(minutes: number): { n: number; unit: 'min' | 'hr' } {
	return minutes % 60 === 0 ? { n: minutes / 60, unit: 'hr' } : { n: minutes, unit: 'min' };
}
