import type { SystemVersion } from '$lib/admin/client';

export type AdvisoryStatus = SystemVersion['advisory']['status'];

export interface ReleaseLineage {
	version: string;
	stagedVersion: string | null;
	stagedManifestSha256: string | null;
	advisory: SystemVersion['advisory'];
}

function record(value: unknown): value is Record<string, unknown> {
	return typeof value === 'object' && value !== null && !Array.isArray(value);
}

// The package format uses unpadded month and patch. Only the running build can be 0.0.0.
function releaseVersion(value: unknown): value is string {
	if (typeof value !== 'string') return false;
	const match = /^\d{4}\.(?:[1-9]|1[0-2])\.(0|[1-9]\d{0,4})$/.exec(value);
	return match !== null && Number(match[1]) <= 65535;
}

function newerThan(version: string, running: string): boolean {
	const [year, month, patch] = version.split('.').map(Number);
	const [currentYear, currentMonth, currentPatch] = running.split('.').map(Number);
	if (year !== currentYear) return year > currentYear;
	if (month !== currentMonth) return month > currentMonth;
	return patch > currentPatch;
}

function timestamp(value: unknown): value is string {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/.test(value)) {
		return false;
	}
	const ms = Date.parse(value);
	return Number.isFinite(ms) && new Date(ms).toISOString().slice(0, 19) === value.slice(0, 19);
}

function readAdvisory(raw: unknown, running: string): SystemVersion['advisory'] {
	const unknown: SystemVersion['advisory'] = {
		status: 'unknown', latestVersion: null, publishedAt: null, expiresAt: null
	};
	if (!record(raw)) return unknown;
	const { status, latestVersion, publishedAt, expiresAt } = raw;
	if (status !== 'current' && status !== 'update_available' && status !== 'stale') return unknown;
	if (!releaseVersion(latestVersion) || !timestamp(publishedAt) || !timestamp(expiresAt)) return unknown;
	if (Date.parse(publishedAt) >= Date.parse(expiresAt)) return unknown;
	if (status === 'current' && latestVersion !== running) return unknown;
	if (latestVersion !== running && !newerThan(latestVersion, running)) return unknown;
	if (status === 'update_available' && latestVersion === running) return unknown;

	// The server evaluates freshness at read time against the configured channel.
	return { status, latestVersion, publishedAt, expiresAt };
}

/** Project only displayable fields. Advisory status says nothing about entitlement or signature validity. */
export function releaseLineage(raw: unknown): ReleaseLineage | null {
	if (!record(raw)) return null;
	const { version, stagedVersion, stagedManifestSha256, advisory } = raw;
	if (version !== '0.0.0' && !releaseVersion(version)) return null;
	if (stagedVersion !== null && (!releaseVersion(stagedVersion) || !newerThan(stagedVersion, version))) {
		return null;
	}

	// The current system/version response omits the host's staged manifest digest.
	const digest = stagedVersion && typeof stagedManifestSha256 === 'string' && /^[a-f0-9]{64}$/.test(stagedManifestSha256)
		? stagedManifestSha256
		: null;
	return { version, stagedVersion, stagedManifestSha256: digest, advisory: readAdvisory(advisory, version) };
}
