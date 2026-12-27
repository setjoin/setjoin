// Stage B view of the office domain's craft_sidecar_catalog and sidecar_admin_policy.
export const SIDECAR_LICENSE = 'MIT OR Apache-2.0';

export type CraftAppTier = 'CoreOfficeEngine' | 'ThirdPartySidecar' | 'OperatorDesktopOnly';

const catalog = {
	pdfcraft: 'CoreOfficeEngine',
	wordcraft: 'CoreOfficeEngine',
	gridcraft: 'CoreOfficeEngine',
	deckcraft: 'CoreOfficeEngine',
	photocraft: 'ThirdPartySidecar',
	filmcraft: 'ThirdPartySidecar',
	lightcraft: 'ThirdPartySidecar',
	vectorcraft: 'ThirdPartySidecar',
	effectcraft: 'ThirdPartySidecar',
	cadcraft: 'ThirdPartySidecar',
	figcraft: 'ThirdPartySidecar',
	designcraft: 'ThirdPartySidecar',
	soundcraft: 'ThirdPartySidecar',
	texturecraft: 'ThirdPartySidecar',
	anicraft: 'ThirdPartySidecar',
	materialcraft: 'ThirdPartySidecar',
	loopcraft: 'ThirdPartySidecar',
	stencilcraft: 'ThirdPartySidecar',
	fontcraft: 'ThirdPartySidecar',
	boxcraft: 'OperatorDesktopOnly',
} as const satisfies Record<string, CraftAppTier>;

export type SidecarAppId = keyof typeof catalog;
export type QualificationVerdict =
	| 'Approved'
	| 'BlockedLicense'
	| 'BlockedCloudDep'
	| 'BlockedMissingPin'
	| 'BlockedUnqualified';

export interface ArtifactPin {
	readonly appId: SidecarAppId;
	readonly upstreamCommitSha: string;
	readonly sourceArchiveSha256: string;
}

/** The host supplies the assessed pin alongside the read-only Stage A entry. */
export interface SidecarAdminEntry {
	readonly appId: SidecarAppId;
	readonly repoName: string;
	readonly tier: CraftAppTier;
	readonly serverEligible: boolean;
	readonly license: string;
	readonly pin: ArtifactPin | null;
	/** Rust combines forbidden classes (including cloud) and unlicensed packages. */
	readonly forbiddenDependencies: boolean | null;
	readonly qualification: QualificationVerdict;
	readonly enabled: boolean;
}

export interface SidecarAdminSnapshot {
	readonly entries: readonly SidecarAdminEntry[];
}

export function defaultSidecarPolicy(): SidecarAdminSnapshot {
	const ids = Object.keys(catalog) as SidecarAppId[];
	return {
		entries: ids.map((appId) => ({
			appId,
			repoName: `storytold/${appId}`,
			tier: catalog[appId],
			serverEligible: catalog[appId] !== 'OperatorDesktopOnly',
			license: SIDECAR_LICENSE,
			pin: null,
			forbiddenDependencies: null,
			qualification: 'BlockedUnqualified',
			enabled: false,
		})),
	};
}

/** Can only narrow the host verdict. A clean inventory must be explicit. */
export function validateSidecar(entry: SidecarAdminEntry): QualificationVerdict {
	const { appId, tier, pin, qualification } = entry;
	if (
		typeof appId !== 'string' ||
		!Object.hasOwn(catalog, appId) ||
		tier !== catalog[appId] ||
		entry.repoName !== `storytold/${appId}` ||
		tier === 'OperatorDesktopOnly' ||
		entry.serverEligible !== true
	) return 'BlockedUnqualified';

	if (entry.license !== SIDECAR_LICENSE || qualification === 'BlockedLicense') {
		return 'BlockedLicense';
	}
	if (entry.forbiddenDependencies === true || qualification === 'BlockedCloudDep') {
		return 'BlockedCloudDep';
	}
	if (qualification === 'BlockedMissingPin') return 'BlockedMissingPin';
	if (qualification !== 'Approved') return 'BlockedUnqualified';
	if (
		pin?.appId !== appId ||
		typeof pin.upstreamCommitSha !== 'string' ||
		!/^[0-9a-f]{40}$/.test(pin.upstreamCommitSha) ||
		typeof pin.sourceArchiveSha256 !== 'string' ||
		!/^[0-9a-f]{64}$/.test(pin.sourceArchiveSha256)
	) return 'BlockedMissingPin';
	return entry.forbiddenDependencies === false ? 'Approved' : 'BlockedUnqualified';
}
