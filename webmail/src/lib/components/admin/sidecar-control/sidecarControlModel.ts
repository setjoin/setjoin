import {
	defaultSidecarPolicy,
	validateSidecar,
	type ArtifactPin,
	type QualificationVerdict,
	type SidecarAdminSnapshot,
	type SidecarAppId,
} from '$lib/admin/sidecarPolicy';

/** Supplied by the host. The server still authorizes every change. */
export interface SidecarAccess {
	readonly adminProof?: boolean;
	readonly csrfToken?: string | null;
}

export interface SidecarProposal {
	readonly appId: SidecarAppId;
	readonly pin: ArtifactPin;
	readonly enabled: boolean;
}

function accessBlock({ adminProof, csrfToken }: SidecarAccess): 'adminRequired' | 'csrfRequired' | null {
	if (adminProof !== true) return 'adminRequired';
	if (typeof csrfToken !== 'string' || !csrfToken.trim()) return 'csrfRequired';
	return null;
}

// Only the registered catalog supplies row identities. Never pick a winner
// between conflicting assessments of the same app.
function candidateFor(snapshot: SidecarAdminSnapshot, appId: SidecarAppId) {
	const matches = snapshot.entries.filter((entry) => entry?.appId === appId);
	return matches.length === 1 && typeof matches[0].enabled === 'boolean' ? matches[0] : null;
}

export function sidecarControlModel(
	snapshot: SidecarAdminSnapshot = { entries: [] },
	access: SidecarAccess = {},
) {
	const blocked = accessBlock(access);
	const rows = defaultSidecarPolicy().entries.map(({ appId, tier, serverEligible }) => {
		if (blocked === 'adminRequired' || !serverEligible) {
			const verdict: QualificationVerdict | 'desktopOnly' = serverEligible ? 'BlockedUnqualified' : 'desktopOnly';
			return { appId, tier, verdict, commit: undefined, enabled: false, disabled: true };
		}
		const candidate = candidateFor(snapshot, appId);
		const verdict = candidate ? validateSidecar(candidate) : 'BlockedUnqualified';
		return {
			appId,
			tier,
			verdict,
			commit: verdict === 'Approved' ? candidate?.pin?.upstreamCommitSha : undefined,
			enabled: verdict === 'Approved' && candidate?.enabled === true,
			disabled: blocked !== null || verdict !== 'Approved',
		};
	});
	return { blocked, rows };
}

/** Recheck the current assessment at dispatch. Never forward session data. */
export function proposeSidecarToggle(
	snapshot: SidecarAdminSnapshot,
	access: SidecarAccess,
	appId: SidecarAppId,
	enabled: boolean,
): SidecarProposal | null {
	if (accessBlock(access) || typeof enabled !== 'boolean') return null;
	const candidate = candidateFor(snapshot, appId);
	if (!candidate?.pin || validateSidecar(candidate) !== 'Approved') return null;
	const { upstreamCommitSha, sourceArchiveSha256 } = candidate.pin;
	return { appId, enabled, pin: { appId, upstreamCommitSha, sourceArchiveSha256 } };
}
