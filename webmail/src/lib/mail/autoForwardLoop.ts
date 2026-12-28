// Inclusive ceiling in mailboxes::auto_forward_gate. A tenant may lower it.
export const MAX_FORWARD_HOPS = 10;

const tiers = ['off', 'internal', 'allowlist', 'on'] as const;
const metrics = ['maxHops', 'externalRefusals', 'hopLimitRefusals', 'cycleRefusals', 'adminOverrides'] as const;

/** Effective tenant policy and aggregate events. The parent resolves rule precedence. */
export type AutoForwardLoopReport = Readonly<{
	tier: (typeof tiers)[number];
} & Record<(typeof metrics)[number], number>>;

/** Transport preflight for this exact change. Never infer approval from a user setting. */
export type ForwardingCheck = Readonly<{
	/** Total including the proposed hop. */
	hops: number;
	external: boolean;
	tenantApproved?: boolean;
	loopDetected: boolean;
}>;

function snapshot(report: AutoForwardLoopReport | null) {
	if (!report || typeof report !== 'object' || Array.isArray(report)
		|| !Object.hasOwn(report, 'tier') || !metrics.every(key => Object.hasOwn(report, key))) return null;
	const { tier, maxHops, externalRefusals, hopLimitRefusals, cycleRefusals, adminOverrides } = report;
	if (!tiers.includes(tier)) return null;
	// Never enumerate the source or pass through destinations, traces or rule text.
	const counts = { maxHops, externalRefusals, hopLimitRefusals, cycleRefusals, adminOverrides };
	const rows = metrics.map(key => ({ key, n: counts[key] }));
	if (rows.some(({ key, n }) => !Number.isSafeInteger(n)
		|| (key === 'maxHops' ? n < 1 || n > MAX_FORWARD_HOPS : n < 0))) return null;
	return { tier, rows, maxHops, overridden: adminOverrides > 0, loopsBlocked: cycleRefusals > 0 };
}

function proposal(check?: ForwardingCheck) {
	if (!check || typeof check !== 'object' || Array.isArray(check)
		|| !Object.hasOwn(check, 'hops') || !Object.hasOwn(check, 'external')
		|| !Object.hasOwn(check, 'loopDetected')) return null;
	const { hops, external, loopDetected } = check;
	if (!Number.isSafeInteger(hops) || hops < 1
		|| typeof external !== 'boolean' || typeof loopDetected !== 'boolean') return null;
	const approved = external && Object.hasOwn(check, 'tenantApproved') && check.tenantApproved === true;
	return { hops, external, loopDetected, approved };
}

/** Presentation only. The server must recheck policy and the route at commit. */
export function forwardingGuard(report: AutoForwardLoopReport | null, check?: ForwardingCheck) {
	const view = snapshot(report);
	const change = view && proposal(check);
	if (!view || !change) {
		return {
			view, canReview: false, externalApproved: false, overLimit: false, hops: null, external: null,
			loop: !view || check !== undefined ? 'unknown' : view.loopsBlocked ? 'blockedLoops' : 'noneReported'
		} as const;
	}
	const externalApproved = change.approved && (view.tier === 'on' || view.tier === 'allowlist');
	const overLimit = change.hops > view.maxHops;
	const canReview = view.tier !== 'off' && !overLimit && !change.loopDetected
		&& (!change.external || externalApproved);
	return {
		view, overLimit, externalApproved, canReview,
		loop: change.loopDetected ? 'detected' : 'clear',
		hops: change.hops, external: change.external
	} as const;
}
