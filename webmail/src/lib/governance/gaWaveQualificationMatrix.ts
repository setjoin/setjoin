import { SvelteSet } from 'svelte/reactivity';

// #796 Stage 0. The recorded verdicts come from PROGRAM_STATUS and the W6 record.
// A fresh synthetic checklist never changes a recorded verdict or authorizes rollout.
type WaveId = 'W0' | 'W1' | 'W2' | 'W3' | 'W4' | 'W5' | 'W6';

export const gaScope = Object.freeze({
	profile: 'Single node, Ubuntu 24.04 LTS x86_64, PostgreSQL 18, PgBouncer, local SeaweedFS',
	core: Object.freeze([
		'Mail', 'Calendar', 'Contacts', 'Drive core', 'Identity', 'Administration', 'Audit',
		'Webmail', 'Electron', 'Standards clients', 'Backup/restore', 'Agent Access Door', 'W5 rules'
	]),
	office: Object.freeze({ maturity: 'Beta', defaultEnabled: false }),
	meet: Object.freeze({ maturity: 'Beta or Experimental', defaultEnabled: false }),
	programOwners: Object.freeze([670, 754, 755, 756, 772]),
	postGa: Object.freeze([768, 770, 804, 852]),
	// #778 covers the pre-cut packages, offline bundle, private OCI pair and isolated restore.
	v340Index: '788fc7cf84b443afc4502ec7fe62277bd0f7eae8339932968aca0b58d0c1ea7b'
});

function wave<G extends string>(
	id: WaveId, issue: number, implementation: readonly number[], requires: readonly WaveId[],
	entryPoints: string, recorded: 'open' | 'accepted', evidence: string, gates: readonly G[]
) {
	return Object.freeze({
		id, issue, implementation: Object.freeze(implementation), requires: Object.freeze(requires),
		entryPoints, recorded, evidence, gates: Object.freeze(gates)
	});
}

// Dependency order, not a serial schedule. W0 observation runs alongside delivery.
export const gaWaves = Object.freeze([
	wave('W0', 797, [148, 746, 690, 707], [], 'Agent Door and hosted browser workflows', 'open',
		'#707 requires human review after seven qualifying nights or three consecutive full dispatches on one revision.',
		['agent-reconciliation', 'stable-guards', 'browser-recovery', 'qualifying-series', 'administrator-decision']),
	wave('W1', 798, [762, 763, 776], [], 'Admin switches, sessions and managed clients', 'accepted',
		'#805 retained #762 and the #786/#787 work.',
		['surface-switches', 'session-revocation', 'client-mdm']),
	wave('W2', 799, [671, 672, 673, 674, 675, 676, 677, 678, 679, 680], [],
		'Webmail, Electron, setjoin-agent and standards protocols', 'accepted',
		'#808 integrated the W2 result. #686 is historical input.',
		['client-entry-points', 'capability-pools', 'scoped-transactions', 'policy-gate']),
	wave('W3', 800, [681, 682, 683, 684, 685, 759, 760], ['W2'],
		'setjoind, Edge routes and protocol listeners', 'accepted',
		'#839 and #854 verified the integrated server and wire contracts.',
		['domain-boundaries', 'single-setjoind', 'routing', 'wire-contracts']),
	wave('W4', 801, [300, 764, 777, 778, 779, 780], [],
		'Native packages, offline bundle, OCI, mailctl and approvals', 'accepted',
		'#300 transferred trust to #778. Signed v2026.12.0 (62e5f9e7) and isolated restore cover V340 only.',
		['signed-v340', 'v340-restore', 'approval-governance', 'sql-unification']),
	wave('W5', 802, [765, 766, 767, 769], [],
		'Rule execution, personal replay and administrator preview', 'accepted',
		'#839 retained limited provenance. #769 is preview only. #840/#843 enforce DLP without overrides.',
		['rule-execution', 'limited-provenance', 'personal-replay', 'admin-preview', 'dlp-before-review', 'dlp-dispatch']),
	wave('W6', 803, [771], ['W3', 'W4', 'W5'], 'Release installer, setjoinctl upgrade and mailctl restore',
		'open', '#771 closed after #759 and Core #767. #862 verified V001. #865 QA does not qualify release media.',
		['schema-inputs', 'v001-equivalence', 'signed-baseline', 'signed-first-patch', 'independent-operator',
			'clean-install', 'first-patch-upgrade', 'staged-handoff', 'automatic-handoff', 'listener-continuity',
			'interruption', 'rollback', 'inventory-integrity', 'isolated-restore'])
]);

export const coreGates = Object.freeze([
	'capability-maturity', 'security', 'client-compatibility', 'operations', 'load-and-support-limits',
	'resumable-imap', 'ics-vcard-csv', 'migration-recovery'
] as const);

type CoreGate = (typeof gaWaves)[number]['gates'][number] | (typeof coreGates)[number];
type Media = Readonly<{ baselineIndex: string; patchIndex: string }>;
type Receipt<G extends string> = Readonly<{
	gate: G;
	status: 'passed' | 'failed' | 'pending' | 'skipped';
	reference: string;
}>;

export interface ExchangeScope {
	readonly estate: string;
	readonly deployment: string;
	readonly windowsBuild: string;
	readonly macBuild: string;
	// Older receipts can omit the channel but cannot complete the Mac or customer review.
	readonly macChannel?: string;
	readonly adSetup: string;
	readonly migrationPlan: string;
	readonly recoveryPlan: string;
}

function labGate<G extends string>(
	id: G, issue: number, requires: readonly number[], fields: readonly (keyof ExchangeScope)[],
	recorded: 'pending' | 'closed' | 'needs-info' = 'pending'
) {
	return Object.freeze({ id, issue, requires: Object.freeze(requires), fields: Object.freeze(fields), recorded });
}

// Every row binds to the same estate and deployment. Each client has its own build.
export const exchangeGates = Object.freeze([
	labGate('customer-facts', 2, [], []),
	labGate('read-only-assets', 5, [], [], 'closed'),
	labGate('supported-lab', 8, [5], [], 'needs-info'),
	labGate('windows-outlook', 11, [2], ['windowsBuild']),
	labGate('mac-outlook', 14, [2], ['macBuild', 'macChannel']),
	labGate('ad-login', 16, [], ['adSetup']),
	labGate('ad-provisioning', 17, [16], ['adSetup']),
	labGate('sample-migration', 19, [], ['migrationPlan']),
	labGate('failure-recovery', 20, [19], ['migrationPlan', 'recoveryPlan']),
	labGate('customer-decision', 1, [2, 5, 8, 11, 14, 16, 17, 19, 20],
		['windowsBuild', 'macBuild', 'macChannel', 'adSetup', 'migrationPlan', 'recoveryPlan'])
]);

type ExchangeGate = (typeof exchangeGates)[number]['id'];
export interface QualificationInput {
	readonly media?: Media;
	readonly core?: readonly (Receipt<CoreGate> & { readonly media?: Media })[];
	readonly scope?: ExchangeScope;
	readonly exchange?: readonly (Receipt<ExchangeGate> & { readonly scope: ExchangeScope })[];
}

function present(value: string | undefined): value is string {
	return typeof value === 'string' && value.trim().length > 0;
}

// Conflicting or repeated rows cannot be resolved by input order.
function passed<T extends Receipt<string>>(rows: readonly T[], gate: string): T | undefined {
	const matches = rows.filter(row => row.gate === gate);
	const [row] = matches;
	return matches.length === 1 && row?.status === 'passed' && present(row.reference) ? row : undefined;
}

function matchesMedia(expected?: Media, actual?: Media): boolean {
	if (!expected || !actual) return false;
	const { baselineIndex, patchIndex } = expected;
	return baselineIndex !== patchIndex && [baselineIndex, patchIndex].every(index =>
		typeof index === 'string' && /^[a-f0-9]{64}$/.test(index) && index !== gaScope.v340Index
	) && actual.baselineIndex === baselineIndex && actual.patchIndex === patchIndex;
}

export function gaWaveQualificationMatrix(input: QualificationInput = {}) {
	const core = input.core ?? [];
	const completed = new SvelteSet<WaveId>();
	const waves = gaWaves.map(wave => {
		const blockedBy = Object.freeze(wave.requires.filter(id => !completed.has(id)));
		const gates: readonly CoreGate[] = wave.gates;
		const missing = Object.freeze(gates.filter(gate => {
			const row = passed(core, gate);
			if (!row) return true;
			// The schema cut precedes the two signed builds.
			return wave.id === 'W6' && gate !== 'schema-inputs' && gate !== 'v001-equivalence'
				&& !matchesMedia(input.media, row.media);
		}));
		const checklistComplete = !blockedBy.length && !missing.length;
		if (checklistComplete) completed.add(wave.id);
		return Object.freeze({ ...wave, blockedBy, missing, checklistComplete });
	});
	const missing = Object.freeze(coreGates.filter(gate => !passed(core, gate)));

	const reviewed = new SvelteSet<number>();
	const lab = exchangeGates.map(gate => {
		const blockedBy = Object.freeze(gate.requires.filter(issue => !reviewed.has(issue)));
		const row = passed(input.exchange ?? [], gate.id);
		const fields: readonly (keyof ExchangeScope)[] = ['estate', 'deployment', ...gate.fields];
		const scopedEvidence = fields.every(field => {
			const expected = input.scope?.[field];
			return present(expected) && row?.scope?.[field] === expected;
		});
		const checklistComplete = scopedEvidence && !blockedBy.length;
		if (checklistComplete) reviewed.add(gate.issue);
		return Object.freeze({ ...gate, blockedBy, scopedEvidence, checklistComplete });
	});

	return Object.freeze({
		stage: 0, defaultEnabled: false, rolloutAuthorized: false,
		core: Object.freeze({
			issue: 796, release: 'hold', waves: Object.freeze(waves), missing,
			checklistComplete: completed.size === gaWaves.length && !missing.length
		}),
		exchange: Object.freeze({
			issue: 1, liveLab: 'pending', signedOff: false, gates: Object.freeze(lab),
			checklistComplete: reviewed.size === exchangeGates.length
		})
	});
}
