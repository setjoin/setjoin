import type { Task } from '$lib/types/jmap';
import { hasMissingEntry } from './evidenceBounds';

/** One isolated test account and build. Supply attestations, never credentials or task content. */
export interface TodoConnectorEvidence {
	readonly isolatedEnvironmentApproved?: boolean;
	readonly approvedBuild?: string;
	readonly observedBuild?: string;
	readonly connectorEligible?: boolean;
	readonly reviewerAssigned?: boolean;
	readonly testAccountApproved?: boolean;
	readonly consent?: 'granted' | 'denied' | 'revoked';
	readonly taskScope?: 'none' | 'Tasks.Read' | 'Tasks.ReadWrite';
	readonly syntheticOnly?: boolean;
	readonly privacyApproved?: boolean;
	readonly egressApproved?: boolean;
	readonly connection?: 'online' | 'offline' | 'unavailable';
}

interface SyntheticSource {
	readonly accountId: string;
	readonly listId: string;
	readonly taskId: string;
}

/** Status is already normalized. Each local row represents one task with a retained source. */
export interface SyntheticTodoPull {
	readonly source: SyntheticSource;
	readonly status: Task['status'];
	readonly localTasks: readonly {
		readonly source: SyntheticSource;
		readonly status: Task['status'];
	}[];
}

type Prerequisite = keyof TodoConnectorEvidence;

export interface TodoConnectorApplicability {
	readonly syntheticRoundTrip: 'pending' | 'blocked' | 'revoked' | 'eligible';
	readonly missing: readonly Prerequisite[];
	readonly rejected: readonly Prerequisite[];
	readonly pull: 'not-checked' | 'unmapped' | 'already-mapped' | 'duplicate' | 'status-conflict';
	readonly duplicateCount: number | null;
	readonly localTasks: 'unchanged';
	readonly sourceMappings: 'retain';
	readonly connectorEnabled: false;
	readonly writebackAllowed: false;
	readonly externalVerification: 'pending';
}

function nonblank(value: unknown): boolean {
	return typeof value === 'string' && value.trim() !== '';
}

function completeSource(source: SyntheticSource): boolean {
	return [source?.accountId, source?.listId, source?.taskId].every(nonblank);
}

function inspectPull(pull?: SyntheticTodoPull): Pick<TodoConnectorApplicability, 'pull' | 'duplicateCount'> {
	if (!pull || !completeSource(pull.source) || !nonblank(pull.status) || !Array.isArray(pull.localTasks)
		|| hasMissingEntry(pull.localTasks) || pull.localTasks.some(row => !completeSource(row.source) || !nonblank(row.status))) {
		return { pull: 'not-checked', duplicateCount: null };
	}
	const matches = pull.localTasks.filter(({ source }) =>
		source.accountId === pull.source.accountId &&
		source.listId === pull.source.listId &&
		source.taskId === pull.source.taskId
	);
	if (matches.length > 1) return { pull: 'duplicate', duplicateCount: matches.length - 1 };
	const [local] = matches;
	if (!local) return { pull: 'unmapped', duplicateCount: 0 };
	return {
		pull: local.status === pull.status ? 'already-mapped' : 'status-conflict',
		duplicateCount: 0,
	};
}

/** Eligibility only permits a local fixture comparison. It cannot authorize a live operation. */
export function evaluateTodoConnectorApplicability(
	evidence: TodoConnectorEvidence = {},
	pull?: SyntheticTodoPull,
): TodoConnectorApplicability {
	const missing: Prerequisite[] = [];
	const rejected: Prerequisite[] = [];
	function check<K extends Prerequisite>(key: K, expected: TodoConnectorEvidence[K]) {
		const value = evidence[key];
		if (value == null) missing.push(key);
		else if (value !== expected) rejected.push(key);
	}

	check('isolatedEnvironmentApproved', true);
	const { approvedBuild, observedBuild } = evidence;
	if (!nonblank(approvedBuild)) missing.push('approvedBuild');
	if (!nonblank(observedBuild)) missing.push('observedBuild');
	else if (nonblank(approvedBuild) && approvedBuild !== observedBuild) rejected.push('observedBuild');
	check('connectorEligible', true);
	check('reviewerAssigned', true);
	check('testAccountApproved', true);
	check('consent', 'granted');
	check('taskScope', 'Tasks.ReadWrite');
	check('syntheticOnly', true);
	check('privacyApproved', true);
	check('egressApproved', true);
	check('connection', 'online');

	const syntheticRoundTrip = evidence.consent === 'revoked' ? 'revoked'
		: rejected.length ? 'blocked'
		: missing.length ? 'pending'
		: 'eligible';
	return Object.freeze({
		syntheticRoundTrip,
		missing: Object.freeze(missing),
		rejected: Object.freeze(rejected),
		...inspectPull(syntheticRoundTrip === 'eligible' ? pull : undefined),
		localTasks: 'unchanged',
		sourceMappings: 'retain',
		connectorEnabled: false,
		writebackAllowed: false,
		externalVerification: 'pending',
	});
}
