import type { LatestReceipt } from './latestReceipt';

type Job = Exclude<LatestReceipt, { status: 'none' }>;
export type ReviewOwner = { userId: number; mailboxId: string };

export const permissions = ['full_access', 'send_as', 'send_on_behalf'] as const;
export type Grants = Record<(typeof permissions)[number], boolean>;
export type Delegate = {
	mailbox_id: string;
	delegate_id: string;
	source: Grants;
	target: Grants;
};
export type Checkpoint = {
	watermark: number | null;
	resumable: boolean;
	finished: boolean;
	errors: number;
	skipped: number;
};
export type PstImport = {
	source_manifest_sha256: string;
	total: number;
	imported: number;
	corrupt: number;
	skipped: number;
	corrupt_acknowledged?: boolean;
};
export type MigrationReview = {
	delegates?: Delegate[];
	recurring?: { total: number; preserved: number };
	checkpoint?: Checkpoint;
	pst?: PstImport;
};

// Compare each grant on the same mailbox/delegate pair. FullAccess confers no send rights.
export function delegateDiff({ source, target }: Delegate) {
	const rows = permissions.map(permission => ({
		permission,
		source: source[permission],
		target: target[permission]
	}));
	const state = rows.some(row => row.target && !row.source) ? 'escalation'
		: rows.some(row => row.source && !row.target) ? 'reduced' : 'preserved';
	return { rows, state } as const;
}

export function pstAccounting(pst: PstImport) {
	const pending = pst.total - pst.imported - pst.corrupt - pst.skipped;
	if (![pst.total, pst.imported, pst.corrupt, pst.skipped, pending].every(n => Number.isSafeInteger(n) && n >= 0)
		|| !/^[a-f0-9]{64}$/i.test(pst.source_manifest_sha256) || /^0+$/.test(pst.source_manifest_sha256)) return null;
	const blocked = pst.corrupt > 0 && pst.corrupt_acknowledged !== true;
	const state = blocked ? 'unacknowledged' : pending > 0 ? 'pending'
		: pst.corrupt || pst.skipped ? 'exceptions' : 'accounted';
	return { pending, blocked, state } as const;
}

function checkpointResumable(job: Job) {
	const { checkpoint, pst } = job.progress.review ?? {};
	if (job.status !== 'paused' || !job.sources.length || !checkpoint?.resumable
		|| checkpoint.watermark === null || checkpoint.finished) return false;
	if (!job.sources.includes('pst')) return true;
	const accounting = pst && pstAccounting(pst);
	return !!accounting && !accounting.blocked && accounting.pending > 0;
}

// A terminal worker phase and a fully reconciled migration are separate facts.
export function migrationStatus(job: Job, stale = false) {
	const { connector, ics, vcf, review } = job.progress;
	const exchange = job.sources.includes('ews') || job.sources.includes('m365');
	const calendar = exchange || job.sources.includes('ics') || !!ics;
	const archive = job.sources.includes('pst');
	const { delegates, recurring, checkpoint, pst } = review ?? {};
	const diffs = delegates?.map(delegate => ({
		mailbox: delegate.mailbox_id, delegate: delegate.delegate_id, ...delegateDiff(delegate)
	}));
	const accounting = pst && pstAccounting(pst);
	const uid = !recurring ? 'unknown' : recurring.total === 0 ? 'noSeries'
		: recurring.total === recurring.preserved ? 'matched' : 'mismatch';
	const countsClear = (!connector || connector.items_failed === 0)
		&& (ics ? ics.skipped === 0 : !job.sources.includes('ics'))
		&& (vcf ? vcf.skipped === 0 : !job.sources.includes('vcf'));
	const clean = !stale && job.sources.length > 0 && countsClear
		&& (!exchange || !!diffs) && !diffs?.some(diff => diff.state !== 'preserved')
		&& (!calendar || !!recurring) && uid !== 'mismatch'
		&& (!archive || accounting?.state === 'accounted')
		&& checkpoint?.finished === true && !checkpoint.resumable && checkpoint.watermark !== null
		&& checkpoint.errors === 0 && checkpoint.skipped === 0;
	const complete = job.status === 'completed' && clean;
	const resumable = !stale && checkpointResumable(job);
	return { diffs, uid, accounting, complete, resumable, exchange, calendar, archive } as const;
}

// Legacy connector jobs still support the existing server-side pause/resume protocol.
// A reviewed restart must stay bound to the same optional manifest and checkpoint.
export function canResume(job: Job, previous: Job = job): boolean {
	if (job.status !== 'paused' || previous.id !== job.id || job.sources.length === 0
		|| job.sources.join('|') !== previous.sources.join('|')) return false;
	const review = job.progress.review;
	const prior = previous.progress.review;
	if (!review && !prior) return !job.sources.includes('pst');
	return checkpointResumable(job) && (job === previous || checkpointResumable(previous))
		&& review?.pst?.source_manifest_sha256 === prior?.pst?.source_manifest_sha256
		&& review?.pst?.total === prior?.pst?.total
		&& review?.checkpoint?.watermark === prior?.checkpoint?.watermark;
}
