export type JournalFailurePolicy = 'defer' | 'fail_closed';

export function isJournalFailurePolicy(value: unknown): value is JournalFailurePolicy {
	return value === 'defer' || value === 'fail_closed';
}

const checks = [
	'transportIdVerified', 'messageIdVerified', 'senderVerified',
	'timestampVerified', 'onBehalfOfVerified', 'originalVerified'
] as const;
const roles = ['to', 'cc', 'bcc', 'expanded'] as const;
type Check = (typeof checks)[number];
type Role = (typeof roles)[number];

// One transport snapshot. A verified optional field may be confirmed absent.
// Counts cover every verified delivery, including repeats. Null means unverified.
export type JournalEvidence = Readonly<Record<Check, boolean> & Record<Role, number | null> & {
	reportSha256: string | null;
	pinnedReportSha256?: string | null;
}>;

export type DigestStatus = 'missing' | 'invalid' | 'uncompared' | 'match' | 'mismatch';

function isSha256(value: unknown): value is string {
	return typeof value === 'string' && value.length === 64 && /^[a-f0-9]{64}$/i.test(value);
}

function digestStatus(report: unknown, pinned: unknown): DigestStatus {
	if (report === null || report === undefined) return 'missing';
	if (!isSha256(report)) return 'invalid';
	if (pinned === null || pinned === undefined) return 'uncompared';
	if (!isSha256(pinned)) return 'invalid';
	return report.toLowerCase() === pinned.toLowerCase() ? 'match' : 'mismatch';
}

// journaling_worker::envelope counts deliveries and list associations together.
const maxEntries = 1_000;

/** Project only public labels, bounded counts and comparison results. */
export function validateJournalEvidence(input: unknown) {
	if (!input || typeof input !== 'object') return null;
	try {
		return Array.isArray(input) ? null : projectEvidence(input);
	} catch {
		// An unreadable snapshot must not surface an exception with report details.
		return null;
	}
}

function projectEvidence(input: object) {
	const read = (key: keyof JournalEvidence): unknown =>
		Object.hasOwn(input, key) ? Reflect.get(input, key) : undefined;

	const missing: (Check | Role | 'recipients')[] = checks.filter(key => read(key) !== true);
	const counts: { role: Role; count: number | null }[] = [];
	let deliveries = 0;
	let expanded = 0;
	for (const role of roles) {
		const value = read(role);
		if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0 || value > maxEntries) {
			missing.push(role);
			counts.push({ role, count: null });
			continue;
		}
		counts.push({ role, count: value || 0 });
		if (role === 'expanded') expanded = value;
		else deliveries += value;
	}

	if (counts.every(entry => entry.count !== null)
		&& (!deliveries || expanded > deliveries || deliveries + expanded > maxEntries)) {
		missing.push('recipients');
	}

	return {
		complete: missing.length === 0,
		missing,
		counts,
		digest: digestStatus(read('reportSha256'), read('pinnedReportSha256'))
	};
}
