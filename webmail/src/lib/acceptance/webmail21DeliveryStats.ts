import {
	canonicalDomainName, domainNameProblem, formatByteSize, normalizePolicyDomain, parseMessageBytes
} from '../admin/domainInput';
import { hasMissingEntry } from './evidenceBounds';

// W21 Stage 0. The caller supplies synthetic, permission-scoped evidence.
// A verified read means the response belongs to the current request.
export const webmail21Enabled = false;
type Unavailable = 'loading' | 'failed' | 'restricted' | 'unverified';
export type Read<T> =
	| Readonly<{ state: Unavailable }>
	| Readonly<{ state: 'verified'; data: T }>;

function unavailable(state: Unavailable) {
	return Object.freeze({ state, retry: state === 'failed' || state === 'unverified', data: null });
}

function section<T>(data: T, empty = false) {
	return Object.freeze({ state: empty ? 'empty' as const : 'ready' as const, retry: false, data });
}

// T50. The pending object itself is the ticket. Editing or retrying creates
// a new identity even for A -> B -> A. Generated records never prove health.
type DnsAction = 'generate' | 'verify';
type DnsCheck = Readonly<{ type: string; name: string; status: string }>;
type DnsReply =
	| Readonly<{ action: 'generate'; domain: string; records: readonly string[] }>
	| Readonly<{ action: 'verify'; domain: string; allPass: boolean; checks: readonly DnsCheck[] | null }>
	| Readonly<{ action: DnsAction; error: string }>;

export type DnsState = Readonly<{
	input: string;
	domain: string;
	/** Active selector from the fixture. Null explicitly means no active selector. */
	selector: string | null;
	action: DnsAction | null;
	status: 'idle' | 'busy' | 'failed' | 'generated' | 'passed' | 'unverified';
	error: string | null;
	records: readonly string[] | null;
	checks: readonly DnsCheck[] | null;
}>;

export function dnsInput(input: string, selector: string | null): DnsState {
	return Object.freeze({
		input, domain: canonicalDomainName(input), selector, action: null, status: 'idle',
		error: null, records: null, checks: null
	});
}

export function startDns(current: DnsState, action: DnsAction, permitted: boolean): DnsState {
	if (permitted !== true || current.status === 'busy' || domainNameProblem(current.input)) return current;
	return Object.freeze({ ...dnsInput(current.input, current.selector), action, status: 'busy' });
}

function passesDns(current: DnsState, checks: readonly DnsCheck[]): boolean {
	const { domain, selector } = current;
	const required = new Map([
		['MX', domain], ['SPF', domain], ['DMARC', `_dmarc.${domain}`]
	]);
	if (selector !== null) {
		if (!selector.trim()) return false;
		required.set('DKIM', `${selector.toLowerCase()}._domainkey.${domain}`);
	}
	for (const check of checks) {
		if (check.status !== 'pass' || required.get(check.type) !== canonicalDomainName(check.name)) {
			return false;
		}
		required.delete(check.type);
	}
	return required.size === 0;
}

export function finishDns(current: DnsState, ticket: DnsState, reply: DnsReply): DnsState {
	if (current !== ticket || current.status !== 'busy' || current.action !== reply.action) return current;
	if ('error' in reply) return Object.freeze({ ...current, status: 'failed', error: reply.error });
	if (canonicalDomainName(reply.domain) !== current.domain) {
		return Object.freeze({ ...current, status: 'failed', error: 'domain-mismatch' });
	}
	if (reply.action === 'generate') {
		if (!reply.records.length || hasMissingEntry(reply.records) || reply.records.some((record) => !record.trim())) {
			return Object.freeze({ ...current, status: 'failed', error: 'missing-records' });
		}
		return Object.freeze({ ...current, status: 'generated', records: Object.freeze([...reply.records]) });
	}
	const checks = reply.checks && !hasMissingEntry(reply.checks)
		? reply.checks.map(({ type, name, status }) => Object.freeze({ type, name, status })) : null;
	const passed = reply.allPass === true && checks && passesDns(current, checks);
	return Object.freeze({
		...current, status: passed ? 'passed' : 'unverified', checks: checks ? Object.freeze(checks) : null
	});
}

type PolicyList = 'enforce' | 'skip';
type Policy = Readonly<{ enforce_domains: readonly string[]; skip_domains: readonly string[] }>;

export function policyEntry(input: string, list: PolicyList, read: Read<Policy>, canWrite: boolean) {
	const domain = normalizePolicyDomain(input);
	const state = read.state === 'verified' && canWrite !== true ? 'restricted' : read.state;
	const base = { input, domain, list, state, retry: state === 'failed' || state === 'unverified' };
	if (read.state !== 'verified' || canWrite !== true) {
		return Object.freeze({ ...base, problem: 'unavailable', location: null });
	}
	if (hasMissingEntry(read.data.enforce_domains) || hasMissingEntry(read.data.skip_domains)) {
		return Object.freeze({ ...base, state: 'unverified', retry: true, problem: 'unavailable', location: null });
	}
	const problem = domainNameProblem(domain);
	if (problem) return Object.freeze({ ...base, problem, location: null });
	for (const source of ['enforce', 'skip'] as const) {
		const entries = source === 'enforce' ? read.data.enforce_domains : read.data.skip_domains;
		const index = entries.findIndex((entry) => normalizePolicyDomain(entry) === domain);
		if (index !== -1) {
			return Object.freeze({
				...base, problem: source === list ? 'duplicate' : 'conflict',
				location: Object.freeze({ source, index })
			});
		}
	}
	return Object.freeze({ ...base, problem: null, location: null });
}

// Creation falls back to 50 MiB for nonpositive bytes. Updates pass the
// value through. The editor requires explicit positive, exactly representable bytes.
export const defaultMessageBytes = 52_428_800;
type DomainRow = Readonly<{ id: number; name: string; maxMessageBytes: number }>;

export function domainForm(
	input: string, sizeInput: string, existing: readonly DomainRow[], editingId: number | null
) {
	const name = canonicalDomainName(input);
	const incomplete = hasMissingEntry(existing);
	const duplicate = incomplete ? null : existing.find((row) =>
		row.id !== editingId && canonicalDomainName(row.name) === name);
	const { bytes, problem } = parseMessageBytes(sizeInput);
	return Object.freeze({
		input, sizeInput, name, editingId, bytes, sizeLabel: bytes === null ? null : formatByteSize(bytes),
		nameProblem: domainNameProblem(input) || (incomplete ? 'unverified' : duplicate ? 'duplicate' : null),
		duplicateId: duplicate?.id ?? null, sizeProblem: problem || null
	});
}

export function confirmedDomain(form: ReturnType<typeof domainForm>, savedId: number, read: Read<DomainRow>) {
	return !form.nameProblem && form.bytes !== null && read.state === 'verified'
		&& Number.isSafeInteger(savedId) && savedId > 0
		&& (form.editingId === null || form.editingId === savedId) && read.data.id === savedId
		&& canonicalDomainName(read.data.name) === form.name && read.data.maxMessageBytes === form.bytes;
}

// T51. No placeholder count, interpolation of missing dates or inferred zero.
// A single ordered series supplies both the chart and the accessible table.
function count(value: unknown): number | null {
	return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : null;
}

export function metric(read: Read<unknown>) {
	const value = read.state === 'verified' ? count(read.data) : null;
	return Object.freeze({
		state: read.state === 'verified' && value === null ? 'unverified' : read.state,
		value, text: value === null ? '—' : String(value)
	});
}

function measured(data: unknown) {
	return metric({ state: 'verified', data });
}

const volume = Object.freeze(['received', 'sent', 'bounced'] as const);
const authentication = Object.freeze(['pass', 'fail', 'none'] as const);
type Day<K extends string> = Readonly<{ date: string }> & Readonly<Partial<Record<K, unknown>>>;
type VolumeDay = Day<(typeof volume)[number]>;
type TrendDay = Day<(typeof authentication)[number]>;
type Cell<K extends string> = Readonly<{ category: K }> & ReturnType<typeof metric>;

function series<K extends string>(legend: readonly K[], days: readonly Day<K>[]) {
	if (hasMissingEntry(days)) return null;
	const dates = new Set<string>();
	const rows: Readonly<{ date: string; cells: readonly Cell<K>[] }>[] = [];
	for (const day of days) {
		const { date } = day;
		if (!/^\d{4}-\d{2}-\d{2}$/.test(date) || !Number.isFinite(Date.parse(date))
			|| new Date(date).toISOString().slice(0, 10) !== date || dates.has(date)) return null;
		dates.add(date);
		const cells = legend.map((category) => Object.freeze({ category, ...measured(day[category]) }));
		rows.push(Object.freeze({ date, cells: Object.freeze(cells) }));
	}
	rows.sort((a, b) => a.date < b.date ? -1 : a.date > b.date ? 1 : 0);
	return Object.freeze({ legend, rows: Object.freeze(rows) });
}

type Rank = Readonly<{ email: string; count: unknown }>;
type Report = Readonly<{
	period: string;
	daily: readonly VolumeDay[];
	topSenders: readonly Rank[];
	topRecipients: readonly Rank[];
	ruleTriggers: readonly Readonly<{ ruleName: string; count: unknown }>[];
	totalReceived?: unknown;
	totalSent?: unknown;
	totalBounced?: unknown;
	spamCount?: unknown;
}>;

function ranking(rows: readonly Rank[]) {
	return Object.freeze(rows.map(({ email, count }) => Object.freeze({ email, count: measured(count) })));
}

// Totals and daily rows are separate reads. Never invent a total from
// partial rows or present a contradictory aggregate as confirmed.
function checkedTotal(days: readonly VolumeDay[], category: (typeof volume)[number], total: unknown) {
	let sum = 0;
	let complete = true;
	for (const day of days) {
		const value = count(day[category]);
		if (value === null) {
			complete = false;
			continue;
		}
		sum += value;
		if (!Number.isSafeInteger(sum)) return metric({ state: 'unverified' });
	}
	const reported = count(total);
	if (reported === null || reported < sum || (complete && reported !== sum)) {
		return metric({ state: 'unverified' });
	}
	return measured(reported);
}

function reportData(report: Report) {
	const daily = series(volume, report.daily);
	if (!daily || [report.topSenders, report.topRecipients, report.ruleTriggers].some(hasMissingEntry)) return null;
	const { totalReceived, totalSent, totalBounced, spamCount } = report;
	return Object.freeze({
		daily, topSenders: ranking(report.topSenders), topRecipients: ranking(report.topRecipients),
		ruleTriggers: Object.freeze(report.ruleTriggers.map(({ ruleName, count }) =>
			Object.freeze({ ruleName, count: measured(count) }))),
		totalReceived: checkedTotal(report.daily, 'received', totalReceived),
		totalSent: checkedTotal(report.daily, 'sent', totalSent),
		totalBounced: checkedTotal(report.daily, 'bounced', totalBounced),
		spamCount: measured(spamCount)
	});
}

type ReportState = Readonly<{
	days: 7 | 14 | 30;
	state: Unavailable | 'ready';
	retry: boolean;
	data: ReturnType<typeof reportData>;
}>;

export function startReport(days: ReportState['days']): ReportState {
	return Object.freeze({ days, ...unavailable('loading') });
}

export function finishReport(current: ReportState, ticket: ReportState, read: Read<Report>): ReportState {
	if (current !== ticket || current.state !== 'loading') return current;
	const { days } = current;
	if (read.state !== 'verified') return Object.freeze({ days, ...unavailable(read.state) });
	const data = read.data.period === String(days) ? reportData(read.data) : null;
	if (!data) return Object.freeze({ days, ...unavailable('unverified') });
	return Object.freeze({ days, state: 'ready', retry: false, data });
}

type Summary = Readonly<Partial<Record<'pass' | 'fail' | 'none' | 'temperror', unknown>>>;
export function dmarcSummary(read: Read<Summary>) {
	if (read.state !== 'verified') return unavailable(read.state);
	const { pass, fail, none, temperror } = read.data;
	return section(Object.freeze({
		pass: measured(pass), fail: measured(fail), none: measured(none), temperror: measured(temperror)
	}));
}

export function dmarcTrend(read: Read<readonly TrendDay[] | null>) {
	if (read.state !== 'verified') return unavailable(read.state);
	const data = series(authentication, read.data === null ? [] : read.data);
	return data ? section(data, data.rows.length === 0) : unavailable('unverified');
}

// Synthetic redacted row IDs for recent failures and S/MIME trust entries.
export function entryList(read: Read<readonly string[] | null>) {
	if (read.state !== 'verified') return unavailable(read.state);
	const rows = read.data === null ? [] : read.data;
	if (hasMissingEntry(rows) || rows.some((id) => !id.trim())) return unavailable('unverified');
	return section(Object.freeze([...rows]), rows.length === 0);
}

export function dmarcPoll(enabled: boolean) {
	return enabled === true ? Object.freeze(['live', 'trend', 'failures'] as const) : Object.freeze([]);
}

// T58. Revisions identify both the sample and the pattern set, without
// carrying sample text or matched content into review evidence.
type DlpRun = Readonly<{ revision: string; matches: unknown; unchecked: unknown }>;

export function dlpResult(revision: string, run: DlpRun | null) {
	if (!revision.trim() || run?.revision !== revision) {
		return Object.freeze({ state: 'untested', matches: null });
	}
	const matches = count(run.matches);
	if (count(run.unchecked) !== 0 || matches === null) {
		return Object.freeze({ state: 'partial', matches: null });
	}
	return Object.freeze({ state: matches === 0 ? 'no-match' : 'matched', matches });
}

type SpamStats = Readonly<{
	enabled: boolean;
	total_models: unknown;
	total_samples: unknown;
	min_samples: unknown;
}>;

export function spamTraining(read: Read<SpamStats>) {
	if (read.state !== 'verified') return unavailable(read.state);
	const { enabled, total_models, total_samples, min_samples } = read.data;
	const models = count(total_models);
	const samples = count(total_samples);
	const minimumSamples = count(min_samples);
	if (typeof enabled !== 'boolean' || models === null || samples === null || minimumSamples === null) {
		return unavailable('unverified');
	}
	return section(Object.freeze({ enabled, models, samples, minimumSamples }), models === 0 && samples === 0);
}

type Rule = Readonly<{ kind: 'rule' | 'pattern'; name: string; enabled: boolean }>;

export function ruleSwitches(rules: readonly Rule[]) {
	return Object.freeze(rules.map(({ kind, name, enabled }) => Object.freeze({ kind, name, enabled })));
}

type Change = Readonly<{
	action: 'delete-domain' | 'delete-rule' | 'remove-pattern' | 'delete-anchor'
		| 'reset-model' | 'enable-model' | 'disable-model';
	target: string;
	impact: string;
}>;
type Outcome =
	| Readonly<{ state: 'confirm' | 'cancelled' | 'succeeded' }>
	| Readonly<{ state: 'rejected' | 'interrupted'; reason: string }>;

/** Confirmation evidence only. An interrupted write requires a read before retry. */
export function changeReview(change: Change, outcome: Outcome, canWrite: boolean) {
	const { action, target, impact } = change;
	const allowed = canWrite === true && Boolean(target.trim() && impact.trim());
	const state = allowed ? outcome.state : 'blocked';
	return Object.freeze({
		action, target, impact, state,
		reason: allowed && 'reason' in outcome ? outcome.reason : null,
		canCancel: state === 'confirm' || state === 'rejected' || state === 'interrupted',
		retry: state === 'rejected', needsReadback: state === 'interrupted' || state === 'succeeded'
	});
}

// Keep the saved revision until the served certificate is independently
// verified after restart. This contract never schedules a restart.
export function tlsReview(
	config: Read<string>, canWrite: boolean, savedRevision: string | null, verifiedServedRevision: string | null
) {
	const pending = Boolean(savedRevision?.trim() && savedRevision !== verifiedServedRevision);
	return Object.freeze({
		canSave: canWrite === true && config.state === 'verified' && Boolean(config.data.trim()),
		retry: config.state === 'failed' || config.state === 'unverified',
		pendingRestart: pending,
		verify: pending ? 'check-served-certificate-after-restart' : null
	});
}
