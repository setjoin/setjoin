import type { JmapSession } from '$lib/types/jmap';
import { parsePreviewProjection } from './e5AdminPreview';
import { personalPrimary } from './personalSession';

const MAX_DAYS = 100_000_000;

// Validate the server projection without granting access. The caller owns
// login, pairing, request and UI publication lifetimes.
export function projectMetadataDiscovery(
	session: JmapSession, page: Pick<Location, 'origin' | 'protocol'>, now: number
) {
	const { apiUrl, username, primaryAccounts, accounts, isGuest, effectiveCapabilities: caps } = session;
	if (apiUrl !== '/jmap' && !(page.protocol === 'https:' && apiUrl === page.origin + '/jmap')) return null;
	const hasUsername = Object.hasOwn(session, 'username');
	if (hasUsername && typeof username !== 'string') return null;
	const mailboxId = personalPrimary(session);
	if (!mailboxId || (isGuest !== undefined && isGuest !== false) ||
		caps?.apps?.mail !== true || !Object.hasOwn(caps.apps, 'mail')) return null;
	const raw = caps.offline;
	const policy = parsePreviewProjection(raw);
	if (!policy?.allowed || policy.approvalState !== 'approved' ||
		!Number.isSafeInteger(policy.maxOfflineDays) || policy.maxOfflineDays <= 0 ||
		policy.maxOfflineDays > MAX_DAYS ||
		!Number.isFinite(new Date(now - policy.maxOfflineDays * 86_400_000).getTime())) return null;

	const account = accounts[mailboxId];
	const apps = caps.apps;
	const policyBytes = JSON.stringify(raw);
	Object.freeze(policy.requested);
	Object.freeze(policy.effective);
	for (const source of Object.values(policy.sources)) Object.freeze(source);
	Object.freeze(policy.sources);
	Object.freeze(policy);

	// The writable session can be mutated in place by a subscriber. Keep a
	// separate immutable policy and check the original evidence on every use.
	const intact = () => session.apiUrl === apiUrl && session.username === username &&
		session.isGuest === isGuest && Object.hasOwn(session, 'username') === hasUsername &&
		session.primaryAccounts === primaryAccounts && session.accounts === accounts &&
		accounts[mailboxId] === account && personalPrimary(session) === mailboxId &&
		session.effectiveCapabilities === caps && caps.apps === apps && apps.mail === true &&
		caps.offline === raw && JSON.stringify(raw) === policyBytes;
	return Object.freeze({ mailboxId, policy, intact });
}
