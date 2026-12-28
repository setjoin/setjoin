import { isDisplayOnlySession, personalPrimary } from '$lib/offline/personalSession';
import type { JmapAccount, JmapSession } from '$lib/types/jmap';

const MAIL = 'urn:ietf:params:jmap:mail';
const VENDOR = 'urn:setjoin:params:jmap:mail';
const SUBMISSION = 'urn:ietf:params:jmap:submission';
const permissions: readonly string[] = ['read', 'full_access', 'send_as', 'send_on_behalf'];

type TenantScope = { tenantId?: unknown };

function record(value: unknown): value is Record<string, unknown> {
	if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
	const prototype = Object.getPrototypeOf(value);
	return prototype === Object.prototype || prototype === null;
}

function flag(source: Record<string, unknown>, key: string): boolean | null {
	const value = Object.hasOwn(source, key) ? source[key] : null;
	return typeof value === 'boolean' ? value : null;
}

function mailbox(id: string, account: unknown, tenant: string | undefined) {
	if (!/^[1-9]\d{0,18}$/.test(id) || BigInt(id) > 9223372036854775807n
		|| !record(account) || account.isPersonal !== false || account.tenantId !== tenant
		|| (account.revoked !== undefined && account.revoked !== false)) return null;
	const { name, accountCapabilities: caps } = account;
	if (typeof name !== 'string' || !name.trim() || /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\u034f]/u.test(name)
		|| !record(caps) || !record(caps[MAIL])) return null;
	const vendor = caps[VENDOR];
	if (!record(vendor) || !Object.hasOwn(vendor, 'delegateGrants')
		|| (vendor.tenantId !== undefined && vendor.tenantId !== tenant)
		|| (vendor.revoked !== undefined && vendor.revoked !== false)) return null;
	if (!Array.isArray(vendor.delegateGrants)) return null;
	const grants: readonly unknown[] = vendor.delegateGrants;
	if (!grants.length || grants.length > permissions.length) return null;
	for (const i of grants.keys()) {
		if (!Object.hasOwn(grants, i)) return null;
		const valid = typeof grants[i] === 'string' && permissions.includes(grants[i]);
		if (!valid || grants.indexOf(grants[i]) !== i) return null;
	}

	// Only explicit grants count. Older discovery could advertise submission
	// or aliases for FullAccess alone. That is a warning, never a send right.
	const fullAccess = grants.includes('full_access');
	const sendAs = grants.includes('send_as');
	const sendOnBehalf = grants.includes('send_on_behalf');
	const submission = record(caps[SUBMISSION]) || vendor.inlineDelegatedSubmission === true;
	const aliases = Array.isArray(vendor.sendAsAliases) && vendor.sendAsAliases.length > 0;
	const legacy = vendor.legacyBundledGrants === true
		|| (fullAccess && !sendAs && (aliases || (!sendOnBehalf && submission)));
	return {
		id, name, fullAccess, sendAs, sendOnBehalf, legacy,
		// Each V025 flag is independent. Missing discovery data stays unknown.
		messageCopyForSentAsEnabled: flag(vendor, 'messageCopyForSentAsEnabled'),
		messageCopyForSendOnBehalfEnabled: flag(vendor, 'messageCopyForSendOnBehalfEnabled')
	};
}

/** Read only the current actor's discovery, never a mailbox selected by URL or cache. */
export function delegatedMailboxes(session: (JmapSession & TenantScope) | null) {
	if (!session || isDisplayOnlySession(session) || !record(session.accounts)
		|| !Object.hasOwn(session, 'username')) return [];
	const primary = personalPrimary(session);
	if (!primary || session.accounts[primary].name !== session.username) return [];
	const tenant = Object.hasOwn(session, 'tenantId') ? session.tenantId : undefined;
	if (tenant !== undefined && (typeof tenant !== 'string' || !tenant.trim())) return [];
	const owner: JmapAccount & TenantScope = session.accounts[primary];
	if (Object.hasOwn(owner, 'tenantId') && owner.tenantId !== tenant) return [];
	const rows = [];
	for (const [id, account] of Object.entries(session.accounts)) {
		if (id === primary) continue;
		const row = mailbox(id, account, tenant);
		if (row) rows.push(row);
	}
	return rows;
}
