// #756, ARCH-003/016/032. A login, a discovery response and an open cache
// have different lifetimes. This module never imports auth or the JMAP client.
import { readonly, writable } from 'svelte/store';
import { getNative, isNative } from '$lib/native';
import { BRIDGE_VERSION, VAULT_VERSION, type SetjoinNativeBridge } from '$lib/native/types';
import type { JmapSession } from '$lib/types/jmap';
import type { OfflineStore } from './store';
import type { PersonalIssue, PersonalLease, PersonalQueue } from './personalQueue';
import { parseOfflineCaps } from './caps';
import { parsePreviewProjection } from './e5AdminPreview';
import { MAIL_SCHEMA_VERSION } from './migrations';
import { metadataHostCurrent, metadataOnlyHost } from './metadataBridge';

const MAIL = 'urn:ietf:params:jmap:mail';
const login = writable(0);
const metadataCredentials = writable(0);
const revoked = writable(0);
const leaseStore = writable<PersonalLease | null>(null);
const issues = writable(0);
const issueView = writable<number | null>(0);
export const mailLoginGeneration = readonly(login);
export const metadataCredentialRevision = readonly(metadataCredentials);
export const mailAuthorityRevision = readonly(revoked);
export const personalLease = readonly(leaseStore);
export const issueRevision = readonly(issues);
export const personalIssueView = readonly(issueView);

type Member = { userId: number; email: string };
type Profile = { email: string; userId?: number; hasMailbox: boolean; accountType?: 'member' | 'guest' };
type Grant = Member & {
	origin: string;
	mailboxId: string;
	native: SetjoinNativeBridge;
	paired: () => boolean;
};
type Registration = { session: JmapSession; store: OfflineStore; active: () => boolean };
type Proof = { grant: Grant; current: () => boolean };
const discoveries = new WeakMap<JmapSession, Proof>();

let generation = 0;
let credentials = 0;
let readGeneration = 0;
let policyGeneration = 0;
let viewGeneration = 0;
let personalView = true;
let member: Member | null = null;
// This identity can validate a same-origin cursor discovery only. It is
// never a Member grant and never participates in the personal lease issuer.
let metadataIdentity: Readonly<Member & { declared: boolean }> | null = null;
let grant: Grant | null = null;
let registration: Registration | null = null;
let currentLease: PersonalLease | null = null;
let locked = false;
let operations = 0;
let checking = false;

export function captureMailLogin(): () => boolean {
	const ticket = generation;
	return () => ticket === generation;
}

export function captureMailRequest(): () => boolean {
	const current = captureMailLogin();
	const request = credentials;
	return () => current() && request === credentials;
}

export function rotateMailCredentials(): void {
	credentials++;
	if (metadataOnlyHost) metadataCredentials.set(credentials);
}

export function notifyIssueChange(): void {
	issues.update(n => n + 1);
}

// Delegated navigation invalidates only personal UI handles. Background
// synchronization still needs the primary lease to protect pending edits.
export function setPersonalIssueView(visible: boolean): void {
	if (personalView === visible) return;
	personalView = visible;
	viewGeneration++;
	issueView.set(visible ? viewGeneration : null);
}

function pause() {
	readGeneration++;
	if (currentLease) {
		currentLease = null;
		leaseStore.set(null);
	}
}

export function suspendMailPolicy(): void {
	grant = null;
	pause();
}

function clearMailPolicy(): void {
	policyGeneration++;
	suspendMailPolicy();
	revoked.update(n => n + 1);
}

export function revokeMailPolicy(): void {
	if (metadataIdentity) endMailLogin();
	else clearMailPolicy();
}

export function endMailLogin(): void {
	generation++;
	member = null;
	metadataIdentity = null;
	registration = null;
	clearMailPolicy();
	login.set(generation);
}

export function updateMailIdentity(profile: Profile, online: boolean, impersonating: boolean): void {
	const id = profile.userId;
	const eligible = online && !impersonating &&
		profile.hasMailbox === true && typeof id === 'number' && Number.isSafeInteger(id) && id > 0 &&
		typeof profile.email === 'string' && profile.email.trim().length > 0;
	if (metadataOnlyHost) {
		const declared = profile.accountType === 'member';
		const valid = eligible && (declared || profile.accountType === undefined) && metadataHostCurrent();
		if (valid && metadataIdentity?.userId === id && metadataIdentity.email === profile.email &&
			metadataIdentity.declared === declared) return;
		if (metadataIdentity || valid) endMailLogin();
		if (valid) metadataIdentity = Object.freeze({ userId: id, email: profile.email, declared });
		return;
	}
	const valid = eligible && profile.accountType === 'member';
	if (valid && member?.userId === id && member.email === profile.email) return;
	if (member || valid) endMailLogin();
	if (valid) member = { userId: id, email: profile.email };
}

/** Compare discovery evidence without exposing a principal or an enrollment. */
export function captureMetadataMember(): ((username?: unknown) => boolean) | null {
	const actor = metadataIdentity;
	if (!actor || !metadataHostCurrent()) return null;
	return username => actor === metadataIdentity && metadataHostCurrent() &&
		(username === undefined || username === actor.email);
}

export function hasMailMember(): boolean {
	return member !== null;
}

function hasPolicy(s: JmapSession): boolean {
	const payload = s?.effectiveCapabilities;
	const policy = parseOfflineCaps(payload?.offline);
	return payload?.apps?.mail === true && policy?.allowed === true && policy.maxOfflineDays > 0 &&
		policy.approvalState === 'approved' && parsePreviewProjection(payload.offline) !== null;
}

function personalAccount(s: JmapSession, owner: Member, origin: string): string | null {
	const primary = s?.primaryAccounts?.[MAIL];
	if (!primary || typeof primary !== 'string' || primary.length > 19 ||
		!/^[1-9][0-9]*$/.test(primary) || BigInt(primary) > 9223372036854775807n ||
		!Object.hasOwn(s.primaryAccounts, MAIL) || !s.accounts || !Object.hasOwn(s.accounts, primary) ||
		s.accounts[primary]?.isPersonal !== true || s.username !== owner.email ||
		(s.isGuest !== undefined && s.isGuest !== false) || typeof s.apiUrl !== 'string') return null;
	try {
		const url = new URL(s.apiUrl);
		if (url.protocol !== 'https:' || url.origin !== origin || url.username || url.password ||
			url.pathname !== '/jmap' || /[?#]/.test(s.apiUrl) || s.apiUrl.trim() !== s.apiUrl) return null;
		return primary;
	} catch {
		return null;
	}
}

function nativeReady(native: SetjoinNativeBridge): boolean {
	return isNative() && getNative() === native && native.version === BRIDGE_VERSION &&
		native.capabilities.includes('mailDb') && native.capabilities.includes('vault') &&
		native.capabilities.includes('attachmentCache') && native.vault?.version === VAULT_VERSION &&
		typeof native.attachmentTransfer?.context === 'function' &&
		typeof native.db?.transactionBatch === 'function' && typeof native.db.migrateStore === 'function';
}

async function enrolledOrigin(native: SetjoinNativeBridge): Promise<string | null> {
	if (!nativeReady(native)) return null;
	const origin = (await native.attachmentTransfer!.context()).origin;
	if (typeof origin !== 'string' || !nativeReady(native)) return null;
	const url = new URL(origin);
	if (url.protocol !== 'https:' || origin !== url.origin) return null;
	if (location.protocol !== 'file:' && location.origin !== origin) return null;
	return origin;
}

// Proof is attached to the exact fresh response. A renderer-provided copy,
// restored UI state or cached session cannot create a grant.
export async function pairedDiscovery(
	load: () => Promise<JmapSession>, current: () => boolean
): Promise<JmapSession | null> {
	const actor = member;
	if (!actor || !current()) return null;
	const permission = policyGeneration;
	const native = getNative();
	const { db, vault, attachmentTransfer } = native;
	const paired = () => nativeReady(native) && native.db === db && native.vault === vault &&
		native.attachmentTransfer === attachmentTransfer;
	try {
		const origin = await enrolledOrigin(native);
		if (!current() || actor !== member) return null;
		if (origin && paired()) {
			const response = await load();
			if (!current() || actor !== member) return null;
			const after = await enrolledOrigin(native);
			if (!current() || actor !== member) return null;
			const mailboxId = personalAccount(response, actor, origin);
			if (after === origin && paired() && mailboxId) {
				if (!hasPolicy(response) || (grant && (grant.origin !== origin ||
					grant.mailboxId !== mailboxId || !grant.paired()))) revokeMailPolicy();
				// Caps can arrive before the initial session. A newer denial
				// invalidates that early grant even within the same login.
				discoveries.set(response, {
					current: () => current() && permission === policyGeneration,
					grant: { ...actor, origin, mailboxId, native, paired }
				});
				return response;
			}
			if (after !== null) {
				// A different verified origin or invalid principal revokes admission.
				revokeMailPolicy();
				return null;
			}
		}
	} catch {
		// A failed check provides no affirmative evidence and no raw diagnostics.
	}
	if (current() && actor === member) {
		// Unavailable evidence closes reads. It is not a definitive revocation
		// and must not consume a bootstrap intent waiting on this same login.
		policyGeneration++;
		suspendMailPolicy();
	}
	return null;
}

export function publishMailPolicy(fresh: JmapSession, current: JmapSession): boolean {
	const proof = discoveries.get(fresh);
	if (!proof?.current() || !member) return false;
	const next = proof.grant;
	if (next.userId !== member.userId || next.email !== member.email || !next.paired() ||
		personalAccount(current, member, next.origin) !== next.mailboxId || !hasPolicy(fresh)) {
		revokeMailPolicy();
		return false;
	}
	pause();
	grant = next;
	return true;
}

export function setMailLock(value: boolean) {
	locked = value;
	if (locked) pause();
	else refreshPersonalMailbox();
}

export function registerPersonalMailbox(
	session: JmapSession, store: OfflineStore, active: () => boolean
): () => void {
	const entry = { session, store, active };
	pause();
	registration = entry;
	refreshPersonalMailbox();
	return () => {
		if (registration !== entry) return;
		registration = null;
		pause();
	};
}

function admitted(owner: Grant, entry: Registration): boolean {
	return !locked && grant === owner && registration === entry && entry.active() &&
		member?.userId === owner.userId && member.email === owner.email && owner.paired() &&
		!!entry.store.personalQueue && personalAccount(entry.session, owner, owner.origin) === owner.mailboxId &&
		hasPolicy(entry.session);
}

async function verifyOpen(owner: Grant, current: () => boolean): Promise<boolean> {
	try {
		if (!current()) return false;
		const native = owner.native;
		const db = native.db!;
		if (await native.vault.isUnlocked() !== true || !current()) return false;
		const origin = await enrolledOrigin(native);
		if (!current()) return false;
		if (owner.origin !== origin) {
			revokeMailPolicy();
			return false;
		}
		if (await db.isOpen('mail') !== true || !current()) return false;
		const rows = await db.query<{ value: string }>('mail',
			"SELECT value FROM meta_mail WHERE key = 'schema_version'", []);
		return current() && rows.length === 1 && rows[0].value === String(MAIL_SCHEMA_VERSION);
	} catch {
		return false;
	}
}

// Only registration/readiness events request issuance. There is no timer or
// background open. A newer owner waits for old bridge operations to settle.
export function refreshPersonalMailbox(): void {
	const entry = registration;
	const owner = grant;
	if (!entry || !owner || checking || operations || currentLease || !admitted(owner, entry)) return;
	const ticket = readGeneration;
	const valid = () => ticket === readGeneration && admitted(owner, entry);
	checking = true;
	void verifyOpen(owner, valid).then(ok => {
		checking = false;
		if (ok && valid()) {
			const lease: PersonalLease = Object.freeze({
				origin: owner.origin, userId: owner.userId, mailboxId: owner.mailboxId,
				isCurrent: () => currentLease === lease && valid()
			});
			currentLease = lease;
			leaseStore.set(lease);
		} else if (ticket !== readGeneration) refreshPersonalMailbox();
	});
}

export function beginPersonalOperation(lease: PersonalLease): (() => void) | null {
	if (lease !== currentLease) return null;
	if (!lease.isCurrent()) {
		pause();
		return null;
	}
	operations++;
	let released = false;
	return () => {
		if (released) return;
		released = true;
		operations--;
		if (!operations) refreshPersonalMailbox();
	};
}

export async function verifyPersonalLease(lease: PersonalLease): Promise<boolean> {
	const owner = grant;
	if (!owner || lease !== currentLease) return false;
	if (!lease.isCurrent()) {
		pause();
		return false;
	}
	const ok = await verifyOpen(owner, lease.isCurrent);
	if (!ok && lease === currentLease) pause();
	return ok && lease.isCurrent();
}

export function acceptsPersonalDiscovery(lease: PersonalLease, session: JmapSession): boolean {
	// A late answer for a superseded lease cannot affect its successor.
	if (lease !== currentLease || !lease.isCurrent() || !member) return false;
	if (personalAccount(session, member, lease.origin) === lease.mailboxId && hasPolicy(session)) return true;
	// A fresh denial has the same authority as a capability-change push.
	revokeMailPolicy();
	return false;
}

async function withIssueQueue<T>(
	lease: PersonalLease, visible: () => boolean, use: (queue: PersonalQueue) => Promise<T>
): Promise<T> {
	if (!personalView) throw new Error('Personal mailbox unavailable');
	const view = viewGeneration;
	const release = beginPersonalOperation(lease);
	if (!release) throw new Error('Personal mailbox unavailable');
	try {
		const queue = registration?.store.personalQueue;
		if (!queue || !visible() || !(await verifyPersonalLease(lease)) ||
			!visible() || view !== viewGeneration || !lease.isCurrent() || registration?.store.personalQueue !== queue) {
			throw new Error('Personal mailbox changed');
		}
		const outcome = await use(queue);
		if (!lease.isCurrent()) throw new Error('Personal mailbox changed');
		return outcome;
	} finally {
		release();
	}
}

export function readPersonalIssues(lease: PersonalLease, visible: () => boolean) {
	return withIssueQueue(lease, visible, queue => queue.issues(lease));
}

export function resolvePersonalIssue(
	lease: PersonalLease, row: PersonalIssue, action: 'retry' | 'discard', visible: () => boolean
) {
	return withIssueQueue(lease, visible, queue => queue[action](lease, row));
}
