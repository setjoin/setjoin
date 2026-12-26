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

import { rotateLoginActivity, savedLoginGeneration } from './mailLogin';
export { mailLoginGeneration, mailLoginSignal } from './mailLogin';

const MAIL = 'urn:ietf:params:jmap:mail';
const VENDOR = 'urn:setjoin:params:jmap:mail';
const SUBMISSION = 'urn:ietf:params:jmap:submission';
const metadataCredentials = writable(0);
const revoked = writable(0);
const leaseStore = writable<PersonalLease | null>(null);
const issues = writable(0);
const issueView = writable<number | null>(0);
export const metadataCredentialRevision = readonly(metadataCredentials);
export const mailAuthorityRevision = readonly(revoked);
export const personalLease = readonly(leaseStore);
export const issueRevision = readonly(issues);
export const personalIssueView = readonly(issueView);

type Member = { userId: number; email: string };
type Profile = { email: string; userId?: number; hasMailbox: boolean; accountType?: 'member' | 'guest' };
type DelegatedRights = Readonly<{ mutate: boolean; submit: boolean }>;
type Grant = Member & {
	origin: string;
	mailboxId: string;
	delegates: Readonly<Record<string, DelegatedRights>>;
	native: SetjoinNativeBridge;
	paired: () => boolean;
};
type Registration = { session: JmapSession; store: OfflineStore; active: () => boolean };
type Proof = { grant: Grant; current: () => boolean };
const discoveries = new WeakMap<JmapSession, Proof>();
const displaySessions = new WeakSet<JmapSession>();
// An unavailable first context is distinct from a login which has already
// seen a paired gateway or an explicit refusal. Only a new login resets it.
function loginHistory() {
	return { pairedObserved: false, deniedOrRevoked: false, displayOnly: false };
}
let pairing = loginHistory();

let generation = savedLoginGeneration();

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

type ControlIdentity = Readonly<Profile & { online: boolean; impersonating: boolean }>;
let principal: ControlIdentity | null = null;
let owner = { pending: 0 };
let metadataRevision = 0;
const controls = writable<number | null>(null);
const cache = writable<number | null>(null);
// A control subscription is not a mailbox grant. Its owner can be a guest,
// an impersonation session, or a member without a mailbox.
export const controlLogin = readonly(controls);
export const metadataAdmission = readonly(cache);

export function captureMailOwner(): () => boolean {
	const original = owner;
	return () => owner === original;
}

export function mailTeardownPending(): boolean {
	return owner.pending > 0;
}

/** Retain only cleanup rights across a repeated logout, never across a sign-in. */
export function beginMailTeardown() {
	const original = owner;
	const next = generation + 1;
	const sameOwner = captureMailOwner();
	original.pending++;
	endMailLogin();
	let finished = false;
	return {
		sameOwner,
		current: () => sameOwner() && generation === next,
		release() {
			if (finished) return;
			finished = true;
			original.pending--;
		}
	};
}

export function startFreshMailLogin(): void {
	owner = { pending: 0 };
	endMailLogin();
}

function retireMetadata() {
	metadataIdentity = null;
	cache.set(null);
}

export function revokeMailPolicy(): void {
	pairing.deniedOrRevoked = true;
	retireMetadata();
	clearMailPolicy();
}

// Only opaque reminder IDs and firing instants are persisted in this tab.
export function reminderSessionKey(): string | null {
	return principal?.userId && !principal.impersonating
		? `setjoin.reminders.seen.${principal.userId}.${generation}` : null;
}

export function endMailLogin(): void {
	const key = reminderSessionKey();
	if (key) {
		try { sessionStorage.removeItem(key); } catch { /* Storage unavailable. */ }
	}
	const publish = rotateLoginActivity();
	generation++;
	principal = null;
	pairing = loginHistory();
	member = null;
	registration = null;
	retireMetadata();
	clearMailPolicy();
	// Synchronous control listeners must already see withdrawn proofs and
	// a closed personal lease, even before the next layout effect runs.
	controls.set(null);
	publish(generation);
}

export function updateMailIdentity(profile: Profile, online: boolean, impersonating: boolean): void {
	const { userId, email, accountType, hasMailbox } = profile;
	const continuing = principal && principal.userId === userId && principal.email === email &&
		principal.accountType === accountType && principal.hasMailbox === hasMailbox &&
		principal.online === online && principal.impersonating === impersonating;
	if (!continuing) {
		startFreshMailLogin();
		principal = { userId, email, accountType, hasMailbox, online, impersonating };
	}
	const eligible = online && !impersonating && hasMailbox === true &&
		typeof userId === 'number' && Number.isSafeInteger(userId) && userId > 0 &&
		typeof email === 'string' && email.trim().length > 0;
	if (metadataOnlyHost) {
		const declared = accountType === 'member';
		if (eligible && (declared || accountType === undefined) && metadataHostCurrent()) {
			if (!metadataIdentity) {
				metadataIdentity = Object.freeze({ userId, email, declared });
				cache.set(++metadataRevision);
			}
		} else retireMetadata();
	} else if (!continuing && eligible && accountType === 'member') {
		member = { userId, email };
	}
	if (principal) controls.set(generation);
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

function mailboxIdString(id: unknown): id is string {
	return typeof id === 'string' && id.length <= 19 && /^[1-9][0-9]*$/.test(id) &&
		BigInt(id) <= 9223372036854775807n;
}

/** A primary mailbox is a canonical positive int64 owned by this response. */
export function personalPrimary(s: JmapSession): string | null {
	const id = s?.primaryAccounts?.[MAIL];
	if (!mailboxIdString(id) || !Object.hasOwn(s, 'primaryAccounts') ||
		!Object.hasOwn(s.primaryAccounts, MAIL) || !Object.hasOwn(s, 'accounts') ||
		!s.accounts || !Object.hasOwn(s.accounts, id) ||
		s.accounts[id]?.isPersonal !== true || !Object.hasOwn(s.accounts[id], 'isPersonal')) return null;
	return id;
}

function confirmedPrimary(s: JmapSession, owner: Pick<Member, 'email'>): string | null {
	if (!s || !Object.hasOwn(s, 'username') || s.username !== owner.email ||
		(s.isGuest !== undefined && s.isGuest !== false)) return null;
	return personalPrimary(s);
}

/** Online list reads only. This confers no access to the cache or write queue. */
export function onlineMailPrimary(session: JmapSession | null): string | null {
	if (!principal?.online || principal.hasMailbox !== true || principal.accountType === 'guest' ||
		typeof principal.email !== 'string' || !principal.email.trim() || session?.effectiveCapabilities?.apps?.mail !== true ||
		!Object.hasOwn(session.effectiveCapabilities.apps, 'mail')) return null;
	return confirmedPrimary(session, principal);
}

function personalAccount(s: JmapSession, owner: Member, origin: string): string | null {
	// preflight already verified a canonical HTTPS origin. Do not normalize
	// aliases, default ports or dot segments in the response.
	return s && Object.hasOwn(s, 'apiUrl') && s.apiUrl === origin + '/jmap' ? confirmedPrimary(s, owner) : null;
}

function capabilityObject(value: unknown): value is Record<string, unknown> {
	if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
	const proto = Object.getPrototypeOf(value);
	return proto === Object.prototype || proto === null;
}

function ownField(value: unknown, name: string): unknown {
	if (!capabilityObject(value)) return undefined;
	const field = Object.getOwnPropertyDescriptor(value, name);
	return field?.enumerable && 'value' in field ? field.value : undefined;
}

// JMAP discovery reports distinct mail grants. A send-only delegate can
// submit an existing draft even though the mailbox is read-only for edits.
function delegatedRights(accounts: unknown, id: string): DelegatedRights | undefined {
	const account = ownField(accounts, id);
	if (ownField(account, 'isPersonal') !== false) return;
	const caps = ownField(account, 'accountCapabilities');
	if (!capabilityObject(ownField(caps, MAIL))) return;
	const grants = ownField(ownField(caps, VENDOR), 'delegateGrants');
	if (!Array.isArray(grants) || !grants.length || grants.length > 4) return;
	const rights = new Set<string>();
	for (let i = 0; i < grants.length; i++) {
		const right: unknown = Object.getOwnPropertyDescriptor(grants, i)?.value;
		if (right !== 'read' && right !== 'full_access' && right !== 'send_as' && right !== 'send_on_behalf') return;
		if (rights.has(right)) return;
		rights.add(right);
	}
	const full = rights.has('full_access');
	return Object.freeze({
		mutate: full && ownField(account, 'isReadOnly') === false,
		submit: (full || rights.has('send_as') || rights.has('send_on_behalf')) &&
			capabilityObject(ownField(caps, SUBMISSION))
	});
}

// Copy only operation permissions before yielding to the second pairing
// check. The subsequently published session can be changed by UI consumers.
function snapshotDelegates(accounts: unknown) {
	const snapshot: Record<string, DelegatedRights> = Object.create(null);
	if (capabilityObject(accounts)) {
		for (const id of Object.keys(accounts)) {
			if (!mailboxIdString(id)) continue;
			const rights = delegatedRights(accounts, id);
			if (rights) snapshot[id] = rights;
		}
	}
	return Object.freeze(snapshot);
}

function nativeReady(native: SetjoinNativeBridge): boolean {
	return isNative() && getNative() === native && native.version === BRIDGE_VERSION &&
		native.capabilities.includes('mailDb') && native.capabilities.includes('vault') &&
		native.capabilities.includes('attachmentCache') && native.vault?.version === VAULT_VERSION &&
		typeof native.attachmentTransfer?.context === 'function' &&
		typeof native.db?.transactionBatch === 'function' && typeof native.db.migrateStore === 'function';
}

function snapshotShell() {
	const native = getNative();
	if (!nativeReady(native)) return null;
	const { db, vault, attachmentTransfer, capabilities } = native;
	const { context } = attachmentTransfer!;
	const { migrateStore, transactionBatch, isOpen, query } = db!;
	const { isUnlocked } = vault;
	const initial = [...capabilities];
	const { origin, protocol } = location;
	const active = () => {
		try {
			return nativeReady(native) && native.db === db && native.vault === vault &&
				native.attachmentTransfer === attachmentTransfer && attachmentTransfer!.context === context &&
				db!.migrateStore === migrateStore && db!.transactionBatch === transactionBatch &&
				db!.isOpen === isOpen && db!.query === query && vault.isUnlocked === isUnlocked &&
				native.capabilities === capabilities && initial.length === capabilities.length &&
				initial.every((cap, i) => cap === capabilities[i]) &&
				location.origin === origin && location.protocol === protocol;
		} catch {
			return false;
		}
	};
	return {
		native, active, context: () => context.call(attachmentTransfer),
		complete: [isOpen, query, isUnlocked].every(fn => typeof fn === 'function'),
	};
}

function boundShell() {
	try {
		return snapshotShell();
	} catch {
		return null;
	}
}

type Shell = NonNullable<ReturnType<typeof boundShell>>;
type Preflight = { kind: 'enrolled'; origin: string } | { kind: 'unavailable' | 'aborted' | 'invalid' };

async function preflight(shell: Shell, live: () => boolean): Promise<Preflight> {
	if (!live()) return { kind: 'aborted' };
	if (!shell.active()) return { kind: 'invalid' };
	// Only a rejected initial IPC call means the pairing could not be read.
	// Never interpret an exception message or a malformed result as a grant.
	let result: Awaited<ReturnType<Shell['context']>>;
	try {
		result = await shell.context();
	} catch {
		if (!live()) return { kind: 'aborted' };
		return { kind: shell.active() ? 'unavailable' : 'invalid' };
	}
	if (!live()) return { kind: 'aborted' };
	try {
		const origin = result?.origin;
		if (!shell.active() || typeof origin !== 'string') return { kind: 'invalid' };
		const url = new URL(origin);
		if (url.protocol === 'https:' && url.origin === origin &&
			(location.protocol === 'file:' || location.origin === origin)) {
			return { kind: 'enrolled', origin };
		}
	} catch {
		// A malformed origin or result accessor fails closed.
	}
	return { kind: 'invalid' };
}

async function enrolledOrigin(native: SetjoinNativeBridge): Promise<string | null> {
	const shell = boundShell();
	if (!shell || native !== shell.native) return null;
	const reply = await preflight(shell, shell.active);
	return reply.kind === 'enrolled' ? reply.origin : null;
}

function hostedOrigin(): string | null {
	try {
		const url = new URL(location.href);
		const local = url.protocol === 'http:' && ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname);
		if ((url.protocol === 'https:' || local) && !url.username && !url.password &&
			url.origin === location.origin) return url.origin;
	} catch {
		// Packaged or unknown transports have no online presentation alternative.
	}
	return null;
}

export function isDisplayOnlySession(session: JmapSession | null): boolean {
	return pairing.displayOnly || (!!session && displaySessions.has(session));
}

type DiscoveryLifetime = {
	// Includes login and listener ownership, independent of credential rotation.
	latest: () => boolean;
	allowReplacement: (eligible: () => boolean) => void;
};
type Discovery = Partial<DiscoveryLifetime> & {
	current: () => boolean;
	load: (current: () => boolean, hosted?: string) => Promise<JmapSession>;
};
type DesktopBoot = Discovery & DiscoveryLifetime & {
	publish: (session: JmapSession) => void;
};

function presentation(response: JmapSession, actor: Member): JmapSession | null {
	if (!response || !Object.hasOwn(response, 'username') || response.username !== actor.email ||
		(response.isGuest !== undefined && response.isGuest !== false)) return null;
	const caps = response.effectiveCapabilities;
	if (!caps?.apps || (caps.apps.mail === true && !confirmedPrimary(response, actor))) return null;
	const ui = { ...caps };
	delete ui.offline;
	return { ...response, effectiveCapabilities: ui };
}

// UI and protected reads share the exact same preflight. A normal hosted UI
// may read its own online entitlements before enrollment. It gets no native
// grant, no offline policy, and no second fetch after a discovery was tried.
async function discover(request: Discovery | DesktopBoot): Promise<JmapSession | null> {
	const boot = 'publish' in request ? request : undefined;
	const actor = member;
	if (!actor || !request.current()) return null;
	const history = pairing;
	const sameLogin = captureMailLogin();
	// An obsolete credential must not hide malformed pairing evidence from
	// the still-current actor. Only current credentials may start a request.
	const latest = () => sameLogin() && actor === member && (request.latest?.() ?? true);
	const permission = policyGeneration;
	try {
		const shell = boundShell();
		if (!shell) {
			if (latest()) revokeMailPolicy();
			return null;
		}
		const first = await preflight(shell, latest);
		if (!latest() || first.kind === 'aborted') return null;
		if (first.kind === 'invalid' || !shell.active()) {
			revokeMailPolicy();
			return null;
		}
		if (first.kind === 'enrolled') history.pairedObserved = true;
		const origin = hostedOrigin();
		const mayPresent = () => !history.pairedObserved && !history.deniedOrRevoked &&
			shell.complete && !!origin && hostedOrigin() === origin;
		if (!request.current()) {
			request.allowReplacement?.(() => latest() && shell.active() && !history.deniedOrRevoked &&
				(first.kind === 'enrolled' ? permission === policyGeneration : !!boot && mayPresent()));
			return null;
		}
		if (first.kind === 'unavailable') {
			// A parallel caps refresh can fail in the same way. Invalidate
			// protected evidence without cancelling the separate UI request.
			policyGeneration++;
			suspendMailPolicy();
			const active = () => request.current() && actor === member && shell.active() && mayPresent();
			if (!boot || !origin || !active()) return null;
			const response = await request.load(active, origin);
			if (!active()) return null;
			const view = presentation(response, actor);
			if (!view) {
				revokeMailPolicy();
				return null;
			}
			if (active()) {
				history.displayOnly = true;
				displaySessions.add(view);
				boot.publish(view);
			}
			return null;
		}
		if (first.kind !== 'enrolled') return null;
		const current = () => latest() && request.current() && shell.active();
		const response = await request.load(current);
		if (!latest()) return null;
		if (!shell.active()) {
			revokeMailPolicy();
			return null;
		}
		if (!request.current()) return null;
		const delegates = snapshotDelegates(response?.accounts);
		const after = await preflight(shell, latest);
		if (!latest()) return null;
		if (after.kind !== 'enrolled' || after.origin !== first.origin || !shell.active()) {
			revokeMailPolicy();
			return null;
		}
		if (!current()) return null;
		const mailboxId = personalAccount(response, actor, first.origin);
		if (!mailboxId) {
			revokeMailPolicy();
			return null;
		}
		if (!hasPolicy(response) || (grant && (grant.origin !== first.origin ||
			grant.mailboxId !== mailboxId || !grant.paired()))) revokeMailPolicy();
		if (!current()) return null;
		discoveries.set(response, {
			current: () => current() && permission === policyGeneration,
			grant: { ...actor, origin: first.origin, mailboxId, delegates, native: shell.native, paired: shell.active }
		});
		if (boot) {
			history.displayOnly = false;
			boot.publish(response);
		}
		return response;
	} catch {
		if (request.current() && actor === member) {
			policyGeneration++;
			suspendMailPolicy();
		}
		return null;
	}
}

export async function discoverDesktopSession(boot: DesktopBoot): Promise<void> {
	await discover(boot);
}

// No UI handler on the caps path. Only the exact paired response carries proof.
export function pairedDiscovery(
	load: (active: () => boolean) => Promise<JmapSession>, current: () => boolean,
	lifetime?: DiscoveryLifetime
): Promise<JmapSession | null> {
	return discover({ current, load, latest: lifetime?.latest, allowReplacement: lifetime?.allowReplacement });
}

export function publishMailPolicy(fresh: JmapSession, current: JmapSession): boolean {
	if (isDisplayOnlySession(current) || displaySessions.has(fresh)) return false;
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

/** Enqueue requires the paired grant. Replay also requires a fresh matching
 * discovery. A missing delegate never revokes the primary or its neighbors. */
export function allowsDelegatedMail(
	lease: PersonalLease, targetId: string, submission: boolean, fresh?: JmapSession
): boolean {
	const owner = grant;
	if (!owner || lease !== currentLease || !lease.isCurrent() || isDisplayOnlySession(fresh ?? null) ||
		!mailboxIdString(targetId) || targetId === lease.mailboxId || typeof submission !== 'boolean') return false;
	const operation = submission ? 'submit' : 'mutate';
	if (!owner.delegates[targetId]?.[operation]) return false;
	if (fresh === undefined) return true;
	return personalAccount(fresh, owner, lease.origin) === lease.mailboxId && hasPolicy(fresh) &&
		delegatedRights(fresh.accounts, targetId)?.[operation] === true;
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
		if (!visible() || view !== viewGeneration || !lease.isCurrent()) throw new Error('Personal mailbox changed');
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
