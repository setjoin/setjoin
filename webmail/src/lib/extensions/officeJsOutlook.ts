import { SvelteSet } from 'svelte/reactivity';
import {
	createOfficeJsHost, type OfficeJsCapabilities, type OfficeJsIdentity, type OfficeJsSession,
	type OfficeJsTarget
} from './officeJsHost';

export interface OutlookContext extends OfficeJsIdentity {
	readonly mailboxId: string;
	readonly mailboxKind: 'personal' | 'delegate' | 'shared';
	readonly itemId: string;
	readonly revision: number;
	readonly mode: 'read' | 'compose';
	/** The shell's From selection token, including the kind of delegated send. */
	readonly senderId: string | null;
}

const scopes = [
	'read', 'compose', 'attachment.read', 'attachment.add', 'sendEvent', 'delegate', 'shared'
] as const;
export type OutlookScope = (typeof scopes)[number];

const commands = {
	'body.getAsync': { mode: 'read', scope: 'read', minor: 3 },
	'body.setAsync': { mode: 'compose', scope: 'compose', minor: 3 },
	getAttachmentContentAsync: { mode: 'either', scope: 'attachment.read', minor: 8 },
	addFileAttachmentFromBase64Async: { mode: 'compose', scope: 'attachment.add', minor: 8 }
} as const;
export type OutlookCommand = keyof typeof commands;
type OutlookApi = OutlookCommand | 'event.completed';

/** Additional evidence for the exact Outlook build, supplied by the trusted shell. */
export interface OutlookProfile extends OfficeJsCapabilities {
	readonly mailboxService: boolean;
	readonly verifiedApis: readonly OutlookApi[];
	readonly mailboxKinds: readonly OutlookContext['mailboxKind'][];
}

export interface OutlookTarget extends OfficeJsTarget {
	readonly matrix: OfficeJsTarget['matrix'] & {
		readonly Outlook?: Readonly<Record<string, OutlookProfile>>;
	};
}

type Refusal = 'stale' | 'wrong-mode' | 'permission' | 'mailbox-access' | 'mailbox-service'
	| 'unverified-api' | 'missing-command' | 'missing-event' | 'send-review' | 'send-blocked';

function refuse(reason: Refusal) {
	return Object.freeze({ ok: false, reason } as const);
}

const accepted = Object.freeze({ ok: true } as const);

function validId(value: unknown): boolean {
	return typeof value === 'string' && value.length > 0 && value.trim() === value &&
		!/[\p{Cc}\p{Cf}]/u.test(value);
}

function snapshot(context: OutlookContext): OutlookContext {
	const { tenantId, accountId, mailboxId, mailboxKind, itemId, revision, mode, senderId } = context;
	if (![tenantId, accountId, mailboxId, itemId].every(validId) ||
		!['personal', 'delegate', 'shared'].includes(mailboxKind) ||
		!Number.isSafeInteger(revision) || revision < 0 ||
		!(mode === 'read' && senderId === null || mode === 'compose' && validId(senderId))) {
		throw new TypeError('Invalid Outlook item context');
	}
	return Object.freeze({ tenantId, accountId, mailboxId, mailboxKind, itemId, revision, mode, senderId });
}

/** One original add-in, approval and item revision. Only the trusted shell holds this controller. */
export function createOfficeJsOutlook(input: unknown, target: OutlookTarget, context: OutlookContext) {
	const owner = snapshot(context);
	const host = createOfficeJsHost(input, target, owner);
	const inspection = host.review!;
	const { manifest } = inspection;
	const review = Object.freeze({ inspection, context: owner });
	const profile = inspection.status === 'supported' && manifest.host === 'Outlook'
		? target.matrix.Outlook?.[target.version] : undefined;
	const service = profile?.mailboxService === true;
	const apis = new SvelteSet<OutlookApi>(Array.isArray(profile?.verifiedApis) ? profile.verifiedApis : []);
	const kind = owner.mailboxKind;
	const supportedKind = Array.isArray(profile?.mailboxKinds) && profile.mailboxKinds.includes(kind);
	const mailbox = profile?.requirements.Mailbox;
	const mailboxMinor = mailbox?.startsWith('1.') ? Number(mailbox.split('.')[1]) : -1;
	const write = manifest.permissions.includes('ReadWriteItem') || manifest.permissions.includes('ReadWriteMailbox');
	const permitted = write || (owner.mode === 'read' && manifest.permissions.includes('ReadItem'));
	let closed = false;

	function revoke() {
		closed = true;
		host.uninstall();
	}

	function changeContext(current: OutlookContext | null): boolean {
		if (!current || current.tenantId !== owner.tenantId || current.accountId !== owner.accountId ||
			current.mailboxId !== owner.mailboxId || current.mailboxKind !== kind ||
			current.itemId !== owner.itemId || current.revision !== owner.revision ||
			current.mode !== owner.mode || current.senderId !== owner.senderId) revoke();
		return !closed;
	}

	function bind(session: OfficeJsSession, grants: ReadonlySet<OutlookScope>) {
		let entry: ReturnType<OfficeJsSession['open']> = null;
		let reviewing = false;

		function check(api: OutlookApi, minimum: number) {
			if (!service) return refuse('mailbox-service');
			if (!supportedKind || (kind !== 'personal' && !grants.has(kind)) ||
				(kind === 'delegate' && mailboxMinor < 8) || (kind === 'shared' && mailboxMinor < 13)) {
				return refuse('mailbox-access');
			}
			if (!apis.has(api) || mailboxMinor < minimum) return refuse('unverified-api');
			if (!permitted) return refuse('permission');
			return null;
		}

		function begin(current: OutlookContext, api: OutlookCommand) {
			if (!changeContext(current)) return refuse('stale');
			if (reviewing) return refuse('send-review');
			if (typeof api !== 'string' || !Object.hasOwn(commands, api)) return refuse('unverified-api');
			const { mode, scope, minor } = commands[api];
			if (mode !== 'either' && mode !== owner.mode) return refuse('wrong-mode');
			const denial = check(api, minor);
			if (denial) return denial;
			if (!grants.has(owner.mode) || !grants.has(scope)) return refuse('permission');
			const surface = owner.mode === 'read' ? 'MessageReadCommandSurface' : 'MessageComposeCommandSurface';
			entry ??= session.open(owner, 'commands', surface);
			if (!entry) return refuse('missing-command');
			const { signal } = entry;
			let pending = true;
			return Object.freeze({
				ok: true, signal,
				finish(now: OutlookContext) {
					if (!changeContext(now) || !pending || reviewing || signal.aborted) return refuse('stale');
					pending = false;
					return accepted;
				}
			} as const);
		}

		function reviewSend(current: OutlookContext) {
			if (!changeContext(current)) return refuse('stale');
			if (owner.mode !== 'compose') return refuse('wrong-mode');
			if (reviewing) return refuse('send-review');
			// Seal the draft before abort callbacks, even if the event cannot start.
			reviewing = true;
			entry?.close();
			if (closed) return refuse('stale');
			if (!grants.has('sendEvent')) return refuse('permission');
			if (!manifest.lifecycleHooks.includes('OnMessageSend')) return refuse('missing-event');
			const denial = check('event.completed', 12);
			if (denial) return denial;
			const event: { signal?: AbortSignal } = {};
			session.dispatch(owner, 'OnMessageSend', signal => { event.signal = signal; });
			if (!event.signal) return refuse('missing-event');
			let pending = true;
			return Object.freeze({
				ok: true, signal: event.signal,
				finish(now: OutlookContext, verdict: 'allow' | 'block') {
					if (!changeContext(now) || !pending) return refuse('stale');
					pending = false;
					// A synchronous abort listener may revoke approval or switch accounts.
					host.uninstall();
					if (closed) return refuse('stale');
					closed = true;
					return verdict === 'allow' ? accepted : refuse('send-blocked');
				}
			} as const);
		}

		return Object.freeze({ begin, reviewSend });
	}

	function approve(
		current: OutlookContext, inspected: typeof review, permissions: readonly string[], allowed: readonly OutlookScope[]
	) {
		if (!changeContext(current) || inspected !== review || manifest.host !== 'Outlook' || !validId(manifest.source) ||
			!Object.hasOwn(manifest.requirements, 'Mailbox') || !Array.isArray(permissions) ||
			!Array.isArray(allowed)) return null;
		const count = allowed.length;
		if (!Number.isSafeInteger(count) || count < 1 || count > scopes.length) return null;
		const grants = new SvelteSet<OutlookScope>();
		for (let index = 0; index < count; index++) {
			const scope: OutlookScope = Object.getOwnPropertyDescriptor(allowed, index)?.value;
			if (!scopes.includes(scope) || grants.has(scope)) return null;
			grants.add(scope);
		}
		const session = host.approve(owner, inspection, permissions);
		return session ? bind(session, grants) : null;
	}

	return Object.freeze({ review, approve, changeContext, revoke });
}
