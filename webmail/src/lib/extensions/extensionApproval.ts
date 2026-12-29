import { SvelteMap, SvelteSet } from 'svelte/reactivity';

export interface ExtensionIdentity {
	readonly orgId: string;
	readonly accountId: string;
}

const permissions = ['document.read', 'document.write', 'content.send'] as const;
export type ExtensionPermission = (typeof permissions)[number];

export interface ExtensionManifest {
	readonly extensionId: string;
	readonly version: string;
	readonly source: string;
	readonly host: string;
	readonly permissions: readonly ExtensionPermission[];
}

type ExtensionContext = ExtensionIdentity & Omit<ExtensionManifest, 'permissions'>;
type Status = 'pendingAdmin' | 'pendingUser' | 'approved' | 'denied' | 'revoked' | 'closed';

export interface ExtensionReview extends ExtensionIdentity, ExtensionManifest {
	readonly status: Exclude<Status, 'closed'>;
	readonly adminGrants: readonly ExtensionPermission[];
	readonly userGrants: readonly ExtensionPermission[];
}

export interface ExtensionSession {
	run(context: ExtensionContext, permission: ExtensionPermission, use: (signal: AbortSignal) => void): boolean;
}

const labels = {
	pendingAdmin: { en: 'Admin approval required', zh: '等待管理员审批', de: 'Adminfreigabe erforderlich' },
	pendingUser: { en: 'User consent required', zh: '等待用户同意', de: 'Zustimmung erforderlich' },
	approved: { en: 'Approved for selected permissions', zh: '已批准所选权限', de: 'Ausgewählte Berechtigungen genehmigt' },
	denied: { en: 'Blocked by organization', zh: '组织已拒绝', de: 'Von der Organisation gesperrt' },
	revoked: { en: 'Approval revoked', zh: '授权已撤销', de: 'Freigabe widerrufen' },
	closed: { en: 'Session closed', zh: '会话已关闭', de: 'Sitzung beendet' },
	'document.read': { en: 'Read documents', zh: '读取文档', de: 'Dokumente lesen' },
	'document.write': { en: 'Edit documents', zh: '修改文档', de: 'Dokumente bearbeiten' },
	'content.send': { en: 'Send content', zh: '发送内容', de: 'Inhalte senden' }
} as const;

export function extensionApprovalLabel(code: Status | ExtensionPermission, locale: 'en' | 'zh' | 'de'): string {
	return labels[code][locale];
}

function identifier(value: string): string {
	if (typeof value !== 'string' || !/^[a-zA-Z0-9_][a-zA-Z0-9_.:@-]*$/.test(value)) {
		throw new TypeError('Invalid extension identifier');
	}
	return value;
}

function subset(request: readonly ExtensionPermission[], allowed: readonly ExtensionPermission[]) {
	if (!Array.isArray(request)) return null;
	const count = request.length;
	if (!Number.isSafeInteger(count) || count < 1 || count > allowed.length) return null;
	const copy: ExtensionPermission[] = Array.from({ length: count },
		(_, index) => Object.getOwnPropertyDescriptor(request, index)?.value);
	if (new SvelteSet(copy).size !== count || !copy.every(p => allowed.includes(p))) return null;
	return Object.freeze(copy);
}

const none: readonly ExtensionPermission[] = Object.freeze([]);

function inspect(owner: ExtensionIdentity, manifest: ExtensionManifest): ExtensionReview {
	const { extensionId, version, source, host } = manifest;
	if (typeof source !== 'string' || !/^https:\/\/[^/]/i.test(source) || /[\s\\\p{Cc}\p{Cf}]/u.test(source)) {
		throw new TypeError('Expected an HTTPS extension source');
	}
	const url = new URL(source);
	if (url.username || url.password) throw new TypeError('Unexpected extension credentials');
	if (typeof version !== 'string' || !/^\d+(?:\.\d+){0,3}$/.test(version)) {
		throw new TypeError('Invalid extension version');
	}
	const requested = subset(manifest.permissions, permissions);
	if (!requested) throw new TypeError('Invalid extension permissions');
	return Object.freeze({
		...owner, extensionId: identifier(extensionId), host: identifier(host), version, source,
		permissions: requested, status: 'pendingAdmin', adminGrants: none, userGrants: none
	} as const);
}

/** Trusted shell only. Each decision must present the exact current review snapshot. */
export function createExtensionApproval(identity: ExtensionIdentity, manifest: ExtensionManifest) {
	const owner = { orgId: identifier(identity.orgId), accountId: identifier(identity.accountId) };
	let review: ExtensionReview | null = inspect(owner, manifest);
	let active = new SvelteMap<ExtensionPermission, AbortController>();
	let tearingDown = false;

	function abort(controllers: Iterable<AbortController>) {
		const nested = tearingDown;
		tearingDown = true;
		try {
			for (const controller of controllers) controller.abort();
		} finally {
			tearingDown = nested;
		}
	}

	function reset(next: ExtensionReview | null) {
		// Detach every scope and retire the old session before the first synchronous listener.
		const retired = [...active.values()];
		active.clear();
		active = new SvelteMap<ExtensionPermission, AbortController>();
		review = next;
		abort(retired);
	}

	function changeIdentity(who: ExtensionIdentity | null): boolean {
		if (who?.orgId !== owner.orgId || who.accountId !== owner.accountId) reset(null);
		return review !== null;
	}

	function withdraw(status: 'denied' | 'revoked') {
		if (!review || review.status === 'denied') return;
		reset(Object.freeze({ ...review, status, adminGrants: none, userGrants: none }));
	}

	function approveAdmin(who: ExtensionIdentity, inspected: ExtensionReview, grants: readonly ExtensionPermission[]) {
		if (tearingDown || !changeIdentity(who) || !review || review !== inspected) return false;
		const adminGrants = subset(grants, inspected.permissions);
		if (!adminGrants || review !== inspected) return false;
		const next = Object.freeze({ ...inspected, status: 'pendingUser', adminGrants, userGrants: none } as const);
		reset(next);
		return review === next;
	}

	function approveUser(
		who: ExtensionIdentity, inspected: ExtensionReview, grants: readonly ExtensionPermission[]
	): ExtensionSession | null {
		if (tearingDown || !changeIdentity(who) || !review || review !== inspected ||
			inspected.status !== 'pendingUser') return null;
		const userGrants = subset(grants, inspected.adminGrants);
		if (!userGrants || review !== inspected) return null;
		review = Object.freeze({ ...inspected, status: 'approved', userGrants } as const);
		const session = active;
		for (const permission of userGrants) session.set(permission, new AbortController());
		return Object.freeze<ExtensionSession>({
			run(context, permission, use) {
				if (tearingDown || session !== active || !changeIdentity(context) ||
					context.extensionId !== inspected.extensionId || context.host !== inspected.host ||
					context.version !== inspected.version || context.source !== inspected.source) return false;
				const controller = session.get(permission);
				if (!controller || controller.signal.aborted) return false;
				use(controller.signal);
				return true;
			}
		});
	}

	function revokePermission(permission: ExtensionPermission) {
		if (!review || !review.adminGrants.includes(permission)) return;
		const adminGrants = Object.freeze(review.adminGrants.filter(p => p !== permission));
		const userGrants = Object.freeze(review.userGrants.filter(p => p !== permission));
		if (!adminGrants.length || (review.status === 'approved' && !userGrants.length)) {
			withdraw('revoked');
			return;
		}
		const controller = active.get(permission);
		active.delete(permission);
		review = Object.freeze({ ...review, adminGrants, userGrants });
		if (controller) abort([controller]);
	}

	return Object.freeze({
		get review() { return review; },
		get status(): Status { return review?.status ?? 'closed'; },
		approveAdmin, approveUser, changeIdentity, revokePermission,
		denyOrganization() { withdraw('denied'); },
		revoke() { withdraw('revoked'); },
		replaceManifest(next: ExtensionManifest): ExtensionReview | null {
			if (tearingDown || !review) return null;
			// Retire old work even if inspection fails. A listener may sign out or deny access.
			withdraw('revoked');
			if (!review) return null;
			const previous = review;
			tearingDown = true;
			try {
				const replacement = inspect(owner, next);
				if (replacement.extensionId !== previous.extensionId) throw new TypeError('Extension ID changed');
				if (review !== previous) return null;
				review = previous.status === 'denied'
					? Object.freeze({ ...replacement, status: 'denied' } as const)
					: replacement;
				return review;
			} catch (error) {
				reset(null);
				throw error;
			} finally {
				tearingDown = false;
			}
		}
	});
}
