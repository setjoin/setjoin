import type { LocalOfficeAppId } from "../../office/local.js";
import type { Head } from "./recovery.js";
import {
	type DocumentScope,
	type Grant,
	hasAccess,
	sameScope,
	validDigest,
	validId,
	validTime,
} from "./scope.js";

interface Target {
	readonly spaceId: number;
	readonly nodeId: number;
	readonly appId: LocalOfficeAppId;
}

/** Main supplies these facts independently of the renderer. "ready" requires
 * an enabled, qualified and healthy channel. The pin identifies the installed
 * editor, policy generation and held lock, without exposing the lock itself. */
export interface EditorFacts {
	readonly grant: Grant;
	readonly head: Head;
	readonly appId: LocalOfficeAppId;
	readonly channel: "ready" | "draining" | "disabled";
	readonly pinId: number;
	readonly lockExpiresAtMs: number;
	readonly onlineEdits: boolean;
	/** Main verified containment, regular file, package, family and editor policy. */
	readonly approvedCopy: boolean;
	readonly localSha256: string;
}

export interface EditorSession {
	readonly target: Target;
	readonly scope: DocumentScope;
	readonly baseVersionId: number;
	readonly originalSha256: string;
	readonly pinId: number;
	readonly openedAtMs: number;
	readonly lockExpiresAtMs: number;
	readonly expiresAtMs: number;
}

function isEditor(id: unknown): id is LocalOfficeAppId {
	return (
		id === "microsoft-office" ||
		id === "wps-office" ||
		id === "libreoffice" ||
		id === "collabora-office"
	);
}

/** Only structured-clone data crosses this boundary. Project a fresh tuple
 * of IDs, never a URL, executable, argument string or filesystem path. */
function parseTarget(input: unknown): Target | null {
	if (!input || typeof input !== "object" || Array.isArray(input)) return null;
	if (
		Reflect.ownKeys(input).length !== 3 ||
		!Object.hasOwn(input, "spaceId") ||
		!Object.hasOwn(input, "nodeId") ||
		!Object.hasOwn(input, "appId")
	) return null;
	const { spaceId, nodeId, appId } = input as Record<string, unknown>;
	if (!validId(spaceId) || !validId(nodeId) || !isEditor(appId)) return null;
	return { spaceId, nodeId, appId };
}

/** Stage B proposal only. Main must still revalidate and launch with shell: false. */
export function planHandoff(
	input: unknown,
	facts: EditorFacts | null,
	nowMs: number,
): EditorSession | null {
	const target = parseTarget(input);
	if (!target || !facts?.head || !hasAccess(facts.head.scope, facts.grant, nowMs)) return null;
	const { head, grant } = facts;
	if (
		grant.access !== "write" ||
		target.spaceId !== head.scope.spaceId ||
		target.nodeId !== head.scope.nodeId ||
		target.appId !== facts.appId ||
		facts.channel !== "ready" ||
		!validId(facts.pinId) ||
		!validTime(facts.lockExpiresAtMs) ||
		nowMs >= facts.lockExpiresAtMs ||
		facts.onlineEdits !== false ||
		facts.approvedCopy !== true ||
		!validId(head.versionId) ||
		!validDigest(head.contentSha256) ||
		head.contentSha256 !== facts.localSha256
	) return null;
	return {
		target,
		scope: { ...head.scope },
		baseVersionId: head.versionId,
		originalSha256: head.contentSha256,
		pinId: facts.pinId,
		openedAtMs: nowMs,
		lockExpiresAtMs: facts.lockExpiresAtMs,
		expiresAtMs: Math.min(grant.expiresAtMs, facts.lockExpiresAtMs),
	};
}

export type EditorExit =
	| { kind: "evict" | "read-only" | "preserve" | "unchanged" }
	| { kind: "conflict"; localSha256: string; remote: Head; baseVersionId: number }
	| { kind: "append"; scope: DocumentScope; baseVersionId: number; contentSha256: string };

/** Terminal close decision. Keep unconfirmed edits under managed custody.
 * A draining channel may flush only the original. Revocation must also retire
 * the pending recovery state. An append proposal is never a save receipt. */
export function planEditorExit(
	session: EditorSession,
	facts: EditorFacts | null,
	nowMs: number,
): EditorExit {
	if (
		!facts?.head ||
		!hasAccess(session.scope, facts.grant, nowMs) ||
		!sameScope(session.scope, facts.head.scope) ||
		nowMs < session.openedAtMs ||
		nowMs >= session.expiresAtMs ||
		facts.lockExpiresAtMs !== session.lockExpiresAtMs ||
		facts.pinId !== session.pinId ||
		facts.appId !== session.target.appId ||
		(facts.channel !== "ready" && facts.channel !== "draining")
	) return { kind: "evict" };
	if (facts.grant.access !== "write") return { kind: "read-only" };
	const { head, localSha256 } = facts;
	if (
		facts.approvedCopy !== true ||
		!validDigest(localSha256) ||
		!validDigest(head.contentSha256) ||
		!validId(head.versionId) ||
		head.versionId < session.baseVersionId
	) return { kind: "preserve" };
	if (
		facts.onlineEdits !== false ||
		head.versionId !== session.baseVersionId ||
		head.contentSha256 !== session.originalSha256
	) {
		return { kind: "conflict", localSha256, remote: head, baseVersionId: session.baseVersionId };
	}
	if (localSha256 === session.originalSha256) return { kind: "unchanged" };
	return {
		kind: "append",
		scope: session.scope,
		baseVersionId: session.baseVersionId,
		contentSha256: localSha256,
	};
}
