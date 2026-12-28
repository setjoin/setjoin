import { describe, expect, it } from "vitest";
import { type EditorFacts, planEditorExit, planHandoff } from "./editor.js";

const scope = {
	originId: 1,
	accountId: 2,
	rootId: 3,
	spaceId: 4,
	nodeId: 5,
	sessionEpoch: 6,
	aclEpoch: 7,
};
const target = { spaceId: 4, nodeId: 5, appId: "libreoffice" } as const;
const original = "a".repeat(64);
const changed = "b".repeat(64);
const facts: EditorFacts = {
	grant: { scope, access: "write", expiresAtMs: 500 },
	head: { scope, versionId: 8, contentSha256: original },
	appId: target.appId,
	channel: "ready",
	pinId: 9,
	lockExpiresAtMs: 400,
	onlineEdits: false,
	approvedCopy: true,
	localSha256: original,
};
const edited = { ...facts, localSha256: changed };

function open() {
	const session = planHandoff(target, facts, 100);
	if (!session) throw new Error("Expected an admitted editor");
	return session;
}

describe("desktop editor handoff", () => {
	it("projects only the three IDs for an installed, approved suite", () => {
		for (const appId of [
			"microsoft-office",
			"wps-office",
			"libreoffice",
			"collabora-office",
		] as const) {
			const input = { ...target, appId };
			const session = planHandoff(input, { ...facts, appId }, 100);
			expect(session?.target).toStrictEqual(input);
			expect(session?.target).not.toBe(input);
		}
	});

	it.each([
		"file:document",
		"custom:open",
		"ms-word:ofe",
		"javascript:void(0)",
		"libreoffice --help",
		"libreoffice&other",
		"libreoffice\n",
		"LIBREOFFICE",
		"constructor",
		"__proto__",
	])("refuses non-allowlisted app ID %j even when echoed by discovery", (appId) => {
		const untrusted = { ...facts, appId } as EditorFacts;
		expect(planHandoff({ ...target, appId }, untrusted, 100)).toBeNull();
	});

	it("rejects unscoped, inherited, coerced and extended requests", () => {
		for (const input of [
			null,
			[target],
			Object.create(target),
			{ ...target, appId: ["libreoffice"] },
			{ ...target, spaceId: "4" },
			{ ...target, spaceId: 0 },
			{ ...target, nodeId: Number.MAX_SAFE_INTEGER + 1 },
			{ ...target, nodeId: 6 },
			{ ...target, appId: "wps-office" },
			{ ...target, path: "report.docx" },
			{ ...target, args: ["--help"] },
			{ ...target, url: "custom:open" },
		]) {
			expect(planHandoff(input, facts, 100)).toBeNull();
		}
	});

	it("requires current independent policy, lock, package and matching head evidence", () => {
		const refused: (EditorFacts | null)[] = [
			null,
			edited,
			{ ...facts, grant: { ...facts.grant, access: "revoked" } },
			{ ...facts, grant: { ...facts.grant, access: "read-only" } },
			{ ...facts, grant: { ...facts.grant, expiresAtMs: 100 } },
			{ ...facts, grant: { ...facts.grant, scope: { ...scope, accountId: 3 } } },
			{ ...facts, lockExpiresAtMs: 100 },
			{ ...facts, channel: "draining" },
			{ ...facts, channel: "disabled" },
			{ ...facts, approvedCopy: false },
			{ ...facts, onlineEdits: true },
			{ ...facts, head: { ...facts.head, contentSha256: "" }, localSha256: "" },
		];
		for (const current of refused) expect(planHandoff(target, current, 100)).toBeNull();
	});
});

describe("external editor exit", () => {
	it("skips unchanged copies and permits a conditional flush of the original during drain", () => {
		const session = open();
		expect(planEditorExit(session, facts, 101)).toStrictEqual({ kind: "unchanged" });
		for (const channel of ["ready", "draining"] as const) {
			expect(planEditorExit(session, { ...edited, channel }, 101)).toStrictEqual({
				kind: "append",
				scope,
				baseVersionId: 8,
				contentSha256: changed,
			});
		}
	});

	it("preserves both observations when the head or online edit state changes", () => {
		for (const current of [
			{ ...edited, onlineEdits: true },
			{ ...edited, head: { ...facts.head, versionId: 10 } },
			{ ...edited, head: { ...facts.head, contentSha256: "c".repeat(64) } },
		]) {
			expect(planEditorExit(open(), current, 101)).toStrictEqual({
				kind: "conflict",
				baseVersionId: 8,
				localSha256: changed,
				remote: current.head,
			});
		}
	});

	it("evicts on revocation, replacement, Save As, expiry or clock rollback", () => {
		const session = open();
		const other = { ...scope, nodeId: 10 };
		const refused: (EditorFacts | null)[] = [
			null,
			{ ...edited, channel: "disabled" },
			{ ...edited, pinId: 10 },
			{ ...edited, lockExpiresAtMs: 450 },
			{ ...edited, appId: "wps-office" },
			{ ...edited, grant: { ...facts.grant, access: "revoked" } },
			{ ...edited, grant: { ...facts.grant, scope: { ...scope, sessionEpoch: 7 } } },
			{
				...edited,
				channel: "draining",
				head: { ...facts.head, scope: other },
				grant: { ...facts.grant, scope: other },
			},
		];
		for (const current of refused) {
			expect(planEditorExit(session, current, 101)).toStrictEqual({ kind: "evict" });
		}
		expect(planEditorExit(session, edited, 99)).toStrictEqual({ kind: "evict" });
		expect(planEditorExit(session, { ...edited, lockExpiresAtMs: 600 }, 400)).toStrictEqual({
			kind: "evict",
		});
	});

	it("never proposes an append after write loss or a failed copy check", () => {
		const grant = { ...facts.grant, access: "read-only" } as const;
		expect(planEditorExit(open(), { ...edited, grant }, 101)).toStrictEqual({ kind: "read-only" });
		expect(planEditorExit(open(), { ...edited, approvedCopy: false }, 101)).toStrictEqual({
			kind: "preserve",
		});
	});
});
