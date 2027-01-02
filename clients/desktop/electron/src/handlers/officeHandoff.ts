import { createHash, randomUUID } from "node:crypto";
import { aborted } from "node:util";
import { isOfficeEditPath } from "../../../../../webmail/src/lib/drive/sync/names.js";
import {
	checkOfficeScope,
	type OfficeOperation,
	type OfficeRecovery,
	type OfficeScope,
} from "./officeRecovery";

export type OfficeHandoffResult = "Saved" | "Conflict" | "Revoked";
type TransferOutcome = OfficeHandoffResult | "Failed" | "Cancelled";
type OfficeReceipt = Pick<OfficeOperation, "operationId" | "baseVersionId" | "contentSha256">;
export type OfficeHandoffState =
	| "Idle"
	| "Locked"
	| "Downloading"
	| "Editing"
	| "Uploading"
	| TransferOutcome;

type OfficeLock =
	| { status: "held" | "revoked" }
	| { status: "acquired"; filename: string; baseVersionId: number; contentSha256: string };

/**
 * Main-process adapters bound to one authorized Drive node and allowlisted editor.
 * No renderer paths or credentials. I/O must settle on abort. Download and
 * readTemp transfer exclusive ownership of their buffers to the handoff.
 */
export interface OfficeEditor {
	lock(signal: AbortSignal): Promise<OfficeLock>;
	/** Return false only for an affirmative denial. Reject an unavailable check. */
	authorized(signal: AbortSignal): Promise<boolean>;
	download(baseVersionId: number, signal: AbortSignal): Promise<Uint8Array>;
	/** Exclusive creation in a private, link-free workspace under the admitted root. */
	writeTemp(filename: string, bytes: Uint8Array, signal: AbortSignal): Promise<void>;
	/** Main captures the saved file's SHA-256 when the editor finishes writing. */
	edit(signal: AbortSignal): Promise<string>;
	/** Reopen only the owned regular file, rejecting links and replacement paths. */
	readTemp(signal: AbortSignal): Promise<Uint8Array>;
	/** Echo the original operation only for a confirmed main save. A conflict alone
	 * is not a receipt. Drive remains the authority for stale-base branching. */
	upload(
		version: OfficeReceipt & { bytes: Uint8Array },
		signal: AbortSignal,
	): Promise<"Conflict" | "Revoked" | "Unconfirmed" | ({ status: "Saved" } & OfficeReceipt)>;
	/** Revoke editor access and remove the workspace, partial writes and side files. */
	wipeTemp(): Promise<void>;
	unlock(): Promise<void>;
}

export interface OfficeHandoffDeps extends OfficeEditor {
	scope: OfficeScope;
	recovery: OfficeRecovery;
	/** Fence other local editors when Drive explicitly withdraws this document. */
	onDenied?(): void;
}

function safeOfficeName(name: string): boolean {
	// A single portable leaf. Exclude device aliases, streams, switches, hidden
	// files and editor lock files even when running on a non-Windows host.
	return (
		typeof name === "string" &&
		Buffer.byteLength(name) <= 255 &&
		/^[\p{L}\p{N}_][\p{L}\p{M}\p{N} _().-]*$/u.test(name) &&
		!name.includes("..") &&
		!/^(?:con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³]) *\./i.test(name) &&
		isOfficeEditPath(name)
	);
}

function verify(bytes: Uint8Array, expected: unknown): asserts expected is string {
	if (
		!(bytes instanceof Uint8Array) ||
		typeof expected !== "string" ||
		createHash("sha256").update(bytes).digest("hex") !== expected
	) {
		throw new Error("Office document integrity check failed");
	}
}

/** Single-use. Revocation fences late completions and joins the same cleanup as run(). */
export class OfficeHandoff {
	readonly #deps: OfficeHandoffDeps;
	readonly #controller = new AbortController();
	// Quit stops transport. Only a positive denial may cancel preservation.
	readonly #revocation = new AbortController();
	readonly scope: OfficeScope;
	#state: OfficeHandoffState = "Idle";
	#running?: Promise<TransferOutcome>;
	#finished = false;
	#retry?: Promise<void>;
	#locked = false;
	#tempStarted = false;
	#unpersisted?: OfficeOperation;
	#confirmed?: OfficeOperation;
	#purge = false;

	constructor(deps: OfficeHandoffDeps) {
		this.#deps = deps;
		this.scope = Object.freeze({ ...deps.scope });
		checkOfficeScope(deps.recovery.owner, this.scope);
	}

	get state(): OfficeHandoffState {
		return this.#state;
	}

	get needsCleanup(): boolean {
		return this.#tempStarted || this.#locked || this.#purge || !!this.#confirmed;
	}

	async run(): Promise<OfficeHandoffResult> {
		if (this.#running || this.#state !== "Idle") {
			throw new Error("Office handoff is no longer idle");
		}
		// Publish the join handle before calling even the first adapter.
		this.#running = Promise.resolve().then(() => this.#execute());
		// Only cleanup errors reject the promise shared with revoke().
		const result = await this.#running;
		if (result === "Failed") throw new Error("Office handoff failed");
		if (result === "Cancelled") throw new Error("Office handoff cancelled");
		return result;
	}

	#deny() {
		if (this.#revocation.signal.aborted) return;
		this.#state = "Revoked";
		this.#purge = true;
		this.#revocation.abort();
		this.#controller.abort();
	}

	async revoke(): Promise<void> {
		if (this.#state === "Saved" && !this.needsCleanup) return;
		this.#deny();
		await this.#drain();
	}

	async dispose(): Promise<void> {
		this.#controller.abort();
		if (!this.#running && !this.#revocation.signal.aborted) this.#state = "Cancelled";
		await this.#drain();
	}

	async #drain() {
		if (!this.#finished) await this.#running;
		// Revocation can add a purge as a shared retry finishes. Every waiter
		// must recheck after success. Failures still require an explicit retry.
		while (this.needsCleanup) {
			this.#retry ??= Promise.resolve()
				.then(() => this.#cleanup(true))
				.finally(() => {
					this.#retry = undefined;
				});
			await this.#retry;
		}
	}

	async #execute(): Promise<TransferOutcome> {
		const { signal } = this.#controller;
		let result: TransferOutcome;
		try {
			result = await this.#transfer(signal);
			if (result === "Revoked" && !this.#revocation.signal.aborted) {
				this.#deny();
				this.#deps.onDenied?.();
			}
		} catch {
			// Filesystem and transport errors can contain paths or session details.
			result = this.#revocation.signal.aborted
				? "Revoked"
				: signal.aborted
					? "Cancelled"
					: "Failed";
		}
		try {
			await this.#cleanup(false);
		} finally {
			this.#finished = true;
		}
		this.#state = this.#revocation.signal.aborted
			? "Revoked"
			: signal.aborted
				? "Cancelled"
				: result;
		return result === "Failed" ? result : this.#state;
	}

	async #authorized(signal: AbortSignal) {
		const allowed = await this.#deps.authorized(signal);
		if (typeof allowed !== "boolean") throw new Error("Invalid Office authorization");
		return allowed;
	}

	async #transfer(signal: AbortSignal): Promise<OfficeHandoffResult> {
		signal.throwIfAborted();
		const lock = await this.#deps.lock(signal);
		// Even a late grant after cancellation creates an unlock obligation.
		this.#locked = lock.status === "acquired";
		if (lock.status === "revoked") return "Revoked";
		signal.throwIfAborted();
		if (lock.status === "held") return "Conflict";
		if (lock.status !== "acquired") throw new Error("Invalid Office lock");
		this.#state = "Locked";
		const { filename, baseVersionId, contentSha256 } = lock;
		if (!safeOfficeName(filename) || !Number.isSafeInteger(baseVersionId) || baseVersionId <= 0) {
			throw new Error("Invalid Office lock metadata");
		}
		if (!(await this.#authorized(signal))) return "Revoked";
		signal.throwIfAborted();

		this.#state = "Downloading";
		const original = await this.#deps.download(baseVersionId, signal);
		try {
			signal.throwIfAborted();
			verify(original, contentSha256);
			this.#tempStarted = true;
			await this.#deps.writeTemp(filename, original, signal);
		} finally {
			if (original instanceof Uint8Array) original.fill(0);
		}
		signal.throwIfAborted();
		if (!(await this.#authorized(signal))) return "Revoked";
		signal.throwIfAborted();

		this.#state = "Editing";
		// Cleanup cannot depend on the user closing an external application.
		const expected = await Promise.race([this.#deps.edit(signal), aborted(signal, this)]);
		if (expected === undefined) signal.throwIfAborted();
		// Once main has a final editor digest, drain capture even on ordinary quit.
		this.#revocation.signal.throwIfAborted();
		const bytes = await this.#deps.readTemp(this.#revocation.signal);
		try {
			this.#revocation.signal.throwIfAborted();
			verify(bytes, expected);
			const operation = Object.freeze({
				...this.scope,
				operationId: randomUUID(),
				baseVersionId,
				baseSha256: contentSha256,
				contentSha256: expected,
			});
			this.#unpersisted = operation;
			await this.#deps.recovery.save(operation, bytes, this.#revocation.signal);
			this.#unpersisted = undefined;
			signal.throwIfAborted();
			if (!(await this.#authorized(signal))) return "Revoked";
			signal.throwIfAborted();
			// Verify and send the very same snapshot. Never reopen a path for upload.
			verify(bytes, expected);
			this.#state = "Uploading";
			const { operationId } = operation;
			const result = await this.#deps.upload(
				{ operationId, baseVersionId, contentSha256: expected, bytes },
				signal,
			);
			if (result === "Revoked" || result === "Conflict") return result;
			signal.throwIfAborted();
			if (
				!result ||
				typeof result !== "object" ||
				result.status !== "Saved" ||
				result.operationId !== operationId ||
				result.baseVersionId !== baseVersionId ||
				result.contentSha256 !== expected
			) throw new Error("Unconfirmed Office save");
			this.#confirmed = operation;
			return "Saved";
		} finally {
			if (bytes instanceof Uint8Array) bytes.fill(0);
		}
	}

	async #retryPreservation(operation: OfficeOperation) {
		const { signal } = this.#revocation;
		const bytes = await this.#deps.readTemp(signal);
		try {
			signal.throwIfAborted();
			verify(bytes, operation.contentSha256);
			await this.#deps.recovery.save(operation, bytes, signal);
			this.#unpersisted = undefined;
		} finally {
			if (bytes instanceof Uint8Array) bytes.fill(0);
		}
	}

	async #cleanup(retry: boolean): Promise<void> {
		// Keep a private workspace when it is the only verified copy. A retry
		// may seal that copy, but never issues another upload or reacquires a lock.
		let failed = false;
		try {
			if (retry && this.#unpersisted && !this.#revocation.signal.aborted) {
				await this.#retryPreservation(this.#unpersisted);
			}
		} catch {
			failed = true;
		}
		try {
			if (this.#tempStarted && (!this.#unpersisted || this.#revocation.signal.aborted)) {
				await this.#deps.wipeTemp();
				this.#tempStarted = false;
				this.#unpersisted = undefined;
			}
		} catch {
			failed = true;
		}
		try {
			if (this.#locked) {
				await this.#deps.unlock();
				this.#locked = false;
			}
		} catch {
			failed = true;
		}
		try {
			if (!this.#purge && this.#confirmed) {
				await this.#deps.recovery.settle(this.#confirmed);
				this.#confirmed = undefined;
			}
		} catch {
			failed = true;
		}
		// A denial during settlement requires a document purge even if settlement failed.
		try {
			if (this.#purge) {
				await this.#deps.recovery.purge(this.scope);
				this.#purge = false;
				this.#confirmed = undefined;
			}
		} catch {
			failed = true;
		}
		if (failed) {
			this.#state = this.#revocation.signal.aborted ? "Revoked" : "Failed";
			throw new Error("Office handoff cleanup failed");
		}
	}
}
