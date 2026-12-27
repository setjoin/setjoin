import { createHash } from "node:crypto";
import { aborted } from "node:util";
import { isOfficeEditPath } from "../../../../../webmail/src/lib/drive/sync/names.js";

export type OfficeHandoffResult = "Saved" | "Conflict" | "Revoked";
type TransferOutcome = OfficeHandoffResult | "Failed";
export type OfficeHandoffState =
	| "Idle"
	| "Locked"
	| "Downloading"
	| "Editing"
	| "Uploading"
	| OfficeHandoffResult;

type OfficeLock =
	| { status: "held" | "revoked" }
	| { status: "acquired"; filename: string; baseVersionId: number; contentSha256: string };

/**
 * Main-process adapters bound to one authorized Drive node and allowlisted editor.
 * No renderer paths or credentials. I/O must settle on abort. Download and
 * readTemp transfer exclusive ownership of their buffers to the handoff.
 */
export interface OfficeHandoffDeps {
	lock(signal: AbortSignal): Promise<OfficeLock>;
	authorized(signal: AbortSignal): Promise<boolean>;
	download(baseVersionId: number, signal: AbortSignal): Promise<Uint8Array>;
	/** Exclusive creation in a private, link-free workspace under the admitted root. */
	writeTemp(filename: string, bytes: Uint8Array, signal: AbortSignal): Promise<void>;
	/** Main captures the saved file's SHA-256 when the editor finishes writing. */
	edit(signal: AbortSignal): Promise<string>;
	/** Reopen only the owned regular file, rejecting links and replacement paths. */
	readTemp(signal: AbortSignal): Promise<Uint8Array>;
	/** Drive decides stale-base branching. Only a confirmed main save returns Saved. */
	upload(
		version: { baseVersionId: number; contentSha256: string; bytes: Uint8Array },
		signal: AbortSignal,
	): Promise<OfficeHandoffResult>;
	/** Revoke editor access and remove the workspace, partial writes and side files. */
	wipeTemp(): Promise<void>;
	unlock(): Promise<void>;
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
	#state: OfficeHandoffState = "Idle";
	#running?: Promise<TransferOutcome>;
	#locked = false;
	#tempStarted = false;

	constructor(deps: OfficeHandoffDeps) {
		this.#deps = deps;
	}

	get state(): OfficeHandoffState {
		return this.#state;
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
		return result;
	}

	async revoke(): Promise<void> {
		if (this.#state === "Saved" || this.#state === "Conflict") return;
		this.#state = "Revoked";
		this.#controller.abort();
		await this.#running;
	}

	async #execute(): Promise<TransferOutcome> {
		const { signal } = this.#controller;
		let result: OfficeHandoffResult = "Revoked";
		try {
			result = await this.#transfer(signal);
		} catch {
			// Filesystem and transport errors can contain paths or session details.
			if (!signal.aborted) return "Failed";
		} finally {
			if (result === "Revoked") {
				this.#state = "Revoked";
				this.#controller.abort();
			}
			await this.#cleanup();
		}
		this.#state = signal.aborted ? "Revoked" : result;
		return this.#state;
	}

	async #transfer(signal: AbortSignal): Promise<OfficeHandoffResult> {
		signal.throwIfAborted();
		const lock = await this.#deps.lock(signal);
		// Even a late grant after cancellation creates an unlock obligation.
		this.#locked = lock.status === "acquired";
		signal.throwIfAborted();
		if (lock.status === "held") return "Conflict";
		if (lock.status !== "acquired") return "Revoked";
		this.#state = "Locked";
		const { filename, baseVersionId, contentSha256 } = lock;
		if (!safeOfficeName(filename) || !Number.isSafeInteger(baseVersionId) || baseVersionId <= 0) {
			throw new Error("Invalid Office lock metadata");
		}
		if ((await this.#deps.authorized(signal)) !== true) return "Revoked";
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
		if ((await this.#deps.authorized(signal)) !== true) return "Revoked";
		signal.throwIfAborted();

		this.#state = "Editing";
		// Cleanup cannot depend on the user closing an external application.
		const expected = await Promise.race([this.#deps.edit(signal), aborted(signal, this)]);
		signal.throwIfAborted();
		const bytes = await this.#deps.readTemp(signal);
		try {
			signal.throwIfAborted();
			if ((await this.#deps.authorized(signal)) !== true) return "Revoked";
			signal.throwIfAborted();
			// Verify and send the very same snapshot. Never reopen a path for upload.
			verify(bytes, expected);
			this.#state = "Uploading";
			const result = await this.#deps.upload(
				{ baseVersionId, contentSha256: expected, bytes },
				signal,
			);
			return result === "Saved" || result === "Conflict" ? result : "Revoked";
		} finally {
			if (bytes instanceof Uint8Array) bytes.fill(0);
		}
	}

	async #cleanup(): Promise<void> {
		// Neither operation uses the cancelled signal. A failed wipe must still release the lock.
		let failed = false;
		try {
			if (this.#tempStarted) await this.#deps.wipeTemp();
		} catch {
			failed = true;
		}
		try {
			if (this.#locked) await this.#deps.unlock();
		} catch {
			failed = true;
		}
		if (failed) {
			this.#state = "Revoked";
			throw new Error("Office handoff cleanup failed");
		}
	}
}
