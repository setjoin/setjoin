// Per-sender remote-image trust (WAVE-5 #5) — a lazy client cache over the
// V091 user_image_allow endpoints (GET/POST/DELETE /api/settings/trusted-senders).
//
// EXACT-ADDRESS grain. The allowlist ungates the remote-image FETCH only — the
// HTML body always still passes DOMPurify sanitize (renderEmailBodyHTML); a
// trusted sender never bypasses the sanitizer (see sanitize.test.ts).

import { typedFetch, httpRequest } from '$lib/http';
import * as authModule from '$lib/stores/auth';

export interface TrustedSender {
	sender: string;
	createdAt: string;
}

function isTrustedSenderList(data: unknown): data is { senders: TrustedSender[] } {
	if (typeof data !== 'object' || data === null) return false;
	const senders = (data as { senders?: unknown }).senders;
	return (
		Array.isArray(senders) &&
		senders.every((row) => {
			if (typeof row !== 'object' || row === null) return false;
			const r = row as Record<string, unknown>;
			return (
				typeof r.sender === 'string' &&
				r.sender.trim().length > 0 &&
				typeof r.createdAt === 'string'
			);
		})
	);
}

class ImageTrustStore {
	senders = $state<TrustedSender[]>([]);
	loaded = $state(false);
	#loading: Promise<void> | null = null;
	// Bumped on session teardown/cache reset. An older in-flight load must not
	// repopulate a newer session's cache.
	#generation = 0;
	// Bumped on optimistic local mutations. A load that started before a mutation
	// must not overwrite that mutation with its older server snapshot.
	#mutationEpoch = 0;

	has(sender: string): boolean {
		const s = sender.trim().toLowerCase();
		return s !== '' && this.senders.some((r) => r.sender === s);
	}

	/** Drop the cache (logout/session teardown); ignores any stale in-flight load. */
	reset(): void {
		this.#generation += 1;
		this.#mutationEpoch += 1;
		this.#loading = null;
		this.senders = [];
		this.loaded = false;
	}

	/** Load the list once (lazy); safe to call from every message card. */
	ensureLoaded(): Promise<void> {
		if (this.loaded) return Promise.resolve();
		if (this.#loading) return this.#loading;
		const generation = this.#generation;
		const mutationEpoch = this.#mutationEpoch;
		let attempt: Promise<void> | null = null;
		attempt = (async () => {
			try {
				const data = await typedFetch<unknown>('/api/settings/trusted-senders', {
					loginRedirect: null
				});
				if (generation !== this.#generation) return;
				// A local add/remove happened while this read was in flight; keep the
				// newer local state instead of replacing it with the stale snapshot.
				if (mutationEpoch !== this.#mutationEpoch) return;
				if (!isTrustedSenderList(data)) return;
				this.senders = data.senders;
				this.loaded = true;
			} catch {
				// Stay unloaded (fail closed to "not trusted"); the next call retries.
			} finally {
				// Release only the slot this attempt still owns; a reset owner has
				// already cleared it, and a newer attempt owns its own slot.
				if (attempt && this.#loading === attempt) this.#loading = null;
			}
		})();
		this.#loading = attempt;
		return attempt;
	}

	/** Optimistically add a sender; rolls back and rethrows on failure. */
	async add(sender: string): Promise<void> {
		const s = sender.trim().toLowerCase();
		if (!s) return;
		const generation = this.#generation;
		const had = this.has(s);
		if (!had) {
			this.#mutationEpoch += 1;
			this.senders = [{ sender: s, createdAt: new Date().toISOString() }, ...this.senders];
		}
		try {
			await typedFetch('/api/settings/trusted-senders', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ sender: s }),
				loginRedirect: null
			});
		} catch (e) {
			if (
				!had &&
				generation === this.#generation &&
				this.senders.some((r) => r.sender === s)
			) {
				this.#mutationEpoch += 1;
				this.senders = this.senders.filter((r) => r.sender !== s);
			}
			throw e;
		}
	}

	/** Optimistically remove a sender; rolls back and rethrows on failure/cancellation. */
	async remove(sender: string, signal?: AbortSignal): Promise<void> {
		const s = sender.trim().toLowerCase();
		const generation = this.#generation;
		const index = this.senders.findIndex((r) => r.sender === s);
		const removed = index >= 0 ? this.senders[index] : null;
		if (removed) {
			this.#mutationEpoch += 1;
			this.senders = this.senders.filter((r) => r.sender !== s);
		}
		try {
			await httpRequest(`/api/settings/trusted-senders/${encodeURIComponent(s)}`, {
				method: 'DELETE',
				loginRedirect: null,
				signal
			});
		} catch (e) {
			// Restore only this failed row at its original position, so another
			// concurrent confirmed removal is never resurrected by a stale snapshot.
			if (
				removed &&
				generation === this.#generation &&
				!this.senders.some((r) => r.sender === s)
			) {
				this.#mutationEpoch += 1;
				const next = [...this.senders];
				next.splice(Math.min(index, next.length), 0, removed);
				this.senders = next;
			}
			throw e;
		}
	}
}

/** Process-wide singleton — one list per session, shared by cards + settings. */
export const imageTrust = new ImageTrustStore();

const registerTeardown = (authModule as { registerAuthSessionTeardown?: unknown })
	.registerAuthSessionTeardown;
if (typeof registerTeardown === 'function') {
	(registerTeardown as (teardown: () => void) => () => void)(() => imageTrust.reset());
}
