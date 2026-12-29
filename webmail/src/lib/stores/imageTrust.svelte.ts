// Per-sender remote-image trust (WAVE-5 #5) — a lazy client cache over the
// V091 user_image_allow endpoints (GET/POST/DELETE /api/settings/trusted-senders).
//
// EXACT-ADDRESS grain. The allowlist ungates the remote-image FETCH only — the
// HTML body always still passes DOMPurify sanitize (renderEmailBodyHTML); a
// trusted sender never bypasses the sanitizer (see sanitize.test.ts).

import { SvelteDate, SvelteMap } from 'svelte/reactivity';
import { typedFetch, httpRequest } from '$lib/http';
import { registerAuthSessionTeardown } from '$lib/stores/auth';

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

/**
 * Only an explicit 4xx server refusal proves the DELETE was rejected before
 * trust was revoked. 404 means the sender is already absent (never re-trust
 * it), and 408 is a request timeout with an unknown outcome. Cancellation,
 * 5xx and network errors are ambiguous — the server may already have revoked
 * trust — so they must fail closed instead of restoring the sender.
 */
function isDefiniteServerRejection(err: unknown): boolean {
	if (typeof err !== 'object' || err === null) return false;
	const { name, status } = err as { name?: unknown; status?: unknown };
	if (name === 'AbortError') return false;
	if (typeof status !== 'number') return false;
	return status >= 400 && status < 500 && status !== 404 && status !== 408;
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
	// Only the latest removal for an address can restore its optimistic row.
	#removals = new SvelteMap<string, number>();
	#additions = new SvelteMap<string, { pending: number }>();

	has(sender: string): boolean {
		const s = sender.trim().toLowerCase();
		return s !== '' && this.senders.some((r) => r.sender === s);
	}

	/** Drop the cache (logout/session teardown); ignores any stale in-flight load. */
	reset(): void {
		this.#generation += 1;
		this.#mutationEpoch += 1;
		this.#removals.clear();
		this.#additions.clear();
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
				if (mutationEpoch !== this.#mutationEpoch || this.#removals.size || this.#additions.size) return;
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
		this.#removals.delete(s);
		let addition = this.#additions.get(s);
		if (!this.has(s)) {
			addition = { pending: 0 };
			this.#additions.set(s, addition);
			this.#mutationEpoch += 1;
			this.senders = [{ sender: s, createdAt: new SvelteDate().toISOString() }, ...this.senders];
		}
		if (addition) addition.pending++;
		try {
			await typedFetch('/api/settings/trusted-senders', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ sender: s }),
				loginRedirect: null
			});
			if (addition && this.#additions.get(s) === addition) {
				this.#additions.delete(s);
				this.#mutationEpoch++;
			}
		} catch (e) {
			if (addition && this.#additions.get(s) === addition && --addition.pending === 0) {
				this.#additions.delete(s);
				this.#mutationEpoch += 1;
				this.senders = this.senders.filter((r) => r.sender !== s);
			}
			throw e;
		}
	}

	/**
	 * Optimistically remove a sender; rolls back and rethrows only on an explicit
	 * 4xx server refusal. On cancellation or an unknown outcome (5xx/network) the
	 * row stays removed and the cache is invalidated so the next ensureLoaded()
	 * re-reads the authoritative server state.
	 */
	async remove(sender: string, signal?: AbortSignal): Promise<void> {
		const s = sender.trim().toLowerCase();
		// A pending GET may contain this sender even when the cache is empty.
		const removal = ++this.#mutationEpoch;
		const unconfirmed = this.#additions.delete(s);
		this.#removals.set(s, removal);
		const index = this.senders.findIndex((r) => r.sender === s);
		const removed = index >= 0 ? this.senders[index] : null;
		if (removed) {
			this.senders = this.senders.filter((r) => r.sender !== s);
		}
		try {
			await httpRequest(`/api/settings/trusted-senders/${encodeURIComponent(s)}`, {
				method: 'DELETE',
				loginRedirect: null,
				signal
			});
		} catch (e) {
			if (this.#removals.get(s) === removal) {
				if (!unconfirmed && isDefiniteServerRejection(e)) {
					// Restore only this failed row at its original position, so another
					// concurrent confirmed removal is never resurrected by a stale snapshot.
					if (removed && !this.senders.some((r) => r.sender === s)) {
						const next = [...this.senders];
						next.splice(Math.min(index, next.length), 0, removed);
						this.senders = next;
					}
				} else {
					// The remote outcome is unknown and server trust may already be
					// revoked. Keep the row removed and fail closed: invalidate the
					// cache so auto-loading cannot use stale trust until a fresh GET.
					this.loaded = false;
				}
			}
			throw e;
		} finally {
			if (this.#removals.get(s) === removal) {
				this.#removals.delete(s);
				// Also discard reads started while the DELETE was pending.
				this.#mutationEpoch += 1;
			}
		}
	}
}

/** Process-wide singleton — one list per session, shared by cards + settings. */
export const imageTrust = new ImageTrustStore();

registerAuthSessionTeardown(() => imageTrust.reset());
