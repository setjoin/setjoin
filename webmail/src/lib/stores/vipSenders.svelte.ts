// VIP senders (QoL #10a) — a lazy client cache over /api/user/vip-senders
// (GET/PUT). Emails are stored lowercased server-side; the store mirrors that
// so `isVip()` lookups never miss on casing.

import { mailLoginGeneration, mailLoginSignal } from '$lib/offline/personalSession';
import { typedFetch, httpRequest } from '$lib/http';
import { SvelteMap, SvelteSet } from 'svelte/reactivity';

class VipSendersStore {
	senders = $state<string[]>([]);
	loaded = $state(false);
	#loading: Promise<void> | null = null;
	// Each sender has a confirmed baseline followed by its optimistic edits.
	#edits = new SvelteMap<string, { vip: boolean }[]>();
	#changedDuringLoad: SvelteSet<string> | null = null;

	isVip(email: string): boolean {
		return this.senders.includes(email.toLowerCase());
	}

	async load(): Promise<void> {
		if (this.#loading) return this.#loading;
		const signal = mailLoginSignal();
		const changed = new SvelteSet<string>();
		this.#changedDuringLoad = changed;
		this.#loading = (async () => {
			try {
				const data = await typedFetch<{ senders: string[] | null }>('/api/user/vip-senders', {
					loginRedirect: null, signal
				});
				if (signal.aborted || changed !== this.#changedDuringLoad) return;
				const snapshot = data.senders ?? [];
				for (const [email, edits] of this.#edits) {
					if (!changed.has(email)) edits[0].vip = snapshot.includes(email);
					changed.add(email);
				}
				this.senders = [
					...snapshot.filter(email => !changed.has(email)),
					...this.senders.filter(email => changed.has(email))
				];
				this.loaded = true;
			} finally {
				if (changed === this.#changedDuringLoad) {
					this.#changedDuringLoad = null;
					this.#loading = null;
				}
			}
		})();
		return this.#loading;
	}

	/** Toggle VIP membership for one sender email. Optimistic — rolls back on
	 *  a failed request. */
	async set(email: string, vip: boolean): Promise<void> {
		const signal = mailLoginSignal();
		const lower = email.toLowerCase();
		const edits = this.#edits.get(lower) ?? [{ vip: this.isVip(lower) }];
		const edit = { vip };
		edits.push(edit);
		this.#edits.set(lower, edits);
		this.#setMembership(lower, vip);
		try {
			await httpRequest('/api/user/vip-senders', {
				method: 'PUT',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ email: lower, vip }),
				loginRedirect: null, signal
			});
			// A confirmed edit supersedes all earlier writes for this sender.
			const index = edits.indexOf(edit);
			if (index > 0 && this.#edits.get(lower) === edits) {
				this.#changedDuringLoad?.add(lower);
				edits.splice(0, index);
			}
		} catch (e) {
			if (signal.aborted) return;
			const index = edits.indexOf(edit);
			if (index > 0 && this.#edits.get(lower) === edits) {
				edits.splice(index, 1);
				this.#setMembership(lower, edits[edits.length - 1].vip);
			}
			throw e;
		} finally {
			if (this.#edits.get(lower) === edits && edits.length === 1) {
				this.#edits.delete(lower);
			}
		}
	}

	#setMembership(email: string, vip: boolean) {
		if (this.senders.includes(email) === vip) return;
		this.senders = vip ? [...this.senders, email] : this.senders.filter(s => s !== email);
	}

	reset(): void {
		this.#changedDuringLoad = null;
		this.#edits.clear();
		this.senders = [];
		this.loaded = false;
		this.#loading = null;
	}
}

/** Process-wide singleton — one VIP list per session. */
export const vipSenders = new VipSendersStore();
mailLoginGeneration.subscribe(() => vipSenders.reset());
