import { mailLoginSignal } from '$lib/offline/mailLogin';
import { reminderGet, reminderDismiss, reminderSnooze, type Reminder } from '$lib/jmap/client';
import { SvelteDate } from 'svelte/reactivity';

export type SnoozePreset = '5m' | '1h' | 'tomorrow';

// Resolve a snooze preset to an absolute ISO instant (the reducer wants a future time).
export function presetToISO(preset: SnoozePreset): string {
	const d = new SvelteDate(Date.now());
	// Durations use elapsed time even when the local clock repeats an hour.
	// Tomorrow stays at 09:00 on the next local calendar day.
	if (preset === '5m') d.setTime(d.getTime() + 5 * 60_000);
	else if (preset === '1h') d.setTime(d.getTime() + 60 * 60_000);
	else {
		d.setDate(d.getDate() + 1);
		d.setHours(9, 0, 0, 0);
	}
	return d.toISOString();
}

// RemindersStore — the active-reminders surface. load() fetches fired-not-dismissed
// reminders (event VALARM + task reminder_at + flagged mail, all via Reminder/get);
// dismiss/snooze are optimistic and re-sync on failure. Backend gate is the reducer.
export class RemindersStore {
	list = $state<Reminder[]>([]);
	loading = $state(false);

	// One store per keyed window. The signal is rotated with mailLoginGeneration
	// and clears the old view synchronously, before Svelte disposes the window.
	#login = mailLoginSignal();
	#closed = false;
	#revision = 0;
	#pendingWrites = 0;
	#refreshPending = false;

	constructor() {
		this.#login.addEventListener('abort', this.dispose, { once: true });
	}

	resetForRevoke() {
		this.#revision++;
		this.#pendingWrites = 0;
		this.#refreshPending = false;
		this.list = [];
		this.loading = false;
	}

	dispose = () => {
		this.#login.removeEventListener('abort', this.dispose);
		this.#closed = true;
		this.resetForRevoke();
	};

	async load(): Promise<void> {
		if (this.#closed) return;
		if (this.loading || this.#pendingWrites) {
			this.#refreshPending = true;
			return;
		}
		const revision = this.#revision;
		this.loading = true;
		try {
			const list = await reminderGet(this.#login);
			if (revision === this.#revision && !this.#refreshPending) this.list = list;
		} catch {
			// A transient error can only preserve rows of this still-open login.
		} finally {
			if (revision === this.#revision) this.loading = false;
		}
		if (revision === this.#revision && this.#refreshPending) {
			this.#refreshPending = false;
			await this.load();
		}
	}

	async #remove(id: string | null, write: () => Promise<unknown>): Promise<void> {
		if (this.#closed) return;
		// A read that overlaps the write may still include the dismissed firing.
		// Retire it and coalesce any wakeups until the last write settles.
		if (this.loading) {
			this.#revision++;
			this.loading = false;
			this.#refreshPending = true;
		}
		const revision = this.#revision;
		this.#pendingWrites++;
		this.list = id === null ? [] : this.list.filter((r) => r.id !== id);
		try {
			await write();
		} catch {
			if (revision === this.#revision) this.#refreshPending = true;
		}
		if (revision !== this.#revision) return;
		this.#pendingWrites--;
		if (!this.#pendingWrites && this.#refreshPending) {
			this.#refreshPending = false;
			await this.load();
		}
	}

	dismiss(id: string): Promise<void> {
		return this.#remove(id, () => reminderDismiss(id));
	}

	dismissAll(): Promise<void> {
		return this.#remove(null, () => reminderDismiss());
	}

	snooze(id: string, preset: SnoozePreset): Promise<void> {
		return this.#remove(id, () => reminderSnooze(id, presetToISO(preset)));
	}
}
