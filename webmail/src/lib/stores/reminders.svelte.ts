import { mailLoginSignal } from '$lib/offline/mailLogin';
import { reminderGet, reminderDismiss, reminderSnooze, type Reminder } from '$lib/jmap/client';

export type SnoozePreset = '5m' | '1h' | 'tomorrow';

// Resolve a snooze preset to an absolute ISO instant (the reducer wants a future time).
export function presetToISO(preset: SnoozePreset): string {
	const d = new Date();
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

	constructor() {
		this.#login.addEventListener('abort', this.dispose, { once: true });
	}

	resetForRevoke() {
		this.#revision++;
		this.list = [];
		this.loading = false;
	}

	dispose = () => {
		this.#login.removeEventListener('abort', this.dispose);
		this.#closed = true;
		this.resetForRevoke();
	};

	async load(): Promise<void> {
		if (this.#closed || this.loading) return;
		const revision = this.#revision;
		this.loading = true;
		try {
			const list = await reminderGet(this.#login);
			if (revision === this.#revision) this.list = list;
		} catch {
			// A transient error can only preserve rows of this still-open login.
		} finally {
			if (revision === this.#revision) this.loading = false;
		}
	}

	async dismiss(id: string): Promise<void> {
		if (this.#closed) return;
		this.list = this.list.filter((r) => r.id !== id); // optimistic
		try {
			await reminderDismiss(id);
		} catch {
			await this.load();
		}
	}

	async dismissAll(): Promise<void> {
		if (this.#closed) return;
		this.list = [];
		try {
			await reminderDismiss();
		} catch {
			await this.load();
		}
	}

	async snooze(id: string, preset: SnoozePreset): Promise<void> {
		if (this.#closed) return;
		this.list = this.list.filter((r) => r.id !== id); // optimistic
		try {
			await reminderSnooze(id, presetToISO(preset));
		} catch {
			await this.load();
		}
	}
}
