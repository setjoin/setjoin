import { untrack } from 'svelte';
import { get } from 'svelte/store';
import { authGeneration, authIdentity, user } from '$lib/stores/auth';
import { getOfflineWindow, saveOfflineWindow } from '$lib/api/offline';
import { DEFAULT_OFFLINE_WINDOW, type OfflineWindow } from '$lib/offline/window';

function owner() {
	const account = get(user);
	return account ? authIdentity(account) : null;
}

// One read-modify-write at a time. Keep only the latest requested stop while busy.
export class WindowPreference {
	saved = $state<OfflineWindow>(DEFAULT_OFFLINE_WINDOW);
	selected = $state<OfflineWindow>(DEFAULT_OFFLINE_WINDOW);
	failed = $state<OfflineWindow>();
	ready = $state(false);
	loadFailed = $state(false);
	pending = $state(false);
	private revision = 0;
	private readonly generation = get(authGeneration);
	private readonly identity = owner();

	constructor(private allowed: () => boolean) {}

	private current(revision: number) {
		return revision === this.revision && this.generation === get(authGeneration) && this.identity === owner();
	}

	async load() {
		// A load can run inside the home page effect. Saving must not restart that effect.
		if (untrack(() => this.pending)) return;
		const revision = ++this.revision;
		this.loadFailed = false;
		try {
			const value = await getOfflineWindow();
			if (!this.current(revision)) return;
			this.selected = this.saved = value;
			this.failed = undefined;
			this.ready = true;
		} catch (error) {
			if (!this.current(revision)) return;
			this.loadFailed = true;
			throw error;
		}
	}

	async choose(value: OfflineWindow) {
		if (!this.ready || !this.current(this.revision) || !this.allowed()) return;
		this.failed = undefined;
		this.selected = value;
		if (this.pending) return;
		const revision = ++this.revision;
		const current = () => this.current(revision) && this.allowed();
		this.pending = true;
		try {
			while (this.selected !== this.saved && current()) {
				const submitted = this.selected;
				try {
					await saveOfflineWindow(submitted, current);
					if (!current()) return;
					this.saved = submitted;
				} catch {
					if (current() && this.selected === submitted) {
						this.failed = submitted;
						break;
					}
				}
			}
		} finally {
			this.selected = this.saved;
			this.pending = false;
		}
	}
}
