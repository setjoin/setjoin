import { getOfflineWindow, saveOfflineWindow } from '$lib/api/offline';
import { DEFAULT_OFFLINE_WINDOW, type OfflineWindow } from '$lib/offline/window';

// One read-modify-write at a time. Keep only the latest requested stop while busy.
export class WindowPreference {
	saved = $state<OfflineWindow>(DEFAULT_OFFLINE_WINDOW);
	selected = $state<OfflineWindow>(DEFAULT_OFFLINE_WINDOW);
	failed = $state<OfflineWindow>();
	ready = $state(false);
	loadFailed = $state(false);
	pending = $state(false);

	constructor(private allowed: () => boolean) {}

	async load() {
		this.loadFailed = false;
		try {
			this.selected = this.saved = await getOfflineWindow();
			this.ready = true;
		} catch (error) {
			this.loadFailed = true;
			throw error;
		}
	}

	async choose(value: OfflineWindow) {
		if (!this.ready || !this.allowed()) return;
		this.failed = undefined;
		this.selected = value;
		if (this.pending) return;
		this.pending = true;
		try {
			while (this.selected !== this.saved && this.allowed()) {
				const submitted = this.selected;
				try {
					await saveOfflineWindow(submitted);
					this.saved = submitted;
				} catch {
					if (this.selected === submitted) {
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
