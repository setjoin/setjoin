import { derived } from 'svelte/store';
import { personalPrimary } from '$lib/offline/personalSession';
import { APP_IDS, type AppId } from '$lib/types/jmap';
import { authenticated, authResolution, impersonating, user } from './auth';
import { effectiveCaps, jmapSession } from './session';

export type QuickCommand = 'compose' | AppId;
const defaults: readonly QuickCommand[] = ['compose', 'calendar'];
const catalog: readonly QuickCommand[] = ['compose', ...APP_IDS];

export const quickCommandAccess = derived(
	[authenticated, authResolution, user, impersonating, jmapSession, effectiveCaps],
	([signedIn, resolution, actor, acting, session, caps]) => {
		if (!signedIn || acting || resolution.state !== 'authenticated' ||
			!actor?.userId || !Number.isSafeInteger(actor.userId) || actor.userId < 1 ||
			actor.accountType === 'guest' || resolution.user.accountType === 'guest' ||
			resolution.user.userId !== actor.userId || resolution.user.email !== actor.email ||
			!session || session.isGuest || !actor.email || session.username !== actor.email) return null;

		const primary = personalPrimary(session);
		if (!primary) return null;
		const allowed = catalog.filter(id => {
			if (id === 'compose') {
				return actor.hasMailbox && !session.accounts[primary].isReadOnly && caps.enabledApps.includes('mail');
			}
			return caps.enabledApps.includes(id);
		});
		return allowed.length ? { key: `sj-quick-commands:v1:${actor.userId}:${primary}`, allowed } : null;
	}
);

function loadOrder(key: string): readonly QuickCommand[] {
	try {
		const raw = localStorage.getItem(key);
		if (raw === null || raw.length > 1024) return defaults;
		const value: unknown = JSON.parse(raw);
		if (Array.isArray(value) && value.length <= catalog.length &&
			value.every((id, index) => catalog.includes(id) && value.indexOf(id) === index)) {
			return value;
		}
	} catch {
		// Storage may be blocked or contain a partial write from an older client.
	}
	return defaults;
}

/** One instance per verified owner. Only explicit edits write to that owner's key. */
export class QuickCommands {
	#order = $state.raw<readonly QuickCommand[]>(defaults);
	unsaved = $state(false);

	constructor(private readonly key: string, private readonly allowed: () => readonly QuickCommand[]) {
		this.#order = loadOrder(key);
	}

	get pinned() {
		const allowed = this.allowed();
		return this.#order.filter(id => allowed.includes(id));
	}

	get available() {
		return this.allowed().filter(id => !this.#order.includes(id));
	}

	pin(id: QuickCommand) {
		if (this.available.includes(id)) this.#save([...this.#order, id]);
	}

	unpin(id: QuickCommand) {
		if (this.pinned.includes(id)) this.#save(this.#order.filter(other => other !== id));
	}

	move(id: QuickCommand, step: -1 | 1) {
		const visible = this.pinned;
		const index = visible.indexOf(id);
		const neighbor = visible[index + step];
		if (index < 0 || !neighbor) return;
		// Swap visible neighbors without deleting or moving temporarily hidden pins.
		this.#save(this.#order.map(item => item === id ? neighbor : item === neighbor ? id : item));
	}

	reset() {
		if (this.allowed().length) this.#save(defaults);
	}

	#save(order: readonly QuickCommand[]) {
		this.#order = order;
		try {
			localStorage.setItem(this.key, JSON.stringify(order));
			this.unsaved = false;
		} catch {
			this.unsaved = true;
		}
	}
}
