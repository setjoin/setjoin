import { beforeEach, describe, expect, it, vi } from 'vitest';
import { get } from 'svelte/store';

type TestStore<T> = {
	subscribe(callback: (value: T) => void): () => void;
	set(value: T): void;
	update(updater: (value: T) => T): void;
};

type FakeUser = {
	email: string;
	userId?: number;
	accountType?: 'member' | 'guest';
};

type FakeSession = {
	username: string;
	isGuest?: boolean;
	apiUrl: string;
	primaryAccounts: { mail: string; 'urn:ietf:params:jmap:tasks'?: string };
	effectiveCapabilities?: { apps?: { tasks?: boolean } };
};

type FakeTaskList = {
	id: string;
	name: string;
	color: null;
	state: string;
};

const h = vi.hoisted(() => {
	function store<T>(initial: T): TestStore<T> {
		let value = initial;
		const subscribers = new Set<(next: T) => void>();
		const set = (next: T) => {
			value = next;
			for (const callback of [...subscribers]) callback(next);
		};
		return {
			subscribe(callback) {
				subscribers.add(callback);
				callback(value);
				return () => {
					subscribers.delete(callback);
				};
			},
			set,
			update(updater) {
				set(updater(value));
			}
		};
	}
	return {
		store,
		user: store<FakeUser | null>(null),
		impersonating: store(false),
		jmapSession: store<FakeSession | null>(null),
		taskLists: store<FakeTaskList[]>([]),
		teardowns: new Set<() => void>(),
		resetTasks: vi.fn(),
		resetLists: vi.fn(),
		authIdentity: (value: FakeUser) =>
			value.userId != null ? `user:${value.userId}` : `email:${value.email.toLowerCase()}`
	};
});

vi.mock('$lib/stores/auth', () => ({
	authIdentity: (value: FakeUser) => h.authIdentity(value),
	get user() {
		return h.user;
	},
	get impersonating() {
		return h.impersonating;
	},
	registerAuthSessionTeardown: (teardown: () => void) => {
		h.teardowns.add(teardown);
		return () => {
			h.teardowns.delete(teardown);
		};
	}
}));

vi.mock('$lib/stores/session', () => ({
	get jmapSession() {
		return h.jmapSession;
	}
}));

vi.mock('$lib/offline/personalSession', () => ({
	personalPrimary: (session: FakeSession | null) => session?.primaryAccounts.mail ?? null
}));

vi.mock('$lib/stores/tasks', () => ({
	reset: () => h.resetTasks()
}));

vi.mock('$lib/stores/taskLists', () => ({
	reset: () => h.resetLists(),
	get taskLists() {
		return h.taskLists;
	}
}));

let lifetime: typeof import('./lifetime');
const MEMBER_EMAIL = 'sample@example.test';

function user(overrides: Partial<FakeUser> = {}): FakeUser {
	return { email: MEMBER_EMAIL, userId: 7, accountType: 'member', ...overrides };
}

function session(overrides: Partial<FakeSession> = {}): FakeSession {
	return {
		username: MEMBER_EMAIL,
		isGuest: false,
		apiUrl: '/first/jmap',
		primaryAccounts: { mail: '101', 'urn:ietf:params:jmap:tasks': '101' },
		effectiveCapabilities: { apps: { tasks: true } },
		...overrides
	};
}

function listRow(id: string): FakeTaskList {
	return { id, name: id, color: null, state: '0' };
}

function resetHarness() {
	h.user = h.store<FakeUser | null>(null);
	h.impersonating = h.store(false);
	h.jmapSession = h.store<FakeSession | null>(null);
	h.taskLists = h.store<FakeTaskList[]>([]);
	h.teardowns = new Set<() => void>();
	h.resetTasks.mockReset();
	h.resetLists.mockReset();
	h.resetLists.mockImplementation(() => {
		h.taskLists.set([]);
	});
}

function establishActive() {
	h.user.set(user());
	h.impersonating.set(false);
	h.jmapSession.set(session());
	h.taskLists.set([listRow('team'), listRow('other')]);
}

function snapshot() {
	return {
		lifetime: get(lifetime.taskLifetime),
		teamEpoch: lifetime.listEpoch('team'),
		otherEpoch: lifetime.listEpoch('other')
	};
}

function expectRetired(before: number) {
	expect(get(lifetime.taskLifetime)).toBe(before + 1);
	expect(h.resetTasks).toHaveBeenCalledTimes(1);
	expect(h.resetLists).toHaveBeenCalledTimes(1);
	expect(get(h.taskLists)).toEqual([]);
}

beforeEach(async () => {
	resetHarness();
	vi.resetModules();
	lifetime = await import('./lifetime');
});

describe('task lifetime', () => {
	const revocations: Array<[string, () => void]> = [
		[
			'the delegated primary changes',
			() => h.jmapSession.set(session({ primaryAccounts: { mail: '202', 'urn:ietf:params:jmap:tasks': '101' } }))
		],
		[
			'the Tasks primary changes with the same mail primary',
			() => h.jmapSession.set(session({ primaryAccounts: { mail: '101', 'urn:ietf:params:jmap:tasks': '202' } }))
		],
		[
			'the Tasks primary disappears',
			() => h.jmapSession.set(session({ primaryAccounts: { mail: '101' } }))
		],
		[
			'the JMAP endpoint changes with the same username and mailbox IDs',
			() => h.jmapSession.set(session({ apiUrl: '/second/jmap' }))
		],
		[
			'impersonation begins',
			() => h.impersonating.set(true)
		],
		[
			'Tasks capability is lost',
			() => h.jmapSession.set(session({ effectiveCapabilities: { apps: { tasks: false } } }))
		],
		[
			'the account becomes a guest',
			() => h.user.set(user({ accountType: 'guest' }))
		],
		[
			'the session becomes a guest',
			() => h.jmapSession.set(session({ isGuest: true }))
		]
	];

	it.each(revocations)('retires receipts and clears private lists when %s', (_name, change) => {
		establishActive();
		const before = get(lifetime.taskLifetime);
		change();
		expectRetired(before);
	});

	it('retires receipts and clears private lists on auth session teardown', () => {
		establishActive();
		const before = get(lifetime.taskLifetime);
		expect(h.teardowns.size).toBe(1);
		for (const teardown of h.teardowns) teardown();
		expectRetired(before);
	});

	it('keeps shell copy receipts valid after leaving Tasks when session, primary mailbox, and list membership stay current', () => {
		establishActive();
		const before = snapshot();
		h.user.set(user());
		h.impersonating.set(false);
		h.jmapSession.set(session());
		h.taskLists.set([listRow('team'), listRow('other')]);
		expect(snapshot()).toEqual(before);
		expect(h.resetTasks).not.toHaveBeenCalled();
		expect(h.resetLists).not.toHaveBeenCalled();
	});

	it('bumps the list epoch on detach and keeps old recipes invalid after reattach', () => {
		establishActive();
		const before = snapshot();
		h.taskLists.set([listRow('other')]);
		const detachedEpoch = lifetime.listEpoch('team');
		expect(detachedEpoch).toBe(before.teamEpoch + 1);
		h.taskLists.set([listRow('team'), listRow('other')]);
		expect(lifetime.listEpoch('team')).toBe(detachedEpoch);
		expect(lifetime.listEpoch('other')).toBe(before.otherEpoch);
		expect(get(lifetime.taskLifetime)).toBe(before.lifetime);
		expect(h.resetTasks).not.toHaveBeenCalled();
		expect(h.resetLists).not.toHaveBeenCalled();
	});
});
