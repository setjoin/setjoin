// Synthetic sessions only. A generation belongs to one session, not the browser's auth store.
export const devices = ['laptop', 'phone', 'desktop'] as const;
type Device = typeof devices[number];

export interface Session {
	readonly id: string;
	readonly device: Device;
	readonly client: 'Firefox' | 'Safari' | 'Chrome' | 'Setjoin';
	readonly current: boolean;
	readonly minutesAgo: number;
	readonly generation: number;
	readonly evicted: boolean;
}

export type Target =
	| { kind: 'session'; id: string }
	| { kind: 'device'; device: Device }
	| { kind: 'all' };

interface Review {
	readonly target: Target;
	readonly sessions: readonly Session[];
}

export interface Preview {
	readonly sessions: readonly Session[];
	readonly review: Review | null;
}

export function createPreview(): Preview {
	return {
		sessions: [
			{ id: 'web', device: 'laptop', client: 'Firefox', current: true, minutesAgo: 0, generation: 8, evicted: false },
			{ id: 'app', device: 'phone', client: 'Setjoin', current: false, minutesAgo: 5, generation: 4, evicted: false },
			{ id: 'mobile', device: 'phone', client: 'Safari', current: false, minutesAgo: 25, generation: 2, evicted: false },
			{ id: 'work', device: 'desktop', client: 'Chrome', current: false, minutesAgo: 50, generation: 4, evicted: false }
		],
		review: null
	};
}

export function reviewRevocation(preview: Preview, target: Target): Preview {
	if (preview.review) return preview;
	const sessions = preview.sessions.filter(session => {
		if (session.evicted) return false;
		switch (target.kind) {
			case 'all': return true;
			case 'device': return session.device === target.device;
			case 'session': return session.id === target.id;
		}
	});
	if (!sessions.length || (target.kind !== 'all' && sessions.some(session => session.current))) {
		return preview;
	}
	return { ...preview, review: { target, sessions } };
}

export function cancelReview(preview: Preview): Preview {
	return { ...preview, review: null };
}

// Only the dialog for this exact review can apply it, even if a reset reused the same IDs.
export function confirmRevocation(preview: Preview, review: Review): Preview {
	if (preview.review !== review) return preview;
	return {
		sessions: preview.sessions.map(session =>
			review.sessions.includes(session) ? { ...session, evicted: true } : session
		),
		review: null
	};
}
