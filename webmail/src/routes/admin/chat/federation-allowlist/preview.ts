// Fixed, synthetic pair. Each approval and pin applies only to the opposite domain.
export const organizations = {
	hub: { domain: 'atlas.example', fingerprint: 'a1'.repeat(32) },
	member: { domain: 'birch.example', fingerprint: 'b2'.repeat(32) }
} as const;

export const roomStates = ['active', 'parked', 'revoked'] as const;
export type RoomState = (typeof roomStates)[number];
export type PinState = 'missing' | 'invalid' | 'mismatch' | 'match';
export type TrustState = 'off' | 'pending' | 'untrusted' | 'ready';

interface Approval {
	optedIn: boolean;
	peerPin: string;
}

export interface Preview {
	enabled: boolean;
	hub: Approval;
	member: Approval;
	room: RoomState;
}

export function initialPreview(): Preview {
	return {
		enabled: false,
		hub: { optedIn: false, peerPin: '' },
		member: { optedIn: false, peerPin: '' },
		room: 'active'
	};
}

// Compare full SHA-256 fingerprints only. Certificate validation belongs to the server.
export function checkPin(pinned: string, presented: string): PinState {
	if (!pinned || !presented) return 'missing';
	const fingerprint = /^[0-9a-f]{64}$/i;
	if (!fingerprint.test(pinned) || !fingerprint.test(presented)) return 'invalid';
	return pinned.toLowerCase() === presented.toLowerCase() ? 'match' : 'mismatch';
}

export function evaluatePreview({ enabled, hub, member, room }: Preview) {
	const pins = {
		hub: checkPin(hub.peerPin, organizations.member.fingerprint),
		member: checkPin(member.peerPin, organizations.hub.fingerprint)
	};
	let trust: TrustState = 'off';
	if (enabled === true) {
		if (hub.optedIn !== true || member.optedIn !== true) trust = 'pending';
		else if (pins.hub !== 'match' || pins.member !== 'match') trust = 'untrusted';
		else trust = 'ready';
	}

	// Parking pauses new hub deliveries only. Neither a matching pin nor renewed
	// bilateral approval reinstates a revoked room membership.
	return {
		trust,
		pins,
		room,
		memberCanSend: trust === 'ready' && (room === 'active' || room === 'parked'),
		memberCanReceive: trust === 'ready' && room === 'active'
	};
}
