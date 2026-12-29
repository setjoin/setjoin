import { Track, TrackPublication, type Participant } from 'livekit-client';

// Inspect the current SDK objects, including subscription revocation while a
// publication still references its old track. Adaptive video can be waiting
// for a visible element, so never use stream visibility to select a video.
function playable(publication: TrackPublication, track: Track | undefined, local: boolean): track is Track {
	if (!track || publication.isMuted || track.isMuted || track.mediaStreamTrack?.readyState === 'ended') return false;
	if (local) return true;
	if (publication.isLocal || track.isLocal || publication.isSubscribed === false) return false;
	return !('permissionStatus' in publication) || publication.permissionStatus === TrackPublication.PermissionStatus.Allowed;
}

export function remoteMicrophones(remotes: Participant[], local: Participant): Track[] {
	const tracks = new Set<Track>();
	for (const participant of remotes) {
		if (participant.identity === local.identity) continue;
		for (const pub of participant.audioTrackPublications.values()) {
			if (pub.source !== Track.Source.Microphone || pub.isEnabled === false) continue;
			const track = pub.audioTrack;
			if (playable(pub, track, false)) tracks.add(track);
		}
	}
	return [...tracks];
}

export function videoFor(
	participant: Participant,
	source: Track.Source.Camera | Track.Source.ScreenShare,
	local = false,
): Track | undefined {
	for (const pub of participant.videoTrackPublications.values()) {
		if (pub.source !== source) continue;
		const track = pub.videoTrack;
		if (playable(pub, track, local)) return track;
	}
}

/** One Svelte attachment owns exactly one track/element pair. Never stop a
 *  borrowed track or detach the SDK's other consumers. */
export function attachMedia(element: HTMLMediaElement, track?: Track) {
	if (!track) return;
	const release = () => {
		try {
			track.detach(element);
		} catch {
			// A track can disappear during SDK teardown. Silence this sink
			// even if its SDK has already discarded the binding.
			element.srcObject = null;
		}
	};
	try {
		track.attach(element);
		return release;
	} catch {
		// Roll back even a partially attached element without disturbing
		// the rest of the room or starting playback on another device.
		release();
		element.srcObject = null;
	}
}
