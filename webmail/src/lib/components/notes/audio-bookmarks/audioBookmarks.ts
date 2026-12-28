/** One page and recording. The parent supplies only currently readable block labels. */
export interface AudioBookmark {
	blockId: string;
	offsetMs: number;
	label: string;
}

interface PageIndex {
	pageId: string;
	recordingId: string;
	durationMs: number;
	playback: 'playable' | 'missing' | 'revoked';
	canRecover: boolean;
	bookmarks: readonly AudioBookmark[];
}

type ReadAccess = { access: 'open' } | { access: 'unlocked'; relockAtMs: number };

export type AudioBookmarkSnapshot = { sectionId: string } & (
	| { access: 'locked'; retryAtMs?: number }
	| (PageIndex & ReadAccess)
);

/** Requests convey coordinates only. The parent rechecks live access before acting. */
export type BookmarkRequest =
	| { action: 'unlock'; sectionId: string }
	| { action: 'reviewRecovery'; sectionId: string; pageId: string }
	| { action: 'openNote' | 'seek'; sectionId: string; pageId: string; recordingId: string;
		blockId: string; offsetMs: number };

function record(value: unknown): value is Record<string, unknown> {
	return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function identifier(value: unknown): value is string {
	return typeof value === 'string' && /^[a-zA-Z0-9._:-]{1,128}$/.test(value);
}

function milliseconds(value: unknown): value is number {
	return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

// Match the Notes document node budget. A block can have only one original offset.
function readBookmarks(input: unknown, durationMs: number): AudioBookmark[] | null {
	if (!Array.isArray(input) || input.length > 2_000) return null;
	const seen = new Set<string>();
	const rows: AudioBookmark[] = [];
	for (const item of input) {
		if (!record(item)) return null;
		const { blockId, offsetMs, label } = item;
		if (!identifier(blockId) || seen.has(blockId) || !milliseconds(offsetMs) || offsetMs > durationMs
			|| typeof label !== 'string' || label.length > 400) return null;
		const clean = label.replace(/[\p{Cc}\p{Bidi_Control}\p{Zl}\p{Zp}]/gu, '').trim();
		if (!clean || [...clean].length > 200) return null;
		seen.add(blockId);
		rows.push({ blockId, offsetMs, label: clean });
	}
	// Stable sort preserves the supplied anchor order for simultaneous marks.
	return rows.sort((a, b) => a.offsetMs - b.offsetMs);
}

/** Unix milliseconds. Reject ambiguous snapshots before projecting private fields. */
export function validateAudioBookmarks(input: unknown, nowMs: number): AudioBookmarkSnapshot | null {
	if (!record(input) || !milliseconds(nowMs)) return null;
	const { sectionId, access, retryAtMs, relockAtMs } = input;
	if (!identifier(sectionId)) return null;
	if (access === 'locked') {
		if (relockAtMs !== undefined) return null;
		if (retryAtMs !== undefined) {
			if (!milliseconds(retryAtMs) || !retryAtMs || retryAtMs - nowMs > 300_000) return null;
			if (retryAtMs > nowMs) return { sectionId, access, retryAtMs };
		}
		return { sectionId, access };
	}
	if (retryAtMs !== undefined) return null;
	let grant: ReadAccess;
	if (access === 'unlocked') {
		if (!milliseconds(relockAtMs) || !relockAtMs || relockAtMs - nowMs > 86_400_000) return null;
		if (relockAtMs <= nowMs) return { sectionId, access: 'locked' };
		grant = { access, relockAtMs };
	} else if (access === 'open' && relockAtMs === undefined) {
		grant = { access };
	} else return null;

	const { pageId, recordingId, durationMs, playback, canRecover } = input;
	if (!identifier(pageId) || !identifier(recordingId) || !milliseconds(durationMs) || !durationMs
		|| (playback !== 'playable' && playback !== 'missing' && playback !== 'revoked')
		|| typeof canRecover !== 'boolean') return null;
	const bookmarks = readBookmarks(input.bookmarks, durationMs);
	if (!bookmarks) return null;
	return { ...grant, sectionId, pageId, recordingId, durationMs, playback, canRecover, bookmarks };
}

export function formatTimestamp(ms: number): string {
	const pair = (value: number) => String(Math.floor(value)).padStart(2, '0');
	const clock = [pair(ms / 3_600_000), pair(ms / 60_000 % 60), pair(ms / 1_000 % 60)];
	return clock.join(':') + '.' + String(ms % 1_000).padStart(3, '0');
}
