import { MAX_PAGE_INDEX } from '../../meet/presentation';
import type { PresentationCheckpoint } from '../../meet/presentationCheckpoint';

export type OfficeSlide = {
	readonly id: string | number;
	readonly hidden?: boolean;
	readonly notes?: string;
} & (
	| { readonly lines: readonly string[] }
	| { readonly title: string; readonly elements: readonly string[] }
);

export interface AudienceFrame {
	readonly pageIndex: number;
	readonly pageCount: number;
	readonly lines: readonly string[];
}

type PresenterEpoch = Readonly<Pick<PresentationCheckpoint, 'presentationId' | 'presenterGeneration'>>;

const isolation = Object.freeze({
	hiddenSlidesExcluded: true,
	speakerNotesStripped: true,
	privateReviewCommentsWithheld: true,
});

function positive(value: number | null): value is number {
	return value !== null && Number.isSafeInteger(value) && value > 0;
}

function publicLines(slide: OfficeSlide): readonly string[] | null {
	const source = 'lines' in slide ? slide.lines : slide.elements;
	if (!Array.isArray(source)) return null;
	const lines = 'lines' in slide ? [] : [slide.title];
	for (const line of source) lines.push(line);
	return lines.every(line => typeof line === 'string') ? Object.freeze(lines) : null;
}

/**
 * One instance per Meet presentation. Only the host applies authorized reads.
 * Capture connection before each read and presenterEpoch when binding console
 * callbacks. Object identity fences callbacks even after a same-generation rejoin.
 * Only audienceFrame goes to viewers. Meet owns commits and page numbering
 * follows the visible slide order of the authorized deck version.
 */
export class OfficeDeckBridge {
	readonly externalProtocolCompat = false;
	#connection: symbol | null = Symbol();
	#revoked = false;
	#sequence = -1;
	#generation = 0;
	#presenter: number | null = null;
	#epoch: PresenterEpoch | null = null;
	#indices: number[] = [];
	#frame: AudienceFrame | null = null;

	constructor(private readonly presentationId: number) {}

	get connection() { return this.#connection; }
	get presenterEpoch() { return this.#epoch; }
	get audienceFrame() { return this.#frame; }
	get isolationReport() { return this.#frame ? isolation : null; }
	get currentIndex() {
		return this.#epoch && this.#frame ? this.#indices[this.#frame.pageIndex] : null;
	}

	#clear() {
		this.#epoch = null;
		this.#indices = [];
		this.#frame = null;
	}

	disconnect() {
		this.#connection = null;
		this.#clear();
	}

	reconnect() {
		this.disconnect();
		if (!this.#revoked) this.#connection = Symbol();
		return this.#connection;
	}

	revoke() {
		this.disconnect();
		this.#revoked = true;
		this.#presenter = null;
	}

	applyCheckpoint(
		connection: symbol | null,
		cp: Readonly<PresentationCheckpoint>,
		slides: readonly OfficeSlide[],
	): boolean {
		if (!connection || connection !== this.#connection ||
			!positive(cp.presentationId) || cp.presentationId !== this.presentationId) return false;
		if (['REVOKED', 'ENDED', 'FAILED', 'CANCELLED'].includes(cp.status)) {
			this.revoke();
			return false;
		}
		const { checkpointSeq, presenterGeneration, presenterParticipantId, pageIndex } = cp;
		if (!Number.isSafeInteger(checkpointSeq) || checkpointSeq < 0 || !positive(presenterGeneration)) {
			this.#clear();
			return false;
		}
		if (checkpointSeq < this.#sequence || presenterGeneration < this.#generation) return false;
		this.#clear();
		this.#sequence = checkpointSeq;
		if (presenterGeneration > this.#generation) this.#presenter = null;
		this.#generation = presenterGeneration;
		if (!positive(presenterParticipantId) ||
			(this.#presenter !== null && presenterParticipantId !== this.#presenter)) return false;
		this.#presenter = presenterParticipantId;
		if (cp.status !== 'ACTIVE' || !positive(cp.myParticipantId) || !Array.isArray(slides) ||
			!Number.isInteger(pageIndex) || pageIndex < 0 || pageIndex > MAX_PAGE_INDEX) return false;

		const indices: number[] = [];
		for (const [index, slide] of slides.entries()) {
			if (!slide || typeof slide !== 'object') return false;
			if (slide.hidden === true) continue;
			if (slide.hidden !== undefined && slide.hidden !== false) return false;
			indices.push(index);
			if (indices.length > MAX_PAGE_INDEX + 1) return false;
		}
		if (pageIndex >= indices.length) return false;
		const lines = publicLines(slides[indices[pageIndex]]);
		if (!lines) return false;
		this.#frame = Object.freeze({ pageIndex, pageCount: indices.length, lines });
		if (cp.amPresenter === true && cp.myParticipantId === presenterParticipantId) {
			this.#epoch = Object.freeze({ presentationId: this.presentationId, presenterGeneration });
			this.#indices = indices;
		}
		return true;
	}

	/** Pass a non-null result to Meet changePage. Never optimistically advance the audience. */
	pageForCommand(epoch: PresenterEpoch | null, slideIndex: number): number | null {
		if (!epoch || epoch !== this.#epoch) return null;
		const page = this.#indices.indexOf(slideIndex);
		return page < 0 ? null : page;
	}
}
