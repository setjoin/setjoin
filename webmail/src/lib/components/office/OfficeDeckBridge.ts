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
	#projection = Symbol();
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
		this.#projection = Symbol();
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
		if (!connection || connection !== this.#connection) return false;
		const previous = this.#projection;
		const { presentationId } = cp;
		if (!positive(presentationId) || presentationId !== this.presentationId) return false;
		const { status } = cp;
		if (connection !== this.#connection) return false;
		if (['REVOKED', 'ENDED', 'FAILED', 'CANCELLED'].includes(status)) {
			this.revoke();
			return false;
		}
		const { checkpointSeq, presenterGeneration, presenterParticipantId, pageIndex } = cp;
		if (previous !== this.#projection) return false;
		if (!Number.isSafeInteger(checkpointSeq) || checkpointSeq < 0 || !positive(presenterGeneration)) {
			this.#clear();
			return false;
		}
		if (checkpointSeq < this.#sequence || presenterGeneration < this.#generation) return false;
		this.#clear();
		const projection = this.#projection;
		this.#sequence = checkpointSeq;
		if (presenterGeneration > this.#generation) this.#presenter = null;
		this.#generation = presenterGeneration;
		if (!positive(presenterParticipantId) ||
			(this.#presenter !== null && presenterParticipantId !== this.#presenter)) return false;
		this.#presenter = presenterParticipantId;
		const { myParticipantId, amPresenter } = cp;
		if (projection !== this.#projection || status !== 'ACTIVE' || !positive(myParticipantId) || !Array.isArray(slides) ||
			!Number.isInteger(pageIndex) || pageIndex < 0 || pageIndex > MAX_PAGE_INDEX) return false;

		const indices: number[] = [];
		let lines: readonly string[] | null = null;
		for (const [index, slide] of slides.entries()) {
			if (!slide || typeof slide !== 'object') return false;
			const hidden = slide.hidden;
			if (hidden === true) continue;
			if (hidden !== undefined && hidden !== false) return false;
			if (indices.length === pageIndex) lines = publicLines(slide);
			indices.push(index);
			if (indices.length > MAX_PAGE_INDEX + 1) return false;
		}
		if (!lines || projection !== this.#projection) return false;
		this.#frame = Object.freeze({ pageIndex, pageCount: indices.length, lines });
		if (amPresenter === true && myParticipantId === presenterParticipantId) {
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
