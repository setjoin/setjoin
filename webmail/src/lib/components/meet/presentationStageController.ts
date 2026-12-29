import { writable } from 'svelte/store';
import type { PresentationCheckpoint } from '../../meet/presentationCheckpoint';
import { createRemoteControl, type ControlLease, type RemoteRole } from '../../meet/remoteControl';
import { OfficeDeckBridge, type AudienceFrame, type OfficeSlide } from '../office/OfficeDeckBridge';

type Control = ReturnType<typeof createRemoteControl>;

function own(source: object, key: string) {
	return Object.getOwnPropertyDescriptor(source, key)?.value as unknown;
}

// Office permits omitted visibility. Reject accessors and inherited fields,
// and never retain the original deck, even while presenting.
function projectDeck(slides: readonly OfficeSlide[]) {
	if (!Array.isArray(slides)) return null;
	const pages: (readonly string[])[] = [];
	const deck: OfficeSlide[] = [];
	for (let i = 0; i < slides.length; i++) {
		const slide = own(slides, String(i));
		if (!slide || typeof slide !== 'object') return null;
		if (own(slide, 'hidden') === true) {
			deck.push({ id: i, hidden: true, lines: [] });
			continue;
		}
		if ('hidden' in slide && own(slide, 'hidden') !== false) return null;
		const titled = !('lines' in slide);
		const source = own(slide, titled ? 'elements' : 'lines');
		if (!Array.isArray(source)) return null;
		const lines: string[] = [];
		if (titled) {
			const title = own(slide, 'title');
			if (typeof title !== 'string') return null;
			lines.push(title);
		}
		for (let j = 0; j < source.length; j++) {
			const line = own(source, String(j));
			if (typeof line !== 'string') return null;
			lines.push(line);
		}
		pages.push(Object.freeze(lines));
		deck.push({ id: i, hidden: false, lines });
	}
	return { pages, deck };
}

interface StageView {
	readonly role: RemoteRole;
	readonly followPresenter: boolean;
	readonly localPageIndex: number;
	readonly presenterPageIndex: number;
	readonly frame: AudienceFrame | null;
}

/** One store per authorized Office presentation. Capture connection before
 * each read. Only the host may supply committed checkpoints and grants. */
export class PresentationStageController {
	readonly #bridge: OfficeDeckBridge;
	#control: Control | null = null;
	#pages: (readonly string[])[] = [];
	#participant: number | null = null;
	#sequence = -1;
	#generation = 0;
	#disconnected = false;
	readonly #view = writable<StageView>(this.snapshot());
	readonly subscribe = this.#view.subscribe;

	constructor(private readonly presentationId: number, private readonly now: () => number = Date.now) {
		this.#bridge = new OfficeDeckBridge(presentationId);
	}

	get connection() { return this.#bridge.connection; }
	get role() { return this.#control?.role ?? 'revoked'; }
	get controlState() {
		return this.#control?.controlState ?? (this.#disconnected ? 'disconnected' : 'revoked');
	}
	get followPresenter() { return this.#control?.followPresenter ?? true; }
	get localPageIndex() { return this.#control?.localPageIndex ?? 0; }
	get presenterPageIndex() { return this.#control?.presenterPageIndex ?? 0; }
	get audienceFrame() {
		if (!this.#control) return null;
		if (this.followPresenter) return this.#bridge.audienceFrame;
		return Object.freeze({
			pageIndex: this.localPageIndex, pageCount: this.#pages.length, lines: this.#pages[this.localPageIndex],
		});
	}

	private snapshot(): StageView {
		return Object.freeze({
			role: this.role, followPresenter: this.followPresenter, localPageIndex: this.localPageIndex,
			presenterPageIndex: this.presenterPageIndex, frame: this.audienceFrame,
		});
	}

	applyCheckpoint(connection: symbol | null, cp: PresentationCheckpoint, slides: readonly OfficeSlide[], lease?: ControlLease) {
		if (!connection || connection !== this.connection || cp.presentationId !== this.presentationId) return false;
		if (['REVOKED', 'ENDED', 'FAILED', 'CANCELLED'].includes(cp.status)) {
			this.revoke();
			return false;
		}
		if (cp.checkpointSeq < this.#sequence || cp.presenterGeneration < this.#generation) return false;
		const projection = projectDeck(slides);
		if (!projection || cp.amPresenter !== (cp.myParticipantId === cp.presenterParticipantId)
			|| !this.#bridge.applyCheckpoint(connection, cp, projection.deck)) {
			this.disconnect();
			return false;
		}
		const { pages } = projection;
		const next = createRemoteControl(cp, pages.length, lease, this.now);
		if (this.role === 'audience' && !this.followPresenter && this.#participant === cp.myParticipantId
			&& this.#generation === cp.presenterGeneration) next.jumpLocal(this.localPageIndex);
		this.#control = next;
		this.#disconnected = false;
		this.#participant = cp.myParticipantId;
		this.#sequence = cp.checkpointSeq;
		this.#generation = cp.presenterGeneration;
		this.#pages = pages;
		this.#view.set(this.snapshot());
		return true;
	}

	jumpLocal(index: number) {
		this.#control?.jumpLocal(index);
		this.#view.set(this.snapshot());
	}

	refollow() {
		this.#control?.refollow();
		this.#view.set(this.snapshot());
	}

	can(action: Parameters<Control['can']>[0], generation: number) {
		return this.#control?.can(action, generation) ?? false;
	}

	/** Only committed reads move the shared frame. The host submits requests
	 * through its authorized Meet transport, including the captured fences. */
	navigate(delta: -1 | 1, request?: (page: number, generation: number, sequence: number) => void) {
		const page = this.localPageIndex + delta;
		if (this.role === 'audience') this.jumpLocal(page);
		else if (page >= 0 && page < this.#pages.length && this.can('advance', this.#generation)) {
			request?.(page, this.#generation, this.#sequence);
		}
	}

	get presenterEpoch() { return this.#bridge.presenterEpoch; }
	pageForCommand(epoch: OfficeDeckBridge['presenterEpoch'], slideIndex: number) {
		return this.#bridge.pageForCommand(epoch, slideIndex);
	}

	private reset() {
		this.#control = null;
		this.#pages = [];
		this.#participant = null;
		this.#view.set(this.snapshot());
	}

	disconnect() {
		if (!this.connection) return;
		this.#disconnected = true;
		this.#bridge.disconnect();
		this.reset();
	}

	reconnect() {
		this.disconnect();
		return this.#bridge.reconnect();
	}

	revoke() {
		this.#disconnected = false;
		this.#bridge.revoke();
		this.reset();
	}
}
