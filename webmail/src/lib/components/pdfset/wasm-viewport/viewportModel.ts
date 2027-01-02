export interface Tile {
	readonly width: number;
	readonly height: number;
}

/** Tile-local pixel coordinates, in reading order. */
export interface TextRun extends Tile {
	readonly x: number;
	readonly y: number;
	readonly text: string;
}

export interface RedactionAudit {
	readonly true_burn: boolean;
	readonly faux_redaction_count: number;
	readonly recoverable_text_count: number;
}

export type RedactionBanner =
	| { status: 'unverified' | 'rejected'; canDownloadOrExport: false }
	| { status: 'verified'; canDownloadOrExport: true };

export interface ViewportProps {
	enabled?: boolean;
	wasmPath?: string;
	integrity?: string;
	tile?: Tile;
	textLayer?: readonly TextRun[];
	/** Private copy of the validated worker tile, supplied by the offline host. */
	pixels?: Uint8ClampedArray;
	onPaintError?: () => void;
	/** Only the host supplies a successful server audit for this exact copy. */
	redaction?: RedactionAudit | null;
}

export type ViewportState =
	| { status: 'disabled' | 'invalid' }
	| { status: 'ready'; tile: Tile; textLayer: readonly TextRun[]; banner: RedactionBanner };

// Root-relative asset paths only. No authorities, escapes, dot segments or URL suffixes.
const WASM_PATH = /^\/(?:[\w-][\w.-]*\/)*[\w-][\w.-]*\.wasm$/;
// A 32-byte digest has one pad character and two zero bits in its final sextet.
const SHA256_SRI = /^sha256-[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$/;
const MAX_TILE_DIMENSION = 4096;
const MAX_TEXT_RUNS = 2048;
const MAX_TEXT_LENGTH = 65_536;

function validDimension(value: number): boolean {
	return Number.isInteger(value) && value > 0 && value <= MAX_TILE_DIMENSION;
}

function fits(start: number, size: number, extent: number): boolean {
	// Subtracting a fractional offset can round the remaining space below the run size.
	return Number.isFinite(start) && start >= 0 && start < extent
		&& Number.isFinite(size) && size > 0 && start + size <= extent;
}

function boundedTextLayer(runs: readonly TextRun[], tile: Tile): TextRun[] | null {
	if (!Array.isArray(runs) || runs.length > MAX_TEXT_RUNS) return null;
	const layer: TextRun[] = [];
	let remaining = MAX_TEXT_LENGTH;
	for (const run of runs) {
		if (layer.length >= MAX_TEXT_RUNS || !run) return null;
		const { x, y, width, height, text } = run;
		if (typeof text !== 'string' || text.length > remaining
			|| !fits(x, width, tile.width) || !fits(y, height, tile.height)) return null;
		remaining -= text.length;
		layer.push({ x, y, width, height, text });
	}
	return layer;
}

function redactionBanner(audit: RedactionAudit | null | undefined): RedactionBanner {
	if (audit == null) return { status: 'unverified', canDownloadOrExport: false };
	const fields = ['true_burn', 'faux_redaction_count', 'recoverable_text_count'];
	const ownData = typeof audit === 'object' && !Array.isArray(audit) && fields.every(key => {
		const field = Object.getOwnPropertyDescriptor(audit, key);
		return field !== undefined && Object.hasOwn(field, 'value');
	});
	if (ownData && audit.true_burn === true && audit.faux_redaction_count === 0
		&& audit.recoverable_text_count === 0) {
		return { status: 'verified', canDownloadOrExport: true };
	}
	return { status: 'rejected', canDownloadOrExport: false };
}

/** Qualification UI only. The server still enforces permission and copy identity. */
export function viewportModel(props: ViewportProps = {}): ViewportState {
	if (props.enabled !== true) return { status: 'disabled' };
	const { wasmPath, integrity, tile } = props;
	if (typeof wasmPath !== 'string' || !WASM_PATH.test(wasmPath)
		|| typeof integrity !== 'string' || !SHA256_SRI.test(integrity) || !tile) {
		return { status: 'invalid' };
	}
	const { width, height } = tile;
	if (!validDimension(width) || !validDimension(height)) return { status: 'invalid' };
	const { textLayer = [] } = props;
	const layer = boundedTextLayer(textLayer, { width, height });
	if (!layer) return { status: 'invalid' };
	return { status: 'ready', tile: { width, height }, textLayer: layer, banner: redactionBanner(props.redaction) };
}
