export interface PdfPageRef {
	readonly id: string;
	/** Zero-based position in the original document, independent of rail order. */
	readonly sourceIndex: number;
	readonly rotationDeg: 0 | 90 | 180 | 270;
	readonly deleted: boolean;
}

export type PdfPages = readonly PdfPageRef[];

export interface PdfHistory {
	readonly past: readonly PdfPages[];
	readonly present: PdfPages;
	readonly future: readonly PdfPages[];
}

export type PageCommand = 'moveEarlier' | 'moveLater' | 'rotate' | 'toggleDelete';
export type PdfCommand = PageCommand | 'undo' | 'redo';

export type RedactionStatus =
	| 'none'
	| 'pending_true_burn'
	| 'verified_zero_text'
	| 'rejected_faux_overlay';

/** Evidence about the proposed copy only. A visual cover can never qualify. */
export interface RedactionEvidence {
	readonly method: 'overlay' | 'true_burn';
	readonly audit?: {
		readonly passed: boolean;
		readonly fauxRedactionCount: number;
		readonly recoverableTextCount: number;
	};
}
