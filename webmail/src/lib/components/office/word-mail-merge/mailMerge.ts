import type { MergeBatch } from '../DocxMailMergeWizard.svelte';

/** B10 generation and the batch queue both stop at 1,000 rows. */
export const RECIPIENT_CAP = 1_000;

export interface MergePosition {
	readonly sha256: string;
	/** Host revision, advanced on every decision, delivery transition and progress update. */
	readonly revision: number;
	/** Zero-based index of the next recipient in the approved order. */
	readonly cursor: number;
}

export type MergeSnapshot = MergePosition &
	Pick<MergeBatch, 'sender' | 'policy' | 'reviewer' | 'approval' | 'delivery'> & {
		readonly recipientCount: number;
		/** Position recorded by the host when the pause took effect. */
		readonly checkpoint?: MergePosition;
	};

export interface MergeControls {
	readonly draftOnly: boolean;
	readonly reviewed: boolean;
	readonly readOnly?: boolean;
	/** Last observed progress, independent of the checkpoint supplied with this snapshot. */
	readonly latest?: MergePosition;
}

export type MergeAction = 'drafts' | 'confirm' | 'delivery' | 'pause' | 'resume';
export type StageRequest = MergePosition & {
	readonly recipientCount: number;
	readonly action: MergeAction;
};

export type MergeIssue =
	| 'readOnly' | 'invalidCount' | 'overCap' | 'invalidSnapshot' | 'invalidPolicy'
	| 'waiting' | 'approvalBlocked' | 'deliveryBlocked' | 'stalePosition'
	| 'complete' | 'draftOnly' | 'review';

type Decision =
	| { ok: true; request: StageRequest }
	| { ok: false; reason: MergeIssue };

function block(reason: MergeIssue): Decision {
	return { ok: false, reason };
}

/** Match the wizard's ASCII mailbox rules without normalizing the approved sender. */
function validSender(value: string): boolean {
	const [local, domain, extra] = value.split('@');
	if (!local || !domain || extra !== undefined || value.length > 254 || local.length > 64) return false;
	if (local.startsWith('.') || local.endsWith('.') || local.includes('..')) return false;
	if (/[^a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]/.test(local)) return false;
	const labels = domain.split('.');
	return labels.length > 1 && /^[a-zA-Z]{2,}$/.test(labels.at(-1) ?? '') &&
		labels.every(label => label.length > 0 && label.length <= 63 &&
			!label.startsWith('-') && !label.endsWith('-') && !/[^a-zA-Z0-9-]/.test(label));
}

/** Only describes a local staging intent. The host must recheck the position and grants. */
export function validateMailMerge(batch: MergeSnapshot, controls: MergeControls): Decision {
	const { sha256, revision, cursor, recipientCount, approval, delivery, checkpoint } = batch;
	if (controls.readOnly) return block('readOnly');
	if (!Number.isSafeInteger(recipientCount) || recipientCount < 1) return block('invalidCount');
	if (recipientCount > RECIPIENT_CAP) return block('overCap');
	if (typeof sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(sha256) || !Number.isSafeInteger(revision) || revision < 1 ||
		typeof batch.sender !== 'string' || !validSender(batch.sender)) return block('invalidSnapshot');
	if (batch.policy !== 'selfConfirm' && !(batch.policy === 'dualReview' &&
		typeof batch.reviewer === 'string' && batch.reviewer.trim())) {
		return block('invalidPolicy');
	}
	if (!Number.isSafeInteger(cursor) || cursor < 0 || cursor > recipientCount ||
		(delivery === 'unconfirmed' && cursor !== 0)) return block('stalePosition');
	const { latest } = controls;
	if (latest?.sha256 === sha256 && (revision < latest.revision || cursor < latest.cursor ||
		(revision === latest.revision && cursor !== latest.cursor))) return block('stalePosition');
	if (approval === 'awaitingReview') return block('waiting');
	if (approval !== 'approved' && approval !== 'awaitingConfirmation') return block('approvalBlocked');

	const stage = (action: MergeAction): Decision => ({
		ok: true, request: { action, sha256, revision, cursor, recipientCount }
	});

	if (delivery === 'unconfirmed') {
		if (controls.draftOnly !== false) return stage('drafts');
		if (controls.reviewed !== true) return block('review');
		return stage(approval === 'approved' ? 'delivery' : 'confirm');
	}

	if (approval !== 'approved' || (delivery !== 'running' && delivery !== 'paused')) {
		return block('deliveryBlocked');
	}
	if (cursor === recipientCount) return block('complete');
	if (delivery === 'running') return stage('pause');
	if (checkpoint?.sha256 !== sha256 || checkpoint.revision !== revision || checkpoint.cursor !== cursor) {
		return block('stalePosition');
	}
	if (controls.draftOnly !== false) return block('draftOnly');
	if (controls.reviewed !== true) return block('review');
	return stage('resume');
}
