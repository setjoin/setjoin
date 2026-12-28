import { replyIssue, validateUtcWindow } from '$lib/mail/oofSchedule';
import type { ExchangeOofSettings } from '../ExchangeOofSchedulePanel.svelte';

export const senders = ['Internal', 'KnownExternal', 'UnknownExternal'] as const;
export type Sender = typeof senders[number];

export interface Sample {
	sender: Sender;
	receivedUtc: string;
	/** Simulate a prior reply to this sender from this mailbox in this window. */
	alreadyReplied: boolean;
}

type WindowIssue = 'notScheduled' | 'invalidStart' | 'invalidEnd' | 'outOfOrder';

export type Preview =
	| { kind: 'internal' | 'external'; body: string }
	| { kind: WindowIssue | 'unavailable' | 'invalidTime' | 'beforeStart' | 'ended' | 'outsideAudience'
		| 'internalRequired' | 'externalRequired' | 'sameReply' | 'tooLong' | 'alreadyReplied' };

export function scheduleWindow(settings: Readonly<ExchangeOofSettings>):
	| { kind: WindowIssue }
	| { kind: 'scheduled'; start: string; end: string } {
	if (settings.state !== 'Scheduled') return { kind: 'notScheduled' };
	const { startUtc: start, endUtc: end } = settings;
	const bounds = validateUtcWindow(start, end);
	if (start === null || bounds.invalidStart) return { kind: 'invalidStart' };
	if (end === null || bounds.invalidEnd) return { kind: 'invalidEnd' };
	if (bounds.outOfOrder) return { kind: 'outOfOrder' };
	return { kind: 'scheduled', start, end };
}

const maxReplyBytes = 64 * 1024;
const encoder = new TextEncoder();

function tooLong(body: string) {
	return body.length > maxReplyBytes || encoder.encode(body).length > maxReplyBytes;
}

/** Simulate one ordinary incoming message. Sender classification and history are supplied,
 * never inferred from message headers. Suppressions carry no message text. */
export function previewReply(settings: Readonly<ExchangeOofSettings> | null, sample: Readonly<Sample>): Preview {
	if (!settings) return { kind: 'unavailable' };
	const bounds = scheduleWindow(settings);
	if (bounds.kind !== 'scheduled') return bounds;

	// The shared validator compares strict UTC instants at nanosecond precision.
	// received < start is too early, and received < end is required.
	const beforeStart = validateUtcWindow(sample.receivedUtc, bounds.start);
	if (beforeStart.invalidStart) return { kind: 'invalidTime' };
	if (beforeStart.valid) return { kind: 'beforeStart' };
	if (!validateUtcWindow(sample.receivedUtc, bounds.end).valid) return { kind: 'ended' };

	const { sender, alreadyReplied } = sample;
	const { internalReply, externalReply, externalAudience } = settings;
	const internal = sender === 'Internal';
	const externalAllowed = (sender === 'KnownExternal' && externalAudience === 'Known')
		|| ((sender === 'KnownExternal' || sender === 'UnknownExternal') && externalAudience === 'All');
	if (!internal && !externalAllowed) return { kind: 'outsideAudience' };

	if (typeof internalReply !== 'string') return { kind: 'internalRequired' };
	if (tooLong(internalReply)) return { kind: 'tooLong' };
	if (replyIssue(internalReply)) return { kind: 'internalRequired' };
	if (!internal) {
		if (typeof externalReply !== 'string') return { kind: 'externalRequired' };
		if (tooLong(externalReply)) return { kind: 'tooLong' };
		const issue = replyIssue(externalReply, internalReply);
		if (issue === 'required') return { kind: 'externalRequired' };
		if (issue === 'duplicate') return { kind: 'sameReply' };
	}
	if (alreadyReplied) return { kind: 'alreadyReplied' };
	return internal ? { kind: 'internal', body: internalReply } : { kind: 'external', body: externalReply };
}
