import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { tick } from 'svelte';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import * as api from '$lib/chat/api';
import { chatStore, pendingKey } from '$lib/chat/store.svelte';
import * as drive from '$lib/drive/api';
import * as upload from '$lib/drive/upload';
import Composer from './Composer.svelte';
import MessageRow from './MessageRow.svelte';

const thread = { channelId: 1, parentId: 9 };
const key = pendingKey(thread.channelId, thread.parentId);
const pending = () => chatStore.pendingAttachments[key] ?? [];
const input = () => screen.getByTestId('composer-input') as HTMLTextAreaElement;
const send = () => screen.getByRole('button', { name: 'Send' });
const pdf = () => new File(['report'], 'report.pdf', { type: 'application/pdf' });
const mediaDevices = Object.getOwnPropertyDescriptor(navigator, 'mediaDevices');

beforeEach(() => {
	chatStore.reset();
	chatStore.activeChannelId = thread.channelId;
	vi.spyOn(api, 'listScheduled').mockResolvedValue([]);
	vi.spyOn(api, 'listConversations');
	vi.spyOn(api, 'sendTyping').mockResolvedValue(undefined);
	vi.spyOn(api, 'ensureSpace').mockResolvedValue({ spaceId: 5 });
	let seq = 0;
	vi.spyOn(api, 'sendMessage').mockImplementation(async () => {
		seq++;
		return { messageId: 100 + seq, seq };
	});
	vi.spyOn(upload, 'splitManifest').mockImplementation(async (file, progress) => {
		const sha256 = (file.type.startsWith('audio/') ? 'a' : 'b').repeat(64);
		progress?.(file.size);
		return { contentSha256: sha256, size: file.size, chunks: [{ sha256, size: file.size }] };
	});
	vi.spyOn(drive, 'headChunk').mockResolvedValue(true);
	vi.spyOn(drive, 'putChunk').mockResolvedValue(undefined);
	Object.defineProperty(navigator, 'mediaDevices', {
		configurable: true,
		value: { getUserMedia: async () => ({ getTracks: () => [{ stop: vi.fn() }] }) },
	});
	vi.stubGlobal('MediaRecorder', class {
		static isTypeSupported = () => true;
		ondataavailable?: (e: { data: Blob }) => void;
		onstop?: () => void;
		start(): void { /* The synthetic recording is ready on stop. */ }
		stop(): void {
			this.ondataavailable?.({ data: new Blob(['clip']) });
			this.onstop?.();
		}
	});
});

afterEach(() => {
	chatStore.reset();
	vi.restoreAllMocks();
	vi.unstubAllGlobals();
	if (mediaDevices) Object.defineProperty(navigator, 'mediaDevices', mediaDevices);
	else Reflect.deleteProperty(navigator, 'mediaDevices');
});

async function record(durationMs = 500): Promise<void> {
	vi.useFakeTimers();
	try {
		await fireEvent.click(screen.getByLabelText('Record voice message'));
		await vi.advanceTimersByTimeAsync(durationMs);
		await fireEvent.click(screen.getByLabelText('Stop recording'));
	} finally {
		vi.useRealTimers();
	}
}

async function attach(file: File): Promise<void> {
	const picker = screen.getByTestId('composer-file-input');
	Object.defineProperty(picker, 'files', { value: [file], configurable: true });
	await fireEvent.change(picker);
}

async function refreshAttachments(enabled: boolean): Promise<void> {
	vi.mocked(api.listConversations).mockResolvedValue({
		conversations: [{
			channelId: 1, kind: 'channel', name: 'Planning', topic: null, changeSeq: 1,
			lastReadSeq: 1, unreadCount: 0, hasMention: false, hasExternalMembers: false,
			lastMessagePreview: null, memberIds: [],
		}],
		attachmentsEnabled: enabled,
	});
	await chatStore.loadConversations();
	await tick();
}

async function expectReceipt(seq: number): Promise<void> {
	await waitFor(() => expect(chatStore.messagesByChannel[1]?.[seq - 1]).toMatchObject({
		messageId: 100 + seq, seq, status: 'sent', parentMessageId: 9,
	}));
}

it.each(['voice first', 'PDF first'])('sends just the recording after a remount and keeps the PDF with the draft (%s)', async (order) => {
	const view = render(Composer, thread);
	if (order === 'PDF first') await attach(pdf());
	await record();
	await waitFor(() => expect(pending().some((p) => p.file.type.startsWith('audio/') && p.status === 'ready')).toBe(true));
	view.unmount();
	render(Composer, thread);
	if (order === 'voice first') await attach(pdf());
	await waitFor(() => expect(pending().map((p) => p.status)).toEqual(['ready', 'ready']));
	const clip = pending().find((p) => p.file.type.startsWith('audio/'))!;
	const report = pending().find((p) => p.name === 'report.pdf')!;
	await fireEvent.input(input(), { target: { value: 'Draft with report' } });
	await fireEvent.click(send());
	await expectReceipt(1);

	expect(api.sendMessage).toHaveBeenCalledExactlyOnceWith(
		1, '', 9, [], null, [expect.objectContaining({ name: clip.name, contentType: clip.contentType })],
		'voice', { durationMs: 500 },
	);
	expect(pending().map((p) => p.clientId)).toEqual([report.clientId]);
	expect(input().value).toBe('Draft with report');
	expect(screen.getByText(report.name)).toBeTruthy();
	await fireEvent.keyDown(input(), { key: 'Enter' });
	await expectReceipt(2);
	expect(api.sendMessage).toHaveBeenNthCalledWith(
		2, 1, 'Draft with report', 9, [], null, [expect.objectContaining({ name: report.name })], undefined, undefined,
	);
	expect(api.sendMessage).toHaveBeenCalledTimes(2);
	expect(pending()).toEqual([]);
	expect(input().value).toBe('');
});

it('keeps both recordings and a picked audio file distinct through chip retry, remount and message retry', async () => {
	const view = render(Composer, thread);
	vi.mocked(drive.headChunk).mockRejectedValueOnce(new Error('Upload failed'));
	await record(1250);
	await waitFor(() => expect(pending()[0]?.status).toBe('failed'));
	await attach(new File(['song'], 'voice-picked.webm', { type: 'audio/webm' }));
	await record(2500);
	await waitFor(() => expect(pending().map((p) => p.status)).toEqual(['failed', 'ready', 'ready']));
	const [first, picked, second] = pending();
	const ids = () => pending().map((p) => p.clientId);
	expect(first.voiceDurationMs).toBe(1250);
	expect(second.voiceDurationMs).toBe(2500);
	expect(picked.voiceDurationMs).toBeUndefined();
	view.unmount();
	render(Composer, thread);
	await fireEvent.click(screen.getByLabelText(`Retry ${first.name}`));
	await waitFor(() => expect(pending().every((p) => p.status === 'ready')).toBe(true));
	expect(ids()).toEqual([first.clientId, picked.clientId, second.clientId]);

	await fireEvent.input(input(), { target: { value: 'For the file' } });
	vi.mocked(api.sendMessage).mockRejectedValueOnce(new Error('No receipt'));
	await fireEvent.click(send());
	await waitFor(() => expect(chatStore.messagesByChannel[1]?.[0]?.status).toBe('failed'));
	const failed = chatStore.messagesByChannel[1][0];
	expect(failed).toMatchObject({
		msgType: 'voice', payload: { durationMs: 1250 }, pendingAttachmentPayload: [{ name: first.name }],
	});
	expect(ids()).toEqual([picked.clientId, second.clientId]);
	expect(input().value).toBe('For the file');
	await chatStore.retry(failed.clientId!);
	await expectReceipt(1);
	expect(chatStore.messagesByChannel[1]).toHaveLength(1);
	expect(chatStore.messagesByChannel[1][0]).not.toHaveProperty('clientId');
	expect(vi.mocked(api.sendMessage).mock.calls[1]).toEqual(vi.mocked(api.sendMessage).mock.calls[0]);
	expect(drive.headChunk).toHaveBeenCalledTimes(4);
	expect(ids()).toEqual([picked.clientId, second.clientId]);

	await fireEvent.click(send());
	await expectReceipt(2);
	expect(api.sendMessage).toHaveBeenNthCalledWith(
		3, 1, '', 9, [], null, [expect.objectContaining({ name: second.name })], 'voice', { durationMs: 2500 },
	);
	expect(ids()).toEqual([picked.clientId]);
	expect(input().value).toBe('For the file');
	await fireEvent.keyDown(input(), { key: 'Enter' });
	await expectReceipt(3);
	expect(api.sendMessage).toHaveBeenNthCalledWith(
		4, 1, 'For the file', 9, [], null, [expect.objectContaining({ name: picked.name })], undefined, undefined,
	);
	expect(pending()).toEqual([]);
});

it('blocks a queued recording and upload retry after the channel becomes a federated room', async () => {
	const view = render(Composer, thread);
	await queueClip('clip.webm', 500);
	vi.mocked(drive.headChunk).mockRejectedValueOnce(new Error('Upload failed'));
	await attach(pdf());
	await screen.findByLabelText('Retry report.pdf');
	await fireEvent.input(input(), { target: { value: 'Draft' } });
	await view.rerender({ noAttachments: true });
	expect(screen.queryByLabelText('Retry report.pdf')).toBeNull();
	expect(send()).toBeDisabled();
	await fireEvent.keyDown(input(), { key: 'Enter' });
	expect(api.sendMessage).not.toHaveBeenCalled();
	expect(input()).toHaveValue('Draft');
	await fireEvent.click(screen.getByLabelText('Remove clip.webm'));
	await fireEvent.click(screen.getByLabelText('Remove report.pdf'));
	await fireEvent.click(send());
	await expectReceipt(1);
	expect(api.sendMessage).toHaveBeenCalledExactlyOnceWith(1, 'Draft', 9, [], null, [], undefined, undefined);
});

it('allows one text-only send after Drive turns off with a failed recording and a ready PDF', async () => {
	vi.mocked(drive.headChunk).mockRejectedValueOnce(new Error('Upload failed'));
	const view = render(Composer, thread);
	await record();
	await waitFor(() => expect(pending()[0]?.status).toBe('failed'));
	await attach(pdf());
	await waitFor(() => expect(pending()[1]?.status).toBe('ready'));
	const [clip, report] = pending();
	expect(send()).toBeDisabled();
	await refreshAttachments(false);
	view.unmount();
	render(Composer, thread);
	expect(screen.queryByLabelText(`Retry ${clip.name}`)).toBeNull();
	expect(screen.getByLabelText(`Remove ${clip.name}`)).toBeEnabled();
	expect(screen.queryByLabelText('Attach files')).toBeNull();
	await fireEvent.keyDown(input(), { key: 'Enter' });
	expect(api.sendMessage).not.toHaveBeenCalled();
	await fireEvent.input(input(), { target: { value: 'Text only' } });
	await fireEvent.keyDown(input(), { key: 'Enter' });
	await expectReceipt(1);
	expect(api.sendMessage).toHaveBeenCalledExactlyOnceWith(1, 'Text only', 9, [], null, [], undefined, undefined);
	expect(pending().map((p) => p.clientId)).toEqual([clip.clientId, report.clientId]);
	await refreshAttachments(true);
	await fireEvent.click(screen.getByLabelText(`Retry ${clip.name}`));
	await waitFor(() => expect(pending().map((p) => p.status)).toEqual(['ready', 'ready']));
	expect(pending().map((p) => p.clientId)).toEqual([clip.clientId, report.clientId]);
	expect(api.sendMessage).toHaveBeenCalledTimes(1);
});

it('keeps a pending ordinary upload removable and sends the draft without waiting when Drive is disabled', async () => {
	const release = holdNextChunk();
	render(Composer, thread);
	const [task] = chatStore.addAttachments(1, 9, [pdf()]);
	try {
		await waitFor(() => expect(pending()[0]?.status).toBe('uploading'));
		await fireEvent.input(input(), { target: { value: 'Independent draft' } });
		await refreshAttachments(false);
		expect(screen.queryByRole('progressbar')).toBeNull();
		await fireEvent.click(send());
		await expectReceipt(1);
		expect(api.sendMessage).toHaveBeenCalledExactlyOnceWith(1, 'Independent draft', 9, [], null, [], undefined, undefined);
		await fireEvent.click(screen.getByLabelText('Remove report.pdf'));
	} finally {
		release();
		await task;
	}
	expect(pending()).toEqual([]);
	expect(api.sendMessage).toHaveBeenCalledTimes(1);
});

it('does not consume the next draft while awaiting a voice receipt', async () => {
	await queueClip('clip.webm', 1250);
	await Promise.all(chatStore.addAttachments(1, 9, [pdf()]));
	const reportId = pending()[1].clientId;
	let finish!: (receipt: { messageId: number; seq: number }) => void;
	vi.mocked(api.sendMessage).mockReturnValueOnce(new Promise((resolve) => { finish = resolve; }));
	render(Composer, thread);
	await fireEvent.input(input(), { target: { value: 'Next draft' } });
	try {
		await fireEvent.click(send());
		expect(send()).toBeDisabled();
		await fireEvent.keyDown(input(), { key: 'Enter' });
		expect(api.sendMessage).toHaveBeenCalledTimes(1);
		expect(pending().map((p) => p.clientId)).toEqual([reportId]);
		expect(input().value).toBe('Next draft');
	} finally {
		finish({ messageId: 101, seq: 1 });
	}
	await expectReceipt(1);
	await waitFor(() => expect(send()).toBeEnabled());
	expect(pending().map((p) => p.clientId)).toEqual([reportId]);
});

it('keeps an ordinary rejected submit on its own retryable timeline row', async () => {
	render(Composer, thread);
	await attach(pdf());
	await waitFor(() => expect(pending()[0]?.status).toBe('ready'));
	vi.mocked(api.sendMessage).mockRejectedValueOnce(new Error('No receipt'));
	await fireEvent.input(input(), { target: { value: 'Report attached' } });
	await fireEvent.keyDown(input(), { key: 'Enter' });
	await waitFor(() => expect(chatStore.messagesByChannel[1]?.[0]?.status).toBe('failed'));
	const failed = chatStore.messagesByChannel[1][0];
	expect(failed).toMatchObject({
		msgType: 'text', body: 'Report attached', pendingAttachmentPayload: [{ name: 'report.pdf' }],
	});
	expect(pending()).toEqual([]);
	const row = render(MessageRow, {
		channelId: 1, message: failed, isMine: true, canModerate: false, showHeader: true, authorName: 'Me',
	});
	const retry = screen.getByLabelText('Retry');
	await refreshAttachments(false);
	expect(retry).toBeDisabled();
	await refreshAttachments(true);
	await row.rerender({ isFederatedRoom: true });
	expect(retry).toBeDisabled();
	await fireEvent.click(retry);
	expect(api.sendMessage).toHaveBeenCalledTimes(1);
	await row.rerender({ isFederatedRoom: false });
	expect(retry).toBeEnabled();
	await fireEvent.click(retry);
	await expectReceipt(1);
	expect(vi.mocked(api.sendMessage).mock.calls[1]).toEqual(vi.mocked(api.sendMessage).mock.calls[0]);
	expect(drive.headChunk).toHaveBeenCalledTimes(1);
});

function holdNextChunk(): () => void {
	let release!: (present: boolean) => void;
	vi.mocked(drive.headChunk).mockReturnValueOnce(new Promise<boolean>((resolve) => { release = resolve; }));
	return () => release(true);
}

function queueClip(name: string, durationMs: number): Promise<void> {
	const file = new File([name], name, { type: 'audio/webm' });
	return chatStore.addAttachments(1, 9, [file], { durationMs })[0];
}

it.each(['remove', 'replace', 'reset', 'revoke', 'disable', 'disable and restore'])(
	'cancels a suspended voice submit without substituting or losing another file on %s',
	async (change) => {
		await Promise.all(chatStore.addAttachments(1, 9, [pdf()]));
		const reportId = pending()[0].clientId;
		const release = holdNextChunk();
		const uploadTask = queueClip('first.webm', 1250);
		const clipId = pending()[1].clientId;
		const submit = chatStore.sendVoice(1250, 9, clipId);
		const survivors: string[] = [];
		try {
			await waitFor(() => expect(pending()[1]?.status).toBe('uploading'));
			if (change === 'reset') chatStore.reset();
			else if (change === 'revoke') chatStore.revokeChannelScope(1);
			else {
				survivors.push(reportId);
				if (change === 'remove' || change === 'replace') chatStore.removeAttachment(1, 9, clipId);
				else {
					survivors.push(clipId);
					await refreshAttachments(false);
					if (change === 'disable and restore') await refreshAttachments(true);
				}
			}
			if (change === 'replace' || change === 'reset' || change === 'revoke') {
				chatStore.activeChannelId = 1;
				await queueClip('first.webm', 1250);
				const replacement = pending().at(-1)!;
				expect(replacement.clientId).not.toBe(clipId);
				survivors.push(replacement.clientId);
			}
		} finally {
			release();
			await Promise.all([uploadTask, submit]);
		}

		expect(api.sendMessage).not.toHaveBeenCalled();
		expect(chatStore.messagesByChannel[1]).toBeUndefined();
		expect(pending().map((p) => p.clientId)).toEqual(survivors);
		expect(pending().every((p) => p.status === 'ready')).toBe(true);
	},
);

it.each(['voice', 'ordinary'])('consumes the initial %s selection only once when more files arrive', async (kind) => {
	const release = holdNextChunk();
	const uploadTask = kind === 'voice' ? queueClip('first.webm', 1250) : chatStore.addAttachments(1, 9, [pdf()])[0];
	const first = pending()[0];
	const submit = () => kind === 'voice' ? chatStore.sendVoice(1250, 9, first.clientId) : chatStore.send('', 9);
	const attempts = [submit(), submit()];
	let later: string[] = [];
	try {
		await waitFor(() => expect(pending()[0]?.status).toBe('uploading'));
		await queueClip('second.webm', 2500);
		await Promise.all(chatStore.addAttachments(1, 9, [new File(['other'], 'other.txt')]));
		later = pending().slice(1).map((p) => p.clientId);
		expect(later).toHaveLength(2);
	} finally {
		release();
		await Promise.all([uploadTask, ...attempts]);
	}
	await expectReceipt(1);
	expect(api.sendMessage).toHaveBeenCalledTimes(1);
	expect(vi.mocked(api.sendMessage).mock.calls[0][5]).toMatchObject([{ name: first.name }]);
	expect(pending().map((p) => p.clientId)).toEqual(later);
});

it('skips empty sends and promotes text synchronously without collecting unavailable chips', async () => {
	await queueClip('clip.webm', 500);
	await chatStore.send('', 9);
	await Promise.all(chatStore.addAttachments(1, 9, [pdf()]));
	const ids = pending().map((p) => p.clientId);
	await refreshAttachments(false);
	await chatStore.send('   ', 9);
	await chatStore.sendVoice(500, 9, ids[0]);
	expect(api.sendMessage).not.toHaveBeenCalled();

	const submit = chatStore.send('Text now', 9);
	expect(chatStore.messagesByChannel[1][0]).toMatchObject({ status: 'sending', pendingAttachmentPayload: [] });
	expect(api.sendMessage).toHaveBeenCalledExactlyOnceWith(1, 'Text now', 9, [], null, [], undefined, undefined);
	await submit;
	expect(pending().map((p) => p.clientId)).toEqual(ids);
});
