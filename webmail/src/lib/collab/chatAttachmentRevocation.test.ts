import { describe, expect, it } from 'vitest';
import {
	canDownloadIndependentFile,
	evaluateChatAttachmentAccess,
	type ChatAttachmentHandle,
	type ChatAttachmentSnapshot,
} from './chatAttachmentRevocation';

const member = Object.freeze({
	tenantId: 1, userId: 2, channelId: 3, boundSpaceId: 4, membershipEpoch: 5, firstVisibleSeq: 10,
});
const share = Object.freeze({
	tenantId: 1, channelId: 3, spaceId: 4, messageId: 6, messageVersion: 1,
	attachmentId: 7, fileNodeId: 8, versionId: 9,
});
const original = Object.freeze({ ...share, sentSeq: 20, deleted: false });
const current: ChatAttachmentSnapshot = Object.freeze({
	fileScopeApproved: true, member, original, messageReadable: true, fileDownloadGranted: true,
});
const handle: ChatAttachmentHandle = Object.freeze({
	...share, source: 'chat', userId: 2, membershipEpoch: 5,
});

function expectDenied(snapshot: ChatAttachmentSnapshot | null, candidate: ChatAttachmentHandle = handle) {
	const result = evaluateChatAttachmentAccess(snapshot, candidate);
	expect(result).toStrictEqual({
		downloadAllowed: false, searchVisible: false, cacheAction: 'invalidate', plaintextRecallClaimed: false,
	});
	expect(Object.isFrozen(result)).toBe(true);
}

describe('G13 chat attachment access', () => {
	it('keeps readable message text outside the separately approved file scope', () => {
		expectDenied({ member, original, messageReadable: true, fileDownloadGranted: true });
		expectDenied({ ...current, fileScopeApproved: false });
		expectDenied({ ...current, fileDownloadGranted: false });
		expectDenied({ ...current, messageReadable: false });
	});

	it('allows the pinned version in approved retained history and immediately drops all paths on removal', () => {
		const result = evaluateChatAttachmentAccess(current, handle);
		expect(result).toStrictEqual({
			downloadAllowed: true, searchVisible: true, cacheAction: 'retain', plaintextRecallClaimed: false,
		});
		expect(Object.isFrozen(result)).toBe(true);
		expectDenied({ ...current, member: null });
		expectDenied(null); // Offline reuse cannot fall back to the earlier decision.
	});

	it('rejects old handles and pre-rejoin shares even if a fresh handle or a later edit is available', () => {
		const rejoined = { ...current, member: { ...member, membershipEpoch: 6, firstVisibleSeq: 21 } };
		const refreshed = { ...handle, membershipEpoch: 6 };
		expectDenied(rejoined);
		expectDenied(rejoined, refreshed);
		expectDenied(
			{ ...rejoined, original: { ...original, messageVersion: 2 } },
			{ ...refreshed, messageVersion: 2 },
		);

		const newShare = { ...share, messageId: 11, attachmentId: 12 };
		const atFloor = { ...rejoined, original: { ...newShare, sentSeq: 21, deleted: false } };
		expectDenied(atFloor, { ...handle, ...newShare });
		expect(evaluateChatAttachmentAccess(atFloor, { ...refreshed, ...newShare }).downloadAllowed).toBe(true);
	});

	it('rejects deleted or missing originals, wrong bindings and invalid history evidence', () => {
		expectDenied({ ...current, original: null });
		expectDenied({ ...current, original: { ...original, deleted: true } });
		expectDenied({ ...current, member: { ...member, tenantId: 99 } });
		expectDenied({ ...current, member: { ...member, channelId: 99 } });
		expectDenied({ ...current, member: { ...member, boundSpaceId: 99 } });
		expectDenied({ ...current, member: { ...member, firstVisibleSeq: 0 } });
		expectDenied({ ...current, original: { ...original, sentSeq: Number.NaN } });
	});

	it('checks every handle binding, including the original message revision and file version', () => {
		for (const key of [
			'tenantId', 'userId', 'channelId', 'spaceId', 'membershipEpoch',
			'messageId', 'messageVersion', 'attachmentId', 'fileNodeId', 'versionId',
		] as const) {
			expectDenied(current, { ...handle, [key]: 99 });
		}
		const invalid = { versionId: Number.MAX_SAFE_INTEGER + 1 };
		expectDenied({ ...current, original: { ...original, ...invalid } }, { ...handle, ...invalid });
	});

	it('never treats external links or direct file rights as chat handles', () => {
		expectDenied(current, { ...handle, source: 'external-link' });
		expectDenied(current, { ...handle, source: 'independent-file' });
	});

	it('preserves only the independently granted ordinary file when chat membership ends', () => {
		const file = { tenantId: 1, userId: 2, spaceId: 30, fileNodeId: 31, versionId: 32 };
		const grant = { ...file, spaceKind: 'ordinary' } as const;
		expectDenied({ ...current, member: null });
		expect(canDownloadIndependentFile(file, grant)).toBe(true);
		expect(canDownloadIndependentFile(handle, grant)).toBe(false);
		expect(canDownloadIndependentFile(handle, { ...handle, spaceKind: 'chat' })).toBe(false);
		for (const key of ['tenantId', 'userId', 'spaceId', 'fileNodeId', 'versionId'] as const) {
			expect(canDownloadIndependentFile({ ...file, [key]: 99 }, grant)).toBe(false);
		}
		expect(canDownloadIndependentFile(file, null)).toBe(false);
		expect(evaluateChatAttachmentAccess(current, handle).downloadAllowed).toBe(true);
	});
});
