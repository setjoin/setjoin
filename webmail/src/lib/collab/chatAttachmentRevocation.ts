// G13 Stage 0. Synthetic decisions only. No handle or prior decision confers authority.
type FileVersion = Readonly<{
	tenantId: number;
	spaceId: number;
	fileNodeId: number;
	versionId: number;
}>;

type Attachment = FileVersion & Readonly<{
	channelId: number;
	messageId: number;
	messageVersion: number;
	attachmentId: number;
}>;

/** A download request, search hit or cached reference to recheck against current facts. */
export type ChatAttachmentHandle = Attachment & Readonly<{
	source: 'chat' | 'external-link' | 'independent-file';
	userId: number;
	membershipEpoch: number;
}>;

/** Trusted synthetic facts for one actor and one original share, refreshed on each use. */
export type ChatAttachmentSnapshot = Readonly<{
	fileScopeApproved?: boolean;
	member: Readonly<{
		tenantId: number;
		userId: number;
		channelId: number;
		boundSpaceId: number;
		membershipEpoch: number;
		/** Inclusive history floor. On re-entry this starts at the new admission. */
		firstVisibleSeq: number;
	}> | null;
	original: (Attachment & Readonly<{
		/** Immutable send sequence, independent of later edits and search indexing. */
		sentSeq: number;
		deleted: boolean;
	}>) | null;
	messageReadable: boolean;
	fileDownloadGranted: boolean;
}>;

const denied = Object.freeze({
	downloadAllowed: false,
	searchVisible: false,
	cacheAction: 'invalidate',
	plaintextRecallClaimed: false,
} as const);

const allowed = Object.freeze({
	downloadAllowed: true,
	searchVisible: true,
	cacheAction: 'retain',
	plaintextRecallClaimed: false,
} as const);

function positive(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

function sameFileVersion(left: FileVersion, right: FileVersion): boolean {
	return positive(left.tenantId) && left.tenantId === right.tenantId
		&& positive(left.spaceId) && left.spaceId === right.spaceId
		&& positive(left.fileNodeId) && left.fileNodeId === right.fileNodeId
		&& positive(left.versionId) && left.versionId === right.versionId;
}

/** Search and cache reuse require the same current proof as a fresh download. */
export function evaluateChatAttachmentAccess(
	current: ChatAttachmentSnapshot | null,
	handle: ChatAttachmentHandle,
): typeof allowed | typeof denied {
	if (current?.fileScopeApproved !== true || handle.source !== 'chat') return denied;

	const { member, original } = current;
	if (!member || !original || original.deleted !== false
		|| current.messageReadable !== true || current.fileDownloadGranted !== true) return denied;

	if (!positive(member.userId) || member.userId !== handle.userId
		|| !positive(member.membershipEpoch) || member.membershipEpoch !== handle.membershipEpoch
		|| member.tenantId !== original.tenantId || member.boundSpaceId !== original.spaceId
		|| !positive(member.channelId) || member.channelId !== original.channelId
		|| !positive(member.firstVisibleSeq) || !positive(original.sentSeq)
		|| original.sentSeq < member.firstVisibleSeq) return denied;

	if (handle.channelId !== original.channelId || !sameFileVersion(handle, original)
		|| !positive(handle.messageId) || handle.messageId !== original.messageId
		|| !positive(handle.messageVersion) || handle.messageVersion !== original.messageVersion
		|| !positive(handle.attachmentId) || handle.attachmentId !== original.attachmentId) return denied;

	return allowed;
}

type FileRequest = FileVersion & Readonly<{ userId: number }>;

/** A separate, current ordinary-space grant can only authorize its own file request. */
export function canDownloadIndependentFile(
	request: FileRequest,
	currentGrant: (FileRequest & Readonly<{ spaceKind: 'ordinary' | 'chat' | 'meeting' }>) | null,
): boolean {
	return currentGrant?.spaceKind === 'ordinary'
		&& positive(request.userId) && request.userId === currentGrant.userId
		&& sameFileVersion(request, currentGrant);
}
