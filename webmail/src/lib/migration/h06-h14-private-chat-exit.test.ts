import { assert, expect, it } from 'vitest';
import { channelHistoryImportSilent, type HistoricalMessage } from './channelHistoryImportSilent';
import {
	previewPrivateFederatedChatMigration as preview,
	type PrivateChatMigrationSnapshot,
} from './privateFederatedChatMigration';
import {
	buildExitDrillRetentionManifest as manifest,
	type ExitDrillBatch,
	type ExitDrillReview,
} from './exitDrillRetentionManifest';

it('H06 ignores changed legacy delivery instructions on a retry mixed with a new mention', () => {
	const post: HistoricalMessage = {
		channelId: 3, messageId: 10, seq: 1, originalAuthorId: 7, sentAt: '2026-05-01',
		body: '@team', editedAt: null, deletedAt: null, parentMessageId: null,
		quotedMessageId: null, attachmentIds: [],
	};
	const delivery = { push: true, email: true, mentionIds: [7] };
	const request = {
		sourceId: 'legacy', teamId: 2, channelId: 3, mode: 'restore',
		enabled: true, channelAdminApproved: true, isolatedTarget: true, suppressNotifications: true,
		messages: [{ ...post, ...delivery }],
	} as const;
	const first = channelHistoryImportSilent(request);
	assert(first.status === 'restored');
	const silent = { push: 0, email: 0, mention: 0 };
	expect(first.notifications).toStrictEqual(silent);
	const reply = { ...post, messageId: 11, seq: 2, parentMessageId: 10, body: '@everyone' };
	const delta = {
		...request,
		messages: [{ ...reply, ...delivery }, { ...post, ...delivery, mentionIds: [8] }],
	};
	expect(channelHistoryImportSilent({ ...delta, mode: 'preview' }, first.archive)).toStrictEqual({
		status: 'preview', wouldCreate: 1, duplicates: 1, notifications: silent,
	});
	expect(channelHistoryImportSilent(delta, first.archive)).toStrictEqual({
		status: 'restored', created: 1, duplicates: 1, notifications: silent,
		archive: { ...first.archive, suppressNotifications: true, messages: [post, reply] },
	});
	expect(first.archive.messages).toStrictEqual([post]);
});

const local = {
	organizationId: 1, userId: 7, existingTargetId: 17, currentJoinSeq: 1,
	confirmed: true, authorized: true,
};
const guest = { ...local, organizationId: 2, existingTargetId: 27, currentJoinSeq: 3 };
const chat: PrivateChatMigrationSnapshot = {
	chatId: 42, kind: 'dm', homeOrganizationId: 1, throughSeq: 4,
	privateChatApproved: true, federationApproved: true, participants: [local, guest],
	messages: [
		{
			chatId: 42, messageId: 10, sentSeq: 2, approved: true, readers: [local, guest],
			attachments: [{ attachmentId: 80, approved: true, readers: [guest] }],
		},
		{
			chatId: 42, messageId: 11, sentSeq: 3, approved: true, readers: [local, guest],
			attachments: [{ attachmentId: 81, approved: true, readers: [guest] }],
		},
		{
			chatId: 42, messageId: 12, sentSeq: 4, approved: true, readers: [local], attachments: [],
		},
	],
};
const effects = { targetWrites: 0, shadowMembers: 0, newMessages: 0 };

it('H12 keeps same-numbered users separate across rejoin, message and file permissions', () => {
	expect(preview(chat)).toStrictEqual({
		disposition: 'blocked', reason: 'excluded-records', participants: [], effects,
	});
	expect(preview({ ...chat, sourceReadOnlyApproved: true })).toStrictEqual({
		disposition: 'partial', reason: 'excluded-records', excludedMessages: 0,
		excludedAttachments: 1, effects,
		participants: [
			{
				organizationId: 1, userId: 7, targetId: 17,
				history: [
					{ messageId: 10, attachmentIds: [] },
					{ messageId: 11, attachmentIds: [] },
					{ messageId: 12, attachmentIds: [] },
				],
			},
			{
				organizationId: 2, userId: 7, targetId: 27,
				history: [{ messageId: 11, attachmentIds: [81] }],
			},
		],
	});
});

it('H12 withdraws both histories when federation approval is revoked', () => {
	const revoked = { ...chat, federationApproved: false };
	expect(preview(revoked)).toStrictEqual({
		disposition: 'blocked', reason: 'federation-off', participants: [], effects,
	});
	expect(preview({ ...revoked, sourceReadOnlyApproved: true })).toStrictEqual({
		disposition: 'source-read-only', reason: 'federation-off', participants: [], effects,
	});
});

const day = '2026-05-02';
const retained = {
	objectId: 'chat-42', evidencePath: 'retained/chat-42', approvalRef: 'approval-42',
	readOnly: true, permissionsExpanded: false, ownerId: 'custodian', renewOn: day,
};
const batch: ExitDrillBatch = {
	scope: {
		batchId: 'batch', environmentId: 'isolated', migrationAuthorizationId: 'grant',
		adminId: 'admin', memberId: 'member', sampleId: 'sample', sampleSha256: 'a'.repeat(64),
		referenceBuild: 'before', candidateBuild: 'after', referenceCopyId: 'copy-a',
		candidateCopyId: 'copy-b', stepsRef: 'steps', locale: 'en', region: 'US', configurationRef: 'cfg',
	},
	sourceIds: ['channel-3', 'chat-42'], verifiedExportIds: ['chat-42', 'channel-3'],
	migratedIds: ['channel-3'], unmigrated: [retained], decision: 'request-source-exit',
	drill: {
		stoppedAt: '2026-05-02T09:00:00Z', stopReceipt: 'stop',
		restoredAt: '2026-05-02T09:01:00Z', restoreReceipt: 'restore', maxRollbackSeconds: 60,
		oldDeviceWriteAt: '2026-05-02T09:00:30Z', oldDeviceWriteReceipt: 'late', oldDeviceWrite: 'rejected',
		historicalPermissionsRef: 'access', historicalPermissions: 'preserved',
	},
};

it('H14 cannot carry signed exit reviews past the retained chat renewal date', () => {
	const target = manifest(batch, day).reviewTarget;
	assert(target !== null);
	const review = (reviewerId: string): ExitDrillReview => ({
		reviewerId, target, receiptRef: `signed-${reviewerId}`, conclusion: 'signed',
		referenceRef: 'expected', observedRef: 'observed', difference: 'none',
	});
	const reviews = { admin: review('admin'), member: review('member') };
	expect(manifest(batch, day, reviews)).toMatchObject({
		exitBlockers: [], reviewBlockers: [], syntheticDecision: 'request-source-exit',
		retirementRecommended: false, canRetireSource: false,
	});
	const tomorrow = '2026-05-03';
	expect(manifest(batch, tomorrow, reviews)).toMatchObject({
		unmigrated: [{ objectId: 'chat-42', issues: ['invalid-or-overdue-renewal'] }],
		exitBlockers: ['unsafe-retention'], reviewTarget: null, syntheticDecision: 'pending',
		canRetireSource: false,
	});
	const renewed = { ...batch, unmigrated: [{ ...retained, renewOn: tomorrow }] };
	expect(manifest(renewed, tomorrow, reviews)).toMatchObject({
		exitBlockers: [], reviewBlockers: ['admin-review-required', 'member-review-required'],
		syntheticDecision: 'pending', canRetireSource: false,
	});
});

it('H14 reports export, custody and drill failures together even with reconciled inventory', () => {
	const result = manifest({
		...batch, verifiedExportIds: ['channel-3'],
		unmigrated: [{ ...retained, readOnly: false, permissionsExpanded: true, ownerId: '' }],
		drill: { ...batch.drill, oldDeviceWrite: 'accepted', historicalPermissions: 'expanded' },
	}, day);
	expect(result).toMatchObject({
		accountedFor: true, exportComplete: false, reviewTarget: null, canRetireSource: false,
		unmigrated: [{ issues: ['unapproved-read-only-path', 'unsafe-permissions', 'missing-owner'] }],
		exitBlockers: [
			'incomplete-export', 'unsafe-retention', 'late-write-not-rejected',
			'historical-permissions-unverified',
		],
	});
});
