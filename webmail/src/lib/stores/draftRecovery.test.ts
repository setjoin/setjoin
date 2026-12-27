import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { composeStore } from './compose';
import {
	DRAFT_RECOVERY_STORAGE_KEY,
	DRAFT_RECOVERY_TTL_MS,
	DRAFT_RECOVERY_MAX_BYTES,
	captureDraftSnapshotBeforeRedirect,
	readValidDraftSnapshotForOwner,
	purgeDraftSnapshot,
	purgeDraftSnapshotIfNotOwner,
	updateRemainingDraftSnapshot,
	registerDraftRecoveryAuthContext,
	type DraftRecoveryAuthContext
} from './draftRecovery';

function setAuthCtx(overrides: Partial<DraftRecoveryAuthContext> = {}) {
	registerDraftRecoveryAuthContext(() => ({
		authenticated: true,
		user: { email: 'alice@example.com', isAdmin: false, hasMailbox: true, userId: 10, accountType: 'member' },
		ownerIdentity: 'user:10',
		impersonating: false,
		isGuestSession: false,
		...overrides
	}));
}

describe('draftRecovery store', () => {
	beforeEach(() => {
		sessionStorage.clear();
		composeStore.reset();
		setAuthCtx();
	});

	afterEach(() => {
		vi.restoreAllMocks();
		composeStore.reset();
		sessionStorage.clear();
	});

	it('keeps a refused restriction separate from another editor’s advisory label on recovery', () => {
		const now = Date.parse('2024-06-15');
		composeStore.open({ subject: 'First', sensitivity: 'restricted' });
		composeStore.open({ subject: 'Second', sensitivity: 'private' });
		expect(captureDraftSnapshotBeforeRedirect(now)).toBe(true);
		expect(readValidDraftSnapshotForOwner('user:10', now)?.drafts).toEqual([
			{ subject: 'First', sensitivity: 'restricted' },
			{ subject: 'Second', sensitivity: 'private' },
		]);
	});

	it('keeps the encryption request in owner-fenced recovery', () => {
		const now = Date.parse('2024-06-15');
		composeStore.open({ subject: 'Encrypted', encryptionMode: 'smime' });
		expect(captureDraftSnapshotBeforeRedirect(now)).toBe(true);
		expect(readValidDraftSnapshotForOwner('user:10', now)?.drafts).toEqual([
			{ subject: 'Encrypted', encryptionMode: 'smime' },
		]);
	});

	it('captures non-empty live drafts with identity fence, TTL, blob stripping, and credential/binary exclusion', () => {
		const id = composeStore.open({ subject: 'ignored initial' })!;
		const unreg = composeStore.registerSnapshotReader(id, () => ({
			to: 'bob@example.com',
			cc: 'carol@example.com',
			bcc: '',
			from: 'alice@example.com',
			accountId: '42',
			delegateMode: 'send_on_behalf',
			replyToAddr: 'reply@example.com',
			subject: 'Quarterly plan',
			body: '<p>Draft body</p><img src="blob:https://mail.example/dead-uuid" alt="inline">',
			priority: 'high',
			sensitivity: 'private',
			categories: ['Finance'],
			scheduledAt: '2026-12-10T09:00',
			readReceipt: true,
			useVoting: false,
			voteOptions: ['Approve', 'Reject'],
			voteResponse: 'Approve',
			editingDraftId: 'draft-99'
		}));

		const now = 1_700_000_000_000;
		const saved = captureDraftSnapshotBeforeRedirect(now);
		expect(saved).toBe(true);

		const raw = sessionStorage.getItem(DRAFT_RECOVERY_STORAGE_KEY);
		expect(raw).not.toBeNull();
		const parsed = JSON.parse(raw!);
		expect(parsed.version).toBe(1);
		expect(parsed.ownerIdentity).toBe('user:10');
		expect(parsed.expiresAt).toBe(now + DRAFT_RECOVERY_TTL_MS);
		expect(parsed.drafts).toHaveLength(1);
		expect(readValidDraftSnapshotForOwner('user:10', now)?.drafts[0].delegateMode).toBe('send_on_behalf');
		expect(parsed.drafts[0]).toEqual({
			accountId: '42',
			delegateMode: 'send_on_behalf',
			to: 'bob@example.com',
			cc: 'carol@example.com',
			from: 'alice@example.com',
			replyToAddr: 'reply@example.com',
			subject: 'Quarterly plan',
			body: '<p>Draft body</p>',
			priority: 'high',
			sensitivity: 'private',
			categories: ['Finance'],
			scheduledAt: '2026-12-10T09:00',
			readReceipt: true,
			draftId: 'draft-99'
		});
		// voteOptions omitted because useVoting is false
		expect(parsed.drafts[0].voteOptions).toBeUndefined();
		// No sensitive auth/credential/binary fields
		expect(raw).not.toContain('password');
		expect(raw).not.toContain('totp');
		expect(raw).not.toContain('ssh');
		expect(raw).not.toContain('access_token');
		expect(raw).not.toContain('blob:');
		unreg();
	});

	it('skips empty drafts (including TipTap empty <p></p> and whitespace) without writing sessionStorage', () => {
		const id = composeStore.open()!;
		const unreg = composeStore.registerSnapshotReader(id, () => ({
			to: '',
			cc: '   ',
			bcc: '',
			from: 'alice@example.com',
			accountId: null,
			replyToAddr: '',
			subject: '   ',
			body: '<p><br></p>',
			priority: 'normal',
			sensitivity: 'normal',
			categories: [],
			scheduledAt: '',
			readReceipt: false,
			useVoting: false,
			voteOptions: [''],
			voteResponse: '',
			editingDraftId: null
		}));

		expect(captureDraftSnapshotBeforeRedirect(1000)).toBe(false);
		expect(sessionStorage.getItem(DRAFT_RECOVERY_STORAGE_KEY)).toBeNull();
		unreg();
	});

	it('refuses to snapshot for guest accounts, unauthenticated users, missing mailbox, or impersonation', () => {
		const id = composeStore.open()!;
		const unreg = composeStore.registerSnapshotReader(id, () => ({
			to: 'bob@example.com',
			cc: '',
			bcc: '',
			from: 'alice@example.com',
			accountId: null,
			replyToAddr: '',
			subject: 'Hello',
			body: '<p>Secret</p>',
			priority: 'normal',
			sensitivity: 'normal',
			categories: [],
			scheduledAt: '',
			readReceipt: false,
			useVoting: false,
			voteOptions: [''],
			voteResponse: '',
			editingDraftId: null
		}));

		// Guest via accountType
		setAuthCtx({
			user: { email: 'guest@partner.test', hasMailbox: false, accountType: 'guest' },
			ownerIdentity: 'email:guest@partner.test'
		});
		expect(captureDraftSnapshotBeforeRedirect()).toBe(false);
		expect(sessionStorage.getItem(DRAFT_RECOVERY_STORAGE_KEY)).toBeNull();

		// Guest via jmapSession.isGuest
		setAuthCtx({ isGuestSession: true });
		expect(captureDraftSnapshotBeforeRedirect()).toBe(false);
		expect(sessionStorage.getItem(DRAFT_RECOVERY_STORAGE_KEY)).toBeNull();

		// Impersonation boundary
		setAuthCtx({ impersonating: true });
		expect(captureDraftSnapshotBeforeRedirect()).toBe(false);
		expect(sessionStorage.getItem(DRAFT_RECOVERY_STORAGE_KEY)).toBeNull();

		// Unauthenticated
		setAuthCtx({ authenticated: false, user: null, ownerIdentity: null });
		expect(captureDraftSnapshotBeforeRedirect()).toBe(false);
		expect(sessionStorage.getItem(DRAFT_RECOVERY_STORAGE_KEY)).toBeNull();

		// No mailbox
		setAuthCtx({ user: { email: 'nomail@example.com', hasMailbox: false } });
		expect(captureDraftSnapshotBeforeRedirect()).toBe(false);
		expect(sessionStorage.getItem(DRAFT_RECOVERY_STORAGE_KEY)).toBeNull();

		unreg();
	});

	it('purges snapshot on owner mismatch, expired TTL, invalid expiresAt, or malformed JSON', () => {
		const now = 1_700_000_000_000;
		sessionStorage.setItem(
			DRAFT_RECOVERY_STORAGE_KEY,
			JSON.stringify({
				version: 1,
				ownerIdentity: 'user:10',
				expiresAt: now + DRAFT_RECOVERY_TTL_MS,
				drafts: [{ subject: 'Draft A', body: '<p>Body</p>' }]
			})
		);

		// Matching owner & valid TTL
		const ok = readValidDraftSnapshotForOwner('user:10', now + 1000);
		expect(ok?.drafts).toHaveLength(1);

		// Different owner -> purges
		expect(readValidDraftSnapshotForOwner('user:99', now + 1000)).toBeNull();
		expect(sessionStorage.getItem(DRAFT_RECOVERY_STORAGE_KEY)).toBeNull();

		// Expired TTL -> purges
		sessionStorage.setItem(
			DRAFT_RECOVERY_STORAGE_KEY,
			JSON.stringify({
				version: 1,
				ownerIdentity: 'user:10',
				expiresAt: now + 100,
				drafts: [{ subject: 'Draft A' }]
			})
		);
		expect(readValidDraftSnapshotForOwner('user:10', now + 101)).toBeNull();
		expect(sessionStorage.getItem(DRAFT_RECOVERY_STORAGE_KEY)).toBeNull();

		// Malformed JSON -> purges
		sessionStorage.setItem(DRAFT_RECOVERY_STORAGE_KEY, '{not-valid-json');
		expect(readValidDraftSnapshotForOwner('user:10', now)).toBeNull();
		expect(sessionStorage.getItem(DRAFT_RECOVERY_STORAGE_KEY)).toBeNull();

		// Non-finite expiresAt -> purges
		sessionStorage.setItem(
			DRAFT_RECOVERY_STORAGE_KEY,
			JSON.stringify({ version: 1, ownerIdentity: 'user:10', expiresAt: null, drafts: [{ subject: 'x' }] })
		);
		expect(readValidDraftSnapshotForOwner('user:10', now)).toBeNull();
		expect(sessionStorage.getItem(DRAFT_RECOVERY_STORAGE_KEY)).toBeNull();
	});

	it('does not overwrite an existing valid snapshot when a parallel 401 finds no live drafts', () => {
		const now = 1_700_000_000_000;
		sessionStorage.setItem(
			DRAFT_RECOVERY_STORAGE_KEY,
			JSON.stringify({
				version: 1,
				ownerIdentity: 'user:10',
				expiresAt: now + DRAFT_RECOVERY_TTL_MS,
				drafts: [{ subject: 'Important draft', body: '<p>Keep me</p>' }]
			})
		);

		// No open compose sessions -> 0 live drafts
		expect(captureDraftSnapshotBeforeRedirect(now + 50)).toBe(false);
		const preserved = readValidDraftSnapshotForOwner('user:10', now + 100);
		expect(preserved?.drafts[0].subject).toBe('Important draft');
	});

	it('handles sessionStorage QuotaExceededError and enforces max-bytes guard safely', () => {
		const id = composeStore.open()!;
		const unreg = composeStore.registerSnapshotReader(id, () => ({
			to: 'bob@example.com',
			cc: '',
			bcc: '',
			from: 'alice@example.com',
			accountId: null,
			replyToAddr: '',
			subject: 'Normal draft',
			body: '<p>Hello</p>',
			priority: 'normal',
			sensitivity: 'normal',
			categories: [],
			scheduledAt: '',
			readReceipt: false,
			useVoting: false,
			voteOptions: [''],
			voteResponse: '',
			editingDraftId: null
		}));

		vi.spyOn(Object.getPrototypeOf(window.sessionStorage), 'setItem').mockImplementation(() => {
			throw new DOMException('Quota exceeded', 'QuotaExceededError');
		});
		expect(() => captureDraftSnapshotBeforeRedirect()).not.toThrow();
		expect(captureDraftSnapshotBeforeRedirect()).toBe(false);
		unreg();

		vi.restoreAllMocks();
		const id2 = composeStore.open()!;
		const unreg2 = composeStore.registerSnapshotReader(id2, () => ({
			to: 'bob@example.com',
			cc: '',
			bcc: '',
			from: 'alice@example.com',
			accountId: null,
			replyToAddr: '',
			subject: 'Huge draft',
			body: '<p>' + 'A'.repeat(DRAFT_RECOVERY_MAX_BYTES + 1024) + '</p>',
			priority: 'normal',
			sensitivity: 'normal',
			categories: [],
			scheduledAt: '',
			readReceipt: false,
			useVoting: false,
			voteOptions: [''],
			voteResponse: '',
			editingDraftId: null
		}));
		expect(captureDraftSnapshotBeforeRedirect()).toBe(false);
		expect(sessionStorage.getItem(DRAFT_RECOVERY_STORAGE_KEY)).toBeNull();
		unreg2();
	});

	it('purgeDraftSnapshot and purgeDraftSnapshotIfNotOwner clear storage appropriately', () => {
		const now = Date.now();
		const snap = {
			version: 1 as const,
			ownerIdentity: 'user:10',
			expiresAt: now + DRAFT_RECOVERY_TTL_MS,
			drafts: [{ subject: 'Draft 1' }, { subject: 'Draft 2' }]
		};
		sessionStorage.setItem(DRAFT_RECOVERY_STORAGE_KEY, JSON.stringify(snap));

		// Same owner keeps it
		purgeDraftSnapshotIfNotOwner('user:10');
		expect(sessionStorage.getItem(DRAFT_RECOVERY_STORAGE_KEY)).not.toBeNull();

		// updateRemainingDraftSnapshot keeps remaining
		const updated = updateRemainingDraftSnapshot(snap, [{ subject: 'Draft 2' }]);
		expect(updated?.drafts).toEqual([{ subject: 'Draft 2' }]);

		// Different owner purges it
		purgeDraftSnapshotIfNotOwner('user:20');
		expect(sessionStorage.getItem(DRAFT_RECOVERY_STORAGE_KEY)).toBeNull();

		sessionStorage.setItem(DRAFT_RECOVERY_STORAGE_KEY, JSON.stringify(snap));
		purgeDraftSnapshot();
		expect(sessionStorage.getItem(DRAFT_RECOVERY_STORAGE_KEY)).toBeNull();
	});
});
