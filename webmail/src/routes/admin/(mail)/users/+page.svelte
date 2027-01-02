<svelte:options runes={true} />

<script lang="ts">
	import { onDestroy, onMount, untrack } from 'svelte';
	import { derived } from 'svelte/store';
	import { goto } from '$app/navigation';
	import {
		adminConsoles, adminPermissions, authenticated, authGeneration, authIdentity, authInitializing,
		hasPermission, impersonateUser, impersonating, user
	} from '$lib/stores/auth';
	import { discoveryRevision, isGuestSession, sessionResolved } from '$lib/stores/session';
	import { formatBytes } from '$lib/utils/display';
	import {
		adminFetch,
		adminUserList,
		adminUserCreate,
		adminUserUpdate,
		adminUserResetPassword,
		adminUserAliases,
		adminUserAddAlias,
		adminUserRemoveAlias,
		adminUserQuota,
		adminUserSetQuota,
		adminUserImportCSV,
		adminMailboxLifecyclePreview,
		adminMailboxLifecycleTransition,
		adminMailboxPurgeSchedule,
		adminRetainedMailboxes,
		adminDeptTree,
		adminDeptAssignUser,
		type AdminUser,
		type MailboxLifecyclePreview,
		type RetainedMailbox,
		type Alias,
		type Quota,
		type TreeNode
	} from '$lib/admin/client';
	import { parseError } from '$lib/errors';
	import { validate, required, maxLength, minLength, isEmail, normalize } from '$lib/validation';
	import { t } from '$lib/i18n';
	import AppAccessEditor from '$lib/components/admin/AppAccessEditor.svelte';
	import {
		Button, Input, Checkbox,
		Avatar, Badge, Card, Dialog, Table, Switch, Tooltip,
		EmptyState, ListSkeleton, Spinner, showToast
	} from '$lib/components/ui';
	import type { TableColumn } from '$lib/components/ui';
	import Icon from '$lib/components/Icon.svelte';
	import { parseAdminId } from '../../adminId';

	interface AppPasswordRecord {
		id: number;
		name?: string | null;
		createdAt?: string | null;
		lastUsedAt?: string | null;
		revokedAt?: string | null;
	}

	interface AliasRemoveTarget {
		userId: number;
		aliasId: number;
		email: string;
		ownerName: string;
		ownerEmail: string;
		isPrimary: boolean;
	}

	interface AppPasswordRevokeTarget {
		userId: number;
		apId: number;
		accountName: string;
		email: string;
		label: string;
		lastUsed: string;
	}

	let users = $state<AdminUser[]>([]);
	// Switch owns a bindable local checked state; keep the committed value in a
	// parent source so opening/cancelling the confirmation snaps the visual back
	// to the server state instead of mirroring the uncommitted target.
	let adminSwitchValues = $state<Record<number, boolean>>({});
	let depts = $state<TreeNode[]>([]);
	let loading = $state(true);
	let error = $state('');
	let deptsLoadError = $state('');
	let usersSeq = 0;
	let deptsSeq = 0;
	let search = $state('');
	let searchDebounce: ReturnType<typeof setTimeout> | undefined;

	let showCreate = $state(false);
	let creating = $state(false);
	let createForm = $state({ email: '', displayName: '', password: '', isLocalAdmin: false });

	let showImport = $state(false);
	let importing = $state(false);
	let importFile = $state<File | null>(null);
	let importResult = $state<{ created: number; failed: Array<{ row: number; email: string; error: string }> } | null>(null);

	let createErrors = $state<Record<string, string>>({});
	// Server-side create rejection (password policy, duplicate, domain scope):
	// rendered INSIDE the dialog — the page-level `error` banner sits BEHIND the
	// modal overlay, which left the admin staring at a dead Create button.
	let createServerError = $state('');
	let pwdErrors = $state<Record<string, string>>({});
	let aliasErrors = $state<Record<string, string>>({});
	let editErrors = $state<Record<string, string>>({});
	let importErrors = $state<Record<string, string>>({});

	let editingUser = $state<AdminUser | null>(null);
	let editDisplayName = $state('');
	let editDeptId = $state<number | null>(null);
	let nameSaved = $state(false);
	let savingEdit = $state(false);
	let editMutationSeq = 0;
	const canRename = $derived(hasPermission($adminPermissions, 'users.suspend'));
	const canAssign = $derived(hasPermission($adminPermissions, 'users.create') && !deptsLoadError);
	const nameChanged = $derived(editingUser !== null && editDisplayName !== editingUser.displayName);
	const deptChanged = $derived(editDeptId !== (editingUser?.departmentId ?? null));
	const canSaveEdit = $derived(!savingEdit && (nameChanged || deptChanged)
		&& (!nameChanged || canRename) && (!deptChanged || canAssign));
	const actor = $derived($user ? authIdentity($user) : null);

	let lastAuthScopeKey: string | null = null;
	// A profile response may arrive after the editor or the admin session is gone.
	$effect(() => {
		const scopeKey = `${actor ?? ''}:${$authGeneration}`;
		const nextActor = actor;
		const changed = lastAuthScopeKey !== null && lastAuthScopeKey !== scopeKey;
		lastAuthScopeKey = scopeKey;
		if (changed) {
			untrack(() => {
				resetAuthScopedState(true);
				if (nextActor) {
					void Promise.all([refreshUsers(), refreshRetainedMailboxes(), loadDepts()]);
				}
			});
		}
		return () => { resetAuthScopedState(false); };
	});

	let pwdUser = $state<AdminUser | null>(null);
	let newPassword = $state('');
	let pwdMustChange = $state(true);
	let pwdServerError = $state('');
	let savingPassword = $state(false);
	let passwordMutationSeq = 0;

	let adminConfirmUser = $state<AdminUser | null>(null);
	let adminConfirmBusy = $state(false);
	let adminConfirmError = $state('');
	let adminConfirmSeq = 0;
	let impersonateTarget = $state<AdminUser | null>(null);
	let impersonateBusy = $state(false);
	let impersonateError = $state('');
	// Attempt token survives the auth-scoped reset caused by impersonateUser()
	// itself, which bumps authGeneration and swaps the identity before resolving.
	let impersonateAttempt = 0;
	let authScopeEpoch = 0;
	let pageAlive = true;

	let aliasUser = $state<AdminUser | null>(null);
	let aliases = $state<Alias[]>([]);
	let aliasesLoading = $state(false);
	let aliasLoadError = $state('');
	let aliasActionError = $state('');
	let aliasLoadSeq = 0;
	let aliasAddSeq = 0;
	let aliasRemoveSeq = 0;
	let aliasAddBusy = $state(false);
	let aliasRemoveTarget = $state<AliasRemoveTarget | null>(null);
	let aliasRemoveBusy = $state(false);
	let aliasRemoveError = $state('');
	let newAlias = $state('');

	interface QuotaEditor {
		readonly id: number;
		readonly email: string;
		quota: Quota | null;
		quotaBytes: string;
		sendQuota: string;
		saving: symbol | null;
		errors: Record<string, string>;
	}
	let quotaEditor = $state<QuotaEditor | null>(null);
	// A new editor owns each read, including retries and returning to the same ID.
	// Retire it synchronously even if access is restored before Svelte renders.
	const quotaAccess = derived(
		[authenticated, authInitializing, user, sessionResolved, isGuestSession, adminConsoles, adminPermissions,
			authGeneration, discoveryRevision, impersonating],
		([signedIn, initializing, profile, resolved, guest, consoles, grants]) => {
			const read = signedIn && !initializing && resolved && profile?.isAdmin === true
				&& profile.accountType !== 'guest' && !guest && consoles.includes('auth') && hasPermission(grants, 'users.read');
			return { read, write: read && hasPermission(grants, 'users.create') };
		}
	);
	onMount(() => quotaAccess.subscribe(closeQuota));

	let apModalUser = $state<AdminUser | null>(null);
	let apModalList = $state<AppPasswordRecord[]>([]);
	let apModalLoading = $state(false);
	let apModalError = $state('');
	let apModalSeq = 0;

	let lifecycleTarget = $state<AdminUser | null>(null);
	let lifecyclePreview = $state<MailboxLifecyclePreview | null>(null);
	let lifecycleError = $state('');
	let lifecycleOpenSeq = 0;
	let lifecycleMutationSeq = 0;
	let retainedMailboxes = $state<RetainedMailbox[]>([]);
	let retainedLoading = $state(true);
	let retainedError = $state('');
	let retainedLoaded = $state(false);
	let retainedSeq = 0;
	let retainedTarget = $state<(RetainedMailbox & { numericId: number }) | null>(null);
	let retainedActionError = $state('');
	let lifecycleReason = $state('');
	let reconnectUserId = $state<number | null>(null);
	let purgeApproverId = $state<number | null>(null);
	let lifecycleBusy = $state(false);

	let reconnectCandidates = $state<AdminUser[]>([]);
	let reconnectCandidateQuery = $state('');
	let reconnectCandidateLoading = $state(false);
	let reconnectCandidateError = $state('');
	let reconnectCandidateSeq = 0;
	let reconnectCandidateTimer: ReturnType<typeof setTimeout> | undefined;
	let reconnectSelected = $state<AdminUser | null>(null);
	let approverCandidates = $state<AdminUser[]>([]);
	let approverCandidateQuery = $state('');
	let approverCandidateLoading = $state(false);
	let approverCandidateError = $state('');
	let approverCandidateSeq = 0;
	let approverCandidateTimer: ReturnType<typeof setTimeout> | undefined;
	let approverSelected = $state<AdminUser | null>(null);

	let revokeApTarget = $state<AppPasswordRevokeTarget | null>(null);
	let revokingAp = $state(false);
	let revokeApError = $state('');
	let revokeApSeq = 0;

	// App access editor
	let showAppAccess = $state(false);
	let appAccessUser = $state<AdminUser | null>(null);

	function appPasswordLabel(ap: AppPasswordRecord): string {
		const name = typeof ap.name === 'string' ? ap.name.trim() : '';
		return name || t('admin.users.app_password_untitled');
	}

	function formatAppPasswordDate(value: unknown): string {
		if (typeof value !== 'string' || !value.trim()) return t('admin.users.app_password_unknown');
		const parsed = new Date(value);
		if (Number.isNaN(parsed.getTime())) return t('admin.users.app_password_unknown');
		return parsed.toLocaleString();
	}

	function formatAppPasswordLastUsed(value: unknown): string {
		if (value === null || value === undefined || value === '') return t('admin.common.never');
		return formatAppPasswordDate(value);
	}

	function openAppPasswords(user: AdminUser) {
		apModalUser = user;
		apModalList = [];
		apModalError = '';
		revokeApTarget = null;
		revokeApError = '';
		void loadUserAppPasswords(user.id);
	}

	async function loadUserAppPasswords(userID: number) {
		const seq = ++apModalSeq;
		apModalLoading = true;
		apModalError = '';
		if (apModalUser?.id !== userID) apModalList = [];
		try {
			const res = await adminFetch(`/admin/users/${userID}/app-passwords`);
			if (seq !== apModalSeq || apModalUser?.id !== userID) return;
			if (!res.ok) throw new Error(t('admin.users.app_passwords_load_failed'));
			const data = await res.json();
			if (seq !== apModalSeq || apModalUser?.id !== userID) return;
			if (!Array.isArray(data)) throw new Error(t('admin.users.app_passwords_load_failed'));
			apModalList = data;
		} catch (e) {
			if (seq !== apModalSeq || apModalUser?.id !== userID) return;
			apModalList = [];
			apModalError = parseError(e).message || t('admin.users.app_passwords_load_failed');
		} finally {
			if (seq === apModalSeq) apModalLoading = false;
		}
	}

	function closeAppPasswords() {
		if (revokingAp) return;
		apModalSeq += 1;
		apModalUser = null;
		apModalList = [];
		apModalError = '';
		apModalLoading = false;
		revokeApTarget = null;
		revokeApError = '';
	}

	function retryAppPasswords() {
		if (!apModalUser) return;
		void loadUserAppPasswords(apModalUser.id);
	}

	function adminRevokeAppPassword(ap: AppPasswordRecord) {
		if (!apModalUser || revokingAp) return;
		revokeApTarget = {
			userId: apModalUser.id,
			apId: Number(ap.id),
			accountName: apModalUser.displayName || apModalUser.email,
			email: apModalUser.email,
			label: appPasswordLabel(ap),
			lastUsed: formatAppPasswordLastUsed(ap.lastUsedAt),
		};
		revokeApError = '';
	}

	function closeRevokeAppPassword() {
		if (revokingAp) return;
		revokeApTarget = null;
		revokeApError = '';
	}

	async function doRevokeAppPassword() {
		if (!revokeApTarget || revokingAp) return;
		const target = revokeApTarget;
		const seq = ++revokeApSeq;
		revokingAp = true;
		revokeApError = '';
		try {
			const res = await adminFetch(`/admin/users/${target.userId}/app-passwords/${target.apId}`, { method: 'DELETE' });
			if (seq !== revokeApSeq) return;
			if (revokeApTarget !== target) return;
			if (!res.ok) throw new Error(t('admin.users.app_password_revoke_failed'));
			revokeApTarget = null;
			if (apModalUser?.id === target.userId) await loadUserAppPasswords(target.userId);
		} catch (e) {
			if (seq !== revokeApSeq || revokeApTarget !== target) return;
			if (apModalUser?.id !== target.userId) {
				revokeApTarget = null;
				return;
			}
			revokeApError = parseError(e).message || t('admin.users.app_password_revoke_failed');
		} finally {
			if (seq === revokeApSeq) revokingAp = false;
		}
	}

	onDestroy(() => {
		pageAlive = false;
		impersonateAttempt += 1;
		clearTimeout(reconnectCandidateTimer);
		clearTimeout(approverCandidateTimer);
	});

	onMount(async () => {
		await Promise.all([refreshUsers(), refreshRetainedMailboxes(), loadDepts()]);
	});

	async function refreshUsers() {
		const seq = ++usersSeq;
		loading = true;
		try {
			const list = await adminUserList(search || undefined);
			if (seq !== usersSeq) return;
			users = Array.isArray(list) ? list : [];
			adminSwitchValues = Object.fromEntries(users.map((u) => [u.id, u.isLocalAdmin]));
		} catch (e) {
			if (seq !== usersSeq) return;
			error = parseError(e).message;
		} finally {
			if (seq === usersSeq) loading = false;
		}
	}

	async function refreshRetainedMailboxes() {
		const seq = ++retainedSeq;
		retainedLoading = true;
		retainedError = '';
		try {
			const list = await adminRetainedMailboxes();
			if (seq !== retainedSeq) return;
			retainedMailboxes = Array.isArray(list) ? list : [];
			retainedLoaded = true;
		} catch (e) {
			if (seq !== retainedSeq) return;
			retainedError = parseError(e).message || t('admin.mailbox_lifecycle.retained_load_failed');
		} finally {
			if (seq === retainedSeq) retainedLoading = false;
		}
	}

	async function openLifecycle(u: AdminUser) {
		if (!u.mailboxId) { error = t('admin.mailbox_lifecycle.no_primary'); return; }
		const seq = ++lifecycleOpenSeq;
		lifecycleTarget = u;
		lifecyclePreview = null;
		lifecycleReason = '';
		lifecycleError = '';
		try {
			const preview = await adminMailboxLifecyclePreview(u.mailboxId);
			if (seq !== lifecycleOpenSeq || lifecycleTarget !== u) return;
			lifecyclePreview = preview;
		} catch (e) {
			if (seq !== lifecycleOpenSeq || lifecycleTarget !== u) return;
			lifecycleTarget = null;
			lifecyclePreview = null;
			error = parseError(e).message;
		}
	}

	function closeLifecycle() {
		if (lifecycleBusy) return;
		lifecycleOpenSeq += 1;
		lifecycleTarget = null;
		lifecyclePreview = null;
		lifecycleError = '';
	}

	async function runLifecycleAction(action: 'suspend' | 'resume' | 'detach_retain') {
		if (lifecycleBusy || !lifecycleTarget?.mailboxId || !lifecyclePreview || lifecycleReason.trim().length < 8) return;
		const target = lifecycleTarget;
		const preview = lifecyclePreview;
		const mailboxId = target.mailboxId;
		if (mailboxId == null) return;
		const reason = lifecycleReason.trim();
		const seq = ++lifecycleMutationSeq;
		lifecycleBusy = true;
		lifecycleError = '';
		try {
			await adminMailboxLifecycleTransition(mailboxId, action, preview.state.generation, reason);
			if (seq !== lifecycleMutationSeq || lifecycleTarget !== target) return;
			lifecycleTarget = null;
			lifecyclePreview = null;
			lifecycleError = '';
			await Promise.all([refreshUsers(), refreshRetainedMailboxes()]);
			if (seq !== lifecycleMutationSeq) return;
			showToast(t(action === 'detach_retain' ? 'admin.mailbox_lifecycle.toast_detached' :
				action === 'suspend' ? 'admin.mailbox_lifecycle.toast_suspended' : 'admin.mailbox_lifecycle.toast_resumed'), { variant: 'success' });
		} catch (e) {
			if (seq !== lifecycleMutationSeq || lifecycleTarget !== target) return;
			lifecycleError = parseError(e).message;
		}
		finally { if (seq === lifecycleMutationSeq) lifecycleBusy = false; }
	}

	async function reconnectRetained() {
		if (lifecycleBusy || !retainedTarget || !reconnectUserId || lifecycleReason.trim().length < 8) return;
		const target = retainedTarget;
		const targetUserId = reconnectUserId;
		const reason = lifecycleReason.trim();
		const seq = ++lifecycleMutationSeq;
		lifecycleBusy = true;
		retainedActionError = '';
		try {
			await adminMailboxLifecycleTransition(target.numericId, 'reconnect', target.generation,
				reason, { targetUserId: String(targetUserId), evidenceKind: 'local_user' });
			if (seq !== lifecycleMutationSeq || retainedTarget !== target) return;
			resetRetainedDialog();
			await Promise.all([refreshUsers(), refreshRetainedMailboxes()]);
			if (seq !== lifecycleMutationSeq) return;
			showToast(t('admin.mailbox_lifecycle.toast_reconnected'), { variant: 'success' });
		} catch (e) {
			if (seq !== lifecycleMutationSeq || retainedTarget !== target) return;
			retainedActionError = parseError(e).message;
		}
		finally { if (seq === lifecycleMutationSeq) lifecycleBusy = false; }
	}

	async function scheduleRetainedPurge() {
		if (lifecycleBusy || !retainedTarget || !purgeApproverId || lifecycleReason.trim().length < 8) return;
		const target = retainedTarget;
		const approverId = purgeApproverId;
		const reason = lifecycleReason.trim();
		const seq = ++lifecycleMutationSeq;
		lifecycleBusy = true;
		retainedActionError = '';
		try {
			const preview = await adminMailboxLifecyclePreview(target.numericId);
			if (seq !== lifecycleMutationSeq || retainedTarget !== target) return;
			if (preview.state.mailboxId !== target.mailboxId || preview.state.binding !== 'retained') {
				retainedActionError = t('admin.mailbox_lifecycle.retained_load_failed');
				return;
			}
			if (
				purgeApproverId !== approverId ||
				approverSelected?.id !== approverId ||
				!approverSelected.manageable ||
				!approverCandidates.some((u) => u.id === approverId && u.manageable)
			) {
				retainedActionError = t('admin.mailbox_lifecycle.approver_eligibility_hint');
				return;
			}
			await adminMailboxPurgeSchedule(target.numericId, preview.state.generation,
				preview.previewDigest, approverId, reason);
			if (seq !== lifecycleMutationSeq || retainedTarget !== target) return;
			resetRetainedDialog();
			showToast(t('admin.mailbox_lifecycle.toast_purge_requested'), { variant: 'success' });
		} catch (e) {
			if (seq !== lifecycleMutationSeq || retainedTarget !== target) return;
			retainedActionError = parseError(e).message;
		}
		finally { if (seq === lifecycleMutationSeq) lifecycleBusy = false; }
	}

	function resetRetainedDialog() {
		retainedTarget = null;
		reconnectUserId = null;
		purgeApproverId = null;
		lifecycleReason = '';
		retainedActionError = '';
		reconnectCandidateSeq += 1;
		approverCandidateSeq += 1;
		clearTimeout(reconnectCandidateTimer);
		clearTimeout(approverCandidateTimer);
		reconnectCandidates = [];
		approverCandidates = [];
		reconnectSelected = null;
		approverSelected = null;
		reconnectCandidateQuery = '';
		approverCandidateQuery = '';
		reconnectCandidateError = '';
		approverCandidateError = '';
		reconnectCandidateLoading = false;
		approverCandidateLoading = false;
	}

	function openRetained(mailbox: RetainedMailbox) {
		const numericId = parseAdminId(mailbox.mailboxId);
		if (numericId === null) return;
		resetRetainedDialog();
		retainedTarget = { ...mailbox, numericId };
		void loadReconnectCandidates('');
		void loadApproverCandidates('');
	}

	function closeRetained() {
		if (lifecycleBusy) return;
		resetRetainedDialog();
	}

	// Session/identity changes invalidate every open dialog and in-flight dialog
	// state; request/mutation sequences are bumped so late responses and their
	// finally blocks cannot write into the new session's state or locks. An
	// in-flight impersonation attempt keeps its own token (see confirmImpersonate).
	function resetAuthScopedState(clearLists = false) {
		usersSeq += 1;
		retainedSeq += 1;
		deptsSeq += 1;
		if (clearLists) {
			search = '';
			error = '';
			retainedError = '';
			users = [];
			retainedMailboxes = [];
			depts = [];
			deptsLoadError = '';
			retainedLoaded = false;
			loading = false;
			retainedLoading = false;
			adminSwitchValues = {};
		}
		editMutationSeq += 1;
		passwordMutationSeq += 1;
		adminConfirmSeq += 1;
		// Increment only the scope epoch; an in-flight impersonation attempt
		// owns its own navigation after impersonateUser() resolves.
		authScopeEpoch += 1;
		aliasAddSeq += 1;
		aliasRemoveSeq += 1;
		revokeApSeq += 1;
		lifecycleOpenSeq += 1;
		lifecycleMutationSeq += 1;
		editingUser = null;
		savingEdit = false;
		editErrors = {};
		nameSaved = false;
		pwdUser = null;
		newPassword = '';
		pwdMustChange = true;
		pwdServerError = '';
		pwdErrors = {};
		savingPassword = false;
		adminConfirmUser = null;
		adminConfirmBusy = false;
		adminConfirmError = '';
		adminSwitchValues = Object.fromEntries(users.map((u) => [u.id, u.isLocalAdmin]));
		impersonateTarget = null;
		impersonateBusy = false;
		impersonateError = '';
		aliasLoadSeq += 1;
		aliasUser = null;
		aliases = [];
		aliasesLoading = false;
		aliasLoadError = '';
		aliasActionError = '';
		aliasAddBusy = false;
		aliasRemoveTarget = null;
		aliasRemoveBusy = false;
		aliasRemoveError = '';
		newAlias = '';
		aliasErrors = {};
		closeQuota();
		apModalSeq += 1;
		apModalUser = null;
		apModalList = [];
		apModalLoading = false;
		apModalError = '';
		revokeApTarget = null;
		revokingAp = false;
		revokeApError = '';
		lifecycleTarget = null;
		lifecyclePreview = null;
		lifecycleBusy = false;
		lifecycleError = '';
		resetRetainedDialog();
		showCreate = false;
		creating = false;
		createForm = { email: '', displayName: '', password: '', isLocalAdmin: false };
		createServerError = '';
		createErrors = {};
		showImport = false;
		importing = false;
		importFile = null;
		importResult = null;
		importErrors = {};
		showAppAccess = false;
		appAccessUser = null;
		clearTimeout(searchDebounce);
	}

	function withSelectedCandidate(
		rawList: AdminUser[],
		eligible: AdminUser[],
		selected: AdminUser | null,
	): { list: AdminUser[]; dropped: boolean } {
		if (!selected || eligible.some((u) => u.id === selected.id)) return { list: eligible, dropped: false };
		// If the refreshed server list explicitly contains the selected user but
		// excluded them from `eligible`, they are no longer eligible — drop them.
		if (rawList.some((u) => u.id === selected.id)) return { list: eligible, dropped: true };
		return { list: [selected, ...eligible], dropped: false };
	}

	async function loadReconnectCandidates(query: string) {
		const seq = ++reconnectCandidateSeq;
		reconnectCandidateLoading = true;
		reconnectCandidateError = '';
		try {
			const list = await adminUserList(query.trim() || undefined, 50, 0);
			if (seq !== reconnectCandidateSeq || !retainedTarget) return;
			const rawList = Array.isArray(list) ? list : [];
			const eligible = rawList.filter((u) => u.manageable && !u.mailboxId);
			const next = withSelectedCandidate(rawList, eligible, reconnectSelected);
			reconnectCandidates = next.list;
			if (next.dropped) {
				reconnectSelected = null;
				reconnectUserId = null;
			}
		} catch (e) {
			if (seq !== reconnectCandidateSeq || !retainedTarget) return;
			reconnectCandidates = reconnectSelected ? [reconnectSelected] : [];
			reconnectCandidateError = parseError(e).message;
		} finally {
			if (seq === reconnectCandidateSeq) reconnectCandidateLoading = false;
		}
	}

	function onReconnectCandidateQuery(value: string) {
		reconnectCandidateQuery = value;
		reconnectCandidateSeq += 1;
		reconnectCandidateLoading = false;
		reconnectCandidates = reconnectSelected ? [reconnectSelected] : [];
		clearTimeout(reconnectCandidateTimer);
		reconnectCandidateTimer = setTimeout(() => void loadReconnectCandidates(reconnectCandidateQuery), 300);
	}

	function retryReconnectCandidates() {
		void loadReconnectCandidates(reconnectCandidateQuery);
	}

	function onReconnectSelect(e: Event) {
		const raw = (e.target as HTMLSelectElement).value;
		reconnectUserId = raw ? Number(raw) : null;
		reconnectSelected = reconnectCandidates.find((u) => String(u.id) === raw) ?? null;
	}

	async function loadApproverCandidates(query: string) {
		const seq = ++approverCandidateSeq;
		approverCandidateLoading = true;
		approverCandidateError = '';
		try {
			const list = await adminUserList(query.trim() || undefined, 50, 0);
			if (seq !== approverCandidateSeq || !retainedTarget) return;
			const rawList = Array.isArray(list) ? list : [];
			const eligible = rawList.filter((u) => u.manageable);
			const next = withSelectedCandidate(rawList, eligible, approverSelected);
			approverCandidates = next.list;
			if (next.dropped) {
				approverSelected = null;
				purgeApproverId = null;
			}
		} catch (e) {
			if (seq !== approverCandidateSeq || !retainedTarget) return;
			approverCandidates = approverSelected ? [approverSelected] : [];
			approverCandidateError = parseError(e).message;
		} finally {
			if (seq === approverCandidateSeq) approverCandidateLoading = false;
		}
	}

	function onApproverCandidateQuery(value: string) {
		approverCandidateQuery = value;
		approverCandidateSeq += 1;
		approverCandidateLoading = false;
		approverCandidates = approverSelected ? [approverSelected] : [];
		clearTimeout(approverCandidateTimer);
		approverCandidateTimer = setTimeout(() => void loadApproverCandidates(approverCandidateQuery), 300);
	}

	function retryApproverCandidates() {
		void loadApproverCandidates(approverCandidateQuery);
	}

	function onApproverSelect(e: Event) {
		const raw = (e.target as HTMLSelectElement).value;
		purgeApproverId = raw ? Number(raw) : null;
		approverSelected = approverCandidates.find((u) => String(u.id) === raw) ?? null;
	}

	async function loadDepts() {
		const seq = ++deptsSeq;
		deptsLoadError = '';
		try {
			const tree = await adminDeptTree();
			if (seq !== deptsSeq) return;
			depts = tree;
		} catch (e) {
			if (seq !== deptsSeq) return;
			deptsLoadError = parseError(e).message;
			console.error('Failed to load departments', e);
		}
	}

	function flatDepts(nodes: TreeNode[]): TreeNode[] {
		const out: TreeNode[] = [];
		for (const n of nodes) {
			out.push(n);
			if (n.children?.length) out.push(...flatDepts(n.children));
		}
		return out;
	}
	const flatDeptList = $derived(flatDepts(depts));

	function userIdentity(u: AdminUser): string {
		return u.displayName && u.displayName !== u.email ? `${u.displayName} (${u.email})` : u.email;
	}

	async function createUser() {
		if (creating || !showCreate || !hasPermission($adminPermissions, 'users.create')) return;
		createErrors = {};
		createServerError = '';
		const cResult = validate({
			email:    [required('Email is required'), isEmail(), maxLength(254)],
			password: [required('Password is required'), minLength(8, 'Password must be at least 8 characters'), maxLength(128)],
			displayName: [maxLength(128)],
		}, { email: normalize(createForm.email), password: normalize(createForm.password), displayName: normalize(createForm.displayName) });
		if (!cResult.valid) { createErrors = cResult.errors; return; }
		const epoch = authScopeEpoch;
		creating = true;
		try {
			await adminUserCreate({
				email: createForm.email,
				displayName: createForm.displayName,
				password: createForm.password,
				isLocalAdmin: createForm.isLocalAdmin
			});
			if (epoch !== authScopeEpoch) return;
			showCreate = false;
			createForm = { email: '', displayName: '', password: '', isLocalAdmin: false };
			void refreshUsers();
		} catch (e) {
			if (epoch === authScopeEpoch) createServerError = parseError(e).message;
		} finally {
			if (epoch === authScopeEpoch) creating = false;
		}
	}

	async function toggleEnabled(u: AdminUser) {
		const epoch = authScopeEpoch;
		try {
			await adminUserUpdate(u.id, { enabled: !u.enabled });
			if (epoch === authScopeEpoch) await refreshUsers();
		} catch (e) {
			if (epoch === authScopeEpoch) error = parseError(e).message;
		}
	}

	function requestToggleAdmin(u: AdminUser, input?: HTMLInputElement) {
		// The native checkbox toggled on click; restore its DOM property to the
		// committed value before the busy guard so another row never stays
		// visually flipped while a confirmation is in flight.
		if (input) input.checked = u.isLocalAdmin;
		adminSwitchValues = { ...adminSwitchValues, [u.id]: u.isLocalAdmin };
		if (adminConfirmBusy) return;
		adminConfirmUser = u;
		adminConfirmError = '';
	}

	function closeAdminConfirm() {
		if (adminConfirmBusy) return;
		if (adminConfirmUser) {
			adminSwitchValues = { ...adminSwitchValues, [adminConfirmUser.id]: adminConfirmUser.isLocalAdmin };
		}
		adminConfirmUser = null;
		adminConfirmError = '';
	}

	async function confirmToggleAdmin() {
		if (!adminConfirmUser || adminConfirmBusy) return;
		const target = adminConfirmUser;
		const nextValue = !target.isLocalAdmin;
		const seq = ++adminConfirmSeq;
		adminConfirmBusy = true;
		adminConfirmError = '';
		try {
			await adminUserUpdate(target.id, { isLocalAdmin: nextValue });
			if (seq !== adminConfirmSeq || adminConfirmUser?.id !== target.id) return;
			adminSwitchValues = { ...adminSwitchValues, [target.id]: nextValue };
			users = users.map((u) => (u.id === target.id ? { ...u, isLocalAdmin: nextValue } : u));
			adminConfirmUser = null;
			await refreshUsers();
		} catch (e) {
			if (seq !== adminConfirmSeq || adminConfirmUser?.id !== target.id) return;
			adminSwitchValues = { ...adminSwitchValues, [target.id]: target.isLocalAdmin };
			adminConfirmError = parseError(e).message;
		} finally {
			if (seq === adminConfirmSeq) adminConfirmBusy = false;
		}
	}

	function openEdit(u: AdminUser) {
		editingUser = u;
		editDisplayName = u.displayName;
		editDeptId = u.departmentId ?? null;
		nameSaved = false;
		editErrors = {};
	}

	async function saveEdit() {
		const target = editingUser;
		if (!target || !canSaveEdit) return;
		editErrors = {};
		const displayName = normalize(editDisplayName);
		const departmentId = editDeptId;
		if (nameChanged) {
			const eResult = validate({ displayName: [required(), maxLength(128)] }, { displayName });
			if (!eResult.valid) { editErrors = eResult.errors; return; }
		}
		const seq = ++editMutationSeq;
		savingEdit = true;
		try {
			if (nameChanged) {
				nameSaved = false;
				await adminUserUpdate(target.id, { displayName });
				if (seq !== editMutationSeq || editingUser !== target) return;
				// Keep the committed name visible and do not replay the update on retry.
				target.displayName = displayName;
				editDisplayName = displayName;
				nameSaved = true;
			}
			if (deptChanged) {
				if (!canAssign) throw new Error(t('admin.users.department_permission_changed'));
				await adminDeptAssignUser(target.id, departmentId);
				if (seq !== editMutationSeq || editingUser !== target) return;
			}
			editingUser = null;
			if (seq === editMutationSeq) savingEdit = false;
			await refreshUsers();
		} catch (e) {
			if (seq !== editMutationSeq || editingUser !== target) return;
			savingEdit = false;
			const message = parseError(e).message;
			editErrors.server = nameSaved
				? t('admin.users.department_save_failed', { message })
				: message;
		} finally {
			if (seq === editMutationSeq) savingEdit = false;
		}
	}

	function openPassword(u: AdminUser) {
		pwdUser = u;
		newPassword = '';
		pwdMustChange = true;
		pwdErrors = {};
		pwdServerError = '';
		savingPassword = false;
	}

	function closePassword() {
		if (savingPassword) return;
		pwdUser = null;
		newPassword = '';
		pwdMustChange = true;
		pwdErrors = {};
		pwdServerError = '';
	}

	async function savePassword() {
		if (!pwdUser || savingPassword) return;
		pwdErrors = {};
		pwdServerError = '';
		const pResult = validate({
			newPassword: [required('Password is required'), minLength(8, 'Password must be at least 8 characters'), maxLength(128)],
		}, { newPassword: normalize(newPassword) });
		if (!pResult.valid) { pwdErrors = pResult.errors; return; }
		const target = pwdUser;
		const seq = ++passwordMutationSeq;
		savingPassword = true;
		try {
			await adminUserResetPassword(target.id, newPassword, pwdMustChange);
			if (seq === passwordMutationSeq && pwdUser === target) {
				pwdUser = null;
				newPassword = '';
				pwdMustChange = true;
				pwdErrors = {};
				pwdServerError = '';
			}
		} catch (e) {
			if (seq !== passwordMutationSeq || pwdUser !== target) return;
			const message = parseError(e).message.trim();
			pwdServerError = message || t('admin.users.password_reset_failed');
		} finally {
			if (seq === passwordMutationSeq) savingPassword = false;
		}
	}

	function aliasEditingReady(): boolean {
		return aliasUser !== null && !aliasesLoading && !aliasLoadError && !aliasAddBusy;
	}

	function openAliases(u: AdminUser) {
		aliases = [];
		newAlias = '';
		aliasErrors = {};
		aliasLoadError = '';
		aliasActionError = '';
		aliasRemoveTarget = null;
		aliasRemoveError = '';
		aliasAddBusy = false;
		aliasRemoveBusy = false;
		aliasUser = u;
		void loadAliases(u);
	}

	function closeAliases() {
		if (aliasAddBusy || aliasRemoveBusy) return;
		aliasLoadSeq += 1;
		aliasUser = null;
		aliases = [];
		aliasesLoading = false;
		aliasLoadError = '';
		aliasActionError = '';
		aliasRemoveTarget = null;
		aliasRemoveError = '';
		newAlias = '';
		aliasErrors = {};
	}

	async function loadAliases(u: AdminUser) {
		const seq = ++aliasLoadSeq;
		aliases = [];
		aliasLoadError = '';
		aliasActionError = '';
		aliasesLoading = true;
		try {
			const list = await adminUserAliases(u.id);
			if (seq !== aliasLoadSeq || aliasUser?.id !== u.id) return;
			if (!Array.isArray(list)) throw new Error(t('admin.users.aliases_load_failed'));
			aliases = list;
		} catch (e) {
			if (seq !== aliasLoadSeq || aliasUser?.id !== u.id) return;
			aliases = [];
			aliasLoadError = parseError(e).message || t('admin.users.aliases_load_failed');
		} finally {
			if (seq === aliasLoadSeq) aliasesLoading = false;
		}
	}

	function retryAliases() {
		if (!aliasUser || aliasesLoading) return;
		void loadAliases(aliasUser);
	}

	async function addAlias() {
		if (!aliasUser || !aliasEditingReady()) return;
		aliasErrors = {};
		aliasActionError = '';
		const aResult = validate({ alias: [required('Alias is required'), isEmail(), maxLength(254)] }, { alias: normalize(newAlias) });
		if (!aResult.valid) { aliasErrors = aResult.errors; return; }
		const target = aliasUser;
		const email = newAlias.trim();
		const seq = ++aliasAddSeq;
		aliasAddBusy = true;
		try {
			const created = await adminUserAddAlias(target.id, email);
			if (seq !== aliasAddSeq || aliasUser?.id !== target.id) return;
			const createdId = (created as { id?: unknown } | null | undefined)?.id;
			if (typeof createdId !== 'number' || !Number.isSafeInteger(createdId) || createdId <= 0) {
				aliasActionError = t('admin.users.alias_add_failed');
				return;
			}
			const id = createdId;
			if (!aliases.some((a) => a.id === id || a.email.toLowerCase() === email.toLowerCase())) {
				aliases = [...aliases, { id, email, isPrimary: false }];
			}
			newAlias = '';
			await refreshUsers();
		} catch (e) {
			if (seq !== aliasAddSeq || aliasUser?.id !== target.id) return;
			aliasActionError = parseError(e).message || t('admin.users.alias_add_failed');
		} finally {
			if (seq === aliasAddSeq) aliasAddBusy = false;
		}
	}

	function requestRemoveAlias(a: Alias) {
		if (!aliasUser || !aliasEditingReady()) return;
		aliasRemoveTarget = {
			userId: aliasUser.id,
			aliasId: a.id,
			email: a.email,
			ownerName: aliasUser.displayName || aliasUser.email,
			ownerEmail: aliasUser.email,
			isPrimary: a.isPrimary,
		};
		aliasRemoveError = '';
	}

	function cancelRemoveAlias() {
		if (aliasRemoveBusy) return;
		aliasRemoveTarget = null;
		aliasRemoveError = '';
	}

	async function confirmRemoveAlias() {
		if (!aliasRemoveTarget || aliasRemoveBusy) return;
		const target = aliasRemoveTarget;
		const seq = ++aliasRemoveSeq;
		aliasRemoveBusy = true;
		aliasRemoveError = '';
		try {
			await adminUserRemoveAlias(target.userId, target.aliasId);
			if (seq !== aliasRemoveSeq) return;
			if (aliasUser?.id !== target.userId) {
				aliasRemoveTarget = null;
				return;
			}
			aliases = aliases.filter((a) => a.id !== target.aliasId);
			aliasRemoveTarget = null;
			await refreshUsers();
		} catch (e) {
			if (seq !== aliasRemoveSeq) return;
			if (aliasUser?.id !== target.userId) {
				aliasRemoveTarget = null;
				return;
			}
			aliasRemoveError = parseError(e).message || t('admin.users.alias_remove_failed');
		} finally {
			if (seq === aliasRemoveSeq) aliasRemoveBusy = false;
		}
	}

	function closeQuota() {
		quotaEditor = null;
	}

	async function loadQuota({ id, email }: Pick<AdminUser, 'id' | 'email'>) {
		if (!pageAlive || !$quotaAccess.read) return;
		quotaEditor = { id, email, quota: null, quotaBytes: '', sendQuota: '', saving: null, errors: {} };
		const editor = quotaEditor;
		const stillCurrent = () => pageAlive && quotaEditor === editor && $quotaAccess.read
			&& !editor.quota && !editor.errors.server;
		try {
			const quota = await adminUserQuota(id, { stillCurrent });
			if (!stillCurrent()) return;
			editor.quotaBytes = String(quota.quotaBytes);
			editor.sendQuota = String(quota.sendingQuotaDay);
			editor.quota = quota;
		} catch (e) {
			if (stillCurrent()) editor.errors.server = parseError(e).message || t('errors.request_failed');
		}
	}

	function retryQuota(editor: QuotaEditor) {
		if (editor?.errors.server && !editor.quota && quotaEditor === editor) void loadQuota(editor);
	}

	// The quota endpoint accepts positive byte counts and an i32 daily limit.
	const maxDailyQuota = 2147483647;
	function quotaLimit(max: number) {
		return (value: string) => {
			const limit = Number(value);
			return /^\d+$/.test(value) && limit > 0 && limit <= max
				? null : `${t('admin.offline.invalid.id')} (≤ ${max})`;
		};
	}

	async function saveQuota(editor: QuotaEditor) {
		if (!pageAlive || !editor?.quota || editor !== quotaEditor || editor.saving || !$quotaAccess.write) return;
		const result = validate({
			quotaBytes: [quotaLimit(Number.MAX_SAFE_INTEGER)],
			sendQuota: [quotaLimit(maxDailyQuota)],
		}, { quotaBytes: editor.quotaBytes, sendQuota: editor.sendQuota });
		if (!result.valid) { editor.errors = result.errors; return; }
		editor.errors = {};
		const attempt = Symbol();
		editor.saving = attempt;
		const stillCurrent = () => pageAlive && quotaEditor === editor && editor.saving === attempt && $quotaAccess.write;
		try {
			await adminUserSetQuota(editor.id, {
				quotaBytes: Number(editor.quotaBytes), sendingQuotaDay: Number(editor.sendQuota)
			}, { stillCurrent });
			if (!stillCurrent()) return;
			closeQuota();
			await refreshUsers();
		} catch (e) {
			if (stillCurrent()) editor.errors.server = parseError(e).message || t('errors.request_failed');
		} finally {
			if (stillCurrent()) editor.saving = null;
		}
	}


	function requestImpersonate(u: AdminUser) {
		if (impersonateBusy) return;
		impersonateTarget = u;
		impersonateError = '';
	}

	function closeImpersonate() {
		if (impersonateBusy) return;
		impersonateTarget = null;
		impersonateError = '';
	}

	async function confirmImpersonate() {
		if (!impersonateTarget || impersonateBusy) return;
		const target = impersonateTarget;
		const attempt = ++impersonateAttempt;
		const scopeEpoch = authScopeEpoch;
		impersonateBusy = true;
		impersonateError = '';
		try {
			await impersonateUser(target.id);
			// impersonateUser() bumps the auth generation and swaps identity
			// before it resolves, which runs resetAuthScopedState() and closes
			// this confirmation. Navigate unless the page is gone, the session
			// logged out, or a newer impersonation attempt superseded this one.
			if (!pageAlive || attempt !== impersonateAttempt || !actor) return;
			impersonateTarget = null;
			goto('/inbox');
		} catch (e) {
			if (!pageAlive || attempt !== impersonateAttempt || scopeEpoch !== authScopeEpoch) return;
			impersonateError = parseError(e).message;
		} finally {
			if (attempt === impersonateAttempt) impersonateBusy = false;
		}
	}

	async function doImport() {
		if (importing || !showImport || !importFile || !hasPermission($adminPermissions, 'users.create')) return;
		importErrors = {};
		if (!importFile.name.endsWith('.csv')) { importErrors.file = 'File must be a .csv file'; return; }
		if (importFile.size > 10 * 1024 * 1024) { importErrors.file = 'File must be less than 10MB'; return; }
		const epoch = authScopeEpoch;
		importing = true;
		importResult = null;
		try {
			const result = await adminUserImportCSV(importFile);
			if (epoch !== authScopeEpoch) return;
			importResult = result;
			if (result.created > 0) void refreshUsers();
		} catch (e) {
			if (epoch === authScopeEpoch) error = parseError(e).message;
		} finally {
			if (epoch === authScopeEpoch) importing = false;
		}
	}

	const COLUMNS: TableColumn[] = [
		{ key: 'user', label: 'User', sortable: false },
		{ key: 'department', label: 'Department', sortable: false },
		{ key: 'enabled', label: 'Status', sortable: false },
		{ key: 'isLocalAdmin', label: 'Admin', sortable: false },
		{ key: 'actions', label: '', sortable: false },
	];

	const AP_COLUMNS: TableColumn[] = [
		{ key: 'name', label: 'Name', sortable: false },
		{ key: 'created', label: 'Created', sortable: false },
		{ key: 'lastUsed', label: 'Last used', sortable: false },
		{ key: 'status', label: 'Status', sortable: false },
		{ key: 'actions', label: '', sortable: false },
	];
</script>

<div class="sj-users-page">
	<header class="sj-page-head">
		<div class="sj-page-head-left">
			<h1>Users</h1>
			<p>{users.length} account{users.length !== 1 ? 's' : ''} &middot; it's your server.</p>
		</div>
		<div class="sj-page-head-right">
			<Button variant="primary" size="sm" disabled={!hasPermission($adminPermissions, 'users.create')} onclick={() => showCreate = true}>Add user</Button>
			<Button variant="secondary" size="sm" disabled={!hasPermission($adminPermissions, 'users.create')} onclick={() => { showImport = true; importFile = null; importResult = null; }}>
				Import CSV
			</Button>
		</div>
	</header>

	{#if error}
		<div class="alert alert-danger">{error}</div>
	{/if}
	{#if deptsLoadError}
		<div class="alert alert-danger">{deptsLoadError}</div>
	{/if}

	<div class="sj-filter-bar">
		<Input
			placeholder="Filter by name, email, role…"
			value={search}
			oninput={(e) => {
				search = (e.target as HTMLInputElement).value;
				clearTimeout(searchDebounce);
				searchDebounce = setTimeout(refreshUsers, 300);
			}}
			onkeydown={(e) => { if (e.key === 'Enter') { clearTimeout(searchDebounce); refreshUsers(); } }}
		/>
	</div>

	<Card flush={true}>
		{#if loading}
			<ListSkeleton rows={6} variant="table" label={t('loading.admin')} />
		{:else if users.length === 0}
			<EmptyState title="No users found." />
		{:else}
			{@const rows = users as unknown as Record<string, unknown>[]}
			<div class="sj-accounts">
			<Table columns={COLUMNS} rows={rows} scrollLabel={t('admin.users.table_label')}>
				{#snippet cell(row, col)}
					{@const u = row as unknown as AdminUser}
					{#if col.key === 'user'}
						<div class="sj-user-cell">
							<Avatar name={u.displayName || u.email} size="sm" />
							<div class="sj-user-meta">
								<span class="sj-user-name">{u.displayName || u.email}</span>
								<span class="sj-user-email">{u.email}</span>
							</div>
							{#if !u.manageable && !u.isSelf}
								<Tooltip text={t('admin.protection.reason_protected', { email: u.email })}>
									<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
									<span tabindex="0" class="sj-protection-indicator">
										<Icon name="ShieldCheck" size={13} strokeWidth={1.75} aria-hidden={true} />
										<Badge label={t('admin.protection.badge_protected')} />
									</span>
								</Tooltip>
							{:else if u.isSelf}
								<Tooltip text={t('admin.protection.reason_self')}>
									<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
									<span tabindex="0" class="sj-protection-indicator">
										<Badge label={t('admin.protection.badge_self')} />
									</span>
								</Tooltip>
							{/if}
						</div>
					{:else if col.key === 'department'}
						<span class="sj-cell-label">{t('directory.department')}</span>
						{flatDeptList.find(d => d.id === u.departmentId)?.name || '—'}
					{:else if col.key === 'enabled'}
						<span class="sj-cell-label">{t(u.enabled ? 'admin.common.enabled' : 'admin.common.disabled')}</span>
						<Switch checked={u.enabled} aria-label={t('admin.users.account_enabled', { email: u.email })} disabled={!hasPermission($adminPermissions, 'users.suspend') || !u.manageable || u.isSelf} onchange={() => toggleEnabled(u)} />
					{:else if col.key === 'isLocalAdmin'}
						<!-- Gate parity (S19): the Admin switch enforces the same
						     manageable/isSelf predicates as the enabled switch and the
						     lifecycle action — protected rows and the admin's own
						     account are not flippable from this table. -->
						<span class="sj-cell-label">{t('admin.users.form.is_admin')}</span>
						<Switch bind:checked={adminSwitchValues[u.id]} aria-label={t('admin.users.local_admin', { email: u.email })} disabled={!hasPermission($adminPermissions, 'users.suspend') || !u.manageable || u.isSelf} onchange={(e) => requestToggleAdmin(u, e.currentTarget)} />
					{:else if col.key === 'actions'}
						<div class="sj-actions">
							<div class="sj-action-group" role="group" aria-label={`${t('admin.users.action_group_profile')}: ${userIdentity(u)}`}>
								<span class="sj-action-group-label" aria-hidden="true">{t('admin.users.action_group_profile')}</span>
								<div class="sj-action-buttons">
									<Button variant="ghost" size="sm" onclick={() => openEdit(u)} disabled={!canRename && !canAssign}>{t('admin.common.edit')}</Button>
									<Button variant="ghost" size="sm" onclick={() => openAliases(u)}>Aliases</Button>
									<Button variant="ghost" size="sm" onclick={() => loadQuota(u)} disabled={!$quotaAccess.read}>{t('admin.transfer.quota')}</Button>
								</div>
							</div>
							<div class="sj-action-group" role="group" aria-label={`${t('admin.users.action_group_access')}: ${userIdentity(u)}`}>
								<span class="sj-action-group-label" aria-hidden="true">{t('admin.users.action_group_access')}</span>
								<div class="sj-action-buttons">
									<Button variant="ghost" size="sm" onclick={() => openPassword(u)} disabled={!hasPermission($adminPermissions, 'users.password_reset') || !u.manageable}>Password</Button>
									<Button variant="ghost" size="sm" onclick={() => openAppPasswords(u)}>Keys</Button>
									<Button variant="ghost" size="sm" onclick={() => { appAccessUser = u; showAppAccess = true; }}>App access</Button>
									<Button variant="ghost" size="sm" onclick={() => goto(`/admin/roles?tab=effective&user=${u.id}`)} disabled={!hasPermission($adminPermissions, 'roles.manage')}>{t('admin.access_preview.preview_action')}</Button>
								</div>
							</div>
							<div class="sj-action-group" role="group" aria-label={`${t('admin.users.action_group_high_impact')}: ${userIdentity(u)}`}>
								<span class="sj-action-group-label" aria-hidden="true">{t('admin.users.action_group_high_impact')}</span>
								<div class="sj-action-buttons">
									<Button variant="ghost" size="sm" onclick={() => requestImpersonate(u)} disabled={!hasPermission($adminPermissions, 'users.impersonate') || !u.manageable}>View as user</Button>
									<Button variant="ghost" size="sm" onclick={() => openLifecycle(u)} disabled={!hasPermission($adminPermissions, 'users.delete') || !u.manageable || u.isSelf || !u.mailboxId}>{t('admin.mailbox_lifecycle.action')}</Button>
								</div>
							</div>
						</div>
					{/if}
				{/snippet}
			</Table>
			</div>
		{/if}
	</Card>

	<section class="sj-retained-section" aria-labelledby="retained-mailboxes-title">
		<div class="sj-retained-head">
			<div>
				<h2 id="retained-mailboxes-title">{t('admin.mailbox_lifecycle.retained_title')}</h2>
				<p>{t('admin.mailbox_lifecycle.retained_description')}</p>
			</div>
			{#if retainedError}
				<Button variant="secondary" size="sm" onclick={refreshRetainedMailboxes} disabled={retainedLoading}>{t('common.retry')}</Button>
			{/if}
		</div>
		{#if retainedError}
			<div class="alert alert-danger sj-retained-alert" role="alert">
				<span>{t('admin.mailbox_lifecycle.retained_load_failed')}</span>
				<span>{retainedError}</span>
			</div>
		{/if}
		{#if retainedLoading && !retainedLoaded && retainedMailboxes.length === 0}
			<div class="sj-retained-loading" role="status" aria-live="polite">
				<Spinner size={20} label={t('admin.mailbox_lifecycle.retained_loading')} />
				<span>{t('admin.mailbox_lifecycle.retained_loading')}</span>
			</div>
		{:else if retainedMailboxes.length === 0 && !retainedError}
			<p class="sj-retained-empty">{t('admin.mailbox_lifecycle.retained_empty')}</p>
		{:else if retainedMailboxes.length > 0}
			<Card flush={true}>
				<ul class="sj-retained-list">
					{#each retainedMailboxes as mailbox, i (`${mailbox.email}-${i}`)}
						<li>
							<div><strong>{mailbox.displayName || mailbox.email}</strong><span>{mailbox.email} · {t('admin.mailbox_lifecycle.retained_until')} {new Date(mailbox.retentionUntil).toLocaleDateString()}</span></div>
							<Button variant="secondary" size="sm" disabled={!!retainedError || retainedLoading || parseAdminId(mailbox.mailboxId) === null} onclick={() => openRetained(mailbox)}>{t('admin.mailbox_lifecycle.manage')}</Button>
						</li>
					{/each}
				</ul>
			</Card>
		{/if}
	</section>

	{#if showCreate}
	<Dialog open={showCreate} title="Create user" onClose={creating ? undefined : () => { showCreate = false; createServerError = ''; }}>
		{#snippet children()}
			<div class="sj-dialog-form">
				<Input label="Email" type="email" placeholder="user@domain.com" value={createForm.email} disabled={creating}
					oninput={(e) => createForm.email = (e.target as HTMLInputElement).value}
					error={createErrors.email} maxlength={254} required={true} />
				<Input label="Display name" placeholder="Display name" value={createForm.displayName} disabled={creating}
					oninput={(e) => createForm.displayName = (e.target as HTMLInputElement).value}
					error={createErrors.displayName} maxlength={128} />
				<Input label="Password" type="password" placeholder="Password" value={createForm.password} disabled={creating}
					oninput={(e) => createForm.password = (e.target as HTMLInputElement).value}
					error={createErrors.password} maxlength={128} minlength={8} />
				<Checkbox checked={createForm.isLocalAdmin} label="Local admin" disabled={creating}
					onchange={(e) => createForm.isLocalAdmin = (e.target as HTMLInputElement).checked} />
				{#if createServerError}<p class="sj-dialog-error" role="alert">{createServerError}</p>{/if}
			</div>
		{/snippet}
		{#snippet footer()}
			<Button variant="primary" onclick={createUser} disabled={creating || !hasPermission($adminPermissions, 'users.create')}>Create</Button>
			<Button variant="ghost" disabled={creating} onclick={() => showCreate = false}>Cancel</Button>
		{/snippet}
	</Dialog>
	{/if}

	{#if showImport}
	<Dialog open={showImport} title="Import users from CSV" onClose={importing ? undefined : () => { showImport = false; importResult = null; }}>
		{#snippet children()}
			<p class="sj-hint">Columns: email, password (required); optional: display_name, is_local_admin, department_id, quota_bytes</p>
			<div class="form-group">
				<label for="import-csv">CSV file</label>
				<input id="import-csv" type="file" accept=".csv" disabled={importing}
					onchange={(e) => { importFile = (e.target as HTMLInputElement).files?.[0] ?? null; importErrors = {}; importResult = null; }} />
			</div>
			{#if importResult}
				<div class="sj-import-result">
					<p class="sj-import-ok">Created: {importResult.created}</p>
					{#if importResult.failed.length}
						<p class="sj-import-fail">Failed: {importResult.failed.length}</p>
						<ul>
							{#each importResult.failed as f, i (`${f.row}-${f.email}-${i}`)}
								<li>Row {f.row} ({f.email}): {f.error}</li>
							{/each}
						</ul>
					{/if}
				</div>
			{/if}
		{/snippet}
		{#snippet footer()}
			<Button variant="primary" onclick={doImport} disabled={importing || !importFile || !hasPermission($adminPermissions, 'users.create')}>Import</Button>
			<Button variant="ghost" disabled={importing} onclick={() => { showImport = false; importResult = null; }}>Close</Button>
		{/snippet}
	</Dialog>
	{/if}

	{#if editingUser}
	{@const showEditOpen = editingUser != null}
	<Dialog open={showEditOpen} title={t('admin.users.edit')} onClose={savingEdit ? undefined : () => editingUser = null}>
		{#snippet children()}
			<p class="sj-dialog-sub">{(editingUser as AdminUser).email}</p>
			<Input label={t('settings.display_name')} value={editDisplayName} disabled={savingEdit || !canRename}
				oninput={(e) => editDisplayName = (e.target as HTMLInputElement).value}
				error={editErrors.displayName} maxlength={128} required />
			<div class="form-group" style="margin-top:8px">
				<label for="edit-dept">{t('directory.department')}</label>
				{#if deptsLoadError}
					<p class="sj-field-error">{deptsLoadError}</p>
				{/if}
				<select id="edit-dept" bind:value={editDeptId} disabled={savingEdit || !canAssign}>
					<option value={null}>{t('admin.users.no_department')}</option>
					{#each flatDeptList as d (d.id)}
						<option value={d.id}>{d.path}</option>
					{/each}
				</select>
			</div>
			{#if editErrors.server}<p class="sj-dialog-error" role="alert">{editErrors.server}</p>{/if}
		{/snippet}
		{#snippet footer()}
			<Button variant="primary" onclick={saveEdit} disabled={!canSaveEdit}>{t('common.save')}</Button>
			<Button variant="ghost" onclick={() => editingUser = null} disabled={savingEdit}>{t('common.cancel')}</Button>
		{/snippet}
	</Dialog>
	{/if}

	{#if pwdUser}
	{@const target = pwdUser as AdminUser}
	<Dialog open={pwdUser != null} title="Reset password" onClose={closePassword}>
		{#snippet children()}
			<p class="sj-dialog-sub"><strong>{target.displayName || target.email}</strong> · {target.email}</p>
			<Input label="New password" type="password" placeholder="New password (min 8 chars)" value={newPassword}
				oninput={(e) => newPassword = (e.target as HTMLInputElement).value}
				error={pwdErrors.newPassword} maxlength={128} minlength={8} disabled={savingPassword} />
			<div class="form-group" style="margin-top:8px">
				<Checkbox checked={pwdMustChange} label="Must change password on next login"
					onchange={(e) => pwdMustChange = (e.target as HTMLInputElement).checked} disabled={savingPassword} />
			</div>
			{#if pwdServerError}
				<div class="sj-dialog-error" role="alert">
					<p>{pwdServerError}</p>
					<p>{t('admin.users.password_reset_next_step')}</p>
				</div>
			{/if}
		{/snippet}
		{#snippet footer()}
			<Button variant="primary" onclick={savePassword} disabled={savingPassword || !hasPermission($adminPermissions, 'users.password_reset')}>{savingPassword ? '…' : 'Reset'}</Button>
			<Button variant="ghost" onclick={closePassword} disabled={savingPassword}>Cancel</Button>
		{/snippet}
	</Dialog>
	{/if}

	{#if aliasUser}
	<Dialog open={aliasUser != null} title={'Aliases — ' + aliasUser.email} wide={true} onClose={closeAliases}>
		{#snippet children()}
			<div class="sj-alias-add">
				<Input type="email" placeholder="new@domain.com" value={newAlias}
					oninput={(e) => newAlias = (e.target as HTMLInputElement).value}
					error={aliasErrors.alias} maxlength={254} disabled={!aliasEditingReady()} />
				<Button variant="primary" size="sm" onclick={addAlias} disabled={!aliasEditingReady() || !hasPermission($adminPermissions, 'users.create')}>Add</Button>
			</div>
			{#if aliasesLoading}
				<div class="sj-alias-status" role="status" aria-live="polite">
					<Spinner size={20} label={t('admin.users.aliases_loading')} />
					<span>{t('admin.users.aliases_loading')}</span>
				</div>
			{:else if aliasLoadError}
				<div class="sj-dialog-error" role="alert">{aliasLoadError}</div>
				<Button variant="secondary" size="sm" onclick={retryAliases}>{t('common.retry')}</Button>
			{:else}
				{#if aliasActionError}<p class="sj-dialog-error" role="alert">{aliasActionError}</p>{/if}
				{#if aliases.length === 0}
					<EmptyState title={t('admin.users.aliases_empty')} />
				{:else}
					<ul class="sj-alias-list">
						{#each aliases as a, i (`${a.email}-${i}`)}
							<li>
								<span>{a.email} {#if a.isPrimary}<Badge variant="info" label="primary" />{/if}</span>
								<Button variant="ghost" size="sm" onclick={() => requestRemoveAlias(a)} disabled={!aliasEditingReady() || !hasPermission($adminPermissions, 'users.create')}>Remove</Button>
							</li>
						{/each}
					</ul>
				{/if}
			{/if}
		{/snippet}
		{#snippet footer()}
			<Button variant="ghost" onclick={closeAliases} disabled={aliasAddBusy || aliasRemoveBusy}>{t('common.close')}</Button>
		{/snippet}
	</Dialog>
	{/if}

	{#if quotaEditor}
		{@const editor = quotaEditor}
		{@const editable = $quotaAccess.write && !!editor.quota && !editor.saving}
	<Dialog open title={t('admin.transfer.quota') + ' — ' + editor.email} onClose={closeQuota}>
		{#snippet children()}
			{#if editor.quota}
				{@const q = editor.quota}
				<div class="sj-quota-stats">
					<div class="sj-quota-stat">
						<span class="sj-quota-label">Storage</span>
						<span class="sj-quota-value">{formatBytes(q.usedBytes)} <span class="sj-quota-total">/ {formatBytes(q.quotaBytes)}</span></span>
					</div>
					<div class="sj-quota-stat">
						<span class="sj-quota-label">Sent today</span>
						<span class="sj-quota-value">{q.sendingSentToday} <span class="sj-quota-total">/ {q.sendingQuotaDay}</span></span>
					</div>
				</div>
				<Input label="Storage quota (bytes)" type="number" min={1} max={Number.MAX_SAFE_INTEGER}
					bind:value={editor.quotaBytes} disabled={!editable} error={editor.errors.quotaBytes} />
				<div class="form-group" style="margin-top:var(--space-2)">
					<Input label="Daily send limit" type="number" min={1} max={maxDailyQuota}
						bind:value={editor.sendQuota} disabled={!editable} error={editor.errors.sendQuota} />
				</div>
			{:else if !editor.errors.server}
				<Spinner label={t('common.loading')} />
			{/if}
			{#if editor.errors.server}
				<p class="sj-dialog-error" role="alert">{editor.errors.server}</p>
				{#if !editor.quota}
					<Button variant="secondary" onclick={() => retryQuota(editor)}>{t('common.retry')}</Button>
				{/if}
			{/if}
		{/snippet}
		{#snippet footer()}
			<Button variant="primary" onclick={() => saveQuota(editor)} disabled={!editable}>
				{editor.saving ? t('common.saving') : t('common.save')}
			</Button>
			<Button variant="ghost" onclick={closeQuota}>{editor.saving ? t('common.close') : t('common.cancel')}</Button>
		{/snippet}
	</Dialog>
	{/if}

	{#if apModalUser}
	<Dialog open={apModalUser != null} title={'App passwords — ' + apModalUser.email} wide={true} onClose={closeAppPasswords}>
		{#snippet children()}
			{#if apModalLoading}
				<div class="sj-alias-status" role="status" aria-live="polite">
					<Spinner size={20} label={t('admin.users.app_passwords_loading')} />
					<span>{t('admin.users.app_passwords_loading')}</span>
				</div>
			{:else if apModalError}
				<div class="sj-dialog-error" role="alert">
					<p>{t('admin.users.app_passwords_load_failed')}</p>
					{#if apModalError !== t('admin.users.app_passwords_load_failed')}<p>{apModalError}</p>{/if}
				</div>
				<Button variant="secondary" size="sm" onclick={retryAppPasswords}>{t('common.retry')}</Button>
			{:else if apModalList.length === 0}
				<p class="sj-hint">{t('admin.users.app_passwords_empty')}</p>
			{:else}
				{@const apRows = apModalList.map((ap) => ({
					name: appPasswordLabel(ap),
					created: formatAppPasswordDate(ap.createdAt),
					lastUsed: formatAppPasswordLastUsed(ap.lastUsedAt),
					status: ap.revokedAt ? 'Revoked' : 'Active',
					revokedAt: ap.revokedAt,
					id: ap.id,
					record: ap,
				})) as Record<string, unknown>[]}
				<Table columns={AP_COLUMNS} rows={apRows}>
					{#snippet cell(row, col)}
						{#if col.key === 'name'}
							<span class="sj-ap-name">{String(row.name)}</span>
						{:else if col.key === 'created'}
							<span>{String(row.created)}</span>
						{:else if col.key === 'lastUsed'}
							<span>{String(row.lastUsed)}</span>
						{:else if col.key === 'status'}
							<Badge variant={row.revokedAt ? 'danger' : 'success'} label={String(row.status)} dot={true} />
						{:else if col.key === 'actions'}
							{#if !row.revokedAt}
								<Button variant="ghost" size="sm" onclick={() => adminRevokeAppPassword(row.record as AppPasswordRecord)} disabled={!hasPermission($adminPermissions, 'users.create')}>{t('admin.users.app_password_revoke')}</Button>
							{/if}
						{/if}
					{/snippet}
				</Table>
			{/if}
		{/snippet}
		{#snippet footer()}
			<Button variant="ghost" onclick={closeAppPasswords} disabled={revokingAp}>{t('common.close')}</Button>
		{/snippet}
	</Dialog>
	{/if}

	{#if lifecycleTarget && lifecyclePreview}
	{@const preview = lifecyclePreview}
	<Dialog open={true} title={t('admin.mailbox_lifecycle.dialog_title') + ' — ' + lifecycleTarget.email} onClose={closeLifecycle}>
		{#snippet children()}
			<div class="sj-lifecycle-summary">
				<div><span>{t('admin.mailbox_lifecycle.binding')}</span><strong>{preview.state.binding}</strong></div>
				<div><span>{t('admin.mailbox_lifecycle.access')}</span><strong>{preview.state.access}</strong></div>
				<div><span>{t('admin.mailbox_lifecycle.delivery')}</span><strong>{preview.state.delivery}</strong></div>
				<div><span>{t('admin.mailbox_lifecycle.messages')}</span><strong>{preview.messageCount}</strong></div>
			</div>
			<p class="sj-hint">{t('admin.mailbox_lifecycle.explanation')}</p>
			<Input label={t('admin.mailbox_lifecycle.audit_reason')} value={lifecycleReason} minlength={8} maxlength={1024}
				disabled={lifecycleBusy}
				oninput={(e) => lifecycleReason = (e.target as HTMLInputElement).value} />
			{#if lifecycleError}<p class="sj-dialog-error" role="alert">{lifecycleError}</p>{/if}
		{/snippet}
		{#snippet footer()}
			{#if preview.state.access === 'active'}
				<Button variant="secondary" onclick={() => runLifecycleAction('suspend')} disabled={lifecycleBusy || lifecycleReason.trim().length < 8}>{t('admin.mailbox_lifecycle.suspend')}</Button>
			{:else}
				<Button variant="secondary" onclick={() => runLifecycleAction('resume')} disabled={lifecycleBusy || lifecycleReason.trim().length < 8}>{t('admin.mailbox_lifecycle.resume')}</Button>
			{/if}
			<Button variant="danger" onclick={() => runLifecycleAction('detach_retain')} disabled={lifecycleBusy || lifecycleReason.trim().length < 8}>{t('admin.mailbox_lifecycle.detach')}</Button>
			<Button variant="ghost" onclick={closeLifecycle} disabled={lifecycleBusy}>{t('common.cancel')}</Button>
		{/snippet}
	</Dialog>
	{/if}

	{#if retainedTarget}
	{@const retained = retainedTarget}
	<Dialog open={true} title={t('admin.mailbox_lifecycle.retained_dialog') + ' — ' + retainedTarget.email} wide={true} onClose={closeRetained}>
		{#snippet children()}
			<p class="sj-hint">{t('admin.mailbox_lifecycle.reconnect_explanation', { id: retained.mailboxId })}</p>
			<div class="form-group">
				<label for="reconnect-user">{t('admin.mailbox_lifecycle.verified_identity')}</label>
				<p class="sj-hint">{t('admin.mailbox_lifecycle.reconnect_eligibility_hint')}</p>
				<Input label={t('admin.mailbox_lifecycle.reconnect_search_label')} value={reconnectCandidateQuery}
					placeholder={t('admin.mailbox_lifecycle.candidates_search_placeholder')}
					disabled={lifecycleBusy}
					oninput={(e) => onReconnectCandidateQuery((e.target as HTMLInputElement).value)} />
				{#if reconnectCandidateLoading}
					<p class="sj-hint" role="status">{t('admin.mailbox_lifecycle.candidates_loading')}</p>
				{/if}
				{#if reconnectCandidateError}
					<div class="sj-dialog-error" role="alert">
						<p>{t('admin.mailbox_lifecycle.candidates_load_failed')}</p>
						<p>{reconnectCandidateError}</p>
					</div>
					<Button variant="secondary" size="sm" onclick={retryReconnectCandidates} disabled={lifecycleBusy}>{t('common.retry')}</Button>
				{/if}
				<select id="reconnect-user" value={reconnectUserId ?? ''} disabled={lifecycleBusy} onchange={onReconnectSelect}>
					<option value="">{t('admin.mailbox_lifecycle.select_user')}</option>
					{#each reconnectCandidates as u (u.id)}
						<option value={u.id}>{u.displayName || u.email} — {u.email}</option>
					{/each}
				</select>
				{#if !reconnectCandidateLoading && !reconnectCandidateError && reconnectCandidates.length === 0}
					<p class="sj-hint">{t('admin.mailbox_lifecycle.candidates_empty')}</p>
				{/if}
			</div>
			<div class="form-group">
				<label for="purge-approver">{t('admin.mailbox_lifecycle.approver')}</label>
				<p class="sj-hint">{t('admin.mailbox_lifecycle.approver_eligibility_hint')}</p>
				<Input label={t('admin.mailbox_lifecycle.approver_search_label')} value={approverCandidateQuery}
					placeholder={t('admin.mailbox_lifecycle.candidates_search_placeholder')}
					disabled={lifecycleBusy}
					oninput={(e) => onApproverCandidateQuery((e.target as HTMLInputElement).value)} />
				{#if approverCandidateLoading}
					<p class="sj-hint" role="status">{t('admin.mailbox_lifecycle.candidates_loading')}</p>
				{/if}
				{#if approverCandidateError}
					<div class="sj-dialog-error" role="alert">
						<p>{t('admin.mailbox_lifecycle.candidates_load_failed')}</p>
						<p>{approverCandidateError}</p>
					</div>
					<Button variant="secondary" size="sm" onclick={retryApproverCandidates} disabled={lifecycleBusy}>{t('common.retry')}</Button>
				{/if}
				<select id="purge-approver" value={purgeApproverId ?? ''} disabled={lifecycleBusy} onchange={onApproverSelect}>
					<option value="">{t('admin.mailbox_lifecycle.select_approver')}</option>
					{#each approverCandidates as u (u.id)}
						<option value={u.id}>{u.displayName || u.email} — {u.email}</option>
					{/each}
				</select>
				{#if !approverCandidateLoading && !approverCandidateError && approverCandidates.length === 0}
					<p class="sj-hint">{t('admin.mailbox_lifecycle.candidates_empty')}</p>
				{/if}
			</div>
			<Input label={t('admin.mailbox_lifecycle.audit_reason')} value={lifecycleReason} minlength={8} maxlength={1024}
				disabled={lifecycleBusy}
				oninput={(e) => lifecycleReason = (e.target as HTMLInputElement).value} />
			{#if retainedActionError}<p class="sj-dialog-error" role="alert">{retainedActionError}</p>{/if}
			{#if retained.addresses.length > 0}<p class="sj-hint">{t('admin.mailbox_lifecycle.reserved')}: {retained.addresses.join(', ')}</p>{/if}
		{/snippet}
		{#snippet footer()}
			<Button variant="primary" onclick={reconnectRetained} disabled={lifecycleBusy || !reconnectUserId || lifecycleReason.trim().length < 8}>{t('admin.mailbox_lifecycle.reconnect')}</Button>
			<Button variant="danger" onclick={scheduleRetainedPurge} disabled={lifecycleBusy || !purgeApproverId || lifecycleReason.trim().length < 8}>{t('admin.mailbox_lifecycle.request_purge')}</Button>
			<Button variant="ghost" onclick={closeRetained} disabled={lifecycleBusy}>{t('common.cancel')}</Button>
		{/snippet}
	</Dialog>
	{/if}

	{#if revokeApTarget}
	{@const target = revokeApTarget}
	<Dialog open={true} title={t('admin.users.app_password_revoke_title')} onClose={closeRevokeAppPassword}>
		{#snippet children()}
			<p class="sj-confirm-lead">{t('admin.users.app_password_revoke_body', { label: target.label, name: target.accountName, email: target.email })}</p>
			<dl class="sj-confirm-facts">
				<div><dt>{t('admin.users.app_password_account')}</dt><dd>{target.accountName} · {target.email}</dd></div>
				<div><dt>{t('admin.users.app_password_label')}</dt><dd>{target.label}</dd></div>
				<div><dt>{t('admin.users.app_password_last_used')}</dt><dd>{target.lastUsed}</dd></div>
			</dl>
			<p>{t('admin.users.app_password_consequence')}</p>
			{#if revokeApError}<p class="sj-dialog-error" role="alert">{revokeApError}</p>{/if}
		{/snippet}
		{#snippet footer()}
			<Button variant="danger" onclick={doRevokeAppPassword} disabled={revokingAp || !hasPermission($adminPermissions, 'users.create')}>{t('admin.users.app_password_revoke')}</Button>
			<Button variant="ghost" onclick={closeRevokeAppPassword} disabled={revokingAp}>{t('common.cancel')}</Button>
		{/snippet}
	</Dialog>
	{/if}

	{#if adminConfirmUser}
	{@const target = adminConfirmUser as AdminUser}
	<Dialog open={true} title={t(target.isLocalAdmin ? 'admin.users.local_admin_revoke_title' : 'admin.users.local_admin_grant_title')} onClose={closeAdminConfirm}>
		{#snippet children()}
			<p class="sj-confirm-lead">{t(target.isLocalAdmin ? 'admin.users.local_admin_revoke_body' : 'admin.users.local_admin_grant_body', { name: target.displayName || target.email, email: target.email })}</p>
			{#if adminConfirmError}<p class="sj-dialog-error" role="alert">{adminConfirmError}</p>{/if}
		{/snippet}
		{#snippet footer()}
			<Button variant="primary" onclick={confirmToggleAdmin} disabled={adminConfirmBusy || !hasPermission($adminPermissions, 'users.suspend') || !target.manageable || target.isSelf}>{t(target.isLocalAdmin ? 'admin.users.local_admin_revoke_action' : 'admin.users.local_admin_grant_action')}</Button>
			<Button variant="ghost" onclick={closeAdminConfirm} disabled={adminConfirmBusy}>{t('common.cancel')}</Button>
		{/snippet}
	</Dialog>
	{/if}

	{#if impersonateTarget}
	{@const target = impersonateTarget as AdminUser}
	<Dialog open={true} title={t('admin.users.impersonate_confirm_title')} onClose={closeImpersonate}>
		{#snippet children()}
			<p class="sj-confirm-lead">{t('admin.users.impersonate_confirm_body', { name: target.displayName || target.email, email: target.email })}</p>
			{#if impersonateError}<p class="sj-dialog-error" role="alert">{impersonateError}</p>{/if}
		{/snippet}
		{#snippet footer()}
			<Button variant="primary" onclick={confirmImpersonate} disabled={impersonateBusy || !hasPermission($adminPermissions, 'users.impersonate') || !target.manageable}>{t('admin.users.impersonate_confirm_action')}</Button>
			<Button variant="ghost" onclick={closeImpersonate} disabled={impersonateBusy}>{t('common.cancel')}</Button>
		{/snippet}
	</Dialog>
	{/if}

	{#if aliasRemoveTarget}
	{@const target = aliasRemoveTarget}
	<Dialog open={true} title={t('admin.users.alias_remove_title')} onClose={cancelRemoveAlias}>
		{#snippet children()}
			<p class="sj-confirm-lead">{t('admin.users.alias_remove_body', { alias: target.email, name: target.ownerName, email: target.ownerEmail })}</p>
			<p>{t('admin.users.alias_remove_impact', { alias: target.email })}</p>
			{#if target.isPrimary}<p class="sj-dialog-error">{t('admin.users.alias_remove_primary_impact')}</p>{/if}
			{#if aliasRemoveError}<p class="sj-dialog-error" role="alert">{aliasRemoveError}</p>{/if}
		{/snippet}
		{#snippet footer()}
			<Button variant="danger" onclick={confirmRemoveAlias} disabled={aliasRemoveBusy || !hasPermission($adminPermissions, 'users.create')}>{t('admin.users.alias_remove_action')}</Button>
			<Button variant="ghost" onclick={cancelRemoveAlias} disabled={aliasRemoveBusy}>{t('common.cancel')}</Button>
		{/snippet}
	</Dialog>
	{/if}

	{#if showAppAccess}
	<AppAccessEditor open={showAppAccess} userId={appAccessUser?.id ?? 0} userEmail={appAccessUser?.email ?? ''} onClose={() => { showAppAccess = false; appAccessUser = null; }} />
	{/if}
</div>

<style>
	.sj-dialog-error { color: var(--danger-fg); font-size: var(--text-sm); margin: var(--space-2) 0 0; }
	.sj-dialog-error p { margin: 0; }
	.sj-dialog-error p + p { margin-top: var(--space-1); }
	.sj-confirm-lead { margin: 0 0 var(--space-3); color: var(--text-primary); font-size: var(--text-sm); }
	.sj-confirm-facts {
		display: grid;
		grid-template-columns: repeat(3, minmax(0, 1fr));
		gap: var(--space-2);
		margin: 0 0 var(--space-3);
		padding: var(--space-3);
		border: 1px solid var(--border-subtle);
		border-radius: var(--radius-sm);
		background: var(--surface-sunken);
	}
	.sj-confirm-facts dt {
		font-size: var(--text-2xs);
		text-transform: uppercase;
		letter-spacing: var(--tracking-caps);
		color: var(--text-tertiary);
	}
	.sj-confirm-facts dd { margin: var(--space-0-5) 0 0; color: var(--text-primary); overflow-wrap: anywhere; }
	.sj-users-page {
		max-width: 980px;
	}
	.sj-page-head {
		display: flex;
		align-items: flex-start;
		gap: 12px;
		margin-bottom: 16px;
		flex-wrap: wrap;
	}
	.sj-page-head-left {
		flex: 1 1 260px;
		min-width: 0;
	}
	.sj-page-head-left h1 {
		margin: 0;
		font-size: clamp(20px, 16px + 1.2vw, 24px);
		font-weight: 600;
		letter-spacing: var(--tracking-display);
		color: var(--text-primary);
	}
	.sj-page-head-left p {
		margin: 4px 0 0;
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}
	.sj-page-head-right {
		display: flex;
		gap: 8px;
		align-items: center;
	}
	.sj-filter-bar {
		margin-bottom: 12px;
		max-width: 320px;
	}
	.sj-cell-label { display: none; }

	@media (max-width: 767px) {
		.sj-accounts :global(thead) {
			position: absolute;
			width: 1px; overflow: hidden; clip-path: inset(50%);
		}
		.sj-accounts :global(table), .sj-accounts :global(tbody), .sj-accounts :global(tr) {
			display: block;
		}
		.sj-accounts :global(tr) {
			padding: var(--space-3);
			border-bottom: 1px solid var(--border-default);
		}
		.sj-accounts :global(.sj-table td) {
			display: flex;
			align-items: center;
			flex-wrap: wrap;
			gap: var(--space-2);
			padding: var(--space-1) 0;
			height: auto;
			border: none;
			white-space: normal;
			overflow-wrap: anywhere;
		}
		.sj-user-cell, .sj-action-group, .sj-action-buttons, .sj-actions {
			min-width: 0;
			max-width: 100%;
			flex-wrap: wrap;
		}
		.sj-user-meta { flex: 1 1 10rem; }
		.sj-cell-label, .sj-action-group-label {
			display: inline;
			font-size: var(--text-sm);
			color: var(--text-secondary);
		}
		.sj-action-group-label { flex-basis: 100%; }
	}
	.sj-user-cell {
		display: flex;
		align-items: center;
		gap: 8px;
	}
	.sj-protection-indicator {
		display: inline-flex;
		align-items: center;
		gap: 4px;
		cursor: default;
		border-radius: var(--radius-sm);
		outline-offset: 2px;
	}
	.sj-protection-indicator:focus-visible {
		outline: 2px solid var(--accent);
	}
	.sj-user-meta {
		display: flex;
		flex-direction: column;
		min-width: 0;
	}
	.sj-user-name {
		font-size: var(--text-sm);
		font-weight: 500;
		color: var(--text-primary);
	}
	.sj-user-email {
		font-size: var(--text-2xs);
		font-family: var(--font-mono);
		color: var(--text-caption);
	}
	.sj-ap-name { font-weight: var(--weight-medium); }
	.sj-actions {
		display: flex;
		flex-direction: column;
		align-items: flex-start;
		gap: 2px;
		row-gap: var(--space-2);
	}
	.sj-action-group {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-0-5);
	}
	.sj-action-group-label {
		font-size: var(--text-2xs);
		font-weight: var(--weight-semibold);
		text-transform: uppercase;
		letter-spacing: var(--tracking-caps);
		color: var(--text-caption);
		margin-right: var(--space-1);
	}
	.sj-action-buttons {
		display: inline-flex;
		flex-wrap: wrap;
		gap: var(--space-0-5);
	}
	.sj-dialog-form {
		display: flex;
		flex-direction: column;
		gap: 12px;
	}
	.sj-dialog-sub {
		color: var(--text-secondary);
		font-size: var(--text-sm);
		margin: 0 0 12px;
	}
	.sj-hint {
		font-size: var(--text-sm);
		color: var(--text-caption);
		margin: 0 0 12px;
	}
	.sj-retained-section {
		margin-top: var(--space-5);
	}
	.sj-retained-section h2 {
		margin: 0;
		font-size: var(--text-lg);
		color: var(--text-primary);
	}
	.sj-retained-head {
		display: flex;
		justify-content: space-between;
		align-items: flex-start;
		gap: var(--space-3);
		flex-wrap: wrap;
	}
	.sj-retained-head p {
		margin: var(--space-1) 0 var(--space-3);
		font-size: var(--text-sm);
		color: var(--text-caption);
	}
	.sj-retained-alert {
		display: flex;
		gap: var(--space-2);
		flex-wrap: wrap;
		align-items: center;
	}
	.sj-retained-loading { display: flex; align-items: center; gap: var(--space-2); margin-bottom: var(--space-3); color: var(--text-secondary); font-size: var(--text-sm); }
	.sj-retained-empty { margin: 0 0 var(--space-3); font-size: var(--text-sm); color: var(--text-caption); }
	.sj-alias-status { display: flex; align-items: center; gap: var(--space-2); margin: var(--space-2) 0; color: var(--text-secondary); font-size: var(--text-sm); }
	.sj-retained-list {
		list-style: none;
		padding: 0;
		margin: 0;
	}
	.sj-retained-list li {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-3);
		padding: var(--space-3);
		border-bottom: 1px solid var(--border-subtle);
	}
	.sj-retained-list li:last-child { border-bottom: 0; }
	.sj-retained-list li div { display: flex; flex-direction: column; min-width: 0; }
	.sj-retained-list li span { font-size: var(--text-sm); color: var(--text-caption); }
	.sj-lifecycle-summary {
		display: grid;
		grid-template-columns: repeat(2, minmax(0, 1fr));
		gap: var(--space-2);
		margin-bottom: var(--space-3);
	}
	.sj-lifecycle-summary div {
		display: flex;
		flex-direction: column;
		padding: var(--space-2) var(--space-3);
		border: 1px solid var(--border-subtle);
		border-radius: var(--radius-sm);
		background: var(--surface-sunken);
	}
	.sj-lifecycle-summary span { font-size: var(--text-sm); color: var(--text-caption); }
	.sj-lifecycle-summary strong { color: var(--text-primary); }
	.sj-import-result {
		background: var(--surface-sunken);
		border-radius: var(--radius-md);
		padding: 12px;
		margin-bottom: 12px;
		font-size: var(--text-sm);
	}
	.sj-import-ok { color: var(--success-fg); margin: 0; }
	.sj-import-fail { color: var(--danger-fg); margin: 4px 0 0; }
	.sj-alias-add {
		display: flex;
		gap: 8px;
		align-items: flex-end;
		margin-bottom: 12px;
	}
	.sj-alias-list {
		list-style: none;
		padding: 0;
		margin: 0;
		max-height: 200px;
		overflow-y: auto;
	}
	.sj-alias-list li {
		display: flex;
		justify-content: space-between;
		align-items: center;
		padding: 6px 0;
		border-bottom: 1px solid var(--border-subtle);
		font-size: var(--text-sm);
	}
	.sj-quota-stats {
		display: grid;
		grid-template-columns: 1fr 1fr;
		gap: 12px;
		margin-bottom: 12px;
	}
	.sj-quota-stat {
		background: var(--surface-sunken);
		border: 1px solid var(--border-subtle);
		border-radius: var(--radius-sm);
		padding: 10px 12px;
		display: flex;
		flex-direction: column;
		gap: 4px;
	}
	.sj-quota-label {
		font-size: var(--text-xs);
		color: var(--text-tertiary);
		text-transform: uppercase;
		letter-spacing: var(--tracking-caps);
	}
	.sj-quota-value {
		font-size: var(--text-md);
		font-weight: 600;
		color: var(--text-primary);
	}
	.sj-quota-total {
		font-size: var(--text-sm);
		font-weight: 400;
		color: var(--text-tertiary);
	}
	.sj-field-error {
		color: var(--danger-fg);
		font-size: var(--text-xs);
		margin: 0 0 4px;
	}
	.alert {
		padding: 8px 12px;
		border-radius: var(--radius-sm);
		margin-bottom: 12px;
		font-size: var(--text-sm);
	}
	.alert-danger {
		background: var(--danger-bg);
		color: var(--danger-fg);
		border: 1px solid var(--danger-fg);
	}
	.form-group select {
		width: 100%;
		height: var(--control-height);
		padding: 0 10px;
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		background: var(--surface-card);
		color: var(--text-primary);
		font: var(--font-sans);
		font-size: var(--text-sm);
	}
	.form-group select:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}
</style>
