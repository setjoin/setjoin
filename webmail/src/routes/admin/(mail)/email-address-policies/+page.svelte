<svelte:options runes={true} />

<script module lang="ts">
	type ApplyStatus = 'idle' | 'enqueueing' | 'running' | 'done' | 'enqueueFailed' | 'jobFailed' | 'statusUnknown';
	type PersistedApplyState = {
		jobId: number | null;
		policyId: number | null;
		policyName: string | null;
		status: ApplyStatus;
		error: string;
		applied: number;
		total: number | null;
	};
	const activeApplyListeners: Record<string, ((state: PersistedApplyState) => void) | undefined> = Object.create(null);
	let eaAuthTeardownEpoch = 0;
	let eaGlobalTeardownRegistered = false;
</script>

<script lang="ts">
	import { onMount, onDestroy } from 'svelte';
	import {
		adminListEAPolicies,
		adminCreateEAPolicy,
		adminUpdateEAPolicy,
		adminDeleteEAPolicy,
		adminReorderEAPolicies,
		adminPreviewEAPolicy,
		adminApplyEAPolicy,
		adminApplyStatusEAPolicy,
		adminMatchCountEAPolicy,
		adminDomainList,
		adminUserList,
		adminMailboxList,
		adminDeptTree,
		type EmailAddressPolicy,
		type EmailAddressPolicyInput,
		type Domain,
		type AdminUser,
		type TreeNode,
	} from '$lib/admin/client';
	import { parseError } from '$lib/errors';
	import { adminPermissions, hasPermission, user, registerAuthSessionTeardown } from '$lib/stores/auth';
	import { t, locale } from '$lib/i18n';
	import {
		Card, Table, Badge, Button, Input, Textarea, Checkbox, Select, Switch,
		Dialog, EmptyState, ListSkeleton, Spinner, Progress,
		type TableColumn,
	} from '$lib/components/ui';
	import Icon from '$lib/components/Icon.svelte';
	import { useUnsavedGuard } from '$lib/composables/unsaved-guard.svelte';
	import UnsavedGuardDialog from '$lib/composables/UnsavedGuardDialog.svelte';

	// $locale subscription keeps t() reactive across locale switches.
	$locale;

	const MAILBOX_TYPES = ['personal', 'shared', 'room', 'equipment', 'distribution'] as const;
	type MailboxType = (typeof MAILBOX_TYPES)[number];

	// ── List state ──
	let policies = $state<EmailAddressPolicy[]>([]);
	let loading = $state(true);
	let error = $state(''); // action error (e.g. reorder)
	let listError = $state(''); // policy-list load error

	// ── Data sources (loaded once) ──
	let domains = $state<Domain[]>([]);
	let domainsError = $state('');
	let departments = $state<string[]>([]);
	let departmentsError = $state('');

	// ── Editor state ──
	let showEditor = $state(false);
	let showDiscardConfirm = $state(false);
	let editing = $state<EmailAddressPolicy | null>(null);
	let saving = $state(false);
	let saveError = $state('');

	let fName = $state('');
	let fPriority = $state('100');
	const priorityValid = $derived(/^-?\d+$/.test(fPriority) && Number.isSafeInteger(Number(fPriority)));
	let fEnabled = $state(true);
	let fOverwrite = $state(false);
	let fPrimaryTemplate = $state('');
	let fAdditionalTemplates = $state(''); // newline-separated in the textarea
	let fDuplicateResolution = $state('numeric_suffix');
	let editorDirty = $state(false);

	// Conditions
	let condDepartment = $state<string[]>([]);
	// Keep the selection when domain names load late or need a retry.
	let condDomainIds = $state<number[]>([]);
	let condMailboxType = $state<string[]>([]);
	let condAdOu = $state('');

	// ── DR4: overwrite confirm ──
	let overwriteConfirmed = $state(false);

	// ── DR3: live preview ──
	let sampleQuery = $state('');
	let sampleResults = $state<AdminUser[]>([]);
	let sampleUser = $state<AdminUser | null>(null);
	let sampleSearching = $state(false);
	let sampleSearchError = $state('');
	let sampleSearched = $state(false);
	let sampleSearchSeq = 0;
	let preview = $state<{ primary: string; additionals: string[]; collided: boolean; suffix: string } | null>(null);
	let previewing = $state(false);
	let previewError = $state('');
	let previewSeq = 0;

	// ── DR3: live match count ──
	let matchCount = $state<number | null>(null);
	let matchCounting = $state(false);
	let matchCountError = $state('');
	let matchSeq = 0;

	// ── Delete confirm ──
	let showDelete = $state(false);
	let deleteTarget = $state<EmailAddressPolicy | null>(null);
	let deleting = $state(false);
	let deleteError = $state('');

	// ── Apply flow ──
	let applyJobId = $state<number | null>(null);
	let applyStatus = $state<ApplyStatus>('idle');
	let applyApplied = $state(0);
	let applyTotal = $state<number | null>(null);
	let applyError = $state('');
	let applyPolicyId = $state<number | null>(null); // null = apply all
	let applyPolicyName = $state<string | null>(null);
	let applyTimer: ReturnType<typeof setTimeout> | null = null;
	let applyPollSeq = 0;
	let applyConfirm = $state<{ policyId: number | null; policy: EmailAddressPolicy | null } | null>(null);
	let applyMatchCount = $state<number | null>(null);
	let applyMatchCounting = $state(false);
	let applyMatchError = $state('');
	let applyMatchSeq = 0;
	let applyConfirmUsesEditorCount = $state(false);
	const confirmMatchCounting = $derived(applyConfirmUsesEditorCount ? matchCounting : applyMatchCounting);
	const confirmMatchCount = $derived(applyConfirmUsesEditorCount ? matchCount : applyMatchCount);
	const confirmMatchError = $derived(applyConfirmUsesEditorCount ? matchCountError : applyMatchError);
	let destroyed = false;
	let authTornDown = false;
	const canWrite = $derived(hasPermission($adminPermissions, 'identity.write'));
	const applyLocked = $derived(applyStatus === 'enqueueing' || applyStatus === 'running' || applyStatus === 'statusUnknown');
	const applyPanelIsError = $derived(
		applyStatus === 'enqueueFailed' || applyStatus === 'jobFailed' || applyStatus === 'statusUnknown'
	);
	const unsavedGuard = useUnsavedGuard(() => showEditor && editorDirty);

	function applyStorageKey(): string | null {
		const acct = $user?.email?.trim().toLowerCase();
		if (!acct || typeof sessionStorage === 'undefined') return null;
		return `setjoin:eap-apply:${acct}`;
	}

	function persistApplyState() {
		const key = applyStorageKey();
		if (!key) return;
		if (applyStatus === 'idle') {
			sessionStorage.removeItem(key);
			return;
		}
		const payload: PersistedApplyState = {
			jobId: applyJobId,
			policyId: applyPolicyId,
			policyName: applyPolicyName,
			status: applyStatus,
			error: applyError,
			applied: applyApplied,
			total: applyTotal,
		};
		try { sessionStorage.setItem(key, JSON.stringify(payload)); } catch { /* quota ignored */ }
	}

	function clearPersistedApplyState() {
		const key = applyStorageKey();
		if (!key) return;
		try { sessionStorage.removeItem(key); } catch { /* ignore */ }
	}

	function hydrateApplyState() {
		const key = applyStorageKey();
		if (!key) return;
		let raw: string | null = null;
		try { raw = sessionStorage.getItem(key); } catch { return; }
		if (!raw) return;
		try {
			const parsed = JSON.parse(raw) as Partial<PersistedApplyState> | null;
			if (!parsed || typeof parsed !== 'object') return;
			const validStatuses: ApplyStatus[] = ['enqueueing', 'running', 'done', 'enqueueFailed', 'jobFailed', 'statusUnknown'];
			if (typeof parsed.status !== 'string' || !validStatuses.includes(parsed.status as ApplyStatus)) return;
			const jobId = typeof parsed.jobId === 'number' && Number.isSafeInteger(parsed.jobId) && parsed.jobId > 0 ? parsed.jobId : null;
			applyJobId = jobId;
			applyPolicyId = typeof parsed.policyId === 'number' && Number.isSafeInteger(parsed.policyId) ? parsed.policyId : null;
			applyPolicyName = typeof parsed.policyName === 'string' ? parsed.policyName : null;
			applyError = typeof parsed.error === 'string' ? parsed.error : '';
			applyApplied = typeof parsed.applied === 'number' && Number.isSafeInteger(parsed.applied) && parsed.applied >= 0 ? parsed.applied : 0;
			applyTotal = typeof parsed.total === 'number' && Number.isSafeInteger(parsed.total) && parsed.total >= 0 ? parsed.total : null;
			// If a previous mount navigated away mid-enqueue without a confirmed jobId, fail closed to statusUnknown.
			if (parsed.status === 'enqueueing' && jobId === null) {
				applyStatus = 'statusUnknown';
			} else if (parsed.status === 'running' && jobId === null) {
				applyStatus = 'statusUnknown';
			} else {
				applyStatus = parsed.status as ApplyStatus;
			}
			if (applyStatus === 'running' && jobId !== null) {
				schedulePoll(jobId);
			}
		} catch {
			clearPersistedApplyState();
		}
	}

	let teardownApplyAuth: (() => void) | null = null;
	let registeredApplyKey: string | null = null;
	let registeredApplyListener: ((state: PersistedApplyState) => void) | null = null;

	function applyPersistedPayload(parsed: PersistedApplyState) {
		if (destroyed || authTornDown) return;
		const jobId = typeof parsed.jobId === 'number' && Number.isSafeInteger(parsed.jobId) && parsed.jobId > 0 ? parsed.jobId : null;
		applyJobId = jobId;
		applyPolicyId = typeof parsed.policyId === 'number' && Number.isSafeInteger(parsed.policyId) ? parsed.policyId : null;
		applyPolicyName = typeof parsed.policyName === 'string' ? parsed.policyName : null;
		applyError = typeof parsed.error === 'string' ? parsed.error : '';
		applyApplied = typeof parsed.applied === 'number' && Number.isSafeInteger(parsed.applied) && parsed.applied >= 0 ? parsed.applied : 0;
		applyTotal = typeof parsed.total === 'number' && Number.isSafeInteger(parsed.total) && parsed.total >= 0 ? parsed.total : null;
		applyStatus = (parsed.status === 'enqueueing' || parsed.status === 'running') && jobId === null ? 'statusUnknown' : parsed.status;
		if (applyStatus === 'running' && jobId !== null) {
			schedulePoll(jobId);
		}
	}

	onMount(() => {
		hydrateApplyState();
		const key = applyStorageKey();
		if (key) {
			const listener = (payload: PersistedApplyState) => {
				if (applyStatus === 'statusUnknown' && applyJobId === null) {
					applyPersistedPayload(payload);
				}
			};
			registeredApplyKey = key;
			registeredApplyListener = listener;
			activeApplyListeners[key] = listener;
		}
		if (!eaGlobalTeardownRegistered) {
			eaGlobalTeardownRegistered = true;
			registerAuthSessionTeardown(() => {
				eaAuthTeardownEpoch += 1;
			});
		}
		teardownApplyAuth = registerAuthSessionTeardown(() => {
			authTornDown = true;
			if (applyTimer) { clearTimeout(applyTimer); applyTimer = null; }
			applyPollSeq += 1;
			resetApplyMatchCount();
			clearPersistedApplyState();
			applyJobId = null;
			applyStatus = 'idle';
			applyError = '';
			applyApplied = 0;
			applyTotal = null;
			applyPolicyId = null;
			applyPolicyName = null;
		});
		load();
		loadSources();
	});

	onDestroy(() => {
		destroyed = true;
		if (registeredApplyKey && registeredApplyListener && activeApplyListeners[registeredApplyKey] === registeredApplyListener) {
			delete activeApplyListeners[registeredApplyKey];
		}
		registeredApplyKey = null;
		registeredApplyListener = null;
		teardownApplyAuth?.();
		teardownApplyAuth = null;
		if (matchTimer) { clearTimeout(matchTimer); matchTimer = null; }
		if (sampleTimer) { clearTimeout(sampleTimer); sampleTimer = null; }
		if (applyTimer) { clearTimeout(applyTimer); applyTimer = null; }
		sampleSearchSeq += 1;
		matchSeq += 1;
		previewSeq += 1;
		applyPollSeq += 1;
		resetApplyMatchCount();
	});

	async function load() {
		loading = true;
		listError = '';
		try {
			policies = await adminListEAPolicies();
		} catch (e) {
			listError = parseError(e).message;
		} finally {
			loading = false;
		}
	}

	function retryLoad() {
		error = '';
		void load();
	}

	async function loadSources() {
		await Promise.all([loadDomains(), loadDepartments()]);
	}

	async function loadDepartments() {
		departmentsError = '';
		try {
			const tree = await adminDeptTree();
			departments = flattenDeptNames(tree);
		} catch (e) {
			departments = [];
			departmentsError = parseError(e).message;
		}
	}

	async function loadDomains() {
		domainsError = '';
		try {
			domains = await adminDomainList();
		} catch (e) {
			domains = [];
			domainsError = parseError(e).message;
		}
	}

	function flattenDeptNames(nodes: TreeNode[]): string[] {
		const out: string[] = [];
		const walk = (ns: TreeNode[]) => {
			for (const n of ns) {
				out.push(n.name);
				if (n.children?.length) walk(n.children);
			}
		};
		walk(nodes);
		// De-dup, keep stable order.
		return Array.from(new Set(out));
	}

	function domainNameById(id: number): string {
		return domains.find((d) => d.id === id)?.name ?? `#${id}`;
	}

	// ── Editor open/close ──
	function openNew() {
		if (!canWrite) return;
		editing = null;
		fName = '';
		fPriority = String(policies.length > 0 ? Math.max(...policies.map((p) => p.priority)) + 10 : 100);
		fEnabled = true;
		fOverwrite = false;
		fPrimaryTemplate = '{first_initial}{surname}@{domain}';
		fAdditionalTemplates = '';
		fDuplicateResolution = 'numeric_suffix';
		condDepartment = [];
		condDomainIds = [];
		condMailboxType = [];
		condAdOu = '';
		resetEditorTransient();
		editorDirty = false;
		showEditor = true;
	}

	function openEdit(p: EmailAddressPolicy) {
		if (!canWrite || listError) return;
		editing = p;
		fName = p.name;
		fPriority = String(p.priority);
		fEnabled = p.enabled;
		fOverwrite = p.overwriteDirectoryAddress;
		fPrimaryTemplate = p.primaryTemplate;
		fAdditionalTemplates = (p.additionalTemplates ?? []).join('\n');
		fDuplicateResolution = p.duplicateResolution || 'numeric_suffix';
		condDepartment = [...(p.condDepartment ?? [])];
		condDomainIds = [...(p.condDomainIds ?? [])];
		condMailboxType = [...(p.condMailboxType ?? [])];
		condAdOu = (p.condAdOu ?? []).join(', ');
		resetEditorTransient();
		// An already-overwriting saved policy counts as previously confirmed.
		overwriteConfirmed = p.overwriteDirectoryAddress;
		editorDirty = false;
		showEditor = true;
		void runMatchCount();
	}

	function resetEditorTransient() {
		saveError = '';
		overwriteConfirmed = false;
		if (sampleTimer) { clearTimeout(sampleTimer); sampleTimer = null; }
		if (matchTimer) { clearTimeout(matchTimer); matchTimer = null; }
		sampleQuery = '';
		sampleResults = [];
		sampleUser = null;
		sampleSearching = false;
		sampleSearchError = '';
		sampleSearched = false;
		sampleSearchSeq += 1;
		preview = null;
		previewError = '';
		previewing = false;
		previewSeq += 1;
		matchCount = null;
		matchCountError = '';
		matchCounting = false;
		matchSeq += 1;
	}

	function closeEditor() {
		resetEditorTransient();
		showEditor = false;
		editing = null;
		editorDirty = false;
		showDiscardConfirm = false;
		applyConfirm = null;
		resetApplyMatchCount();
	}

	function requestCloseEditor() {
		if (saving) return;
		if (editorDirty) {
			showDiscardConfirm = true;
			return;
		}
		closeEditor();
	}

	function keepEditing() {
		showDiscardConfirm = false;
	}

	function discardEditorChanges() {
		if (saving) return;
		showDiscardConfirm = false;
		closeEditor();
	}

	// ── Save ──
	function parseAdditional(): string[] {
		return fAdditionalTemplates
			.split('\n')
			.map((s) => s.trim())
			.filter(Boolean);
	}

	function parseAdOu(): string[] {
		if (editing?.condAdOu && condAdOu === editing.condAdOu.join(', ')) return editing.condAdOu;
		return condAdOu
			.split(',')
			.map((s) => s.trim())
			.filter(Boolean);
	}

	function buildConditions() {
		const adOu = parseAdOu();
		return {
			condDepartment: condDepartment.length ? condDepartment : null,
			condDomainIds: condDomainIds.length ? condDomainIds : null,
			condMailboxType: condMailboxType.length ? condMailboxType : null,
			condAdOu: adOu.length ? adOu : null,
		};
	}

	function buildInput(): EmailAddressPolicyInput {
		return {
			name: fName.trim(),
			priority: Number(fPriority),
			enabled: fEnabled,
			overwriteDirectoryAddress: fOverwrite,
			primaryTemplate: fPrimaryTemplate.trim(),
			additionalTemplates: parseAdditional(),
			duplicateResolution: fDuplicateResolution,
			...buildConditions(),
		};
	}

	async function save() {
		if (!canWrite || saving || !priorityValid) return;
		if (!fName.trim()) { saveError = t('admin.eap.name') + ' — required'; return; }
		if (!fPrimaryTemplate.trim()) { saveError = t('admin.eap.primary_template') + ' — required'; return; }
		if (fOverwrite && !overwriteConfirmed) { saveError = t('admin.eap.override_warning'); return; }
		saving = true;
		saveError = '';
		try {
			const input = buildInput();
			if (editing) {
				await adminUpdateEAPolicy(editing.id, input);
			} else {
				await adminCreateEAPolicy(input);
			}
			closeEditor();
			await load();
		} catch (e) {
			// Surfaces backend 409 duplicate-priority / 400 invalid-template messages.
			saveError = parseError(e).message;
		} finally {
			saving = false;
		}
	}

	// ── Reorder (DR5: a11y labels) ──
	let reordering = $state(false);
	async function move(index: number, dir: -1 | 1) {
		if (!canWrite || reordering) return;
		const to = index + dir;
		if (to < 0 || to >= policies.length) return;
		const prev = policies;
		const next = [...policies];
		[next[index], next[to]] = [next[to], next[index]];
		policies = next;
		reordering = true;
		error = '';
		try {
			try {
				await adminReorderEAPolicies(next.map((p) => p.id));
			} catch (e) {
				policies = prev;
				error = parseError(e).message;
				await load();
				return;
			}
			await load();
		} finally {
			reordering = false;
		}
	}

	// ── Delete ──
	function askDelete(p: EmailAddressPolicy) {
		if (!canWrite) return;
		deleteTarget = p;
		deleteError = '';
		showDelete = true;
	}

	function closeDelete() {
		if (deleting) return;
		showDelete = false;
		deleteTarget = null;
		deleteError = '';
	}

	async function confirmDelete() {
		if (!canWrite || deleting || !deleteTarget) return;
		deleting = true;
		deleteError = '';
		try {
			await adminDeleteEAPolicy(deleteTarget.id);
			showDelete = false;
			deleteTarget = null;
			deleteError = '';
			await load();
		} catch (e) {
			deleteError = parseError(e).message;
		} finally {
			deleting = false;
		}
	}

	// ── DR3: debounced match count ──
	let matchTimer: ReturnType<typeof setTimeout> | null = null;
	function scheduleMatchCount() {
		if (matchTimer) clearTimeout(matchTimer);
		matchCount = null;
		matchCountError = '';
		matchCounting = true;
		const seq = ++matchSeq;
		matchTimer = setTimeout(() => {
			matchTimer = null;
			void runMatchCount(seq);
		}, 400);
	}

	function conditionsFromPolicy(policy: EmailAddressPolicy) {
		return {
			condDepartment: policy.condDepartment?.length ? policy.condDepartment : null,
			condDomainIds: policy.condDomainIds?.length ? policy.condDomainIds : null,
			condMailboxType: policy.condMailboxType?.length ? policy.condMailboxType : null,
			condAdOu: policy.condAdOu?.length ? policy.condAdOu : null,
		};
	}

	async function runMatchCount(pendingSeq?: number) {
		if (pendingSeq !== undefined && pendingSeq !== matchSeq) return;
		if (matchTimer) { clearTimeout(matchTimer); matchTimer = null; }
		const seq = pendingSeq ?? ++matchSeq;
		matchCounting = true;
		matchCountError = '';
		try {
			const res = await adminMatchCountEAPolicy(buildConditions());
			if (seq !== matchSeq) return;
			matchCount = res.count;
		} catch (e) {
			if (seq !== matchSeq) return;
			matchCount = null;
			matchCountError = parseError(e).message || t('admin.eap.match_count_unknown');
		} finally {
			if (seq === matchSeq) matchCounting = false;
		}
	}

	function resetApplyMatchCount() {
		applyMatchSeq += 1;
		applyMatchCounting = false;
		applyMatchCount = null;
		applyMatchError = '';
		applyConfirmUsesEditorCount = false;
	}

	async function runApplyMatchCount(policy: EmailAddressPolicy) {
		const seq = ++applyMatchSeq;
		applyMatchCounting = true;
		applyMatchCount = null;
		applyMatchError = '';
		try {
			const res = await adminMatchCountEAPolicy(conditionsFromPolicy(policy));
			if (seq !== applyMatchSeq) return;
			applyMatchCount = res.count;
		} catch (e) {
			if (seq !== applyMatchSeq) return;
			applyMatchCount = null;
			applyMatchError = parseError(e).message || t('admin.eap.match_count_unknown');
		} finally {
			if (seq === applyMatchSeq) applyMatchCounting = false;
		}
	}

	// ── DR3: sample-user search + live preview ──
	let sampleTimer: ReturnType<typeof setTimeout> | null = null;
	function onSampleQuery(v: string) {
		sampleQuery = v;
		sampleSearchError = '';
		sampleSearched = false;
		sampleResults = [];
		sampleSearchSeq += 1;
		sampleSearching = false;
		if (sampleTimer) clearTimeout(sampleTimer);
		sampleTimer = setTimeout(() => {
			sampleTimer = null;
			void searchSample();
		}, 350);
	}

	async function searchSample() {
		const q = sampleQuery.trim();
		if (!q) {
			sampleResults = [];
			sampleSearched = false;
			sampleSearchError = '';
			sampleSearching = false;
			return;
		}
		const seq = ++sampleSearchSeq;
		sampleSearching = true;
		sampleSearchError = '';
		sampleSearched = false;
		sampleResults = [];
		try {
			const list = await adminUserList(q, 8);
			if (seq !== sampleSearchSeq) return;
			sampleResults = Array.isArray(list) ? list : [];
			sampleSearched = true;
		} catch (e) {
			if (seq !== sampleSearchSeq) return;
			sampleResults = [];
			sampleSearchError = parseError(e).message || t('admin.eap.sample_search_failed');
		} finally {
			if (seq === sampleSearchSeq) sampleSearching = false;
		}
	}

	async function pickSample(u: AdminUser) {
		sampleUser = u;
		sampleResults = [];
		sampleSearchError = '';
		sampleSearched = false;
		sampleQuery = u.email;
		await runPreview();
	}

	function clearPreview() {
		previewSeq += 1;
		preview = null;
		previewError = '';
		previewing = false;
	}

	async function runPreview() {
		const seq = ++previewSeq;
		preview = null;
		previewError = '';
		if (!editing || !sampleUser || editorDirty) {
			previewing = false;
			return; // only for saved policies w/ a chosen user and no unsaved edits
		}
		const policy = editing;
		const user = sampleUser;
		previewing = true;
		try {
			const mbs = await adminMailboxList(undefined, user.id);
			if (seq !== previewSeq || editing !== policy || sampleUser !== user) return;
			const primaryMb = mbs.find((m) => m.isPrimary) ?? mbs[0];
			if (!primaryMb) { previewError = 'User has no mailbox'; return; }
			const result = await adminPreviewEAPolicy(policy.id, user.id, primaryMb.id);
			if (seq !== previewSeq || editing !== policy || sampleUser !== user) return;
			preview = result;
		} catch (e) {
			if (seq !== previewSeq || editing !== policy || sampleUser !== user) return;
			previewError = parseError(e).message;
		} finally {
			if (seq === previewSeq) previewing = false;
		}
	}

	// ── DR4 + DR2: apply flow ──
	function requestApply(policyId: number | null, policy: EmailAddressPolicy | null = null) {
		if (!canWrite || saving || applyLocked || loading || Boolean(listError)) return;
		if (policyId !== null && showEditor && editorDirty) return;
		const targetPolicy = policy ?? (policyId !== null ? policies.find((p) => p.id === policyId) ?? null : null);
		resetApplyMatchCount();
		applyConfirm = { policyId, policy: targetPolicy };
		if (policyId !== null) {
			if (showEditor && editing?.id === policyId && !editorDirty) {
				applyConfirmUsesEditorCount = true;
			} else if (targetPolicy) {
				void runApplyMatchCount(targetPolicy);
			}
		}
	}

	function cancelApplyConfirm() {
		applyConfirm = null;
		resetApplyMatchCount();
	}

	function confirmApply() {
		if (!canWrite || !applyConfirm || applyLocked || loading || Boolean(listError)) return;
		if (applyConfirm.policyId !== null && confirmMatchCounting) return;
		const { policyId } = applyConfirm;
		applyConfirm = null;
		resetApplyMatchCount();
		startApply(policyId);
	}

	function startApply(policyId: number | null) {
		if (!canWrite || applyLocked) return;
		if (policyId !== null && showEditor && editorDirty) return;
		applyPolicyId = policyId;
		applyPolicyName = policyId !== null ? (policies.find((p) => p.id === policyId)?.name ?? null) : null;
		applyError = '';
		applyApplied = 0;
		applyTotal = null;
		applyJobId = null;
		applyStatus = 'enqueueing';
		persistApplyState();
		void enqueueApply(policyId);
	}

	async function enqueueApply(policyId: number | null) {
		const storageKey = applyStorageKey();
		const capturedPolicyId = policyId;
		const capturedPolicyName = applyPolicyName;
		const launchAuthEpoch = eaAuthTeardownEpoch;
		const writeDetached = (payload: PersistedApplyState) => {
			if (authTornDown || launchAuthEpoch !== eaAuthTeardownEpoch || !storageKey || typeof sessionStorage === 'undefined') return;
			try { sessionStorage.setItem(storageKey, JSON.stringify(payload)); } catch { /* quota ignored */ }
			activeApplyListeners[storageKey]?.(payload);
		};
		try {
			const res = (await adminApplyEAPolicy(policyId ?? undefined)) as { jobId?: unknown } | null | undefined;
			const jobId = res?.jobId;
			const validJobId = typeof jobId === 'number' && Number.isSafeInteger(jobId) && jobId > 0;
			if (destroyed) {
				if (!authTornDown && launchAuthEpoch === eaAuthTeardownEpoch) {
					writeDetached({
						jobId: validJobId ? jobId : null,
						policyId: capturedPolicyId,
						policyName: capturedPolicyName,
						status: validJobId ? 'running' : 'statusUnknown',
						error: '',
						applied: 0,
						total: null,
					});
				}
				return;
			}
			if (applyStatus !== 'enqueueing') return;
			if (!validJobId) {
				// Server may have accepted the enqueue despite a malformed receipt; lock resubmission.
				applyStatus = 'statusUnknown';
				applyError = '';
				persistApplyState();
				return;
			}
			applyJobId = jobId;
			applyStatus = 'running';
			applyError = '';
			persistApplyState();
			schedulePoll(jobId);
		} catch (e) {
			const status =
				e && typeof e === 'object' && 'status' in e && typeof (e as { status: unknown }).status === 'number'
					? (e as { status: number }).status
					: null;
			// Only definite 4xx rejections are safe to treat as not-accepted; lost/5xx stay locked.
			const nextStatus: ApplyStatus = status !== null && status >= 400 && status < 500 ? 'enqueueFailed' : 'statusUnknown';
			const nextError = parseError(e).message;
			if (destroyed) {
				if (!authTornDown && launchAuthEpoch === eaAuthTeardownEpoch) {
					writeDetached({
						jobId: null,
						policyId: capturedPolicyId,
						policyName: capturedPolicyName,
						status: nextStatus,
						error: nextError,
						applied: 0,
						total: null,
					});
				}
				return;
			}
			if (applyStatus !== 'enqueueing') return;
			applyStatus = nextStatus;
			applyError = nextError;
			persistApplyState();
		}
	}

	function schedulePoll(jobId: number) {
		if (applyTimer) clearTimeout(applyTimer);
		applyTimer = setTimeout(() => {
			applyTimer = null;
			void fetchApplyStatus(jobId);
		}, 1500);
	}

	type ApplyStatusPayload = {
		status: 'queued' | 'pending' | 'running' | 'done' | 'completed' | 'error' | 'failed';
		applied: number;
		total: number | null;
		error: string | null;
	};

	function parseApplyStatusPayload(raw: unknown): ApplyStatusPayload | null {
		if (!raw || typeof raw !== 'object') return null;
		const record = raw as Record<string, unknown>;
		if (typeof record.status !== 'string') return null;
		const status = record.status.trim();
		if (!['queued', 'pending', 'running', 'done', 'completed', 'error', 'failed'].includes(status)) {
			return null;
		}
		const applied = record.applied;
		if (typeof applied !== 'number' || !Number.isSafeInteger(applied) || applied < 0) {
			return null;
		}
		const total = record.total;
		if (
			total !== null &&
			(typeof total !== 'number' || !Number.isSafeInteger(total) || total < 0)
		) {
			return null;
		}
		if (record.error !== null && record.error !== undefined && typeof record.error !== 'string') {
			return null;
		}
		return {
			status: status as ApplyStatusPayload['status'],
			applied,
			total: total as number | null,
			error: typeof record.error === 'string' ? record.error : null,
		};
	}

	async function fetchApplyStatus(jobId: number) {
		if (applyJobId !== jobId) return;
		const seq = ++applyPollSeq;
		try {
			const s = await adminApplyStatusEAPolicy(jobId) as unknown;
			if (seq !== applyPollSeq || applyJobId !== jobId) return;
			const parsed = parseApplyStatusPayload(s);
			if (!parsed) {
				applyStatus = 'statusUnknown';
				applyError = '';
				if (applyTimer) { clearTimeout(applyTimer); applyTimer = null; }
				persistApplyState();
				return;
			}
			applyApplied = parsed.applied;
			applyTotal = parsed.total;
			if (parsed.status === 'done' || parsed.status === 'completed') {
				applyStatus = 'done';
				if (applyTimer) { clearTimeout(applyTimer); applyTimer = null; }
				persistApplyState();
				await load();
			} else if (parsed.status === 'error' || parsed.status === 'failed') {
				applyStatus = 'jobFailed';
				applyError = parsed.error || '';
				if (applyTimer) { clearTimeout(applyTimer); applyTimer = null; }
				persistApplyState();
			} else {
				applyStatus = 'running';
				persistApplyState();
				schedulePoll(jobId);
			}
		} catch (e) {
			if (seq !== applyPollSeq || applyJobId !== jobId) return;
			applyStatus = 'statusUnknown';
			applyError = parseError(e).message;
			if (applyTimer) { clearTimeout(applyTimer); applyTimer = null; }
			persistApplyState();
		}
	}

	function retryApplyStatus() {
		if (!canWrite || applyStatus !== 'statusUnknown' || applyJobId === null) return;
		const jobId = applyJobId;
		applyStatus = 'running';
		applyError = '';
		if (applyTimer) { clearTimeout(applyTimer); applyTimer = null; }
		persistApplyState();
		void fetchApplyStatus(jobId);
	}

	function retryApply() {
		if (!canWrite || applyLocked || loading || Boolean(listError)) return;
		if (applyStatus !== 'enqueueFailed' && applyStatus !== 'jobFailed') return;
		if (applyPolicyId !== null) {
			const policy = policies.find((p) => p.id === applyPolicyId) ?? null;
			if (!policy) {
				// Never silently fall back to the Apply-All dialog when retrying a deleted policy.
				applyError = `Policy #${applyPolicyId}${applyPolicyName ? ` (${applyPolicyName})` : ''} is no longer available. Refresh the list before retrying.`;
				persistApplyState();
				return;
			}
			requestApply(applyPolicyId, policy);
			return;
		}
		requestApply(null, null);
	}

	function dismissApply() {
		// Never discard a statusUnknown job ID or lock (even if write permission temporarily drops)
		// because restoring permission must not permit duplicate submission before confirmation.
		if (applyStatus === 'statusUnknown' || applyLocked) {
			return;
		}
		if (applyTimer) clearTimeout(applyTimer);
		applyTimer = null;
		applyPollSeq += 1;
		applyJobId = null;
		applyStatus = 'idle';
		applyError = '';
		applyApplied = 0;
		applyTotal = null;
		applyPolicyId = null;
		applyPolicyName = null;
		clearPersistedApplyState();
	}

	// ── Condition toggles ──
	function editorChanged(kind: 'condition' | 'template' | 'other') {
		clearPreview();
		editorDirty = true;
		if (kind !== 'other' && fOverwrite) overwriteConfirmed = false;
		if (kind === 'condition') scheduleMatchCount();
	}

	function toggleMailboxType(ty: MailboxType, on: boolean) {
		if (on) {
			if (!condMailboxType.includes(ty)) condMailboxType = [...condMailboxType, ty];
		} else {
			condMailboxType = condMailboxType.filter((x) => x !== ty);
		}
		editorChanged('condition');
	}

	function toggleDept(name: string, on: boolean) {
		if (on) {
			if (!condDepartment.includes(name)) condDepartment = [...condDepartment, name];
		} else {
			condDepartment = condDepartment.filter((x) => x !== name);
		}
		editorChanged('condition');
	}

	function toggleDomain(id: number, on: boolean) {
		if (on) {
			if (!condDomainIds.includes(id)) condDomainIds = [...condDomainIds, id];
		} else {
			condDomainIds = condDomainIds.filter((x) => x !== id);
		}
		editorChanged('condition');
	}

	function onOverwriteChange(on: boolean) {
		fOverwrite = on;
		editorDirty = true;
		overwriteConfirmed = false; // toggling either way needs explicit confirm on re-enable
		clearPreview();
		if (on) {
			if (matchTimer) { clearTimeout(matchTimer); matchTimer = null; }
			void runMatchCount();
		}
	}

	function versionText(policy: EmailAddressPolicy): string {
		if (policy.updatedAt) {
			const parsed = new Date(policy.updatedAt);
			if (!Number.isNaN(parsed.getTime())) {
				return t('admin.eap.saved_version', { date: parsed.toLocaleString() });
			}
		}
		return t('admin.eap.saved_version_unknown');
	}

	function applyConfirmMatchText(): string {
		if (confirmMatchCounting) return t('admin.eap.apply_confirm_match_counting');
		if (confirmMatchError || confirmMatchCount === null) return t('admin.eap.apply_confirm_match_unknown');
		return t('admin.eap.apply_confirm_match_known', { n: String(confirmMatchCount) });
	}

	const COLUMNS: TableColumn[] = [
		{ key: 'priority', label: '#', sortable: false, width: '48px' },
		{ key: 'name', label: t('admin.eap.name'), sortable: false },
		{ key: 'template', label: t('admin.eap.primary_template'), sortable: false },
		{ key: 'conditions', label: 'Conditions', sortable: false },
		{ key: 'enabled', label: t('admin.eap.enabled'), sortable: false },
		{ key: 'actions', label: '', sortable: false },
	];

	function condSummary(p: EmailAddressPolicy): string {
		const parts: string[] = [];
		if (p.condDepartment?.length) parts.push(`dept: ${p.condDepartment.join(', ')}`);
		if (p.condDomainIds?.length) parts.push(`domain: ${p.condDomainIds.map(domainNameById).join(', ')}`);
		if (p.condMailboxType?.length) parts.push(`type: ${p.condMailboxType.join(', ')}`);
		if (p.condAdOu?.length) parts.push(`OU: ${p.condAdOu.join(', ')}`);
		return parts.length ? parts.join(' · ') : 'all mailboxes';
	}
</script>

<div class="sj-page">
	<header class="sj-page-head">
		<div class="sj-page-head-left">
			<h1>{t('admin.eap.title')}</h1>
			<p>{t('admin.eap.description')}</p>
		</div>
		<div class="sj-page-head-right">
			<Button variant="secondary" size="sm" onclick={() => requestApply(null)} disabled={loading || policies.length === 0 || !!listError || applyLocked || (showEditor && editorDirty) || !canWrite}>
				{t('admin.eap.apply_now')}
			</Button>
			<Button variant="primary" size="sm" onclick={openNew} disabled={!canWrite}>
				{#snippet icon()}<Icon name="Plus" size={16} />{/snippet}
				{t('admin.eap.new_policy')}
			</Button>
		</div>
	</header>

	{#if error || listError}
		<div class="alert alert-danger load-error" role="alert">
			<div class="load-error__text">
				{#if error}<div>{error}</div>{/if}
				{#if listError}<div>{listError}</div>{/if}
			</div>
			{#if listError}
				<Button variant="secondary" size="sm" onclick={retryLoad} disabled={loading}>{t('common.retry')}</Button>
			{/if}
		</div>
	{/if}

	{#if applyStatus !== 'idle'}
		<div class="apply-panel" role={applyPanelIsError ? 'alert' : 'status'} aria-live={applyPanelIsError ? 'assertive' : 'polite'}>
			{#if applyJobId !== null}
				<div class="apply-panel__job">{t('admin.eap.apply_job', { id: String(applyJobId) })}</div>
			{/if}
			{#if applyStatus === 'statusUnknown'}
				<div class="apply-panel__row">
					<Icon name="AlertTriangle" size={16} class="apply-panel__danger" />
					<span class="apply-panel__msg">{t('admin.eap.apply_status_unknown_title')}</span>
					<Button variant="ghost" size="sm" onclick={retryApplyStatus} disabled={!canWrite || applyJobId === null}>
						{#snippet icon()}<Icon name="RefreshCw" size={14} />{/snippet}
						{t('admin.eap.apply_retry_status')}
					</Button>
				</div>
				<p class="apply-panel__detail">{t('admin.eap.apply_status_unknown_detail')}</p>
				{#if applyError}<p class="apply-panel__detail">{applyError}</p>{/if}
			{:else if applyStatus === 'enqueueFailed'}
				<div class="apply-panel__row">
					<Icon name="AlertTriangle" size={16} class="apply-panel__danger" />
					<span class="apply-panel__msg">{t('admin.eap.apply_enqueue_failed_title')}</span>
					{#if applyError}<span class="apply-panel__err">{applyError}</span>{/if}
					<Button variant="ghost" size="sm" onclick={retryApply} disabled={!canWrite || loading || !!listError}>
						{#snippet icon()}<Icon name="RefreshCw" size={14} />{/snippet}
						{t('common.retry')}
					</Button>
					<Button variant="ghost" size="sm" onclick={dismissApply}>{t('common.dismiss')}</Button>
				</div>
			{:else if applyStatus === 'jobFailed'}
				<div class="apply-panel__row">
					<Icon name="AlertTriangle" size={16} class="apply-panel__danger" />
					<span class="apply-panel__msg">{t('admin.eap.apply_failed_title')}</span>
					{#if applyError}<span class="apply-panel__err">{applyError}</span>{/if}
					<Button variant="ghost" size="sm" onclick={retryApply} disabled={!canWrite || loading || !!listError}>
						{#snippet icon()}<Icon name="RefreshCw" size={14} />{/snippet}
						{t('common.retry')}
					</Button>
					<Button variant="ghost" size="sm" onclick={dismissApply}>{t('common.dismiss')}</Button>
				</div>
			{:else if applyStatus === 'done'}
				<div class="apply-panel__row">
					<Icon name="MailCheck" size={16} class="apply-panel__ok" />
					<span class="apply-panel__msg">{t('admin.eap.applied_to_n', { n: String(applyApplied) })}</span>
					<Button variant="ghost" size="sm" onclick={dismissApply}>{t('common.dismiss')}</Button>
				</div>
			{:else}
				<div class="apply-panel__col">
					<span class="apply-panel__msg">{t('admin.eap.apply_in_progress')}</span>
					<Progress value={applyApplied} max={Math.max(applyTotal ?? 0, applyApplied, 1)} label={t('admin.eap.apply_in_progress')} />
					<span class="apply-panel__count">{applyApplied}{applyTotal != null ? ` / ${applyTotal}` : ''}</span>
				</div>
			{/if}
		</div>
	{/if}

	<Card flush={true}>
		{#if loading}
			<ListSkeleton rows={5} variant="list" label={t('common.loading')} />
		{:else if policies.length === 0}
			{#if !listError}
				<div class="empty-wrap">
					<EmptyState title={t('admin.eap.no_policies')} watermark={true}>
						{#snippet action()}
							<div class="empty-body">
								<p class="empty-desc">{t('admin.eap.description')}</p>
								<Button variant="primary" onclick={openNew} disabled={!canWrite}>
									{#snippet icon()}<Icon name="Plus" size={16} />{/snippet}
									{t('admin.eap.new_policy')}
								</Button>
							</div>
						{/snippet}
					</EmptyState>
				</div>
			{/if}
		{:else}
			{@const rows = policies as unknown as Record<string, unknown>[]}
			<Table columns={COLUMNS} rows={rows}>
				{#snippet cell(row, col)}
					{@const p = row as unknown as EmailAddressPolicy}
					{@const i = policies.findIndex((x) => x.id === p.id)}
					{#if col.key === 'priority'}
						<span class="prio" aria-label={`priority ${i + 1} of ${policies.length}`}>{p.priority}</span>
					{:else if col.key === 'name'}
						<span class="sj-name">{p.name}</span>
					{:else if col.key === 'template'}
						<code class="tmpl">{p.primaryTemplate}</code>
					{:else if col.key === 'conditions'}
						<span class="cond-summary">{condSummary(p)}</span>
					{:else if col.key === 'enabled'}
						<Badge variant={p.enabled ? 'success' : 'neutral'} label={p.enabled ? t('admin.eap.enabled') : 'Off'} />
					{:else if col.key === 'actions'}
						<div class="sj-actions">
							<button
								type="button" class="reorder-btn"
								aria-label={`Move ${p.name} up`}
								disabled={i === 0 || reordering || !canWrite}
								onclick={() => move(i, -1)}
							><Icon name="ChevronUp" size={16} /></button>
							<button
								type="button" class="reorder-btn"
								aria-label={`Move ${p.name} down`}
								disabled={i >= policies.length - 1 || reordering || !canWrite}
								onclick={() => move(i, 1)}
							><Icon name="ChevronDown" size={16} /></button>
							<Button variant="ghost" size="sm" onclick={() => openEdit(p)} disabled={!canWrite} aria-label={`${t('common.edit')} ${p.name}`}>{t('common.edit')}</Button>
							<Button variant="ghost" size="sm" onclick={() => askDelete(p)} disabled={!canWrite} aria-label={`${t('common.delete')} ${p.name}`}>{t('common.delete')}</Button>
						</div>
					{/if}
				{/snippet}
			</Table>
		{/if}
	</Card>
</div>

{#if showEditor}
<Dialog open={showEditor} wide={true} title={editing ? t('admin.eap.edit') : t('admin.eap.new_policy')} onClose={requestCloseEditor}>
	{#snippet children()}
		<fieldset class="editor" disabled={saving}>
			{#if saveError}
				<div class="alert alert-danger" role="alert">{saveError}</div>
			{/if}

			<!-- Section: Identity -->
			<section class="grp">
				<h3 class="grp__title">{t('admin.eap.name')}</h3>
				<div class="grp__grid grp__grid--2">
					<Input label={t('admin.eap.name')} value={fName}
						oninput={(e) => { fName = (e.target as HTMLInputElement).value; editorChanged('other'); }}
						placeholder="Engineering staff" maxlength={120} />
					<Input label={t('admin.eap.priority')} type="number" value={fPriority}
						hint="Lower numbers match first"
						oninput={(e) => { fPriority = (e.target as HTMLInputElement).value; editorChanged('other'); }} />
				</div>
			</section>

			<!-- Section: Who it applies to -->
			<section class="grp">
				<div class="grp__head">
					<h3 class="grp__title">Who it applies to</h3>
					<span class="match-badge">
						<span class="match-badge__live" role="status" aria-live="polite">
							{#if matchCounting}
								<Spinner size={16} />
								<span class="match-badge__text">{t('admin.eap.counting_affected')}</span>
							{:else if matchCountError}
								<Badge variant="warning" label={t('admin.eap.match_count_unknown')} />
								<span class="match-badge__error">{matchCountError}</span>
							{:else if matchCount != null}
								<Badge variant="info" label={t('admin.eap.matches_n_recipients', { n: String(matchCount) })} />
							{/if}
						</span>
						{#if matchCountError && !matchCounting}
							<Button variant="ghost" size="sm" onclick={() => runMatchCount()}>{t('common.retry')}</Button>
						{/if}
					</span>
				</div>

				{#if departments.length > 0}
					<fieldset class="picker">
						<legend>{t('admin.eap.condition_department')}</legend>
						<div class="chips">
							{#each departments as d (d)}
								<Checkbox label={d} checked={condDepartment.includes(d)}
									onchange={(e) => toggleDept(d, (e.target as HTMLInputElement).checked)} />
							{/each}
						</div>
					</fieldset>
				{:else if departmentsError}
					<fieldset class="picker picker--unavailable">
						<legend>{t('admin.eap.condition_department')}</legend>
						<p class="picker__notice">{t('admin.eap.department_condition_error')}</p>
						<p class="preview__err" role="alert">{departmentsError}</p>
						<Button variant="ghost" size="sm" onclick={loadDepartments}>{t('common.retry')}</Button>
					</fieldset>
				{:else}
					<Input label={t('admin.eap.condition_department')}
						hint="Comma-separated department names"
						value={condDepartment.join(', ')}
						oninput={(e) => { condDepartment = (e.target as HTMLInputElement).value.split(',').map((s) => s.trim()).filter(Boolean); editorChanged('condition'); }} />
				{/if}

				{#if domains.length > 0}
					<fieldset class="picker">
						<legend>{t('admin.eap.condition_domain')}</legend>
						<div class="chips">
							{#each domains as d (d.id)}
								<Checkbox label={d.name} checked={condDomainIds.includes(d.id)}
									onchange={(e) => toggleDomain(d.id, (e.target as HTMLInputElement).checked)} />
							{/each}
						</div>
					</fieldset>
				{:else}
					<fieldset class="picker picker--unavailable">
						<legend>{t('admin.eap.condition_domain')}</legend>
						<p class="picker__notice">
							{domainsError ? t('admin.eap.domain_condition_error') : t('admin.eap.no_domains_configured')}
						</p>
						{#if domainsError}
							<Button variant="ghost" size="sm" onclick={loadDomains}>{t('common.retry')}</Button>
						{/if}
					</fieldset>
				{/if}

				<fieldset class="picker">
					<legend>{t('admin.eap.condition_mailbox_type')}</legend>
					<div class="chips">
						{#each MAILBOX_TYPES as ty (ty)}
							<Checkbox label={ty} checked={condMailboxType.includes(ty)}
								onchange={(e) => toggleMailboxType(ty, (e.target as HTMLInputElement).checked)} />
						{/each}
					</div>
				</fieldset>

				<Input label={t('admin.eap.condition_ad_ou')}
					hint="Comma-separated organizational units (optional)"
					value={condAdOu}
					oninput={(e) => { condAdOu = (e.target as HTMLInputElement).value; editorChanged('condition'); }} />
			</section>

			<!-- Section: Address format -->
			<section class="grp">
				<h3 class="grp__title">{t('admin.eap.primary_template')}</h3>
				<Input label={t('admin.eap.primary_template')} mono={true} value={fPrimaryTemplate}
					hint={'Variables: {given_name} {surname} {first_initial} {user_name} {department} {domain}'}
					oninput={(e) => { fPrimaryTemplate = (e.target as HTMLInputElement).value; editorChanged('template'); }}
					placeholder={'{first_initial}{surname}@{domain}'} />
				<Textarea label={t('admin.eap.additional_templates')} rows={3} value={fAdditionalTemplates}
					hint="One template per line — generates additional aliases"
					oninput={(e) => { fAdditionalTemplates = (e.target as HTMLTextAreaElement).value; editorChanged('template'); }} />
				<!-- The DB CHECK constraint (eap_dupres_check) allows ONLY 'numeric_suffix'
				     and the apply reducer implements only that strategy — 'skip'/'fail'
				     were never backed, so sending them 500s the create/update (23514).
				     Offer the one real strategy; add options here only alongside backend support. -->
				<Select label={t('admin.eap.duplicate_resolution')} value={fDuplicateResolution}
					options={[
						{ value: 'numeric_suffix', label: 'Append numeric suffix (jdoe2@…)' },
					]}
					onchange={(e) => { fDuplicateResolution = (e.target as HTMLSelectElement).value; editorChanged('other'); }} />

				<!-- DR3: live preview -->
				<div class="preview">
					<div class="preview__head">
						<Icon name="Sparkles" size={14} />
						<span>{t('admin.eap.preview')}</span>
					</div>
					{#if !editing}
						<p class="preview__hint">Save the policy to preview generated addresses.</p>
					{:else}
						<div class="preview__search">
							<Input value={sampleQuery} placeholder={t('admin.eap.sample_placeholder')}
								aria-label={t('admin.eap.sample_placeholder')}
								oninput={(e) => onSampleQuery((e.target as HTMLInputElement).value)} />
							{#if sampleSearching}<Spinner size={16} />{/if}
						</div>
						{#if sampleSearching}
							<p class="preview__hint" role="status">{t('admin.eap.sample_loading')}</p>
						{:else if sampleSearchError}
							<div class="preview__err" role="alert">
								<p>{t('admin.eap.sample_search_failed')} {sampleSearchError}</p>
							</div>
							<Button variant="secondary" size="sm" onclick={searchSample}>{t('common.retry')}</Button>
						{:else if sampleSearched && sampleResults.length === 0}
							<p class="preview__hint">{t('admin.eap.sample_no_results', { query: sampleQuery.trim() })}</p>
						{/if}
						{#if sampleResults.length > 0}
							<ul class="sample-list">
								{#each sampleResults as u (u.id)}
									<li>
										<button type="button" class="sample-opt" onclick={() => pickSample(u)}>
											<span class="sample-opt__name">{u.displayName || u.email}</span>
											<span class="sample-opt__email">{u.email}</span>
										</button>
									</li>
								{/each}
							</ul>
						{/if}
						{#if sampleUser}
							<p class="preview__sample">
								<span class="preview__sample-label">{t('admin.eap.sample_member')}:</span>
								<strong>{sampleUser.displayName || sampleUser.email}</strong>
								<span>({sampleUser.email})</span>
							</p>
						{/if}
						{#if editorDirty}
							<p class="preview__hint preview__dirty" role="status">{t('admin.eap.preview_dirty_notice')}</p>
						{:else if previewing}
							<p class="preview__hint" role="status">Generating…</p>
						{:else if previewError}
							<p class="preview__err" role="alert">{previewError}</p>
						{:else if preview && editing}
							<div class="preview__out">
								<p class="preview__version">{versionText(editing)}</p>
								<div class="preview__row">
									<span class="preview__label">Primary</span>
									<code>{preview.primary}</code>
									{#if preview.collided}<Badge variant="warning" label={`collision → ${preview.suffix}`} />{/if}
								</div>
								{#each preview.additionals as a (a)}
									<div class="preview__row">
										<span class="preview__label">Alias</span>
										<code>{a}</code>
									</div>
								{/each}
							</div>
						{/if}
					{/if}
				</div>
			</section>

			<!-- Section: Behavior -->
			<section class="grp">
				<h3 class="grp__title">{t('admin.eap.enabled')}</h3>
				<div class="behavior">
					<Switch label={t('admin.eap.enabled')} checked={fEnabled}
						onchange={(e) => { fEnabled = (e.target as HTMLInputElement).checked; editorChanged('other'); }} />
					<Switch label={t('admin.eap.overwrite_directory')} checked={fOverwrite}
						onchange={(e) => onOverwriteChange((e.target as HTMLInputElement).checked)} />
				</div>

				<!-- DR4: override confirm -->
				{#if fOverwrite}
					<div class="danger-panel" role="alert">
						<div class="danger-panel__head">
							<Icon name="AlertTriangle" size={16} class="danger-panel__icon" />
							<strong>{t('admin.eap.overwrite_directory')}</strong>
						</div>
						<p>{t('admin.eap.override_warning')} The previous address is kept as an alias.</p>
						<p class="danger-panel__count">
							{#if matchCounting}
								{t('admin.eap.counting_affected')}
							{:else if matchCountError}
								{t('admin.eap.match_count_unknown')} — {matchCountError}
							{:else if matchCount != null}
								Will affect <strong>{matchCount}</strong> synced user{matchCount === 1 ? '' : 's'}.
							{:else}
								{t('admin.eap.match_count_unknown')}
							{/if}
						</p>
						<Checkbox label="I understand this overrides directory-managed addresses for matching synced users"
							checked={overwriteConfirmed}
							onchange={(e) => overwriteConfirmed = (e.target as HTMLInputElement).checked} />
					</div>
				{/if}
			</section>
		</fieldset>
	{/snippet}
	{#snippet footer()}
		{#if editing && editorDirty}
			<span class="apply-footer-note" role="status">{t('admin.eap.dirty_apply_blocked')}</span>
		{/if}
		{#if editing}
			<Button variant="secondary" onclick={() => requestApply(editing!.id, editing)} disabled={saving || loading || !!listError || editorDirty || applyLocked || !canWrite}>{t('admin.eap.apply_now')}</Button>
		{/if}
		<Button variant="primary" onclick={save} disabled={saving || !priorityValid || !canWrite}>{saving ? '…' : t('common.save')}</Button>
		<Button variant="ghost" onclick={requestCloseEditor} disabled={saving}>{t('common.cancel')}</Button>
	{/snippet}
</Dialog>
{/if}

{#if showDiscardConfirm}
<Dialog open={showDiscardConfirm} title={t('common.unsaved_title')} onClose={keepEditing}>
	{#snippet children()}
		<p>{t('common.unsaved_body')}</p>
	{/snippet}
	{#snippet footer()}
		<Button variant="ghost" onclick={keepEditing}>{t('common.unsaved_stay')}</Button>
		<Button variant="danger" onclick={discardEditorChanges}>{t('common.unsaved_leave')}</Button>
	{/snippet}
</Dialog>
{/if}

{#if applyConfirm}
{@const confirm = applyConfirm}
<Dialog open={confirm != null} title={confirm.policyId !== null ? t('admin.eap.apply_confirm_title') : t('admin.eap.apply_all_confirm_title')} onClose={cancelApplyConfirm}>
	{#snippet children()}
		{#if confirm.policyId !== null}
			<p>{t('admin.eap.apply_confirm_single_body', { name: confirm.policy?.name ?? `#${confirm.policyId}` })}</p>
			{#if confirm.policy}<p class="apply-confirm__meta">{versionText(confirm.policy)}</p>{/if}
			<p class="apply-confirm__meta">{applyConfirmMatchText()}</p>
			{#if confirmMatchError}<p class="preview__err" role="alert">{confirmMatchError}</p>{/if}
		{:else}
			<p>{t('admin.eap.apply_all_confirm_body', { n: String(policies.length) })}</p>
			<p class="apply-confirm__meta">{t('admin.eap.apply_all_match_unknown')}</p>
		{/if}
		<p class="sj-hint">{t('admin.eap.apply_confirm_consequence')}</p>
	{/snippet}
	{#snippet footer()}
		<Button variant="primary" onclick={confirmApply} disabled={applyLocked || !canWrite || loading || Boolean(listError) || (confirm.policyId !== null && confirmMatchCounting)}>{t('admin.eap.apply_confirm_action')}</Button>
		<Button variant="ghost" onclick={cancelApplyConfirm}>{t('common.cancel')}</Button>
	{/snippet}
</Dialog>
{/if}

{#if showDelete}
<Dialog open={showDelete} title={t('admin.eap.delete_confirm')} onClose={closeDelete}>
	{#snippet children()}
		{#if deleteError}
			<div class="alert alert-danger" role="alert">{deleteError}</div>
		{/if}
		<p>{t('admin.eap.delete_confirm')}</p>
		{#if deleteTarget}<p class="del-name"><strong>{deleteTarget.name}</strong></p>{/if}
	{/snippet}
	{#snippet footer()}
		<Button variant="danger" onclick={confirmDelete} disabled={deleting || !canWrite}>{t('common.delete')}</Button>
		<Button variant="ghost" onclick={closeDelete} disabled={deleting}>{t('common.cancel')}</Button>
	{/snippet}
</Dialog>
{/if}

<UnsavedGuardDialog guard={unsavedGuard} />

<style>
	.sj-page { max-width: 1080px; }
	.sj-page-head {
		display: flex; align-items: flex-start; gap: 12px;
		margin-bottom: 16px; flex-wrap: wrap;
	}
	.sj-page-head-left { flex: 1 1 320px; min-width: 0; }
	.sj-page-head-left h1 {
		margin: 0; font-size: clamp(20px, 16px + 1.2vw, 24px);
		font-weight: 600; letter-spacing: var(--tracking-display); color: var(--text-primary);
	}
	.sj-page-head-left p { margin: 4px 0 0; font-size: var(--text-sm); color: var(--text-secondary); max-width: 60ch; }
	.sj-page-head-right { display: flex; gap: 8px; align-items: center; }

	.empty-wrap { padding: 8px 0 24px; }
	.empty-body { display: flex; flex-direction: column; align-items: center; gap: 14px; }
	.empty-desc { margin: 0; max-width: 44ch; color: var(--text-secondary); font-size: var(--text-sm); line-height: var(--leading-normal); }

	.sj-name { font-weight: 500; }
	.prio { font-family: var(--font-mono); font-size: var(--text-xs); color: var(--text-secondary); }
	.tmpl { font-family: var(--font-mono); font-size: var(--text-xs); color: var(--text-secondary); }
	.cond-summary { font-size: var(--text-xs); color: var(--text-secondary); }
	.sj-actions { display: flex; gap: 2px; align-items: center; }

	.reorder-btn {
		display: inline-flex; align-items: center; justify-content: center;
		min-width: 44px; min-height: 44px; padding: 0;
		border: none; background: transparent; cursor: pointer;
		color: var(--text-tertiary); border-radius: var(--radius-sm);
	}
	.reorder-btn:hover:not(:disabled) { background: var(--surface-hover); color: var(--text-primary); }
	.reorder-btn:disabled { opacity: 0.35; cursor: not-allowed; }
	.reorder-btn:focus-visible { outline: none; box-shadow: var(--focus-ring); }

	.alert { padding: 8px 12px; border-radius: var(--radius-sm); margin-bottom: 12px; font-size: var(--text-sm); }
	.alert-danger { background: var(--danger-bg); color: var(--danger-fg); border: 1px solid var(--danger-solid); }
	.load-error { display: flex; align-items: center; justify-content: space-between; gap: var(--space-2); flex-wrap: wrap; }
	.load-error__text { flex: 1 1 auto; min-width: 0; }

	/* Apply panel */
	.apply-panel {
		margin-bottom: 16px; padding: 12px 14px;
		background: var(--surface-sunken); border: 1px solid var(--border-subtle); border-radius: var(--radius-md);
	}
	.apply-panel__row { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
	.apply-panel__col { display: flex; flex-direction: column; gap: 8px; }
	.apply-panel__msg { font-size: var(--text-sm); color: var(--text-primary); flex: 1 1 auto; }
	.apply-panel__count { font-family: var(--font-mono); font-size: var(--text-xs); color: var(--text-secondary); }
	.apply-panel__job { font-family: var(--font-mono); font-size: var(--text-xs); color: var(--text-secondary); margin-bottom: var(--space-2); }
	.apply-panel__detail { margin: var(--space-2) 0 0; font-size: var(--text-sm); color: var(--text-secondary); }
	.apply-panel__err { font-size: var(--text-sm); color: var(--danger-fg); }
	.apply-confirm__meta { margin: var(--space-1) 0; font-size: var(--text-sm); color: var(--text-primary); }
	.apply-footer-note { margin-right: auto; align-self: center; font-size: var(--text-sm); color: var(--text-secondary); }
	:global(.apply-panel__danger) { color: var(--danger-fg); }
	:global(.apply-panel__ok) { color: var(--success-fg); }

	/* Editor */
	.editor { display: flex; flex-direction: column; gap: 18px; border: 0; margin: 0; padding: 0; min-width: 0; }
	.grp {
		display: flex; flex-direction: column; gap: 12px;
		padding: 14px; border: 1px solid var(--border-subtle); border-radius: var(--radius-md);
		background: var(--surface-card);
	}
	.grp__head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
	.grp__title {
		margin: 0; font-size: var(--text-xs); font-weight: var(--weight-semibold);
		text-transform: uppercase; letter-spacing: var(--tracking-caps); color: var(--text-tertiary);
	}
	.grp__grid { display: grid; gap: 12px; }
	.grp__grid--2 { grid-template-columns: 2fr 1fr; }
	.match-badge { display: inline-flex; align-items: center; gap: var(--space-2); flex-wrap: wrap; min-height: 20px; }
	.match-badge__live { display: inline-flex; align-items: center; gap: var(--space-2); flex-wrap: wrap; }
	.match-badge__text, .match-badge__error { font-size: var(--text-xs); color: var(--text-secondary); }

	.picker { border: none; margin: 0; padding: 0; }
	.picker legend {
		padding: 0 0 6px; font-size: var(--text-sm); font-weight: var(--weight-medium); color: var(--text-primary);
	}
	.chips { display: flex; flex-wrap: wrap; gap: 8px 16px; }
	.picker--unavailable { display: flex; flex-direction: column; gap: 6px; }
	.picker__notice { margin: 0; font-size: var(--text-sm); color: var(--text-secondary); }

	.behavior { display: flex; flex-direction: column; gap: 12px; }

	/* Preview */
	.preview {
		margin-top: 4px; padding: 12px; border-radius: var(--radius-md);
		background: var(--surface-sunken); border: 1px solid var(--border-subtle);
		display: flex; flex-direction: column; gap: 8px;
	}
	.preview__head { display: flex; align-items: center; gap: 6px; font-size: var(--text-sm); font-weight: var(--weight-medium); color: var(--text-primary); }
	.preview__hint { margin: 0; font-size: var(--text-sm); color: var(--text-secondary); }
	.preview__dirty { color: var(--text-primary); }
	.preview__err { margin: 0; font-size: var(--text-sm); color: var(--danger-fg); }
	.preview__err p { margin: 0; }
	.preview__sample { display: flex; flex-wrap: wrap; align-items: baseline; gap: var(--space-1); margin: 0; font-size: var(--text-sm); color: var(--text-secondary); }
	.preview__sample strong { color: var(--text-primary); }
	.preview__sample-label { color: var(--text-tertiary); }
	.preview__version { margin: 0; font-size: var(--text-xs); color: var(--text-tertiary); }
	.preview__search { display: flex; align-items: center; gap: 8px; }
	.preview__search :global(.sj-field) { flex: 1 1 auto; }
	.sample-list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 2px; max-height: 180px; overflow-y: auto; }
	.sample-opt {
		display: flex; flex-direction: column; align-items: flex-start; gap: 1px;
		width: 100%; min-height: 44px; padding: 6px 8px; text-align: left;
		border: none; background: transparent; cursor: pointer; border-radius: var(--radius-sm);
	}
	.sample-opt:hover { background: var(--surface-hover); }
	.sample-opt:focus-visible { outline: none; box-shadow: var(--focus-ring); }
	.sample-opt__name { font-size: var(--text-sm); color: var(--text-primary); }
	.sample-opt__email { font-size: var(--text-xs); color: var(--text-secondary); }
	.preview__out { display: flex; flex-direction: column; gap: 4px; }
	.preview__row { display: flex; align-items: center; gap: 8px; }
	.preview__label { font-size: var(--text-2xs); text-transform: uppercase; letter-spacing: var(--tracking-caps); color: var(--text-tertiary); min-width: 48px; }
	.preview__row code { font-family: var(--font-mono); font-size: var(--text-xs); color: var(--text-primary); }

	/* DR4 danger panel */
	.danger-panel {
		padding: 12px 14px; border-radius: var(--radius-md);
		background: var(--danger-bg); border: 1px solid var(--danger-solid);
		display: flex; flex-direction: column; gap: 8px;
	}
	.danger-panel__head { display: flex; align-items: center; gap: 6px; color: var(--danger-fg); }
	:global(.danger-panel__icon) { color: var(--danger-fg); }
	.danger-panel p { margin: 0; font-size: var(--text-sm); color: var(--danger-fg); line-height: var(--leading-normal); }
	.danger-panel__count strong { font-variant-numeric: tabular-nums; }

	.del-name { margin: 8px 0 0; }

	/* DR5: full-height sheet under 640px */
	@media (max-width: 640px) {
		:global(.sj-dialog--wide) { max-width: 100%; }
		:global(.sj-dialog-backdrop) { padding: 0; align-items: stretch; }
		:global(.sj-dialog) {
			max-width: 100%; width: 100%; min-height: 100%;
			border-radius: 0; display: flex; flex-direction: column;
		}
		.grp__grid--2 { grid-template-columns: 1fr; }
	}
</style>
