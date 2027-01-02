<svelte:options runes={true} />

<script lang="ts">
	import { tick, untrack } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import { authenticated, authGeneration, authIdentity, impersonating, user } from '$lib/stores/auth';
	import { discoveryRevision, jmapSession } from '$lib/stores/session';
	import { personalPrimary } from '$lib/offline/personalSession';
	import { page } from '$app/stores';
	import { goto } from '$app/navigation';
	import { locale, t } from '$lib/i18n';
	import { parseError } from '$lib/errors';
	import { EdgeProblemError } from '$lib/edge/client';
	import {
		listRules, createRule, updateRule, deleteRule,
		applyRuleRetro, getApplyStatus,
		type UserRule, type RuleInput, type RuleConditionNode, type RuleReplayInput, type RuleConditionGroup, type RuleConditionProgram, type RunOn, type RetroWindow
	} from '$lib/api/rules';
	import {
		Card, Button, IconButton, Input, Select, Switch, Checkbox,
		EmptyState, Spinner, Dialog, showToast
	} from '$lib/components/ui';
	import { useUnsavedGuard } from '$lib/composables/unsaved-guard.svelte';
	import UnsavedGuardDialog from '$lib/composables/UnsavedGuardDialog.svelte';
	import Icon from '$lib/components/Icon.svelte';
	import RulePreview from './RulePreview.svelte';
	import { completeOperands, exceptionOf, fitsConditions, groupOperator, isException, withException } from './program';
	import { reviewDecision, ruleReview, type RuleReviewSource, type Selection } from './hygiene';
	import { reviewCopy } from './hygieneCopy';

	let { data }: { data?: { ruleReview?: RuleReviewSource } } = $props();

	// ── Rule-engine vocab (mirrors eval_condition + apply_action in rule_engine.sql) ──
	const FIELDS = ['from_addr', 'subject', 'body', 'spam_score', 'size_bytes', 'has_attachments', 'sender_domain', 'list_id', 'to_or_cc'] as const;
	const OPS = ['contains', 'not_contains', 'equals', 'not_equals', 'starts_with', 'gt', 'lt', 'gt_bytes', 'lt_bytes', 'is_true', 'matches_regex', 'in_list'] as const;
	const HEADER_FIELDS = new SvelteSet<string>(['list_id', 'to_or_cc']);
	const HEADER_OPS = ['contains', 'not_contains', 'equals', 'not_equals', 'starts_with', 'matches_regex', 'in_list'] as const;
	const ACTIONS = ['move_to', 'flag', 'mark_read', 'categorize', 'archive', 'mute_thread', 'delete', 'discard'] as const;
	const RUN_ON: RunOn[] = ['server', 'client', 'both'];

	// action type → single param key (null = no parameter)
	function paramKeyFor(type: string): string | null {
		switch (type) {
			case 'move_to': return 'folder';
			case 'categorize': return 'category';
			case 'forward_to': return 'address';
			case 'add_header': return 'value';
			case 'bcc': return 'address';
			case 'redirect': return 'address';
			case 'append_footer': return 'text';
			default: return null;
		}
	}

	let fieldOptions = $derived(FIELDS.map((f) => ({ value: f, label: t(`rules.field.${f}`) })));
	let opOptions = $derived(OPS.map((o) => ({ value: o, label: t(`rules.op.${o}`) })));
	let headerOpOptions = $derived(HEADER_OPS.map((o) => ({ value: o, label: t(`rules.op.${o}`) })));
	let actionOptions = $derived(ACTIONS.map((a) => ({ value: a, label: t(`rules.action.${a}`) })));
	let runOnOptions = $derived(RUN_ON.map((r) => ({ value: r, label: t(`rules.runOn.${r}`) })));

	function opOptionsFor(field: string) {
		return HEADER_FIELDS.has(field) ? headerOpOptions : opOptions;
	}

	function normalizeFieldOp(cond: CondRow, nextField = cond.field) {
		if (HEADER_FIELDS.has(nextField) && !(HEADER_OPS as readonly string[]).includes(cond.op)) {
			cond.op = 'contains';
		}
	}

	function changeActionType(act: ActionRow, nextType: string) {
		const prevKey = paramKeyFor(act.type);
		const nextKey = paramKeyFor(nextType);
		act.type = nextType;
		if (prevKey !== nextKey) act.param = '';
	}

	function validConditionRow(cond: CondRow): boolean {
		const allowed: readonly string[] = HEADER_FIELDS.has(cond.field) ? HEADER_OPS : OPS;
		return allowed.includes(cond.op) && completeOperands(cond);
	}

	// ── Form model (a single param string per action row; mapped to params on save) ──
	type CondRow = { field: string; op: string; value: string };
	type ActionRow = { type: string; param: string };
	type FormModel = {
		id: number | null;
		name: string;
		enabled: boolean;
		priority: string; // Input binds a string; parsed to number on save
		runOn: string; // Select binds a string; cast to RunOn on save
		stopProcessing: boolean;
		conditions: CondRow[];
		allMail: boolean;
		exception: RuleConditionGroup | null;
		actions: ActionRow[];
	};

	let rules = $state<UserRule[]>([]);
	let loading = $state(true);
	let loadFailed = $state(false);
	let uncertain = $state(false);
	let error = $state('');
	let form = $state<FormModel | null>(null);
	let formSnapshot = $state<string | null>(null);
	let saving = $state(false);
	let reviewed = $state.raw<RuleReplayInput | null>(null);
	let applyDraft = $state<RuleConditionProgram | null>(null);
	let applyAllMail = $state(false);
	let applyRuleId = $state<number | null>(null);
	let applyBusy = $state(false);
	let deletePrompt = $state<{ rule: UserRule; trigger: HTMLElement | null } | null>(null);
	let deleteError = $state('');

	const actionsReady = $derived(!!form?.actions.length &&
		form.actions.every(a => !paramKeyFor(a.type) || !!a.param.trim()));
	// A settled preview belongs to this exact program. Recompute synchronously
	// on a submit, even before the previous preview effect has been cleaned up.
	const candidate = $derived.by((): RuleReplayInput | null => {
		void $authGeneration;
		if (form) return actionsReady ? previewInput(form) : null;
		if (applyRuleId === null) return null;
		const rule = rules.find(r => r.id === applyRuleId);
		if (!rule) return null;
		const conditions = applyDraft ?? rule.conditions;
		if (Array.isArray(applyDraft) && !applyDraft.length && !applyAllMail) return null;
		const actions = sweepActions(rule);
		return conditions && actions.length ? { conditions, actions } : null;
	});
	const previewReady = $derived(candidate !== null && reviewed === candidate);
	const validPriority = $derived(form !== null && form.priority !== '' && Number.isSafeInteger(Number(form.priority)));

	const isDirty = $derived(
		applyDraft !== null || (form !== null && formSnapshot !== null && JSON.stringify(form) !== formSnapshot)
	);
	const unsavedGuard = useUnsavedGuard(() => isDirty);

	const account = $derived(($user ? authIdentity($user) : '') + '/' + $impersonating);
	const copy = $derived(reviewCopy[$locale]);
	const suggestionSections = ['triage', 'cleanup'] as const;
	let retiredRevision = $state<string | undefined>();
	const reviewSource = $derived(data?.ruleReview);
	const review = $derived.by(() => {
		const source = reviewSource;
		if (!source || source.snapshot?.revision === retiredRevision ||
			!$authenticated || $impersonating || !$user?.hasMailbox || !$user.userId ||
			$user.accountType === 'guest' || !$jmapSession || $jmapSession.isGuest ||
			$jmapSession.username !== $user.email) return null;
		const apps = $jmapSession.effectiveCapabilities?.apps;
		const mailEnabled = apps && typeof apps === 'object' && !Array.isArray(apps) &&
			Object.hasOwn(apps, 'mail') && apps.mail === true;
		if (!mailEnabled) return null;
		const mailboxId = personalPrimary($jmapSession);
		if (!mailboxId || $jmapSession.accounts[mailboxId].isReadOnly) return null;
		return ruleReview(source, {
			userId: $user.userId, mailboxId, authGeneration: $authGeneration, discoveryRevision: $discoveryRevision
		}, rules);
	});
	let pendingReview = $state.raw<Selection | null>(null);
	let suggestedDraft = $state.raw<Selection | null>(null);
	let dismissed = $state<string[]>([]);
	const reviewOwner = $derived(review ? JSON.stringify(review.snapshot.scope) : null);
	const reviewAvailable = $derived(!loading && !loadFailed && !saving && !uncertain &&
		!form && !deletePrompt && applyRuleId === null && !applyBusy);

	$effect(() => {
		void reviewOwner;
		dismissed = [];
	});

	$effect(() => {
		if (pendingReview && (pendingReview.review !== review || !reviewAvailable)) pendingReview = null;
		if (suggestedDraft && suggestedDraft.review !== review && !saving) closeDraft();
	});

	function confirmReview() {
		const selection = pendingReview;
		pendingReview = null;
		if (!selection || !reviewAvailable || !review || active.signal.aborted) return;
		const decision = reviewDecision(review, selection, true);
		if (!decision) return;
		error = '';
		if (decision.kind === 'draft') {
			startNew();
			if (!form) return;
			suggestedDraft = selection;
			form.conditions = [decision.condition];
			form.actions = [decision.action];
			form.name = t(`rules.action.${decision.action.type}`) + ' · ' + decision.condition.value;
			void tick().then(() => document.querySelector<HTMLInputElement>('.sj-rules-form input')?.focus());
			return;
		}
		if (decision.kind === 'handoff') {
			try {
				if (review.openCleanup?.(decision.plan) !== true) error = copy.unavailable;
			} catch {
				error = copy.unavailable;
			}
			if (error) void focusPageError();
			else dismissed.push(selection.item.id);
			return;
		}
		dismissed.push(decision.id);
		void tick().then(() => document.querySelector<HTMLElement>('[data-testid="rules-new-btn"]')?.focus());
	}

	let active: AbortController;
	let undo: ReturnType<typeof showToast> | undefined;
	let initial = true;
	$effect(() => {
		void account;
		void $authGeneration;
		const scope = new AbortController();
		active = scope;
		const prefill = initial;
		initial = false;
		untrack(() => {
			cancel();
			pendingReview = null;
			retiredRevision = undefined;
			deletePrompt = null;
			deleteError = '';
			rules = [];
			saving = false;
			uncertain = false;
			applyDraft = null;
			applyRuleId = null;
			applyBusy = false;
			void load().then(() => {
				if (prefill && !scope.signal.aborted && !form && !loadFailed) applyPrefill();
			});
		});
		return () => {
			scope.abort();
			applyRequest?.abort();
			undo?.dismiss();
			undo = undefined;
		};
	});

	// "Create rule from message" (#4): seed a new draft from the sender/subject
	// passed as query params by the inbox reading pane, then strip them so a
	// refresh doesn't re-trigger the form.
	function applyPrefill() {
		const sp = $page.url.searchParams;
		const from = sp.get('prefillFrom') ?? '';
		const subject = sp.get('prefillSubject') ?? '';
		const domain = sp.get('prefillDomain') ?? '';
		if (!from && !subject && !domain) return;
		startNew();
		if (!form) return;
		const conds: CondRow[] = [];
		if (from) conds.push({ field: 'from_addr', op: 'contains', value: from });
		else if (domain) conds.push({ field: 'sender_domain', op: 'contains', value: domain });
		if (subject) conds.push({ field: 'subject', op: 'contains', value: subject });
		if (conds.length > 0) form.conditions = conds;
		goto('/settings/rules', { replaceState: true });
	}

	async function load() {
		const { signal } = active;
		loading = true;
		loadFailed = false;
		error = '';
		try {
			const stored = await listRules(signal);
			if (signal.aborted) return;
			if (!Array.isArray(stored)) throw new Error('Invalid rules list');
			const ids = new SvelteSet<number>();
			for (const rule of stored) {
				if (!rule || !Number.isSafeInteger(rule.id) || rule.id <= 0 || ids.has(rule.id)
					|| typeof rule.name !== 'string' || typeof rule.enabled !== 'boolean'
					|| typeof rule.stopProcessing !== 'boolean' || !Number.isSafeInteger(rule.priority)
					|| !RUN_ON.includes(rule.runOn)) throw new Error('Invalid rule record');
				ids.add(rule.id);
			}
			rules = stored;
		} catch {
			if (!signal.aborted) {
				rules = [];
				loadFailed = true;
				error = t('rules.readFailed');
			}
		} finally {
			if (!signal.aborted) loading = false;
		}
	}

	function blankForm(): FormModel {
		return {
			id: null,
			name: '',
			enabled: true,
			priority: '0',
			runOn: 'server',
			stopProcessing: false,
			conditions: [{ field: 'subject', op: 'contains', value: '' }],
			allMail: false,
			exception: null,
			actions: [{ type: 'move_to', param: '' }]
		};
	}

	function startNew() {
		applyRuleId = null;
		const next = blankForm();
		form = next;
		formSnapshot = JSON.stringify(next);
		error = '';
	}

	// Only offer this flat editor when its inputs can reproduce the stored program.
	function flatConditions(r: UserRule): CondRow[] | null {
		if (!Array.isArray(r.conditions)) return null;
		const rows: CondRow[] = [];
		for (const c of exceptionOf(r.conditions) ? r.conditions.slice(0, -1) : r.conditions) {
			if (!c || typeof c !== 'object' || !('field' in c) || !(FIELDS as readonly string[]).includes(c.field)
				|| !(OPS as readonly string[]).includes(c.op)
				|| (HEADER_FIELDS.has(c.field) && !(HEADER_OPS as readonly string[]).includes(c.op))
				|| !Object.keys(c).every(k => ['field', 'op', 'value'].includes(k))
				|| (c.op === 'is_true' ? c.value !== undefined : typeof c.value !== 'string')) return null;
			rows.push({ field: c.field, op: c.op, value: String(c.value ?? '') });
		}
		return rows;
	}

	function canEdit(r: UserRule): boolean {
		return flatConditions(r) !== null && Array.isArray(r.actions) && r.actions.every(a => {
			if (!a || !(ACTIONS as readonly string[]).includes(a.type)) return false;
			const k = paramKeyFor(a.type);
			if (!k) return Object.keys(a).every(key => key === 'type');
			return Object.keys(a).every(key => key === 'type' || key === 'params')
				&& a.params && Object.keys(a.params).length === 1 && typeof a.params[k] === 'string';
		});
	}

	function canAuthorActions(r: UserRule): boolean {
		return Array.isArray(r.actions) && r.actions.every(a => a && typeof a.type === 'string'
			&& !['forward_to', 'redirect', 'bcc', 'add_header', 'append_footer'].includes(a.type));
	}

	// Why a stored rule stays read-only here. The wording stays user-facing:
	// it explains the effect (editor cannot reproduce/change the program) and
	// who can help instead of exposing internal action or condition names.
	function readOnlyReason(r: UserRule): string {
		if (canEdit(r)) return '';
		if (canAuthorActions(r)) return t('rules.readOnlyReasonComplex');
		// A disabled delivery rule also has a closed switch: say why it cannot
		// be turned on here, not just why the program cannot be edited.
		return r.enabled
			? t('rules.readOnlyReasonDelivery')
			: t('rules.readOnlyReasonDeliveryOff');
	}

	// apply_rules skips a whole forwarding rule. For other stored programs
	// apply_action suppresses only the individual send-time actions on a sweep.
	function sweepActions(r: UserRule): RuleReplayInput['actions'] {
		if (!r.enabled || (r.runOn !== 'server' && r.runOn !== 'both')) return [];
		if (!completeOperands(r.conditions)) return [];
		if (!Array.isArray(r.actions) || r.actions.some(a => a?.type === 'forward_to')) return [];
		return r.actions.filter(a => a && (ACTIONS as readonly string[]).includes(a.type));
	}

	function restoreInput(r: UserRule): RuleInput | null {
		const { name, enabled, priority, runOn, stopProcessing, conditions, actions } = r;
		if (!conditions || !completeOperands(conditions) || !actions || !canAuthorActions(r) || !name.trim()) return null;
		const bytes = (text: string) => new TextEncoder().encode(text).length;
		if (bytes(name) > 200 || actions.length > 20 || !fitsConditions(conditions)
			|| bytes(JSON.stringify(actions)) > 16 * 1024) return null;
		return $state.snapshot({ name, enabled, priority, runOn, stopProcessing, conditions, actions });
	}

	function startEdit(r: UserRule) {
		applyRuleId = null;
		const conditions = flatConditions(r);
		if (!conditions || !canEdit(r)) return;
		const next: FormModel = {
			id: r.id,
			name: r.name,
			enabled: r.enabled,
			priority: String(r.priority),
			runOn: r.runOn,
			stopProcessing: r.stopProcessing,
			conditions,
			allMail: false,
			exception: exceptionOf(r.conditions),
			actions: (Array.isArray(r.actions) ? r.actions : []).map((a) => {
				const k = paramKeyFor(a.type);
				return { type: a.type, param: k ? (a.params?.[k] ?? '') : '' };
			})
		};
		form = next;
		formSnapshot = JSON.stringify(next);
		error = '';
	}

	function cancel() {
		reviewed = null;
		suggestedDraft = null;
		form = null;
		formSnapshot = null;
		error = '';
	}

	function closeDraft() {
		cancel();
		applyRuleId = null;
		applyDraft = null;
		if (uncertain) {
			uncertain = false;
			void load();
		}
	}

	function addCondition() {
		if (!form) return;
		form.allMail = false;
		form.conditions.push({ field: 'subject', op: 'contains', value: '' });
	}
	function removeCondition(i: number) {
		form?.conditions.splice(i, 1);
	}
	function addAction() {
		form?.actions.push({ type: 'move_to', param: '' });
	}
	function removeAction(i: number) {
		form?.actions.splice(i, 1);
	}

	function previewInput(f: FormModel): RuleReplayInput | null {
		if (!f.conditions.length && !f.allMail) return null;
		if (!f.conditions.every(validConditionRow)) return null;
		const conditions: RuleConditionNode[] = f.conditions.map(({ field, op, value }) =>
			op === 'is_true' ? { field, op } : { field, op, value }
		);
		const program = f.exception ? withException(conditions, f.exception) : conditions;
		if (!fitsConditions(program)) return null;
		return {
			conditions: program,
			actions: f.actions.map((a) => {
				const k = paramKeyFor(a.type);
				return k ? { type: a.type, params: { [k]: a.param } } : { type: a.type };
			})
		};
	}

	function toInput(f: FormModel, preview: RuleReplayInput): RuleInput {
		return {
			...preview,
			name: f.name.trim(),
			enabled: f.enabled,
			priority: Number(f.priority),
			runOn: f.runOn as RunOn,
			stopProcessing: f.stopProcessing
		};
	}

	// Serialize writes through the confirming read. A late response (or an old
	// Undo toast) must never change the next account's editor or rule list.
	async function persist(write: () => Promise<unknown>, confirmed?: () => void): Promise<boolean> {
		const { signal } = active;
		if (signal.aborted || saving || applyBusy || loading || loadFailed || uncertain) return false;
		saving = true;
		error = '';
		try {
			await write();
			if (signal.aborted) return false;
			retiredRevision = review?.snapshot.revision;
			cancel();
			applyRuleId = null;
			applyDraft = null;
			await load();
			if (signal.aborted) return false;
			confirmed?.();
			return true;
		} catch (e) {
			if (signal.aborted) return false;
			if (e instanceof EdgeProblemError && e.status >= 400 && e.status < 500) {
				error = parseError(e).message;
			} else if (form || applyDraft) {
				// The server may already have committed a create or update.
				uncertain = true;
				error = t('rules.unconfirmed');
			} else {
				rules = [];
				loadFailed = true;
				error = t('rules.readFailed');
			}
			return false;
		} finally {
			if (!signal.aborted) saving = false;
		}
	}

	async function save() {
		if (!form || saving || uncertain || !candidate || !previewReady || !validPriority) return;
		if (suggestedDraft && !reviewDecision(review, suggestedDraft, true)) return;
		if (!form.name.trim()) { error = t('rules.needName'); return; }
		const input = toInput(form, candidate);
		const { id } = form;
		await persist(
			() => id === null ? createRule(input) : updateRule(id, input),
			() => showToast(t(id === null ? 'rules.created' : 'rules.updated'))
		);
	}

	async function toggle(r: UserRule) {
		if (!r.enabled && (!canAuthorActions(r) || !completeOperands(r.conditions))) return;
		await persist(() => updateRule(r.id, { enabled: !r.enabled }));
	}

	function deleteReason(r: UserRule): string {
		if (!Array.isArray(r.conditions) || !completeOperands(r.conditions) || !Array.isArray(r.actions) || !r.name.trim()) {
			return t('rules.deleteReasonStored');
		}
		if (!canAuthorActions(r)) return t('rules.deleteReasonDelivery');
		return t('rules.deleteReasonLimits');
	}

	async function focusAfterDelete(trigger: HTMLElement | null) {
		await tick();
		if (trigger?.isConnected) {
			trigger.focus();
			return;
		}
		const fallback =
			document.querySelector<HTMLElement>('.sj-rules-entry [data-testid^="rule-delete-"]') ??
			document.querySelector<HTMLElement>('[data-testid="rules-new-btn"]');
		fallback?.focus();
	}

	async function focusPageError() {
		await tick();
		const target =
			document.querySelector<HTMLElement>('.sj-rules-page [data-testid="rules-retry-btn"]') ??
			document.querySelector<HTMLElement>('.sj-rules-page [role="alert"]');
		target?.focus();
	}

	function requestDelete(r: UserRule, event: MouseEvent) {
		const trigger = event.currentTarget instanceof HTMLElement ? event.currentTarget : null;
		if (saving || applyBusy || applyDraft || deletePrompt) return;
		const snapshot = restoreInput(r);
		if (!snapshot) {
			error = '';
			deleteError = '';
			deletePrompt = { rule: r, trigger };
			return;
		}
		void removeWithUndo(r, snapshot);
	}

	async function removeWithUndo(r: UserRule, snapshot: RuleInput) {
		const { signal } = active;
		await persist(() => deleteRule(r.id), () => {
			const restore = async () => {
				if (signal.aborted) return;
				if (form || applyDraft || saving || applyBusy || loading || loadFailed || uncertain) {
					// A sweep can outlast a normal toast. Replace it with a
					// retry that belongs only to this account and this view.
					undo = showToast(t('rules.undoBusy'), {
						variant: 'danger', durationMs: 0, actionLabel: t('common.undo'), onAction: restore
					});
					return;
				}
				await persist(() => createRule(snapshot), () => showToast(t('rules.restored')));
			};
			undo = showToast(t('rules.deleted'), { actionLabel: t('common.undo'), onAction: restore });
		});
	}

	async function cancelDelete() {
		if (!deletePrompt || saving) return;
		const trigger = deletePrompt.trigger;
		deletePrompt = null;
		deleteError = '';
		if (!loadFailed) error = '';
		await tick();
		if (trigger?.isConnected) trigger.focus();
	}

	async function confirmDelete() {
		const pending = deletePrompt;
		if (!pending || saving) return;
		const { signal } = active;
		deleteError = '';
		const ok = await persist(
			() => deleteRule(pending.rule.id),
			() => showToast(t('rules.deleted'))
		);
		if (signal.aborted) return;
		if (ok && !loadFailed) {
			deletePrompt = null;
			await focusAfterDelete(pending.trigger);
			return;
		}
		if (loadFailed || uncertain) {
			// The list is gone or the outcome is unconfirmed: close the dialog
			// so the page alert and Retry path are immediately visible.
			deletePrompt = null;
			deleteError = '';
			await focusPageError();
			return;
		}
		deleteError = error;
	}

	// ── Apply-to-existing-mail (retro sweep) ──
	const RETRO_WINDOWS: RetroWindow[] = ['90d', '1y', 'all'];
	let applyWindow = $state<RetroWindow>('90d');
	let applyMsg = $state('');
	let applyRequest: AbortController | undefined;

	function openApply(r: UserRule) {
		reviewed = null;
		applyRuleId = applyRuleId === r.id ? null : r.id;
		applyDraft = null;
		applyWindow = '90d';
		applyMsg = '';
	}

	// Keep the original tree intact. An array is an implicit conjunction and
	// adds no group depth, even when the stored root is already eight levels deep.
	function reviewException(r: UserRule, group: RuleConditionGroup | null) {
		if (!r.conditions || saving || uncertain || applyBusy || (group && !isException(group))) return;
		applyAllMail = false;
		if (!!exceptionOf(r.conditions) === !!group) {
			applyDraft = null;
			return;
		}
		if (group) applyDraft = withException(r.conditions, group);
		else if (Array.isArray(r.conditions)) applyDraft = r.conditions.slice(0, -1);
	}

	async function saveException(r: UserRule) {
		if (!applyDraft || applyRuleId !== r.id || uncertain || !previewReady) return;
		const conditions = applyDraft;
		await persist(() => updateRule(r.id, { conditions }), () => showToast(t('rules.updated')));
	}

	function isSweepCount(value: unknown) {
		return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
	}

	async function runApply(r: UserRule) {
		if (applyRuleId !== r.id || applyBusy || saving || uncertain || applyDraft || !previewReady || applyMsg) return;
		applyRequest = new AbortController();
		const { signal } = applyRequest;
		applyBusy = true;
		applyMsg = t('rules.applyQueued');
		try {
			const receipt = await applyRuleRetro(r.id, applyWindow, signal);
			if (signal.aborted) return;
			const actionId = receipt?.actionId;
			if (typeof actionId !== 'string' || !actionId.trim()) {
				applyMsg = t('rules.applyFailed');
				return;
			}
			while (!signal.aborted) {
				const st = await getApplyStatus(actionId, signal);
				if (signal.aborted) return;
				if (!st || typeof st.status !== 'string' || !st.status.trim() || st.status === 'failed'
					|| ((st.status === 'done' || st.processed !== undefined) && !isSweepCount(st.processed))
					|| (st.totalEstimate !== undefined && !isSweepCount(st.totalEstimate))
					|| (st.truncated !== undefined && typeof st.truncated !== 'boolean')) {
					applyMsg = t('rules.applyFailed');
					return;
				}
				const count = String(st.processed ?? 0);
				if (st.status === 'done') {
					applyMsg = t('rules.applyDone', { count }) + (st.truncated ? t('rules.applyTruncated') : '');
					showToast(applyMsg);
					return;
				}
				applyMsg = st.totalEstimate === undefined
					? t('rules.applyStillRunning')
					: t('rules.applyProgress', { count, total: String(st.totalEstimate) });
				await new Promise<void>((resolve) => {
					const timer = setTimeout(() => {
						signal.removeEventListener('abort', stop);
						resolve();
					}, 2500);
					function stop() {
						clearTimeout(timer);
						resolve();
					}
					signal.addEventListener('abort', stop, { once: true });
				});
			}
		} catch (e) {
			if (!signal.aborted) applyMsg = parseError(e).message;
		} finally {
			if (!signal.aborted) {
				applyRequest = undefined;
				applyBusy = false;
			}
		}
	}

	// Human-readable summary (rendered as text).
	function summarizeCondition(node: RuleConditionNode): string {
		if (!node || typeof node !== 'object') return '';
		if (isException(node)) return t('rules.preview.exclude');
		if ('conditions' in node && Array.isArray(node.conditions)) {
			const operator = groupOperator(node);
			if (!operator || !node.conditions.length) return JSON.stringify(node);
			const children = node.conditions.map(summarizeCondition);
			if (operator === 'NOT') return children.map(child => 'NOT (' + child + ')').join(' ' + t('rules.and') + ' ');
			return '(' + children.join(operator === 'OR' ? ' OR ' : ' ' + t('rules.and') + ' ') + ')';
		}
		if (!('field' in node)) return '';
		const field = t('rules.field.' + node.field);
		const op = t('rules.op.' + node.op);
		return node.op === 'is_true' ? field + ' ' + op : field + ' ' + op + ' ' + String(node.value);
	}

	function summarize(r: UserRule): string {
		const nodes = Array.isArray(r.conditions) ? r.conditions : r.conditions ? [r.conditions] : [];
		const conds = nodes.map(summarizeCondition).filter(Boolean).join(' ' + t('rules.and') + ' ');
		const acts = (Array.isArray(r.actions) ? r.actions : [])
			.map((a) => {
				if (!a) return '';
				const label = t(`rules.action.${a.type}`);
				const k = paramKeyFor(a.type);
				const p = k ? a.params?.[k] : '';
				return p ? `${label} → ${p}` : label;
			})
			.join(', ');
		if (Array.isArray(r.conditions) && !r.conditions.length) return `${t('rules.applyWindow.all')} · ${acts}`;
		if (!conds) return acts;
		return `${conds} · ${acts}`;
	}

	function ruleDisplayName(r: UserRule): string {
		return r.name.trim() || t('rules.unnamed_fallback', { id: String(r.id) });
	}
</script>

<div class="sj-rules-page">
	<div class="sj-rules-head">
		<div>
			<h1 class="sj-page-title">{t('rules.title')}</h1>
			<p class="sj-rules-subtitle">{t('rules.subtitle')}</p>
		</div>
		{#if !form}
			<Button variant="primary" size="sm" data-testid="rules-new-btn" onclick={startNew} disabled={saving || loading || loadFailed || applyBusy || !!applyDraft}>
				<Icon name="Plus" size={14} strokeWidth={1.75} />
				{t('rules.new')}
			</Button>
		{/if}
	</div>

	{#if error && !deletePrompt}
		<p class="sj-rules-error" role="alert" tabindex="-1">{error}</p>
	{/if}

	{#if review && reviewAvailable}
		{@const current = review}
		{#each suggestionSections as section (section)}
			{@const items = current[section].filter(item => !dismissed.includes(item.id))}
			{#if items.length}
				<section class="sj-rule-review" aria-labelledby={`review-${section}`}>
					<h2 id={`review-${section}`}>{copy[section]}</h2>
					<ul>
						{#each items as item (item.id)}
							{@const action = item.action}
							<li>
								<strong>{t(`rules.field.${item.subject.field}`)} · <bdi>{item.subject.value}</bdi></strong>
								{#if item.kind === 'triage'}
									<p>{t(`rules.action.${action.type}`)} <bdi>{action.param}</bdi> · {copy.triageReason(item.messageCount)}</p>
								{:else}
									<p>{copy.cleanupReason(item.messageCount)}</p>
								{/if}
								<div class="sj-review-actions" role="group" aria-label={item.subject.value}>
									{#each item.choices as choice (choice)}
										<Button size="sm" variant={choice === 'dismiss' ? 'ghost' : 'secondary'}
											disabled={(choice === 'bundle' || choice === 'unsubscribe') && !current.openCleanup}
											onclick={() => pendingReview = { review: current, item, choice }}>
											{copy[choice]}
										</Button>
									{/each}
								</div>
							</li>
						{/each}
					</ul>
				</section>
			{/if}
		{/each}
		{#if current.health.length}
			<section class="sj-rule-review" aria-labelledby="review-health">
				<h2 id="review-health">{copy.health}</h2>
				<ul>
					{#each current.health as row (row.rule.id + '/' + row.kind)}
						<li>
							<strong><bdi>{ruleDisplayName(row.rule)}</bdi></strong>
							{#if row.kind === 'high-regret' && row.attribution}
								<p>{copy['high-regret'](row.attribution.rescues, row.attribution.matches)}</p>
							{:else if row.kind === 'dead' && row.history}
								<p>{copy.dead(row.history.enabledDays)}</p>
							{:else if row.kind === 'shadowed'}
								<p>{copy.shadowed} <bdi>{row.blockers.map(ruleDisplayName).join(', ')}</bdi></p>
							{/if}
						</li>
					{/each}
				</ul>
			</section>
		{/if}
	{/if}

	{#if form}
		<Card title={form.id === null ? t('rules.new') : t('rules.edit')}>
			<fieldset class="sj-rules-form" disabled={saving} aria-label={t('rules.edit')}>
				<Input label={t('rules.name')} placeholder={t('rules.namePlaceholder')} bind:value={form.name} />

				<div class="sj-rules-section">
					<span class="sj-rules-label">{t('rules.conditions')}</span>
					{#each form.conditions as cond, i (i)}
						<div class="sj-rules-row">
							<Select aria-label={t('rules.preview.field')} options={fieldOptions} bind:value={cond.field} onchange={(e) => normalizeFieldOp(cond, e.currentTarget.value)} />
							<Select aria-label={t('rules.preview.op')} options={opOptionsFor(cond.field)} bind:value={cond.op} />
							{#if cond.op !== 'is_true'}
								<Input aria-label={t('rules.value')} placeholder={t('rules.value')} required
									aria-invalid={actionsReady && !validConditionRow(cond)} bind:value={cond.value} />
							{/if}
							<IconButton label={t('rules.removeRow')} variant="ghost" size="sm" onclick={() => removeCondition(i)}>
								<Icon name="X" size={14} strokeWidth={1.75} />
							</IconButton>
						</div>
					{/each}
					{#if !form.conditions.length}
						<Checkbox label={t('rules.applyWindow.all')} bind:checked={form.allMail} />
					{/if}
					<Button variant="ghost" size="sm" onclick={addCondition}>
						<Icon name="Plus" size={14} strokeWidth={1.75} />
						{t('rules.addCondition')}
					</Button>
				</div>

				<div class="sj-rules-section">
					<span class="sj-rules-label">{t('rules.actions')}</span>
					{#each form.actions as act, i (i)}
						{@const pk = paramKeyFor(act.type)}
						<div class="sj-rules-row">
							<Select aria-label={t('rules.preview.action')} options={actionOptions} value={act.type} onchange={(e) => changeActionType(act, e.currentTarget.value)} />
							{#if pk}
								<Input aria-label={t(`rules.actionParam.${act.type}`)} placeholder={t(`rules.actionParam.${act.type}`)} bind:value={act.param} />
							{/if}
							<IconButton label={t('rules.removeRow')} variant="ghost" size="sm" onclick={() => removeAction(i)}>
								<Icon name="X" size={14} strokeWidth={1.75} />
							</IconButton>
						</div>
					{/each}
					<Button variant="ghost" size="sm" onclick={addAction}>
						<Icon name="Plus" size={14} strokeWidth={1.75} />
						{t('rules.addAction')}
					</Button>
				</div>

				<div class="sj-rules-grid">
					<Input label={t('rules.priority')} type="number" bind:value={form.priority} aria-invalid={!validPriority} />
					<Select label={t('rules.runOn')} options={runOnOptions} bind:value={form.runOn} />
				</div>

				<Switch label={t('rules.enabled')} checked={form.enabled} onchange={(e) => (form!.enabled = e.currentTarget.checked)} />
				<Checkbox label={t('rules.stopProcessing')} checked={form.stopProcessing} onchange={(e) => (form!.stopProcessing = e.currentTarget.checked)} />

				{#if suggestedDraft}<p class="sj-rules-delete-impact">{copy.requireClear}</p>{/if}
				<RulePreview bind:reviewed {candidate} requireClear={!!suggestedDraft} locked={saving || uncertain} excluded={!!form.exception}
					incomplete={actionsReady ? undefined : form.actions.length ? t('rules.preview.incomplete') : t('rules.needAction')}
					onexclude={(group) => { if (form && (!group || isException(group))) form.exception = group; }} />

				<div class="sj-rules-form-footer">
					<Button variant="ghost" size="sm" onclick={closeDraft}>{t('rules.cancel')}</Button>
					<Button variant="primary" size="sm" onclick={save} disabled={saving || uncertain || !previewReady || !validPriority}>
						{saving ? t('rules.saving') : t('rules.save')}
					</Button>
				</div>
			</fieldset>
		</Card>
	{:else if loading}
		<div class="sj-rules-loading"><Spinner size={20} label={t('rules.loading')} /></div>
	{:else if loadFailed}
		<Button variant="secondary" data-testid="rules-retry-btn" onclick={() => load()}>{t('common.retry')}</Button>
	{:else if rules.length === 0}
		<EmptyState title={t('rules.empty')} />
	{:else}
		<div class="sj-rules-list">
			{#each rules as r (r.id)}
				{@const actions = sweepActions(r)}
				{@const complete = completeOperands(r.conditions)}
				{@const readOnly = readOnlyReason(r) || (!complete ? t('policyReplay.invalid') : '')}
				{@const reasonId = `rule-readonly-reason-${r.id}`}
				<div class="sj-rules-entry">
					<div class="sj-rules-item">
						<Switch aria-label={ruleDisplayName(r)} aria-describedby={readOnly ? reasonId : undefined} checked={r.enabled} disabled={saving || applyBusy || !!applyDraft || (!r.enabled && (!complete || !canAuthorActions(r)))} onchange={() => toggle(r)} />
						<div class="sj-rules-item__body">
							<span class="sj-rules-item__name">{ruleDisplayName(r)}</span>
							<span class="sj-rules-item__summary">{summarize(r)}</span>
							{#if readOnly}
								<p class="sj-rules-item__reason" id={reasonId}>{readOnly}</p>
							{/if}
						</div>
						{#if r.conditions && actions.length}
						<IconButton label={t('rules.applyExisting')} variant="ghost" size="sm" onclick={() => openApply(r)} disabled={saving || applyBusy || !!applyDraft}>
							<Icon name="RefreshCw" size={14} strokeWidth={1.75} />
						</IconButton>
						{/if}
						{#if canEdit(r)}
						<IconButton label={t('rules.edit')} variant="ghost" size="sm" onclick={() => startEdit(r)} disabled={saving || applyBusy || !!applyDraft}>
							<Icon name="Pencil" size={14} strokeWidth={1.75} />
						</IconButton>
						{:else}
							<details><summary>{t('rules.readOnlyDetails')}</summary><pre>{JSON.stringify({ conditions: r.conditions, actions: r.actions }, null, 2)}</pre></details>
						{/if}
						<IconButton label={t('rules.delete')} data-testid={`rule-delete-${r.id}`} variant="ghost" size="sm" onclick={(event) => requestDelete(r, event)} disabled={saving || applyBusy || !!applyDraft || !!deletePrompt}>
							<Icon name="Trash2" size={14} strokeWidth={1.75} />
						</IconButton>
					</div>

					{#if applyRuleId === r.id}
						{@const conditions = applyDraft ?? r.conditions}
						<div class="sj-rules-apply">
							<span class="sj-rules-apply__title">{t('rules.applyExisting')}</span>
							{#if conditions && actions.length && !applyBusy && !applyMsg}
								{#if Array.isArray(applyDraft) && !applyDraft.length}
									<Checkbox label={t('rules.applyWindow.all')} bind:checked={applyAllMail} disabled={saving || uncertain} />
								{/if}
								<RulePreview bind:reviewed {candidate} locked={saving || uncertain}
									excluded={!!exceptionOf(conditions)} onexclude={canAuthorActions(r) ? group => reviewException(r, group) : undefined} />
							{/if}
							{#if applyDraft}
								<p>{t('rules.preview.beforeSweep')}</p>
							{:else}
							<fieldset class="sj-rules-apply__windows">
								{#each RETRO_WINDOWS as win (win)}
									<label class="sj-rules-apply__opt">
										<input type="radio" name="apply-window-{r.id}" value={win} bind:group={applyWindow} disabled={applyBusy} />
										<span>{t(`rules.applyWindow.${win}`)}</span>
									</label>
								{/each}
							</fieldset>
							{/if}
							<div class="sj-rules-apply__actions">
								<Button variant="ghost" size="sm" onclick={closeDraft} disabled={applyBusy || saving}>
									{t('rules.cancel')}
								</Button>
								{#if applyDraft}
									<Button variant="primary" size="sm" onclick={() => saveException(r)} disabled={saving || uncertain || !previewReady}>
										{saving ? t('rules.saving') : t('rules.save')}
									</Button>
								{:else}
									<Button variant="primary" size="sm" onclick={() => runApply(r)} disabled={applyBusy || uncertain || !previewReady || !!applyMsg}>
										{applyBusy ? t('rules.applyRunning') : t('rules.applyRun')}
									</Button>
								{/if}
							</div>
							{#if applyMsg}
								<p class="sj-rules-apply__msg" role="status">{applyMsg}</p>
							{/if}
						</div>
					{/if}
				</div>
			{/each}
		</div>
	{/if}
</div>

<div class="sj-rules-dialogs">
<UnsavedGuardDialog guard={unsavedGuard} />

{#if pendingReview && pendingReview.review === review && reviewAvailable}
	{@const choice = pendingReview.choice}
	{@const subject = pendingReview.item.subject}
	{@const action = pendingReview.item.action}
	<Dialog open title={copy[choice]} onClose={() => pendingReview = null}>
		{#snippet children()}
			<p class="sj-rules-delete-summary">{t(`rules.field.${subject.field}`)} · <bdi>{subject.value}</bdi></p>
			{#if choice === 'create-rule' || choice === 'auto-archive-rule'}
				<p class="sj-rules-delete-summary">{t(`rules.action.${action.type}`)} <bdi>{action.param}</bdi></p>
				<p class="sj-rules-delete-impact">{copy.draft}</p>
			{:else}
				<p class="sj-rules-delete-impact">{choice === 'dismiss' ? copy.hide : choice === 'bundle' ? copy.group : copy.stop}</p>
			{/if}
		{/snippet}
		{#snippet footer()}
			<Button size="sm" variant="ghost" onclick={() => pendingReview = null}>{t('rules.cancel')}</Button>
			<Button size="sm" onclick={confirmReview}>{t('common.confirm')}</Button>
		{/snippet}
	</Dialog>
{/if}

<Dialog
	open={deletePrompt !== null}
	title={t('rules.deleteConfirm', { name: deletePrompt ? ruleDisplayName(deletePrompt.rule) : '' })}
	onClose={cancelDelete}
>
	{#snippet children()}
		{#if deletePrompt}
			{@const target = deletePrompt.rule}
			<p class="sj-rules-delete-summary">{summarize(target)}</p>
			<p class="sj-rules-delete-impact">{t('rules.deleteImpact')}</p>
			<p class="sj-rules-delete-impact">{deleteReason(target)}</p>
			{#if deleteError}
				<p class="sj-rules-error" role="alert">{deleteError}</p>
			{/if}
		{/if}
	{/snippet}
	{#snippet footer()}
		<Button size="sm" variant="ghost" data-testid="rule-delete-cancel-btn" disabled={saving} onclick={cancelDelete}>
			{t('rules.cancel')}
		</Button>
		<Button size="sm" variant="danger" data-testid="rule-delete-confirm-btn" disabled={saving} onclick={confirmDelete}>
			{saving ? t('rules.saving') : t('rules.delete')}
		</Button>
	{/snippet}
</Dialog>
</div>

<style>
	.sj-rules-page {
		max-width: 720px;
		margin: 0 auto;
		padding: clamp(16px, 4vw, 28px) clamp(12px, 4vw, 24px) 48px;
	}

	.sj-rules-head {
		display: flex;
		align-items: flex-start;
		justify-content: space-between;
		gap: 12px;
		margin-bottom: 16px;
	}

	.sj-page-title {
		font-size: clamp(20px, 16px + 1.2vw, 24px);
		font-weight: var(--weight-semibold);
		letter-spacing: var(--tracking-display);
		margin: 0;
		color: var(--text-primary);
	}

	.sj-rules-subtitle {
		font-size: var(--text-sm);
		color: var(--text-secondary);
		margin: 4px 0 0;
	}

	.sj-rules-error {
		font-size: var(--text-sm);
		color: var(--danger-fg);
		background: var(--danger-bg);
		border-radius: var(--radius-sm);
		padding: 8px 12px;
		margin: 0 0 12px;
	}

	.sj-rules-loading {
		display: flex;
		align-items: center;
		justify-content: center;
		padding: 3rem;
	}

	.sj-rules-form {
		min-width: 0;
		margin: 0;
		padding: 0;
		border: 0;
		display: flex;
		flex-direction: column;
		gap: 14px;
	}

	.sj-rules-section {
		display: flex;
		flex-direction: column;
		gap: 8px;
	}

	.sj-rules-label {
		font-size: var(--text-sm);
		font-weight: var(--weight-semibold);
		color: var(--text-primary);
	}

	.sj-rules-row {
		display: flex;
		gap: 8px;
		align-items: center;
		flex-wrap: wrap;
	}

	.sj-rules-row :global(.sj-select-wrap),
	.sj-rules-row :global(.sj-field) {
		flex: 1 1 140px;
		min-width: 120px;
	}

	.sj-rules-grid {
		display: grid;
		grid-template-columns: 1fr 1fr;
		gap: 12px;
	}

	.sj-rules-form-footer {
		display: flex;
		justify-content: flex-end;
		gap: 8px;
		margin-top: 4px;
	}

	.sj-rules-list {
		display: flex;
		flex-direction: column;
		gap: 8px;
	}

	.sj-rule-review {
		margin-block: var(--space-5);
		font-size: var(--text-sm);
		line-height: var(--leading-normal);
		color: var(--text-primary);
		overflow-wrap: anywhere;
	}

	.sj-rule-review h2 {
		margin: 0 0 var(--space-1);
		font-size: var(--text-md);
		font-weight: var(--weight-semibold);
	}

	.sj-rule-review ul {
		list-style: none;
		margin: 0;
		padding: 0;
	}

	.sj-rule-review li {
		padding-block: var(--space-3);
		border-top: 1px solid var(--border-subtle);
	}

	.sj-rule-review p {
		margin: var(--space-1) 0 0;
		color: var(--text-secondary);
	}

	.sj-review-actions {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2);
		margin-top: var(--space-2);
	}

	.sj-rules-item {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 12px;
		padding: 12px 14px;
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
	}

	.sj-rules-item__body {
		display: flex;
		flex-direction: column;
		gap: 2px;
		flex: 1;
		min-width: 0;
	}

	.sj-rules-item__name {
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
		color: var(--text-primary);
	}

	.sj-rules-item__summary {
		font-size: var(--text-xs);
		color: var(--text-caption);
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}

	.sj-rules-item__reason {
		margin: var(--space-1) 0 0;
		font-size: var(--text-xs);
		line-height: var(--leading-normal);
		color: var(--text-secondary);
		overflow-wrap: anywhere;
	}

	.sj-rules-item details { min-width: 0; max-width: 100%; }
	.sj-rules-item details[open] { flex: 1 1 100%; }
	.sj-rules-item details summary {
		min-height: var(--touch-target-min);
		padding-block: var(--space-3);
		cursor: pointer;
		font-size: var(--text-sm);
		line-height: var(--leading-normal);
		color: var(--text-secondary);
	}
	.sj-rules-item details summary:focus-visible { outline: none; box-shadow: var(--focus-ring); border-radius: var(--radius-sm); }
	.sj-rules-item details pre {
		margin: var(--space-2) 0 0;
		padding: var(--space-3);
		max-width: 100%;
		overflow-x: auto;
		white-space: pre-wrap;
		overflow-wrap: anywhere;
		font-family: var(--font-mono);
		font-size: var(--text-xs);
		line-height: var(--leading-normal);
		color: var(--text-primary);
		background: var(--surface-sunken);
		border: 1px solid var(--border-subtle);
		border-radius: var(--radius-sm);
	}

	@media (max-width: 767px) {
		.sj-rules-item details { flex: 1 1 100%; }
	}

	@media (max-width: 767px), (pointer: coarse) {
		.sj-rules-page :global(.sj-switch),
		.sj-rules-page :global(.sj-btn),
		.sj-rules-page :global(.sj-iconbtn),
		.sj-rules-page :global(.sj-input),
		.sj-rules-page :global(.sj-select) {
			min-height: var(--touch-target-min);
			min-width: var(--touch-target-min);
		}
		.sj-rules-dialogs :global(.sj-btn) {
			min-height: var(--touch-target-min);
			min-width: var(--touch-target-min);
		}
	}

	.sj-rules-entry {
		display: flex;
		flex-direction: column;
	}

	.sj-rules-apply {
		display: flex;
		flex-direction: column;
		gap: 10px;
		margin-top: 6px;
		padding: 12px 14px;
		background: var(--surface-subtle, var(--surface-card));
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
	}

	.sj-rules-apply__title {
		font-size: var(--text-sm);
		font-weight: var(--weight-semibold);
		color: var(--text-primary);
	}

	.sj-rules-apply__windows {
		display: flex;
		flex-wrap: wrap;
		gap: 14px;
		border: 0;
		margin: 0;
		padding: 0;
	}

	.sj-rules-apply__opt {
		display: flex;
		align-items: center;
		gap: 6px;
		font-size: var(--text-sm);
		color: var(--text-secondary);
		cursor: pointer;
	}

	.sj-rules-apply__actions {
		display: flex;
		justify-content: flex-end;
		gap: 8px;
	}

	.sj-rules-apply__msg {
		font-size: var(--text-xs);
		color: var(--text-secondary);
		margin: 0;
	}

	.sj-rules-delete-summary {
		margin: 0 0 var(--space-3);
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
		color: var(--text-primary);
		overflow-wrap: anywhere;
	}

	.sj-rules-delete-impact {
		margin: 0 0 var(--space-2);
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}
</style>
