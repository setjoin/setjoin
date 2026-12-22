<svelte:options runes={true} />

<script lang="ts">
	import { onMount, tick, untrack } from 'svelte';
	import {
		adminRetentionPolicies, adminRetentionCreate, adminRetentionUpdate, adminRetentionDelete,
		adminLogRetention, adminLogRetentionSet, adminRetentionPrune, adminConfigGet, adminConfigSet,
		type RetentionPolicy, type LogRetentionSettings
	} from '$lib/admin/client';
	import {
		Badge, Button, Card, Input, Dialog, Checkbox, ConfirmDestructive, Select, Table,
		EmptyState, ListSkeleton, type TableColumn
	} from '$lib/components/ui';
	import AdminUnavailableState from '$lib/components/admin/AdminUnavailableState.svelte';
	import { classifyAdminUnavailable } from '$lib/admin/unavailable';
	import { useUnsavedGuard } from '$lib/composables/unsaved-guard.svelte';
	import UnsavedGuardDialog from '$lib/composables/UnsavedGuardDialog.svelte';
	import {
		adminConsoles, adminPermissions, authenticated, authIdentity, hasPermission,
		impersonating, registerAuthSessionTeardown, user
	} from '$lib/stores/auth';
	import { jmapSession } from '$lib/stores/session';
	import { captureMailLogin, mailLoginGeneration } from '$lib/offline/personalSession';
	import { formatNumber, t } from '$lib/i18n';
	import {
		checkedCounts, checkedLogs, checkedPolicies, integer, logFields, matchesPolicy,
		policyDraft, purgeKeys, purgeValue, refused, sameLogs, validatePolicy,
		type EditableLogs, type FieldErrors, type PolicyValues, type PurgeKey
	} from './retention';

	type Problem = 'unknown' | 'invalidPurge' | 'invalidLog' | 'changed' | 'refused' |
		'unconfirmed' | 'verify' | 'mismatch' | 'unavailable';
	type State = { busy: boolean; problem?: Problem; error?: unknown; verified?: boolean };
	type Purge = State & { key: PurgeKey; confirmed?: number; draft: string; target?: number };
	type Logs = State & { confirmed?: LogRetentionSettings; draft: EditableLogs; target?: LogRetentionSettings };
	type Verification = { id: number; policy: PolicyValues; remove: boolean };
	type Policies = State & { rows?: RetentionPolicy[]; target?: Verification; receipt?: Verification };
	type Scope = { key: string; live: () => boolean; controller: AbortController };

	const actor = $derived($authenticated && $user?.isAdmin && $user.accountType !== 'guest' &&
		!$jmapSession?.isGuest && (!$jmapSession?.username || $jmapSession.username === $user.email) &&
		$adminConsoles.includes('mail')
		? JSON.stringify([$mailLoginGeneration, authIdentity($user), $user.email, $impersonating]) : '');
	const compliance = $derived(hasPermission($adminPermissions, 'compliance.write'));
	const config = $derived(hasPermission($adminPermissions, 'system.config'));
	const columns: TableColumn[] = $derived([
		{ key: 'name', label: t('retention.name') }, { key: 'duration', label: t('retention.duration') },
		{ key: 'action', label: t('retention.action') }, { key: 'default', label: t('retention.default') },
		{ key: 'domain', label: t('retention.domain') }, { key: 'actions', label: t('retention.actions') }
	]);
	const templates = [
		{ key: 'default', days: 730 }, { key: 'finance', days: 2555 },
		{ key: 'hr', days: 365 }, { key: 'short', days: 90 }
	];
	const templateOptions = $derived([
		{ value: '', label: t('retention.choose') },
		...templates.map(({ key }) => ({ value: t('retention.template.' + key), label: t('retention.template.' + key) }))
	]);

	let scope = $state.raw<Scope | null>(null);
	let purges = $state<Purge[]>([]);
	let logs = $state<Logs>(newLogs());
	let policies = $state<Policies>({ busy: false });
	const policyRows = $derived(policies.rows?.map((policy) => ({ ...policy })) ?? []);
	let editing = $state.raw<RetentionPolicy | null>(null);
	let form = $state(policyDraft());
	let fields = $state<FieldErrors>({});
	let formNode = $state<HTMLElement>();
	let editorOpen = $state(false);
	let original = $state('');
	let discard = $state(false);
	let formError = $state<Problem>();
	let deleting = $state.raw<RetentionPolicy | null>(null);
	let confirmPrune = $state(false);
	let pruneBusy = $state(false);
	let confirmationError = $state<Problem>();
	let pruneResult = $state.raw<{ table: string; deleted: number }[]>([]);
	let pruneUnknown = $state(false);
	const policyDirty = $derived(editorOpen && JSON.stringify(form) !== original);
	const guard = useUnsavedGuard(() => policyDirty ||
		purges.some((card) => card.confirmed !== undefined && card.draft !== String(card.confirmed)) ||
		logFields.some((key) => logs.confirmed && logs.draft[key] !== String(logs.confirmed[key] ?? '')));

	function newLogs(): Logs {
		return { busy: false, draft: { messageTraceDays: '', mailboxAuditLogDays: '', authEventDays: '' } };
	}

	function reset() {
		scope?.controller.abort();
		scope = null;
		guard.stay();
		purges = purgeKeys.map((key) => ({ key, busy: false, draft: '' }));
		logs = newLogs();
		policies = { busy: false };
		form = policyDraft();
		original = '';
		editing = deleting = null;
		discard = editorOpen = confirmPrune = pruneBusy = pruneUnknown = false;
		confirmationError = formError = undefined;
		fields = {};
		pruneResult = [];
	}

	onMount(() => {
		const unregister = registerAuthSessionTeardown(reset);
		return () => { unregister(); reset(); };
	});

	$effect(() => {
		const key = actor;
		untrack(() => {
			reset();
			if (!key) return;
			scope = { key, live: captureMailLogin(), controller: new AbortController() };
			for (const card of purges) void readPurge(card);
			void readLogs();
			void readPolicies();
		});
	});

	$effect(() => {
		if (!compliance) {
			editorOpen = discard = confirmPrune = false;
			editing = deleting = null;
			form = policyDraft();
			original = '';
		}
	});

	function request(grant?: 'system' | 'compliance') {
		const owner = scope;
		return {
			signal: owner?.controller.signal,
			stillCurrent: () => !!owner && scope === owner && owner.live() && actor === owner.key &&
				(!grant || (grant === 'system' ? config : compliance))
		};
	}

	function start(state: State) {
		state.busy = true;
		state.verified = false;
		state.problem = undefined;
		state.error = undefined;
	}

	async function readPurge(card: Purge) {
		const read = request();
		if (!read.stillCurrent() || card.busy || !purges.includes(card)) return;
		start(card);
		try {
			const result = await adminConfigGet(card.key, read);
			if (!read.stillCurrent()) return;
			const days = purgeValue(card.key, result);
			if (card.target !== undefined && card.target !== days) {
				card.problem = 'mismatch';
				return;
			}
			card.verified = card.target !== undefined;
			card.confirmed = days;
			card.draft = String(days);
			card.target = undefined;
		} catch (error) {
			if (!read.stillCurrent()) return;
			card.problem = card.target === undefined ? 'unknown' : 'verify';
			card.error = error;
		} finally {
			if (read.stillCurrent()) card.busy = false;
		}
	}

	async function savePurge(card: Purge) {
		const write = request('system');
		if (!write.stillCurrent() || card.busy || card.confirmed === undefined ||
			card.target !== undefined || !purges.includes(card)) return;
		const value = integer(card.draft);
		if (value === undefined) {
			card.problem = 'invalidPurge';
			return;
		}
		start(card);
		card.target = value;
		try {
			await adminConfigSet(card.key, String(value), false, { ...write, requireNoContent: true });
		} catch (error) {
			if (purges.includes(card)) {
				card.problem = refused(error) ? 'refused' : 'unconfirmed';
				if (card.problem === 'refused') card.target = undefined;
			}
			return;
		} finally {
			if (purges.includes(card)) {
				card.busy = false;
				if (!write.stillCurrent()) card.problem = 'unconfirmed';
			}
		}
		if (write.stillCurrent()) await readPurge(card);
	}

	async function readLogs() {
		const read = request();
		if (!read.stillCurrent() || logs.busy) return;
		start(logs);
		try {
			const value = checkedLogs(await adminLogRetention(read));
			if (!read.stillCurrent()) return;
			if (logs.target && !sameLogs(logs.target, value)) {
				logs.problem = 'mismatch';
				return;
			}
			logs.verified = !!logs.target;
			logs.confirmed = value;
			for (const key of logFields) logs.draft[key] = String(value[key] ?? '');
			logs.target = undefined;
			pruneUnknown = false;
		} catch (error) {
			if (!read.stillCurrent()) return;
			logs.problem = logs.target ? 'verify' : 'unavailable';
			logs.error = error;
		} finally {
			if (read.stillCurrent()) logs.busy = false;
		}
	}

	async function saveLogs() {
		const write = request('compliance');
		if (!write.stillCurrent() || logs.busy || !logs.confirmed || logs.target || pruneBusy) return;
		const card = logs;
		const expected = { ...logs.confirmed };
		for (const key of logFields) {
			const raw = logs.draft[key];
			const days = raw === '' ? null : integer(raw, 1, Number.MAX_SAFE_INTEGER);
			if (days === undefined) {
				logs.problem = 'invalidLog';
				return;
			}
			expected[key] = days;
		}
		start(logs);
		try {
			// PUT replaces all four fields. Check for an intervening change,
			// including the fourth setting which is not editable on this page.
			const latest = checkedLogs(await adminLogRetention(write));
			if (!write.stillCurrent()) return;
			if (!sameLogs(latest, logs.confirmed)) {
				logs.problem = 'changed';
				return;
			}
			logs.target = expected;
			await adminLogRetentionSet(expected, write);
		} catch (error) {
			if (card === logs) {
				card.problem = !card.target ? 'unavailable' : refused(error) ? 'refused' : 'unconfirmed';
				if (card.problem === 'refused') card.target = undefined;
			}
			return;
		} finally {
			if (card === logs) {
				card.busy = false;
				if (!write.stillCurrent() && card.target) card.problem = 'unconfirmed';
			}
		}
		if (write.stillCurrent()) await readLogs();
	}

	async function readPolicies() {
		const read = request();
		if (!read.stillCurrent() || policies.busy) return;
		start(policies);
		try {
			const rows = checkedPolicies(await adminRetentionPolicies(read));
			if (!read.stillCurrent()) return;
			policies.rows = rows;
			const expected = policies.target;
			if (!expected) return;
			const row = rows.find((policy) => policy.id === expected.id);
			if (expected.remove ? !!row : !row || !matchesPolicy(row, expected.policy)) {
				policies.problem = 'mismatch';
				return;
			}
			policies.receipt = expected;
			policies.target = undefined;
		} catch (error) {
			if (!read.stillCurrent()) return;
			policies.problem = policies.target ? 'verify' : 'unavailable';
			policies.error = error;
		} finally {
			if (read.stillCurrent()) policies.busy = false;
		}
	}

	function openForm(policy: RetentionPolicy | null, template?: string) {
		if (!compliance || !policies.rows || policies.busy || policies.target || editorOpen || deleting) return;
		const preset = templates.find(({ key }) => t('retention.template.' + key) === template);
		editing = policy;
		form = policyDraft(preset ? {
			name: template, description: t('retention.templateDesc.' + preset.key), retainDays: preset.days
		} : policy ?? undefined);
		original = JSON.stringify(form);
		fields = {};
		formError = undefined;
		editorOpen = true;
	}

	function finishForm() {
		editing = null;
		discard = editorOpen = false;
		form = policyDraft();
		original = '';
		formError = undefined;
	}

	function askClose() {
		if (policies.busy) return;
		if (policyDirty) discard = true;
		else finishForm();
	}

	function samePolicy(item: RetentionPolicy) {
		return policies.rows?.some((row) => row.id === item.id && matchesPolicy(row, item));
	}

	async function savePolicy() {
		const write = request('compliance');
		const current = editing;
		if (!editorOpen || !write.stillCurrent() || policies.busy || policies.target ||
			(current && !samePolicy(current))) return;
		fields = validatePolicy(form, current);
		formError = undefined;
		if (Object.keys(fields).length) {
			await tick();
			formNode?.querySelector<HTMLInputElement>('input[aria-invalid="true"]')?.focus();
			return;
		}
		const values: PolicyValues = {
			name: form.name.trim(), description: form.description.trim(), action: form.action,
			retainDays: form.forever ? null : Number(form.duration),
			isDefault: form.isDefault, domainId: form.domain ? Number(form.domain) : undefined
		};
		const section = policies;
		start(section);
		section.receipt = undefined;
		try {
			let id: number;
			if (current) {
				await adminRetentionUpdate(current.id, values, write);
				id = current.id;
			} else {
				id = (await adminRetentionCreate(values, write)).id;
			}
			if (!write.stillCurrent()) return;
			section.target = { id, policy: values, remove: false };
			finishForm();
		} catch (error) {
			if (!write.stillCurrent()) return;
			if (refused(error)) formError = 'refused';
			else formError = 'unconfirmed';
			return;
		} finally {
			if (section === policies) {
				section.busy = false;
				if (!write.stillCurrent()) section.problem = 'unconfirmed';
			}
		}
		if (write.stillCurrent()) await readPolicies();
	}

	function closeConfirm() {
		if (policies.busy || pruneBusy) return;
		deleting = null;
		confirmPrune = false;
		confirmationError = undefined;
	}

	async function removePolicy(item: RetentionPolicy) {
		const write = request('compliance');
		if (!write.stillCurrent() || deleting !== item || !samePolicy(item) || policies.busy || policies.target) return;
		const section = policies;
		start(section);
		confirmationError = undefined;
		section.receipt = undefined;
		try {
			await adminRetentionDelete(item.id, write);
			if (!write.stillCurrent()) return;
			section.target = { id: item.id, policy: item, remove: true };
			deleting = null;
		} catch (error) {
			if (!write.stillCurrent()) return;
			if (refused(error)) confirmationError = 'refused';
			else {
				deleting = null;
				section.problem = 'unconfirmed';
			}
			return;
		} finally {
			if (section === policies) {
				section.busy = false;
				if (!write.stillCurrent()) section.problem = 'unconfirmed';
			}
		}
		if (write.stillCurrent()) await readPolicies();
	}

	async function runPrune() {
		const write = request('compliance');
		if (!write.stillCurrent() || !confirmPrune || pruneBusy || logs.busy || !logs.confirmed ||
			logs.target || pruneUnknown) return;
		const card = logs;
		pruneBusy = true;
		pruneResult = [];
		confirmationError = undefined;
		try {
			const values = checkedCounts(await adminRetentionPrune(write));
			if (!write.stillCurrent()) return;
			pruneResult = values;
			confirmPrune = false;
		} catch (error) {
			if (!write.stillCurrent()) return;
			if (refused(error)) confirmationError = 'refused';
			else {
				pruneUnknown = true;
				confirmPrune = false;
			}
		} finally {
			if (card === logs) {
				pruneBusy = false;
				if (!write.stillCurrent()) pruneUnknown = true;
			}
		}
	}

	function duration(days: number | null) {
		return days === null ? t('retention.forever') :
			t(days === 1 ? 'retention.day' : 'retention.days', { days: formatNumber(days) });
	}

	function purgeLabel(days: number) {
		return days === 0 ? t('retention.off') : duration(days);
	}

	function scopeLabel(domain?: number) {
		return domain === undefined ? t('retention.global') : t('retention.domainNumber', { id: String(domain) });
	}
</script>

{#snippet feedback(state: State, check: () => void, discardAndReload?: () => void)}
	{#if state.problem}
		{@const retry = state.problem === 'unknown' || state.problem === 'unavailable'}
		{@const verify = state.problem === 'unconfirmed' || state.problem === 'verify' || state.problem === 'mismatch'}
		{#if retry && classifyAdminUnavailable(state.error)}
			<AdminUnavailableState error={state.error} description={t('retention.' + state.problem)} onRetry={check} />
		{:else}
			<div class="feedback" role="alert">
				<p>{t('retention.' + state.problem)}</p>
				{#if retry || verify}
					<Button variant="secondary" disabled={state.busy} onclick={check}>
						{t(retry ? 'common.retry' : 'retention.check')}
					</Button>
				{/if}
				{#if discardAndReload && (state.problem === 'changed' || state.problem === 'mismatch')}
					<Button variant="secondary" disabled={state.busy} onclick={discardAndReload}>{t('retention.reload')}</Button>
				{/if}
			</div>
		{/if}
	{/if}
{/snippet}

{#if actor && scope?.key === actor}
<div class="retention">
	<header>
		<h1>{t('admin.retention')}</h1>
		<p>{t('retention.subtitle')}</p>
	</header>

	<section aria-label={t('retention.logs')}>
		<Card title={t('retention.logs')}>
			<div class="stack">
				<p>{t('retention.logHint')}</p>
				{#if logs.busy && !logs.confirmed}
					<ListSkeleton rows={3} label={t('retention.loading')} />
				{:else if logs.confirmed}
					<div class="log-fields">
						{#each logFields as key (key)}
							<Input type="number" min="1" step="1" label={t('retention.' + key)} value={logs.draft[key]}
								disabled={!compliance || logs.busy || pruneBusy || !!logs.target}
								oninput={(event) => {
									logs.draft[key] = event.currentTarget.value;
									logs.verified = false;
									if (logs.problem !== 'changed') logs.problem = undefined;
								}} />
						{/each}
					</div>
				{/if}
				{@render feedback(logs, readLogs, () => { logs.target = undefined; void readLogs(); })}
				{#if logs.verified && logs.confirmed}
					<div class="feedback" role="status">
						<strong>{t('retention.confirmed')}</strong>
						{#each logFields as key (key)}
							<span>{t('retention.' + key)} · {duration(logs.confirmed[key])}</span>
						{/each}
						<span>{t('retention.webhook')} · {duration(logs.confirmed.webhookDeliveryDays)}</span>
					</div>
				{/if}
				<div class="actions">
					<Button disabled={!compliance || logs.busy || pruneBusy || !logs.confirmed || !!logs.target || logs.problem === 'changed'}
						onclick={saveLogs}>{t('retention.saveLogs')}</Button>
					<Button variant="secondary" disabled={!compliance || logs.busy || pruneBusy || !logs.confirmed ||
						!!logs.target || pruneUnknown || !!logs.problem} onclick={() => { confirmPrune = true; confirmationError = undefined; }}>
						{t('retention.pruneTitle')}
					</Button>
				</div>
				{#if pruneUnknown}
					<div class="feedback" role="alert">
						<p>{t('retention.unknownPrune')}</p>
						<Button variant="secondary" disabled={logs.busy} onclick={readLogs}>{t('retention.check')}</Button>
					</div>
				{:else if pruneResult.length}
					<div role="status" class="feedback">
						{#each pruneResult as item (item.table)}
							<p>{item.table}: {t(item.deleted === 1 ? 'retention.deletedRow' : 'retention.deletedRows', { count: formatNumber(item.deleted) })}</p>
						{/each}
					</div>
				{/if}
			</div>
		</Card>
	</section>
	{#each purges as card (card.key)}
		{@const spam = card.key === 'spam_purge_days'}
		{@const title = t(spam ? 'retention.spam' : 'retention.deleted')}
		<section aria-label={title}>
			<Card {title}>
				<div class="stack">
					<p>{t('retention.purgeHint')}</p>
					{#if card.busy && card.confirmed === undefined}
						<ListSkeleton rows={1} label={t('retention.loading')} />
					{:else if card.confirmed !== undefined}
						<Input type="number" min="0" step="1" label={t(spam ? 'retention.spamDays' : 'retention.deletedDays')}
							value={card.draft} disabled={card.busy || !config || card.target !== undefined}
							oninput={(event) => {
								card.draft = event.currentTarget.value;
								card.problem = undefined;
								card.verified = false;
							}} />
						{#if card.verified}
							<p role="status">{t('retention.confirmed')} · {title} · {purgeLabel(card.confirmed)}</p>
						{:else}
							<p>{t('retention.current')} · {purgeLabel(card.confirmed)}</p>
						{/if}
					{/if}
					{@render feedback(card, () => void readPurge(card), () => { card.target = undefined; void readPurge(card); })}
					<div class="actions">
						<Button disabled={!config || card.busy || card.confirmed === undefined || card.target !== undefined}
							onclick={() => savePurge(card)}>{t('common.save')}</Button>
					</div>
				</div>
			</Card>
		</section>
	{/each}

	<section aria-label={t('retention.policies')}>
		<Card title={t('retention.policies')}>
			<div class="stack">
				<div class="actions">
					<Select label={t('admin.filter.retention_template')} options={templateOptions}
						disabled={!compliance || policies.busy || !policies.rows || !!policies.target}
						onchange={(event) => {
							const template = event.currentTarget.value;
							if (template) openForm(null, template);
							event.currentTarget.value = '';
						}} />
					<Button disabled={!compliance || policies.busy || !policies.rows || !!policies.target}
						onclick={() => openForm(null)}>{t('retention.newPolicy')}</Button>
				</div>
				{@render feedback(policies, readPolicies, () => { policies.target = undefined; void readPolicies(); })}
				{#if policies.receipt}
					{@const verified = policies.receipt}
					<p role="status">
						{t(verified.remove ? 'retention.removed' : 'retention.confirmed')} ·
						<bdi>{verified.policy.name}</bdi> · {duration(verified.policy.retainDays)} ·
						{scopeLabel(verified.policy.domainId)} · #{verified.id}
					</p>
				{/if}
				{#if policies.busy && !policies.rows}
					<ListSkeleton rows={4} variant="table" label={t('retention.loading')} />
				{:else if policies.rows?.length}
					<Table {columns} rows={policyRows} rowKey={(row) => String(row.id)} scrollLabel={t('retention.table')}>
						{#snippet cell(row, column)}
							{#if column.key === 'name'}
								<strong><bdi>{row.name}</bdi></strong>
								{#if row.description}<p><bdi>{row.description}</bdi></p>{/if}
							{:else if column.key === 'duration'}
								{duration(row.retainDays)}
							{:else if column.key === 'action'}
								<Badge variant={row.action === 'delete' ? 'danger' : 'info'} label={t('retention.action.' + row.action)} />
							{:else if column.key === 'default'}
								{row.isDefault ? t('retention.default') : ''}
							{:else if column.key === 'domain'}
								{scopeLabel(row.domainId)}
							{:else}
								<div class="actions">
									<Button variant="secondary" disabled={!compliance || policies.busy || !!policies.problem}
										onclick={() => openForm(row)}>{t('common.edit')}</Button>
									<Button variant="ghost" disabled={!compliance || policies.busy || !!policies.problem}
										onclick={() => {
											if (compliance && !policies.busy && samePolicy(row)) { deleting = row; confirmationError = undefined; }
										}}>{t('common.delete')}</Button>
								</div>
							{/if}
						{/snippet}
					</Table>
				{:else if policies.rows}
					<EmptyState title={t('admin.retention.empty')} />
				{/if}
			</div>
		</Card>
	</section>
</div>

{#if editorOpen}
	<Dialog open title={t(editing ? 'retention.editPolicy' : 'retention.createPolicy')}
		onClose={policies.busy ? undefined : askClose}>
		{#snippet children()}
			<div class="stack" bind:this={formNode}>
				<fieldset disabled={policies.busy || !compliance || formError === 'unconfirmed'}>
					<legend class="sr-only">{t('retention.policies')}</legend>
					<Input label={t('retention.name')} value={form.name} error={fields.name && t('retention.' + fields.name)}
						oninput={(event) => { form.name = event.currentTarget.value; fields.name = undefined; }} />
					<Input label={t('retention.description')} bind:value={form.description} />
					<Input label={t('retention.daysLabel')} type="number" min="1" step="1"
						value={form.duration} disabled={form.forever} error={fields.duration && t('retention.' + fields.duration)}
						oninput={(event) => { form.duration = event.currentTarget.value; fields.duration = undefined; }} />
					<Checkbox label={t('retention.keep')} checked={form.forever} onchange={(event) => {
						form.forever = event.currentTarget.checked;
						fields.duration = undefined;
					}} />
					<Select label={t('retention.action')} value={form.action} onchange={(event) => {
						form.action = event.currentTarget.value as RetentionPolicy['action'];
					}}>
						<option value="delete">{t('retention.action.delete')}</option>
						<option value="hold">{t('retention.action.hold')}</option>
						{#if editing?.action === 'archive'}<option value="archive">{t('retention.action.archive')}</option>{/if}
					</Select>
					<Checkbox label={t('retention.defaultPolicy')} bind:checked={form.isDefault} />
					<Input label={t('retention.domainField')} type="number" min="1" step="1" value={form.domain}
						error={fields.domain && t('retention.' + fields.domain)}
						oninput={(event) => { form.domain = event.currentTarget.value; fields.domain = undefined; }} />
				</fieldset>
				{#if formError}<p role="alert">{t('retention.' + formError)}</p>{/if}
			</div>
		{/snippet}
		{#snippet footer()}
			<div class="actions">
				<Button variant="secondary" disabled={policies.busy} onclick={askClose}>{t('common.cancel')}</Button>
				{#if formError === 'unconfirmed'}
					<Button onclick={() => { finishForm(); void readPolicies(); }}>{t('retention.check')}</Button>
				{:else}
					<Button disabled={policies.busy || !compliance} onclick={savePolicy}>{t('common.save')}</Button>
				{/if}
			</div>
		{/snippet}
	</Dialog>
{/if}

{#if discard}
	<Dialog open title={t('common.unsaved_title')} onClose={() => { discard = false; }}>
		{#snippet children()}<p>{t('retention.discardPolicy')}</p>{/snippet}
		{#snippet footer()}
			<div class="actions">
				<Button variant="secondary" onclick={() => { discard = false; }}>{t('retention.continue')}</Button>
				<Button variant="danger" onclick={finishForm}>{t('common.unsaved_leave')}</Button>
			</div>
		{/snippet}
	</Dialog>
{/if}

{#if confirmPrune}
	<ConfirmDestructive open title={t('retention.pruneTitle')} message={t('retention.pruneMessage')}
		confirmWord="PRUNE" confirmLabel={t('retention.prune')} busy={pruneBusy}
		error={confirmationError && t('retention.' + confirmationError)} onConfirm={runPrune} onCancel={closeConfirm} />
{/if}
{#if deleting}
	{@const item = deleting}
	<ConfirmDestructive open title={t('retention.removeTitle')}
		message={item.name + ' (#' + item.id + ') · ' + scopeLabel(item.domainId) + '\n' + t('retention.removeMessage')}
		confirmWord="DELETE" confirmLabel={t('retention.remove')} busy={policies.busy}
		error={confirmationError && t('retention.' + confirmationError)}
		onConfirm={() => removePolicy(item)} onCancel={closeConfirm} />
{/if}
<UnsavedGuardDialog {guard} />
{/if}

<style>
	.retention, .stack, fieldset { display: grid; grid-template-columns: minmax(0, 1fr); gap: var(--space-3); min-width: 0; }
	.retention { gap: var(--space-5); color: var(--text-primary); font-size: var(--text-md); }
	fieldset { padding: 0; border: 0; margin: 0; }
	section, .stack { overflow-wrap: anywhere; }
	h1 { margin: 0 0 var(--space-2); font-size: var(--text-xl); }
	p { margin: 0; max-inline-size: 72ch; line-height: 1.5; }
	header p, .stack bdi { color: var(--text-secondary); }
	.actions, .feedback { display: flex; flex-wrap: wrap; align-items: center; gap: var(--space-2); }
	.actions { align-items: flex-end; }
	.feedback { padding-block: var(--space-1); gap: var(--space-3); }
	[role="alert"] { color: var(--danger-fg); }
	[role="status"] { font-variant-numeric: tabular-nums; }
	.log-fields { display: grid; gap: var(--space-3); grid-template-columns: repeat(auto-fit, minmax(min(100%, 28ch), 1fr)); }
	.stack :global(.sj-table td) { white-space: normal; overflow-wrap: anywhere; }
	.actions :global(.sj-select-wrap) { min-width: 0; max-width: 100%; }
	.actions :global(.sj-btn), .feedback :global(.sj-btn) {
		min-height: var(--row-height);
		height: auto;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	fieldset :global(.sj-check) { min-height: var(--row-height); }

	@media (max-width: 767px) {
		.stack :global(.sj-table), .stack :global(.sj-table tbody) { display: block; }
		.stack :global(.sj-table thead) { position: absolute; clip-path: inset(50%); }
		.stack :global(.sj-table tr) {
			display: grid;
			grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
			padding-block: var(--space-2);
			border-bottom: 1px solid var(--border-default);
		}
		.stack :global(.sj-table td) { border: 0; height: auto; padding: var(--space-1); }
		.stack :global(.sj-table td:first-child), .stack :global(.sj-table td:last-child) { grid-column: 1 / -1; }
	}

	@media (forced-colors: active) {
		[role="alert"] { color: CanvasText; }
		.stack :global(.sj-input:focus-visible), .stack :global(.sj-select:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
		}
	}
</style>
