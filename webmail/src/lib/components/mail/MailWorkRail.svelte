<svelte:options runes={true} />

<script lang="ts">
	import { onMount } from 'svelte';
	import { SvelteDate, SvelteSet } from 'svelte/reactivity';
	import { mailLoginSignal } from '$lib/offline/mailLogin';
	import { Button } from '$lib/components/ui';
	import { t } from '$lib/i18n';
	import { listConversations, type Conversation } from '$lib/chat/api';
	import { listSpaces, tree, type DriveNode } from '$lib/drive/api';
	import { user } from '$lib/stores/auth';
	import {
		mailCommentGet, mailCommentSet, mailWorkAction, mailWorkCollaboratorsGet, mailWorkGet, mailWorkSet,
		mailWorkMetricsGet, mailWorkNotificationPreferenceSet, mailWorkNotificationPreferencesGet,
		mailWorkPolicyGet, mailWorkPolicySet,
		type MailActivityItem, type MailWorkCollaborator, type MailWorkItem, type MailWorkMetrics,
		type MailWorkNotificationPreference, type MailWorkPolicyProjection,
		type MailWorkStatus,
	} from '$lib/mail/mailWork';

	let { accountId, threadId, canCollaborate, commentsEnabled, notificationsEnabled = false,
		analyticsEnabled = false, integrationsEnabled = false, onClose, onChanged }:
		{ accountId: string; threadId: string; canCollaborate: boolean; commentsEnabled: boolean;
			notificationsEnabled?: boolean; analyticsEnabled?: boolean; integrationsEnabled?: boolean;
			onClose: () => void; onChanged?: () => void } = $props();
	let work = $state<MailWorkItem | null>(null);
	let workLoaded = $state(false);
	let loading = $state(true);
	let pending = $state(false);
	let error = $state('');
	let dueLocal = $state('');
	function localDeadline(value: string | null | undefined) {
		if (!value) return '';
		const instant = new SvelteDate(value);
		if (!Number.isFinite(instant.getTime())) return null;
		// datetime-local expects the viewer's wall clock, including the offset at the deadline.
		return new SvelteDate(instant.getTime() - instant.getTimezoneOffset() * 60_000).toISOString().slice(0, 16);
	}
	const savedDeadline = $derived(localDeadline(work?.dueAt));
	let activity = $state<MailActivityItem[] | null>(null);
	let commentBody = $state('');
	let preferences = $state<MailWorkNotificationPreference[]>([]);
	let metrics = $state<MailWorkMetrics | null>(null);
	let conversations = $state<Conversation[]>([]);
	let driveNodes = $state<Array<DriveNode & { spaceName: string }>>([]);
	let chatTargetId = $state('');
	let driveTargetId = $state('');
	let actionQueued = $state('');
	let handoffQuery = $state('');
	let handoffResults = $state<MailWorkCollaborator[]>([]);
	let handoffTarget = $state<MailWorkCollaborator | null>(null);
	let handoffSearching = $state(false);
	let mentionQuery = $state('');
	let mentionResults = $state<MailWorkCollaborator[]>([]);
	let mentionTargets = $state<MailWorkCollaborator[]>([]);
	let mentionSearching = $state(false);
	let editingCommentId = $state<string | null>(null);
	const editUnavailable = $derived(editingCommentId !== null && !activity?.some(item =>
		item.kind === 'comment' && item.id === editingCommentId && !item.tombstoned && item.body
		&& item.authorUserId === String($user?.userId ?? '')));
	let retainedMentionIds = $state<string[]>([]);
	let policy = $state<MailWorkPolicyProjection | null>(null);
	let policyTimezone = $state('UTC');
	let policyWeekdayMask = $state(62);
	let policyStart = $state('09:00');
	let policyEnd = $state('17:00');
	let policyHolidays = $state('');
	let policySlaMinutes = $state(480);
	const weekdays = [
		{ bit: 1, key: 'sun' }, { bit: 2, key: 'mon' }, { bit: 4, key: 'tue' },
		{ bit: 8, key: 'wed' }, { bit: 16, key: 'thu' }, { bit: 32, key: 'fri' }, { bit: 64, key: 'sat' },
	];

	// ReadingPane keys this rail by mailbox and message. Check its lifetime
	// between reads so a retired rail cannot start another request as a new user.
	const login = mailLoginSignal();
	let closed = false;
	const current = () => !closed && !login.aborted;

	onMount(() => {
		void load();
		if (integrationsEnabled && canCollaborate) void loadIntegrationTargets();
		const timer = window.setInterval(() => {
			if (current() && !loadInFlight && !pending && document.visibilityState === 'visible') void load(workLoaded);
		}, 10_000);
		return () => {
			closed = true;
			window.clearInterval(timer);
		};
	});

	async function loadIntegrationTargets() {
		try {
			const [chatResult, spaces] = await Promise.all([listConversations({ signal: login, stillCurrent: current }), listSpaces()]);
			if (!current()) return;
			conversations = chatResult.conversations.slice(0, 100);
			const roots = await Promise.all(spaces.slice(0, 20).map(async (space) =>
				(await tree(space.id)).filter((node) => node.capabilities?.includes('read_metadata'))
					.map((node) => ({ ...node, spaceName: space.name }))));
			if (current()) driveNodes = roots.flat().slice(0, 200);
		} catch {
			// The action reducer still rechecks authority. A target catalog failure
			// leaves the affected selector empty instead of accepting a typed raw id.
		}
	}

	let handoffRequest = 0;
	let mentionRequest = 0;

	async function runHandoffSearch() {
		const request = ++handoffRequest;
		const live = () => current() && request === handoffRequest;
		if (!live()) return;
		handoffResults = [];
		handoffSearching = handoffQuery.trim().length >= 2;
		if (!handoffSearching) return;
		try {
			const matches = await mailWorkCollaboratorsGet(accountId, handoffQuery.trim(), 8);
			if (live()) handoffResults = matches.filter(member => member.capability === 'comment');
		} catch { /* Keep the empty result for this query. */ }
		finally { if (live()) handoffSearching = false; }
	}

	async function runMentionSearch() {
		const request = ++mentionRequest;
		const live = () => current() && request === mentionRequest;
		if (!live()) return;
		mentionResults = [];
		mentionSearching = mentionQuery.trim().length >= 2;
		if (!mentionSearching) return;
		try {
			const matches = await mailWorkCollaboratorsGet(accountId, mentionQuery.trim(), 8);
			if (live()) mentionResults = matches;
		} catch { /* Keep the empty result for this query. */ }
		finally { if (live()) mentionSearching = false; }
	}

	function toggleMention(member: MailWorkCollaborator) {
		mentionTargets = mentionTargets.some((target) => target.id === member.id)
			? mentionTargets.filter((target) => target.id !== member.id)
			: [...mentionTargets, member];
	}

	function beginEdit(item: MailActivityItem) {
		if (!current() || pending || !canCollaborate || item.kind !== 'comment' || item.tombstoned || !item.body) return;
		resetMentions();
		editingCommentId = item.id;
		commentBody = item.body;
		retainedMentionIds = (item.mentions ?? []).map((mention) => mention.userId);
	}

	function resetMentions() {
		mentionRequest++;
		mentionSearching = false;
		mentionTargets = [];
		mentionQuery = '';
		mentionResults = [];
	}

	function cancelEdit() {
		resetMentions();
		editingCommentId = null;
		retainedMentionIds = [];
		commentBody = '';
	}

	async function handoff() {
		if (!current() || !canCollaborate || editingCommentId || !handoffTarget || !commentBody.trim() || pending || !work) return;
		pending = true; error = '';
		try {
			await mailCommentSet({ accountId, threadId, expectedGeneration: work.generation,
				body: commentBody.trim(), handoffUserId: String(handoffTarget.id) });
			cancelEdit();
			handoffTarget = null; handoffQuery = ''; handoffResults = [];
			await load();
			if (current()) onChanged?.();
		} catch { await load(true); if (current()) error = t('inbox.work.conflict'); }
		finally { pending = false; }
	}

	async function enqueueAction(actionKind: 'task' | 'chat' | 'drive') {
		if (!current() || !canCollaborate || pending || !work) return;
		const targetId = actionKind === 'chat' ? chatTargetId : actionKind === 'drive' ? driveTargetId : undefined;
		if (actionKind !== 'task' && !targetId) return;
		pending = true; error = ''; actionQueued = '';
		try {
			await mailWorkAction({ accountId, threadId, expectedGeneration: work.generation, actionKind,
				...(targetId ? { targetId } : {}) });
			actionQueued = t(`inbox.work.${actionKind}_queued`);
			await load();
			if (current()) onChanged?.();
		} catch { await load(true); if (current()) error = t('inbox.work.conflict'); }
		finally { pending = false; }
	}

	let loadRequest = 0;
	let loadInFlight = $state(false);
	async function load(background = false) {
		if (!current()) return;
		const request = ++loadRequest;
		loadInFlight = true;
		const live = () => current() && request === loadRequest;
		if (!background) {
			loading = true;
			workLoaded = false;
			activity = null;
			preferences = [];
			metrics = null;
			policy = null;
			error = '';
		}
		try {
			const projection = await mailWorkGet(accountId, threadId);
			if (!live()) return;
			const next = projection?.list?.[0] ?? null;
			if (projection?.accountId !== accountId || !Array.isArray(projection.list)
				|| projection.list.length > 1 || (projection.list.length === 1 &&
					(!next || next.threadId !== threadId || typeof next.generation !== 'string' || !next.generation.trim()))) {
				workLoaded = false;
				error = t('inbox.work.error');
				return;
			}
			if (!background || work?.generation !== next?.generation || dueLocal === savedDeadline) {
				dueLocal = localDeadline(next?.dueAt) ?? '';
			}
			// A replacement must never pair an old comment with a newer expected generation.
			if (work?.generation !== next?.generation) activity = null;
			work = next;
			workLoaded = true;
			if (commentsEnabled) {
				const rows = await mailCommentGet(accountId, threadId);
				if (!live()) return;
				activity = rows;
			}
			if (!background && notificationsEnabled && canCollaborate) {
				const rows = await mailWorkNotificationPreferencesGet(accountId);
				if (!current()) return;
				preferences = rows;
			}
			if (!background && analyticsEnabled) {
				const to = new SvelteDate();
				const from = new SvelteDate(to.getTime()); from.setUTCDate(from.getUTCDate() - 29);
				const result = await mailWorkMetricsGet(accountId, from.toISOString().slice(0, 10), to.toISOString().slice(0, 10));
				if (!current()) return;
				if (result.accountId !== accountId) throw new Error();
				metrics = result;
			}
			if (!background) {
				const result = await mailWorkPolicyGet(accountId);
				if (!current()) return;
				const calendar = result.policy;
				if (result.accountId !== accountId || typeof calendar?.timezone !== 'string'
					|| typeof calendar.workdayStart !== 'string' || typeof calendar.workdayEnd !== 'string'
					|| !Number.isInteger(calendar.weekdayMask) || calendar.weekdayMask < 1 || calendar.weekdayMask > 127
					|| !Number.isInteger(calendar.slaMinutes) || !Array.isArray(calendar.holidays)
					|| Array.from(calendar.holidays).some(day => typeof day !== 'string' || !day.trim())) throw new Error();
				policyTimezone = calendar.timezone;
				policyWeekdayMask = calendar.weekdayMask;
				policyStart = calendar.workdayStart.slice(0, 5);
				policyEnd = calendar.workdayEnd.slice(0, 5);
				policyHolidays = calendar.holidays.join(', ');
				policySlaMinutes = calendar.slaMinutes;
				policy = result;
			}
		} catch { if (current() && !background) error = t('inbox.work.error'); }
		finally {
			if (request === loadRequest) loadInFlight = false;
			if (current() && !background) loading = false;
		}
	}

	function togglePolicyWeekday(bit: number) {
		policyWeekdayMask ^= bit;
	}

	const validPolicy = $derived(policyTimezone.trim() !== '' && policyWeekdayMask > 0 &&
		policyStart !== '' && policyStart < policyEnd && Number.isInteger(policySlaMinutes) &&
		policySlaMinutes >= 1 && policySlaMinutes <= 525600);

	async function savePolicy() {
		if (!current() || policy?.canManage !== true || pending || !validPolicy) return;
		const holidays = Array.from(new SvelteSet(policyHolidays.split(',').map((value) => value.trim()).filter(Boolean)));
		pending = true; error = '';
		try {
			await mailWorkPolicySet({ accountId,
				expectedGeneration: policy.policy.generation ?? '0', timezone: policyTimezone.trim(),
				weekdayMask: policyWeekdayMask, workdayStart: policyStart, workdayEnd: policyEnd,
				holidays, slaMinutes: policySlaMinutes });
			await load();
			if (current()) onChanged?.();
		} catch { if (current()) error = t('inbox.work.policy_error'); }
		finally { pending = false; }
	}

	async function setPreference(preference: MailWorkNotificationPreference, select: HTMLSelectElement) {
		const delivery = select.value;
		select.value = preference.delivery;
		if (!current() || pending || !canCollaborate) return;
		if (delivery !== 'immediate' && delivery !== 'digest' && delivery !== 'off') return;
		pending = true; error = '';
		try {
			await mailWorkNotificationPreferenceSet({
				accountId, category: preference.category, delivery,
				timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || preference.timezone,
				digestHour: preference.digestHour, expectedGeneration: preference.generation,
			});
			if (!current()) return;
			const rows = await mailWorkNotificationPreferencesGet(accountId);
			if (current()) preferences = rows;
		} catch { if (current()) error = t('inbox.work.conflict'); }
		finally { pending = false; }
	}

	async function addComment() {
		const body = commentBody.trim();
		if (!current() || !body || pending || !canCollaborate || editUnavailable) return;
		pending = true; error = '';
		try {
			const mentionUserIds = Array.from(new SvelteSet([
				...retainedMentionIds,
				...mentionTargets.map((member) => String(member.id)),
			]));
			await mailCommentSet({ accountId, threadId, expectedGeneration: work?.generation ?? '0', body,
				...(mentionUserIds.length ? { mentionUserIds } : {}),
				...(editingCommentId ? { replacesCommentId: editingCommentId } : {}) });
			cancelEdit();
			await load();
			if (current()) onChanged?.();
		} catch { await load(true); if (current()) error = t('inbox.work.conflict'); }
		finally { pending = false; }
	}

	async function mutate(action: 'claim' | 'status' | 'due', status?: MailWorkStatus) {
		if (!current() || pending || !canCollaborate) return;
		if (action === 'due' && (savedDeadline === null || dueLocal === savedDeadline)) return;
		pending = true; error = '';
		try {
			await mailWorkSet({
				accountId, threadId, action,
				expectedGeneration: work?.generation ?? '0',
				...(status ? { status } : {}),
				...(action === 'due' ? { dueAt: dueLocal ? new SvelteDate(dueLocal).toISOString() : null } : {}),
				reason: action === 'claim' ? 'Claimed from reading rail' : 'Updated from reading rail',
			});
			await load();
			if (current()) onChanged?.();
		} catch { await load(true); if (current()) error = t('inbox.work.conflict'); }
		finally { pending = false; }
	}
</script>

<aside class="sj-mail-work" aria-label={t('inbox.work.title')}>
	<header>
		<div><strong>{t('inbox.work.title')}</strong><span>{threadId}</span></div>
		<button type="button" onclick={onClose} aria-label={t('common.close')}>×</button>
	</header>
	{#if loading}
		<p>{t('common.loading')}</p>
	{:else if workLoaded}
		<div class="status" aria-live="polite">
			<span>{t('inbox.work.status')}</span>
			<strong>{work ? t(`inbox.work.${work.status}`) : t('inbox.work.unassigned')}</strong>
		</div>
		{#if !canCollaborate}
			<p>{t('inbox.work.view_only')}</p>
		{:else if !work || work.status === 'unassigned'}
			<Button size="sm" variant="primary" disabled={pending} onclick={() => mutate('claim')}>{t('inbox.work.claim')}</Button>
		{:else}
			<div class="actions">
				<Button size="sm" variant="secondary" disabled={pending} onclick={() => mutate('status', 'owned')}>{t('inbox.work.owned')}</Button>
				<Button size="sm" variant="secondary" disabled={pending} onclick={() => mutate('status', 'waiting')}>{t('inbox.work.waiting')}</Button>
				<Button size="sm" variant="primary" disabled={pending} onclick={() => mutate('status', 'done')}>{t('inbox.work.done')}</Button>
			</div>
			<label>{t('inbox.work.due')}<input type="datetime-local" bind:value={dueLocal} disabled={pending} /></label>
			<Button size="sm" variant="ghost" disabled={pending || savedDeadline === null || dueLocal === savedDeadline} onclick={() => mutate('due')}>{t('common.save')}</Button>
		{/if}
		{#if commentsEnabled}
			<section class="activity" aria-label={t('inbox.work.activity')}>
				<h3>{t('inbox.work.activity')}</h3>
				{#if activity === null}
					{#if loadInFlight}<p>{t('common.loading')}</p>
					{:else if !error}<p class="error" role="alert">{t('inbox.work.error')}</p>{/if}
				{:else if activity.length === 0}<p>{t('inbox.work.no_comments')}</p>{/if}
				{#each activity ?? [] as item (item.id)}
					<div class="activity-item">
						<div class="activity-head">
							<strong>{item.kind === 'comment' ? item.authorDisplay : item.actorDisplay}</strong>
							{#if canCollaborate && item.kind === 'comment' && item.authorUserId === String($user?.userId ?? '') && !item.tombstoned}
								<button type="button" disabled={pending} onclick={() => beginEdit(item)}>{t('inbox.work.edit_comment')}</button>
							{/if}
						</div>
						<span>{item.kind === 'comment' ? (item.tombstoned || !item.body ? t('inbox.work.edited') : item.body) : item.eventType}</span>
						{#if item.kind === 'comment' && item.edited && !item.tombstoned}<small>{t('inbox.work.revised')}</small>{/if}
						{#if item.kind === 'comment' && !item.tombstoned && (item.mentions?.length ?? 0) > 0}<small>{t('inbox.work.mention_count', { count: String(item.mentions?.length ?? 0) })}</small>{/if}
					</div>
				{/each}
				{#if canCollaborate}
					<label>{editingCommentId ? t('inbox.work.edit_comment') : t('inbox.work.private_comment')}<textarea maxlength="8192" rows="3" bind:value={commentBody} disabled={pending}></textarea></label>
					<label>{t('inbox.work.mention_people')}
						<input type="search" bind:value={mentionQuery} disabled={pending}
							placeholder={t('inbox.work.mention_search')} oninput={() => void runMentionSearch()} />
					</label>
					{#if mentionSearching}<p>{t('common.loading')}</p>{/if}
					{#each mentionResults as member (member.id)}
						<button class:selected={mentionTargets.some((target) => target.id === member.id)} type="button" aria-pressed={mentionTargets.some((target) => target.id === member.id)} onclick={() => toggleMention(member)}>
							{member.displayName || member.email} <span>{member.email}{member.capability === 'view_only' ? ` · ${t('inbox.work.mention_view_only')}` : ''}</span>
						</button>
					{/each}
					{#if retainedMentionIds.length > 0}<p>{t('inbox.work.mentions_retained', { count: String(retainedMentionIds.length) })}</p>{/if}
					{#if activity && editUnavailable && !error}<p class="error" role="alert">{t('inbox.work.conflict')}</p>{/if}
					<div class="comment-actions">
						<Button size="sm" variant="primary" disabled={pending || editUnavailable || !commentBody.trim()} onclick={addComment}>{editingCommentId ? t('common.save') : t('inbox.work.add_comment')}</Button>
						{#if editingCommentId}<Button size="sm" variant="ghost" disabled={pending} onclick={cancelEdit}>{t('common.cancel')}</Button>{/if}
					</div>
					{#if work && !editingCommentId}
						<label>{t('inbox.work.handoff_to')}
							<input type="search" bind:value={handoffQuery} disabled={pending}
								placeholder={t('inbox.work.handoff_search')} oninput={() => void runHandoffSearch()} />
						</label>
						{#if handoffSearching}<p>{t('common.loading')}</p>{/if}
						{#each handoffResults as member (member.id)}
							<button class:selected={handoffTarget?.id === member.id} type="button" onclick={() => (handoffTarget = member)}>
								{member.displayName || member.email} <span>{member.email}</span>
							</button>
						{/each}
						<Button size="sm" variant="secondary" disabled={pending || !handoffTarget || !commentBody.trim()} onclick={handoff}>
							{t('inbox.work.handoff')}{handoffTarget ? ` · ${handoffTarget.displayName || handoffTarget.email}` : ''}
						</Button>
					{/if}
				{/if}
			</section>
		{/if}
		{#if integrationsEnabled && canCollaborate && work}
			<section class="integrations" aria-label={t('inbox.work.integrations')}>
				<h3>{t('inbox.work.integrations')}</h3>
				<p>{t('inbox.work.integrations_safe')}</p>
				<Button size="sm" variant="secondary" disabled={pending} onclick={() => enqueueAction('task')}>{t('inbox.work.create_task')}</Button>
				<label>{t('inbox.work.chat_target')}
					<select bind:value={chatTargetId} disabled={pending}>
						<option value="">{t('inbox.work.choose_chat')}</option>
						{#each conversations as conversation (conversation.channelId)}
							<option value={String(conversation.channelId)}>{conversation.name || `#${conversation.channelId}`}</option>
						{/each}
					</select>
				</label>
				<Button size="sm" variant="secondary" disabled={pending || !chatTargetId} onclick={() => enqueueAction('chat')}>{t('inbox.work.move_chat')}</Button>
				<label>{t('inbox.work.drive_target')}
					<select bind:value={driveTargetId} disabled={pending}>
						<option value="">{t('inbox.work.choose_drive')}</option>
						{#each driveNodes as node (node.id)}
							<option value={String(node.id)}>{node.spaceName} / {node.name}</option>
						{/each}
					</select>
				</label>
				<Button size="sm" variant="secondary" disabled={pending || !driveTargetId} onclick={() => enqueueAction('drive')}>{t('inbox.work.attach_drive')}</Button>
				{#if actionQueued}<p role="status">{actionQueued}</p>{/if}
			</section>
		{/if}
		{#if notificationsEnabled && canCollaborate && preferences.length > 0}
			<section class="preferences" aria-label={t('inbox.work.notifications')}>
				<h3>{t('inbox.work.notifications')}</h3>
				<p>{t('inbox.work.notification_why')}</p>
				{#each preferences as preference (preference.category)}
					<label>{t(`inbox.work.notify_${preference.category}`)}
						<select value={preference.delivery} disabled={pending}
							onchange={(event) => setPreference(preference, event.currentTarget)}>
							<option value="immediate">{t('inbox.work.immediate')}</option>
							<option value="digest">{t('inbox.work.digest')}</option>
							<option value="off">{t('inbox.work.off')}</option>
						</select>
					</label>
				{/each}
			</section>
		{/if}
		{#if policy}
			<section class="policy" aria-label={t('inbox.work.policy')}>
				<h3>{t('inbox.work.policy')}</h3>
				<p>{t('inbox.work.policy_summary', { timezone: policy.policy.timezone, minutes: String(policy.policy.slaMinutes) })}</p>
				{#if policy.canManage === true}
					<label>{t('inbox.work.policy_timezone')}<input maxlength="64" bind:value={policyTimezone} disabled={pending} /></label>
					<fieldset>
						<legend>{t('inbox.work.policy_days')}</legend>
						<div class="weekday-grid">
							{#each weekdays as day (day.bit)}
								<label><input type="checkbox" checked={(policyWeekdayMask & day.bit) !== 0}
									onchange={() => togglePolicyWeekday(day.bit)} disabled={pending} />{t(`inbox.work.day_${day.key}`)}</label>
							{/each}
						</div>
					</fieldset>
					<div class="policy-times">
						<label>{t('inbox.work.policy_start')}<input type="time" bind:value={policyStart} disabled={pending} /></label>
						<label>{t('inbox.work.policy_end')}<input type="time" bind:value={policyEnd} disabled={pending} /></label>
					</div>
					<label>{t('inbox.work.policy_sla')}<input type="number" min="1" max="525600" bind:value={policySlaMinutes} disabled={pending} /></label>
					<label>{t('inbox.work.policy_holidays')}<input placeholder="2026-01-01, 2026-02-17" bind:value={policyHolidays} disabled={pending} /></label>
					<p>{t('inbox.work.policy_future_only')}</p>
					<Button size="sm" variant="secondary" disabled={pending || !validPolicy} onclick={savePolicy}>{t('common.save')}</Button>
				{/if}
			</section>
		{/if}
			{#if analyticsEnabled && metrics}
			<section class="metrics" aria-label={t('inbox.work.analytics')}>
				<h3>{t('inbox.work.analytics')}</h3>
					{#if metrics.available === true}
						<p>{t('inbox.work.analytics_available')} · {metrics.list?.length ?? 0} {t('inbox.work.days')}</p>
						<div class="metric-table" role="table" aria-label={t('inbox.work.analytics')}>
							<div class="metric-row metric-head" role="row">
								<span role="columnheader">{t('inbox.work.metric_day')}</span>
								<span role="columnheader">{t('inbox.work.metric_conversations')}</span>
								<span role="columnheader">{t('inbox.work.metric_response')}</span>
								<span role="columnheader">{t('inbox.work.metric_outcomes')}</span>
							</div>
							{#each [...(metrics.list ?? [])].slice(-7).reverse() as metric (metric.metric_day)}
								<div class="metric-row" role="row">
									<span role="cell">{metric.metric_day}</span>
									<span role="cell">{metric.conversation_count}</span>
									<span role="cell">{metric.first_response_count > 0 ? `${Math.round(Number(metric.first_response_seconds) / metric.first_response_count / 60)}m` : '—'}</span>
									<span role="cell">{metric.completed_count} / {metric.breached_count}</span>
								</div>
							{/each}
						</div>
				{:else}
					<p>{t('inbox.work.analytics_private', { actors: String(metrics.minimumActors ?? 5), conversations: String(metrics.minimumConversations ?? 20) })}</p>
				{/if}
			</section>
		{/if}
	{/if}
	{#if error}<p class="error" role="alert">{error}</p>{/if}
</aside>

<style>
	.sj-mail-work { position:absolute; z-index:var(--z-popover); top:calc(100% + var(--space-1)); right:var(--space-2); width:min(420px,calc(100vw - var(--space-4))); max-height:min(680px,calc(100vh - 96px)); overflow:auto; padding:var(--space-3); border:1px solid var(--border-default); border-radius:var(--radius-md); background:var(--surface-card); box-shadow:var(--shadow-lg); }
	header,.status,.actions { display:flex; align-items:center; gap:var(--space-2); }
	header { justify-content:space-between; margin-bottom:var(--space-3); }
	header div { display:flex; flex-direction:column; min-width:0; }
	header span { overflow:hidden; text-overflow:ellipsis; color:var(--text-secondary); font-size:var(--text-xs); }
	header button { min-width:32px; min-height:32px; border:0; background:transparent; color:var(--text-secondary); cursor:pointer; }
	.status { justify-content:space-between; padding:var(--space-2); border-radius:var(--radius-sm); background:var(--surface-sunken); }
	.actions { flex-wrap:wrap; margin:var(--space-3) 0; }
	label { display:grid; gap:var(--space-1); color:var(--text-secondary); font-size:var(--text-sm); margin:var(--space-2) 0; }
	input { min-height:36px; padding:0 var(--space-2); border:1px solid var(--border-default); border-radius:var(--radius-sm); background:var(--surface-card); color:var(--text-primary); }
	.activity,.preferences,.metrics,.integrations,.policy { display:grid; gap:var(--space-2); margin-top:var(--space-3); padding-top:var(--space-3); border-top:1px solid var(--border-subtle); }
	h3 { margin:0; font-size:var(--text-sm); }
	.activity-item { display:grid; gap:var(--space-1); padding:var(--space-2); border-radius:var(--radius-sm); background:var(--surface-sunken); }
	.activity-item span { white-space:pre-wrap; overflow-wrap:anywhere; }
	.activity-item small { color:var(--text-caption); font-size:var(--text-xs); }
	.activity-head,.comment-actions { display:flex; align-items:center; justify-content:space-between; gap:var(--space-2); }
	.activity-head button { border:0; background:transparent; color:var(--text-accent); cursor:pointer; font:inherit; font-size:var(--text-xs); }
	.activity-head button:focus-visible { outline:none; box-shadow:var(--focus-ring); }
	textarea { resize:vertical; padding:var(--space-2); border:1px solid var(--border-default); border-radius:var(--radius-sm); background:var(--surface-card); color:var(--text-primary); }
	select { min-height:36px; padding:0 var(--space-2); border:1px solid var(--border-default); border-radius:var(--radius-sm); background:var(--surface-card); color:var(--text-primary); }
	fieldset { margin:0; padding:var(--space-2); border:1px solid var(--border-subtle); border-radius:var(--radius-sm); }
	legend { padding:0 var(--space-1); color:var(--text-secondary); font-size:var(--text-sm); }
	.weekday-grid { display:flex; flex-wrap:wrap; gap:var(--space-2); }
	.weekday-grid label { display:flex; align-items:center; gap:var(--space-1); margin:0; }
	.weekday-grid input { min-height:auto; }
	.policy-times { display:grid; grid-template-columns:1fr 1fr; gap:var(--space-2); }
	.activity > button { display:grid; gap:var(--space-1); padding:var(--space-2); text-align:left; border:1px solid var(--border-default); border-radius:var(--radius-sm); background:var(--surface-card); color:var(--text-primary); }
	.activity > button.selected { border-color:var(--border-accent); background:var(--surface-selected); }
	.activity > button span { color:var(--text-secondary); font-size:var(--text-xs); }
	.metric-table { display:grid; border:1px solid var(--border-subtle); border-radius:var(--radius-sm); overflow:hidden; }
	.metric-row { display:grid; grid-template-columns:1.35fr .75fr .8fr .9fr; gap:var(--space-1); padding:var(--space-2); font-size:var(--text-xs); color:var(--text-caption); }
	.metric-row + .metric-row { border-top:1px solid var(--border-subtle); }
	.metric-head { background:var(--surface-sunken); color:var(--text-primary); font-weight:var(--weight-medium); }
	p { color:var(--text-secondary); }
	.error { color:var(--text-danger); }
</style>
