<svelte:options runes={true} />

<script lang="ts">
	import { tick, untrack } from 'svelte';
	import { SvelteMap, SvelteSet } from 'svelte/reactivity';
	import { Button, Dialog, Input, Select } from '$lib/components/ui';
	import { locale, t } from '$lib/i18n';
	import { isEmail } from '$lib/validation';

	export type CalendarAclRole = 'free_busy' | 'limited_details' | 'read' | 'write' | 'delegate';
	export interface CalendarAclEntry {
		email: string;
		role: CalendarAclRole;
	}

	let {
		open = false,
		calendarName = '',
		entries,
		canManage: managementGrant,
		onSave,
		onClose
	}: {
		open?: boolean;
		calendarName?: string;
		entries: readonly CalendarAclEntry[];
		canManage: boolean;
		onSave: (entries: CalendarAclEntry[]) => void | Promise<void>;
		onClose: () => void;
	} = $props();

	const canManage = $derived(managementGrant === true);
	const copy = $derived({
		en: {
			limited: 'Limited details',
			duplicate: 'This email address already has access.',
			conflict: 'Calendar access changed. Reopen this dialog to review the latest grants.',
			remove: 'Saving changes will remove calendar access for',
			added: 'Added',
			removed: 'Marked for removal'
		},
		zh: {
			limited: '有限的详细信息',
			duplicate: '此邮箱地址已有访问权限。',
			conflict: '日历权限已更改。请重新打开此对话框，查看最新权限。',
			remove: '保存更改后，以下用户将失去日历访问权限',
			added: '已添加',
			removed: '已标记为移除'
		},
		de: {
			limited: 'Eingeschränkte Details',
			duplicate: 'Diese E-Mail-Adresse hat bereits Zugriff.',
			conflict: 'Die Kalenderberechtigungen haben sich geändert. Öffnen Sie den Dialog erneut, um sie zu prüfen.',
			remove: 'Beim Speichern verliert diese Person den Kalenderzugriff',
			added: 'Hinzugefügt',
			removed: 'Zum Entfernen vorgemerkt'
		}
	}[$locale]);
	const labels = $derived({
		free_busy: t('calendar.share.level.freebusy'),
		limited_details: copy.limited,
		read: t('calendar.share.level.read'),
		write: t('calendar.share.level.write'),
		delegate: t('approvalDelegation.delegate_label')
	} satisfies Record<CalendarAclRole, string>);
	const options = $derived(Object.entries(labels).map(([value, label]) => ({ value, label })));
	const title = $derived([t('calendar.share.title'), calendarName].filter(Boolean).join(' — '));
	const validateEmail = isEmail();
	const validEntries = $derived.by(() => {
		if (!open) return true;
		if (!Array.isArray(entries)) return false;
		const recipients = new SvelteSet<string>();
		for (const entry of entries) {
			if (typeof entry?.email !== 'string' || typeof entry.role !== 'string' || !isRole(entry.role)) return false;
			const address = entry.email.trim().toLowerCase();
			if (!address || recipients.has(address)) return false;
			recipients.add(address);
		}
		return true;
	});

	let baseline = $state.raw<CalendarAclEntry[]>([]);
	let draft = $state.raw<CalendarAclEntry[]>([]);
	let email = $state('');
	let newRole = $state<CalendarAclRole>('free_busy');
	let issue = $state<'invalid' | 'duplicate' | null>(null);
	let removal = $state<string | null>(null);
	let discarding = $state(false);
	let saving = $state(false);
	let failed = $state<false | 'write' | 'conflict'>(false);
	let announcement = $state('');
	let addForm = $state<HTMLFormElement>();
	let feedback: HTMLDivElement;

	const savedRoles = $derived(new SvelteMap(baseline.map(entry => [entry.email, entry.role] as const)));
	const dirty = $derived(
		draft.length !== baseline.length || draft.some(entry => savedRoles.get(entry.email) !== entry.role)
	);
	const editable = $derived(open && canManage && validEntries && !saving && !removal && !discarding);
	const emailError = $derived(issue === 'duplicate' ? copy.duplicate
		: issue === 'invalid' ? t('contacts.editor.emailError') : '');

	// Parent updates to entries, including during onSave, belong to the same session.
	let session: { open: boolean; calendarName: string; canManage: boolean } | undefined;
	let deferred: { baseline: CalendarAclEntry[]; entries: CalendarAclEntry[] } | undefined;
	const sourceEntries = $derived(entries);
	const readable = $derived(open && validEntries);
	const snapshot = $derived(readable ? sourceEntries.map(entry => ({ ...entry })) : []);
	let previous: CalendarAclEntry[] | undefined;
	$effect(() => {
		const starting = !session || session.open !== open
			|| session.calendarName !== calendarName || session.canManage !== canManage;
		const incoming = snapshot;
		if (!starting && previous === incoming) return;
		previous = incoming;
		if (!validEntries) {
			removal = null;
			announcement = '';
		}
		// Refresh clean rows without replaying parent data when a save finishes.
		if (!starting && untrack(() => dirty || saving || discarding)) {
			if (validEntries) deferred = { baseline: untrack(() => baseline), entries: incoming };
			return;
		}
		deferred = undefined;
		const target = untrack(() => removal);
		if (target && !incoming.some(entry => entry.email === target)) removal = null;
		baseline = incoming;
		draft = incoming;
		if (!starting) return;
		session = { open, calendarName, canManage };
		email = '';
		newRole = 'free_busy';
		issue = null;
		removal = null;
		discarding = false;
		saving = false;
		failed = false;
		announcement = '';
	});

	function focusEmail() {
		addForm?.querySelector('input')?.focus();
	}

	function finishEdit() {
		failed = false;
		// Undoing the last edit releases a refresh, but a successful save supersedes its old baseline.
		if (deferred?.baseline === baseline && !dirty) {
			baseline = deferred.entries;
			draft = deferred.entries;
			deferred = undefined;
			announcement = '';
		}
	}

	function add(event: SubmitEvent) {
		event.preventDefault();
		if (!editable) return;
		const address = email.trim().toLowerCase();
		if (validateEmail(address) || !addForm?.checkValidity()) {
			issue = 'invalid';
		} else if (draft.some(entry => entry.email.trim().toLowerCase() === address)) {
			issue = 'duplicate';
		} else {
			draft = [...draft, { email: address, role: newRole }];
			announcement = `${copy.added} — ${address} — ${labels[newRole]}`;
			email = '';
			newRole = 'free_busy';
			issue = null;
			finishEdit();
		}
		focusEmail();
	}

	function isRole(value: string): value is CalendarAclRole {
		return Object.hasOwn(labels, value);
	}

	function changeRole(entry: CalendarAclEntry, role: string) {
		if (!editable || !isRole(role)) return;
		draft = draft.map(row => row === entry ? { ...row, role } : row);
		announcement = `${entry.email} — ${labels[role]}`;
		finishEdit();
	}

	async function confirmRemoval() {
		if (!open || !canManage || !validEntries || saving || !removal) return;
		draft = draft.filter(entry => entry.email !== removal);
		announcement = `${copy.removed} — ${removal}`;
		removal = null;
		issue = null;
		finishEdit();
		await tick();
		focusEmail();
	}

	function requestClose() {
		if (saving) return;
		if (canManage && dirty) discarding = true;
		else onClose();
	}

	async function confirmDiscard() {
		discarding = false;
		await tick();
		onClose();
	}

	async function save() {
		if (!editable || !dirty) return;
		// A full-list write would replay grants revoked while the draft was open.
		if (deferred) {
			const latest = new SvelteMap(deferred.entries.map(entry => [entry.email, entry.role] as const));
			if (latest.size !== deferred.entries.length || latest.size !== baseline.length ||
				baseline.some(entry => latest.get(entry.email) !== entry.role)) {
				failed = 'conflict';
				feedback.focus();
				return;
			}
			deferred = undefined;
		}
		const current = session;
		saving = true;
		failed = false;
		feedback.focus();
		try {
			await onSave(draft.map(entry => ({ ...entry })));
			if (current !== session) return;
			baseline = draft;
			announcement = t('settings.saved');
		} catch {
			if (current === session) failed = 'write';
		} finally {
			if (current === session) saving = false;
		}
	}
</script>

<Dialog {open} {title} wide focusableBody={!canManage} onClose={requestClose}>
	<div class="acl">
		{#if !validEntries}
			<p role="alert">{copy.conflict}</p>
		{:else if canManage}
			<form bind:this={addForm} novalidate onsubmit={add}>
				<div aria-live="polite">
					<Input
						type="email"
						required
						label={t('calendar.share.add_email')}
						bind:value={email}
						error={emailError}
						oninput={() => (issue = null)}
						disabled={saving}
					/>
				</div>
				<Select label={t('sharing.permission')} {options} bind:value={newRole} disabled={saving} />
				<Button type="submit" variant="secondary" disabled={saving}>
					<svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none"
						stroke="currentColor" stroke-width="1.75" stroke-linecap="round">
						<path d="M12 5v14M5 12h14" />
					</svg>
					{t('calendar.share.add')}
				</Button>
			</form>
		{:else}
			<p>{t('calendar.open_shared.readonly')}</p>
		{/if}

		{#if validEntries}<h3>{t('calendar.share.existing')} ({draft.length})</h3>{/if}
		{#if validEntries && draft.length}
			<ul>
				{#each draft as entry (entry.email)}
					<li>
						<bdi>{entry.email}</bdi>
						{#if canManage}
							<Select
								aria-label={`${t('sharing.permission')} — ${entry.email}`}
								{options}
								value={entry.role}
								disabled={saving}
								onchange={(event) => changeRole(entry, event.currentTarget.value)}
							/>
							<Button
								variant="ghost"
								aria-label={`${t('calendar.share.revoke')} — ${entry.email}`}
								disabled={saving}
								onclick={() => { if (editable) removal = entry.email; }}
							>
								{t('calendar.share.revoke')}
							</Button>
						{:else}
							<span>{labels[entry.role]}</span>
						{/if}
					</li>
				{/each}
			</ul>
		{:else if validEntries}
			<p>{t('calendar.share.empty')}</p>
		{/if}
	</div>

	{#snippet footer()}
		<div class="actions">
			<div class="feedback" bind:this={feedback} tabindex="-1" role="status" aria-live="polite" aria-atomic="true">
				{#if saving}
					{t('common.saving')}
				{:else if failed}
					<span class="error">{failed === 'conflict' ? copy.conflict : t('mail.write_failed')}</span>
				{:else}
					{announcement}
				{/if}
			</div>
			{#if canManage && dirty}
				<span>{t('common.unsaved_title')}</span>
				<Button variant="secondary" disabled={saving} onclick={requestClose}>{t('common.cancel')}</Button>
				<Button disabled={saving || !validEntries} onclick={save}>{t('calendar.save')}</Button>
			{:else}
				<Button variant="secondary" onclick={requestClose}>{t('common.close')}</Button>
			{/if}
		</div>
	{/snippet}
</Dialog>

<Dialog open={open && canManage && !!removal} title={t('sharing.revoke')} onClose={() => (removal = null)}>
	<p>{copy.remove}</p>
	<strong><bdi>{removal}</bdi></strong>
	{#snippet footer()}
		<Button variant="secondary" onclick={() => (removal = null)}>{t('common.cancel')}</Button>
		<Button variant="danger" onclick={confirmRemoval}>{t('sharing.revoke')}</Button>
	{/snippet}
</Dialog>

<Dialog open={open && canManage && discarding} title={t('common.unsaved_title')} onClose={() => (discarding = false)}>
	{t('templates.unsaved_message')}
	{#snippet footer()}
		<Button variant="secondary" onclick={() => (discarding = false)}>{t('calendar.editor.keep')}</Button>
		<Button variant="danger" onclick={confirmDiscard}>{t('common.unsaved_leave')}</Button>
	{/snippet}
</Dialog>

<style>
	.acl {
		container-type: inline-size;
	}
	form, li {
		display: grid;
		grid-template-columns: minmax(0, 1fr) minmax(0, 35%) auto;
		align-items: center;
		gap: var(--space-2);
	}
	form {
		align-items: end;
	}
	h3 {
		margin: var(--space-5) 0 var(--space-2);
		font-size: var(--text-sm);
		font-weight: var(--weight-semibold);
		color: var(--text-primary);
	}
	ul, p {
		list-style: none;
		margin: 0;
		padding: 0;
	}
	li {
		border-top: 1px solid var(--border-subtle);
		padding: var(--space-2) 0;
	}
	bdi {
		color: var(--text-primary);
		overflow-wrap: anywhere;
	}
	.actions {
		width: 100%;
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: flex-end;
		gap: var(--space-2);
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}
	.feedback {
		flex: 1 1 25%;
		overflow-wrap: anywhere;
		max-height: 15vh;
		overflow-y: auto;
	}
	.error {
		color: var(--danger-fg);
	}

	@media (max-width: 540px) {
		.feedback:not(:empty) {
			flex-basis: 100%;
		}
	}

	@container (max-width: 460px) {
		form {
			grid-template-columns: minmax(0, 1fr);
		}
		li {
			grid-template-columns: minmax(0, 1fr) auto;
		}
		li bdi {
			grid-column: 1 / -1;
		}
	}
</style>
