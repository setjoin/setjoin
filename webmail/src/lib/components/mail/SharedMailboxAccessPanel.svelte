<svelte:options runes={true} />

<script module lang="ts">
	import { SvelteSet } from 'svelte/reactivity';
	import type { Locale } from '$lib/i18n';

	const permissions = ['FullAccess', 'SendAs', 'SendOnBehalf'] as const;
	const modes = ['both', 'shared_only', 'sender_only'] as const;
	type Permission = typeof permissions[number];
	type CopyMode = typeof modes[number];
	type Grant = { userId: number; email: string; permission: Permission };

	export interface SharedMailboxAccess {
		id: string;
		address: string;
		shared: boolean;
		grants: readonly Grant[];
		/** Accept ARCH-044/V017's delegate_only. Adapters must map the UI's sender_only to it on write. */
		sentCopyMode?: CopyMode | 'delegate_only';
	}

	export type MailboxAccessChange = { mailboxId: string } & (
		| { type: 'shared'; shared: boolean }
		| { type: 'grant'; email: string; permission: Permission }
		| { type: 'revoke'; userId: number; permission: Permission }
		| { type: 'sentCopy'; mode: CopyMode }
	);

	function validMailbox(value: SharedMailboxAccess | null): value is SharedMailboxAccess {
		if (typeof value?.id !== 'string' || !value.id.trim()
			|| typeof value.address !== 'string' || !value.address.trim() || typeof value.shared !== 'boolean'
			|| !Array.isArray(value.grants)
			|| (value.sentCopyMode !== undefined && value.sentCopyMode !== 'delegate_only'
				&& !modes.includes(value.sentCopyMode))) return false;
		const byAddress = new SvelteSet<string>();
		for (const grant of value.grants) {
			if (typeof grant?.email !== 'string' || !grant.email.trim()
				|| !Number.isSafeInteger(grant.userId) || grant.userId <= 0
				|| !permissions.includes(grant.permission)) return false;
			const key = addressKey(grant.email, grant.permission);
			if (byAddress.has(key)) return false;
			byAddress.add(key);
		}
		return new SvelteSet(value.grants.map(grantKey)).size === value.grants.length;
	}

	function grantKey(grant: Grant) {
		return grant.userId + '-' + grant.permission;
	}

	function addressKey(email: string, permission: Permission) {
		return permission + ':' + email.trim().toLowerCase();
	}

	const en = {
		title: 'Mailbox sharing',
		tag: 'Mark as shared',
		tagHint: 'The Shared tag helps identify this mailbox. It does not change who has access.',
		readOnly: 'You can view these settings but cannot change them.',
		unavailable: 'Mailbox sharing settings are unavailable.',
		empty: 'No delegate permissions have been granted.',
		choose: 'Choose a permission',
		duplicate: 'This person already has this permission.',
		action: 'Action',
		confirm: 'Remove this permission?',
		consequence: 'Other permissions will stay in place.',
		sent: 'Sent items for delegated mail',
		both: 'Both mailboxes (default)',
		shared_only: 'Shared mailbox only',
		sender_only: 'Sender’s mailbox only',
		dedupe: 'With both selected, each mailbox gets one Sent item. The message and attachments are stored once.',
		saved: 'Sharing settings saved.',
		failed: 'Could not save the change. Check the settings and try again.'
	};
	const copy = {
		en,
		zh: {
			title: '邮箱共享',
			tag: '标记为共享邮箱',
			tagHint: '“共享”标签仅用于标识邮箱，不会更改访问权限。',
			readOnly: '你只能查看这些设置，无法更改。',
			unavailable: '无法获取邮箱共享设置。',
			empty: '尚未授予任何委托权限。',
			choose: '请选择权限',
			duplicate: '此人已拥有该权限。',
			action: '操作',
			confirm: '移除此权限？',
			consequence: '其他权限将保持不变。',
			sent: '委托发送的邮件保存位置',
			both: '两个邮箱（默认）',
			shared_only: '仅共享邮箱',
			sender_only: '仅发件人邮箱',
			dedupe: '选择两个邮箱时，每个邮箱的“已发送”中各有一条记录，邮件正文和附件只存储一次。',
			saved: '已保存共享设置。',
			failed: '无法保存更改。请检查设置后重试。'
		},
		de: {
			title: 'Postfachfreigabe',
			tag: 'Als freigegeben markieren',
			tagHint: 'Die Markierung kennzeichnet das Postfach. Die Zugriffsrechte bleiben unverändert.',
			readOnly: 'Sie können diese Einstellungen nur ansehen.',
			unavailable: 'Die Einstellungen zur Postfachfreigabe sind nicht verfügbar.',
			empty: 'Es wurden noch keine Berechtigungen erteilt.',
			choose: 'Berechtigung auswählen',
			duplicate: 'Diese Person hat diese Berechtigung bereits.',
			action: 'Aktion',
			confirm: 'Berechtigung entziehen?',
			consequence: 'Andere Berechtigungen bleiben erhalten.',
			sent: 'Gesendete Elemente bei Stellvertretung',
			both: 'Beide Postfächer (Standard)',
			shared_only: 'Nur das freigegebene Postfach',
			sender_only: 'Nur das Postfach des Absenders',
			dedupe: 'Bei beiden Postfächern erscheint je ein Eintrag unter „Gesendet“. Nachricht und Anhänge werden nur einmal gespeichert.',
			saved: 'Freigabeeinstellungen gespeichert.',
			failed: 'Änderung konnte nicht gespeichert werden. Prüfen Sie die Einstellungen und versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import { tick } from 'svelte';
	import { Button, Dialog, Input, Radio, Select, Switch } from '$lib/components/ui';
	import { locale, t } from '$lib/i18n';

	let { mailbox, loading = false, error = false, readOnly = true, onChange, onRetry }: {
		mailbox: SharedMailboxAccess | null;
		loading?: boolean;
		error?: boolean;
		readOnly?: boolean;
		/** Publish the confirmed mailbox snapshot before resolving. Reject unsuccessful writes. */
		onChange?: (change: MailboxAccessChange) => void | Promise<void>;
		onRetry?: () => void;
	} = $props();

	const id = $props.id();
	const text = $derived(copy[$locale]);
	const labels = $derived({
		FullAccess: t('sharing.perm.full_access'),
		SendAs: $locale === 'zh' ? '以此邮箱身份发送' : t('sharing.perm.send_as'),
		SendOnBehalf: $locale === 'zh' ? '代表此邮箱发送' : t('sharing.perm.send_on_behalf')
	});
	let available = $derived(!loading && !error && validMailbox(mailbox));
	const current = $derived(available ? mailbox : null);
	const mailboxId = $derived(current?.id);
	const editable = $derived(!!current && readOnly === false && !!onChange);
	const confirmedMode = $derived(
		current?.sentCopyMode === 'delegate_only' ? 'sender_only' : current?.sentCopyMode ?? 'both'
	);

	// Keep drafts and late responses scoped to one uninterrupted access context.
	function createEditor(target: string | undefined, writable: boolean) {
		const fields = $state({
			target, writable, email: '', permission: '',
			shared: null as boolean | null, mode: null as CopyMode | null,
			revoke: null as Grant | null, status: 'idle' as 'idle' | 'busy' | 'saved' | 'failed'
		});
		return fields;
	}
	const draft = $derived(createEditor(mailboxId, editable));
	const busy = $derived(draft.status === 'busy');
	const disabled = $derived(!draft.writable || busy);
	const permission = $derived(permissions.find(value => value === draft.permission));
	const email = $derived(draft.email.trim());
	function duplicateGrant() {
		if (!permission || !validMailbox(current)) return false;
		const key = addressKey(email, permission);
		return current.grants.some(grant => addressKey(grant.email, grant.permission) === key);
	}
	const duplicate = $derived(duplicateGrant());
	function reviewedGrant() {
		const reviewed = draft.revoke;
		return reviewed && current?.grants.some(grant => grant.userId === reviewed.userId
			&& grant.permission === reviewed.permission && grant.email === reviewed.email) ? reviewed : null;
	}
	const selected = $derived(reviewedGrant());

	let prevKey: Grant | null = null;
	$effect(() => {
		const expired = selected ? null : draft.revoke;
		if (prevKey === expired) return;
		prevKey = expired;
		if (expired) draft.revoke = null;
	});

	function revokeLabel(grant: Grant) {
		return t('sharing.revoke_aria', {
			delegate: grant.email, permission: labels[grant.permission], mailbox: current?.address ?? ''
		});
	}

	async function save(change: MailboxAccessChange) {
		const context = draft;
		if (disabled || !onChange) return;
		if (change.mailboxId !== context.target || !validMailbox(current)) {
			available = false;
			return;
		}
		context.status = 'busy';
		context.revoke = null;
		try {
			await onChange(change);
			if (change.type === 'grant') {
				context.email = '';
				context.permission = '';
			}
			context.status = 'saved';
		} catch {
			context.status = 'failed';
		} finally {
			context.shared = null;
			if (change.type === 'sentCopy') context.mode = null;
		}
	}

	function grantAccess(event: SubmitEvent) {
		event.preventDefault();
		if (event.currentTarget instanceof HTMLFormElement && event.currentTarget.checkValidity()
			&& current && permission && email && !duplicate && !disabled) {
			if (!validMailbox(current) || duplicateGrant()) {
				draft.status = 'failed';
				return;
			}
			void save({ mailboxId: current.id, type: 'grant', email, permission });
		}
	}

	async function confirmRevoke() {
		if (!current || !selected || disabled) return;
		const context = draft;
		if (!validMailbox(current) || current.id !== context.target || !reviewedGrant()) {
			context.revoke = null;
			context.status = 'failed';
			return;
		}
		void save({ mailboxId: current.id, type: 'revoke', userId: selected.userId, permission: selected.permission });
		// The triggering row can disappear, so leave focus at the start of the updated list.
		await tick();
		if (draft === context) document.getElementById(id + '-delegates')?.focus();
	}
</script>

<section aria-labelledby="{id}-title">
	<h2 id="{id}-title">{text.title} {#if current}<bdi>{current.address}</bdi>{/if}</h2>
	{#if loading}
		<p role="status" aria-busy="true">{t('common.loading')}</p>
	{:else if !current}
		<p role="alert">{text.unavailable}</p>
		{#if onRetry}
			<Button variant="secondary" onclick={onRetry}>{t('common.retry')}</Button>
		{/if}
	{:else}
		{#if !editable}
			<p role="status">{text.readOnly}</p>
		{/if}
		<div class="settings" aria-busy={busy}>
			<div>
				<Switch label={text.tag} aria-describedby="{id}-tag" {disabled}
					bind:checked={() => draft.shared ?? current.shared, value => draft.shared = value}
					onchange={event => void save({ mailboxId: current.id, type: 'shared', shared: event.currentTarget.checked })} />
				<p id="{id}-tag">{text.tagHint}</p>
			</div>

			<div class="delegates">
				<h3 id="{id}-delegates" tabindex="-1">{t('sharing.delegate_access')}</h3>
				{#if current.grants.length}
					<!-- The named scroll region needs keyboard focus for horizontal scrolling. -->
					<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
					<div class="scroll" role="region" aria-labelledby="{id}-delegates" tabindex="0">
						<table aria-labelledby="{id}-delegates">
							<thead>
								<tr>
									<th scope="col">{t('sharing.grantee_email')}</th>
									<th scope="col">{t('sharing.permission')}</th>
									{#if editable}<th scope="col">{text.action}</th>{/if}
								</tr>
							</thead>
							<tbody>
								{#each current.grants as grant (grantKey(grant))}
									<tr>
										<th scope="row"><bdi>{grant.email}</bdi></th>
										<td>{labels[grant.permission]}</td>
										{#if editable}
											<td>
												<Button variant="ghost" {disabled} aria-label={revokeLabel(grant)} aria-haspopup="dialog"
													onclick={() => draft.revoke = { ...grant }}>{t('sharing.revoke')}</Button>
											</td>
										{/if}
									</tr>
								{/each}
							</tbody>
						</table>
					</div>
				{:else}
					<p>{text.empty}</p>
				{/if}
				{#if editable}
					<form onsubmit={grantAccess} aria-label={t('sharing.add_delegate')}>
						<Input type="email" required autocomplete="off" label={t('sharing.grantee_email')}
							aria-describedby="{id}-duplicate" bind:value={draft.email} {disabled} />
						<Select label={t('sharing.permission')} aria-describedby="{id}-duplicate"
							bind:value={draft.permission} required {disabled}>
							<option value="" disabled>{text.choose}</option>
							{#each permissions as value (value)}
								<option value={value}>{labels[value]}</option>
							{/each}
						</Select>
						<Button type="submit" aria-describedby="{id}-duplicate" disabled={disabled || !email || !permission || duplicate}>
							{t('sharing.add_delegate')}
						</Button>
					</form>
					<p id="{id}-duplicate" role="status">{#if duplicate}{text.duplicate}{/if}</p>
				{/if}
			</div>

			<fieldset aria-describedby="{id}-dedupe">
				<legend>{text.sent}</legend>
				{#each modes as mode (mode)}
					<Radio name="{id}-sent" value={mode} label={text[mode]} {disabled}
						checked={(draft.mode ?? confirmedMode) === mode} onchange={() => draft.mode = mode} />
				{/each}
				<p id="{id}-dedupe">{text.dedupe}</p>
				{#if editable}
					<Button variant="secondary" disabled={disabled || !draft.mode || draft.mode === confirmedMode}
						onclick={() => draft.mode && void save({ mailboxId: current.id, type: 'sentCopy', mode: draft.mode })}>
						{t('common.save')}
					</Button>
				{/if}
			</fieldset>
		</div>
		{#if draft.status === 'failed'}
			<p role="alert">{text.failed}</p>
		{:else}
			<p role="status">{busy ? t('common.saving') : draft.status === 'saved' ? text.saved : ''}</p>
		{/if}

		{#if selected && !disabled}
			<Dialog open title={text.confirm} onClose={() => draft.revoke = null}>
				<p>{revokeLabel(selected)}</p>
				<p>{text.consequence}</p>
				{#snippet footer()}
					<Button variant="secondary" onclick={() => draft.revoke = null}>{t('common.cancel')}</Button>
					<Button variant="danger" onclick={() => void confirmRevoke()}>{t('sharing.revoke')}</Button>
				{/snippet}
			</Dialog>
		{/if}
	{/if}
</section>

<style>
	section, .settings, .delegates, fieldset {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		min-width: 0;
		color: var(--text-primary);
		font-size: var(--text-md);
		overflow-wrap: anywhere;
	}
	.settings { gap: var(--space-5); }
	h2, h3, legend, p, fieldset { margin: 0; padding: 0; }
	h2 {
		display: flex;
		align-items: baseline;
		flex-wrap: wrap;
		gap: var(--space-1) var(--space-2);
		font-size: var(--text-lg);
	}
	h2 bdi {
		font-size: var(--text-md);
		font-weight: var(--weight-regular);
		color: var(--text-secondary);
	}
	h3, legend { font-size: var(--text-md); font-weight: var(--weight-semibold); }
	p { color: var(--text-secondary); font-size: var(--text-sm); }
	[role="alert"] { color: var(--danger-fg); }
	fieldset { border: 0; justify-items: start; gap: var(--space-2); }
	legend { margin-bottom: var(--space-2); }
	.delegates { border-block: 1px solid var(--border-default); padding-block: var(--space-4); }
	.delegates [role="status"]:empty { position: absolute; }
	form { display: flex; align-items: end; flex-wrap: wrap; gap: var(--space-2); }
	form :global(.sj-field), form :global(.sj-select-wrap) { flex: 1 1 24ch; min-width: 0; }
	.settings :global(.radio--disabled), .settings :global(.sj-switch--disabled) { opacity: 1; }
	.scroll { overflow-x: auto; }
	.scroll:focus-visible, h3:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
	table { width: 100%; border-collapse: collapse; font-size: var(--text-sm); overflow-wrap: normal; }
	th, td { text-align: start; padding: var(--table-cell-py) var(--space-2); }
	th { font-weight: var(--weight-medium); }
	th[scope="row"] { min-width: 17ch; overflow-wrap: anywhere; }
	td:nth-child(2) { min-width: 10ch; }
	thead { background: var(--surface-hover); }
	tbody tr { border-bottom: 1px solid var(--border-default); }

	@media (pointer: coarse), (max-width: 767px) {
		section :global(.radio), section :global(.sj-switch), section :global(.sj-btn),
		section :global(.sj-select), section :global(.sj-input) {
			min-height: var(--touch-target-min);
			min-width: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		.scroll:focus-visible, h3:focus-visible { outline-color: Highlight; }
		.delegates, tbody tr { border-color: ButtonBorder; }
	}
</style>
