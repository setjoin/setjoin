<svelte:options runes={true} />

<script module lang="ts">
	/** A fresh, immutable snapshot for one tenant. The parent owns authorization and refresh. */
	export interface ChatFederationPolicy {
		readonly localDomain: string;
		readonly enabled: boolean;
		readonly allowedDomains: readonly string[];
		readonly blockedDomains: readonly string[];
		readonly guestSandbox: {
			readonly canPost: boolean;
			readonly canUploadToDrive: boolean;
			readonly canManageMembers: boolean;
		};
		readonly attachmentGate: 'required' | 'pending' | 'blocked' | 'unavailable';
	}

	const labels = {
		en: {
			title: 'Chat federation', enabled: 'Federation enabled', disabled: 'Federation disabled',
			unavailable: 'Federation policy unavailable. You cannot make changes.',
			allowedDomains: 'Allowed domains', blockedDomains: 'Blocked domains', none: 'None',
			precedence: 'Allow rules match exact domains. Blocks also cover subdomains and take priority.',
			guests: 'Guest sandbox', post: 'Post messages', upload: 'Upload to Drive', manage: 'Manage members',
			allowed: 'Allowed', blocked: 'Blocked', gate: 'Attachment checks (DLP)',
			required: 'Each attachment must pass a data loss prevention check.',
			pending: 'Attachments are blocked while the check is pending.',
			noScan: 'DLP checks are unavailable. Attachments are blocked.',
			stop: 'Disable federation', question: 'Disable chat federation?',
			warning: 'You will disconnect remote participants across all channels and block new remote connections. Local sessions will stay connected.',
			cancel: 'Cancel', confirm: 'Confirm and disconnect',
			pendingStop: 'Requesting shutdown…', sent: 'Request sent. Waiting for an updated policy.',
			failure: 'Could not confirm the change. Check the current policy before trying again.',
		},
		zh: {
			title: '聊天联合', enabled: '已启用联合', disabled: '已停用联合',
			unavailable: '联合策略不可用。您目前无法进行更改。',
			allowedDomains: '允许的域名', blockedDomains: '阻止的域名', none: '无',
			precedence: '允许规则仅匹配完整域名。阻止规则也适用于子域名，且优先级更高。',
			guests: '访客沙箱', post: '发送消息', upload: '上传到云盘', manage: '管理成员',
			allowed: '允许', blocked: '已阻止', gate: '附件检查（DLP）',
			required: '每个附件都必须通过数据丢失防护检查。',
			pending: '检查完成前，系统会阻止发送附件。',
			noScan: '数据丢失防护检查不可用，已阻止发送附件。',
			stop: '停用联合', question: '要停用聊天联合吗？',
			warning: '您将断开所有频道中远程参与者的连接，并阻止新的远程连接。本地会话将保持连接。',
			cancel: '取消', confirm: '确认并断开连接',
			pendingStop: '正在请求停用联合…', sent: '已发送请求，正在等待策略更新。',
			failure: '无法确认更改。请您先检查当前策略再重试。',
		},
		de: {
			title: 'Chatföderation', enabled: 'Föderation aktiviert', disabled: 'Föderation deaktiviert',
			unavailable: 'Die Föderationsrichtlinie ist nicht verfügbar. Sie können keine Änderungen vornehmen.',
			allowedDomains: 'Zugelassene Domains', blockedDomains: 'Gesperrte Domains', none: 'Keine',
			precedence: 'Freigaben gelten nur für die genaue Domain. Sperren gelten auch für Subdomains und haben Vorrang.',
			guests: 'Berechtigungen für Gäste', post: 'Nachrichten senden', upload: 'In Drive hochladen', manage: 'Mitglieder verwalten',
			allowed: 'Erlaubt', blocked: 'Gesperrt', gate: 'Anhangsprüfung (DLP)',
			required: 'Jeder Anhang muss die Prüfung auf Datenverlust bestehen.',
			pending: 'Anhänge bleiben bis zum Abschluss der Prüfung gesperrt.',
			noScan: 'Die DLP-Prüfung ist nicht verfügbar. Anhänge sind gesperrt.',
			stop: 'Föderation deaktivieren', question: 'Chatföderation deaktivieren?',
			warning: 'Sie trennen alle externen Teilnehmenden in allen Kanälen und sperren neue externe Verbindungen. Lokale Sitzungen bleiben bestehen.',
			cancel: 'Abbrechen', confirm: 'Bestätigen und trennen',
			pendingStop: 'Deaktivierung wird angefordert…', sent: 'Anfrage gesendet. Die aktualisierte Richtlinie steht noch aus.',
			failure: 'Die Änderung konnte nicht bestätigt werden. Prüfen Sie die aktuelle Richtlinie, bevor Sie es erneut versuchen.',
		},
	};

	// Match the server's list and name bounds. Display strings never identify the action target.
	function displayDomain(value: string): string {
		return typeof value === 'string' && value.length <= 253
			? value.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').trim() : '';
	}

	function domainList(values: readonly string[]): string[] | null {
		if (!Array.isArray(values) || values.length > 256) return null;
		const names = Array.from(values, displayDomain);
		return names.includes('') ? null : names;
	}
</script>

<script lang="ts">
	import { tick } from 'svelte';
	import { Button, Dialog } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	type KillSwitch = (localDomain: string) => void | Promise<void>;
	let { policy, onKillSwitch }: {
		policy: ChatFederationPolicy | null;
		/** Omit for read-only access. Refresh the policy after verifying the result. */
		onKillSwitch?: KillSwitch;
	} = $props();

	const id = $props.id();
	const copy = $derived(labels[$locale]);
	const view = $derived.by(() => {
		if (!policy || typeof policy.enabled !== 'boolean') return null;
		const local = displayDomain(policy.localDomain);
		const allowed = domainList(policy.allowedDomains);
		const blocked = domainList(policy.blockedDomains);
		const guest = policy.guestSandbox;
		if (!local || !allowed || !blocked || typeof guest?.canPost !== 'boolean'
			|| typeof guest.canUploadToDrive !== 'boolean' || typeof guest.canManageMembers !== 'boolean') return null;
		return { local, allowed, blocked, guest, enabled: policy.enabled, gate: policy.attachmentGate };
	});

	// Bind confirmation and async feedback to the exact policy and callback that opened the dialog.
	const action = $derived(view?.enabled && policy && view.local === policy.localDomain && typeof onKillSwitch === 'function'
		? { domain: policy.localDomain, run: onKillSwitch } : null);
	let selection = $state.raw<typeof action>(null);
	let phase = $state<'idle' | 'confirm' | 'pending' | 'sent' | 'failed'>('idle');
	const locked = $derived(phase === 'pending' || phase === 'sent');
	let panel: HTMLElement;
	let heading: HTMLHeadingElement;
	let prevDomain: string | undefined;

	$effect.pre(() => {
		const domain = action?.domain;
		const samePendingTarget = phase === 'pending' && domain === prevDomain && selection?.domain === domain
			&& selection?.run === action?.run;
		prevDomain = domain;
		if (selection && selection !== action && !samePendingTarget) {
			selection = null;
			phase = 'idle';
		}
		// The shared dialog restores its trigger unless it disappeared with the policy.
		if (!action && panel?.contains(document.activeElement)) {
			void tick().then(() => {
				if (document.activeElement === document.body) heading?.focus();
			});
		}
	});

	function begin(trigger: HTMLButtonElement) {
		if (!action || locked || phase === 'confirm') return;
		trigger.focus();
		selection = action;
		phase = 'confirm';
	}

	function cancel() {
		selection = null;
		phase = 'idle';
	}

	async function disableFederation() {
		const target = selection;
		if (!target || target !== action || phase !== 'confirm') return;
		phase = 'pending';
		let result: 'sent' | 'failed';
		try {
			await target.run(target.domain);
			result = 'sent';
		} catch {
			result = 'failed';
		}
		if (selection === target && action?.domain === target.domain && action.run === target.run) {
			selection = action;
			phase = result;
		}
	}
</script>

{#snippet domains(title: string, names: string[])}
	<div>
		<h3>{title}</h3>
		{#if names.length}
			<ul aria-label={title}>
				{#each names as name, index (index)}
					<li><bdi dir="auto">{name}</bdi></li>
				{/each}
			</ul>
		{:else}
			<p>{copy.none}</p>
		{/if}
	</div>
{/snippet}

<section bind:this={panel} aria-labelledby={id} lang={$locale}>
	<header>
		<h2 id={id} tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if view}<bdi id="{id}-tenant" dir="auto">{view.local}</bdi>{/if}
	</header>
	<div role="status" aria-atomic="true">
		{#if view}
			<strong class:enabled={view.enabled}>{view.enabled ? copy.enabled : copy.disabled}</strong>
			{#if phase === 'pending'}{copy.pendingStop}{:else if phase === 'sent'}{copy.sent}{/if}
		{:else}
			{copy.unavailable}
		{/if}
	</div>
	{#if view}
		{@render domains(copy.allowedDomains, view.allowed)}
		{@render domains(copy.blockedDomains, view.blocked)}
		<p>{copy.precedence}</p>
		<div class="rules">
			<h3>{copy.guests}</h3>
			<dl>
				<dt>{copy.post}</dt><dd>{view.guest.canPost ? copy.allowed : copy.blocked}</dd>
				<dt>{copy.upload}</dt><dd>{view.guest.canUploadToDrive ? copy.allowed : copy.blocked}</dd>
				<dt>{copy.manage}</dt><dd>{view.guest.canManageMembers ? copy.allowed : copy.blocked}</dd>
			</dl>
		</div>
		<div>
			<h3>{copy.gate}</h3>
			<p>
				{#if view.gate === 'required'}{copy.required}
				{:else if view.gate === 'pending'}{copy.pending}
				{:else if view.gate === 'blocked'}{copy.blocked}
				{:else}{copy.noScan}{/if}
			</p>
		</div>
		{#if phase === 'failed'}<p role="alert">{copy.failure}</p>{/if}
		{#if action}
			<div class="actions">
				<Button variant="secondary" aria-haspopup="dialog" aria-disabled={locked} aria-describedby="{id}-tenant"
					onclick={(event) => begin(event.currentTarget)}>{copy.stop}</Button>
			</div>
			<Dialog open={phase === 'confirm' && selection === action} title={copy.question} onClose={cancel}>
				<bdi id="{id}-target" dir="auto">{view.local}</bdi>
				<p id="{id}-warning">{copy.warning}</p>
				{#snippet footer()}
					<Button variant="secondary" onclick={cancel}>{copy.cancel}</Button>
					<Button variant="danger" aria-describedby="{id}-target {id}-warning"
						onclick={() => void disableFederation()}>{copy.confirm}</Button>
				{/snippet}
			</Dialog>
		{/if}
	{/if}
</section>

<style>
	section {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		padding: var(--space-4);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
		line-height: var(--leading-normal);
		overflow-wrap: anywhere;
	}
	header, ul, [role='status'], .actions {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
	}
	header { justify-content: space-between; }
	h2, h3, p, ul, dl, dd { margin: 0; }
	h2 { font-size: var(--text-lg); }
	h3 { font-size: var(--text-md); margin-block-end: var(--space-1); }
	p, dt { color: var(--text-secondary); }
	strong { display: inline-flex; align-items: center; gap: var(--space-2); }
	strong::before {
		content: '';
		flex: none;
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--text-caption);
	}
	.enabled::before { background: var(--success-solid); }
	ul { padding: 0; list-style: none; }
	li {
		padding: var(--space-1) var(--space-2);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
	}
	.rules, .actions { border-block-start: 1px solid var(--border-default); padding-block-start: var(--space-3); }
	dl {
		display: grid;
		grid-template-columns: minmax(0, 1fr) fit-content(50%);
		gap: var(--space-1) var(--space-3);
	}
	dd { text-align: end; font-weight: var(--weight-medium); }
	.actions { justify-content: flex-end; }
	[role='alert'], .actions :global(.sj-btn) { color: var(--danger-fg); }
	section :global(.sj-dialog__footer) { flex-wrap: wrap; }
	section :global(.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.actions :global(.sj-btn[aria-disabled='true']) {
		color: var(--text-disabled);
		background: var(--surface-disabled);
		border-color: var(--border-disabled);
		cursor: not-allowed;
	}

	@media (pointer: coarse), (max-width: 767px) {
		section :global(button) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.actions :global(.sj-btn:active:not([aria-disabled='true'])) {
			background: var(--danger-bg);
		}
		h2:focus-visible, section :global(button:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		section, li, .rules, .actions, section :global(button), section :global(.sj-dialog) {
			border-color: ButtonBorder;
			box-shadow: none;
		}
		section, p, dt, [role='alert'] { color: CanvasText; }
		[role='status'] strong::before { forced-color-adjust: none; background: CanvasText; }
		.actions :global(.sj-btn) { color: ButtonText; }
		.actions :global(.sj-btn[aria-disabled='true']) { color: GrayText; border-color: GrayText; }
		h2:focus-visible, section :global(button:focus-visible) {
			outline: 2px solid Highlight;
			outline-offset: 2px;
			box-shadow: none;
		}
	}
</style>
