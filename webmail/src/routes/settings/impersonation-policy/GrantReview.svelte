<svelte:options runes={true} />

<script lang="ts">
	import { Input } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { impersonationReviewTarget, validAuditReason, type ImpersonationPolicy } from './grantPolicy';

	let { actorId, policy }: {
		actorId: number | undefined;
		policy: ImpersonationPolicy | null;
	} = $props();

	const copy = {
		en: {
			blocked: 'Impersonation requests are blocked.',
			requirements: 'The policy must explicitly allow this account to impersonate the target mailbox in the same tenant. Each request needs an audit reason. FullAccess and administrator roles do not grant impersonation.',
			tenant: 'Tenant ID', mailbox: 'Mailbox ID', reason: 'Audit reason',
			hint: 'Explain why you need access in one line (up to 512 bytes).',
			invalid: 'Include a letter or number. Remove leading or trailing spaces and hidden characters. Use up to 512 bytes.',
			ready: 'Ready for review. No access has been granted.'
		},
		zh: {
			blocked: '当前无法申请模拟访问。',
			requirements: '策略必须明确允许此账户模拟访问同一租户内的目标邮箱。每次申请都必须填写审计原因。FullAccess 权限和管理员角色均不授予模拟访问权限。',
			tenant: '租户 ID', mailbox: '邮箱 ID', reason: '审计原因',
			hint: '请用一行文字说明访问原因（最多 512 字节）。',
			invalid: '请至少输入一个文字或数字，去除首尾空格和隐藏字符，且不超过 512 字节。',
			ready: '可供审核。尚未授予访问权限。'
		},
		de: {
			blocked: 'Anfragen zum Identitätswechsel sind gesperrt.',
			requirements: 'Die Richtlinie muss diesem Konto den Identitätswechsel für das Zielpostfach im selben Mandanten ausdrücklich erlauben. Jede Anfrage erfordert eine Begründung für das Audit. FullAccess und Administratorrollen gewähren keinen Identitätswechsel.',
			tenant: 'Mandanten-ID', mailbox: 'Postfach-ID', reason: 'Begründung für das Audit',
			hint: 'Beschreiben Sie den Grund für den Zugriff in einer Zeile (maximal 512 Byte).',
			invalid: 'Verwenden Sie mindestens einen Buchstaben oder eine Ziffer und höchstens 512 Byte. Entfernen Sie Leerzeichen am Anfang und Ende sowie unsichtbare Zeichen.',
			ready: 'Bereit zur Prüfung. Es wurde kein Zugriff gewährt.'
		}
	};
	const text = $derived(copy[$locale]);

	// Replacing the assignment or target discards the local justification.
	function createDraft(target: ReturnType<typeof impersonationReviewTarget>) {
		const fields = $state({ reason: '' });
		return { target, fields };
	}
	const draft = $derived(createDraft(impersonationReviewTarget(actorId, policy)));
	const ready = $derived(draft.target !== null && validAuditReason(draft.fields.reason));
</script>

<div class="review">
	{#if draft.target}
		<p>{text.tenant} {draft.target.tenantId} · {text.mailbox} {draft.target.mailboxId}</p>
		{#key draft}
			<Input label={text.reason} required autocomplete="off" bind:value={draft.fields.reason}
				hint={text.hint} error={draft.fields.reason && !ready ? text.invalid : undefined} />
		{/key}
		<p role="status">{#if ready}{text.ready}{/if}</p>
	{:else}
		<p><strong>{text.blocked}</strong></p>
	{/if}
	<p>{text.requirements}</p>
</div>

<style>
	.review {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-2);
		margin-top: var(--space-4);
		padding-top: var(--space-4);
		border-top: 1px solid var(--border-default);
		font-size: var(--text-sm);
	}
	p { margin: 0; }
	p:last-child { color: var(--text-secondary); max-width: 72ch; }

	@media (forced-colors: active) {
		.review { border-color: ButtonBorder; }
	}
</style>
