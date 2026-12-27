<svelte:options runes={true} />

<script lang="ts">
	import { on } from 'svelte/events';
	import { Badge, Button, Dialog } from '$lib/components/ui';
	import Icon from '$lib/components/Icon.svelte';
	import { formatNumber, locale, t } from '$lib/i18n';

	interface Account {
		id: string;
		email: string;
		scope: 'personal' | 'shared' | 'delegated';
	}

	interface SwitchRequest {
		fromAccountId: string;
		targetAccountId: string;
		discard: boolean;
	}

	interface Props {
		activeAccount: Account | null;
		/** Already selected by the host. Never render another mailbox's identity. */
		targetAccountId: string | null;
		/** Includes open compositions, even when minimized. */
		hasUnsavedDraft: boolean;
		/** Null on initial entry. Only the host can attest to completed cleanup. */
		isolation: { accountId: string; clearedCount: number; abortedRequests: number } | null;
		disabled?: boolean;
		/** Recheck the source and draft revision before discarding. Reject on failure. */
		onSwitch: (request: SwitchRequest) => void | Promise<void>;
	}

	let { activeAccount, targetAccountId, hasUnsavedDraft, isolation, disabled = false, onSwitch }: Props = $props();

	const copy = {
		en: {
			blocked: 'Mailbox isolation could not be verified. Reload before switching.',
			failed: 'Could not switch mailboxes. Try again.',
			discard: 'Discard and switch',
			cleared: 'Mailbox switched. Items cleared',
			aborted: 'Requests stopped'
		},
		zh: {
			blocked: '无法验证邮箱隔离状态。请重新加载后再切换。',
			failed: '无法切换邮箱。请重试。',
			discard: '放弃更改并切换',
			cleared: '已切换邮箱。已清除的项目数',
			aborted: '已停止的请求数'
		},
		de: {
			blocked: 'Die Trennung der Postfächer konnte nicht bestätigt werden. Bitte vor dem Wechsel neu laden.',
			failed: 'Postfachwechsel fehlgeschlagen. Bitte erneut versuchen.',
			discard: 'Verwerfen und wechseln',
			cleared: 'Postfach gewechselt. Entfernte Einträge',
			aborted: 'Gestoppte Anfragen'
		}
	};
	const labels = $derived(copy[$locale]);
	const scope = $derived(activeAccount?.scope === 'personal' ? t('compose.recipient_visibility.local')
		: activeAccount?.scope === 'shared' ? t('mail_scope.shared')
		: activeAccount?.scope === 'delegated' ? t('agent.settings.grant_delegated_badge') : '');

	function validCount(value: number) {
		return Number.isSafeInteger(value) && value >= 0;
	}

	// Once a workspace changes, a missing receipt can no longer mean initial entry.
	let previousId = $state<string>();
	let switched = $state(false);
	const verified = $derived(isolation === null ? !switched : !!isolation &&
		isolation.accountId === activeAccount?.id && validCount(isolation.clearedCount) &&
		validCount(isolation.abortedRequests));

	function containShortcuts(node: HTMLElement) {
		return { destroy: on(node, 'keydown', event => {
			if (confirming && confirming === candidate && event.key.length === 1 && !event.ctrlKey && !event.metaKey) {
				event.stopPropagation();
			}
		}) };
	}

	// Bind consent to one rendered switch, including the dirty flag. Never reuse it after a retarget.
	const candidate = $derived.by(() => {
		if (!activeAccount?.id.trim() || !activeAccount.email.trim() || !scope || !verified || disabled ||
			!targetAccountId?.trim() || targetAccountId.trim() !== targetAccountId || targetAccountId === activeAccount.id ||
			typeof hasUnsavedDraft !== 'boolean' || typeof onSwitch !== 'function') return null;
		return { fromAccountId: activeAccount.id, targetAccountId, discard: hasUnsavedDraft };
	});
	let confirming = $state.raw<SwitchRequest | null>(null);
	let pending = $state.raw<SwitchRequest | null>(null);
	let failed = $state.raw<SwitchRequest | null>(null);

	$effect.pre(() => {
		const id = activeAccount?.id;
		if (previousId && id !== previousId) {
			switched = true;
			confirming = null;
			pending = null;
			failed = null;
		}
		previousId = id;
	});

	async function submit(request: SwitchRequest) {
		if (request !== candidate || pending || (request.discard && confirming !== request)) return;
		confirming = null;
		failed = null;
		pending = request;
		try {
			await onSwitch({ ...request });
		} catch {
			if (request === candidate) failed = request;
		} finally {
			if (pending === request) pending = null;
		}
	}
</script>

<div class="guard" use:containShortcuts>
	{#if activeAccount?.id.trim() && activeAccount.email.trim() && scope}
		<div class="identity" role="group" aria-label={t('mail_scope.label', {
			kind: scope, id: activeAccount.id, email: activeAccount.email
		})}>
			<Icon name="Mail" size={16} strokeWidth={1.75} />
			<strong><bdi>{activeAccount.email}</bdi></strong>
			<Badge variant={activeAccount.scope === 'personal' ? 'info' : 'accent'} label={scope} />
		</div>
		{#each candidate ? [candidate] : [] as request (request)}
			<Button size="sm" variant="secondary" disabled={!!pending}
				onclick={() => {
					if (request !== candidate || pending) return;
					if (request.discard) confirming = request;
					else void submit(request);
				}}>
				<Icon name="ArrowLeftRight" size={16} strokeWidth={1.75} />
				{pending === request ? t('common.loading') : t('mail_scope.switch')}
			</Button>
			<Dialog open={confirming === request} title={t('common.unsaved_title')} onClose={() => confirming = null}>
				<p role="alert">{t('mail_scope.drafts')}</p>
				{#snippet footer()}
					<Button variant="secondary" onclick={() => confirming = null}>{t('common.cancel')}</Button>
					<Button variant="danger" onclick={() => void submit(request)}>{labels.discard}</Button>
				{/snippet}
			</Dialog>
		{/each}
		{#if !verified}
			<p role="alert">{labels.blocked}</p>
		{:else if failed && failed === candidate}
			<p role="alert">{labels.failed}</p>
		{:else if isolation}
			<p role="status">
				<Icon name="ShieldCheck" size={16} strokeWidth={1.75} />
				<span>{labels.cleared} {formatNumber(isolation.clearedCount)}</span>
				<span>{labels.aborted} {formatNumber(isolation.abortedRequests)}</span>
			</p>
		{/if}
	{:else}
		<p role="alert">{labels.blocked}</p>
	{/if}
</div>

<style>
	.guard, .identity, .guard > p {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
	}

	.guard {
		padding: var(--space-2) var(--space-3);
		border-bottom: 1px solid var(--border-subtle);
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}

	.identity {
		flex: auto;
		min-width: 0;
	}

	.guard > p {
		flex-basis: 100%;
		margin: 0;
		color: var(--text-secondary);
		font-variant-numeric: tabular-nums;
	}

	.guard > p[role="alert"] {
		color: var(--danger-fg);
	}

	@media (forced-colors: active) {
		.guard { border: 1px solid ButtonBorder; }
	}
</style>
