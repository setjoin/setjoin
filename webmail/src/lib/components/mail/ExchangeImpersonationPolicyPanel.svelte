<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	export interface ExchangeImpersonationScope {
		readonly id: string;
		readonly actor: string;
		readonly scopeType: 'ou' | 'mailbox_filter';
		readonly target: string;
		readonly excludeAdmins: boolean;
		readonly status: 'active' | 'revoked';
	}

	type Revoke = (scopeId: string) => void | Promise<void>;

	function validText(value: unknown, limit: number): value is string {
		return typeof value === 'string' && value.length > 0 && value.length <= limit
			&& value.trim() === value && !/[\p{Cc}\p{Bidi_Control}]/u.test(value);
	}

	// Reject the entire snapshot before rendering keyed rows or offering actions.
	function validScopes(
		rows: readonly ExchangeImpersonationScope[] | null
	): rows is readonly ExchangeImpersonationScope[] {
		if (!Array.isArray(rows) || rows.length > 1000) return false;
		for (const row of rows) {
			if (!validText(row?.id, 256) || !validText(row.actor, 512) || !validText(row.target, 4096)
				|| (row.scopeType !== 'ou' && row.scopeType !== 'mailbox_filter')
				|| typeof row.excludeAdmins !== 'boolean'
				|| (row.status !== 'active' && row.status !== 'revoked')) return false;
		}
		return new Set(rows.map(row => row.id)).size === rows.length;
	}

	const en = {
		title: 'ApplicationImpersonation scopes',
		unavailable: 'Impersonation scopes are unavailable.',
		empty: 'No impersonation scopes are configured.',
		readOnly: 'You can view these scopes but cannot revoke them.',
		actor: 'Actor',
		id: 'Scope ID',
		ou: 'Organizational unit (OU)',
		mailbox_filter: 'Mailbox filter',
		excluded: 'Admins excluded',
		notExcluded: 'Admins not excluded',
		active: 'Active',
		revoked: 'Revoked',
		revoke: 'Revoke',
		confirm: 'Revoke this scope?',
		consequence: 'The actor will lose impersonation access granted by this scope. Other assignments will stay in effect.',
		sending: 'Requesting revocation…',
		requested: 'Revocation requested',
		failed: 'Could not request revocation. Check the scope and try again.'
	};
	const copy = {
		en,
		zh: {
			title: 'ApplicationImpersonation 作用域',
			unavailable: '无法获取模拟访问作用域。',
			empty: '尚未配置模拟访问作用域。',
			readOnly: '您只能查看这些作用域，无法撤销。',
			actor: '模拟访问账号',
			id: '作用域 ID',
			ou: '组织单位 (OU)',
			mailbox_filter: '邮箱筛选器',
			excluded: '已排除管理员',
			notExcluded: '未排除管理员',
			active: '生效中',
			revoked: '已撤销',
			revoke: '撤销',
			confirm: '撤销此作用域？',
			consequence: '该账号将失去此作用域授予的模拟访问权限。其他授权仍然有效。',
			sending: '正在请求撤销…',
			requested: '已请求撤销',
			failed: '无法请求撤销。请检查作用域后重试。'
		},
		de: {
			title: 'Geltungsbereiche für ApplicationImpersonation',
			unavailable: 'Die Geltungsbereiche sind nicht verfügbar.',
			empty: 'Es sind keine Geltungsbereiche eingerichtet.',
			readOnly: 'Sie können die Geltungsbereiche nur ansehen.',
			actor: 'Ausführendes Konto',
			id: 'Bereichs-ID',
			ou: 'Organisationseinheit (OU)',
			mailbox_filter: 'Postfachfilter',
			excluded: 'Administratoren ausgeschlossen',
			notExcluded: 'Administratoren nicht ausgeschlossen',
			active: 'Aktiv',
			revoked: 'Widerrufen',
			revoke: 'Widerrufen',
			confirm: 'Diesen Bereich widerrufen?',
			consequence: 'Das Konto verliert das Recht, über diesen Bereich im Namen anderer zu handeln. Andere Zuweisungen bleiben bestehen.',
			sending: 'Widerruf wird angefordert…',
			requested: 'Widerruf angefordert',
			failed: 'Widerruf konnte nicht angefordert werden. Prüfen Sie den Bereich und versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import { tick } from 'svelte';
	import { Badge, Button, Dialog } from '$lib/components/ui';
	import { locale, t } from '$lib/i18n';

	let { scopes, readOnly = true, onRevoke }: {
		scopes: readonly ExchangeImpersonationScope[] | null;
		readOnly?: boolean;
		/** The parent authorizes the request and publishes a fresh snapshot. Reject on failure. */
		onRevoke?: Revoke;
	} = $props();

	const headingId = $props.id();
	const text = $derived(copy[$locale]);

	// A new snapshot or authority retires the dialog, request lock and feedback together.
	function createView(rows: typeof scopes, revoke: Revoke | undefined) {
		if (!validScopes(rows)) return null;
		const interaction = $state({
			selected: null as ExchangeImpersonationScope | null,
			pending: null as symbol | null,
			requested: [] as string[],
			stale: false,
			failed: false
		});
		return { rows, revoke, interaction };
	}
	const view = $derived(createView(
		scopes, readOnly === false && typeof onRevoke === 'function' ? onRevoke : undefined
	));
	const selected = $derived(view?.interaction.selected);
	const busy = $derived(!!view?.interaction.pending);

	function openDialog(row: ExchangeImpersonationScope) {
		if (!view?.revoke || busy || selected || view.interaction.stale || row.status !== 'active'
			|| view.interaction.requested.includes(row.id)) return;
		view.interaction.failed = false;
		const { id, actor, scopeType, target, excludeAdmins, status } = row;
		view.interaction.selected = { id, actor, scopeType, target, excludeAdmins, status };
	}

	function closeDialog() {
		if (view) view.interaction.selected = null;
	}

	async function confirmRevoke() {
		const context = view;
		const reviewed = selected;
		if (!context?.revoke || busy || !reviewed || reviewed.status !== 'active') return;
		closeDialog();
		// The triggering action can disappear when the parent publishes its result.
		void tick().then(() => document.getElementById(headingId)?.focus());
		// A caller can mutate a plain array without notifying Svelte.
		const current = validScopes(scopes) && scopes.find(row => row.id === reviewed.id);
		if (!current || current.status !== 'active' || current.actor !== reviewed.actor
			|| current.scopeType !== reviewed.scopeType || current.target !== reviewed.target
			|| current.excludeAdmins !== reviewed.excludeAdmins) {
			context.interaction.stale = true;
			return;
		}
		const token = Symbol();
		context.interaction.pending = token;
		const isCurrent = () => view === context && context.interaction.pending === token;
		try {
			await context.revoke(reviewed.id);
			if (isCurrent()) context.interaction.requested.push(reviewed.id);
		} catch {
			if (isCurrent()) context.interaction.failed = true;
		} finally {
			if (isCurrent()) context.interaction.pending = null;
		}
	}
</script>

{#snippet details(row: ExchangeImpersonationScope)}
	<dl>
		<div>
			<dt>{text.actor}</dt>
			<dd><bdi dir="auto">{row.actor}</bdi></dd>
		</div>
		<div>
			<dt>{text[row.scopeType]}</dt>
			<dd><bdi dir="auto">{row.target}</bdi></dd>
		</div>
		<div>
			<dt>{text.id}</dt>
			<dd><bdi dir="auto">{row.id}</bdi></dd>
		</div>
	</dl>
	<div class="badges">
		<Badge dot variant={row.status === 'active' ? 'success' : 'danger'} label={text[row.status]} />
		<Badge variant={row.excludeAdmins ? 'info' : 'warning'}
			label={row.excludeAdmins ? text.excluded : text.notExcluded} />
	</div>
{/snippet}

<section class="policy" aria-labelledby={headingId}>
	<h2 id={headingId} tabindex="-1">{text.title}</h2>
	{#if !view || view.interaction.stale}
		<p role="alert">{text.unavailable}</p>
	{:else if !view.rows.length}
		<p role="status">{text.empty}</p>
	{:else}
		{#if !view.revoke}
			<p>{text.readOnly}</p>
		{:else if view.interaction.failed}
			<p role="alert">{text.failed}</p>
		{:else if busy}
			<p role="status">{text.sending}</p>
		{/if}
		<ul aria-busy={busy}>
			{#each view.rows as row (row.id)}
				<li>
					<div class="details">{@render details(row)}</div>
					{#if view.revoke && row.status === 'active'}
						{#if view.interaction.requested.includes(row.id)}
							<p role="status">{text.requested}</p>
						{:else}
							<Button variant="secondary" disabled={busy} aria-haspopup="dialog"
								aria-label="{text.revoke} — {row.actor} — {text[row.scopeType]} — {row.target} — {row.id}"
								onclick={() => openDialog(row)}>{text.revoke}</Button>
						{/if}
					{/if}
				</li>
			{/each}
		</ul>
		{#if selected && view.revoke}
			<Dialog open focusableBody title={text.confirm} onClose={closeDialog}>
				<div class="details">
					{@render details(selected)}
					<p>{text.consequence}</p>
				</div>
				{#snippet footer()}
					<Button variant="secondary" onclick={closeDialog}>{t('common.cancel')}</Button>
					<Button variant="danger" onclick={() => void confirmRevoke()}>{text.revoke}</Button>
				{/snippet}
			</Dialog>
		{/if}
	{/if}
</section>

<style>
	.policy, .details {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		min-width: 0;
		gap: var(--space-3);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	h2, p, ul, dl, dd { margin: 0; }
	h2 { font-size: var(--text-lg); }
	p, dt { color: var(--text-secondary); }
	[role="alert"] { color: var(--danger-fg); }
	ul { padding: 0; list-style: none; }
	li, dl, .badges {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2) var(--space-4);
	}
	li {
		border-top: 1px solid var(--border-default);
		padding-block: var(--space-3);
	}
	.details { flex: 1 1 48ch; gap: var(--space-2); }
	dl { align-items: start; }
	dl > div { flex: 1 1 16ch; min-width: 0; }
	dl > div:nth-child(2) { flex: 2 1 24ch; }
	dd { font-weight: var(--weight-medium); white-space: pre-wrap; }
	.badges { gap: var(--space-2); }
	.badges :global(.badge) {
		height: auto;
		min-height: var(--space-5);
		font-size: var(--text-sm);
		white-space: normal;
	}
	.policy :global(.sj-dialog__footer) { flex-wrap: wrap; }
	.policy :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		white-space: normal;
	}

	@media (forced-colors: none) {
		h2:focus-visible, .policy :global(button:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (pointer: coarse), (max-width: 767px) {
		.policy :global(button.sj-btn), .policy :global(button.sj-dialog__close) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		.policy { border: 1px solid ButtonBorder; }
		li { border-color: ButtonBorder; }
		.policy :global(button.sj-btn:disabled) {
			color: GrayText;
			border-color: GrayText;
			opacity: 1;
		}
		h2:focus-visible, .policy :global(button:focus-visible) {
			outline: 2px solid Highlight;
			outline-offset: 2px;
			box-shadow: none;
		}
	}
</style>
