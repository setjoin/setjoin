<script lang="ts">
	import { onDestroy } from 'svelte';
	import { adminUserList, type AdminUser } from '$lib/admin/client';
	import { Button, Input } from '$lib/components/ui';
	import { locale, t } from '$lib/i18n';

	let { signal, isCurrent, onSelect, onDenied, disabled = false }: {
		signal: AbortSignal;
		isCurrent: () => boolean;
		onSelect: (id: string) => void;
		onDenied: () => void;
		disabled?: boolean;
	} = $props();

	type SelectableUser = Pick<AdminUser, 'id' | 'email' | 'displayName'>;
	let query = $state('');
	let suggestions = $state<SelectableUser[]>([]);
	let status = $state<'loading' | 'empty' | 'invalid' | 'unavailable' | ''>('');
	let selected = $state(false);
	let pending: AbortController | undefined;
	const message = $derived.by(() => {
		$locale;
		switch (status) {
			case 'loading': return t('admin.offline.lookup.loading');
			case 'empty': return t('admin.offline.lookup.empty');
			case 'invalid': return t('admin.offline.lookup.invalid');
			case 'unavailable': return t('admin.offline.lookup.unavailable');
			default: return '';
		}
	});

	function validateUsers(raw: unknown): SelectableUser[] | null {
		if (!Array.isArray(raw)) return null;
		const seen = new Set<number>();
		const verified: SelectableUser[] = [];
		for (const entry of raw) {
			if (typeof entry !== 'object' || entry === null) return null;
			const record = entry as Record<string, unknown>;
			const id = record.id;
			if (typeof id !== 'number' || !Number.isSafeInteger(id) || id <= 0 || seen.has(id)) {
				return null;
			}
			const email = record.email;
			if (typeof email !== 'string' || email.trim() === '') return null;
			const displayName = record.displayName;
			if (typeof displayName !== 'string') return null;
			seen.add(id);
			verified.push({ id, email, displayName });
		}
		return verified.slice(0, 20);
	}

	function clear() {
		pending?.abort();
		pending = undefined;
		suggestions = [];
		status = '';
	}

	function allowed() {
		return !disabled && !selected && !signal.aborted && isCurrent();
	}

	async function searchUsers() {
		if (pending || !allowed() || !query.trim()) return;
		const request = new AbortController();
		const lifetime = AbortSignal.any([signal, request.signal]);
		pending = request;
		const current = () => pending === request && !lifetime.aborted && allowed();
		suggestions = [];
		status = 'loading';
		try {
			const raw = await adminUserList(query.trim(), 20, 0, lifetime);
			if (!current()) return;
			const rows = validateUsers(raw);
			if (!rows) { status = 'invalid'; return; }
			suggestions = rows;
			status = rows.length ? '' : 'empty';
		} catch (error) {
			if (!current()) return;
			if (typeof error === 'object' && error && 'status' in error && error.status === 401) {
				clear();
				onDenied();
			} else {
				status = 'unavailable';
			}
		} finally {
			if (pending === request) pending = undefined;
		}
	}

	function choose(user: SelectableUser) {
		if (!allowed() || !suggestions.includes(user)) return;
		selected = true;
		clear();
		onSelect(String(user.id));
	}

	$effect(() => { if (disabled) clear(); });
	onDestroy(() => pending?.abort());
</script>

<div class="policy-user-search">
	<Input type="text" label={t('admin.offline.lookup.label')} bind:value={query}
		oninput={clear} disabled={disabled || selected}
		onkeydown={(event) => {
			if (event.key !== 'Enter' || event.isComposing) return;
			event.preventDefault();
			void searchUsers();
		}} />
	<Button type="button" variant="secondary" class="policy-lookup-button"
		disabled={disabled || selected || !query.trim() || status === 'loading'}
		onclick={() => void searchUsers()}>{t('admin.offline.lookup.search')}</Button>
	<p role="status">{suggestions.length ? t('admin.offline.lookup.results') : message}</p>
	{#each suggestions as user (user.id)}
		<Button type="button" variant="secondary" class="policy-lookup-button"
			disabled={disabled || selected} onclick={() => choose(user)}>
			<span>
				{#if user.displayName.trim() && user.displayName !== user.email}{user.displayName}<br />{/if}
				{user.email} · {t('admin.offline.target.user')} {user.id}
			</span>
		</Button>
	{/each}
</div>

<style>
	.policy-user-search {
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
		min-width: 0;
		overflow-wrap: anywhere;
	}

	p { margin: 0; font-size: var(--text-sm); }

	.policy-user-search :global(.policy-lookup-button) {
		height: auto;
		min-height: 44px;
		min-width: 0;
		white-space: normal;
		text-align: start;
		justify-content: flex-start;
	}

	.policy-user-search span { min-width: 0; }
</style>
