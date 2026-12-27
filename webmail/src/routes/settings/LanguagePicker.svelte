<script lang="ts">
	import { locale, switchLocale, t, type Locale } from '$lib/i18n';
	import { Button, Select, showToast } from '$lib/components/ui';

	let { expanded = false } = $props<{ expanded?: boolean }>();
	const names = { en: 'English', de: 'Deutsch', zh: '中文（简体）' };
	const options = (Object.keys(names) as Locale[]).map(value => ({ value, label: names[value] }));
	let pending = $state<Locale | null>(null);
	let failed = $state<Locale | null>(null);

	async function select(target: Locale) {
		if (pending) return;
		pending = target;
		failed = null;
		try {
			await switchLocale(target);
			showToast(t('settings.saved'));
		} catch {
			failed = target;
		} finally {
			pending = null;
		}
	}
</script>

<div>
	{#if expanded}
		<div class="sj-locale-list">
			{#each options as lang (lang.value)}
				<button class="sj-locale-btn" class:active={$locale === lang.value}
					aria-pressed={$locale === lang.value} disabled={!!pending} onclick={() => select(lang.value)}>
					<span class="sj-locale-name">{lang.label}</span>
					{#if $locale === lang.value}<span aria-hidden="true">✓</span>{/if}
				</button>
			{/each}
		</div>
	{:else}
		<Select label={t('settings.language')} {options} value={pending ?? $locale}
			disabled={!!pending} onchange={(e) => select(e.currentTarget.value as Locale)} />
	{/if}
	{#if pending}
		<p role="status">{t('settings.language_pending', { name: names[pending] })}</p>
	{:else if failed}
		<p role="alert">{t('settings.language_failed', { target: names[failed], current: names[$locale] })}</p>
		<Button onclick={() => { if (failed) void select(failed); }}>{t('common.retry')}</Button>
	{/if}
</div>

<style>
	.sj-locale-list {
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
	}

	.sj-locale-btn {
		display: flex;
		align-items: center;
		justify-content: space-between;
		padding: var(--space-3) var(--space-4);
		border-radius: var(--radius-sm);
		border: 2px solid var(--border-default);
		background: var(--surface-card);
		cursor: pointer;
		font-family: inherit;
		text-align: left;
		transition: border-color 0.15s ease, background 0.15s ease;
	}

	.sj-locale-btn:hover {
		background: var(--surface-hover);
	}

	.sj-locale-btn.active {
		border-color: var(--border-accent);
		background: var(--surface-selected);
	}

	.sj-locale-name {
		font-size: var(--text-md);
		font-weight: 500;
		color: var(--text-primary);
	}

</style>
