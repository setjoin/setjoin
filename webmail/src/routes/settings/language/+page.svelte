<svelte:options runes={true} />

<script lang="ts">
	import { t, locale, formatDate, formatNumber, localeCode } from '$lib/i18n';
	import { Card, Toast } from '$lib/components/ui';
	import LanguagePicker from '../LanguagePicker.svelte';
	const sample = new Date(2026, 5, 5, 14, 30);
</script>

<div class="sj-language-page">
	<a href="/settings">{t('shell.back_to_settings')}</a>
	<h1 class="sj-page-title">{t('settings.language')}</h1>

	<Card title={t('settings.language')}>
		<p class="sj-section-desc">{t('settings.language_help')}</p>
		<LanguagePicker expanded />
	</Card>

	<Card title={t('settings.regional')}>
		{#key $locale}
		<div class="sj-format-preview">
			<div class="sj-format-item"><span class="sj-format-label">{t('settings.sample_date')}</span> <span class="sj-format-val">{formatDate(sample)}</span></div>
			<div class="sj-format-item"><span class="sj-format-label">{t('settings.sample_time')}</span> <span class="sj-format-val">{sample.toLocaleTimeString(localeCode(), { timeStyle: 'short' })}</span></div>
			<div class="sj-format-item"><span class="sj-format-label">{t('settings.sample_number')}</span> <span class="sj-format-val">{formatNumber(1234.56)}</span></div>
		</div>
		{/key}
	</Card>
</div>

<Toast />

<style>
	.sj-language-page {
		max-width: 640px;
		margin: 0 auto;
		padding: clamp(16px, 4vw, 28px) clamp(12px, 4vw, 24px) 48px;
	}

	.sj-page-title {
		font-size: clamp(20px, 16px + 1.2vw, 24px);
		font-weight: 600;
		letter-spacing: var(--tracking-display);
		margin: 0 0 16px;
		color: var(--text-primary);
	}

	.sj-section-desc {
		font-size: var(--text-sm);
		color: var(--text-secondary);
		margin: 0 0 12px;
	}

	.sj-format-preview {
		display: flex;
		flex-direction: column;
		gap: 8px;
		background: var(--surface-sunken);
		border-radius: var(--radius-sm);
		padding: 12px;
	}

	.sj-format-item {
		display: flex;
		justify-content: space-between;
		align-items: center;
	}

	.sj-format-label {
		font-size: var(--text-xs);
		font-weight: 500;
		color: var(--text-secondary);
		text-transform: uppercase;
		letter-spacing: 0.04em;
	}

	.sj-format-val {
		font-size: var(--text-md);
		color: var(--text-primary);
	}
</style>
