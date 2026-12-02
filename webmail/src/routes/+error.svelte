<svelte:options runes={true} />

<script lang="ts">
	import { page } from '$app/state';
	import { invalidateAll } from '$app/navigation';
	import ErrorFallback from '$lib/components/ErrorFallback.svelte';
	import { authenticated, user } from '$lib/stores/auth';
	import { t } from '$lib/i18n';

	const isNotFound = $derived(page.status === 404);
	const isAdminSurface = $derived(page.url.pathname.startsWith('/admin'));
	const isGuest = $derived($user?.accountType === 'guest');
	const homeHref = $derived($authenticated ? (isGuest ? '/chat' : '/inbox') : '/');
	const homeLabel = $derived($authenticated ? t('errors.go_to_inbox') : t('errors.back_to_sign_in'));
	const requestId = $derived((page.error as { requestId?: string } | null)?.requestId ?? null);

	async function retryRoute() {
		try {
			await invalidateAll();
		} catch {
			if (typeof window !== 'undefined') {
				window.location.reload();
			}
		}
	}
</script>

<div class="sj-error-page">
	<ErrorFallback
		error={page.error}
		{requestId}
		statusCode={page.status}
		surface={isAdminSurface ? 'admin' : 'user'}
		title={isNotFound ? t('errors.not_found.title') : t('errors.route.title')}
		description={isNotFound ? t('errors.not_found.body') : t('errors.route.body')}
		onRetry={() => void retryRoute()}
		showInboxLink={true}
		inboxHref={homeHref}
		inboxLabel={homeLabel}
	/>
</div>

<style>
	.sj-error-page {
		min-height: 100dvh;
		display: flex;
		align-items: center;
		justify-content: center;
		background: var(--surface-page);
	}
</style>
