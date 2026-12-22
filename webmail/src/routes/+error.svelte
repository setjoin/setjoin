<svelte:options runes={true} />

<script lang="ts">
	import { tick } from 'svelte';
	import { page } from '$app/state';
	import { invalidateAll } from '$app/navigation';
	import ErrorFallback from '$lib/components/ErrorFallback.svelte';
	import { authenticated, user } from '$lib/stores/auth';
	import { effectiveCaps, firstEnabledApp, jmapSession } from '$lib/stores/session';
	import { t, locale } from '$lib/i18n';
	import { homeLabelFor } from '$lib/nav/pageTitle';

	const isNotFound = $derived(page.status === 404);
	const isAdminSurface = $derived(page.url.pathname.startsWith('/admin'));
	const isGuest = $derived($user?.accountType === 'guest' || $jmapSession?.isGuest === true);
	const guestHomeHref = $derived(
		$jmapSession?.effectiveCapabilities
			? $effectiveCaps.enabledApps.includes('chat')
				? '/chat'
				: $effectiveCaps.enabledApps.includes('meet')
					? '/meet'
					: '/apps'
			: '/chat'
	);
	const homeHref = $derived(
		!$authenticated ? '/' : isGuest ? guestHomeHref : $firstEnabledApp
	);
	const requestId = $derived((page.error as { requestId?: string } | null)?.requestId ?? null);

	const homeLabel = $derived.by(() => {
		void $locale;
		return $authenticated ? homeLabelFor(homeHref) : t('errors.back_to_sign_in');
	});

	async function retryRoute() {
		try {
			await invalidateAll();
			await tick();
			if (typeof document !== 'undefined') {
				const target = document.querySelector<HTMLElement>(
					'#main-content, #main, main, [role="main"]'
				);
				target?.focus({ preventScroll: true });
			}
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
		headingLevel={1}
		title={isNotFound ? t('errors.not_found.title') : t('errors.route.title')}
		description={isNotFound ? t('shell.error_not_found_guidance') : t('errors.route.body')}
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
