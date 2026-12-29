<svelte:options runes={true} />

<script lang="ts">
	import { onMount } from 'svelte';
	import { ProblemError, problemFromResponse, typedFetch } from '$lib/http';
	import { t } from '$lib/i18n';

	let status = $state<'checking' | 'waiting' | 'unavailable' | 'complete'>('checking');

	// HTTP defaults read the live locale. Switching languages must not restart
	// the poll or forget that this instance previously reported an open setup.
	onMount(() => {
		let stopped = false;
		let observedSetup = false;
		let timer: ReturnType<typeof setTimeout> | undefined;
		const controller = new AbortController();
		const check = async () => {
			try {
				const data = await typedFetch<{ initialized?: boolean }>('/setup/status', {
					loginRedirect: null,
					onError: problemFromResponse,
					signal: controller.signal
				});
				if (stopped) return;
				if (data.initialized === true) {
					status = 'complete';
					window.location.replace('/');
					return;
				}
				if (data.initialized === false) observedSetup = true;
				status = data.initialized === false ? 'waiting' : 'unavailable';
			} catch (error) {
				if (stopped) return;
				// The instance retires the probe after local bootstrap. Ask the root
				// route to choose between sign-in and setup only after seeing it open.
				if (observedSetup && error instanceof ProblemError && error.status === 404) {
					try {
						window.location.replace('/');
						status = 'complete';
						return;
					} catch {
						// A blocked navigation must still reach the normal retry timer.
					}
				}
				status = 'unavailable';
			}
			if (!stopped) timer = setTimeout(check, 2000);
		};
		void check();
		return () => {
			stopped = true;
			controller.abort();
			if (timer) clearTimeout(timer);
		};
	});
</script>


<div class="setup-page">
	<section class="setup-card" aria-labelledby="setup-title">
		<header class="setup-brand">
			<h1 id="setup-title" class="setup-wordmark">{t('setup.title')}</h1>
			<p class="setup-subtitle">{t('setup.local_admin')}</p>
			<p class="setup-description">{t('setup.read_only')}</p>
		</header>

		<div class="status" role="status" aria-live="polite">
			<span class:status-dot--danger={status === 'unavailable'} class:status-dot--complete={status === 'complete'} class="status-dot"></span>
			{t(`setup.status.${status}`)}
		</div>

		<div class="setup-options">
			<article class="setup-option">
				<h2>{t('setup.new')}</h2>
				<p>{t('setup.command_help')}</p>
				<code>mailctl bootstrap-admin --email admin@example.com</code>
				<p class="setup-replace">{t('setup.replace_address')}</p>
			</article>

			<article class="setup-option">
				<h2>{t('setup.restore')}</h2>
				<p>{t('setup.restore_help')}</p>
				<code>mailctl restore</code>
			</article>
		</div>

		<p class="setup-note">{t('setup.next')}</p>
	</section>
</div>

<style>
	.setup-page {
		min-height: 100vh;
		display: flex;
		align-items: center;
		justify-content: center;
		padding: var(--space-4);
	}

	.setup-card {
		width: 100%;
		min-width: 0;
		overflow-wrap: anywhere;
		max-width: 520px;
		padding: var(--space-10);
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-lg);
		box-shadow: var(--shadow-lg);
		color: var(--text-primary);
	}

	.setup-brand { text-align: center; margin-bottom: var(--space-5); }
	.setup-wordmark {
		font: var(--weight-bold) var(--text-3xl)/var(--leading-tight) var(--font-sans);
		letter-spacing: -0.02em;
		margin: 0;
	}
	.setup-subtitle {
		margin: var(--space-2) 0 0;
		font: var(--weight-medium) var(--text-md)/var(--leading-normal) var(--font-sans);
		color: var(--text-secondary);
	}
	.setup-description,
	.setup-option p,
	.setup-note {
		font: var(--weight-regular) var(--text-sm)/var(--leading-normal) var(--font-sans);
		color: var(--text-caption);
	}
	.setup-description { margin: var(--space-1) 0 0; }
	.status {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		padding: var(--space-3);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		font: var(--weight-medium) var(--text-sm)/var(--leading-normal) var(--font-sans);
	}
	.status-dot { width: 8px; height: 8px; border-radius: 50%; flex: 0 0 auto; background: var(--warning-solid); }
	.status-dot--danger { background: var(--danger-solid); }
	.status-dot--complete { background: var(--success-solid); }
	.setup-options { display: grid; gap: var(--space-3); margin-top: var(--space-4); }
	.setup-option { padding: var(--space-4); border: 1px solid var(--border-default); border-radius: var(--radius-md); }
	.setup-option h2 {
		margin: 0 0 var(--space-1);
		font: var(--weight-semibold) var(--text-lg)/var(--leading-normal) var(--font-sans);
	}
	.setup-option p { margin: 0; }
	.setup-option > code {
		display: block;
		margin-top: var(--space-3);
		padding: var(--space-2) var(--space-3);
		overflow-wrap: anywhere;
		background: var(--surface-sunken);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		font: var(--weight-regular) var(--text-sm)/var(--leading-normal) var(--font-mono);
	}
	.setup-option .setup-replace { margin-top: var(--space-2); color: var(--text-secondary); }
	.setup-note { margin: var(--space-4) 0 0; text-align: center; }

	@media (max-width: 640px) {
		.setup-card { padding: var(--space-4); }
		.setup-option { min-width: 0; padding: var(--space-3); }
	}
</style>
