<svelte:options runes={true} />

<script lang="ts">
	import { onMount } from 'svelte';
	import { SvelteURL } from 'svelte/reactivity';
	import { Badge, Button, ListSkeleton } from '$lib/components/ui';
	import Icon from '$lib/components/Icon.svelte';
	import { getGlobalSourceConfig } from '$lib/admin/client';
	import { httpRequest } from '$lib/http';
	import { t } from '$lib/i18n';
	import { migrationAccess } from './migrationAccess';
	import { sourceList, validMode, validPort, type Source } from './migrationChoices';
	import { createReceiptTracker } from './tracker.svelte';
	import MigrationFiles from './MigrationFiles.svelte';
	import MigrationProgress from './MigrationProgress.svelte';

	let ready = $state(false);
	let denied = $state(false);
	let defaultsAllowed = $state(false);
	let sourceType = $state<Source>('imap');
	let fileStep = $state(false);
	let imapHost = $state('');
	let imapPort = $state('993');
	let imapMode = $state('tls');
	let customPort = $state('');
	let imapUser = $state('');
	let imapPass = $state('');
	let ewsUrl = $state('');
	let ewsUser = $state('');
	let ewsPass = $state('');
	let m365Configured = $state<boolean | null | 'unavailable'>(null);
	let testing = $state(false);
	let testFailed = $state(false);
	let testedRevision = $state(-1);
	let revision = $state(0);
	let session = $state(0);
	let testRequest: AbortController | null = null;
	let defaultsRequest: AbortController | undefined;
	let touched = false;

	const tracker = createReceiptTracker({ onDenied: closeAccess, onClearInputs: clearInputs });
	const port = $derived(validPort(imapPort === 'other' ? customPort : imapPort));
	const validImap = $derived(Boolean(imapHost.trim() && imapUser.trim() && imapPass && port && validMode(imapMode)));
	const validEws = $derived.by(() => {
		if (!ewsUser.trim() || !ewsPass || !/^https?:\/\//i.test(ewsUrl)) return false;
		try {
			return !!new SvelteURL(ewsUrl).hostname;
		} catch {
			return false;
		}
	});
	const tested = $derived(validImap && testedRevision === revision);
	const canContinue = $derived(sourceType === 'imap' ? tested : sourceType === 'ews' && validEws);

	// Invalidate on every edit, even when the value is immediately changed back.
	// The revision never contains credentials.
	function edited() {
		revision++;
		touched = true;
		defaultsRequest?.abort();
		defaultsRequest = undefined;
		testRequest?.abort();
		testRequest = null;
		testing = false;
		testFailed = false;
		testedRevision = -1;
	}

	function clearInputs() {
		edited();
		touched = false;
		fileStep = false;
		sourceType = 'imap';
		imapHost = '';
		imapUser = '';
		imapPass = '';
		customPort = '';
		imapPort = '993';
		imapMode = 'tls';
		ewsUrl = '';
		ewsUser = '';
		ewsPass = '';
		m365Configured = null;
	}

	function closeAccess() {
		denied = true;
		tracker.detach();
		clearInputs();
	}

	onMount(() => {
		let key: string | null = null;
		const stop = migrationAccess.subscribe((access) => {
			if (key === access.key) return;
			key = access.key;
			session++;
			tracker.detach();
			clearInputs();
			ready = access.ready;
			denied = access.denied;
			defaultsAllowed = access.adminDefaults;
			if (ready && !denied) tracker.attach(access.reviewOwner);
		});
		return () => { stop(); session++; tracker.detach(); clearInputs(); };
	});

	function chooseSource(source: Source) {
		if (tracker.busy || source === sourceType) return;
		clearInputs();
		sourceType = source;
	}

	// Never start a defaults lookup from a restored job or a normal member view.
	$effect(() => {
		const generation = session;
		const source = sourceType;
		if (!ready || denied || tracker.step !== 'setup' || fileStep || touched) return;
		if (!defaultsAllowed) {
			if (source === 'm365') m365Configured = 'unavailable';
			return;
		}
		const request = new AbortController();
		defaultsRequest = request;
		const mayPublish = () => !request.signal.aborted && generation === session && request === defaultsRequest
			&& tracker.step === 'setup' && !fileStep && sourceType === source && !denied;
		void loadDefaults(source, request.signal, mayPublish);
		return () => request.abort();
	});

	async function loadDefaults(source: Source, signal: AbortSignal, current: () => boolean) {
		try {
			const config = await getGlobalSourceConfig(source, { signal, stillCurrent: current });
			if (!current()) return;
			if (source === 'm365') { m365Configured = Boolean(config); return; }
			if (!config || typeof config !== 'object') return;
			if (source === 'imap' && 'host' in config && typeof config.host === 'string') {
				if (typeof config.port !== 'number' || !validPort(String(config.port)) || !validMode(config.tls_mode)) return;
				imapHost = config.host;
				imapMode = config.tls_mode;
				if (config.port === 993 || config.port === 143) imapPort = String(config.port);
				else { imapPort = 'other'; customPort = String(config.port); }
			}
			if (source === 'ews' && 'serverURL' in config && typeof config.serverURL === 'string') {
				ewsUrl = config.serverURL;
				if (typeof config.username === 'string') ewsUser = config.username;
			}
		} catch {
			if (current() && source === 'm365') m365Configured = 'unavailable';
		}
	}

	function imapConfig() {
		return { host: imapHost, port, tls_mode: imapMode, credentials: { username: imapUser, password: imapPass } };
	}

	async function testConnection() {
		if (!ready || denied || testing || fileStep || sourceType !== 'imap' || !validImap || tracker.step !== 'setup') return;
		edited();
		const atRevision = revision;
		const request = new AbortController();
		testRequest = request;
		testing = true;
		try {
			const result = await httpRequest('/auth/me/migration/test-imap', {
				method: 'POST', signal: request.signal, headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify(imapConfig())
			});
			const value: unknown = await result.json();
			if (request.signal.aborted || atRevision !== revision) return;
			if (result.status === 200 && value && typeof value === 'object' && 'success' in value && value.success === true) {
				testedRevision = atRevision;
			} else testFailed = true;
		} catch (error) {
			if (request.signal.aborted || atRevision !== revision) return;
			if (error && typeof error === 'object' && 'status' in error && (error.status === 401 || error.status === 403)) {
				closeAccess();
			} else testFailed = true;
		} finally {
			if (testRequest === request) { testRequest = null; testing = false; }
		}
	}

	function nextStep() {
		if (!canContinue || testing || tracker.busy || denied || tracker.step !== 'setup') return;
		defaultsRequest?.abort();
		defaultsRequest = undefined;
		fileStep = true;
	}

	function startMigration(strategy: string, ics: File | null, vcf: File | null) {
		const inputRevision = revision;
		const valid = () => ready && !denied && fileStep && canContinue && revision === inputRevision;
		if (!valid() || tracker.busy || !['skip', 'overwrite', 'rename'].includes(strategy)) return;
		const body = sourceType === 'imap'
			? { source_type: sourceList(ics, vcf), conflict_strategy: strategy, imap_config: imapConfig() }
			: { source_type: 'ews', conflict_strategy: strategy, ews_config: {
				server_url: ewsUrl, credentials: { username: ewsUser, password: ewsPass }
			} };
		void tracker.start(body, ics, vcf, valid);
	}
</script>

<div class="migration-page">
	<a href="/settings">{t('shell.back_to_settings')}</a>
	<h1>{t('settings.migration.title')}</h1>
	<p class="migration-subtitle">{t('settings.migration.subtitle')}</p>

	{#if denied}
		<div role="alert" class="error-banner">{t('settings.migration_receipt.track_denied')}</div>
	{:else if !ready}
		<ListSkeleton rows={3} label={t('settings.migration_receipt.progress_reading')} />
	{:else}
		{#key session}
			{#if tracker.step !== 'setup'}
				<MigrationProgress {tracker} />
			{:else}
				{#if tracker.notice}
					<div role="alert" class="error-banner">{t(tracker.notice)}</div>
				{/if}
				{#if fileStep && sourceType !== 'm365'}
					<MigrationFiles source={sourceType} disabled={tracker.busy} onStart={startMigration}
						onBack={() => { if (!tracker.busy) fileStep = false; }} />
				{:else}
					<section class="migration-step">
						<h2>{t('settings.migration.step1.title')}</h2>
						<div class="source-picker">
							<button
								class="source-chip"
								class:active={sourceType === 'imap'}
								aria-pressed={sourceType === 'imap'}
								onclick={() => chooseSource('imap')}
							>
								<Icon name="Mail" size={20} strokeWidth={1.75} />
								<span class="source-chip-label">{t('settings.migration.source.imap')}</span>
							</button>
							<button
								class="source-chip"
								class:active={sourceType === 'ews'}
								aria-pressed={sourceType === 'ews'}
								onclick={() => chooseSource('ews')}
							>
								<Icon name="ArrowLeftRight" size={20} strokeWidth={1.75} />
								<span class="source-chip-label">{t('settings.migration.source.ews')}</span>
							</button>
							<button
								class="source-chip"
								class:active={sourceType === 'm365'}
								aria-pressed={sourceType === 'm365'}
								onclick={() => chooseSource('m365')}
							>
								<Icon name="Cloud" size={20} strokeWidth={1.75} />
								<span class="source-chip-label">{t('settings.migration.source.m365')}</span>
							</button>
						</div>

						{#if sourceType === 'm365'}
							<div class="m365-notice">
								{#if m365Configured === 'unavailable'}
									<p>{t('settings.migration.m365.contact_admin')}</p>
								{:else if m365Configured === null}
									<p>{t('settings.migration.m365.checking')}</p>
								{:else if m365Configured}
									<p>{t('settings.migration.m365.configured')}</p>
								{:else}
									<p>{t('settings.migration.m365.not_configured')}</p>
								{/if}
							</div>
						{:else if sourceType === 'ews'}
							<h2>{t('settings.migration.step2.ews.title')}</h2>
							<div class="form-group">
								<label for="ews-url">{t('settings.migration.field.ews_url')}</label>
								<input class="sj-input-native" type="url" id="ews-url" bind:value={ewsUrl} oninput={edited}
									placeholder="https://mail.example.test/EWS/Exchange.asmx" />
							</div>
							<div class="form-group">
								<label for="ews-user">{t('settings.migration.field.ews_user')}</label>
								<input class="sj-input-native" type="text" id="ews-user" bind:value={ewsUser} oninput={edited} placeholder="DOMAIN\\user" />
							</div>
							<div class="form-group">
								<label for="ews-pass">{t('settings.migration.field.ews_pass')}</label>
								<input class="sj-input-native" type="password" id="ews-pass" bind:value={ewsPass} oninput={edited}
									placeholder={t('settings.migration.field.ews_pass')} />
							</div>
							<Button variant="primary" onclick={nextStep} disabled={!validEws}>
								{t('settings.migration.next_upload')}
							</Button>
						{:else}
							<h2>{t('settings.migration.step2.imap.title')}</h2>
							<div class="form-group">
								<label for="imap-host">{t('settings.migration.field.server')}</label>
								<input class="sj-input-native" id="imap-host" type="text" bind:value={imapHost} oninput={edited} placeholder="imap.example.com" />
							</div>
							<div class="form-group">
								<label for="imap-port">{t('settings.migration.field.port')}</label>
								<select class="sj-select-native" id="imap-port" bind:value={imapPort} onchange={edited}>
									<option value="993">993 (TLS)</option>
									<option value="143">143 (STARTTLS)</option>
									<option value="other">{t('settings.migration.port.other')}</option>
								</select>
								{#if imapPort === 'other'}
									<label for="custom-port" class="form-label-inline">{t('settings.migration.custom_port')}</label>
									<input class="sj-input-native" id="custom-port" type="text" inputmode="numeric" aria-invalid={customPort && port === null ? 'true' : undefined}
										aria-describedby={customPort && port === null ? 'custom-port-error' : undefined}
										bind:value={customPort} oninput={edited} placeholder="1993" />
									{#if customPort && port === null}
										<span id="custom-port-error" role="alert">{t('settings.migration_receipt.setup_port')}</span>
									{/if}
								{/if}
							</div>
							<div class="form-group">
								<label for="imap-mode">{t('settings.migration.field.security')}</label>
								<select class="sj-select-native" id="imap-mode" bind:value={imapMode} onchange={edited}>
									<option value="tls">{t('settings.migration.security.tls')}</option>
									<option value="starttls">{t('settings.migration.security.starttls')}</option>
								</select>
							</div>
							<div class="form-group">
								<label for="imap-user">{t('settings.migration.field.username')}</label>
								<input class="sj-input-native" id="imap-user" type="text" bind:value={imapUser} oninput={edited} placeholder="user@example.test" />
							</div>
							<div class="form-group">
								<label for="imap-pass">{t('settings.migration.field.password')}</label>
								<input class="sj-input-native" id="imap-pass" type="password" bind:value={imapPass} oninput={edited} placeholder={t('settings.migration.field.password')} />
							</div>
							<Button variant="secondary" onclick={testConnection} disabled={testing || !validImap}>
								{testing ? t('settings.migration.testing') : t('settings.migration.test_connection')}
							</Button>
							{#if tested}
								<div class="test-result-row" role="status">
									<Badge variant="success" label={t('settings.migration.test_success')} />
								</div>
							{:else if testFailed}
								<div class="error-banner" role="alert">{t('settings.migration_receipt.setup_failed')}</div>
							{/if}
							<Button variant="primary" onclick={nextStep} disabled={!tested || testing}>
								{t('settings.migration.next_upload')}
							</Button>
						{/if}
					</section>
				{/if}
			{/if}
		{/key}
	{/if}
</div>

<style>
	.migration-page {
		max-width: 72ch;
		min-width: 0;
		overflow-wrap: anywhere;
		margin: var(--space-8) auto;
		padding: var(--space-4);
	}

	h1 {
		font-family: var(--font-sans);
		font-size: var(--text-2xl);
		font-weight: var(--weight-semibold);
		color: var(--text-primary);
		margin: 0 0 var(--space-1);
	}

	.migration-subtitle {
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		color: var(--text-secondary);
		margin: 0 0 var(--space-4);
	}

	h2 {
		font-family: var(--font-sans);
		font-size: var(--text-lg);
		font-weight: var(--weight-medium);
		color: var(--text-primary);
		margin: var(--space-4) 0 var(--space-2);
	}

	.migration-step {
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
	}

	.form-group {
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
		margin-bottom: var(--space-1);
	}

	.form-group label {
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
		color: var(--text-secondary);
	}

	.form-label-inline {
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
		color: var(--text-secondary);
		margin-top: var(--space-2);
	}

	/* Native input/select — minimal styling to match M1 Input visually */
	.sj-input-native,
	.sj-select-native {
		width: 100%;
		padding: 0 var(--space-2);
		height: var(--control-height);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		color: var(--text-primary);
		background: var(--surface-card);
		box-sizing: border-box;
	}

	.sj-input-native:focus,
	.sj-select-native:focus {
		outline: none;
		box-shadow: var(--focus-ring);
	}

	/* Error banner */
	.error-banner {
		background: var(--danger-bg);
		color: var(--danger-fg);
		border: 1px solid var(--danger-solid);
		border-radius: var(--radius-sm);
		padding: var(--space-2) var(--space-3);
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		margin-bottom: var(--space-3);
	}

	/* Test result */
	.test-result-row {
		margin-top: var(--space-1);
	}

	/* Source picker */
	.source-picker {
		display: flex;
		gap: var(--space-2);
		margin: var(--space-3) 0;
		flex-wrap: wrap;
	}

	.source-chip {
		flex: 1;
		min-width: 12ch;
		display: flex;
		flex-direction: column;
		align-items: center;
		gap: var(--space-1);
		padding: var(--space-3) var(--space-2);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
		cursor: pointer;
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		color: var(--text-secondary);
		transition: border-color var(--duration-fast) var(--ease-out),
		            background var(--duration-fast) var(--ease-out);
	}

	.source-chip:hover {
		border-color: var(--accent);
		color: var(--text-primary);
	}

	.source-chip:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}

	.source-chip.active {
		border-color: var(--accent);
		background: var(--surface-selected);
		color: var(--text-primary);
	}

	.source-chip-label {
		font-weight: var(--weight-medium);
	}

	/* M365 notice */
	.m365-notice {
		background: var(--surface-sunken);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		padding: var(--space-3);
		margin: var(--space-2) 0;
	}

	.m365-notice p {
		margin: 0;
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}

	@media (max-width: 767px), (pointer: coarse) {
		.migration-step :global(button), .sj-input-native, .sj-select-native {
			min-height: var(--touch-target-min);
			white-space: normal;
		}
	}

	@media (forced-colors: active) {
		.source-chip.active { border-color: Highlight; }
		.source-chip:focus-visible, .sj-input-native:focus, .sj-select-native:focus {
			outline: var(--space-0-5) solid Highlight;
		}
	}
</style>
