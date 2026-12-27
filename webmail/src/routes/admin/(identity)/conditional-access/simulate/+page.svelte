<!-- simulate/+page.svelte — What-If CA simulator, two-pane.
     LEFT: context-builder form (primary + secondary via disclosure).
     RIGHT: ordered PolicyTraceRow trace + final decision banner.
     Explicit states: EMPTY / LOADING / ERROR / INCOMPLETE / REPORT-ONLY / NO-MATCH / RESULT.
     Form fields mirror SimulateBody only (the service rejects unknown fields).
     ponytail: adminFetch, no custom fetch layer; fetch is the stdlib. -->
<svelte:options runes={true} />

<script lang="ts">
	import { onDestroy } from 'svelte';
	import { adminFetch } from '$lib/admin/client';
	import { t } from '$lib/i18n';
	import { parseError } from '$lib/errors';
	import { Badge, Card, Button, Input, Select, EmptyState, Spinner } from '$lib/components/ui';
	import OutcomeLegend from '$lib/components/ca/OutcomeLegend.svelte';
	import OutcomeChip from '$lib/components/ca/OutcomeChip.svelte';
	import PolicyTraceRow from '$lib/components/ca/PolicyTraceRow.svelte';
	import ImpactCard from '$lib/components/ca/ImpactCard.svelte';
	import {
		decisionKey,
		decisionTone,
		isRecord,
		readSimulateEvidence,
		safePositiveInt,
		type SimulateEvidence
	} from '$lib/components/ca/trace-evidence';

	// ── Types ──
	// Mirrors SimulateBody in server/crates/admin-adapters/src/conditional_access_more.rs
	// (deny_unknown_fields). identity/platform/factors/acr are not part of that body.
	interface SimulateBody {
		from_signin?: number;
		user_id?: number;
		ip?: string;
		client_type?: string;
		protocol?: string;
		country?: string;
		user_agent?: string;
		auth_method?: string;
	}

	interface ContextValues {
		user_id?: number;
		client_type?: string;
		protocol?: string;
		country?: string;
		ip?: string;
		user_agent?: string;
		auth_method?: string;
	}

	interface SeededContext {
		signinId: number;
		values: ContextValues;
	}

	interface SeedInfo {
		signinId: number;
		fields: Array<{ label: string; value: string }>;
		missing: string[];
	}

	interface SeedRow {
		id: number;
		row: Record<string, unknown>;
	}

	type Phase = 'idle' | 'loading' | 'error' | 'incomplete' | 'nomatch' | 'report_only' | 'result';
	type SeedPhase = 'idle' | 'loading' | 'not_found' | 'error' | 'success';

	// ── Form state ──
	let userId = $state('');
	let clientType = $state('');
	let protocol = $state('');
	let country = $state('');
	let ip = $state('');
	let userAgent = $state('');
	let authMethod = $state('');
	let moreOpen = $state(false);

	// Seed input is a correlation ID: /why-lookup is the supported read that resolves
	// a sign-in row; there is no by-row-id lookup endpoint.
	let seedCorrelation = $state('');
	let seedPhase = $state<SeedPhase>('idle');
	let seedError = $state('');
	let seedInfo = $state<SeedInfo | null>(null);
	let seeded = $state.raw<SeededContext | null>(null);

	const CLIENT_TYPES = ['web', 'imap', 'smtp', 'mobile', 'caldav', 'legacy'] as const;
	const PROTOCOLS = ['http', 'imap', 'smtp', 'caldav', 'legacy'] as const;
	const AUTH_METHODS = ['password', 'totp', 'push', 'webauthn'] as const;
	const CLIENT_TYPE_LABELS: Record<string, string> = {
		web: 'Web', imap: 'IMAP', smtp: 'SMTP', mobile: 'Mobile', caldav: 'CalDAV', legacy: 'Legacy'
	};

	const CONTEXT_FIELDS = [
		{ key: 'user_id', labelKey: 'admin.conditional_access.simulate.user_id' },
		{ key: 'client_type', labelKey: 'admin.conditional_access.trace.condition.client_type' },
		{ key: 'protocol', labelKey: 'admin.conditional_access.simulate.protocol' },
		{ key: 'country', labelKey: 'admin.conditional_access.trace.condition.country_in' },
		{ key: 'ip', labelKey: 'admin.conditional_access.trace.condition.ip_in' },
		{ key: 'user_agent', labelKey: 'admin.conditional_access.simulate.user_agent' },
		{ key: 'auth_method', labelKey: 'admin.conditional_access.simulate.auth_method' }
	] as const;

	// ── Async state ──
	let phase = $state<Phase>('idle');
	let result = $state.raw<SimulateEvidence | null>(null);
	let errMsg = $state('');
	let lastSummary = $state.raw<SimulateBody | null>(null);
	let userError = $state('');
	let announce = $state('');

	let requestGeneration = 0;
	let runAbort: AbortController | null = null;
	let seedGeneration = 0;
	let seedAbort: AbortController | null = null;

	// ── Helpers ──
	function parseUserId(value: string): number | undefined {
		const text = value.trim();
		if (!text) return undefined;
		if (!/^[1-9]\d*$/.test(text)) return undefined;
		const parsed = Number(text);
		return Number.isSafeInteger(parsed) ? parsed : undefined;
	}

	function textValue(value: unknown): string {
		return typeof value === 'string' ? value.trim() : '';
	}

	function currentValues(): ContextValues {
		return {
			user_id: parseUserId(userId),
			client_type: clientType.trim() || undefined,
			protocol: protocol.trim() || undefined,
			country: country.trim() || undefined,
			ip: ip.trim() || undefined,
			user_agent: userAgent.trim() || undefined,
			auth_method: authMethod.trim() || undefined
		};
	}

	function sameContext(a: ContextValues, b: ContextValues): boolean {
		return a.user_id === b.user_id
			&& a.client_type === b.client_type
			&& a.protocol === b.protocol
			&& a.country === b.country
			&& a.ip === b.ip
			&& a.user_agent === b.user_agent
			&& a.auth_method === b.auth_method;
	}

	function bodyFromValues(values: ContextValues): SimulateBody {
		const body: SimulateBody = {};
		if (values.user_id !== undefined) body.user_id = values.user_id;
		if (values.client_type !== undefined) body.client_type = values.client_type;
		if (values.protocol !== undefined) body.protocol = values.protocol;
		if (values.country !== undefined) body.country = values.country;
		if (values.ip !== undefined) body.ip = values.ip;
		if (values.user_agent !== undefined) body.user_agent = values.user_agent;
		if (values.auth_method !== undefined) body.auth_method = values.auth_method;
		return body;
	}

	/**
	 * Build exactly the SimulateBody fields the service accepts. `from_signin` is
	 * only attached while the form still equals the seeded sign-in snapshot: once a
	 * seeded field is edited or cleared, the service would otherwise fill cleared
	 * fields back from the row while the result summary claimed otherwise.
	 */
	function buildSimulateBody(): SimulateBody {
		const values = currentValues();
		const body = bodyFromValues(values);
		if (seeded && sameContext(values, seeded.values)) body.from_signin = seeded.signinId;
		return body;
	}

	const summaryFields = $derived.by(() => {
		if (!lastSummary) return [] as Array<{ label: string; value: string }>;
		const body = lastSummary;
		const fields: Array<{ label: string; value: string }> = [];
		if (body.user_id !== undefined) {
			fields.push({ label: t('admin.conditional_access.simulate.user_id'), value: String(body.user_id) });
		}
		if (body.client_type !== undefined) {
			fields.push({ label: t('admin.conditional_access.trace.condition.client_type'), value: body.client_type });
		}
		if (body.protocol !== undefined) {
			fields.push({ label: t('admin.conditional_access.simulate.protocol'), value: body.protocol });
		}
		if (body.country !== undefined) {
			fields.push({ label: t('admin.conditional_access.trace.condition.country_in'), value: body.country });
		}
		if (body.ip !== undefined) {
			fields.push({ label: t('admin.conditional_access.trace.condition.ip_in'), value: body.ip });
		}
		if (body.user_agent !== undefined) {
			fields.push({ label: t('admin.conditional_access.simulate.user_agent'), value: body.user_agent });
		}
		if (body.auth_method !== undefined) {
			fields.push({ label: t('admin.conditional_access.simulate.auth_method'), value: body.auth_method });
		}
		return fields;
	});

	const clientTypeOptions = $derived.by(() => {
		const options = [
			{ value: '', label: t('admin.conditional_access.simulate.not_specified') },
			...CLIENT_TYPES.map((value) => ({ value, label: CLIENT_TYPE_LABELS[value] ?? value }))
		];
		if (clientType && !CLIENT_TYPES.some((value) => value === clientType)) {
			options.push({ value: clientType, label: clientType });
		}
		return options;
	});

	const protocolOptions = $derived.by(() => {
		const options = [
			{ value: '', label: t('admin.conditional_access.simulate.not_specified') },
			...PROTOCOLS.map((value) => ({ value, label: value.toUpperCase() }))
		];
		if (protocol && !PROTOCOLS.some((value) => value === protocol)) {
			options.push({ value: protocol, label: protocol });
		}
		return options;
	});

	const authMethodOptions = $derived([
		{ value: '', label: t('admin.conditional_access.simulate.not_specified') },
		...AUTH_METHODS.map((value) => ({ value, label: value }))
	]);

	function decisionText(decision: string): string {
		const key = decisionKey(decision);
		return key ? t(key) : decision;
	}

	function invalidateRun() {
		requestGeneration += 1;
		runAbort?.abort();
		runAbort = null;
		phase = 'idle';
		result = null;
		errMsg = '';
		announce = '';
		lastSummary = null;
		userError = '';
	}

	/** Any context edit makes the previous conclusion non-current and aborts its request. */
	function contextChanged() {
		userError = '';
		// Once a seeded field is edited or cleared, the form is no longer that
		// sign-in record: drop its reference rather than letting the server refill
		// cleared values from from_signin.
		if (seeded && !sameContext(currentValues(), seeded.values)) {
			seeded = null;
			seedInfo = null;
		}
		invalidateRun();
	}

	function onSeedInput(value: string) {
		invalidateRun();
		seedCorrelation = value;
		seedGeneration += 1;
		seedAbort?.abort();
		seedAbort = null;
		seedPhase = 'idle';
		seedError = '';
		seedInfo = null;
		seeded = null;
	}

	function extractSeedRow(value: unknown): SeedRow | null {
		const invalid = () => new Error(t('admin.conditional_access.simulate.seed_invalid'));
		if (!isRecord(value) || value.found !== true || !Array.isArray(value.rows)) throw invalid();
		if (value.rows.length === 0) return null;
		// why-lookup orders by occurred_at DESC: rows[0] is the newest sign-in.
		// Fail closed when it is malformed rather than silently seeding an older row.
		const row: unknown = value.rows[0];
		if (!isRecord(row) || (row.correlation_id !== undefined && row.correlation_id !== seedCorrelation.trim())) throw invalid();
		const id = safePositiveInt(row.id);
		if (id === undefined) throw invalid();
		return { id, row };
	}

	function applySeed({ id, row }: SeedRow) {
		const values: ContextValues = {
			user_id: safePositiveInt(row.user_id),
			client_type: textValue(row.client_type) || undefined,
			protocol: textValue(row.protocol) || undefined,
			country: textValue(row.country) || undefined,
			ip: textValue(row.source_ip) || undefined,
			user_agent: undefined,
			auth_method: undefined
		};
		userId = values.user_id === undefined ? '' : String(values.user_id);
		clientType = values.client_type ?? '';
		protocol = values.protocol ?? '';
		country = values.country ?? '';
		ip = values.ip ?? '';
		userAgent = '';
		authMethod = '';

		const fields: Array<{ label: string; value: string }> = [];
		const missing: string[] = [];
		for (const field of CONTEXT_FIELDS) {
			const existing = values[field.key];
			const label = t(field.labelKey);
			if (existing === undefined) missing.push(label);
			else fields.push({ label, value: String(existing) });
		}
		seeded = { signinId: id, values };
		seedInfo = { signinId: id, fields, missing };
		// Seeding replaces the simulation context; any previous conclusion is stale.
		invalidateRun();
	}

	// ── Seed from sign-in ──
	async function seedFromSignin() {
		const correlation = seedCorrelation.trim();
		if (!correlation || seedPhase === 'loading') return;
		const generation = ++seedGeneration;
		seedAbort?.abort();
		const controller = new AbortController();
		seedAbort = controller;
		invalidateRun();
		seedPhase = 'loading';
		seedError = '';
		seedInfo = null;
		seeded = null;
		try {
			const res = await adminFetch(
				`/admin/conditional-access/why-lookup?correlation_id=${encodeURIComponent(correlation)}`,
				{ allowStatuses: [404], signal: controller.signal }
			);
			if (generation !== seedGeneration) return;
			if (res.status === 404) {
				seedPhase = 'not_found';
				return;
			}
			if (!res.ok) throw new Error(String(res.status));
			const data: unknown = await res.json();
			if (generation !== seedGeneration) return;
			const found = extractSeedRow(data);
			if (!found) {
				seedPhase = 'not_found';
				return;
			}
			applySeed(found);
			seedPhase = 'success';
		} catch (e) {
			if (generation !== seedGeneration || controller.signal.aborted) return;
			seedError = parseError(e).message;
			seedPhase = 'error';
		} finally {
			if (generation === seedGeneration) seedAbort = null;
		}
	}

	// ── Run simulation ──
	async function runSim() {
		if (phase === 'loading') return;
		const rawUserId = userId.trim();
		if (rawUserId && parseUserId(rawUserId) === undefined) {
			userError = t('admin.conditional_access.simulate.user_id_invalid');
			return;
		}
		userError = '';
		const body = buildSimulateBody();
		const generation = ++requestGeneration;
		runAbort?.abort();
		const controller = new AbortController();
		runAbort = controller;
		phase = 'loading';
		result = null;
		errMsg = '';
		announce = '';
		lastSummary = body;
		try {
			const res = await adminFetch('/admin/conditional-access/simulate', {
				method: 'POST',
				body: JSON.stringify(body),
				signal: controller.signal
			});
			if (generation !== requestGeneration) return;
			const data: unknown = await res.json();
			if (generation !== requestGeneration) return;
			const evidence = readSimulateEvidence(data);
			if (!evidence) {
				result = null;
				phase = 'incomplete';
				announce = t('admin.conditional_access.simulate.incomplete');
				return;
			}
			result = evidence;
			if (evidence.matchedPolicyId === null) {
				if (evidence.reportOnly) {
					// No enforced policy: the service decision is "applied". A report-only
					// row still describes what would have happened, so say so instead of
					// presenting the context as a plain no-match.
					phase = 'report_only';
					announce = t('admin.conditional_access.simulate.announce_report_only', {
						outcome: t(`ca.outcome.${evidence.reportOnly.outcome}`),
						policy: evidence.reportOnly.policyName
					});
				} else {
					phase = 'nomatch';
					announce = t('admin.conditional_access.simulate.announce_nomatch');
				}
			} else {
				phase = 'result';
				const policyName = evidence.matchedPolicyName
					?? t('admin.conditional_access.trace.policy_fallback', { id: String(evidence.matchedPolicyId) });
				announce = t('admin.conditional_access.simulate.announce', {
					decision: decisionText(evidence.decision),
					policy: policyName
				});
			}
		} catch (e) {
			if (generation !== requestGeneration || controller.signal.aborted) return;
			errMsg = parseError(e).message;
			phase = 'error';
		} finally {
			if (generation === requestGeneration) runAbort = null;
		}
	}

	// ── Retry ──
	async function retry() {
		await runSim();
	}

	onDestroy(() => {
		requestGeneration += 1;
		seedGeneration += 1;
		runAbort?.abort();
		seedAbort?.abort();
	});
</script>

<div class="sim-page">
	<header class="sim-header">
		<h1>{t('admin.conditional_access.simulate.run')}</h1>
	</header>

	<div class="sim-panes">
		<!-- LEFT: context builder -->
		<section class="sim-form-pane" aria-label={t('admin.conditional_access.simulate.form_label')}>
			<Card>
				{#snippet children()}
				<div class="sim-form">
					<!-- Seed from a sign-in -->
					<div class="sim-form-group">
						<Input
							label={t('admin.conditional_access.simulate.seed_correlation_label')}
							value={seedCorrelation}
							placeholder="CA-7f3c9a"
							disabled={seedPhase === 'loading'}
							oninput={(e) => onSeedInput((e.target as HTMLInputElement).value)}
						/>
						<Button
							variant="secondary"
							size="sm"
							onclick={seedFromSignin}
							disabled={!seedCorrelation.trim() || seedPhase === 'loading'}
							data-testid="seed-btn"
						>
							{#if seedPhase === 'loading'}
								<Spinner size={16} />
								{t('common.loading')}
							{:else}
								{t('admin.conditional_access.simulate.seed_from_signin')}
							{/if}
						</Button>
						{#if seedPhase === 'loading'}
							<p class="sim-seed-status" role="status" aria-busy="true" data-testid="seed-loading">
								{t('admin.conditional_access.why.loading')}
							</p>
						{:else if seedPhase === 'not_found'}
							<p class="sim-seed-note sim-seed-note--warn" role="status" data-testid="seed-not-found">
								{t('admin.conditional_access.simulate.seed_not_found')}
							</p>
						{:else if seedPhase === 'error'}
							<div class="sim-seed-note sim-seed-note--error" role="alert" data-testid="seed-error">
								<span>{t('admin.conditional_access.simulate.seed_error')}</span>
								{#if seedError}<span class="sim-err-detail">{seedError}</span>{/if}
								<Button variant="secondary" size="sm" onclick={seedFromSignin}>{t('common.retry')}</Button>
							</div>
						{:else if seedPhase === 'success' && seedInfo}
							<div class="sim-seed-note" data-testid="seed-success">
								<p class="sim-seed-title">
									{t('admin.conditional_access.simulate.seeded_title', { id: String(seedInfo.signinId) })}
								</p>
								<ul class="sim-seed-fields" data-testid="seed-fields">
									{#each seedInfo.fields as field (field.label)}
										<li>
											<span class="sim-seed-label">{field.label}:</span>
											<bdi>{field.value}</bdi>
										</li>
									{/each}
								</ul>
								{#if seedInfo.missing.length}
									<p class="sim-seed-missing" data-testid="seed-missing">
										{t('admin.conditional_access.simulate.seed_missing', { fields: seedInfo.missing.join(', ') })}
									</p>
								{/if}
							</div>
						{/if}
					</div>

					<hr class="sim-divider" aria-hidden="true" />

					<!-- PRIMARY fields: service SimulateBody fields only -->
					<Input
						label={t('admin.conditional_access.simulate.user_id')}
						value={userId}
						placeholder="71"
						inputmode="numeric"
						error={userError}
						oninput={(e) => {
							userId = (e.target as HTMLInputElement).value;
							contextChanged();
						}}
					/>
					<Select
						label={t('admin.conditional_access.trace.condition.client_type')}
						options={clientTypeOptions}
						value={clientType}
						onchange={(e) => {
							clientType = (e.target as HTMLSelectElement).value;
							contextChanged();
						}}
					/>
					<Select
						label={t('admin.conditional_access.simulate.protocol')}
						options={protocolOptions}
						value={protocol}
						onchange={(e) => {
							protocol = (e.target as HTMLSelectElement).value;
							contextChanged();
						}}
					/>
					<Input
						label={t('admin.conditional_access.trace.condition.country_in')}
						value={country}
						placeholder="US"
						oninput={(e) => {
							country = (e.target as HTMLInputElement).value;
							contextChanged();
						}}
					/>

					<!-- "More conditions" disclosure — §4 progressive disclosure -->
					<!-- ponytail: real <button aria-expanded> — not a Switch (§4 spec) -->
					<button
						class="sim-more-btn"
						type="button"
						aria-expanded={moreOpen}
						onclick={() => (moreOpen = !moreOpen)}
						data-testid="more-conditions-btn"
					>
						{t('admin.conditional_access.simulate.more_conditions')}
						<span class="sim-more-caret" aria-hidden="true">{moreOpen ? '▲' : '▼'}</span>
					</button>

					{#if moreOpen}
						<div class="sim-secondary" data-testid="secondary-fields">
							<Input
								label={t('admin.conditional_access.trace.condition.ip_in')}
								value={ip}
								mono={true}
								placeholder="203.0.113.7"
								oninput={(e) => {
									ip = (e.target as HTMLInputElement).value;
									contextChanged();
								}}
							/>
							<Input
								label={t('admin.conditional_access.simulate.user_agent')}
								value={userAgent}
								placeholder="Mozilla/5.0 …"
								oninput={(e) => {
									userAgent = (e.target as HTMLInputElement).value;
									contextChanged();
								}}
							/>
							<Select
								label={t('admin.conditional_access.simulate.auth_method')}
								options={authMethodOptions}
								value={authMethod}
								onchange={(e) => {
									authMethod = (e.target as HTMLSelectElement).value;
									contextChanged();
								}}
							/>
						</div>
					{/if}

					<Button
						variant="primary"
						disabled={phase === 'loading'}
						onclick={runSim}
						data-testid="run-btn"
					>
						{#if phase === 'loading'}
							<Spinner size={16} />
							{t('admin.conditional_access.simulate.running')}
						{:else}
							{t('admin.conditional_access.simulate.run')}
						{/if}
					</Button>
				</div>
				{/snippet}
			</Card>
		</section>

		<!-- RIGHT: results pane -->
		<!-- aria-live: polite — SR hears the announce text after each run. §(w) -->
		<section
			class="sim-results-pane"
			aria-label={t('admin.conditional_access.simulate.results_label')}
			aria-live="polite"
			data-testid="results-pane"
		>
			<!-- sr-only announce — visible in DOM but visually hidden until announced. -->
			<span class="sr-only" role="status" data-testid="result-announce">{announce}</span>

			{#if phase === 'idle'}
				<!-- EMPTY/FIRST-TIME — warmth + hint — §4 -->
				<EmptyState
					title={t('admin.conditional_access.simulate.empty')}
					watermark={true}
				/>

			{:else if phase === 'loading'}
				<!-- LOADING — skeleton trace rows — §4 -->
				<div data-testid="loading-state">
					<OutcomeLegend />
					<div class="sim-skel-rows" aria-busy="true">
						{#each [1, 2, 3, 4] as _, i (i)}
							<div class="sim-skel-row"></div>
						{/each}
					</div>
				</div>

			{:else if phase === 'error'}
				<!-- ERROR — inline alert + Retry — §4 -->
				<div role="alert" data-testid="error-state" class="sim-error">
					<span>{t('admin.conditional_access.simulate.load_error')}</span>
					{#if errMsg}<span class="sim-err-detail">{errMsg}</span>{/if}
					<Button variant="secondary" size="sm" onclick={retry}>{t('common.retry')}</Button>
				</div>

			{:else if phase === 'incomplete'}
				<!-- Missing or malformed result evidence — distinct from no-match and transport error. -->
				<div role="alert" data-testid="incomplete-state" class="sim-error">
					<span>{t('admin.conditional_access.simulate.incomplete')}</span>
					<Button variant="secondary" size="sm" onclick={retry}>{t('common.retry')}</Button>
				</div>

			{:else if phase === 'nomatch'}
				<!-- NO-MATCH — calm info panel, NOT an error — §4 -->
				<div data-testid="nomatch-state" class="sim-nomatch">
					<OutcomeLegend />
					<div class="sim-nomatch-banner" role="status">
						<span>{t('admin.conditional_access.simulate.nomatch')}</span>
					</div>
					{#if result?.trace.length}
						<!-- Full evaluated trace (every policy skipped) so admin sees it was genuinely evaluated -->
						<ol class="sim-trace" aria-label={t('admin.conditional_access.why.policy_trace')} data-testid="trace-list">
							{#each result.trace as row (row.policy_id)}
								<PolicyTraceRow {row} />
							{/each}
						</ol>
					{/if}
				</div>

			{:else if phase === 'report_only' && result?.reportOnly}
				<!-- REPORT-ONLY — no enforced policy, but evaluated has a would_* row.
				     Not a plain no-match and not an enforced hit. -->
				<div data-testid="report-only-state" class="sim-report-only">
					<OutcomeLegend />
					<div class="sim-report-only-banner" role="status">
						<span>{t('admin.conditional_access.simulate.report_only')}</span>
						<span class="sim-report-only-outcome" data-testid="report-only-outcome">
							<OutcomeChip outcome={result.reportOnly.outcome} size="sm" />
						</span>
						<span class="sim-report-only-name" data-testid="report-only-name">
							{result.reportOnly.policyName}
						</span>
					</div>
					{#if result.trace.length}
						<ol class="sim-trace" aria-label={t('admin.conditional_access.why.policy_trace')} data-testid="trace-list">
							{#each result.trace as row (row.policy_id)}
								<PolicyTraceRow {row} />
							{/each}
						</ol>
					{/if}
				</div>

			{:else if phase === 'result' && result}
				<!-- RESULT — legend + matched banner + trace + F1 ImpactCard — §4 -->
				<div data-testid="result-state">
					<OutcomeLegend />
					<!-- matched decision banner: decision verb, not a trace outcome -->
					<div class="sim-match-banner" data-testid="match-banner">
						<span data-testid="decision-badge" data-decision={result.decision}>
							<Badge variant={decisionTone(result.decision)} label={decisionText(result.decision)} />
						</span>
						<span class="sim-match-name">
							{result.matchedPolicyName ?? t('admin.conditional_access.trace.policy_fallback', { id: String(result.matchedPolicyId) })}
						</span>
						{#if !decisionKey(result.decision)}
							<span class="sim-unknown-decision" data-testid="unknown-decision">
								{t('admin.conditional_access.decision.unknown')}
							</span>
						{/if}
					</div>
					{#if !result.matchedPolicyFound}
						<p class="sim-missing-trace" data-testid="missing-policy-trace">
							{t('admin.conditional_access.simulate.missing_policy_trace')}
						</p>
					{/if}
					<!-- F1 ImpactCard for the matched policy — §brief "Consumes: ImpactCard (F1)" -->
					{#if result.matchedPolicyId !== null}
						<ImpactCard policyId={result.matchedPolicyId} fetchData />
					{/if}
					<!-- ordered trace -->
					{#if result.trace.length}
						<ol class="sim-trace" aria-label={t('admin.conditional_access.why.policy_trace')} data-testid="trace-list">
							{#each result.trace as row (row.policy_id)}
								<PolicyTraceRow
									{row}
									policyHref={row.policy_id ? `/admin/conditional-access#p${row.policy_id}` : undefined}
								/>
							{/each}
						</ol>
					{/if}
				</div>
			{/if}

			{#if lastSummary && (phase === 'result' || phase === 'nomatch' || phase === 'report_only' || phase === 'error' || phase === 'incomplete')}
				<!-- The exact request snapshot; edits clear the conclusion and this summary. -->
				<section class="sim-summary" data-testid="input-summary" aria-label={t('admin.conditional_access.simulate.inputs')}>
					<h2 class="sim-summary-title">{t('admin.conditional_access.simulate.inputs')}</h2>
					{#if lastSummary.from_signin !== undefined}
						<p class="sim-summary-seed" data-testid="summary-from-signin">
							{t('admin.conditional_access.simulate.seeded_title', { id: String(lastSummary.from_signin) })}
						</p>
					{/if}
					{#if summaryFields.length}
						<dl class="sim-summary-list">
							{#each summaryFields as field (field.label)}
								<div class="sim-summary-row">
									<dt>{field.label}</dt>
									<dd><bdi>{field.value}</bdi></dd>
								</div>
							{/each}
						</dl>
					{/if}
					{#if !summaryFields.length && lastSummary.from_signin === undefined}
						<p class="sim-summary-empty">{t('admin.conditional_access.simulate.no_inputs')}</p>
					{/if}
				</section>
			{/if}
		</section>
	</div>
</div>

<style>
	.sim-page {
		max-width: 1200px;
	}

	.sim-header {
		margin-bottom: 16px;
	}
	.sim-header h1 {
		margin: 0;
		font-size: clamp(18px, 14px + 1vw, 22px);
		font-weight: 600;
		color: var(--text-primary);
	}

	/* Two-pane CSS grid; stacks below 900px form-first (DOM order preserved) — §4 §(aa) */
	.sim-panes {
		display: grid;
		grid-template-columns: 340px 1fr;
		gap: 20px;
		align-items: start;
	}

	@media (max-width: 900px) {
		/* ponytail: single-column; DOM order is already form→results so tab order stays sane. */
		.sim-panes {
			grid-template-columns: 1fr;
		}
	}

	.sim-form-pane { min-width: 0; }
	.sim-results-pane { min-width: 0; }

	.sim-form {
		display: flex;
		flex-direction: column;
		gap: 10px;
	}

	.sim-form-group {
		display: flex;
		flex-direction: column;
		gap: 6px;
	}

	.sim-divider {
		border: none;
		border-top: 1px solid var(--border-subtle);
		margin: 4px 0;
	}

	/* More conditions button — real <button aria-expanded> per §4 */
	.sim-more-btn {
		display: flex;
		align-items: center;
		justify-content: space-between;
		width: 100%;
		padding: 7px 10px;
		background: var(--surface-sunken);
		border: 1px solid var(--border-subtle);
		border-radius: var(--radius-sm);
		font-size: var(--text-sm);
		color: var(--text-secondary);
		cursor: pointer;
		font-family: var(--font-sans);
		min-height: 32px;
	}
	.sim-more-btn:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}
	/* Touch target ≥44px — §(aa) */
	@media (pointer: coarse) {
		.sim-more-btn { min-height: 44px; }
	}

	.sim-more-caret {
		font-size: var(--text-2xs);
		color: var(--text-secondary);
	}

	.sim-secondary {
		display: flex;
		flex-direction: column;
		gap: 8px;
		padding: 8px 10px;
		background: var(--surface-sunken);
		border-radius: var(--radius-sm);
	}

	/* Seed status / loaded-field evidence */
	.sim-seed-status {
		margin: 0;
		font-size: var(--text-sm);
		color: var(--text-caption);
	}
	.sim-seed-note {
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
		padding: var(--space-2) var(--space-3);
		border: 1px solid var(--border-subtle);
		border-radius: var(--radius-sm);
		background: var(--surface-sunken);
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}
	.sim-seed-note--warn {
		background: var(--warning-bg);
		border-color: var(--warning-solid, var(--warning-bg));
		color: var(--warning-fg);
	}
	.sim-seed-note--error {
		background: var(--danger-bg);
		border-color: var(--danger-solid, var(--danger-bg));
		color: var(--danger-fg);
	}
	.sim-seed-title {
		margin: 0;
		font-weight: var(--weight-medium);
		color: var(--text-primary);
	}
	.sim-seed-fields {
		list-style: none;
		margin: 0;
		padding: 0;
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-1) var(--space-3);
	}
	.sim-seed-fields li {
		display: inline-flex;
		align-items: baseline;
		gap: var(--space-1);
		overflow-wrap: anywhere;
	}
	.sim-seed-label { color: var(--text-caption); }
	.sim-seed-missing {
		margin: 0;
		color: var(--text-caption);
	}

	/* Loading skeleton */
	.sim-skel-rows {
		display: flex;
		flex-direction: column;
		gap: 6px;
		margin-top: 12px;
	}
	.sim-skel-row {
		height: 36px;
		border-radius: var(--radius-sm);
		position: relative;
		overflow: hidden;
		background: var(--surface-sunken);
	}
	.sim-skel-row::after {
		content: '';
		position: absolute;
		inset: 0;
		background: linear-gradient(90deg, var(--gray-100) 25%, var(--gray-200) 50%, var(--gray-100) 75%);
		background-size: 400% 100%;
		animation: sim-shimmer var(--duration-slow) ease-in-out infinite;
	}

	@keyframes sim-shimmer {
		0% { background-position: 100% 50%; }
		100% { background-position: 0% 50%; }
	}

	/* Error state */
	.sim-error {
		display: flex;
		flex-direction: column;
		gap: 8px;
		padding: 12px 14px;
		border-radius: var(--radius-sm);
		background: var(--danger-bg);
		color: var(--danger-fg);
		font-size: var(--text-sm);
	}
	.sim-err-detail {
		font-size: var(--text-xs);
		opacity: 0.8;
	}

	/* No-match: calm info panel */
	.sim-nomatch-banner {
		padding: 12px 14px;
		border-radius: var(--radius-sm);
		background: var(--info-bg);
		color: var(--info-fg);
		font-size: var(--text-sm);
		margin: 12px 0;
		border: 1px solid var(--info-solid, var(--info-bg));
	}

	/* Match banner: big chip + policy name */
	.sim-match-banner {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 10px;
		margin: 12px 0;
		padding: 10px 14px;
		border-radius: var(--radius-sm);
		background: var(--surface-selected);
		border: 1px solid var(--border-subtle);
	}
	.sim-match-name {
		font-size: var(--text-md);
		font-weight: var(--weight-semibold);
		color: var(--text-primary);
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}
	.sim-unknown-decision {
		flex: 1 1 100%;
		font-size: var(--text-sm);
		color: var(--text-caption);
	}
	.sim-missing-trace {
		margin: 0 0 var(--space-2);
		font-size: var(--text-sm);
		color: var(--warning-fg);
	}

	/* Result evidence summary: the exact snapshot sent for this conclusion */
	.sim-summary {
		margin-top: var(--space-4);
		padding-top: var(--space-3);
		border-top: 1px solid var(--border-subtle);
	}
	.sim-summary-title {
		margin: 0 0 var(--space-2);
		font-size: var(--text-sm);
		font-weight: var(--weight-semibold);
		color: var(--text-primary);
	}
	.sim-summary-seed {
		margin: 0 0 var(--space-2);
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}
	.sim-summary-list {
		display: grid;
		gap: var(--space-1);
		margin: 0;
	}
	.sim-summary-row {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-1) var(--space-2);
		font-size: var(--text-sm);
	}
	.sim-summary-row dt { color: var(--text-caption); }
	.sim-summary-row dd {
		margin: 0;
		color: var(--text-primary);
		overflow-wrap: anywhere;
	}
	.sim-summary-empty {
		margin: 0;
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}

	/* Trace list */
	.sim-trace {
		list-style: none;
		margin: 0;
		padding: 0;
		display: flex;
		flex-direction: column;
		gap: 2px;
	}

	/* No-match trace wrapper */
	.sim-nomatch { display: flex; flex-direction: column; }

	/* Report-only would-hit: no enforced policy, but a would_* finding */
	.sim-report-only { display: flex; flex-direction: column; }
	.sim-report-only-banner {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
		margin: var(--space-3) 0;
		padding: var(--space-2) var(--space-3);
		border-radius: var(--radius-sm);
		background: var(--surface-sunken);
		border: 1px solid var(--warning-solid, var(--border-subtle));
		font-size: var(--text-sm);
		color: var(--text-primary);
	}
	.sim-report-only-name {
		font-weight: var(--weight-semibold);
		overflow-wrap: anywhere;
	}

	/* sr-only utility — NOT re-defined locally (global.css owns it; ponytail nit from review).
	   We use a local class only because global.css is in the app layout, not in this scope. */
	.sr-only {
		position: absolute;
		width: 1px; height: 1px;
		padding: 0; margin: -1px;
		overflow: hidden;
		clip-path: inset(50%);
		white-space: nowrap;
		border: 0;
	}

	@media (prefers-reduced-motion: reduce) {
		.sim-skel-row::after { animation: none; }
	}
</style>
