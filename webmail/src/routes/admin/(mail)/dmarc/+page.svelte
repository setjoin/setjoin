<svelte:options runes={true} />

<script lang="ts">
	import { onMount, onDestroy } from 'svelte';
	import { adminFetch } from '$lib/admin/client';
	import { parseError } from '$lib/errors';
	import { Card, Badge, Checkbox, Button } from '$lib/components/ui';
	import { t } from '$lib/i18n';

	interface DmarcDomain {
		domain: string;
		pass: number;
		fail: number;
		policy: string;
	}
	interface DmarcLive {
		pass: number;
		fail: number;
		none: number;
		temperror: number;
		byDomain: DmarcDomain[];
	}
	interface DmarcFailure {
		time: string;
		from: string;
		spf: string;
		dkim: string;
		dmarc: string;
		details: string;
	}
	interface DmarcTrendDay {
		date: string;
		pass: number;
		fail: number;
		none: number;
	}
	interface SectionState<T> {
		data: T | null;
		loading: boolean;
		error: string;
		lastSuccessAt: number | null;
	}
	type SectionKey = 'live' | 'failures' | 'trend';

	function emptySection<T>(): SectionState<T> {
		return { data: null, loading: true, error: '', lastSuccessAt: null };
	}

	// Each section owns its data, loading, error and last-success time. Nothing
	// renders zeroes or empty-state copy until that section's read has succeeded.
	let liveState = $state<SectionState<DmarcLive>>(emptySection());
	let failuresState = $state<SectionState<DmarcFailure[]>>(emptySection());
	let trendState = $state<SectionState<DmarcTrendDay[]>>(emptySection());
	let autoRefresh = $state(false);
	let timer: ReturnType<typeof setInterval> | null = null;

	// One monotonic sequence and one AbortController per section. A newer read
	// aborts the older one, and only the latest read may write section state.
	const requestSeq: Record<SectionKey, number> = { live: 0, failures: 0, trend: 0 };
	const controllers: Partial<Record<SectionKey, AbortController>> = {};
	const inFlight: Record<SectionKey, boolean> = { live: false, failures: false, trend: false };
	let disposed = false;

	onMount(() => {
		void loadAll();
	});

	onDestroy(() => {
		disposed = true;
		if (timer) {
			clearInterval(timer);
			timer = null;
		}
		for (const key of Object.keys(requestSeq) as SectionKey[]) requestSeq[key] += 1;
		for (const key of Object.keys(controllers) as SectionKey[]) {
			controllers[key]?.abort();
			delete controllers[key];
		}
		for (const key of Object.keys(inFlight) as SectionKey[]) inFlight[key] = false;
	});

	function toggle() {
		autoRefresh = !autoRefresh;
		if (autoRefresh) {
			timer = setInterval(() => {
				void loadAll(true);
			}, 30000);
		} else if (timer) {
			clearInterval(timer);
			timer = null;
		}
	}

	async function loadAll(poll = false) {
		await Promise.allSettled([loadLive(poll), loadFailures(poll), loadTrend(poll)]);
	}

	function isRecord(value: unknown): value is Record<string, unknown> {
		return typeof value === 'object' && value !== null && !Array.isArray(value);
	}
	function isCount(value: unknown): value is number {
		return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
	}
	function isString(value: unknown): value is string {
		return typeof value === 'string';
	}
	// dmarc.rs emits timestamps as UTC `YYYY-MM-DDTHH:MM:SSZ`
	// (`to_char(..., 'YYYY-MM-DD"T"HH24:MI:SS"Z"')`) and trend dates as
	// `YYYY-MM-DD`. Validate the exact shapes and real calendar dates so a
	// malformed payload cannot replace confirmed data or render `Invalid Date`.
	const ISO_DATE_RE = /^(\d{4})-(\d{2})-(\d{2})$/;
	const ISO_UTC_TIMESTAMP_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z$/;
	function daysInMonth(year: number, month: number): number {
		switch (month) {
			case 2:
				return (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0 ? 29 : 28;
			case 4:
			case 6:
			case 9:
			case 11:
				return 30;
			default:
				return 31;
		}
	}
	function isCalendarDate(year: number, month: number, day: number): boolean {
		if (year < 1 || month < 1 || month > 12 || day < 1) return false;
		return day <= daysInMonth(year, month);
	}
	function isTrendDate(value: unknown): value is string {
		if (typeof value !== 'string') return false;
		const match = ISO_DATE_RE.exec(value);
		if (!match) return false;
		return isCalendarDate(Number(match[1]), Number(match[2]), Number(match[3]));
	}
	function isTimestamp(value: unknown): value is string {
		if (typeof value !== 'string') return false;
		const match = ISO_UTC_TIMESTAMP_RE.exec(value);
		if (!match) return false;
		if (!isCalendarDate(Number(match[1]), Number(match[2]), Number(match[3]))) return false;
		return Number(match[4]) <= 23 && Number(match[5]) <= 59 && Number(match[6]) <= 59;
	}
	function malformedResponse(): Error {
		return new Error(t('admin.dmarc.invalid_response'));
	}

	function pickLive(body: unknown): DmarcLive {
		if (!isRecord(body)) throw malformedResponse();
		const { pass, fail, none, temperror, byDomain } = body;
		if (!isCount(pass) || !isCount(fail) || !isCount(none) || !isCount(temperror)) {
			throw malformedResponse();
		}
		if (byDomain !== null && !Array.isArray(byDomain)) throw malformedResponse();
		const domains: DmarcDomain[] = [];
		if (byDomain !== null) {
			for (const entry of byDomain) {
				if (!isRecord(entry)) throw malformedResponse();
				const { domain, pass: domainPass, fail: domainFail, policy } = entry;
				if (
					!isString(domain) ||
					!isCount(domainPass) ||
					!isCount(domainFail) ||
					!isString(policy)
				) {
					throw malformedResponse();
				}
				domains.push({
					domain,
					pass: domainPass,
					fail: domainFail,
					policy,
				});
			}
		}
		return { pass, fail, none, temperror, byDomain: domains };
	}
	function pickFailures(body: unknown): DmarcFailure[] {
		if (!isRecord(body)) throw malformedResponse();
		const { failures } = body;
		if (failures === null) return [];
		if (!Array.isArray(failures)) throw malformedResponse();
		const items: DmarcFailure[] = [];
		for (const entry of failures) {
			if (!isRecord(entry)) throw malformedResponse();
			const { time, from, spf, dkim, dmarc, details } = entry;
			if (
				!isTimestamp(time) ||
				!isString(from) ||
				!isString(spf) ||
				!isString(dkim) ||
				!isString(dmarc) ||
				!isString(details)
			) {
				throw malformedResponse();
			}
			items.push({ time, from, spf, dkim, dmarc, details });
		}
		return items;
	}
	function pickTrend(body: unknown): DmarcTrendDay[] {
		if (!isRecord(body)) throw malformedResponse();
		const { days } = body;
		if (days === null) return [];
		if (!Array.isArray(days)) throw malformedResponse();
		const items: DmarcTrendDay[] = [];
		for (const entry of days) {
			if (!isRecord(entry)) throw malformedResponse();
			const { date, pass, fail, none } = entry;
			if (!isTrendDate(date) || !isCount(pass) || !isCount(fail) || !isCount(none)) {
				throw malformedResponse();
			}
			items.push({ date, pass, fail, none });
		}
		return items;
	}

	async function loadSection<T>(
		key: SectionKey,
		state: SectionState<T>,
		path: string,
		pick: (body: unknown) => T,
		poll = false,
	): Promise<void> {
		// A background poll must not restart a slow read that is still in flight;
		// let it either complete or fail on its own instead of looping forever.
		if (poll && inFlight[key]) return;
		const seq = ++requestSeq[key];
		controllers[key]?.abort();
		const abort = new AbortController();
		controllers[key] = abort;
		inFlight[key] = true;
		state.loading = true;
		state.error = '';
		try {
			const res = await adminFetch(path, { signal: abort.signal });
			if (!res.ok) {
				throw new Error(`${t('errors.request_failed')}${res.status ? ` (${res.status})` : ''}`);
			}
			const body = await res.json();
			if (seq !== requestSeq[key] || disposed) return;
			state.data = pick(body);
			state.lastSuccessAt = Date.now();
		} catch (e) {
			if (seq !== requestSeq[key] || disposed || abort.signal.aborted) return;
			state.error = parseError(e).message || t('errors.generic');
		} finally {
			if (seq === requestSeq[key]) {
				inFlight[key] = false;
				if (!disposed) state.loading = false;
			}
		}
	}

	async function loadLive(poll = false) {
		await loadSection('live', liveState, '/admin/dmarc/live', pickLive, poll);
	}
	async function loadFailures(poll = false) {
		await loadSection('failures', failuresState, '/admin/dmarc/failures?limit=100', pickFailures, poll);
	}
	async function loadTrend(poll = false) {
		await loadSection('trend', trendState, '/admin/dmarc/trend', pickTrend, poll);
	}

	// Derived read views for the template. `stats`, `failures` and `trendRows`
	// are only rendered once their section has data; the zero fallback for
	// `stats` is never shown before a successful read.
	const stats = $derived(
		liveState.data ?? { pass: 0, fail: 0, none: 0, temperror: 0, byDomain: [] as DmarcDomain[] },
	);
	const failures = $derived(failuresState.data ?? []);
	const trendRows = $derived(trendState.data ?? []);

	function maxTrend() {
		let m = 1;
		for (const d of trendRows) m = Math.max(m, d.pass + d.fail + d.none);
		return m;
	}
	function policyVariant(p: string): 'success' | 'danger' | 'warning' | 'neutral' {
		switch (p) {
			case 'none':
				return 'neutral';
			case 'quarantine':
				return 'warning';
			case 'reject':
				return 'danger';
			default:
				return 'neutral';
		}
	}
	function formatTime(ts: number): string {
		return new Date(ts).toLocaleTimeString();
	}
	function lastSuccessLabel(ts: number | null): string {
		return ts === null ? '' : t('admin.dmarc.last_success', { time: formatTime(ts) });
	}
</script>

<div class="sj-page">
	<header class="sj-page-head">
		<div class="sj-page-head-left"><h1>DMARC monitor</h1><p>Live DMARC report aggregation and failure tracking.</p></div>
		<div class="sj-page-head-right">
			<Checkbox checked={autoRefresh} label="Auto-refresh" onchange={toggle} />
		</div>
	</header>

	<section class="sj-section" data-section="live" aria-busy={liveState.loading}>
		{#if liveState.error}
			<div class="alert alert-danger sj-section-error" role="alert">
				<span>{t('admin.dmarc.load_failed', { section: t('admin.dmarc.section.live') })}: {liveState.error}</span>
				<Button
					variant="secondary"
					size="sm"
					onclick={() => void loadLive()}
					aria-label={`${t('common.retry')} ${t('admin.dmarc.section.live')}`}
				>{t('common.retry')}</Button>
			</div>
		{/if}
		{#if liveState.data === null}
			{#if liveState.loading}
				<p class="sj-section-loading" role="status">
					{t('admin.dmarc.loading', { section: t('admin.dmarc.section.live') })}
				</p>
			{/if}
		{:else}
			<div class="sj-stat-grid">
				<div class="sj-stat-card sj-stat--pass"><span class="sj-stat-count">{stats.pass}</span><span class="sj-stat-label">Pass</span></div>
				<div class="sj-stat-card sj-stat--fail"><span class="sj-stat-count">{stats.fail}</span><span class="sj-stat-label">Fail</span></div>
				<div class="sj-stat-card sj-stat--none"><span class="sj-stat-count">{stats.none}</span><span class="sj-stat-label">None</span></div>
				<div class="sj-stat-card sj-stat--temperror"><span class="sj-stat-count">{stats.temperror}</span><span class="sj-stat-label">TempError</span></div>
			</div>

			<Card title="Domains">
				{#snippet children()}
					<!-- Keep the domains table keyboard-scrollable on narrow screens. -->
					<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
					<div class="table-scroll" role="region" tabindex="0" aria-label={t('admin.dmarc.section.live')}>
						<table class="sj-table">
							<thead><tr><th>Domain</th><th>Pass</th><th>Fail</th><th>Policy</th></tr></thead>
							<tbody>
								{#if stats.byDomain.length === 0}<tr><td colspan="4">No data today</td></tr>
								{:else}{#each stats.byDomain as d}<tr><td>{d.domain}</td><td>{d.pass}</td><td>{d.fail}</td><td><Badge variant={policyVariant(d.policy)} label={d.policy || '—'} /></td></tr>{/each}{/if}
							</tbody>
						</table>
					</div>
				{/snippet}
			</Card>

			{#if liveState.lastSuccessAt !== null}
				<p class="sj-section-meta">
					<span>{lastSuccessLabel(liveState.lastSuccessAt)}</span>
					{#if liveState.loading}
						<span role="status">{t('admin.dmarc.refreshing', { section: t('admin.dmarc.section.live') })}</span>
					{/if}
				</p>
			{/if}
		{/if}
	</section>

	<div class="sj-section-wrap">
		<Card title="30-day trend">
			{#snippet children()}
				<div class="sj-section" data-section="trend" aria-busy={trendState.loading}>
					{#if trendState.error}
						<div class="alert alert-danger sj-section-error" role="alert">
							<span>{t('admin.dmarc.load_failed', { section: t('admin.dmarc.section.trend') })}: {trendState.error}</span>
							<Button
								variant="secondary"
								size="sm"
								onclick={() => void loadTrend()}
								aria-label={`${t('common.retry')} ${t('admin.dmarc.section.trend')}`}
							>{t('common.retry')}</Button>
						</div>
					{/if}
					{#if trendState.data === null}
						{#if trendState.loading}
							<p class="sj-section-loading" role="status">
								{t('admin.dmarc.loading', { section: t('admin.dmarc.section.trend') })}
							</p>
						{/if}
					{:else}
						{#if trendRows.length > 0}
							<div class="sj-trend-chart">
								{#each trendRows as d, dayIndex (d.date + ':' + dayIndex)}
									<div class="sj-bar-group" title={d.date + ': Pass ' + d.pass + ', Fail ' + d.fail + ', None ' + d.none}>
										{#if d.pass > 0}<div class="sj-bar sj-bar--pass" style="height: {d.pass / maxTrend() * 80}px"></div>{/if}
										{#if d.fail > 0}<div class="sj-bar sj-bar--fail" style="height: {d.fail / maxTrend() * 80}px"></div>{/if}
										{#if d.none > 0}<div class="sj-bar sj-bar--none" style="height: {d.none / maxTrend() * 80}px"></div>{/if}
									</div>
								{/each}
							</div>
							<ul class="sj-trend-legend">
								<li><span class="sj-dot sj-dot--pass" aria-hidden="true"></span>{t('admin.dmarc.trend.pass')}</li>
								<li><span class="sj-dot sj-dot--fail" aria-hidden="true"></span>{t('admin.dmarc.trend.fail')}</li>
								<li><span class="sj-dot sj-dot--none" aria-hidden="true"></span>{t('admin.dmarc.trend.none')}</li>
							</ul>
							<!-- Expose the full trend table to keyboard scrolling. -->
							<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
							<div class="sj-trend-data" role="region" tabindex="0" aria-label={t('admin.dmarc.trend.regionLabel')}>
								<table class="sj-table" aria-label={t('admin.dmarc.trend.tableLabel')}>
									<thead><tr><th scope="col">{t('admin.dmarc.trend.date')}</th><th scope="col">{t('admin.dmarc.trend.pass')}</th><th scope="col">{t('admin.dmarc.trend.fail')}</th><th scope="col">{t('admin.dmarc.trend.none')}</th></tr></thead>
									<tbody>
										{#each trendRows as d, dayIndex (d.date + ':' + dayIndex)}
											<tr><td>{d.date}</td><td>{d.pass}</td><td>{d.fail}</td><td>{d.none}</td></tr>
										{/each}
									</tbody>
								</table>
							</div>
						{:else}<p class="sj-hint">No trend data available</p>{/if}
						{#if trendState.lastSuccessAt !== null}
							<p class="sj-section-meta">
								<span>{lastSuccessLabel(trendState.lastSuccessAt)}</span>
								{#if trendState.loading}
									<span role="status">{t('admin.dmarc.refreshing', { section: t('admin.dmarc.section.trend') })}</span>
								{/if}
							</p>
						{/if}
					{/if}
				</div>
			{/snippet}
		</Card>
	</div>

	<div class="sj-section-wrap">
		<Card title="Recent failures">
			{#snippet children()}
				<div class="sj-section" data-section="failures" aria-busy={failuresState.loading}>
					{#if failuresState.error}
						<div class="alert alert-danger sj-section-error" role="alert">
							<span>{t('admin.dmarc.load_failed', { section: t('admin.dmarc.section.failures') })}: {failuresState.error}</span>
							<Button
								variant="secondary"
								size="sm"
								onclick={() => void loadFailures()}
								aria-label={`${t('common.retry')} ${t('admin.dmarc.section.failures')}`}
							>{t('common.retry')}</Button>
						</div>
					{/if}
					{#if failuresState.data === null}
						{#if failuresState.loading}
							<p class="sj-section-loading" role="status">
								{t('admin.dmarc.loading', { section: t('admin.dmarc.section.failures') })}
							</p>
						{/if}
					{:else}
						<!-- Keep the failures table keyboard-scrollable on narrow screens. -->
						<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
						<div class="table-scroll" role="region" tabindex="0" aria-label={t('admin.dmarc.section.failures')}>
							<table class="sj-table">
								<thead><tr><th>Time</th><th>From</th><th>SPF</th><th>DKIM</th><th>DMARC</th></tr></thead>
								<tbody>
									{#if failures.length === 0}<tr><td colspan="5">No recent failures</td></tr>
									{:else}{#each failures as f}<tr><td>{new Date(f.time).toLocaleTimeString()}</td><td>{f.from}</td><td>{f.spf}</td><td>{f.dkim}</td><td>{f.dmarc}</td></tr>{/each}{/if}
								</tbody>
							</table>
						</div>
						{#if failuresState.lastSuccessAt !== null}
							<p class="sj-section-meta">
								<span>{lastSuccessLabel(failuresState.lastSuccessAt)}</span>
								{#if failuresState.loading}
									<span role="status">{t('admin.dmarc.refreshing', { section: t('admin.dmarc.section.failures') })}</span>
								{/if}
							</p>
						{/if}
					{/if}
				</div>
			{/snippet}
		</Card>
	</div>
</div>

<style>
	.sj-page { max-width: 980px; }
	.sj-page-head { display: flex; align-items: flex-start; gap: 12px; margin-bottom: 16px; flex-wrap: wrap; }
	.sj-page-head-left { flex: 1 1 260px; min-width: 0; }
	.sj-page-head-left h1 { margin: 0; font-size: clamp(20px, 16px + 1.2vw, 24px); font-weight: 600; letter-spacing: var(--tracking-display); color: var(--text-primary); }
	.sj-page-head-left p { margin: 4px 0 0; font-size: var(--text-sm); color: var(--text-secondary); }
	.sj-page-head-right { display: flex; gap: 8px; align-items: center; }
	.sj-stat-grid { display: flex; gap: 12px; margin-bottom: 16px; flex-wrap: wrap; }
	.sj-stat-card { flex: 1; min-width: 120px; padding: 16px; border-radius: var(--radius-md); text-align: center; border: 1px solid var(--border-default); }
	.sj-stat-count { display: block; font-size: var(--text-2xl); font-weight: 700; }
	.sj-stat-label { font-size: var(--text-xs); text-transform: uppercase; letter-spacing: var(--tracking-caps); color: var(--text-secondary); }
	.sj-stat--pass { background: var(--success-bg); color: var(--success-fg); border-color: var(--success-fg); }
	.sj-stat--fail { background: var(--danger-bg); color: var(--danger-fg); border-color: var(--danger-fg); }
	.sj-stat--none { background: var(--surface-sunken); color: var(--text-secondary); }
	.sj-stat--temperror { background: var(--warning-bg); color: var(--warning-fg); border-color: var(--warning-fg); }
	.table-scroll { overflow-x: auto; }
	.table-scroll:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }

	@media (forced-colors: active) {
		.table-scroll:focus-visible { outline-color: Highlight; }
	}
	.sj-table { width: 100%; border-collapse: collapse; }
	.sj-table th { text-align: left; padding: 8px 12px; font-size: var(--text-2xs); letter-spacing: var(--tracking-caps); text-transform: uppercase; color: var(--text-caption); font-weight: 600; border-bottom: 1px solid var(--border-default); }
	.sj-table td { padding: 8px 12px; font-size: var(--text-sm); border-bottom: 1px solid var(--border-subtle); }
	.sj-hint { font-size: var(--text-sm); color: var(--text-secondary); }
	.sj-trend-chart { display: flex; align-items: flex-end; gap: 2px; height: 100px; padding: 8px; background: var(--surface-sunken); border-radius: var(--radius-sm); }
	.sj-trend-data { margin-top: var(--space-3); overflow-x: auto; }
	.sj-trend-data:focus-visible { outline: none; box-shadow: var(--focus-ring); border-radius: var(--radius-sm); }
	.sj-bar-group { flex: 1; display: flex; flex-direction: column; justify-content: flex-end; gap: 1px; }
	.sj-bar { width: 100%; min-height: 1px; border-radius: 1px; }
	.sj-bar--pass { background: var(--success-solid); }
	.sj-bar--fail { background: var(--danger-solid); }
	.sj-bar--none { background: var(--gray-400); }
	.sj-section-wrap { margin-top: var(--space-3); }
	.sj-section-error { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: var(--space-2); margin-bottom: var(--space-3); }
	.sj-section-loading { margin: 0; padding: var(--space-4) 0; font-size: var(--text-sm); color: var(--text-secondary); }
	.sj-section-meta { display: flex; flex-wrap: wrap; gap: var(--space-2); margin: var(--space-2) 0 0; font-size: var(--text-xs); color: var(--text-secondary); }
	.sj-trend-legend { display: flex; flex-wrap: wrap; gap: var(--space-3); margin: var(--space-2) 0 0; padding: 0; list-style: none; font-size: var(--text-sm); color: var(--text-secondary); }
	.sj-trend-legend li { display: flex; align-items: center; gap: var(--space-1); }
	.sj-dot { display: inline-block; width: var(--badge-dot-size); height: var(--badge-dot-size); border-radius: var(--radius-full); }
	.sj-dot--pass { background: var(--success-solid); }
	.sj-dot--fail { background: var(--danger-solid); }
	.sj-dot--none { background: var(--text-disabled); }

	@media (forced-colors: active) {
		.sj-trend-data:focus-visible { outline: 2px solid Highlight; outline-offset: 2px; box-shadow: none; }
	}

	@media (forced-colors: active) {
		.sj-bar, .sj-dot { forced-color-adjust: none; border: 1px solid CanvasText; }
		.sj-bar--pass, .sj-dot--pass { background: repeating-linear-gradient(45deg, CanvasText 0 2px, Canvas 2px 4px); }
		.sj-bar--fail, .sj-dot--fail { background: repeating-linear-gradient(135deg, CanvasText 0 2px, Canvas 2px 4px); }
		.sj-bar--none, .sj-dot--none { background: CanvasText; }
	}
</style>
