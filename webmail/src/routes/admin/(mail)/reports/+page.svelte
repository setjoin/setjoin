<svelte:options runes={true} />

<script lang="ts">
	import { onDestroy, onMount } from 'svelte';
	import { t } from '$lib/i18n';
	import { adminReportsSummary, type MailFlowSummary } from '$lib/admin/client';
	import { parseError } from '$lib/errors';
	import { Button } from '$lib/components/ui';
	import Icon from '$lib/components/Icon.svelte';

	let data = $state<MailFlowSummary | null>(null);
	// Days requested for the report currently held in `data`; used only as a
	// fallback when the server response has no usable `period`.
	let dataDays = $state<number | null>(null);
	let loading = $state(true);
	let error = $state('');
	let failedDays = $state<number | null>(null);
	let lastSuccessAt = $state<number | null>(null);
	let days = $state(7);

	// Every load gets a sequence number and its own AbortController. Only the
	// latest request may commit data, error or loading; a superseded response
	// (or one aborted on unmount) is ignored even if its transport ignores the
	// abort signal.
	let requestSeq = 0;
	let controller: AbortController | null = null;
	let disposed = false;

	// The range shown always comes from the response that supplied `data`.
	// `data.period` is authoritative (the server echoes the actual period);
	// fall back to the days captured for that successful request.
	const shownDays = $derived.by(() => {
		const numeric = String(data?.period ?? '').trim().match(/^\d+/);
		if (numeric) return numeric[0];
		return dataDays !== null ? String(dataDays) : String(days);
	});
	const rangeLabel = $derived(t('admin.mail_report.range', { days: shownDays }));
	const loadingLabel = $derived(t('admin.mail_report.loading', { days: String(days) }));
	const failedRangeLabel = $derived(
		t('admin.mail_report.load_failed', { days: String(failedDays ?? days) }),
	);
	// Old data is retained only while clearly marked as the previous successful
	// report; it is never presented as the range that just failed.
	const stale = $derived(error !== '' && lastSuccessAt !== null);

	function formatTime(ts: number): string {
		return new Date(ts).toLocaleTimeString();
	}

	async function load(target: number = days) {
		const seq = ++requestSeq;
		controller?.abort();
		const abort = new AbortController();
		controller = abort;
		loading = true;
		error = '';
		failedDays = null;
		try {
			const result = await adminReportsSummary(target, abort.signal);
			if (seq !== requestSeq || disposed) return;
			data = result ?? null;
			dataDays = target;
			lastSuccessAt = Date.now();
		} catch (e) {
			if (seq !== requestSeq || disposed || abort.signal.aborted) return;
			error = parseError(e).message || t('errors.generic');
			failedDays = target;
		} finally {
			if (seq === requestSeq && !disposed) loading = false;
		}
	}

	onMount(() => {
		void load();
	});

	onDestroy(() => {
		disposed = true;
		requestSeq += 1;
		controller?.abort();
		controller = null;
	});

	function maxVal(arr: Array<{ sent?: number; received?: number; bounced?: number; spam?: number }>): number {
		let m = 1;
		for (const d of arr) {
			m = Math.max(m, (d.sent || 0) + (d.received || 0) + (d.bounced || 0) + (d.spam || 0));
		}
		return m;
	}

	const dailyMax = $derived(data ? maxVal(data.daily) : 1);
</script>

<header class="page-header">
	<h1>Mail Flow Reports</h1>
	<label class="sj-filter-field" for="reports-report-period">
		<span>{t('admin.filter.report_period')}</span>
		<select id="reports-report-period" class="input" style="width:auto" bind:value={days} onchange={() => load()}>
			<option value={7}>Last 7 days</option>
			<option value={14}>Last 14 days</option>
			<option value={30}>Last 30 days</option>
		</select>
	</label>
</header>

{#if error}
	<div class="alert alert-danger report-error" role="alert">
		<span>{failedRangeLabel}: {error}</span>
		<Button variant="secondary" size="sm" onclick={() => load()} disabled={loading}>{t('common.retry')}</Button>
	</div>
{/if}

{#if lastSuccessAt !== null}
	<p class="report-meta" data-testid="report-range" data-range={shownDays}>
		<span class="report-range-label">{rangeLabel}</span>
		<span>· {t('admin.mail_report.last_success', { time: formatTime(lastSuccessAt) })}</span>
		{#if stale}<span>· {t('admin.mail_report.stale')}</span>{/if}
	</p>
{/if}

{#if loading && data}
	<p class="report-loading" role="status">{loadingLabel}</p>
{/if}

{#if loading && !data}
	<div class="empty-state">
		<div role="status">{loadingLabel}</div>
	</div>
{:else if data}
	<div class="stat-grid">
		<div class="stat-card">
			<div class="stat-label">Sent</div>
			<div class="stat-value">{data.totalSent.toLocaleString()}</div>
		</div>
		<div class="stat-card">
			<div class="stat-label">Received</div>
			<div class="stat-value">{data.totalReceived.toLocaleString()}</div>
		</div>
		<div class="stat-card">
			<div class="stat-label">Bounced</div>
			<div class="stat-value danger">{data.totalBounced.toLocaleString()}</div>
		</div>
		<div class="stat-card">
			<div class="stat-label">Spam Filtered</div>
			<div class="stat-value warning">{data.spamCount.toLocaleString()}</div>
		</div>
	</div>

	<div class="card report-card" data-section="daily-volume">
		<div class="card-header">
			Daily Volume <span class="range-label">{rangeLabel}</span>
		</div>
		<div class="card-body">
			{#if data.daily.length > 0}
				<div
					class="chart"
					aria-hidden="true"
				>
					{#each data.daily as d, dayIndex (d.date + ':' + dayIndex)}
						<div
							class="bar-group"
							title={d.date}
						>
							<div class="bars">
								<div
									class="bar received"
									class:bar--zero={d.received === 0}
									style="height: {(d.received / dailyMax * 100)}%"
								></div>
								<div
									class="bar sent"
									class:bar--zero={d.sent === 0}
									style="height: {(d.sent / dailyMax * 100)}%"
								></div>
								<div
									class="bar bounced"
									class:bar--zero={d.bounced === 0}
									style="height: {(d.bounced / dailyMax * 100)}%"
								></div>
							</div>
							<div class="chart-label">{d.date.slice(5)}</div>
						</div>
					{/each}
				</div>
				<ul class="legend">
					<li><span class="dot received" aria-hidden="true"></span>{t('admin.mail_report.received')}</li>
					<li><span class="dot sent" aria-hidden="true"></span>{t('admin.mail_report.sent')}</li>
					<li><span class="dot bounced" aria-hidden="true"></span>{t('admin.mail_report.bounced')}</li>
				</ul>
				<!-- Keep the table keyboard-scrollable in narrow windows. -->
				<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
				<div
					class="daily-breakdown"
					role="region"
					tabindex="0"
					aria-label={`${t('admin.mail_report.period_totals')} — ${rangeLabel}`}
				>
					<table class="data-table" aria-label={`${t('admin.mail_report.daily')} — ${rangeLabel}`}>
						<thead>
							<tr>
								<th scope="col">{t('admin.mail_report.date')}</th>
								<th scope="col">{t('admin.mail_report.received')}</th>
								<th scope="col">{t('admin.mail_report.sent')}</th>
								<th scope="col">{t('admin.mail_report.bounced')}</th>
								<th scope="col">{t('admin.mail_report.spam')}</th>
							</tr>
						</thead>
						<tbody>
							{#each data.daily as d, dayIndex (d.date + ':' + dayIndex)}
								<tr>
									<td>{d.date}</td>
									<td>{d.received}</td>
									<td>{d.sent}</td>
									<td>{d.bounced}</td>
									<td>{d.spam}</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{:else}
				<p class="report-hint">{t('admin.mail_report.no_daily')}</p>
			{/if}
		</div>
	</div>

	<div class="report-leaders">
		{#if data.topSenders.length > 0}
			<div class="card" data-section="top-senders">
				<div class="card-header">
					Top Senders <span class="range-label">{rangeLabel}</span>
				</div>
				<div class="card-body" style="padding:0">
					<table class="data-table" aria-label={`Top Senders — ${rangeLabel}`}>
						<thead><tr><th>Email</th><th>Count</th></tr></thead>
						<tbody>
							{#each data.topSenders as s}
								<tr><td>{s.email}</td><td>{s.count}</td></tr>
							{/each}
						</tbody>
					</table>
				</div>
			</div>
		{/if}
		{#if data.topRecipients.length > 0}
			<div class="card" data-section="top-recipients">
				<div class="card-header">
					Top Recipients <span class="range-label">{rangeLabel}</span>
				</div>
				<div class="card-body" style="padding:0">
					<table class="data-table" aria-label={`Top Recipients — ${rangeLabel}`}>
						<thead><tr><th>Email</th><th>Count</th></tr></thead>
						<tbody>
							{#each data.topRecipients as s}
								<tr><td>{s.email}</td><td>{s.count}</td></tr>
							{/each}
						</tbody>
					</table>
				</div>
			</div>
		{/if}
		{#if data.ruleTriggers.length > 0}
			<div class="card" data-section="rule-triggers">
				<div class="card-header">
					Rule Triggers <span class="range-label">{rangeLabel}</span>
				</div>
				<div class="card-body" style="padding:0">
					<table class="data-table" aria-label={`Rule Triggers — ${rangeLabel}`}>
						<thead><tr><th>Rule</th><th>Count</th></tr></thead>
						<tbody>
							{#each data.ruleTriggers as s}
								<tr><td>{s.ruleName}</td><td>{s.count}</td></tr>
							{/each}
						</tbody>
					</table>
				</div>
			</div>
		{/if}
	</div>
{:else if lastSuccessAt !== null && !error}
	<div class="empty-state">
		<div class="empty-state-icon"><Icon name="TrendingUp" size={40} /></div>
		<div>No data yet.</div>
	</div>
{/if}

<style>
	.report-error {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
		margin-bottom: var(--space-3);
	}
	.report-meta {
		display: flex;
		flex-wrap: wrap;
		align-items: baseline;
		gap: var(--space-2);
		margin: 0 0 var(--space-3);
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}
	.report-range-label {
		font-weight: var(--weight-semibold);
		color: var(--text-primary);
	}
	.report-loading {
		margin: 0 0 var(--space-3);
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}
	.report-card {
		margin-top: var(--space-4);
		margin-bottom: var(--space-4);
	}
	.report-leaders {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
		gap: var(--space-4);
	}
	.report-hint {
		margin: 0;
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}
	.range-label {
		margin-left: var(--space-2);
		font-size: var(--text-sm);
		font-weight: var(--weight-regular);
		color: var(--text-secondary);
	}
	.chart {
		display: flex;
		align-items: flex-end;
		gap: var(--space-2);
		padding: var(--space-3);
		background: var(--surface-sunken);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		overflow-x: auto;
	}
	.bar-group {
		flex: 1 0 var(--space-10);
		min-width: var(--space-10);
		display: flex;
		flex-direction: column;
		align-items: center;
		gap: var(--space-1);
	}
	.bars {
		display: flex;
		align-items: flex-end;
		justify-content: center;
		gap: var(--space-0-5);
		width: 100%;
		height: calc(var(--space-16) * 2);
	}
	.bar {
		flex: 1 1 0;
		min-width: 0;
		min-height: 1px;
		max-width: var(--space-6);
		border-radius: var(--radius-xs) var(--radius-xs) 0 0;
	}
	.bar.received {
		background: var(--success-solid);
	}
	.bar.sent {
		background: var(--info-solid);
	}
	.bar.bounced {
		background: var(--danger-solid);
	}
	.bar--zero {
		min-height: 0;
		opacity: 0;
	}
	.chart-label {
		font-size: var(--text-2xs);
		color: var(--text-caption);
		white-space: nowrap;
	}
	.legend {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2) var(--space-4);
		margin: var(--space-3) 0 0;
		padding: 0;
		list-style: none;
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}
	.legend li {
		display: flex;
		align-items: center;
		gap: var(--space-1);
	}
	.dot {
		display: inline-block;
		flex: none;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		background: var(--text-disabled);
	}
	.dot.received {
		background: var(--success-solid);
	}
	.dot.sent {
		background: var(--info-solid);
	}
	.dot.bounced {
		background: var(--danger-solid);
	}
	.daily-breakdown {
		margin-top: var(--space-3);
		overflow-x: auto;
	}
	.daily-breakdown:focus-visible {
		outline: 2px solid var(--link);
		outline-offset: 2px;
	}

	@media (forced-colors: active) {
		.daily-breakdown:focus-visible { outline-color: Highlight; }
		.chart { border-color: ButtonBorder; }
		.bar, .dot { forced-color-adjust: none; border: 1px solid CanvasText; }
		.bar.received, .dot.received {
			background: repeating-linear-gradient(45deg, CanvasText 0 2px, Canvas 2px 4px);
		}
		.bar.sent, .dot.sent { background: CanvasText; }
		.bar.bounced, .dot.bounced {
			background: repeating-linear-gradient(135deg, CanvasText 0 2px, Canvas 2px 4px);
		}
	}
</style>
