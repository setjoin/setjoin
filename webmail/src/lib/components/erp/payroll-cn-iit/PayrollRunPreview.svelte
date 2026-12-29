<svelte:options runes={true} />

<script lang="ts">
	import { Card, Select } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import { validatePayrollRun, type CompanyScope, type PayrollRun } from './payroll';

	let { enabled = false, scope = null, run = null }: {
		enabled?: boolean;
		scope?: CompanyScope | null;
		run?: PayrollRun | null;
	} = $props();

	const text = $derived(copy[$locale]);
	const result = $derived(enabled === true ? validatePayrollRun(scope, run) : null);
	const view = $derived(result?.status === 'valid' ? result : null);
	const options = $derived(view?.payslips.map(slip => slip.employeeId) ?? []);
	let selected = $state('');
	let prevKey: string | null = null;
	$effect.pre(() => {
		const key = view && scope ? JSON.stringify([
			scope.tenantId, scope.companyId, scope.identityId, scope.authGeneration,
			scope.capabilityGeneration, view.period, options
		]) : null;
		if (key === prevKey) return;
		prevKey = key;
		selected = options[0] ?? '';
	});
	const employee = $derived(view?.payslips.find(slip => slip.employeeId === selected) ?? view?.payslips[0]);
	const payFields = [
		'grossFen', 'employeeInsuranceFen', 'employeeHousingFen', 'iitFen', 'netFen',
		'employerInsuranceFen', 'employerHousingFen'
	] as const;
	const formats = $derived.by(() => {
		void $locale;
		const currency = new Intl.NumberFormat(localeCode(), { style: 'currency', currency: 'CNY' });
		return {
			month: new Intl.DateTimeFormat(localeCode(), {
				timeZone: 'UTC', year: 'numeric', month: 'long'
			}).format,
			number: new Intl.NumberFormat(localeCode()).format,
			percent: new Intl.NumberFormat(localeCode(), { style: 'percent' }).format,
			money(fen: bigint) {
				// Keep both the integer part and the last two digits exact above 2^53.
				const digits = (fen % 100n).toString().padStart(2, '0');
				return currency.formatToParts(fen / 100n)
					.map(part => part.type === 'fraction' ? digits : part.value).join('');
			}
		};
	});
</script>

{#if result}
	<section lang={$locale} aria-label={text.title}>
		<Card title={text.title}>
			<div class="preview">
				<p role="status" aria-live="polite" aria-atomic="true" class:valid={view !== null}>
					{#if 'line' in result}{text.line} {formats.number(result.line)} · {/if}
					{text[result.status]}
					{#if employee}
						<bdi>{employee.employeeId}</bdi> · {text.netFen} {formats.money(employee.netFen)}
					{/if}
				</p>
				{#if view && employee}
					<h3>
						<time datetime={view.period}>{formats.month(Date.parse(view.period + '-01T00:00:00Z'))}</time>
						· {text.employees} {formats.number(options.length)}
					</h3>
					{#if options.length > 1}
						<dl class="summary">
							{#each payFields as field (field)}
								<div><dt>{text[field]}</dt><dd>{formats.money(view.totals[field])}</dd></div>
							{/each}
						</dl>
						<Select label={text.employee} {options} bind:value={selected} />
					{/if}
					<div class="breakdown">
						<div>
							<h3>{text.employee} <bdi>{employee.employeeId}</bdi></h3>
							<dl>
								{#each payFields as field (field)}
									<div class:net={field === 'netFen'}>
										<dt>{text[field]}</dt><dd>{formats.money(employee[field])}</dd>
									</div>
								{/each}
							</dl>
						</div>
						<div>
							<h3>{text.cumulative}</h3>
							<dl>
								<div><dt>{text.allowanceFen}</dt><dd>{formats.money(employee.allowanceFen)}</dd></div>
								<div><dt>{text.taxableFen}</dt><dd>{formats.money(employee.taxableFen)}</dd></div>
								<div><dt>{text.rate}</dt><dd>{formats.percent(Number(employee.ratePercent) / 100)}</dd></div>
								<div><dt>{text.quickDeductionFen}</dt><dd>{formats.money(employee.quickDeductionFen)}</dd></div>
								<div><dt>{text.cumulativeIitFen}</dt><dd>{formats.money(employee.cumulativeIitFen)}</dd></div>
								<div><dt>{text.previouslyWithheldFen}</dt><dd>{formats.money(employee.previouslyWithheldFen)}</dd></div>
							</dl>
						</div>
					</div>
					<p class="note">{text.note}</p>
				{/if}
			</div>
		</Card>
	</section>
{/if}

<style>
	section {
		min-width: 0;
		font-size: var(--text-sm);
		font-variant-numeric: tabular-nums;
		color: var(--text-primary);
		overflow-wrap: anywhere;
	}
	.preview {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
	}
	h3, p, dl, dd { margin: 0; }
	h3, .net { font-weight: var(--weight-semibold); }
	h3 { font-size: var(--text-md); }
	[role='status'] {
		padding: var(--space-2) var(--space-3);
		border-radius: var(--radius-sm);
		background: var(--warning-bg);
	}
	.valid { background: var(--success-bg); }
	[role='status']::before {
		content: '';
		display: inline-block;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		margin-inline-end: var(--space-2);
		vertical-align: middle;
		border-radius: var(--radius-full);
		background: var(--warning-solid);
	}
	.valid::before { background: var(--success-solid); }
	.summary, .breakdown {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-3) var(--space-6);
	}
	.breakdown > div {
		flex: 1 1 var(--drawer-width-compact);
		min-width: 0;
	}
	.breakdown dl > div {
		display: flex;
		flex-wrap: wrap;
		justify-content: space-between;
		gap: var(--space-1) var(--space-3);
		padding-block: var(--space-1);
	}
	.net { border-block: 1px solid var(--border-default); }
	dt, .note { color: var(--text-secondary); }
	.summary dd { font-weight: var(--weight-semibold); }

	@media (forced-colors: active) {
		[role='status'] { border: 1px solid ButtonBorder; }
		.net { border-color: ButtonBorder; }
		dt, .note { color: CanvasText; }
	}
</style>
