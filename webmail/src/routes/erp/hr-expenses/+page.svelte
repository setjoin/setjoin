<svelte:options runes={true} />

<script lang="ts">
	import { SvelteMap } from 'svelte/reactivity';
	import { V034RequestError, type createV034Phase2Client, type V034Request } from '$lib/api/erp/v034Phase2';
	import HrLeavePreview from '$lib/components/erp/hr-leave/HrLeavePreview.svelte';
	import type { DirectorySnapshot } from '$lib/components/erp/hr-leave/hrLeave';
	import ExpenseClaimPreview from '$lib/components/erp/hr-expenses/ExpenseClaimPreview.svelte';
	import { canSubmit, type ExpenseContext } from '$lib/components/erp/hr-expenses/expenseClaim';
	import ProjectTimesheets from '$lib/components/erp/project-timesheets/ProjectTimesheets.svelte';
	import type { TimesheetProject, TimesheetScope } from '$lib/components/erp/project-timesheets/timesheet';
	import { Button, Card } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	// The host supplies a separately authorized payroll action with its original session
	// and grant keys. None of the local preview drafts are payroll inputs.
	interface PayrollAction extends Omit<TimesheetScope, 'companyId'> {
		request: V034Request<'erp_payroll_run_prepare'>;
		idempotencyKey: string;
	}

	interface PageData {
		enabled?: unknown;
		liveClient?: Pick<ReturnType<typeof createV034Phase2Client>, 'payrollRunPrepare'> | null;
		payroll?: PayrollAction | null;
		snapshot?: DirectorySnapshot | null;
		context?: ExpenseContext | null;
		scope?: TimesheetScope | null;
		project?: TimesheetProject | null;
	}

	let { data = { enabled: false } }: { data?: PageData } = $props();

	const text = $derived({
		en: {
			title: 'Payroll', company: 'Company', prepare: 'Prepare payroll run', pending: 'Preparing payroll…',
			prepared: 'Payroll run prepared', stale: 'Payroll is unavailable for the current company or session.',
			failed: 'Payroll preparation could not be confirmed. Check the run before retrying.'
		},
		zh: {
			title: '工资核算', company: '公司', prepare: '创建工资批次', pending: '正在创建工资批次…',
			prepared: '已创建工资批次', stale: '当前公司或会话无法使用工资核算。',
			failed: '无法确认工资批次是否已创建。请先核对批次再重试。'
		},
		de: {
			title: 'Lohnabrechnung', company: 'Firma', prepare: 'Abrechnungslauf vorbereiten',
			pending: 'Abrechnung wird vorbereitet…',
			prepared: 'Abrechnungslauf vorbereitet', stale: 'Die Lohnabrechnung ist für diese Firma oder Sitzung nicht verfügbar.',
			failed: 'Vorbereitung nicht bestätigt. Prüfen Sie den Abrechnungslauf vor einem erneuten Versuch.'
		}
	}[$locale]);

	function own<T extends object, K extends keyof T>(source: T | null | undefined, key: K): T[K] | undefined {
		if (!source || typeof source !== 'object') return undefined;
		if (!Object.hasOwn(source, key)) {
			// Track additions on Svelte state proxies without reading an inherited getter.
			Object.keys(source);
			return undefined;
		}
		const desc = Object.getOwnPropertyDescriptor(source, key);
		return desc && Object.hasOwn(desc, 'value') ? source[key] : undefined;
	}

	function withOwnFields<T extends object>(value: T | null | undefined, ...fields: (keyof T)[]): T | null {
		return value && fields.every(key => own(value, key) !== undefined) ? value : null;
	}

	const enabled = $derived(own(data, 'enabled') === true);
	const client = $derived(enabled ? withOwnFields(own(data, 'liveClient'), 'payrollRunPrepare') : null);
	const payroll = $derived(client ? withOwnFields(own(data, 'payroll'),
		'request', 'identityId', 'scopeKey', 'capabilityKey', 'idempotencyKey') : null);
	const context = $derived(enabled ? withOwnFields(own(data, 'context'),
		'tenantId', 'companyId', 'requesterId', 'canSubmit', 'receipts', 'approvers') : null);
	const scope = $derived(enabled ? withOwnFields(own(data, 'scope'),
		'companyId', 'identityId', 'scopeKey', 'capabilityKey') : null);
	const project = $derived.by(() => {
		const value = enabled ? withOwnFields(own(data, 'project'), 'id', 'name', 'tasks') : null;
		if (!value) return null;
		const { id, name, tasks } = value;
		const billableCap = own(value, 'billableCap');
		return billableCap === undefined ? { id, name, tasks } : { id, name, tasks, billableCap };
	});
	const snapshot = $derived(enabled ? withOwnFields(own(data, 'snapshot'), 'scopeKey', 'employees') : null);

	// Standalone previews are valid, but a partial company or identity switch invalidates both drafts.
	const previewsAgree = $derived(!context || !scope ||
		(context.companyId === scope.companyId && context.requesterId === scope.identityId));

	// A directory key belongs to one CompanyTx. Keep only its binding, never employee rows.
	const directoryOwners = new SvelteMap<string, string>();
	const directoryOwner = $derived.by(() => {
		if (!previewsAgree) return null;
		return JSON.stringify([context?.tenantId, context?.companyId ?? scope?.companyId,
			context?.requesterId ?? scope?.identityId, scope?.scopeKey, scope?.capabilityKey]);
	});
	$effect.pre(() => {
		if (snapshot && directoryOwner && !directoryOwners.has(snapshot.scopeKey)) {
			directoryOwners.set(snapshot.scopeKey, directoryOwner);
		}
	});
	const directory = $derived.by(() => {
		if (!snapshot || !directoryOwner) return null;
		const owner = directoryOwners.get(snapshot.scopeKey);
		return owner === undefined || owner === directoryOwner ? snapshot : null;
	});

	// Matching keys can rotate together, so the action itself must track each key.
	const action = $derived.by(() => {
		if (!client || !payroll || !canSubmit(context) || !scope) return null;
		const { request, identityId, scopeKey, capabilityKey } = payroll;
		const inScope = own(request, 'tenantId') === context.tenantId && own(request, 'companyId') === context.companyId &&
			scope.companyId === context.companyId && identityId === context.requesterId &&
			identityId === scope.identityId && !!scopeKey?.trim() && scopeKey === scope.scopeKey &&
			!!capabilityKey?.trim() && capabilityKey === scope.capabilityKey;
		return inScope ? {
			idempotencyKey: payroll.idempotencyKey, request: { ...request }, client, controller: new AbortController()
		} : null;
	});

	let status = $state<'idle' | 'pending' | 'failed' | 'prepared' | 'stale'>('idle');
	let runId = $state('');
	$effect.pre(() => {
		const current = action;
		status = 'idle';
		runId = '';
		return () => current?.controller.abort();
	});

	async function prepare() {
		const current = action;
		if (!current || (status !== 'idle' && status !== 'failed')) return;
		const { signal } = current.controller;
		const stillCurrent = () => !signal.aborted && action === current;
		status = 'pending';
		try {
			const id = await current.client.payrollRunPrepare(current.request, {
				enabled: true, idempotencyKey: current.idempotencyKey, signal, stillCurrent
			});
			if (!stillCurrent()) return;
			runId = id;
			status = 'prepared';
		} catch (error) {
			if (!stillCurrent()) return;
			if (error instanceof V034RequestError && [401, 403].includes(error.problem.status)) {
				current.controller.abort();
				status = 'stale';
			} else {
				status = 'failed';
			}
		}
	}
</script>

{#if enabled}
	<div class="previews">
		{#if client}
			<section lang={$locale} aria-label={text.title}>
				<Card title={text.title}>
					{#if action && status !== 'stale'}
						<p>
							{text.company} {action.request.companyId} ·
							{action.request.periodStart} – {action.request.periodEnd}
						</p>
						<Button variant="secondary" disabled={status === 'pending' || status === 'prepared'}
							onclick={() => void prepare()}>{text.prepare}</Button>
						{#if status === 'failed'}
							<p role="alert">{text.failed}</p>
						{:else}
							<p role="status">
								{#if status === 'pending'}{text.pending}
								{:else if status === 'prepared'}{text.prepared} · {runId}{/if}
							</p>
						{/if}
					{:else}
						<p role="status">{text.stale}</p>
					{/if}
				</Card>
			</section>
		{/if}
		<HrLeavePreview enabled snapshot={directory} />
		<ExpenseClaimPreview enabled context={previewsAgree ? context : null} />
		<ProjectTimesheets enabled scope={previewsAgree ? scope : null} project={previewsAgree ? project : null} />
	</div>
{/if}

<style>
	.previews {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-4);
		padding: var(--space-4);
	}
</style>
