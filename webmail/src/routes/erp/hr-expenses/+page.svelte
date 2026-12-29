<svelte:options runes={true} />

<script lang="ts">
	import { onDestroy, untrack } from 'svelte';
	import { SvelteMap, SvelteSet } from 'svelte/reactivity';
	import { V034RequestError, type createV034Phase2Client, type V034Request } from '$lib/api/erp/v034Phase2';
	import HrLeavePreview from '$lib/components/erp/hr-leave/HrLeavePreview.svelte';
	import type { DirectorySnapshot } from '$lib/components/erp/hr-leave/hrLeave';
	import ExpenseClaimPreview from '$lib/components/erp/hr-expenses/ExpenseClaimPreview.svelte';
	import { canSubmit, type ExpenseContext } from '$lib/components/erp/hr-expenses/expenseClaim';
	import ProjectTimesheets from '$lib/components/erp/project-timesheets/ProjectTimesheets.svelte';
	import type { TimesheetProject, TimesheetScope } from '$lib/components/erp/project-timesheets/timesheet';
	import { Button, Card } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { documentIdentity } from '../documentIdentity.svelte';
	import { isAccessDenied, isSignedI64, routeEnabled, validLiveScope } from '../ownData';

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

	const enabled = $derived(routeEnabled(data));
	const client = $derived(enabled ? withOwnFields(own(data, 'liveClient'), 'payrollRunPrepare') : null);
	const payroll = $derived(client ? withOwnFields(own(data, 'payroll'),
		'request', 'identityId', 'scopeKey', 'capabilityKey', 'idempotencyKey') : null);
	const context = $derived(enabled ? withOwnFields(own(data, 'context'),
		'tenantId', 'companyId', 'requesterId', 'canSubmit', 'receipts', 'approvers') : null);
	const scope = $derived(enabled ? withOwnFields(own(data, 'scope'),
		'companyId', 'identityId', 'scopeKey', 'capabilityKey') : null);
	const snapshot = $derived(enabled ? withOwnFields(own(data, 'snapshot'), 'scopeKey', 'employees') : null);

	// Standalone previews are valid, but a partial company or identity switch invalidates both drafts.
	const previewsAgree = $derived(!context || !scope ||
		(context.companyId === scope.companyId && context.requesterId === scope.identityId));

	// A directory key belongs to one CompanyTx. Keep only its binding, never employee rows.
	const directoryOwners = new SvelteMap<string, string>();
	const employeeOwners = new WeakMap<object, string>();
	const employeeRecords = $derived.by(() => {
		const rows = snapshot?.employees;
		if (!Array.isArray(rows)) return null;
		const records: object[] = [];
		for (let i = 0; i < rows.length; i++) {
			const row = own(rows, i);
			const key = row && documentIdentity(row);
			if (!key) return null;
			records.push(key);
		}
		return records;
	});
	const directoryOwner = $derived.by(() => {
		if (!previewsAgree) return null;
		const keys = [context?.tenantId, context?.companyId ?? scope?.companyId,
			context?.requesterId ?? scope?.identityId, scope?.scopeKey, scope?.capabilityKey];
		return keys.every(key => key === undefined || typeof key === 'string') ? JSON.stringify(keys) : null;
	});
	const projectOwners = new WeakMap<object, string>();
	const sourceProject = $derived(enabled ? withOwnFields(own(data, 'project'), 'id', 'name', 'tasks') : null);
	const projectRecords = $derived.by(() => {
		if (!sourceProject || !Array.isArray(sourceProject.tasks)) return [];
		const records = [documentIdentity(sourceProject)];
		for (let i = 0; i < sourceProject.tasks.length; i++) {
			const task = own(sourceProject.tasks, i);
			records.push(task ? documentIdentity(task) : undefined);
		}
		return records;
	});
	const project = $derived.by(() => {
		if (!sourceProject || !scope || !directoryOwner || !projectRecords.length ||
			projectRecords.some(key => !key || (projectOwners.has(key) && projectOwners.get(key) !== directoryOwner))) return null;
		const { id, name, tasks } = sourceProject;
		const billableCap = own(sourceProject, 'billableCap');
		return billableCap === undefined ? { id, name, tasks } : { id, name, tasks, billableCap };
	});
	const directory = $derived.by(() => {
		if (!snapshot || !directoryOwner || !employeeRecords ||
			employeeRecords.some(key => employeeOwners.has(key) && employeeOwners.get(key) !== directoryOwner)) return null;
		const owner = directoryOwners.get(snapshot.scopeKey);
		return owner === undefined || owner === directoryOwner ? snapshot : null;
	});
	$effect.pre(() => {
		if (!directoryOwner) return;
		if (directory && employeeRecords) {
			if (!directoryOwners.has(directory.scopeKey)) directoryOwners.set(directory.scopeKey, directoryOwner);
			for (const key of employeeRecords) {
				if (!employeeOwners.has(key)) employeeOwners.set(key, directoryOwner);
			}
		}
		if (!project) return;
		for (const key of projectRecords) {
			if (key && !projectOwners.has(key)) projectOwners.set(key, directoryOwner);
		}
	});

	// Matching keys can rotate together, so the action itself must track each key.
	const denied = new SvelteSet<string>();
	const candidate = $derived.by(() => {
		if (!client || typeof client.payrollRunPrepare !== 'function' || !payroll || !canSubmit(context) || !scope) return null;
		const { identityId, scopeKey, capabilityKey, idempotencyKey } = payroll;
		if (scope.companyId !== context.companyId || identityId !== context.requesterId || identityId !== scope.identityId ||
			typeof scopeKey !== 'string' || !scopeKey.trim() || scopeKey !== scope.scopeKey ||
			typeof capabilityKey !== 'string' || !capabilityKey.trim() || capabilityKey !== scope.capabilityKey ||
			typeof idempotencyKey !== 'string' || !idempotencyKey.trim()) return null;

		// Never spread a host request. Only the checked fields belong to this command.
		const request = withOwnFields(payroll.request, 'tenantId', 'companyId', 'periodStart', 'periodEnd',
			'grossMinor', 'socialMinor', 'taxMinor', 'netMinor');
		if (!request) return null;
		const { tenantId, companyId, periodStart, periodEnd, grossMinor, socialMinor, taxMinor, netMinor } = request;
		if (tenantId !== context.tenantId || companyId !== context.companyId) return null;
		if (!validLiveScope(tenantId, companyId)) return null;
		if (![periodStart, periodEnd].every(value => typeof value === 'string' && value.trim())) return null;
		if (![grossMinor, socialMinor, taxMinor, netMinor].every(isSignedI64)) return null;
		const key = JSON.stringify([tenantId, companyId, identityId, scopeKey, capabilityKey, idempotencyKey]);
		if (denied.has(key)) return null;
		return {
			identityId, scopeKey, capabilityKey, idempotencyKey, key, send: client.payrollRunPrepare,
			controller: new AbortController(),
			request: { tenantId, companyId, periodStart, periodEnd, grossMinor, socialMinor, taxMinor, netMinor }
		};
	});

	function sameAction(a: typeof candidate, b: typeof candidate) {
		if (!a || !b) return a === b;
		const fields = Object.keys(a.request) as (keyof typeof a.request)[];
		function comparable(value: unknown) {
			return typeof value === 'number' && Number.isSafeInteger(value) ? BigInt(value) : value;
		}
		return a.send === b.send && a.identityId === b.identityId &&
			a.scopeKey === b.scopeKey && a.capabilityKey === b.capabilityKey && a.idempotencyKey === b.idempotencyKey &&
			fields.every(key => key.endsWith('Minor')
				? Object.is(comparable(a.request[key]), comparable(b.request[key]))
				: Object.is(a.request[key], b.request[key]));
	}

	let prevKey = untrack(() => candidate);
	let action = $state.raw(prevKey);
	let status = $state<'idle' | 'pending' | 'failed' | 'prepared'>('idle');
	let runId = $state('');
	$effect.pre(() => {
		if (sameAction(prevKey, candidate)) return;
		prevKey?.controller.abort();
		prevKey = candidate;
		action = candidate;
		status = 'idle';
		runId = '';
	});
	onDestroy(() => prevKey?.controller.abort());

	async function prepare() {
		const current = action;
		if (!current || !client || (status !== 'idle' && status !== 'failed')) return;
		const { signal } = current.controller;
		const stillCurrent = () => !signal.aborted && action === current && sameAction(current, candidate);
		if (!stillCurrent()) return;
		status = 'pending';
		try {
			const id = await current.send.call(client, current.request, {
				enabled: true, idempotencyKey: current.idempotencyKey, signal, stillCurrent
			});
			if (!stillCurrent()) return;
			if (typeof id !== 'string' || !id.trim()) {
				status = 'failed';
				return;
			}
			runId = id;
			status = 'prepared';
		} catch (error) {
			if (!stillCurrent()) return;
			if (isAccessDenied(error instanceof V034RequestError ? error.problem : error)) {
				denied.add(current.key);
				current.controller.abort();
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
					{#if action}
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
		{#key directoryOwner}
			<ExpenseClaimPreview enabled context={previewsAgree ? context : null} />
			<ProjectTimesheets enabled scope={directoryOwner ? scope : null} {project} />
		{/key}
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
