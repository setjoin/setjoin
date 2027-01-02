<svelte:options runes={true} />

<script lang="ts">
	import { V030RequestError, type V030Session, type v030CompanyTx } from '$lib/api/erp/v030CompanyTx';
	import { copy } from '$lib/components/erp/shell-gate/copy';
	import ErpShellGate from '$lib/components/erp/shell-gate/ErpShellGate.svelte';
	import { validateErpShell, type ErpRole, type ErpShellSnapshot } from '$lib/components/erp/shell-gate/shellGate';
	import { Button } from '$lib/components/ui';
	import { locale, t } from '$lib/i18n';
	import { isAccessDenied, ownData, routeEnabled, validLiveScope } from '../ownData';

	// Forward the originating V030 session's signal and abort it on revocation.
	// The reducer methods alone cannot withdraw an already displayed preview.
	type LiveClient = Pick<ReturnType<typeof v030CompanyTx>, 'companyTxEnter' | 'currentCompanyRoles'>
		& Required<Pick<V030Session, 'signal'>>
		& Partial<Pick<V030Session, 'stillCurrent'>>;

	type LiveState =
		| { status: 'loading' | 'error' | 'stale' | 'denied' }
		| { status: 'ready'; snapshot?: ErpShellSnapshot };

	// V030 membership keys map one way to host preview labels. Keep in sync
	// with erp_exchange_http_gate.rs. A null label grants no navigation.
	const v030Roles: readonly [string, ErpRole | null][] = [
		['viewer', null],
		['accountant', 'accountant'],
		['sales', 'sales'],
		['purchasing', 'buyer'],
		['inventory', 'warehouse'],
		['hr', 'hr'],
		['approver', null],
		['company_admin', null],
		['group_consolidation_readonly', 'group-consolidation']
	];

	interface Props {
		data?: {
			enabled?: unknown;
			// In live mode omission requests roles only. Null withdraws the preview.
			snapshot?: ErpShellSnapshot | null;
			liveClient?: LiveClient;
		};
	}

	// Copy only the fields used by the gate so a later role check cannot invoke a getter.
	function ownFields<T extends object, K extends keyof T>(source: T | undefined, ...keys: K[]) {
		if (!source || typeof source !== 'object' || Array.isArray(source)) return null;
		const fields: Pick<T, K> = Object.create(null);
		for (const key of keys) {
			const value = ownData(source, key);
			if (value === undefined) return null;
			fields[key] = value;
		}
		return fields;
	}

	function ownSnapshot(snapshot: ErpShellSnapshot): ErpShellSnapshot | null {
		if (!routeEnabled(snapshot)) return null;
		const scope = ['tenantId', 'companyId', 'subjectId'] as const;
		const session = ownFields(ownData(snapshot, 'session'), ...scope, 'companyName', 'guest');
		const asOf = ownData(snapshot, 'asOf');
		const rows = ownData(snapshot, 'bindings');
		if (!session || asOf === undefined || !Array.isArray(rows)) return null;
		type Binding = ErpShellSnapshot['bindings'][number];
		const bindings: Binding[] = [];
		for (let i = 0; i < rows.length; i++) {
			const binding: Binding | undefined = ownData(rows, i);
			const row = ownFields(binding, ...scope, 'role', 'active');
			if (row) bindings.push(row);
		}
		return { enabled: true, session, asOf, bindings };
	}

	let { data }: Props = $props();
	const input = $derived.by(() => {
		if (!data || !routeEnabled(data)) return null;
		const client = ownData(data, 'liveClient');
		const snapshot = ownData(data, 'snapshot');
		// An inherited field or accessor must not select a different preview mode.
		if (('liveClient' in data && !client) || ('snapshot' in data && snapshot === undefined)) return null;
		return { client, snapshot };
	});
	const liveClient = $derived(input?.client);
	const source = $derived(input?.snapshot);
	const preview = $derived(source == null ? source : ownSnapshot(source));
	let live = $state.raw<LiveState>({ status: 'loading' });
	let retry = $state(0);
	const noPreview = {
		en: 'Company roles loaded. Company details are required for the preview.',
		zh: '已加载公司角色。预览需要公司信息。',
		de: 'Firmenrollen geladen. Für die Vorschau sind Firmendaten erforderlich.'
	};

	function roleKeys(value: unknown): string[] {
		if (!Array.isArray(value)) return [];
		const keys: string[] = [];
		for (let i = 0; i < value.length; i++) {
			const key: unknown = ownData(value, i);
			if (typeof key !== 'string') return [];
			keys.push(key);
		}
		return keys;
	}

	async function load(client: LiveClient, snapshot?: ErpShellSnapshot | null): Promise<LiveState> {
		if (snapshot === null || (snapshot && validateErpShell(snapshot).state !== 'ready')) {
			return { status: 'stale' };
		}
		try {
			if (!snapshot) {
				const currentCompanyRoles = ownData(client, 'currentCompanyRoles');
				if (typeof currentCompanyRoles !== 'function') return { status: 'stale' };
				const roles = roleKeys(await currentCompanyRoles({}));
				return roles.length ? { status: 'ready' } : { status: 'denied' };
			}
			// Entry checks the exact IDs against the bound session. Live roles
			// can only narrow the host's grants for the current subject.
			const companyTxEnter = ownData(client, 'companyTxEnter');
			if (typeof companyTxEnter !== 'function') return { status: 'stale' };
			const { tenantId, companyId } = snapshot.session;
			if (!validLiveScope(tenantId, companyId)) return { status: 'stale' };
			const roles = roleKeys(await companyTxEnter({ tenantId, companyId }));
			if (!roles.length) return { status: 'denied' };
			const bindings = snapshot.bindings.filter(binding =>
				v030Roles.some(([key, label]) => label !== null && label === binding.role && roles.includes(key))
			);
			return { status: 'ready', snapshot: { ...snapshot, bindings } };
		} catch (error) {
			const stale = (error instanceof DOMException && error.name === 'AbortError')
				|| isAccessDenied(error instanceof V030RequestError ? error.problem : error);
			return { status: stale ? 'stale' : 'error' };
		}
	}

	function grantCurrent(signal: AbortSignal, check: LiveClient['stillCurrent']) {
		try {
			return (!check || check() === true) && !signal.aborted;
		} catch {
			return false;
		}
	}

	// Recheck the grant on host refresh without restarting an unchanged role lookup.
	const activeSignal = $derived.by(() => {
		const client = input?.client;
		if (!client) return null;
		const signal = ownData(client, 'signal');
		const stillCurrent = ownData(client, 'stillCurrent');
		if (!(signal instanceof AbortSignal) || signal.aborted
			|| ('stillCurrent' in client && typeof stillCurrent !== 'function')) return null;
		void preview;
		void retry;
		return grantCurrent(signal, stillCurrent) ? signal : null;
	});

	$effect.pre(() => {
		live = { status: 'loading' };
		const client = liveClient;
		if (!client) return;
		const signal = activeSignal;
		if (!signal) {
			live = { status: 'stale' };
			return;
		}
		const stillCurrent = ownData(client, 'stillCurrent');
		void retry;

		// Each run owns its own guard, including a switch back to the same company.
		let active = true;
		function expire() {
			active = false;
			live = { status: 'stale' };
		}
		signal.addEventListener('abort', expire, { once: true });
		void load(client, preview).then(result => {
			if (!active) return;
			if (grantCurrent(signal, stillCurrent)) live = result;
			else expire();
		});
		return () => {
			active = false;
			signal.removeEventListener('abort', expire);
		};
	});
</script>

{#if input}
	{#if !input.client}
		<ErpShellGate snapshot={preview} />
	{:else if live.status === 'ready' && live.snapshot}
		<ErpShellGate snapshot={live.snapshot} />
	{:else if live.status === 'error'}
		<p role="alert">{t('errors.request_failed')}</p>
		<Button variant="secondary" onclick={() => retry++}>{t('common.retry')}</Button>
	{:else}
		<p role="status" data-state={live.status}>
			{#if live.status === 'loading'}
				{t('shell.checking_access')}
			{:else if live.status === 'ready'}
				{noPreview[$locale]}
			{:else if live.status === 'denied'}
				{copy[$locale].denied}
			{:else}
				{copy[$locale].unavailable}
			{/if}
		</p>
	{/if}
{/if}
