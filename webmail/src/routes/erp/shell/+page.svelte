<svelte:options runes={true} />

<script lang="ts">
	import { V030RequestError, type V030Session, type v030CompanyTx } from '$lib/api/erp/v030CompanyTx';
	import { copy } from '$lib/components/erp/shell-gate/copy';
	import ErpShellGate from '$lib/components/erp/shell-gate/ErpShellGate.svelte';
	import { validateErpShell, type ErpShellSnapshot } from '$lib/components/erp/shell-gate/shellGate';
	import { Button } from '$lib/components/ui';
	import { locale, t } from '$lib/i18n';

	// Replace the bound client on session changes. Forward its session signal
	// to withdraw a displayed preview without waiting for new props.
	type LiveClient = Pick<ReturnType<typeof v030CompanyTx>, 'companyTxEnter' | 'currentCompanyRoles'>
		& Partial<Pick<V030Session, 'signal' | 'stillCurrent'>>;

	type LiveState =
		| { status: 'loading' | 'error' | 'stale' | 'denied' }
		| { status: 'ready'; snapshot?: ErpShellSnapshot };

	interface Props {
		data?: {
			enabled?: unknown;
			// In live mode omission requests roles only. Null withdraws the preview.
			snapshot?: ErpShellSnapshot | null;
			liveClient?: LiveClient;
		};
	}

	let { data = { enabled: false } }: Props = $props();
	let live = $state.raw<LiveState>({ status: 'loading' });
	let retry = $state(0);
	const noPreview = {
		en: 'Company roles loaded. Company details are required for the preview.',
		zh: '已加载公司角色。预览需要公司信息。',
		de: 'Firmenrollen geladen. Für die Vorschau sind Firmendaten erforderlich.'
	};

	async function load(client: LiveClient, snapshot?: ErpShellSnapshot | null): Promise<LiveState> {
		if (snapshot === null || (snapshot && validateErpShell(snapshot).state !== 'ready')) {
			return { status: 'stale' };
		}
		try {
			if (!snapshot) {
				const roles = await client.currentCompanyRoles({});
				return roles?.length ? { status: 'ready' } : { status: 'denied' };
			}
			// Entry checks the exact IDs against the bound session. Live roles
			// can only narrow the host's grants for the current subject.
			const { tenantId, companyId } = snapshot.session;
			const roles = await client.companyTxEnter({ tenantId, companyId });
			const bindings = snapshot.bindings.filter(binding => roles.includes(binding.role));
			return { status: 'ready', snapshot: { ...snapshot, bindings } };
		} catch (error) {
			const stale = (error instanceof DOMException && error.name === 'AbortError')
				|| (error instanceof V030RequestError && [401, 403].includes(error.problem.status));
			return { status: stale ? 'stale' : 'error' };
		}
	}

	$effect.pre(() => {
		live = { status: 'loading' };
		if (data?.enabled !== true || !data.liveClient) return;
		const { liveClient: client, snapshot } = data;
		const { signal, stillCurrent } = client;
		void retry;

		// Each run owns its own guard, including a switch back to the same company.
		let active = true;
		function expire() {
			active = false;
			live = { status: 'stale' };
		}
		function current() {
			if (!active) return false;
			try {
				if (!signal?.aborted && (!stillCurrent || stillCurrent() === true)) return true;
			} catch {
				// An unavailable grant check cannot confirm access.
			}
			expire();
			return false;
		}

		if (!current()) return;
		signal?.addEventListener('abort', expire, { once: true });
		void load(client, snapshot).then(result => {
			if (current()) live = result;
		});
		return () => {
			active = false;
			signal?.removeEventListener('abort', expire);
		};
	});
</script>

{#if data?.enabled === true}
	{#if !data.liveClient}
		<ErpShellGate snapshot={data.snapshot} />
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
