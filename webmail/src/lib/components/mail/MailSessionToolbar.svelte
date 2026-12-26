<svelte:options runes={true} />

<script lang="ts">
	import type { ComponentProps } from 'svelte';
	import { t } from '$lib/i18n';
	import AccountSwitchGuardBanner from './AccountSwitchGuardBanner.svelte';
	import QuickCommandsBar from './QuickCommandsBar.svelte';

	type Props = ComponentProps<typeof AccountSwitchGuardBanner> & ComponentProps<typeof QuickCommandsBar>;
	type SwitchRequest = Parameters<Props['onSwitch']>[0];

	let props: Props = $props();
	// Track each input independently so a host refresh cannot reset an unchanged command editor.
	const {
		activeAccount, targetAccountId, hasUnsavedDraft, isolation, disabled = false, onSwitch,
		preferences, readOnly, disabledCommands, onRun
	} = $derived(props);

	const account = $derived(activeAccount?.id.trim() && activeAccount.email.trim() &&
		['personal', 'shared', 'delegated'].includes(activeAccount.scope) ? activeAccount : null);
	let previousId: string | undefined;
	let receiptRequired = $state(false);
	let switching = $state.raw<SwitchRequest | 'accepted' | null>(null);

	// Match the banner's initial-entry exception. Losing the account also ends that exception.
	$effect.pre(() => {
		const id = account?.id;
		if (previousId && previousId !== id) {
			receiptRequired = true;
			switching = null;
		}
		previousId = id;
	});

	function validCount(value: number) {
		return Number.isSafeInteger(value) && value >= 0;
	}

	const verified = $derived(isolation === null ? !receiptRequired : isolation &&
		isolation.accountId === account?.id && validCount(isolation.clearedCount) &&
		validCount(isolation.abortedRequests));

	async function switchAccount(request: SwitchRequest) {
		switching = request;
		try {
			await onSwitch(request);
			// The host may publish the new account and its receipt after resolving.
			if (switching === request) switching = 'accepted';
		} catch (error) {
			if (switching === request) switching = null;
			throw error;
		}
	}
</script>

<section aria-label={t('app.mail')}>
	<AccountSwitchGuardBanner activeAccount={account} {targetAccountId} {hasUnsavedDraft} {isolation}
		disabled={disabled || switching === 'accepted' || typeof onSwitch !== 'function'} onSwitch={switchAccount} />
	{#if account && verified && !switching && preferences}
		{#key account.id}
			<QuickCommandsBar {preferences} {readOnly} {disabled} {disabledCommands} {onRun} />
		{/key}
	{/if}
</section>

<style>
	section {
		min-width: 0;
	}
</style>
