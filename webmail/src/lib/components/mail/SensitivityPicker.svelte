<svelte:options runes={true} />
<script lang="ts">
	import { Select } from '$lib/components/ui';
	import { t } from '$lib/i18n';
	import { advisoryLabels, isAdvisoryLabel, requestedPolicy } from '$lib/mail/sensitivity';
	import type { ComposeStore } from '$lib/stores/composeStore.svelte';
	import SensitivityNotice from './SensitivityNotice.svelte';

	let { compose, disabled, onChange }: {
		compose: ComposeStore;
		disabled: boolean;
		onChange: () => void;
	} = $props();
	const description = $props.id();
	const options = $derived([
		...advisoryLabels.map((value) => ({ value, label: t(`sensitivity.${value}`) })),
		{ value: 'restricted', label: t('sensitivity.request') },
	]);
</script>

<Select label={t('compose.sensitivity')} {options} {disabled}
	value={compose.sensitivity}
	aria-describedby={compose.sensitivity === 'normal' ? undefined : description}
	oninput={(event) => event.stopPropagation()}
	onchange={(event) => {
		if (disabled) return;
		const value = event.currentTarget.value;
		if (value === compose.sensitivity) return;
		compose.sensitivity = isAdvisoryLabel(value) ? value : 'restricted';
		onChange();
	}} />
<SensitivityNotice id={description} policy={requestedPolicy(compose.sensitivity)} refusal={compose.sensitivityRefusal} />
