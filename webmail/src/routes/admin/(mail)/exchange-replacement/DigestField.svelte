<svelte:options runes={true} />

<script lang="ts">
	import { Input } from '$lib/components/ui';
	import { t } from '$lib/i18n';
	let { kind, value = $bindable(''), disabled }: {
		kind: 'subject' | 'projection'; value: string; disabled: boolean;
	} = $props();
</script>

<Input bind:value {disabled} mono
	label={t(kind === 'subject' ? 'admin.assessment.subject' : 'admin.assessment.projection')}
	hint={t(kind === 'subject' ? 'admin.assessment.subject_help' : 'admin.assessment.projection_help')}
	error={value && !/^[a-f0-9]{64}$/.test(value) ? t('admin.assessment.digest_error') : undefined} />
