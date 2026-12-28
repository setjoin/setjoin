<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const en = {
		title: 'Sales pipeline',
		preview: 'Preview',
		lead: 'Lead',
		opportunity: 'Opportunity',
		current: 'Current stage',
		proposed: 'Proposed stage',
		stages: { new: 'New', qualified: 'Qualified', proposal: 'Proposal', won: 'Won', lost: 'Lost' },
		unavailable: 'This record is unavailable.',
		unchanged: 'Please select another stage to preview the change. No changes will be saved.',
		closed: 'This record is closed. Its stage cannot be changed.',
		invalid: (next: string) => `Please select “${next}” or “Lost” from this stage.`,
		convert: 'This lead would become a qualified opportunity.',
		move: (stage: string) => `The stage would change to “${stage}”.`,
		calendar: 'Calendar follow-up',
		none: 'No follow-up is linked.',
		hidden: 'The linked follow-up is unavailable.'
	};

	const messages = {
		en,
		zh: {
			title: '销售管道',
			preview: '预览',
			lead: '销售线索',
			opportunity: '商机',
			current: '当前阶段',
			proposed: '拟定阶段',
			stages: { new: '新建', qualified: '已确认', proposal: '已提案', won: '赢单', lost: '丢单' },
			unavailable: '此记录不可用。',
			unchanged: '请您选择其他阶段以预览变更。系统不会保存任何更改。',
			closed: '此记录已关闭，无法更改阶段。',
			invalid: (next) => `当前阶段仅可转为“${next}”或“丢单”，请您重新选择。`,
			convert: '此销售线索将转为已确认的商机。',
			move: (stage) => `阶段将变更为“${stage}”。`,
			calendar: '日历跟进安排',
			none: '尚未关联跟进日程。',
			hidden: '关联的跟进日程不可用。'
		},
		de: {
			title: 'Vertriebspipeline',
			preview: 'Vorschau',
			lead: 'Lead',
			opportunity: 'Verkaufschance',
			current: 'Aktuelle Phase',
			proposed: 'Vorgeschlagene Phase',
			stages: { new: 'Neu', qualified: 'Qualifiziert', proposal: 'Angebot', won: 'Gewonnen', lost: 'Verloren' },
			unavailable: 'Dieser Eintrag ist nicht verfügbar.',
			unchanged: 'Wählen Sie eine andere Phase für die Vorschau. Änderungen werden nicht gespeichert.',
			closed: 'Dieser Eintrag ist abgeschlossen. Die Phase kann nicht geändert werden.',
			invalid: (next) => `Wählen Sie als nächste Phase „${next}“ oder „Verloren“.`,
			convert: 'Dieser Lead würde in eine qualifizierte Verkaufschance umgewandelt.',
			move: (stage) => `Die Phase würde zu „${stage}“ wechseln.`,
			calendar: 'Folgetermin im Kalender',
			none: 'Kein Folgetermin verknüpft.',
			hidden: 'Der verknüpfte Folgetermin ist nicht verfügbar.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import { untrack } from 'svelte';
	import { Badge, Card, Select } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { stages, validatePipeline, validateStageChange, type PipelineInput } from './pipeline';

	let { enabled = false, scope, record, followUp }: PipelineInput = $props();
	const uid = $props.id();
	const view = $derived(validatePipeline({ enabled, scope, record, followUp }));
	function currentStage(): string {
		return view.state === 'ready' ? view.stage : '';
	}

	// Track the validated snapshot even when the next user's stage is identical.
	let target = $state(untrack(currentStage));
	$effect.pre(() => {
		target = currentStage();
	});

	const change = $derived(view.state === 'ready' ? validateStageChange(view.stage, target) : null);
	const copy = $derived({
		...messages[$locale],
		date: new Intl.DateTimeFormat(localeCode(), {
			timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'short', hourCycle: 'h23'
		})
	});
	const options = $derived(stages.map(value => ({ value, label: copy.stages[value] })));
</script>

{#if view.state !== 'disabled'}
	<section lang={$locale} aria-label={copy.title}>
		<Card title={copy.title}>
			{#snippet actions()}
				<Badge variant="info" label={copy.preview} />
			{/snippet}
			{#if view.state === 'ready' && change}
				<div class="record">
					<Badge variant="accent" label={copy[view.kind]} />
					<strong><bdi>{view.title}</bdi></strong>
				</div>
				<p class="current">{copy.current} · <strong>{copy.stages[view.stage]}</strong></p>
				{#if change.state !== 'closed'}
					<Select label={copy.proposed} {options} bind:value={target}
						aria-invalid={change.state === 'invalid'} aria-describedby="{uid}-feedback" />
				{/if}
			{/if}
			<div role="status" aria-live="polite" aria-atomic="true">
				{#if view.state === 'ready' && change}
					<p id="{uid}-feedback" class:invalid={change.state === 'invalid'}>
						{#if change.state === 'valid'}
							{change.target === 'qualified' ? copy.convert : copy.move(copy.stages[change.target])}
						{:else if change.state === 'invalid'}
							{copy.invalid(copy.stages[change.expected])}
						{:else}
							{copy[change.state]}
						{/if}
					</p>
					<div class="follow-up">
						<strong>{copy.calendar}</strong>
						{#if view.followUp.state === 'linked'}
							<bdi>{view.followUp.title}</bdi>
							<time datetime={view.followUp.startsAt}>
								{copy.date.format(Date.parse(view.followUp.startsAt))} UTC
							</time>
						{:else}
							{view.followUp.state === 'none' ? copy.none : copy.hidden}
						{/if}
					</div>
				{:else}
					{copy.unavailable}
				{/if}
			</div>
		</Card>
	</section>
{/if}

<style>
	section {
		color: var(--text-primary);
		font-size: var(--text-md);
		overflow-wrap: anywhere;
	}
	.record {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
	}
	p {
		margin: var(--space-2) 0 0;
		color: var(--text-secondary);
		font-size: var(--text-sm);
	}
	.current {
		margin-bottom: var(--space-4);
	}
	.invalid {
		color: var(--danger-fg);
	}
	.follow-up {
		display: grid;
		gap: var(--space-1);
		margin-top: var(--space-4);
		padding-top: var(--space-3);
		border-top: thin solid var(--border-subtle);
	}
	time {
		color: var(--text-caption);
		font-size: var(--text-sm);
	}
</style>
