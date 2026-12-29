<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const phases = ['planned', 'ready', 'migrating', 'blocked', 'completed'] as const;
	type Health = 'healthy' | 'degraded' | 'down' | 'unknown';

	export interface HybridBatch {
		id: string;
		name: string;
		wave: number;
		mailboxCount: number;
		phase: (typeof phases)[number];
	}

	interface Checkpoint {
		/** ASCII DNS name, including punycode for internationalized domains. */
		domain: string;
		revision: number;
	}

	export interface MxCutoverRequest extends Checkpoint {
		/** Number of whole waves required before moving inbound mail to Setjoin. */
		mxFlipAfter: number;
	}

	export interface HybridPlan extends MxCutoverRequest {
		mxTarget: 'exchange' | 'setjoin';
		/** The caller checks both directions and reports expired evidence as unknown. */
		mailFlow: Health;
		freeBusy: Health;
	}

	export interface StartBatchRequest extends Checkpoint {
		batchId: string;
		wave: number;
	}

	const messages = {
		en: {
			title: 'Exchange hybrid coexistence', domain: 'Mail domain', target: 'Current MX destination',
			mailFlow: 'Mail flow', freeBusy: 'Free/busy bridge',
			healthy: 'Healthy', degraded: 'Degraded', down: 'Offline', unknown: 'Unknown',
			waves: 'Migration waves', wave: 'Wave', mailboxes: 'Mailboxes', start: 'Start wave {wave}',
			planned: 'Planned', ready: 'Ready', migrating: 'Migrating', blocked: 'Blocked', completed: 'Completed',
			unavailable: 'Migration batches are unavailable.', empty: 'No migration batches are scheduled.',
			invalid: 'Check the batch order, identifiers and mailbox counts.',
			noPlan: 'The MX destination or wave boundary is missing or inconsistent.',
			unhealthy: 'Both bridges must be healthy before you start a wave or switch MX.',
			cutover: 'MX cutover', boundary: 'Completed waves required for cutover',
			beforeFirst: 'MX cutover is scheduled before the first wave.',
			wait: 'Complete the required waves before switching MX.',
			switched: 'Inbound mail is already routed to Setjoin.',
			readOnly: 'MX cutover is unavailable.', eligible: 'Review the domain before switching MX.',
			review: 'Review MX cutover', confirm: 'Confirm MX cutover',
			warning: 'You will redirect incoming mail for this domain from Exchange to Setjoin. This action is irreversible.',
			pending: 'Submitting the request…', sent: 'Request submitted. Refresh the plan to verify the result.',
			failed: 'Request unconfirmed. Check the latest plan before trying again.'
		},
		zh: {
			title: 'Exchange 混合共存', domain: '邮件域', target: '当前 MX 目标',
			mailFlow: '邮件流', freeBusy: '忙闲信息桥接',
			healthy: '正常', degraded: '性能下降', down: '离线', unknown: '未知',
			waves: '迁移批次', wave: '批次', mailboxes: '邮箱数', start: '启动第 {wave} 批迁移',
			planned: '已计划', ready: '已就绪', migrating: '迁移中', blocked: '已阻止', completed: '已完成',
			unavailable: '迁移批次暂不可用。', empty: '尚未安排迁移批次。',
			invalid: '请检查批次顺序、标识符和邮箱数量。', noPlan: 'MX 目标或切换批次信息缺失或不一致。',
			unhealthy: '邮件流和忙闲信息桥接均正常后，您才能启动批次或切换 MX。',
			cutover: 'MX 切换', boundary: '切换前必须完成的批次数', wait: '请先完成所需的迁移批次，再切换 MX。',
			beforeFirst: '计划在首批迁移前切换 MX。',
			switched: '入站邮件已路由至 Setjoin。', readOnly: '无法切换 MX。', eligible: '切换 MX 前，请您核对邮件域。',
			review: '审核 MX 切换', confirm: '确认切换 MX',
			warning: '您将把此域的入站邮件从 Exchange 改为投递至 Setjoin。此操作不可撤销。',
			pending: '正在提交请求…', sent: '请求已提交。请刷新计划以核实结果。',
			failed: '请求尚未确认。请您核对最新计划后再试。'
		},
		de: {
			title: 'Exchange im Hybridbetrieb', domain: 'E-Mail-Domäne', target: 'Aktuelles MX-Ziel',
			mailFlow: 'Nachrichtenfluss', freeBusy: 'Frei/Gebucht-Brücke',
			healthy: 'Funktionsfähig', degraded: 'Eingeschränkt', down: 'Offline', unknown: 'Unbekannt',
			waves: 'Migrationswellen', wave: 'Welle', mailboxes: 'Postfächer', start: 'Welle {wave} starten',
			planned: 'Geplant', ready: 'Bereit', migrating: 'Migration läuft', blocked: 'Blockiert', completed: 'Abgeschlossen',
			unavailable: 'Die Migrationswellen sind nicht verfügbar.', empty: 'Keine Migrationswellen geplant.',
			invalid: 'Prüfen Sie die Reihenfolge, die Kennungen und die Anzahl der Postfächer.',
			noPlan: 'Das MX-Ziel oder der Umschaltzeitpunkt fehlt oder ist widersprüchlich.',
			unhealthy: 'Beide Brücken müssen funktionieren, bevor Sie eine Welle starten oder das MX-Ziel ändern.',
			cutover: 'MX-Umschaltung', boundary: 'Vor der Umschaltung abzuschließende Wellen',
			beforeFirst: 'Die MX-Umschaltung ist vor der ersten Welle vorgesehen.',
			wait: 'Schließen Sie vor der MX-Umschaltung die erforderlichen Wellen ab.',
			switched: 'Eingehende E-Mails werden bereits an Setjoin zugestellt.',
			readOnly: 'Die MX-Umschaltung ist nicht verfügbar.', eligible: 'Prüfen Sie vor der MX-Umschaltung die Domäne.',
			review: 'MX-Umschaltung prüfen', confirm: 'MX-Umschaltung bestätigen',
			warning: 'Sie leiten eingehende E-Mails für diese Domäne von Exchange zu Setjoin um. Dieser Vorgang ist unumkehrbar.',
			pending: 'Anfrage wird gesendet…', sent: 'Anfrage gesendet. Aktualisieren Sie den Plan, um das Ergebnis zu prüfen.',
			failed: 'Anfrage unbestätigt. Prüfen Sie vor einem erneuten Versuch den aktuellen Plan.'
		}
	} satisfies Record<Locale, Record<Health | HybridBatch['phase'], string> & Record<string, string>>;

	function inspect(batches: readonly HybridBatch[] | null) {
		if (!Array.isArray(batches)) return 'unavailable';
		if (!batches.length) return 'empty';
		if (batches.length > 1000) return 'invalid';
		const rows: HybridBatch[] = [];
		let completed = 0;
		let total = 0;
		for (const batch of batches) {
			if (typeof batch?.id !== 'string' || !batch.id || batch.id.length > 256 || batch.id.trim() !== batch.id
				|| /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(batch.id) || typeof batch.name !== 'string' || batch.name.length > 256
				|| batch.wave !== rows.length + 1 || !phases.includes(batch.phase)
				|| !Number.isSafeInteger(batch.mailboxCount) || batch.mailboxCount < 1) return 'invalid';
			const name = batch.name.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').trim();
			total += batch.mailboxCount;
			if (!name || total > 50_000) return 'invalid';
			// A later wave cannot start or finish ahead of the first incomplete wave.
			if (completed !== rows.length && (batch.phase === 'completed' || batch.phase === 'migrating')) return 'invalid';
			if (batch.phase === 'completed') completed++;
			rows.push({ id: batch.id, wave: batch.wave, name, mailboxCount: batch.mailboxCount, phase: batch.phase });
		}
		if (new Set(rows.map(row => row.id)).size !== rows.length) return 'invalid';
		return { rows, completed, next: rows.at(completed) };
	}

	function validDomain(domain: string) {
		return typeof domain === 'string' && domain.length <= 253 && /\.[a-z][a-z0-9-]*$/i.test(domain) &&
			domain.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label));
	}

	function health(value: Health | undefined): Health {
		return value === 'healthy' || value === 'degraded' || value === 'down' ? value : 'unknown';
	}
</script>

<script lang="ts">
	import { tick } from 'svelte';
	import { SvelteMap } from 'svelte/reactivity';
	import { Button, ConfirmDestructive } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	// Supply a complete ordered snapshot. The server rechecks authorization and revision
	// on both requests and advances the revision when the outcome has been reconciled.
	let { batches, plan, onStartBatch, onMxCutover }: {
		batches: readonly HybridBatch[] | null;
		plan?: HybridPlan | null;
		onStartBatch?: (request: StartBatchRequest) => void | Promise<void>;
		onMxCutover?: (request: MxCutoverRequest) => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const text = $derived({ ...messages[$locale], number: new Intl.NumberFormat(localeCode()) });
	const waves = $derived(inspect(batches));
	const mailFlow = $derived(health(plan?.mailFlow));
	const freeBusy = $derived(health(plan?.freeBusy));
	const healthy = $derived(mailFlow === 'healthy' && freeBusy === 'healthy');
	const planRevision = $derived.by(() => {
		if (!plan) return;
		const { domain, revision } = plan;
		if (validDomain(domain) && Number.isSafeInteger(revision) && revision >= 0) return { domain, revision };
	});
	const checkpoint = $derived.by(() => {
		if (!plan || !planRevision || typeof waves === 'string') return;
		const { mxFlipAfter, mxTarget } = plan;
		if (!Number.isSafeInteger(mxFlipAfter) || mxFlipAfter < 0 || mxFlipAfter > waves.rows.length) return;
		if (mxTarget === 'exchange') {
			if (waves.completed > mxFlipAfter || (waves.completed === mxFlipAfter && waves.next?.phase === 'migrating')) return;
		} else if (mxTarget !== 'setjoin' || waves.completed < mxFlipAfter) return;
		return { ...planRevision, mxFlipAfter, mxTarget };
	});

	type Result = 'pending' | 'sent' | 'failed';
	const operations = new SvelteMap<string, { revision: number; batchId?: string; result: Result }>();
	const operation = $derived(checkpoint && operations.get(checkpoint.domain.toLowerCase()));
	const revisions = new SvelteMap<string, number>();
	const latest = $derived(planRevision ? revisions.get(planRevision.domain.toLowerCase()) ?? -1 : -1);
	$effect.pre(() => {
		// A newer plan supersedes older actions even while its batches are unavailable.
		if (planRevision && planRevision.revision > latest) {
			revisions.set(planRevision.domain.toLowerCase(), planRevision.revision);
		}
	});
	const result = $derived.by(() => {
		if (checkpoint && checkpoint.revision < latest) return operation?.result ?? 'noPlan';
		if (!operation || !checkpoint || typeof waves === 'string') return;
		if (operation.result === 'pending' || checkpoint.revision <= operation.revision) return operation.result;
		// A new revision alone does not establish that the requested transition occurred.
		const unchanged = operation.batchId
			? waves.next?.id === operation.batchId && waves.next.phase === 'ready'
			: checkpoint.mxTarget === 'exchange';
		if (unchanged && operation.result === 'sent') return operation.result;
	});
	const gate = $derived.by(() => {
		if (typeof waves === 'string') return waves;
		if (!checkpoint) return 'noPlan';
		if (result) return result;
		if (!healthy) return 'unhealthy';
		if (checkpoint.mxTarget === 'setjoin') return 'switched';
		if (waves.completed !== checkpoint.mxFlipAfter) return 'wait';
		return typeof onMxCutover === 'function' ? 'eligible' : 'readOnly';
	});
	const canStart = $derived((gate === 'wait' || gate === 'switched') && typeof onStartBatch === 'function'
		&& typeof waves !== 'string' && waves.next?.phase === 'ready');

	// Only the exact snapshot and handler reviewed by the operator can be confirmed.
	const evidence = $derived({ waves, plan, checkpoint, mailFlow, freeBusy, onMxCutover });
	let review = $state.raw<typeof evidence>();
	const open = $derived(review === evidence && gate === 'eligible');
	let status: HTMLParagraphElement;
	let actions = $state<HTMLDivElement>();

	$effect.pre(() => {
		// Start and review are mutually exclusive. Track eligibility even before focus enters.
		const enabledAction = canStart ? 'start' : gate === 'eligible' ? 'review' : null;
		const active = document.activeElement;
		if (!open && active instanceof HTMLButtonElement && actions?.contains(active)
			&& active.dataset.action !== enabledAction) status.focus();
	});

	$effect(() => {
		if (review && !open) {
			review = undefined;
			// The shared trap restores an enabled opener. It may have disappeared.
			if (document.activeElement === document.body) status.focus();
		}
	});

	async function request(current: Checkpoint, send: () => void | Promise<void>, batchId?: string) {
		const key = current.domain.toLowerCase();
		const pending = { revision: current.revision, batchId, result: 'pending' as const };
		operations.set(key, pending);
		void tick().then(() => status?.focus());
		try {
			await send();
			operations.set(key, { ...pending, result: 'sent' });
		} catch {
			// A refresh received before the failure cannot reconcile an uncertain request.
			const revision = Math.max(current.revision, revisions.get(key) ?? 0,
				planRevision?.domain.toLowerCase() === key ? planRevision.revision : 0);
			operations.set(key, { revision, batchId, result: 'failed' });
		}
	}

	function start() {
		const send = onStartBatch;
		if (!canStart || !send || !checkpoint || typeof waves === 'string' || !waves.next) return;
		const { domain, revision } = checkpoint;
		const { id, wave } = waves.next;
		void request(checkpoint, () => send({ domain, revision, batchId: id, wave }), id);
	}

	function submit() {
		const send = onMxCutover;
		if (!open || !send || !checkpoint) return;
		const { domain, revision, mxFlipAfter } = checkpoint;
		review = undefined;
		void request(checkpoint, () => send({ domain, revision, mxFlipAfter }));
	}
</script>

{#snippet indicator(label: string, good: boolean)}
	<span class="indicator" class:good>{label}</span>
{/snippet}

<section class="card hybrid" aria-labelledby="{uid}-title">
	<h2 id="{uid}-title">{text.title}</h2>
	{#if typeof waves !== 'string'}
		<dl>
			<div><dt>{text.domain}</dt><dd><bdi dir="auto">{checkpoint?.domain ?? text.unknown}</bdi></dd></div>
			<div><dt>{text.target}</dt><dd>{checkpoint ? (checkpoint.mxTarget === 'exchange' ? 'Exchange' : 'Setjoin') : text.unknown}</dd></div>
			<div><dt>{text.mailFlow}</dt><dd>{@render indicator(text[mailFlow], mailFlow === 'healthy')}</dd></div>
			<div><dt>{text.freeBusy}</dt><dd>{@render indicator(text[freeBusy], freeBusy === 'healthy')}</dd></div>
		</dl>
		<h3 id="{uid}-waves">{text.waves}</h3>
		<ol aria-labelledby="{uid}-waves">
			{#each waves.rows as row (row.id)}
				<li>
					<strong>{text.wave} {text.number.format(row.wave)} · <bdi dir="auto">{row.name}</bdi></strong>
					<span>{text.mailboxes} {text.number.format(row.mailboxCount)}</span>
					{@render indicator(text[row.phase], row.phase === 'completed' || row.phase === 'ready')}
				</li>
			{/each}
		</ol>
		<h3>{text.cutover}</h3>
		{#if checkpoint?.mxTarget === 'exchange' && checkpoint.mxFlipAfter === 0}
			<p>{text.beforeFirst}</p>
		{:else if checkpoint?.mxTarget === 'exchange'}
			<p>{text.boundary} · {text.number.format(waves.completed)} / {text.number.format(checkpoint.mxFlipAfter)}</p>
		{/if}
	{/if}
	<p id="{uid}-status" role="status" tabindex="-1" bind:this={status}
		class:problem={gate === 'failed' || gate === 'invalid' || gate === 'noPlan'}>{text[gate]}</p>
	{#if typeof waves !== 'string'}
		<div class="actions" bind:this={actions}>
			{#if waves.next && onStartBatch}
				<Button data-action="start" disabled={!canStart} aria-describedby="{uid}-status" onclick={start}>
					{text.start.replace('{wave}', text.number.format(waves.next.wave))}
				</Button>
			{/if}
			<Button data-action="review" variant="secondary" aria-haspopup="dialog" aria-describedby="{uid}-status"
				disabled={gate !== 'eligible'} onclick={(event) => {
					event.currentTarget.focus();
					review = evidence;
				}}>
				{text.review}
			</Button>
		</div>
	{/if}
	<ConfirmDestructive {open} title={text.confirm} message={text.warning}
		confirmWord={checkpoint?.domain ?? ''} confirmLabel={text.confirm}
		onConfirm={submit} onCancel={() => (review = undefined)} />
</section>

<style>
	.hybrid {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		overflow-wrap: anywhere;
		color: var(--text-primary);
	}
	h2, h3, p, ol, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	h3 { font-size: var(--text-lg); }
	dt, p, li { color: var(--text-secondary); font-size: var(--text-sm); }
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(19ch, 100%), 1fr));
		gap: var(--space-3);
		padding: var(--space-3);
		border-radius: var(--radius-md);
		background: var(--surface-sunken);
	}
	dd { margin-top: var(--space-1); }
	dd, strong { font-weight: var(--weight-semibold); color: var(--text-primary); }
	ol { list-style: none; padding: 0; }
	li, .actions, .indicator {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	li {
		padding-block: var(--space-2);
		border-bottom: 1px solid var(--border-default);
		font-variant-numeric: tabular-nums;
	}
	strong { flex: 1 1 24ch; }
	.indicator {
		width: fit-content;
		font-size: var(--text-sm);
		color: var(--warning-fg);
		background: var(--warning-bg);
		padding: var(--space-1) var(--space-2);
		border-radius: var(--radius-sm);
	}
	.indicator::before {
		content: '';
		width: var(--space-2);
		height: var(--space-2);
		background: currentcolor;
		border-radius: var(--radius-full);
	}
	.good { color: var(--success-fg); background: var(--success-bg); }
	.problem { color: var(--danger-fg); }
	.hybrid :global(.sj-dialog__footer) { flex-wrap: wrap; }
	.hybrid :global(.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		white-space: normal;
		overflow-wrap: anywhere;
	}

	@media (pointer: coarse), (max-width: 767px) {
		.hybrid :global(.sj-btn), .hybrid :global(.sj-dialog__close), .hybrid :global(.sj-input) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		p:focus-visible, .hybrid :global(button:focus-visible), .hybrid :global(input:focus-visible) {
			outline: 2px solid var(--link);
			outline-offset: 2px;
		}
	}

	@media (forced-colors: active) {
		.hybrid, dl, .indicator, .hybrid :global(button), .hybrid :global(input) { border: 1px solid ButtonBorder; }
		.indicator::before { border: 1px solid CanvasText; }
		li { border-color: ButtonBorder; }
		.hybrid :global(button:disabled) { color: GrayText; border-color: GrayText; }
		.hybrid :global(.sj-dialog), .hybrid :global(button), .hybrid :global(input) { box-shadow: none; }
		p:focus-visible, .hybrid :global(button:focus-visible), .hybrid :global(input:focus-visible) {
			outline: 2px solid CanvasText;
			outline-offset: 2px;
			box-shadow: none;
		}
	}
</style>
