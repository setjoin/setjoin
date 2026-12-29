<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const protocols = ['JMAP', 'IMAP', 'SMTP', 'DAV', 'ECF'] as const;
	export type Protocol = (typeof protocols)[number];
	export type MigrationPhase = 'Assessment' | 'InitialCopy' | 'Shadow' | 'Cutover' | 'Completed' | 'RolledBack';

	interface Checkpoint {
		runId: string;
		authorityEpoch: number;
	}

	export interface ReconciliationRow {
		entity: string;
		source: number;
		canonical: number;
		client: number;
	}

	export interface MigrationSnapshot extends Checkpoint {
		phase: MigrationPhase;
		writeFences: Partial<Record<Protocol, boolean>>;
		reconciliation: readonly ReconciliationRow[];
		/** Server classification across the population, independent of raw count differences. */
		unexplainedLoss: number;
	}

	export interface FenceChange extends Checkpoint {
		protocol: Protocol;
		fenced: boolean;
	}

	export interface CutoverRequest extends Checkpoint {
		customerApproverId: string;
		releaseApproverId: string;
	}

	const copy = {
		en: {
			title: 'Exchange migration · V1B', run: 'Run', phase: 'Phase', epoch: 'Authority epoch',
			phases: { Assessment: 'Assessment', InitialCopy: 'Initial copy', Shadow: 'Shadow',
				Cutover: 'Cutover', Completed: 'Completed', RolledBack: 'Rolled back' },
			fences: 'Write fences', fenced: 'Fenced', unfenced: 'Unfenced', unknown: 'Unknown',
			table: 'Three-way reconciliation', entity: 'Entity', source: 'Source', canonical: 'Canonical',
			client: 'Client', counts: 'Counts', match: 'Match', differ: 'Differ', loss: 'Unexplained loss',
			incomplete: 'A complete reconciliation report is required.',
			invalid: 'Check the migration run and authority epoch.',
			shadow: 'Cutover is available only in the shadow phase.',
			missingFence: 'All five write fences must be confirmed.',
			nonzero: 'Unexplained loss must be zero before cutover.',
			readOnly: 'Cutover is unavailable.', ready: 'Two approvals are required.',
			review: 'Review cutover', confirm: 'Confirm cutover', cancel: 'Cancel',
			consequence: 'Cutover transfers write authority from Exchange to Setjoin.',
			customer: 'Customer acceptance owner ID', release: 'Product release owner ID',
			distinct: 'Enter two distinct approver IDs.',
			pending: 'Waiting for confirmation…', refresh: 'Refresh the run to verify the write fence.',
			sent: 'Cutover requested. Refresh the run to check its status.',
			failed: 'Change unconfirmed. Refresh the run before trying again.'
		},
		zh: {
			title: 'Exchange 迁移 · V1B', run: '运行 ID', phase: '阶段', epoch: '写入权限版本',
			phases: { Assessment: '评估', InitialCopy: '初始复制', Shadow: '影子同步',
				Cutover: '切换', Completed: '已完成', RolledBack: '已回滚' },
			fences: '写入隔离', fenced: '已隔离', unfenced: '未隔离', unknown: '未知',
			table: '三方核对', entity: '对象', source: '源端', canonical: '规范数据',
			client: '客户端', counts: '数量', match: '一致', differ: '有差异', loss: '原因不明的丢失数量',
			incomplete: '需要完整的核对报告。', invalid: '请检查迁移运行 ID 和写入权限版本。',
			shadow: '只能在影子同步阶段发起切换。', missingFence: '所有五种协议都必须确认已隔离写入。',
			nonzero: '切换前，原因不明的丢失数量必须为零。', readOnly: '无法发起切换。', ready: '需要两人审批。',
			review: '审核切换', confirm: '确认切换', cancel: '取消',
			consequence: '切换后，写入权限将从 Exchange 转移到 Setjoin。',
			customer: '客户验收负责人 ID', release: '产品发布负责人 ID', distinct: '请输入两个不同的审批人 ID。',
			pending: '正在等待确认…', refresh: '请刷新迁移状态以验证写入隔离。',
			sent: '已请求切换。请刷新迁移状态。', failed: '更改未确认。请先刷新迁移状态再重试。'
		},
		de: {
			title: 'Exchange-Migration · V1B', run: 'Lauf', phase: 'Phase', epoch: 'Autoritätsepoche',
			phases: { Assessment: 'Bewertung', InitialCopy: 'Erstkopie', Shadow: 'Schattenbetrieb',
				Cutover: 'Umschaltung', Completed: 'Abgeschlossen', RolledBack: 'Zurückgesetzt' },
			fences: 'Schreibsperren', fenced: 'Gesperrt', unfenced: 'Offen', unknown: 'Unbekannt',
			table: 'Drei-Wege-Abgleich', entity: 'Objekt', source: 'Quelle', canonical: 'Kanonisch',
			client: 'Client', counts: 'Anzahlen', match: 'Gleich', differ: 'Abweichend', loss: 'Ungeklärte Verluste',
			incomplete: 'Ein vollständiger Abgleich ist erforderlich.',
			invalid: 'Prüfen Sie den Migrationslauf und die Autoritätsepoche.',
			shadow: 'Die Umschaltung ist nur im Schattenbetrieb möglich.',
			missingFence: 'Alle fünf Schreibsperren müssen bestätigt sein.',
			nonzero: 'Vor der Umschaltung müssen alle Verluste geklärt sein.',
			readOnly: 'Umschaltung nicht verfügbar.', ready: 'Zwei Freigaben sind erforderlich.',
			review: 'Umschaltung prüfen', confirm: 'Umschaltung bestätigen', cancel: 'Abbrechen',
			consequence: 'Die Schreibhoheit wechselt von Exchange zu Setjoin.',
			customer: 'ID der für die Kundenabnahme zuständigen Person', release: 'ID der für die Produktfreigabe zuständigen Person',
			distinct: 'Geben Sie zwei unterschiedliche IDs ein.',
			pending: 'Warten auf Bestätigung…', refresh: 'Aktualisieren Sie den Status, um die Schreibsperre zu prüfen.',
			sent: 'Umschaltung angefordert. Aktualisieren Sie den Status.',
			failed: 'Änderung unbestätigt. Aktualisieren Sie vor einem erneuten Versuch den Status.'
		}
	} satisfies Record<Locale, { phases: Record<MigrationPhase, string> } & Record<string, unknown>>;

	function validCount(value: number) {
		return Number.isSafeInteger(value) && value >= 0;
	}
</script>

<script lang="ts">
	import { SvelteMap } from 'svelte/reactivity';
	import { Button, Dialog, Input, Switch } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { documentIdentity } from '../../../routes/erp/documentIdentity.svelte';

	interface Props {
		/** Replace with a fresh server snapshot after a write or session change. */
		snapshot: MigrationSnapshot;
		onFenceChange?: (change: FenceChange) => Promise<void>;
		/** The server must verify both signoffs, the checkpoint and all cutover guards. */
		onCutover?: (request: CutoverRequest) => Promise<void>;
	}

	let { snapshot: snapshotProp, onFenceChange, onCutover: cutoverProp }: Props = $props();
	const snapshot = $derived(snapshotProp);
	const onCutover = $derived(cutoverProp);
	const uid = $props.id();
	const text = $derived({ ...copy[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const { runId, phase, authorityEpoch, unexplainedLoss } = $derived(snapshot);
	const validRun = $derived(typeof runId === 'string' && runId.trim() !== '' && validCount(authorityEpoch));
	const lossFree = $derived(unexplainedLoss === 0);
	const fences = $derived(protocols.map((protocol) => ({ protocol, fenced: snapshot.writeFences?.[protocol] })));
	const rows = $derived(Array.isArray(snapshot.reconciliation)
		? Array.from(snapshot.reconciliation, (row: ReconciliationRow) => ({ ...row }))
		: []);
	const complete = $derived(rows.length > 0 && rows.every((row) =>
		typeof row?.entity === 'string' && row.entity.trim() !== '' &&
		validCount(row.source) && validCount(row.canonical) && validCount(row.client)
	));

	// A review belongs to exactly the evidence and action the operator saw.
	const evidence = $derived({ snapshot, runId, authorityEpoch, phase, fences, rows, unexplainedLoss, onCutover });
	let review = $state.raw<typeof evidence>();
	let customer = $state('');
	let release = $state('');
	const duplicate = $derived(customer.trim() !== '' &&
		customer.trim().normalize('NFKC').toLowerCase() === release.trim().normalize('NFKC').toLowerCase());
	const signed = $derived(customer.trim() !== '' && release.trim() !== '' && !duplicate);

	type Result = 'pending' | 'failed' | 'refresh' | 'sent';
	const operations = new SvelteMap<string, { result: Result; fresh: WeakSet<object> }>();
	const observed = new WeakSet<object>();
	const checkpoint = $derived(validRun ? JSON.stringify([runId, authorityEpoch]) : undefined);
	const operation = $derived(checkpoint ? operations.get(checkpoint) : undefined);
	const identity = $derived(documentIdentity(snapshot));

	// Only a snapshot first observed after settlement can verify this write.
	$effect.pre(() => {
		if (!identity || observed.has(identity)) return;
		observed.add(identity);
		if (operation && operation.result !== 'pending') operation.fresh.add(identity);
	});

	const result = $derived.by(() => {
		if (!operation || phase !== 'Shadow') return undefined;
		// Polling the same checkpoint must not allow a second request during or after a transfer.
		if (operation.result === 'pending' || operation.result === 'sent' || !identity ||
			(observed.has(identity) && !operation.fresh.has(identity))) {
			return operation.result;
		}
		return undefined;
	});
	const blocker = $derived.by(() => {
		if (result) return text[result];
		if (!validRun) return text.invalid;
		if (phase !== 'Shadow') return text.shadow;
		if (!complete || !validCount(unexplainedLoss)) return text.incomplete;
		if (!lossFree) return text.nonzero;
		if (!fences.every(({ fenced }) => fenced === true)) return text.missingFence;
		if (typeof onCutover !== 'function') return text.readOnly;
		return undefined;
	});
	const open = $derived(review === evidence && !blocker);
	const editable = $derived(validRun && phase === 'Shadow' && !result && !open && typeof onFenceChange === 'function');

	function startReview() {
		if (blocker) return;
		customer = '';
		release = '';
		review = evidence;
	}

	async function request(change: () => Promise<void>, success: 'sent' | 'refresh') {
		const key = checkpoint;
		if (!key || result) return;
		const fresh = new WeakSet<object>();
		if (identity) observed.add(identity);
		operations.set(key, { fresh, result: 'pending' });
		let outcome: Result;
		try {
			await change();
			outcome = success;
		} catch {
			outcome = 'failed';
		}
		if (checkpoint === key && identity) observed.add(identity);
		operations.set(key, { fresh, result: outcome });
	}

	function changeFence(protocol: Protocol, fenced: boolean) {
		const change = onFenceChange;
		const current = snapshot.writeFences?.[protocol];
		if (!editable || !change || typeof current !== 'boolean' || current === fenced) return;
		// A resolved request alone cannot attest to a fence. Wait for fresh evidence.
		void request(() => change({ runId, authorityEpoch, protocol, fenced }), 'refresh');
	}

	function submit() {
		const cutover = onCutover;
		if (!open || !signed || !cutover || !lossFree) return;
		review = undefined;
		void request(() => cutover({
			runId, authorityEpoch, customerApproverId: customer.trim(), releaseApproverId: release.trim()
		}), 'sent');
	}

	function count(value: number) {
		return validCount(value) ? text.numbers.format(value) : text.unknown;
	}
</script>

<section class="card migration" aria-labelledby="{uid}-title">
	<h2 id="{uid}-title">{text.title}</h2>
	<dl>
		<div><dt>{text.run}</dt><dd>{validRun ? runId : text.unknown}</dd></div>
		<div><dt>{text.phase}</dt><dd>{Object.hasOwn(text.phases, phase) ? text.phases[phase] : text.unknown}</dd></div>
		<div><dt>{text.epoch}</dt><dd>{validCount(authorityEpoch) ? authorityEpoch : text.unknown}</dd></div>
		<div><dt>{text.loss}</dt><dd class:danger={!lossFree}>{count(unexplainedLoss)}</dd></div>
	</dl>

	<h3 id="{uid}-fences">{text.fences}</h3>
	<ul aria-labelledby="{uid}-fences">
		{#each fences as { protocol, fenced } (protocol)}
			<li>
				<Switch label={protocol} aria-describedby="{uid}-{protocol}"
					disabled={!editable || typeof fenced !== 'boolean'}
					bind:checked={() => fenced === true, (next) => changeFence(protocol, next)}
					onchange={(event) => (event.currentTarget.checked = fenced === true)} />
				<span id="{uid}-{protocol}" class="indicator" class:good={fenced === true}>
					{fenced === true ? text.fenced : fenced === false ? text.unfenced : text.unknown}
				</span>
			</li>
		{/each}
	</ul>

	<h3 id="{uid}-table">{text.table}</h3>
	<!-- Allow keyboard scrolling when the columns exceed the available width. -->
	<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
	<div class="scroll" role="region" aria-labelledby="{uid}-table" tabindex="0">
		<table class="data-table" aria-labelledby="{uid}-table">
			<thead>
				<tr>
					<th scope="col">{text.entity}</th>
					<th scope="col">{text.source}</th>
					<th scope="col">{text.canonical}</th>
					<th scope="col">{text.client}</th>
					<th scope="col">{text.counts}</th>
				</tr>
			</thead>
			<tbody>
				{#if complete}
					{#each rows as row, index (index)}
						{@const equal = row.source === row.canonical && row.canonical === row.client}
						<tr>
							<th scope="row">{row.entity}</th>
							<td>{count(row.source)}</td>
							<td>{count(row.canonical)}</td>
							<td>{count(row.client)}</td>
							<td><span class="indicator" class:good={equal}>{equal ? text.match : text.differ}</span></td>
						</tr>
					{/each}
				{:else}
					<tr><td colspan="5">{text.incomplete}</td></tr>
				{/if}
			</tbody>
		</table>
	</div>
	<footer>
		<p id="{uid}-gate" role="status" class:danger={result === 'failed'}>{blocker ?? text.ready}</p>
		<Button aria-haspopup="dialog" aria-describedby="{uid}-gate" disabled={!!blocker} onclick={startReview}>
			{text.review}
		</Button>
	</footer>
</section>

<Dialog {open} title={text.confirm} onClose={() => (review = undefined)}>
	{#snippet children()}
		<div class="signoff">
			<p>{text.consequence}</p>
			<strong>{text.run} {runId} · {text.epoch} {authorityEpoch}</strong>
			<p id="{uid}-hint" class:danger={duplicate}>{text.distinct}</p>
			<Input label={text.customer} required autocomplete="off" bind:value={customer} aria-describedby="{uid}-hint" />
			<Input label={text.release} required autocomplete="off" bind:value={release}
				aria-invalid={duplicate} aria-describedby="{uid}-hint" />
		</div>
	{/snippet}
	{#snippet footer()}
		<div class="actions">
			<Button variant="ghost" onclick={() => (review = undefined)}>{text.cancel}</Button>
			<Button disabled={!signed} onclick={submit}>{text.confirm}</Button>
		</div>
	{/snippet}
</Dialog>

<style>
	.migration, .signoff {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		color: var(--text-primary);
		overflow-wrap: anywhere;
	}
	h2, h3, p, dl, dd, ul { margin: 0; }
	h2 { font-size: var(--text-xl); }
	h3 { font-size: var(--text-lg); }
	dt, p { color: var(--text-secondary); font-size: var(--text-sm); }
	dl, ul {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(17ch, 100%), 1fr));
		gap: var(--space-3);
		padding: var(--space-3);
		border-radius: var(--radius-md);
		background: var(--surface-sunken);
	}
	dd { font-weight: var(--weight-semibold); font-size: var(--text-lg); }
	dd, td { font-variant-numeric: tabular-nums; }
	li { display: grid; justify-items: start; gap: var(--space-2); }
	.indicator, footer, .actions {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
	}
	.indicator {
		width: fit-content;
		padding: var(--space-1) var(--space-2);
		border-radius: var(--radius-sm);
		color: var(--warning-fg);
		background: var(--warning-bg);
		font-size: var(--text-sm);
	}
	.indicator::before {
		content: '';
		width: var(--space-2);
		height: var(--space-2);
		background: currentcolor;
		border-radius: var(--radius-full);
	}
	.good { color: var(--success-fg); background: var(--success-bg); }
	.danger { color: var(--danger-fg); }
	.scroll { overflow-x: auto; }
	.scroll:focus-visible { outline: 2px solid var(--link); outline-offset: 2px; }
	.data-table th[scope='row'] { text-transform: none; color: var(--text-primary); font-size: var(--text-sm); }
	footer { justify-content: space-between; }
	.actions { justify-content: flex-end; }

	@media (pointer: coarse), (max-width: 767px) {
		.migration :global(.sj-switch), .signoff :global(input), .actions :global(button), footer :global(button) {
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		.migration, .indicator { border: 1px solid ButtonBorder; }
		.scroll:focus-visible { outline-color: Highlight; }
	}
</style>
