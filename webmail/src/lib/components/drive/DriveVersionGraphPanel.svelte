<svelte:options runes={true} />

<script lang="ts">
	import { untrack } from 'svelte';
	import { Badge, Button, Radio, Select, Textarea } from '$lib/components/ui';
	import type { DriveBranch, DriveVersion } from '$lib/drive/api';
	import { versionProtection, type ProtectionVersion } from '$lib/drive/versionProtection';
	import VersionProtection from './VersionProtection.svelte';
	import { locale, t, type Locale } from '$lib/i18n';

	type Version = ProtectionVersion & Pick<DriveVersion, 'parentVersionId' | 'branchId' | 'note' | 'authorName'> & {
		/** Optional second parent for a merge commit. */
		mergedFromVersionId?: number | null;
	};
	type Branch = Pick<DriveBranch, 'id' | 'name' | 'status' | 'headVersionId' | 'forkedFromVersionId'>;
	type Conflict = { id: string; label: string; base: string; ours: string; theirs: string };
	type MergeRefs = { branchId: number; baseVersionId: number; oursVersionId: number; theirsVersionId: number };
	type Resolution = { id: string } & (
		| { choice: 'ours' | 'theirs' }
		| { choice: 'manual'; text: string }
	);
	type MergeRequest = MergeRefs & { resolutions: Resolution[] };

	let {
		versions,
		branches,
		headVersionId,
		mergePreviews = [],
		canWrite = false,
		onMerge,
	}: {
		versions: readonly Version[];
		branches: readonly Branch[];
		/** Current main head. Merge into main (ours) from the selected branch (theirs). */
		headVersionId: number | null;
		mergePreviews?: readonly (MergeRefs & { conflicts: readonly Conflict[] })[];
		canWrite?: boolean;
		/** The caller owns persistence and must check the supplied heads before applying. */
		onMerge?: (request: MergeRequest) => void | Promise<void>;
	} = $props();

	const copy = {
		en: {
			title: 'Version graph', empty: 'No versions yet.', invalid: 'Version history is inconsistent.',
			main: 'Main', branch: 'Branch', head: 'Head', parent: 'Parent', fork: 'Forked from',
			merged: 'Merged from', missing: 'Unavailable', root: 'Initial version',
			rebase: 'Rebase preview', onto: 'New base', replay: 'Replay in this order',
			unchanged: 'Already up to date.', nothing: 'No commits to replay.',
			incomplete: 'The history needed for this preview is unavailable.',
			merge: 'Three-way merge', base: 'Common base', ours: 'Ours', theirs: 'Theirs',
			manual: 'Manual', edit: 'Merged text', blank: 'Empty', remaining: 'Unresolved conflicts', clean: 'No conflicts.',
			stale: 'The preview no longer matches this history. Refresh before merging.',
			apply: 'Merge into main', saving: 'Merging…', saved: 'Merge complete.',
			failed: 'Merge failed. Review your choices and try again.',
		},
		zh: {
			title: '版本图', empty: '暂无版本。', invalid: '版本历史不一致。',
			main: '主分支', branch: '分支', head: '最新版本', parent: '父版本', fork: '分叉自',
			merged: '合并自', missing: '不可用', root: '初始版本',
			rebase: '变基预览', onto: '新基准版本', replay: '按以下顺序重放',
			unchanged: '已是最新版本。', nothing: '没有需要重放的提交。',
			incomplete: '缺少预览所需的版本历史。',
			merge: '三方合并', base: '共同基准版本', ours: '我方', theirs: '对方',
			manual: '手动合并', edit: '合并后的文本', blank: '空内容', remaining: '未解决的冲突', clean: '没有冲突。',
			stale: '预览与当前版本历史不匹配，请刷新后再合并。',
			apply: '合并到主分支', saving: '正在合并…', saved: '合并完成。',
			failed: '合并失败。请检查所选内容并重试。',
		},
		de: {
			title: 'Versionsgraph', empty: 'Noch keine Versionen.', invalid: 'Der Versionsverlauf ist inkonsistent.',
			main: 'Hauptzweig', branch: 'Zweig', head: 'Spitze', parent: 'Vorgänger', fork: 'Abgezweigt von',
			merged: 'Zusammengeführt aus', missing: 'Nicht verfügbar', root: 'Erste Version',
			rebase: 'Rebase-Vorschau', onto: 'Neue Basis', replay: 'In dieser Reihenfolge anwenden',
			unchanged: 'Bereits aktuell.', nothing: 'Keine Commits zum Anwenden.',
			incomplete: 'Der benötigte Versionsverlauf ist nicht verfügbar.',
			merge: 'Drei-Wege-Merge', base: 'Gemeinsame Basis', ours: 'Unsere Version', theirs: 'Ihre Version',
			manual: 'Manuell', edit: 'Zusammengeführter Text', blank: 'Leer', remaining: 'Offene Konflikte', clean: 'Keine Konflikte.',
			stale: 'Die Vorschau ist veraltet. Vor dem Zusammenführen aktualisieren.',
			apply: 'In Hauptzweig übernehmen', saving: 'Wird zusammengeführt…', saved: 'Zusammenführung abgeschlossen.',
			failed: 'Zusammenführung fehlgeschlagen. Bitte Auswahl prüfen und erneut versuchen.',
		},
	} satisfies Record<Locale, Record<string, string>>;
	const labels = $derived(copy[$locale]);
	const uid = $props.id();

	const byBranch = $derived(Object.fromEntries(branches.map((b) => [b.id, b])));
	const heads = $derived(Object.groupBy(branches, (b) => b.headVersionId));

	function parents({ parentVersionId, mergedFromVersionId, branchId }: Version) {
		const edges: { id: number; kind: 'fork' | 'parent' | 'merged' }[] = [];
		if (parentVersionId != null) {
			const fork = branchId != null && byBranch[branchId]?.forkedFromVersionId === parentVersionId;
			edges.push({ id: parentVersionId, kind: fork ? 'fork' : 'parent' });
		}
		if (mergedFromVersionId != null && mergedFromVersionId !== parentVersionId) {
			edges.push({ id: mergedFromVersionId, kind: 'merged' });
		}
		return edges;
	}

	// Child counts keep both parents below a merge, even for unordered input.
	const graph = $derived.by(() => {
		const nodes = versions.map((version) => ({ version, edges: parents(version), children: 0 }));
		const index = Object.fromEntries(nodes.map((node) => [node.version.id, node]));
		if (Object.keys(index).length !== nodes.length) return null;
		for (const node of nodes) {
			for (const edge of node.edges) {
				if (index[edge.id]) index[edge.id].children++;
			}
		}
		const ordered = nodes.filter((node) => !node.children).sort((a, b) => b.version.id - a.version.id);
		for (const node of ordered) {
			for (const edge of node.edges) {
				const parent = index[edge.id];
				if (parent && --parent.children === 0) ordered.push(parent);
			}
		}
		if (ordered.length !== nodes.length) return null;

		// A lane holds the next version expected on that line. Reuse vacated
		// lanes and converge on an existing line when two children share a parent.
		const lanes: (number | null)[] = [];
		function laneFor(id: number) {
			const existing = lanes.indexOf(id);
			if (existing >= 0) return existing;
			const free = lanes.indexOf(null);
			const lane = free < 0 ? lanes.length : free;
			lanes[lane] = id;
			return lane;
		}
		const rows = ordered.map(({ version, edges }) => {
			const incoming = lanes.includes(version.id);
			const lane = laneFor(version.id);
			lanes[lane] = null;
			const through = lanes.flatMap((id, i) => id == null ? [] : [i]);
			const links = edges.filter((edge) => index[edge.id]).map((edge) => {
				if (edge.kind === 'parent' && !lanes.includes(edge.id)) lanes[lane] = edge.id;
				return { ...edge, target: laneFor(edge.id) };
			});
			return { version, edges, incoming, lane, through, links };
		});
		return { rows, index, tracks: lanes.length };
	});

	const open = $derived(branches.filter((b) => b.status === 'open' || b.status === 'review'));
	let selected = $state('');
	const branch = $derived(open.find((b) => String(b.id) === selected) ?? open[0]);

	// Git's linear replay excludes commits already reachable from the target
	// and flattens merges. Never infer ancestry from version numbers.
	function history(head: number, base: number) {
		if (!graph) return null;
		const seen: Record<number, boolean> = { [head]: true };
		for (const row of graph.rows) {
			if (!seen[row.version.id] || row.version.id === base) continue;
			for (const edge of row.edges) {
				if (!graph.index[edge.id]) return null;
				seen[edge.id] = true;
			}
		}
		return seen[base] && graph.index[base] ? seen : null;
	}

	const replay = $derived.by(() => {
		if (!graph || !branch || headVersionId == null) return null;
		const ours = history(headVersionId, branch.forkedFromVersionId);
		const theirs = history(branch.headVersionId, branch.forkedFromVersionId);
		if (!ours || !theirs) return null;
		// A merged side branch can reach main before the fork. Include those
		// known ancestors without requiring older, pruned history.
		for (const row of graph.rows) {
			if (ours[row.version.id]) {
				for (const edge of row.edges) ours[edge.id] = true;
			}
		}
		return graph.rows.map((row) => row.version)
			.filter((v) => theirs[v.id] && !ours[v.id] && v.mergedFromVersionId == null)
			.reverse();
	});

	const preview = $derived(mergePreviews.find((item) => item.branchId === branch?.id));
	const valid = $derived(preview && branch && preview.oursVersionId === headVersionId
		&& preview.theirsVersionId === branch.headVersionId
		&& history(preview.oursVersionId, preview.baseVersionId)
		&& history(preview.theirsVersionId, preview.baseVersionId)
		&& Object.keys(Object.groupBy(preview.conflicts, (c) => c.id)).length === preview.conflicts.length);

	const sides = ['base', 'ours', 'theirs'] as const;
	const options = ['ours', 'theirs', 'manual'] as const;
	type PickDraft = { id: string; choice?: Resolution['choice']; text: string };
	class Draft {
		picks = $state<PickDraft[]>([]);
		status = $state<'idle' | 'saving' | 'saved' | 'failed'>('idle');
		constructor(conflicts: readonly Conflict[]) {
			this.picks = conflicts.map(({ id }) => ({ id, text: '' }));
		}
	}
	// Polls can replace both the preview and callback without changing the comparison.
	const draftKey = $derived(valid && preview && canWrite && onMerge
		? JSON.stringify([preview.branchId, preview.baseVersionId, preview.oursVersionId, preview.theirsVersionId,
			preview.conflicts.map(({ id, label, base, ours, theirs }) => [id, label, base, ours, theirs])])
		: null);
	const draft = $derived(draftKey ? untrack(() => new Draft(preview!.conflicts)) : null);
	const locked = $derived(draft?.status === 'saving' || draft?.status === 'saved');
	const resolutions = $derived(draft?.picks.flatMap<Resolution>(({ id, choice, text }) => {
		if (!choice) return [];
		if (choice === 'manual') return text.trim() ? [{ id, choice, text }] : [];
		return [{ id, choice }];
	}) ?? []);
	const remaining = $derived((draft?.picks.length ?? 0) - resolutions.length);

	async function submit() {
		if (!draft || !preview || !onMerge || locked || remaining) return;
		const pending = draft;
		const { branchId, baseVersionId, oursVersionId, theirsVersionId } = preview;
		pending.status = 'saving';
		try {
			await onMerge({ branchId, baseVersionId, oursVersionId, theirsVersionId, resolutions });
			pending.status = 'saved';
		} catch {
			pending.status = 'failed';
		}
	}
</script>

<section aria-labelledby="{uid}-title" lang={$locale}>
	<h2 id="{uid}-title">{labels.title}</h2>
	{#if !graph}
		<p role="alert">{labels.invalid}</p>
	{:else if !graph.rows.length}
		<p role="status">{labels.empty}</p>
	{:else}
		<ol class="graph">
			{#each graph.rows as row (row.version.id)}
				{@const v = row.version}
				{@const x = row.lane * 20 + 10}
				{@const lane = v.branchId == null ? undefined : byBranch[v.branchId]}
				<li aria-current={v.id === headVersionId ? 'true' : undefined}>
					<div class="lines" aria-hidden="true" style:width="calc(var(--space-5) * {graph.tracks})">
						<svg viewBox="0 0 {graph.tracks * 20} 40" preserveAspectRatio="none">
							{#each row.through as track (track)}
								<path d="M{track * 20 + 10} 0 V40" />
							{/each}
							{#if row.incoming}<path d="M{x} 0 V20" />{/if}
							{#each row.links as link (link.id)}
								<path class:side={link.kind !== 'parent'} d="M{x} 20 C{x} 32 {link.target * 20 + 10} 28 {link.target * 20 + 10} 40" />
							{/each}
						</svg>
						<span class="dot" style:left="{x / (graph.tracks * 20) * 100}%"></span>
					</div>
					<div class="commit">
						<div class="line">
							<strong>#{v.id}</strong>
							<span class="badge">{v.branchId == null ? labels.main : lane?.name ?? `${labels.branch} #${v.branchId}`}</span>
							{#if lane?.headVersionId === v.id || (v.branchId == null && v.id === headVersionId)}
								<Badge variant="accent" label={labels.head} dot />
							{/if}
							<!-- A fast-forward moves Main without changing the version's original branch. -->
							{#if v.branchId != null && v.id === headVersionId}
								<span class="badge">{labels.main} · {labels.head}</span>
							{/if}
							{#each heads[v.id] ?? [] as ref (ref.id)}
								{#if ref.id !== v.branchId}<span class="badge">{ref.name} · {labels.head}</span>{/if}
							{/each}
						</div>
						{#if v.note}<p>{v.note}</p>{/if}
						<VersionProtection protection={versionProtection(v)} />
						<div class="line meta">
							<span>{v.authorName?.trim() || t('drive.history.unknownAuthor')}</span>
							{#each row.edges as edge (edge.id)}
								<span>{labels[edge.kind]} #{edge.id}{graph.index[edge.id] ? '' : ` · ${labels.missing}`}</span>
							{:else}
								<span>{labels.root}</span>
							{/each}
						</div>
					</div>
				</li>
			{/each}
		</ol>

		{#if branch}
			<Select
				label={labels.branch}
				options={open.map((b) => ({ value: String(b.id), label: b.name }))}
				value={String(branch.id)}
				disabled={draft?.status === 'saving'}
				onchange={(event) => (selected = event.currentTarget.value)}
			/>
			<h3>{labels.rebase}</h3>
			<div class="stack" aria-live="polite">
				{#if !replay}
					<p>{labels.incomplete}</p>
				{:else}
					<p>{labels.fork} #{branch.forkedFromVersionId} · {labels.onto} {labels.main} #{headVersionId}</p>
					{#if !replay.length}
						<p>{labels.nothing}</p>
					{:else if headVersionId === branch.forkedFromVersionId}
						<p>{labels.unchanged}</p>
					{:else}
						<p>{labels.replay}</p>
						<ol aria-label={labels.replay}>
							{#each replay as commit (commit.id)}
								<li>#{commit.id} {commit.note ?? ''}</li>
							{/each}
						</ol>
					{/if}
				{/if}
			</div>

			{#if preview}
				<h3>{labels.merge}</h3>
				{#if !valid}
					<p role="alert">{labels.stale}</p>
				{:else}
					<p>{labels.ours} · {labels.main} #{preview.oursVersionId} ← {labels.theirs} · {branch.name} #{preview.theirsVersionId}</p>
					{#each preview.conflicts as conflict, i (conflict.id)}
						{@const pick = draft?.picks[i]}
						<fieldset class="stack">
							<legend>{conflict.label}</legend>
							<dl>
								{#each sides as side (side)}
									<div>
										<dt>{labels[side]}{side === 'base' ? ` #${preview.baseVersionId}` : ''}</dt>
										<dd>{conflict[side] || labels.blank}</dd>
									</div>
								{/each}
							</dl>
							{#if pick}
								<div class="line choices">
									{#each options as choice (choice)}
										<Radio
											name="{uid}-conflict-{i}"
											value={choice}
											label={labels[choice]}
											checked={pick.choice === choice}
											disabled={locked}
											onchange={() => (pick.choice = choice)}
										/>
									{/each}
								</div>
								{#if pick.choice === 'manual'}
									<Textarea label={labels.edit} required disabled={locked} bind:value={pick.text} />
								{/if}
							{/if}
						</fieldset>
					{:else}
						<p>{labels.base} #{preview.baseVersionId} · {labels.clean}</p>
					{/each}
					{#if draft}
						<div class="line">
							<Button disabled={locked || remaining > 0} onclick={submit}>{labels.apply}</Button>
							<p role="status">
								{#if locked}{draft.status === 'saving' ? labels.saving : labels.saved}
								{:else}{labels.remaining} · {remaining}{/if}
							</p>
						</div>
						{#if draft.status === 'failed'}<p role="alert">{labels.failed}</p>{/if}
					{/if}
				{/if}
			{/if}
		{/if}
	{/if}
</section>

<style>
	section, .stack {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-2);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	h2, h3, p, ol, dl, dd, fieldset {
		margin: 0;
	}
	h2, h3 {
		font-size: var(--text-md);
		font-weight: var(--weight-semibold);
	}
	h3 {
		margin-top: var(--space-2);
	}
	ol {
		padding-left: var(--space-6);
	}
	.graph {
		padding: 0;
		list-style: none;
	}
	.graph li, .line {
		display: flex;
		gap: var(--space-2);
	}
	.line {
		align-items: center;
		flex-wrap: wrap;
	}
	.lines {
		position: relative;
		flex: none;
		max-width: 35%;
		color: var(--accent);
	}
	svg {
		position: absolute;
		width: 100%;
		height: 100%;
		fill: none;
		stroke: currentcolor;
		stroke-width: 2;
	}
	path {
		vector-effect: non-scaling-stroke;
	}
	.side {
		stroke-dasharray: 4 2;
	}
	.dot {
		position: absolute;
		top: 50%;
		transform: translate(-50%, -50%);
		border-radius: var(--radius-full);
		width: var(--space-3);
		height: var(--space-3);
		background: currentcolor;
		border: 1px solid var(--surface-card);
	}
	.commit {
		flex: 1;
		min-width: 0;
		padding-block: var(--space-2);
		border-bottom: 1px solid var(--border-subtle);
	}
	.badge {
		background: var(--accent-subtle);
		color: var(--accent-fg-on-subtle);
		padding: var(--space-0-5) var(--space-2);
		border-radius: var(--radius-full);
	}
	.meta, dt {
		color: var(--text-caption);
	}
	fieldset {
		min-width: 0;
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		padding: var(--space-3);
	}
	legend {
		font-weight: var(--weight-semibold);
	}
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 18ch), 1fr));
		gap: var(--space-2);
	}
	dd {
		white-space: pre-wrap;
		font-family: var(--font-mono);
	}
	.choices {
		column-gap: var(--space-4);
	}
	[role='alert'] {
		color: var(--danger-fg);
	}

	@media (pointer: coarse), (max-width: 767px) {
		.choices :global(label), section :global(select), section :global(.sj-btn) {
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		.dot {
			forced-color-adjust: none;
			border-color: CanvasText;
			background: CanvasText;
		}
		fieldset, .badge {
			border: 1px solid ButtonBorder;
		}
	}
</style>
